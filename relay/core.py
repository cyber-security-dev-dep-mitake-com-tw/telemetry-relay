"""Agentless, single-node telemetry relay with pre-send persistent quota admission."""
import base64
import datetime as dt
from contextlib import closing
import json
import math
import os
import re
import sqlite3
import struct
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_BODY = 65536
class RelayError(Exception):
    pass

def encode_json(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()

def varint(n):
    out = bytearray()
    while n > 127:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return bytes(out)

def field(n, data):
    return varint(n << 3 | 2) + varint(len(data)) + data

def snappy_literal(data):
    # Valid raw Snappy block, literal-only; no framed transport.
    n = len(data) - 1
    if n < 60:
        tag = bytes([n << 2])
    else:
        size = (n.bit_length() + 7) // 8
        tag = bytes([(59 + size) << 2]) + n.to_bytes(size, "little")
    return varint(len(data)) + tag + data

def validate(event):
    if not isinstance(event, dict):
        raise RelayError("object required")
    kind = event.get("kind", "log")
    if kind not in ("log", "metric", "trace"):
        raise RelayError("unknown kind")
    service = event.get("service", "telemetry-relay")
    if not isinstance(service, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", service):
        raise RelayError("invalid service")
    allowed = {"kind", "service", "message", "severity", "name", "value", "duration_ms", "attributes"}
    if set(event) - allowed:
        raise RelayError("unknown event fields")
    attrs = event.get("attributes", {})
    if not isinstance(attrs, dict) or len(attrs) > 32:
        raise RelayError("invalid attributes")
    for k, v in attrs.items():
        if not isinstance(k, str) or len(k) > 64 or not isinstance(v, (str, bool, int, float)):
            raise RelayError("attributes must be scalar")
        if re.search(r"(?i)password|secret|token|authorization|api.?key|cookie|credential", k):
            raise RelayError("sensitive attribute rejected")
        if isinstance(v, str) and len(v) > 2048:
            raise RelayError("attribute too long")
        if type(v) is int and not -(2**63) <= v < 2**63:
            raise RelayError("attribute outside int64 range")
        if isinstance(v, float) and not math.isfinite(v):
            raise RelayError("nonfinite attribute")
    if kind == "log":
        msg = event.get("message")
        if not isinstance(msg, str) or not msg or len(msg) > 8192:
            raise RelayError("invalid message")
        if event.get("severity", "INFO") not in ("DEBUG", "INFO", "WARN", "ERROR", "FATAL"):
            raise RelayError("invalid severity")
    else:
        name = event.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", name):
            raise RelayError("invalid name")
        val = event.get("value" if kind == "metric" else "duration_ms")
        if type(val) not in (int, float) or not math.isfinite(val) or (kind == "trace" and not 0 <= val <= 3600000):
            raise RelayError("invalid numeric value")
        if kind == "metric" and attrs:
            raise RelayError("metric attributes disabled; use bounded service/name")
    return kind, service, attrs

def otlp_attrs(attrs):
    def scalar(v):
        if isinstance(v, bool): return {"boolValue": v}
        if isinstance(v, int): return {"intValue": str(v)}
        if isinstance(v, float): return {"doubleValue": v}
        return {"stringValue": v}
    return [{"key": k, "value": scalar(v)} for k, v in attrs.items()]

def fixed64(n, value):
    return varint(n << 3 | 1) + struct.pack("<Q", value)

def integer(n, value):
    return varint(n << 3) + varint(value & ((1 << 64)-1))

def text_field(n, value):
    return field(n, value.encode())

def pb_attrs(attrs, number=1):
    out = b""
    for k, v in attrs.items():
        if isinstance(v, bool): anyval = integer(2, int(v))
        elif isinstance(v, int): anyval = integer(3, v)
        elif isinstance(v, float): anyval = varint(4 << 3 | 1) + struct.pack("<d", v)
        else: anyval = text_field(1, v)
        out += field(number, text_field(1, k) + field(2, anyval))
    return out

def build_payload(protocol, event, now_ns=None):
    kind, service, attrs = validate(event)
    ns = time.time_ns() if now_ns is None else now_ns
    headers = {"Content-Type": "application/json"}
    log = {"message": event.get("message"), "severity": event.get("severity", "INFO"),
           "service": service, "attributes": attrs}
    if protocol == "hec" and kind == "log":
        body = {"event": log, "source": service, "sourcetype": "telemetry-relay", "time": ns / 1e9}
    elif protocol == "loki" and kind == "log":
        body = {"streams": [{"stream": {"service": service},
                            "values": [[str(ns), encode_json(log).decode()]]}]}
    elif protocol == "loki_proto" and kind == "log":
        timestamp = integer(1, ns // 1000000000) + integer(2, ns % 1000000000)
        entry = field(1, timestamp) + text_field(2, encode_json(log).decode())
        stream = text_field(1, '{service="' + service + '"}') + field(2, entry)
        return snappy_literal(field(1, stream)), {"Content-Type": "application/x-protobuf", "Content-Encoding": "snappy"}
    elif protocol == "http_json" and kind == "log":
        body = log
    elif protocol == "otlp_proto":
        resource = field(1, pb_attrs({"service.name": service}))
        if kind == "log":
            severity = log["severity"]
            record = fixed64(1, ns) + integer(2, {"DEBUG":5,"INFO":9,"WARN":13,"ERROR":17,"FATAL":21}[severity])
            record += text_field(3, severity) + field(5, text_field(1, log["message"])) + pb_attrs(attrs, 6)
        elif kind == "metric":
            point = fixed64(3, ns) + varint(4 << 3 | 1) + struct.pack("<d", float(event["value"]))
            record = text_field(1, event["name"]) + field(5, field(1, point))
        else:
            record = field(1, os.urandom(16)) + field(2, os.urandom(8)) + text_field(5, event["name"])
            record += integer(6, 1) + fixed64(7, ns) + fixed64(8, ns + int(event["duration_ms"] * 1e6)) + pb_attrs(attrs, 9)
        return field(1, resource + field(2, field(2, record))), {"Content-Type": "application/x-protobuf"}
    elif protocol == "otlp":
        resource = {"attributes": otlp_attrs({"service.name": service})}
        if kind == "log":
            severity = log["severity"]
            record = {"timeUnixNano": str(ns), "severityText": severity,
                      "severityNumber": {"DEBUG":5,"INFO":9,"WARN":13,"ERROR":17,"FATAL":21}[severity],
                      "body": {"stringValue": log["message"]}, "attributes": otlp_attrs(attrs)}
            body = {"resourceLogs": [{"resource": resource, "scopeLogs": [{"logRecords": [record]}]}]}
        elif kind == "metric":
            point = {"timeUnixNano": str(ns), "asDouble": float(event["value"])}
            body = {"resourceMetrics": [{"resource": resource, "scopeMetrics": [{"metrics": [
                {"name": event["name"], "gauge": {"dataPoints": [point]}}]}]}]}
        else:
            span = {"traceId": os.urandom(16).hex(), "spanId": os.urandom(8).hex(),
                    "name": event["name"], "kind": 1, "startTimeUnixNano": str(ns),
                    "endTimeUnixNano": str(ns + int(event["duration_ms"] * 1e6)),
                    "attributes": otlp_attrs(attrs)}
            body = {"resourceSpans": [{"resource": resource, "scopeSpans": [{"spans": [span]}]}]}
    elif protocol == "prometheus" and kind == "metric":
        labels = b"".join(field(1, field(1, k.encode()) + field(2, v.encode()))
                          for k, v in sorted({"__name__": event["name"], "service": service}.items()))
        sample = b"\x09" + struct.pack("<d", float(event["value"])) + b"\x10" + varint(ns // 1000000)
        headers = {"Content-Type": "application/x-protobuf", "Content-Encoding": "snappy",
                   "X-Prometheus-Remote-Write-Version": "0.1.0"}
        return snappy_literal(field(1, labels + field(2, sample))), headers
    else:
        raise RelayError("protocol does not support event kind")
    return encode_json(body), headers

class Ledger:
    """All reserves commit before network I/O, no refund on uncertain outcomes."""
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS usage (bucket TEXT, period TEXT, units INTEGER NOT NULL, PRIMARY KEY(bucket,period))")
            db.execute("CREATE TABLE IF NOT EXISTS series (bucket TEXT, period TEXT, label TEXT, PRIMARY KEY(bucket,period,label))")

    def reserve(self, group, limits, amount, series=None, now=None):
        now = now or dt.datetime.now(dt.timezone.utc)
        day, month = now.strftime("%Y-%m-%d"), now.strftime("%Y-%m")
        measurements = {"day_bytes": (day, amount), "month_bytes": (month, amount),
                        "lifetime_bytes": ("all", amount), "month_events": (month, 1),
                        "day_events": (day, 1)}
        with closing(sqlite3.connect(self.path, timeout=15)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for key, (period, cost) in measurements.items():
                if key not in limits: continue
                bucket = f"{group}:{key}"
                row = db.execute("SELECT units FROM usage WHERE bucket=? AND period=?", (bucket, period)).fetchone()
                if (row[0] if row else 0) + cost > limits[key]:
                    raise RelayError("quota exceeded: " + key)
                db.execute("INSERT INTO usage VALUES(?,?,?) ON CONFLICT(bucket,period) DO UPDATE SET units=units+excluded.units",
                           (bucket, period, cost))
            if series is not None and "month_series" in limits:
                bucket = f"{group}:month_series"
                db.execute("INSERT OR IGNORE INTO series VALUES(?,?,?)", (bucket, month, series))
                n = db.execute("SELECT count(*) FROM series WHERE bucket=? AND period=?", (bucket, month)).fetchone()[0]
                if n > limits["month_series"]: raise RelayError("quota exceeded: month_series")

    def status(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            return [{"bucket": a, "period": b, "units": c} for a,b,c in db.execute("SELECT * FROM usage ORDER BY bucket,period")]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def env(name):
    value = os.environ.get(name, "")
    if not value or "\n" in value or "\r" in value:
        raise RelayError("missing or invalid environment variable: " + name)
    return value

class Relay:
    def __init__(self, config, ledger):
        self.config, self.ledger = config, ledger
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    def send(self, target, event, dry_run=False):
        profile = self.config["targets"].get(target)
        if not profile: raise RelayError("unknown target")
        kind, service, _ = validate(event)
        if kind != profile["kind"]: raise RelayError("wrong signal for target")
        data, headers = build_payload(profile["protocol"], event)
        # Charge conservative uncompressed event + envelope, 2x for relay ingress+egress estimation.
        amount = max(len(data), len(encode_json(event))) * profile.get("byte_multiplier", 2)
        if dry_run: return {"target": target, "estimated_bytes": amount, "payload_bytes": len(data), "sent": False}
        if not profile.get("enabled", False): raise RelayError("target disabled")
        limits = self.config["budgets"].get(profile["budget"])
        keys = {"day_bytes","month_bytes","lifetime_bytes","day_events","month_events","month_series"}
        if not limits or set(limits) - keys or any(type(v) is not int or v <= 0 for v in limits.values()):
            raise RelayError("missing or invalid budget")
        if not any(k in limits for k in ("day_bytes","month_bytes","lifetime_bytes")):
            raise RelayError("byte cap required")
        if kind == "metric" and "month_series" not in limits:
            raise RelayError("metric series cap required")
        if type(profile.get("byte_multiplier", 2)) is not int or profile.get("byte_multiplier", 2) < 1:
            raise RelayError("invalid multiplier")
        url = env(profile["url_env"])
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise RelayError("destination must be HTTPS without embedded credentials")
        if profile.get("suffix"):
            if parsed.query: raise RelayError("base URL cannot contain a query")
            url = url.rstrip("/") + profile["suffix"]
        for header, spec in profile.get("headers", {}).items():
            headers[header] = spec.get("prefix", "") + env(spec["env"])
        if "basic" in profile:
            b = profile["basic"]
            headers["Authorization"] = "Basic " + base64.b64encode(f"{env(b['user_env'])}:{env(b['token_env'])}".encode()).decode()
        series = json.dumps([service,event["name"]]) if kind == "metric" else None
        self.ledger.reserve(profile["budget"], limits, amount, series)
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with self.opener.open(request, timeout=10) as response:
                status = response.status
                result = response.read(65536)
        except urllib.error.HTTPError as exc:
            raise RelayError(f"upstream returned HTTP {exc.code}; reservation retained") from None
        except (OSError, urllib.error.URLError):
            raise RelayError("upstream transport failure; reservation retained") from None
        if not 200 <= status < 300: raise RelayError("upstream unsuccessful")
        if profile["protocol"] in ("hec", "otlp") and result:
            try: reply = json.loads(result)
            except (ValueError, UnicodeError): raise RelayError("unexpected upstream response") from None
            if not isinstance(reply, dict) or (profile["protocol"] == "hec" and reply.get("code") != 0):
                raise RelayError("upstream rejected event")
            partial = reply.get("partialSuccess", {})
            if partial and any(str(v) not in ("0", "") for v in partial.values()):
                raise RelayError("upstream reported partial success")
        if profile["protocol"] == "otlp_proto" and result not in (b"", b"\x0a\x00"):
            raise RelayError("nonempty OTLP protobuf response; inspect upstream for partial success")
        return {"target": target, "status": status, "estimated_bytes": amount, "sent": True}
