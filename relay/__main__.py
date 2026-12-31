import argparse
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .core import Ledger, Relay, RelayError, MAX_BODY, env, encode_json

def serve(relay, host, port):
    token = env("RELAY_API_TOKEN")
    if len(token) < 32:
        raise RelayError("RELAY_API_TOKEN must be at least 32 characters")
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def response(self, code, obj):
            data = encode_json(obj)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def do_POST(self):
            if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), ("Bearer " + token).encode()):
                return self.response(401, {"error":"unauthorized"})
            if not self.path.startswith("/v1/send/") or self.path.count("/") != 3:
                return self.response(404, {"error":"not found"})
            try:
                n = int(self.headers.get("Content-Length", "-1"))
                if not 0 < n <= MAX_BODY: return self.response(413, {"error":"invalid body length"})
                event = json.loads(self.rfile.read(n))
                result = relay.send(self.path.split("/")[-1], event)
                return self.response(200, result)
            except RelayError as exc:
                return self.response(429 if "quota exceeded" in str(exc) else 400, {"error":str(exc)})
            except (ValueError, TypeError, OverflowError):
                return self.response(400, {"error":"invalid request"})
            except Exception:
                return self.response(503, {"error":"relay unavailable"})
        def do_GET(self):
            if self.path == "/healthz": return self.response(200, {"status":"up"})
            return self.response(404, {"error":"not found"})
        def setup(self):
            super().setup()
            self.connection.settimeout(15)
    ThreadingHTTPServer((host, port), Handler).serve_forever()

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--config", default=os.getenv("RELAY_CONFIG", "config/policy.json"))
    p.add_argument("--ledger", default=os.getenv("RELAY_LEDGER", "usage.sqlite3"))
    sub = p.add_subparsers(dest="command", required=True)
    send = sub.add_parser("send")
    send.add_argument("target")
    send.add_argument("--event", required=True, help="normalized JSON object")
    send.add_argument("--dry-run", action="store_true")
    sub.add_parser("usage")
    server = sub.add_parser("serve")
    server.add_argument("--host", default="127.0.0.1")
    server.add_argument("--port", type=int, default=8080)
    args = p.parse_args()
    try:
        with open(args.config, encoding="utf-8") as f: config = json.load(f)
        ledger = Ledger(args.ledger)
        relay = Relay(config, ledger)
        if args.command == "send":
            if len(args.event.encode()) > MAX_BODY: raise RelayError("event too large")
            print(json.dumps(relay.send(args.target, json.loads(args.event), args.dry_run)))
        elif args.command == "usage": print(json.dumps(ledger.status(), indent=2))
        else: serve(relay, args.host, args.port)
    except (RelayError, OSError, ValueError, KeyError, TypeError, OverflowError) as exc:
        print(str(exc) if isinstance(exc, RelayError) else "invalid configuration or input", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
