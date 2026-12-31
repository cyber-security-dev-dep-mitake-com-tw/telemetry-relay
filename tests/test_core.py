import concurrent.futures
import datetime as dt
import json
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from relay.core import Ledger, Relay, RelayError, build_payload

class TestRelay(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.ledger = Ledger(os.path.join(self.temp.name, "usage.db"))
        self.config = {"targets":{"hec":{"enabled":True,"kind":"log","protocol":"hec","budget":"b","url_env":"TEST_URL","headers":{"Authorization":{"prefix":"Splunk ","env":"TEST_KEY"}}}}, "budgets":{"b":{"month_bytes":50000,"day_events":2}}}
        self.event = {"message":"test","service":"demo"}
    def test_hec(self):
        data,_ = build_payload("hec",self.event,123000000000)
        self.assertEqual(json.loads(data)["event"]["message"],"test")
        self.assertEqual(json.loads(data)["time"],123)
    def test_loki(self):
        data,_ = build_payload("loki",self.event,123)
        self.assertEqual(json.loads(data)["streams"][0]["values"][0][0],"123")
    def test_otlp_json(self):
        data,_ = build_payload("otlp",self.event,123)
        self.assertEqual(json.loads(data)["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["body"]["stringValue"],"test")
    def test_otlp_proto(self):
        data,headers = build_payload("otlp_proto",self.event,123)
        self.assertEqual(headers["Content-Type"],"application/x-protobuf")
        self.assertIn(b"test",data)
        self.assertIn(b"service.name",data)
    def test_remote_write(self):
        data,headers = build_payload("prometheus",{"kind":"metric","name":"latency","value":2,"service":"demo"},123000000000)
        self.assertEqual(headers["Content-Encoding"],"snappy")
        self.assertIn(b"__name__",data)
        self.assertIn(b"latency",data)
    def test_loki_proto(self):
        data,headers=build_payload("loki_proto",self.event,123)
        self.assertEqual(headers["Content-Encoding"],"snappy")
        self.assertIn(b'{service="demo"}',data)
    def test_invalid(self):
        with self.assertRaises(RelayError): build_payload("hec",{"message":"x","attributes":{"api_key":"oops"}})
    def test_quota_atomic_concurrent(self):
        def attempt(_):
            try: self.ledger.reserve("b",{"month_bytes":100},10); return True
            except RelayError: return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            self.assertEqual(sum(pool.map(attempt,range(40))),10)
        self.assertEqual(self.ledger.status()[0]["units"],100)
    def test_series_transaction_rolls_back(self):
        limits={"month_bytes":1000,"month_series":1}
        self.ledger.reserve("b",limits,10,"series-a")
        self.ledger.reserve("b",limits,10,"series-a")
        with self.assertRaises(RelayError):self.ledger.reserve("b",limits,10,"series-b")
        self.assertEqual(self.ledger.status()[0]["units"],20)
    def test_rollover_and_lifetime(self):
        lim={"day_bytes":10,"month_bytes":20,"lifetime_bytes":20}
        for day in (1,2):
            self.ledger.reserve("b",lim,10,now=dt.datetime(2026,12,day,tzinfo=dt.timezone.utc))
        with self.assertRaises(RelayError):
            self.ledger.reserve("b",lim,1,now=dt.datetime(2027,1,1,tzinfo=dt.timezone.utc))
    def test_restart_persists(self):
        self.ledger.reserve("b",{"month_bytes":10},10)
        other=Ledger(self.ledger.path)
        with self.assertRaises(RelayError):other.reserve("b",{"month_bytes":10},1)
    def test_dry_and_disabled(self):
        self.config["targets"]["hec"]["enabled"]=False
        relay=Relay(self.config,self.ledger)
        self.assertFalse(relay.send("hec",self.event,True)["sent"])
        with self.assertRaises(RelayError): relay.send("hec",self.event)
        self.assertEqual(self.ledger.status(),[])
    def test_mock_transport_charge(self):
        relay=Relay(self.config,self.ledger)
        with patch.dict(os.environ,{"TEST_URL":"https://example.invalid/hec","TEST_KEY":"test"}):
            with patch.object(relay.opener,"open") as send:
                resp=send.return_value.__enter__.return_value
                resp.status=200
                resp.read.return_value=b'{"code":0}'
                self.assertTrue(relay.send("hec",self.event)["sent"])
                req=send.call_args.args[0]
                self.assertEqual(req.get_header("Authorization"),"Splunk test")
                self.assertTrue(relay.send("hec",self.event)["sent"])
                with self.assertRaises(RelayError):relay.send("hec",self.event)
                self.assertEqual(send.call_count,2)
    def test_failure_keeps_reservation(self):
        relay=Relay(self.config,self.ledger)
        with patch.dict(os.environ,{"TEST_URL":"https://example.invalid/hec","TEST_KEY":"test"}):
            with patch.object(relay.opener,"open",side_effect=OSError):
                with self.assertRaises(RelayError): relay.send("hec",self.event)
        self.assertTrue(self.ledger.status())
    def test_ledger_closes_connections_on_success_and_rollback(self):
        # sqlite3.Connection context manager commits/rolls back but does not close.
        # Check explicit closure without relying on garbage collection or OS unlink behavior.
        path = os.path.join(self.temp.name, "closure.db")
        connections = []
        real_connect = sqlite3.connect
        def capture(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            connections.append(conn)
            return conn
        with patch("relay.core.sqlite3.connect", side_effect=capture):
            ledger = Ledger(path)
            ledger.reserve("group", {"month_bytes": 10}, 10)
            with self.assertRaises(RelayError):
                ledger.reserve("group", {"month_bytes": 10}, 1)
            self.assertEqual(ledger.status()[0]["units"], 10)
        self.assertEqual(len(connections), 4)
        for conn in connections:
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")
        # Windows refuses unlink if any connection is still open.
        os.unlink(path)

    def test_profiles_dry_run(self):
        with open("config/policy.json") as f: cfg=json.load(f)
        relay=Relay(cfg,self.ledger)
        events={"log":self.event,"metric":{"kind":"metric","name":"metric","value":1},"trace":{"kind":"trace","name":"trace","duration_ms":1}}
        for name,profile in cfg["targets"].items():
            self.assertFalse(profile["enabled"],name)
            self.assertFalse(relay.send(name,events[profile["kind"]],True)["sent"],name)

if __name__=="__main__":unittest.main()
