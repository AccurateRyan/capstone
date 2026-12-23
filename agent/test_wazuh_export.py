import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import q_agent as tracker


class WazuhExportTests(unittest.TestCase):
    def test_export_filters_sessions_and_correlates_hosted_alerts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            database = root / "live.sqlite3"
            log = root / "cowrie.json"
            with tracker.database(database) as conn, patch.object(tracker, "now", return_value=10):
                token = tracker.issue(conn, "sg", "/etc/issue.net", root / "decoy.env")["token_id"]
                events = [
                    {"session": session, "timestamp": tracker.iso(at), "eventid": event,
                     "input": command, "password": "raw-password", "src_ip": "192.0.2.1"}
                    for session, at, event, command in (
                        ("s1", 13, "cowrie.login.success", ""),
                        ("s1", 14, "cowrie.command.input", "cat /etc/issue.net"),
                        ("s1", 16, "cowrie.session.closed", ""),
                        ("test", 13, "cowrie.login.success", ""),
                        ("test", 15, "cowrie.command.input", "cat /etc/issue.net"),
                        ("s2", 19, "cowrie.login.success", ""),
                        ("s2", 20, "cowrie.command.input", "cat /etc/issue.net"),
                    )
                ]
                log.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
                tracker.ingest(conn, log, "sg")
            excluded = root / "controlled.csv"
            excluded.write_text("sensor,session_id,label\nsg,test,controlled_test\n", encoding="utf-8")
            hosted = root / "hosted.csv"
            hosted.write_text(
                "alert_id,token_id,activated_at,placement_started_at\n"
                f"linked,{token},{tracker.iso(18)},{tracker.iso(12)}\n"
                f"ambiguous,{token},{tracker.iso(22)},{tracker.iso(12)}\n"
                f"unmatched,{token},{tracker.iso(22)},{tracker.iso(21)}\n",
                encoding="utf-8",
            )
            output = root / "batch.jsonl"
            args = [
                sys.executable, str(Path(__file__).with_name("wazuh_export.py")),
                "--db", str(database), "--sensor", "sg", "--since", tracker.iso(13),
                "--until", tracker.iso(23), "--output", str(output),
                "--controlled-sessions", str(excluded), "--hosted-alerts", str(hosted),
            ]
            result = subprocess.run(args, text=True, capture_output=True, check=True)
            self.assertEqual(json.loads(result.stdout), {"cowrie_evidence": 5, "hosted_alerts": 3})
            payload = output.read_text(encoding="utf-8")
            records = [json.loads(line) for line in payload.splitlines()]
            linked, ambiguous, unmatched = records[-3:]
            self.assertEqual(linked["correlation"], "linked")
            self.assertEqual(linked["reference_to_activation_seconds"], 4)
            self.assertEqual(ambiguous["correlation"], "ambiguous")
            self.assertEqual(ambiguous["candidate_count"], 2)
            self.assertEqual(unmatched["correlation"], "unmatched")
            self.assertNotIn("raw-password", payload)
            self.assertNotIn("192.0.2.1", payload)
            self.assertNotIn('"session": "test"', payload)
            with closing(sqlite3.connect(database)) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM activation").fetchone()[0], 0)
            repeated = subprocess.run(args, text=True, capture_output=True)
            self.assertNotEqual(repeated.returncode, 0)
            self.assertEqual(output.read_text(encoding="utf-8"), payload)


if __name__ == "__main__":
    unittest.main()
