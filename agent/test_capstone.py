import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import policy
import q_agent as tracker


class CapstoneTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "test.sqlite3"
        self.log = self.root / "cowrie.json"
        self.artifact = self.root / "backup.env"
        self.path = "/srv/backup.env"
        with tracker.database(self.db) as conn, patch.object(tracker, "now", return_value=10):
            self.token = tracker.issue(conn, "lab", self.path, self.artifact)["token_id"]
        self.secret = self.artifact.read_text(encoding="utf-8").split("BACKUP_ACCESS_TOKEN=")[1].strip()

    def event(self, event, at, session="s1", **data):
        return {"eventid": "cowrie." + event, "timestamp": tracker.iso(at),
                "session": session, **data}

    def replay(self, events, sensor="lab"):
        self.log.write_text("".join(json.dumps(event) + "\n" for event in events),
                            encoding="utf-8")
        with tracker.database(self.db) as conn:
            return tracker.ingest(conn, self.log, sensor)

    def hit(self, at):
        with tracker.database(self.db) as conn, patch.object(tracker, "now", return_value=at):
            self.assertTrue(tracker.activate(conn, self.secret))

    def reports(self, window=60):
        with tracker.database(self.db) as conn:
            return list(tracker.reports(conn, window, policy.zero_table(), 0))

    def test_replay_link_and_repeat(self):
        events = [
            self.event("login.success", 11, password="should-not-persist"),
            self.event("command.input", 12, input="uname -a"),
            self.event("command.input", 13, input=f"cat '{self.path}'"),
            self.event("direct-tcpip.request", 14),
            self.event("session.closed", 15),
            self.event("command.input", 16, input=f"cat {self.path}", session="unauthed"),
        ]
        self.assertEqual(self.replay(events)["inserted"], 6)
        self.assertEqual(self.replay(events)["inserted"], 0)
        self.hit(12)
        self.hit(18)
        self.hit(20)
        before, linked, repeat = self.reports()
        self.assertEqual(before["correlation"], "unmatched")
        self.assertEqual(linked["correlation"], "linked")
        self.assertEqual(linked["session"], "s1")
        self.assertEqual(linked["reference_to_activation_seconds"], 5)
        self.assertEqual(linked["reference_review_recommendation"], "record")
        self.assertTrue(repeat["repeated"])
        self.assertEqual(self.reports(window=2)[1]["correlation"], "unmatched")
        with tracker.database(self.db) as conn:
            output = list(tracker.timeline(conn, "lab", "s1", None))
        self.assertEqual(output[1]["technique_hint"], "T1082")
        self.assertEqual(output[2]["evidence_id"], linked["reference_evidence_id"])
        self.assertNotIn("should-not-persist", self.db.read_bytes().decode("latin-1"))
        self.assertNotIn(self.secret, self.db.read_bytes().decode("latin-1"))

    def test_ambiguous_sessions_and_sensor_scope(self):
        events = []
        for session in ("s1", "s2"):
            events.extend([
                self.event("login.success", 10, session=session),
                self.event("command.input", 11, session=session, input=f"/bin/cat {self.path}"),
            ])
        self.replay(events, sensor="wrong")
        self.hit(12)
        self.assertEqual(self.reports()[0]["correlation"], "unmatched")
        self.replay(events)
        hit = self.reports()[0]
        self.assertEqual(hit["candidate_count"], 2)
        self.assertEqual(hit["correlation"], "ambiguous")
        self.assertNotIn("reference_to_activation_seconds", hit)

    def test_retirement_and_input_boundaries(self):
        self.replay([
            self.event("login.success", 9),
            self.event("command.input", 9, input=f"cat {self.path}"),
            self.event("command.input", 11, input=f"echo cat {self.path}"),
            self.event("command.input", 12, input=f"cat {self.path}.old"),
            self.event("command.input", 13, input=f"echo x; cat {self.path}"),
            self.event("session.closed", 14),
            self.event("command.input", 15, input=f"cat {self.path}"),
        ])
        self.hit(16)
        with tracker.database(self.db) as conn:
            conn.execute("UPDATE token SET retired = 17")
        self.hit(18)
        self.assertEqual(len(self.reports()), 1)
        self.assertEqual(self.reports()[0]["correlation"], "unmatched")
        self.log.write_text("invalid\n{}\n", encoding="utf-8")
        with tracker.database(self.db) as conn:
            self.assertEqual(tracker.ingest(conn, self.log, "lab")["invalid"], 2)
            with self.assertRaises(sqlite3.IntegrityError):
                tracker.issue(conn, "lab", self.path, self.root / "duplicate.env")

    def test_http_activation(self):
        at = tracker.now()
        self.replay([
            self.event("login.success", at - 2),
            self.event("command.input", at - 1, input=f"cat {self.path}"),
        ])
        script = Path(tracker.__file__).resolve()
        with subprocess.Popen(
            [sys.executable, str(script), "--db", str(self.db), "serve", "--port", "0"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as server:
            try:
                url = server.stdout.readline().strip().removeprefix("Listening on ")
                self.assertTrue(url.startswith("http://127.0.0.1:"), url)
                with self.assertRaises(HTTPError) as error:
                    urlopen(url, timeout=3)
                self.assertEqual(error.exception.code, 501)
                error.exception.close()
                for secret in ("CAPSTONE_LAB_" + "X" * 43, self.secret):
                    with urlopen(Request(url, data=secret.encode("ascii")), timeout=3) as response:
                        self.assertEqual(response.status, 204)
                with self.assertRaises(HTTPError) as error:
                    urlopen(Request(url, data=b"invalid"), timeout=3)
                self.assertEqual(error.exception.code, 400)
                error.exception.close()
            finally:
                server.terminate()
                server.wait(timeout=5)
        hits = self.reports()
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["correlation"], "linked")

    def test_seeded_training_and_holdout(self):
        model = self.root / "policy.json"
        policy.train(20000, 42, model)
        table = policy.read_policy(model)
        self.assertEqual(len(table), len(policy.STATES))
        results = policy.evaluate(table, 2000, 314)["policies"]
        self.assertGreater(results["offline_trained"]["mean_return"], results["cold_untrained"]["mean_return"])
        self.assertLessEqual(results["offline_trained"]["mean_review_units"], policy.BUDGET)
        self.assertEqual(results, policy.evaluate(table, 2000, 314)["policies"])

    def test_cowrie_replay_split_and_snapshot_check(self):
        events = []
        for i in reversed(range(5)):
            events.extend([
                self.event("login.success", 20 + i * 3, session=f"s{i}"),
                self.event("command.input", 21 + i * 3, session=f"s{i}", input="uname"),
                self.event("command.input", 22 + i * 3, session=f"s{i}",
                           input="ssh lab-peer" if i == 4 else "ls"),
            ])
        self.replay(events)
        with tracker.database(self.db) as conn:
            training, holdout, corpus = tracker.replay_corpus(conn, "lab")
        self.assertEqual(training, [["discovery", "discovery"]] * 4)
        self.assertEqual(holdout, [["discovery", "pivot"]])
        model = self.root / "replay.json"
        policy.train(20, 42, model, training, corpus)
        self.assertEqual(policy.evaluate(policy.read_policy(model, corpus), 10, 314, holdout)["episodes"], 1)
        with self.assertRaises(ValueError):
            policy.read_policy(model, {**corpus, "sha256": "changed"})


if __name__ == "__main__":
    unittest.main()
