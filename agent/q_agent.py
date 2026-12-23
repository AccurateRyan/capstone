#!/usr/bin/env python3
"""Passive Cowrie telemetry and a controlled honeytoken activation receiver."""

import argparse
import hashlib
import json
import os
import posixpath
import re
import secrets
import shlex
import sqlite3
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import policy


SCHEMA = """
CREATE TABLE IF NOT EXISTS token (
    id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL,
    sensor TEXT NOT NULL, path TEXT NOT NULL, issued REAL NOT NULL,
    retired REAL, UNIQUE(sensor, path)
);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY, sensor TEXT NOT NULL, session TEXT NOT NULL,
    at REAL NOT NULL, event TEXT NOT NULL, stage TEXT NOT NULL,
    technique TEXT NOT NULL, detail TEXT NOT NULL, token_id TEXT REFERENCES token(id)
);
CREATE INDEX IF NOT EXISTS session_time ON evidence(sensor, session, at);
CREATE INDEX IF NOT EXISTS token_time ON evidence(token_id, at);
CREATE TABLE IF NOT EXISTS activation (
    id INTEGER PRIMARY KEY, token_id TEXT NOT NULL REFERENCES token(id), at REAL NOT NULL
);
"""

LIFECYCLE = {
    "cowrie.session.connect": "connect",
    "cowrie.login.success": "authenticated",
    "cowrie.session.closed": "closed",
}
STRUCTURED = {
    "cowrie.session.file_download": ("transfer", "T1105", "file_entered_decoy"),
    "cowrie.session.file_download.failed": ("transfer", "T1105", "transfer_failed"),
    "cowrie.session.file_upload": ("transfer", "T1105", "file_entered_decoy"),
    "cowrie.direct-tcpip.request": ("pivot", "", "forward_requested"),
}
COMMANDS = {
    "uname": ("discovery", "T1082"),
    "hostname": ("discovery", "T1082"),
    "ls": ("discovery", "T1083"),
    "find": ("discovery", "T1083"),
    "wget": ("transfer", ""),
    "curl": ("transfer", ""),
    "sudo": ("elevation", "T1548.003"),
    "su": ("elevation", ""),
    "ssh": ("pivot", "T1021.004"),
}
READ_COMMANDS = {"cat", "head", "tail", "less", "more"}
LABEL = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
TOKEN_PREFIX = "CAPSTONE_LAB_"
TOKEN_LENGTH = len(TOKEN_PREFIX) + 43
TOKEN_VALUE = re.compile(TOKEN_PREFIX + r"[A-Za-z0-9_-]{43}\Z")
EVENT_ID = "capstone.honeytoken.activation"


@contextmanager
def database(path):
    conn = sqlite3.connect(path, timeout=10)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript(SCHEMA)
        with conn:
            yield conn
    finally:
        conn.close()


def now():
    return datetime.now(timezone.utc).timestamp()


def timestamp(value):
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError("Expected a timezone-aware timestamp")
    return parsed.timestamp()


def iso(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="microseconds")


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def issue(conn, sensor, path, output):
    if not re.fullmatch(r"/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+", path):
        raise ValueError("Use a simple absolute Cowrie emulated file path")
    if path != posixpath.normpath(path):
        raise ValueError("Use a canonical Cowrie emulated path")
    token_id = secrets.token_hex(8)
    secret = TOKEN_PREFIX + secrets.token_urlsafe(32)
    issued = now()
    created = False
    try:
        conn.execute("INSERT INTO token VALUES (?, ?, ?, ?, ?, NULL)",
                     (token_id, digest(secret), sensor, path, issued))
        # Owner-only on POSIX. On Windows, use a private output directory.
        with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                       "w", encoding="utf-8") as stream:
            created = True
            stream.write(f"# Synthetic lab decoy configuration\nBACKUP_ACCESS_TOKEN={secret}\n")
        conn.commit()
    except Exception:
        conn.rollback()
        if created:
            Path(output).unlink()
        raise
    return {"token_id": token_id, "sensor": sensor, "decoy_path": path,
            "issued_at": iso(issued), "artifact": str(output)}


def command_evidence(event, active_paths):
    command = event.get("input")
    if not isinstance(command, str) or len(command) > 8192:
        return [("other", "", "command_input", None)]
    # Keep absolute paths intact and skip shell operators rather than executing them.
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = "#"
        words = list(lexer)
    except ValueError:
        words = []
    if not words or any(word and set(word) <= set("();<>|&") for word in words):
        return [("other", "", "unsupported_shell_input", None)]
    program = posixpath.basename(words[0])
    if program in READ_COMMANDS:
        references = {path for path in words[1:] if path in active_paths}
        if references:
            return [("decoy_reference", "", "read_command_reference", active_paths[path])
                    for path in sorted(references)]
    stage, technique = COMMANDS.get(program, ("other", ""))
    return [(stage, technique, "command_input", None)]


def ingest(conn, log, sensor):
    inserted = ignored = invalid = 0
    tokens = conn.execute("SELECT * FROM token WHERE sensor = ?", (sensor,)).fetchall()
    with Path(log).open(encoding="utf-8-sig", errors="replace") as stream:
        for line in stream:
            try:
                event = json.loads(line)
                event_id = event["eventid"]
                if event_id not in LIFECYCLE and event_id not in STRUCTURED and event_id != "cowrie.command.input":
                    ignored += 1
                    continue
                at = timestamp(event["timestamp"])
                session = event["session"]
                if not isinstance(session, str) or not LABEL.fullmatch(session):
                    raise ValueError("Invalid session label")
            except (KeyError, TypeError, ValueError, OverflowError):
                invalid += 1
                continue
            if event_id in LIFECYCLE:
                observations = [(LIFECYCLE[event_id], "", "lifecycle", None)]
            elif event_id in STRUCTURED:
                observations = [(*STRUCTURED[event_id], None)]
            else:
                paths = {token["path"]: token["id"] for token in tokens
                         if token["issued"] <= at and (token["retired"] is None or at < token["retired"])}
                observations = command_evidence(event, paths)
            for stage, technique, detail, token_id in observations:
                # Canonical event identity is stable across copies and overlapping log files.
                key = digest(json.dumps([sensor, event, token_id], sort_keys=True, ensure_ascii=True))
                cursor = conn.execute(
                    "INSERT OR IGNORE INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (key, sensor, session, at, event_id, stage, technique, detail, token_id),
                )
                inserted += cursor.rowcount
    return {"inserted": inserted, "ignored": ignored, "invalid": invalid}


def activate(conn, value):
    if not TOKEN_VALUE.fullmatch(value):
        return False
    conn.execute("""
        INSERT INTO activation(token_id, at)
        SELECT id, ? FROM token WHERE digest = ? AND retired IS NULL
    """, (now(), digest(value)))
    return True


def serve(db_path, port):
    with database(db_path):
        pass

    class Receiver(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_POST(self):
            self.connection.settimeout(3)
            length = self.headers.get("Content-Length", "")
            if self.path != "/activate" or not length.isascii() or not length.isdecimal() or len(length) > 3:
                self.send_error(400)
                return
            size = int(length)
            if size != TOKEN_LENGTH:
                self.send_error(400)
                return
            try:
                value = self.rfile.read(size).decode("ascii")
            except (UnicodeError, TimeoutError):
                self.send_error(400)
                return
            with database(db_path) as conn:
                valid_shape = activate(conn, value)
            self.send_response(204 if valid_shape else 400)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

    with HTTPServer(("127.0.0.1", port), Receiver) as server:
        print(f"Listening on http://127.0.0.1:{server.server_port}/activate", flush=True)
        server.serve_forever()


def timeline(conn, sensor, session, table, through=None, since=None):
    params = [sensor, session]
    sql = "SELECT * FROM evidence WHERE sensor = ? AND session = ?"
    if through is not None:
        sql += " AND at <= ?"
        params.append(through)
    if since is not None:
        sql += " AND at >= ?"
        params.append(since)
    sql += " ORDER BY at, rowid"
    budget = policy.BUDGET
    for evidence in conn.execute(sql, params):
        item = {"evidence_id": evidence["id"], "timestamp": iso(evidence["at"]),
                "event": evidence["event"], "stage": evidence["stage"],
                "observation": evidence["detail"]}
        if evidence["token_id"]:
            item["token_id"] = evidence["token_id"]
        if evidence["technique"]:
            item["technique_hint"] = evidence["technique"]
        if table is not None and evidence["stage"] in policy.STAGES:
            action = policy.choose(table, evidence["stage"], budget)
            budget -= action
            item.update(review_recommendation=policy.ACTIONS[action], review_budget_remaining=budget)
        yield item


def reports(conn, window, table, after):
    activations = conn.execute("""
        SELECT a.id AS activation_id, a.at, t.id AS token_id, t.sensor, t.path,
               EXISTS (SELECT 1 FROM activation older WHERE older.token_id = t.id
                       AND older.id < a.id) AS repeated
        FROM activation a JOIN token t ON a.token_id = t.id
        WHERE a.id > ? ORDER BY a.id
    """, (after,))
    for hit in activations:
        candidates = conn.execute("""
            SELECT e.session, MIN(e.at) AS first_reference
            FROM evidence e
            WHERE e.token_id = ? AND e.at BETWEEN ? AND ?
              AND EXISTS (
                SELECT 1 FROM evidence login
                WHERE login.sensor = e.sensor AND login.session = e.session
                  AND login.stage = 'authenticated' AND login.at <= e.at
              )
              AND NOT EXISTS (
                SELECT 1 FROM evidence closed
                WHERE closed.sensor = e.sensor AND closed.session = e.session
                  AND closed.stage = 'closed' AND closed.at < e.at
              )
            GROUP BY e.session ORDER BY e.session
        """, (hit["token_id"], hit["at"] - window, hit["at"])).fetchall()
        status = {0: "unmatched", 1: "linked"}.get(len(candidates), "ambiguous")
        item = {
            "event_id": EVENT_ID, "activation_id": hit["activation_id"],
            "activated_at": iso(hit["at"]), "token_id": hit["token_id"],
            "sensor": hit["sensor"], "decoy_path": hit["path"],
            "source": "controlled_lab_receiver", "repeated": bool(hit["repeated"]),
            "correlation": status, "candidate_count": len(candidates),
            "correlation_window_seconds": window,
        }
        if status == "linked":
            candidate = candidates[0]
            reference = conn.execute("""
                SELECT id FROM evidence WHERE token_id = ? AND session = ? AND at = ?
                ORDER BY rowid LIMIT 1
            """, (hit["token_id"], candidate["session"], candidate["first_reference"])).fetchone()
            item.update(session=candidate["session"],
                        reference_evidence_id=reference["id"],
                        reference_at=iso(candidate["first_reference"]),
                        reference_to_activation_seconds=round(hit["at"] - candidate["first_reference"], 6))
            if table is not None:
                decisions = [event for event in timeline(conn, hit["sensor"], candidate["session"],
                                                        table, candidate["first_reference"])
                             if event["evidence_id"] == reference["id"]]
                if decisions:
                    item["reference_review_recommendation"] = decisions[0]["review_recommendation"]
        yield item


def replay_corpus(conn, sensor):
    rows = conn.execute("""
        WITH logins AS (
            SELECT session, MIN(at) AS login_at
            FROM evidence WHERE sensor = ? AND stage = 'authenticated' GROUP BY session
        ), closes AS (
            SELECT session, MIN(at) AS closed_at
            FROM evidence WHERE sensor = ? AND stage = 'closed' GROUP BY session
        )
        SELECT e.session, e.stage
        FROM evidence e JOIN logins l ON l.session = e.session
        LEFT JOIN closes c ON c.session = e.session
        WHERE e.sensor = ? AND e.stage NOT IN ('connect', 'authenticated', 'closed')
          AND e.at >= l.login_at AND (c.closed_at IS NULL OR e.at <= c.closed_at)
        ORDER BY l.login_at, e.session, e.at, e.rowid
    """, (sensor, sensor, sensor))
    sessions = {}
    for row in rows:
        stages = sessions.setdefault(row["session"], [])
        if len(stages) < 32:
            stages.append(row["stage"])
    eligible = [(session, stages) for session, stages in sessions.items() if len(stages) >= 2]
    if len(eligible) < 5:
        raise ValueError("Replay requires at least five authenticated sessions with two activity events each")
    split = len(eligible) * 4 // 5
    corpus = {"sensor": sensor, "training_sessions": split, "holdout_sessions": len(eligible) - split,
              "sha256": digest(json.dumps(eligible, separators=(",", ":")))}
    return [stages for _, stages in eligible[:split]], [stages for _, stages in eligible[split:]], corpus


def label(value):
    if not LABEL.fullmatch(value):
        raise argparse.ArgumentTypeError("Use 1–128 letters, digits or ._:-")
    return value


def positive(value):
    result = int(value)
    if result <= 0:
        raise argparse.ArgumentTypeError("Expected a positive integer")
    return result


def emit(record):
    print(json.dumps(record, allow_nan=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="capstone.sqlite3")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("issue")
    create.add_argument("--sensor", required=True, type=label)
    create.add_argument("--path", required=True)
    create.add_argument("--output", required=True, type=Path)
    retire = commands.add_parser("retire")
    retire.add_argument("token_id", type=label)
    load = commands.add_parser("ingest")
    load.add_argument("log", type=Path)
    load.add_argument("--sensor", required=True, type=label)
    receive = commands.add_parser("serve")
    receive.add_argument("--port", default=8765, type=int, metavar="PORT")
    report = commands.add_parser("report")
    report.add_argument("--window", default=3600, type=positive, metavar="SECONDS")
    report.add_argument("--after", default=0, type=int, metavar="ACTIVATION_ID")
    report.add_argument("--policy", type=Path)
    trace = commands.add_parser("timeline")
    trace.add_argument("--sensor", required=True, type=label)
    trace.add_argument("--session", required=True, type=label)
    trace.add_argument("--policy", type=Path)
    sessions = commands.add_parser("sessions")
    sessions.add_argument("--sensor", required=True, type=label)
    sessions.add_argument("--limit", type=positive, default=10)
    for name, default_count, default_seed in (("train", 20000, 42), ("evaluate", 2000, 314)):
        experiment = commands.add_parser(name)
        experiment.add_argument("--policy", required=True, type=Path)
        experiment.add_argument("--episodes", type=positive, default=default_count)
        experiment.add_argument("--seed", type=int, default=default_seed)
        experiment.add_argument("--from-sensor", type=label)
    args = parser.parse_args()

    if args.command in {"train", "evaluate"}:
        training, holdout, corpus = (), None, None
        if args.from_sensor:
            with database(args.db) as conn:
                training, holdout, corpus = replay_corpus(conn, args.from_sensor)
        if args.command == "train":
            policy.train(args.episodes, args.seed, args.policy, training, corpus)
            emit({"policy": str(args.policy), "episodes": args.episodes, "seed": args.seed, "corpus": corpus})
        else:
            results = policy.evaluate(policy.read_policy(args.policy, corpus), args.episodes, args.seed, holdout)
            emit({**results, "corpus": corpus})
    elif args.command == "serve":
        if not 0 <= args.port <= 65535:
            parser.error("Port must be between 0 and 65535")
        serve(args.db, args.port)
    else:
        with database(args.db) as conn:
            if args.command == "issue":
                emit(issue(conn, args.sensor, args.path, args.output))
            elif args.command == "retire":
                result = conn.execute("UPDATE token SET retired = ? WHERE id = ? AND retired IS NULL",
                                      (now(), args.token_id))
                emit({"token_id": args.token_id, "retired": bool(result.rowcount)})
            elif args.command == "ingest":
                emit(ingest(conn, args.log, args.sensor))
            elif args.command == "sessions":
                for row in conn.execute("""
                    SELECT session, COUNT(*) AS evidence_count
                    FROM evidence WHERE sensor = ? GROUP BY session
                    HAVING SUM(stage = 'authenticated') > 0
                    ORDER BY evidence_count DESC, session LIMIT ?
                """, (args.sensor, args.limit)):
                    emit(dict(row))
            else:
                table = policy.read_policy(args.policy) if args.policy else None
                conn.execute("BEGIN")
                records = (reports(conn, args.window, table, args.after) if args.command == "report"
                           else timeline(conn, args.sensor, args.session, table))
                for record in records:
                    emit(record)


if __name__ == "__main__":
    try:
        main()
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, IndexError) as exc:
        sys.exit(f"Capstone: {exc}")
    except KeyboardInterrupt:
        sys.exit(0)
