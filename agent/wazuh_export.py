"""Export Cowrie evidence and reviewed hosted alerts to a Wazuh JSONL batch."""

import argparse
import csv
import ipaddress
import json
import re
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import policy
import q_agent as tracker


DECOY_TOKEN = re.compile(r"\bCAPSTONE_LAB_[A-Za-z0-9_-]+")
HOSTED_URL = re.compile(r"""https?://(?:[^/\s]+\.)?(?:canarytokens\.(?:org|com)|o3n\.io)[^\s"'<>]*""", re.IGNORECASE)
SECRET_ASSIGNMENT = re.compile(
    r"""\b((?:[A-Za-z0-9_]+_)?(?:PASS(?:WORD|WD)?|SECRET|TOKEN|API_KEY)\s*=\s*)"""
    r"""(?:"[^"]*"|'[^']*'|[^\s;|&]+)""", re.IGNORECASE
)


def controlled_sessions(path, sensor):
    if path is None:
        return set()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = csv.DictReader(stream)
        if not {"sensor", "session_id", "label"}.issubset(rows.fieldnames or []):
            raise ValueError("Controlled-session CSV needs sensor, session_id and label")
        return {row["session_id"] for row in rows
                if row["sensor"] == sensor and row["label"] == "controlled_test"}


def cowrie_records(paths, kind, since, until, excluded, excluded_sources):
    for path in paths:
        with path.open(encoding="utf-8-sig", errors="replace") as stream:
            for line in stream:
                try:
                    event = json.loads(line)
                    if event["eventid"] != kind or not isinstance(event["src_ip"], str):
                        continue
                    at = tracker.timestamp(event["timestamp"])
                    source = ipaddress.ip_address(event["src_ip"])
                    session = event["session"]
                    if not isinstance(session, str) or not tracker.LABEL.fullmatch(session):
                        continue
                except (KeyError, ValueError, TypeError, OverflowError):
                    # Live snapshots can finish in the middle of a line.
                    continue
                if (not since <= at < until or session in excluded
                        or source.is_loopback or source in excluded_sources):
                    continue
                yield event, session, at, source


def failed_login_records(paths, sensor, since, until, excluded, excluded_sources):
    seen = set()
    for event, session, at, source in cowrie_records(
        paths, "cowrie.login.failed", since, until, excluded, excluded_sources
    ):
        username = event.get("username", "")
        if not isinstance(username, str):
            username = ""
        name = "".join(char if char.isprintable() else "?" for char in username[:128])
        observed_at = tracker.iso(at)
        key = tracker.digest(json.dumps([sensor, session, observed_at, str(source), username]))
        if key in seen:
            continue
        seen.add(key)
        item = {
            "event_id": "capstone.cowrie.login_failed",
            "event": "cowrie.login.failed",
            "sensor": sensor,
            "stage": "authentication_failed",
            "session": session,
            "observed_at": observed_at,
            "source_ip": str(source),
            "attempted_username": name,
            "evidence_id": key,
        }
        port = event.get("dst_port")
        if type(port) is int and 0 < port <= 65535:
            item["destination_port"] = port
        yield item


def command_records(conn, paths, sensor, since, until, excluded, excluded_sources):
    authenticated = dict(conn.execute("""
        SELECT session, MIN(at) FROM evidence
        WHERE sensor = ? AND stage = 'authenticated' AND at < ? GROUP BY session
    """, (sensor, until)).fetchall())
    closed = dict(conn.execute("""
        SELECT session, MIN(at) FROM evidence
        WHERE sensor = ? AND stage = 'closed' GROUP BY session
    """, (sensor,)).fetchall())
    seen = set()
    for event, session, at, source in cowrie_records(
        paths, "cowrie.command.input", since, until, excluded, excluded_sources
    ):
        if (session not in authenticated or at < authenticated[session]
                or at > closed.get(session, float("inf")) or event.get("realm")):
            continue
        raw = event.get("input")
        if not isinstance(raw, str) or not raw.strip():
            continue
        key = tracker.digest(json.dumps([sensor, event], sort_keys=True, ensure_ascii=True))
        if key in seen:
            continue
        seen.add(key)
        text = SECRET_ASSIGNMENT.sub(r"\1[redacted]", raw)
        text = DECOY_TOKEN.sub("[redacted token]", text)
        text = HOSTED_URL.sub("[redacted canary URL]", text)
        text = "".join(char if char.isprintable() else " " for char in text)
        yield {
            "event_id": "capstone.cowrie.command",
            "event": "cowrie.command.input",
            "sensor": sensor,
            "stage": "shell_command",
            "session": session,
            "observed_at": tracker.iso(at),
            "source_ip": str(source),
            "command_input": text[:512],
            "command_truncated": len(text) > 512,
            "evidence_id": key,
        }


def evidence_records(conn, sensor, since, until, excluded, table):
    sessions = conn.execute("""
        SELECT session, MIN(at) AS login_at
        FROM evidence WHERE sensor = ? AND stage = 'authenticated' AND at < ?
        GROUP BY session ORDER BY login_at, session
    """, (sensor, until))
    for session, login_at in sessions:
        if session in excluded:
            continue
        closed_at = conn.execute("""
            SELECT MIN(at) FROM evidence
            WHERE sensor = ? AND session = ? AND stage = 'closed' AND at >= ?
        """, (sensor, session, login_at)).fetchone()[0]
        for item in tracker.timeline(conn, sensor, session, table, through=closed_at, since=login_at):
            at = tracker.timestamp(item["timestamp"])
            if since <= at < until and item["stage"] != "connect":
                yield {
                    "event_id": "capstone.cowrie.evidence",
                    "sensor": sensor,
                    "session": session,
                    "observed_at": item["timestamp"],
                    **{key: value for key, value in item.items() if key != "timestamp"},
                }


def hosted_records(conn, path, sensor, since, until, window, excluded):
    seen = set()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = csv.DictReader(stream)
        required = {"alert_id", "token_id", "activated_at", "placement_started_at"}
        if not required.issubset(rows.fieldnames or []):
            raise ValueError("Hosted-alert CSV needs alert_id, token_id, activated_at and placement_started_at")
        for line, row in enumerate(rows, 2):
            alert_id = row["alert_id"] or ""
            if not tracker.LABEL.fullmatch(alert_id) or alert_id in seen:
                raise ValueError(f"Missing, invalid or duplicate alert ID at CSV line {line}")
            seen.add(alert_id)
            activated = tracker.timestamp(row["activated_at"])
            if not since <= activated < until:
                continue
            placed = tracker.timestamp(row["placement_started_at"])
            token = conn.execute("SELECT * FROM token WHERE id = ? AND sensor = ?",
                                 (row["token_id"], sensor)).fetchone()
            if token is None or not token["issued"] <= placed <= activated:
                raise ValueError(f"Unknown placement or invalid placement time at CSV line {line}")
            if token["retired"] is not None and activated >= token["retired"]:
                raise ValueError(f"Alert occurs after the registered token was retired at CSV line {line}")
            candidates = {}
            for evidence in conn.execute("""
                SELECT session, at, id FROM evidence AS reference
                WHERE token_id = ? AND at BETWEEN ? AND ?
                  AND EXISTS (
                      SELECT 1 FROM evidence AS login
                      WHERE login.sensor = reference.sensor AND login.session = reference.session
                        AND login.stage = 'authenticated' AND login.at <= reference.at
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM evidence AS closed
                      WHERE closed.sensor = reference.sensor AND closed.session = reference.session
                        AND closed.stage = 'closed' AND closed.at < reference.at
                  )
                ORDER BY at, rowid
            """, (token["id"], max(placed, activated - window), activated)):
                if evidence["session"] not in excluded:
                    candidates.setdefault(evidence["session"], evidence)
            item = {
                "event_id": "capstone.honeytoken.hosted",
                "source": "operator_recorded_hosted_alert",
                "alert_id": alert_id,
                "token_id": token["id"],
                "sensor": sensor,
                "decoy_path": token["path"],
                "observed_at": tracker.iso(activated),
                "placement_started_at": tracker.iso(placed),
                "correlation_window_seconds": window,
                "candidate_count": len(candidates),
                "correlation": {0: "unmatched", 1: "linked"}.get(len(candidates), "ambiguous"),
            }
            if len(candidates) == 1:
                reference = next(iter(candidates.values()))
                item.update(session=reference["session"], reference_evidence_id=reference["id"],
                            reference_at=tracker.iso(reference["at"]),
                            reference_to_activation_seconds=round(activated - reference["at"], 6))
            yield item


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--sensor", type=tracker.label, required=True)
    parser.add_argument("--since", required=True, help="Inclusive start timestamp with offset")
    parser.add_argument("--until", required=True, help="Exclusive end timestamp with offset")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--controlled-sessions", type=Path)
    parser.add_argument("--hosted-alerts", type=Path)
    parser.add_argument("--auth-log", type=Path, action="append", default=[],
                        help="Raw Cowrie snapshot to scan for failed logins. May be repeated.")
    parser.add_argument("--command-log", type=Path, action="append", default=[],
                        help="Raw Cowrie snapshot to scan for post-login shell commands. May be repeated.")
    parser.add_argument("--exclude-source", type=ipaddress.ip_address, action="append", default=[],
                        help="Source IP to exclude from raw snapshot exports. May be repeated.")
    parser.add_argument("--failed-logins-only", action="store_true")
    parser.add_argument("--window", type=tracker.positive, default=3600)
    args = parser.parse_args()

    since, until = tracker.timestamp(args.since), tracker.timestamp(args.until)
    if since >= until:
        parser.error("--since must be earlier than --until")
    if args.failed_logins_only and (not args.auth_log or args.hosted_alerts or args.command_log):
        parser.error("--failed-logins-only requires --auth-log and excludes hosted and command records")
    excluded = controlled_sessions(args.controlled_sessions, args.sensor)
    table = policy.read_policy(args.policy) if args.policy else None
    with closing(sqlite3.connect(args.db.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN")
        evidence = () if args.failed_logins_only else evidence_records(conn, args.sensor, since, until, excluded, table)
        hosted = ()
        if args.hosted_alerts:
            hosted = hosted_records(conn, args.hosted_alerts, args.sensor, since, until, args.window, excluded)
        counts = {"cowrie_evidence": 0, "hosted_alerts": 0}
        sections = {"cowrie_evidence": evidence, "hosted_alerts": hosted}
        if args.auth_log:
            counts["failed_logins"] = 0
            sections["failed_logins"] = failed_login_records(
                args.auth_log, args.sensor, since, until, excluded, set(args.exclude_source)
            )
        if args.command_log:
            counts["shell_commands"] = 0
            sections["shell_commands"] = command_records(
                conn, args.command_log, args.sensor, since, until, excluded, set(args.exclude_source)
            )
        stream = args.output.open("x", encoding="utf-8", newline="\n")
        try:
            with stream:
                for key, records in sections.items():
                    for item in records:
                        stream.write(json.dumps(item, allow_nan=False) + "\n")
                        counts[key] += 1
        except Exception:
            args.output.unlink()
            raise
    tracker.emit(counts)


if __name__ == "__main__":
    try:
        main()
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, OverflowError) as exc:
        sys.exit(f"Wazuh export: {exc}")
