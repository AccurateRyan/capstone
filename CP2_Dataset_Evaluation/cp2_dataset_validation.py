"""Reproduce controlled activation and archived-session triage evaluation."""
import argparse
import collections
import hashlib
import json
import os
import random
import sqlite3
import subprocess
import sys
import tempfile
import csv
import ipaddress
from contextlib import closing
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8")


def run_activation_trials(project, output):
    import q_agent as tracker
    scenarios = [
        ("read_only", 1, "none", 0, [], None),
        ("single_candidate", 1, "valid", 1, ["linked"], 204),
        ("no_candidate", 0, "valid", 1, ["unmatched"], 204),
        ("two_candidates", 2, "valid", 1, ["ambiguous"], 204),
        ("repeat_activation", 1, "valid", 2, ["linked", "linked"], 204),
        ("unknown_token", 1, "unknown", 0, [], 204),
        ("malformed_request", 1, "malformed", 0, [], 400),
    ]
    results = []
    for run in range(1, 4):
        for scenario, references, kind, expected_count, expected_links, expected_status in scenarios:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                db = root / "trial.sqlite3"
                artifact = root / "decoy.env"
                synthetic = root / "ssh.jsonl"
                decoy = "/srv/capstone-test/backup.env"
                with tracker.database(db) as conn:
                    tracker.issue(conn, "controlled-study", decoy, artifact)
                    rows = []
                    for index in range(references):
                        prefix = {"session": f"{scenario}-{index + 1}"}
                        rows.extend([
                            {**prefix, "eventid": "cowrie.login.success", "timestamp": tracker.iso(tracker.now())},
                            {**prefix, "eventid": "cowrie.command.input", "timestamp": tracker.iso(tracker.now()), "input": f"cat {decoy}"},
                        ])
                    write_jsonl(synthetic, rows)
                    tracker.ingest(conn, synthetic, "controlled-study")
                secret = artifact.read_text(encoding="utf-8").split("BACKUP_ACCESS_TOKEN=")[1].strip()
                value = {"valid": secret, "unknown": "CAPSTONE_LAB_" + "X" * 43, "malformed": "invalid"}.get(kind)
                statuses = []
                if value is not None:
                    with subprocess.Popen(
                        [sys.executable, "-B", str(project / "agent" / "q_agent.py"), "--db", str(db), "serve", "--port", "0"],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    ) as server:
                        try:
                            url = server.stdout.readline().strip().removeprefix("Listening on ")
                            assert url.startswith("http://127.0.0.1:")
                            for _ in range(2 if scenario == "repeat_activation" else 1):
                                try:
                                    with urlopen(Request(url, data=value.encode("ascii")), timeout=3) as response:
                                        statuses.append(response.status)
                                except HTTPError as error:
                                    statuses.append(error.code)
                                    error.close()
                        finally:
                            server.terminate()
                            server.wait(timeout=5)
                with tracker.database(db) as conn:
                    reports = list(tracker.reports(conn, 60, None, 0))
                expected_repeats = [False, True] if scenario == "repeat_activation" else [False] * expected_count
                assert statuses == ([expected_status] * len(statuses)) and bool(statuses) == (kind != "none")
                assert len(reports) == expected_count
                assert [row["correlation"] for row in reports] == expected_links
                assert [row["repeated"] for row in reports] == expected_repeats
                results.append({
                    "trial": f"{scenario}-{run}", "source": "controlled_local_http",
                    "ssh_references": "generated_cowrie_fixture", "eligible_reference_sessions": references,
                    "expected_activation_rows": expected_count, "expected_correlations": expected_links,
                    "http_statuses": statuses, "receiver_records": reports, "passed": True,
                })
    write_jsonl(output / "controlled_honeytoken_trials.jsonl", results)
    return {
        "trials": len(results), "passed": sum(row["passed"] for row in results),
        "http_requests": sum(len(row["http_statuses"]) for row in results),
        "receiver_activation_rows": sum(len(row["receiver_records"]) for row in results),
        "correlations": dict(collections.Counter(record["correlation"] for row in results for record in row["receiver_records"])),
    }


def archive_dataset(snapshot, split):
    with closing(sqlite3.connect(snapshot.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        rows = conn.execute("""
            WITH bounds AS (
              SELECT sensor,session,MIN(CASE WHEN stage='authenticated' THEN at END) AS login,
                     MIN(CASE WHEN stage='closed' THEN at END) AS end
              FROM evidence GROUP BY sensor,session
            )
            SELECT e.session,e.stage,e.event,e.detail,e.at
            FROM evidence e JOIN bounds b ON (e.sensor=b.sensor AND e.session=b.session)
            WHERE b.login IS NOT NULL AND e.at>=b.login AND (b.end IS NULL OR e.at<=b.end)
              AND e.stage NOT IN ('connect','authenticated','closed')
            ORDER BY b.login,e.session,e.at,e.rowid
        """).fetchall()
    sessions = {}
    for session, stage, event, detail, time in rows:
        records = sessions.setdefault(session, [])
        if len(records) < 32:
            records.append({
                "stage": stage, "event": event, "observation": detail,
                "seconds_from_first_activity": round(time - records[0]["_time"], 6) if records else 0,
                "verified_transfer": detail == "file_entered_decoy",
                "_time": time,
            })
    dataset = []
    for session, events in sessions.items():
        for event in events:
            event.pop("_time")
        dataset.append({
            "session": hashlib.sha256(("cp2-revision:" + session).encode()).hexdigest()[:16],
            "split": split,
            "activity": events,
        })
    return dataset


def field_dataset(project, snapshot):
    import q_agent as tracker

    with (project / "controlled-sessions.csv").open(encoding="utf-8-sig", newline="") as file:
        controlled = {row["session_id"] for row in csv.DictReader(file)}
    excluded = set((project / "wazuh-auth-exclude.txt").read_text().split())
    start = tracker.timestamp("2026-11-25T23:00:00+08:00")
    cutoff = tracker.timestamp((snapshot / "cutoff-utc.txt").read_text().strip())
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        with tracker.database(root / "field.sqlite3") as conn:
            for index, path in enumerate(sorted(snapshot.glob("cowrie.json*"))):
                filtered = root / f"filtered-{index}.jsonl"
                with path.open(encoding="utf-8-sig") as source, filtered.open("w", encoding="utf-8") as destination:
                    for line in source:
                        try:
                            event = json.loads(line)
                            ip = event["src_ip"]
                            at = tracker.timestamp(event["timestamp"])
                            valid = (
                                start <= at < cutoff and event["session"] not in controlled
                                and ip not in excluded and not ipaddress.ip_address(ip).is_loopback
                            )
                        except (ValueError, KeyError, TypeError):
                            continue
                        if valid:
                            destination.write(line if line.endswith("\n") else line + "\n")
                tracker.ingest(conn, filtered, "field-holdout")
        return archive_dataset(root / "field.sqlite3", "holdout")


def run_triage(dataset, output):
    import policy

    train = [row["activity"] for row in dataset if row["split"] == "train"]
    test = [row["activity"] for row in dataset if row["split"] == "holdout"]
    # The candidate uses only the original coarse stage and remaining budget.
    # The reward is anchored to a captured transfer observation.
    q = policy.zero_table()
    rng = random.Random(42)
    for episode in range(20000):
        events = rng.choice(train)
        budget = 4
        epsilon = max(.05, .30 * (1 - episode / 20000))
        for i, event in enumerate(events):
            values = q[event["stage"], budget]
            choices = range(min(budget, 2) + 1)
            action = rng.choice(choices) if rng.random() < epsilon else max(choices, key=values.__getitem__)
            budget -= action
            gain = 5 * (event["verified_transfer"] and action > 0) - [0, .45, 1.25][action]
            future = 0.0 if i == len(events) - 1 else max(q[events[i+1]["stage"], budget][:min(budget, 2)+1])
            values[action] += .08 * (gain + .95 * future - values[action])

    frozen = policy.read_policy(Path(args.project) / "live-policy.json")
    def static(event, budget):
        return min(budget, {"transfer": 1, "elevation": 1, "pivot": 2, "decoy_reference": 2}.get(event["stage"], 0))
    approaches = {
        "record_only": lambda event, budget: 0,
        "original_fixed_rules": static,
        "deployed_synthetic_q": lambda event, budget: policy.choose(frozen, event["stage"], budget),
        "archive_trained_q": lambda event, budget: policy.choose(q, event["stage"], budget),
        "transfer_stage_rule": lambda event, budget: int(budget > 0 and event["stage"] == "transfer"),
        "explicit_transfer_metadata_rule": lambda event, budget: int(budget > 0 and event["observation"] == "file_entered_decoy"),
    }
    actionable = sum(event["verified_transfer"] for s in test for event in s)
    summary = {}
    for name, decide in approaches.items():
        counts = collections.Counter()
        returns = 0.0
        for events in test:
            budget = 4
            for event in events:
                action = decide(event, budget)
                budget -= action
                found = event["verified_transfer"] and action > 0
                counts["units"] += action
                counts["selected"] += action > 0
                counts["captured"] += found
                returns += 5 * found - [0, .45, 1.25][action]
        summary[name] = {
            **counts, "available": actionable,
            "mean_units": round(counts["units"] / len(test), 4),
            "mean_return": round(returns / len(test), 4),
            "precision": round(counts["captured"] / counts["selected"], 4) if counts["selected"] else None,
            "recall": round(counts["captured"] / actionable, 4) if actionable else None,
        }
    return {
        "train_sessions": len(train), "holdout_sessions": len(test),
        "train_events": sum(map(len, train)), "holdout_events": sum(map(len, test)),
        "train_positive": sum(e["verified_transfer"] for s in train for e in s), "holdout_positive": actionable,
        "methods": summary,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--archive-db", type=Path, required=True)
    parser.add_argument("--field-snapshot", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.project = args.project.resolve()
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(args.project / "agent"))
    args.output.mkdir(parents=True, exist_ok=True)
    datasets = archive_dataset(args.archive_db, "train") + field_dataset(args.project, args.field_snapshot)
    write_jsonl(args.output / "archived_and_field_triage_dataset.jsonl", datasets)
    summary = {
        "honeytoken": run_activation_trials(args.project, args.output),
        "triage": run_triage(datasets, args.output),
    }
    (args.output / "evaluation_results.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
