"""Run from a downloaded repository with Python 3.11+."""
import argparse
import csv
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parent
sys.path[:0] = [str(root / "agent"), str(root / "CP2_Dataset_Evaluation")]
import cp2_dataset_validation as validation
import policy


def check(condition, label):
    if not condition:
        raise ValueError(label)


def rows(name):
    with (here / name).open(encoding="utf8") as handle:
        return list(csv.DictReader(handle))


def load(name):
    return json.loads((here / name).read_text(encoding="utf8"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rerun-trials", action="store_true", help="Run the local HTTP tests again")
    options = parser.parse_args()
    daily = rows("daily_counts.csv")
    fields = "connections failed_logins successful_logins command_inputs uploads".split()
    totals = [sum(int(r[k]) for r in daily) for k in fields]
    check(totals == [10639, 9809, 13, 167, 10], "Daily totals")
    dist = rows("source_distribution.csv")
    check(sum(int(r["number_of_sources"]) for r in dist) == 556, "Source count")
    check(sum(int(a)*int(b) for a,b in (r.values() for r in dist)) == totals[1], "Failures")
    field = rows("field_sessions.csv")
    check(len(field) == totals[2], "Logins")
    for k in fields[-2:]:
        check(sum(int(r[k]) for r in field) == sum(int(r[k]) for r in daily), k)
    check(len({f for r in field for f in r["file_groups"].split()}) == 6, "File groups")
    sessions = load("triage_sessions.json")
    cases = {r["session"]: r["activity"] for r in sessions if r["split"] == "holdout"}
    check(set(cases) == {r["case"] for r in field}, "Case IDs")
    for r in field:
        check(sum(e["verified_transfer"] for e in cases[r["case"]]) == int(r["uploads"]), r["case"])
    print("Field totals verified:", dict(zip(fields, totals)))
    expected = load("results.json")
    trials = load("controlled_trials.json")
    records = [e for t in trials for e in t["receiver_records"]]
    for t in trials:
        check(len(t["receiver_records"]) == t["expected_activation_rows"], t["trial"])
        check([e["correlation"] for e in t["receiver_records"]] == t["expected_correlations"], t["trial"])
    summary = dict(trials=len(trials), passed=sum(t["passed"] for t in trials),
                   http_requests=sum(len(t["http_statuses"]) for t in trials),
                   receiver_activation_rows=len(records),
                   correlations=dict(Counter(e["correlation"] for e in records)))
    check(summary == expected["honeytoken"], "Controlled trials")
    print("Controlled observations verified:", summary)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        policy.train(20000, 42, folder / "live-policy.json")
        validation.args = argparse.Namespace(project=folder)
        scores = validation.run_triage(sessions, folder)
        check(scores == expected["triage"], "Triage results")
        for name, m in scores["methods"].items():
            print(name, "captured", m["captured"], "of", m["available"], "units", m["units"])
        if options.rerun_trials:
            check(validation.run_activation_trials(root, folder) == summary, "HTTP replay")
            print("Local HTTP replay verified.")


if __name__ == "__main__":
    main()
