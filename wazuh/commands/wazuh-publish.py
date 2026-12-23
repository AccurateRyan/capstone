#!/usr/bin/python3
"""Append new capstone records to the Wazuh intake file under a lock."""

import fcntl
import json
import os
import re
import sys
from pathlib import Path


INTAKE = Path("/var/ossec/logs/capstone/events.jsonl")
EVIDENCE_EVENT = "capstone.cowrie.evidence"
FAILED_LOGIN_EVENT = "capstone.cowrie.login_failed"
COMMAND_EVENT = "capstone.cowrie.command"
HOSTED_EVENT = "capstone.honeytoken.hosted"
LABEL = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
EVIDENCE_ID = re.compile(r"[0-9a-f]{64}\Z")


def event_key(record):
    if not isinstance(record, dict):
        return None
    sensor = record.get("sensor")
    if not isinstance(sensor, str) or not LABEL.fullmatch(sensor):
        return None
    kind = record.get("event_id")
    if kind in (EVIDENCE_EVENT, FAILED_LOGIN_EVENT, COMMAND_EVENT):
        identifier = record.get("evidence_id")
        if isinstance(identifier, str) and EVIDENCE_ID.fullmatch(identifier):
            return kind, sensor, identifier
    if kind == HOSTED_EVENT:
        identifier = record.get("alert_id")
        if isinstance(identifier, str) and LABEL.fullmatch(identifier):
            return kind, sensor, identifier
    return None


def publish(lines, target):
    batch = {}
    duplicates = 0
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        record = json.loads(line)
        key = event_key(record)
        if key is None:
            raise ValueError(f"Unrecognized capstone event or invalid identifier on line {number}")
        if key in batch:
            if batch[key] != record:
                raise ValueError(f"Conflicting records for one event identifier on line {number}")
            duplicates += 1
        else:
            batch[key] = record
    encoded = {key: (json.dumps(record, allow_nan=False) + "\n").encode()
               for key, record in batch.items()}

    added = 0
    if encoded:
        # Append to the existing inode so Wazuh keeps following the same file.
        with target.open("r+b") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            seen = set()
            for line in stream:
                if not line.endswith(b"\n"):
                    raise ValueError("The Wazuh intake has a partial final line. Inspect it before appending.")
                try:
                    key = event_key(json.loads(line))
                except (ValueError, UnicodeError):
                    continue
                if key in batch:
                    seen.add(key)
            stream.seek(0, os.SEEK_END)
            for key, record in encoded.items():
                if key in seen:
                    duplicates += 1
                    continue
                stream.write(record)
                added += 1
            stream.flush()
            os.fsync(stream.fileno())
    return {"appended": added, "duplicates_skipped": duplicates}


if __name__ == "__main__":
    if len(sys.argv) != 1:
        sys.exit("This publisher accepts a JSONL batch on standard input")
    try:
        print(json.dumps(publish(sys.stdin, INTAKE)))
    except (OSError, ValueError) as exc:
        sys.exit(f"Capstone publisher: {exc}")
