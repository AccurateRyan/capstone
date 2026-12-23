#!/usr/bin/python3
"""Stage a private Cowrie log snapshot for the AWS admin to download."""

import gzip
import os
import shutil
import stat
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path


def snapshot(log_directory, destination, owner=None):
    cutoff = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    logs = sorted(log_directory.glob("cowrie.json*"))
    if not logs:
        raise ValueError("No Cowrie JSON logs available")
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".capstone-snapshot-") as temp:
        stage = Path(temp)
        manifest = stage / "cutoff-utc.txt"
        manifest.write_text(cutoff + "\n", encoding="ascii")
        copies = [manifest]
        for path in logs:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(path, flags)
            with os.fdopen(fd, "rb") as source:
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                    raise ValueError("Snapshot source is not a regular Cowrie log")
                if path.suffix == ".gz":
                    staged = stage / (path.stem + ".unpacked")
                    with gzip.GzipFile(fileobj=source) as unpacked, staged.open("wb") as output:
                        shutil.copyfileobj(unpacked, output)
                else:
                    staged = stage / path.name
                    with staged.open("wb") as output:
                        shutil.copyfileobj(source, output)
                copies.append(staged)
        archive = stage / "snapshot.tgz"
        with tarfile.open(archive, "w:gz") as output:
            for item in copies:
                output.add(item, arcname=item.name)
        archive.chmod(0o600)
        if owner is not None:
            os.chown(archive, *owner)
        archive.replace(destination)


if __name__ == "__main__":
    import pwd

    if len(sys.argv) != 1:
        sys.exit("This snapshot helper takes no arguments")
    try:
        account = pwd.getpwnam("ubuntu")
        snapshot(Path("/opt/cowrie/var/log/cowrie"),
                 Path("/home/ubuntu/capstone-auto-logs.tgz"),
                 (account.pw_uid, account.pw_gid))
    except (OSError, ValueError, KeyError, tarfile.TarError) as exc:
        sys.exit(f"Capstone snapshot: {exc}")
