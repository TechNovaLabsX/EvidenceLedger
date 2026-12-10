"""File Guard: bounded, read-only directory baselines on supported POSIX systems."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from file_guard import read_file

MAX_ENTRIES = 2048
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_DEPTH = 12
MAX_MANIFEST = 1024 * 1024
FORMAT = "file-guard-directory-v1"


def signature(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def record_directory(path):
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY") or (
            os.open not in os.supports_dir_fd or os.scandir not in os.supports_fd):
        raise ValueError("Safe directory traversal is not available on this platform.")
    base_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    root = os.open(path, base_flags | os.O_DIRECTORY)
    records, used, entries = {}, 0, 0

    def walk(fd, prefix, depth):
        nonlocal entries, used
        before = os.fstat(fd)
        if depth > MAX_DEPTH:
            raise ValueError("Directory exceeds nesting limit.")
        with os.scandir(fd) as children:
            for child in children:
                entries += 1
                if entries > MAX_ENTRIES:
                    raise ValueError("Directory exceeds entry limit.")
                name = prefix + child.name
                if len(os.fsencode(name)) > 512:
                    raise ValueError("Relative path exceeds length limit.")
                info = child.stat(follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode) and not stat.S_ISDIR(info.st_mode):
                    raise ValueError("Symbolic links and special entries are not accepted.")
                flags = base_flags | (os.O_DIRECTORY if stat.S_ISDIR(info.st_mode) else 0)
                handle = os.open(child.name, flags, dir_fd=fd)
                try:
                    checked = os.fstat(handle)
                    if signature(info) != signature(checked) or info.st_mode != checked.st_mode:
                        raise ValueError("Entry changed during inspection.")
                    if stat.S_ISDIR(checked.st_mode):
                        walk(handle, name + "/", depth + 1)
                    elif stat.S_ISREG(checked.st_mode):
                        if checked.st_size > MAX_FILE or used + checked.st_size > MAX_TOTAL:
                            raise ValueError("Directory exceeds per-file or total byte budget.")
                        count, digest = 0, hashlib.sha256()
                        while chunk := os.read(handle, 64 * 1024):
                            count += len(chunk)
                            used += len(chunk)
                            if count > MAX_FILE or used > MAX_TOTAL or count > checked.st_size:
                                raise ValueError("File grew during inspection.")
                            digest.update(chunk)
                        if count != checked.st_size or signature(checked) != signature(os.fstat(handle)):
                            raise ValueError("File changed during inspection.")
                        records[name] = {"bytes": count, "sha256": digest.hexdigest()}
                    else:
                        raise ValueError("Unexpected file type.")
                finally:
                    os.close(handle)
        if signature(before) != signature(os.fstat(fd)):
            raise ValueError("Directory changed during inspection.")

    try:
        walk(root, "", 0)
    finally:
        os.close(root)
    result = {"format": FORMAT, "files": dict(sorted(records.items()))}
    if len(json.dumps(result).encode("ascii")) > MAX_MANIFEST - 1:
        raise ValueError("Directory manifest exceeds output limit.")
    return result


def compare_directory(path, baseline):
    expected = json.loads(read_file(baseline, MAX_MANIFEST))
    if not isinstance(expected, dict) or expected.get("format") != FORMAT:
        raise ValueError("Unknown directory baseline version.")
    before = expected.get("files")
    if not isinstance(before, dict) or len(before) > MAX_ENTRIES:
        raise ValueError("Invalid baseline entry count.")
    for name, entry in before.items():
        if (not isinstance(name, str) or len(name) > 512
            or any(part in {"", ".", ".."} for part in name.split("/"))
            or not isinstance(entry, dict) or set(entry) != {"bytes", "sha256"}
            or type(entry["bytes"]) is not int or not 0 <= entry["bytes"] <= MAX_FILE
            or not isinstance(entry["sha256"], str) or re.fullmatch("[a-f0-9]{64}", entry["sha256"]) is None):
            raise ValueError("Malformed directory baseline.")
    if sum(entry["bytes"] for entry in before.values()) > MAX_TOTAL:
        raise ValueError("Baseline exceeds total byte budget.")
    after = record_directory(path)["files"]
    a, b = set(before), set(after)
    changed = sorted(n for n in a & b if before[n] != after[n])
    added, removed = sorted(b - a), sorted(a - b)
    return {"matches": not (added or removed or changed), "added": added,
            "removed": removed, "changed": changed, "unchanged_count": len(a & b) - len(changed)}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="mode", required=True)
    record = commands.add_parser("record"); record.add_argument("directory", type=Path)
    verify = commands.add_parser("verify"); verify.add_argument("directory", type=Path)
    verify.add_argument("baseline", type=Path)
    args = cli.parse_args()
    try:
        report = (record_directory(args.directory) if args.mode == "record"
                  else compare_directory(args.directory, args.baseline))
    except (OSError, ValueError, RecursionError):
        cli.exit(2, "Unable to read a stable local directory or valid baseline within the limits.\n")
    print(json.dumps(report, ensure_ascii=True))
    return 0 if report.get("matches", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
