# File Guard

An offline file integrity tool by TechNova Labs. This repository is named EvidenceLedger.

Run with Python 3.10+ and no extra packages:

    python file_guard.py record README.md > baseline.json
    python file_guard.py verify README.md baseline.json
    python -m unittest -v

A record contains size and SHA-256, not the path or contents. Verification only reads the file you specify. Regular files up to 32 MiB; manifest up to 4 KiB. A match says the bytes match the baseline, not that the baseline is trustworthy. Keep a trusted baseline separate from the file you check. Do not publish private files or manifests.

## Install and run the example

Install Python 3.10 or later, download the source from GitHub, and open a terminal in the extracted folder. No packages are required. Use `python3` instead of `python` if that is the command on your device.

```sh
python file_guard.py record examples/sample.txt > baseline.json
python file_guard.py verify examples/sample.txt baseline.json
```

The record contains a format version, byte count and SHA-256. Verification returns a boolean match and both digests. A hash record is not a signature or complete chain-of-custody record.

![Actual File Guard example output](docs/example-output.png)

## How it is built

file_guard.py records the byte count and SHA-256 of a user-selected file. It accepts a small, independently supplied manifest and compares it without trusting paths inside the manifest. test_file_guard.py covers file changes, size caps, bad manifests and symlinks.

Run the automated checks with `python -m unittest -v`.

## Compare a local directory

On Linux or another POSIX system supporting no-follow relative directory handles:

```sh
python3 directory_guard.py record ./examples > ./examples-baseline.json
python3 directory_guard.py verify ./examples ./examples-baseline.json
```

Keep the baseline **outside** the directory being measured. Verification reports added, removed and changed files by relative path, plus an unchanged count. There are no file contents or absolute paths in the output; relative names can still be sensitive. A baseline does not prove who created it. Do not publish records from private directories.

Baselines cover regular files, not empty subdirectories or ownership metadata. Symbolic links and special entries are rejected. Traversal is limited to 2,048 entries, 12 directory levels, 8 MiB per file and 64 MiB total. Detected changes during reading cause failure; this is not a filesystem snapshot. Exit 0 means a match (or a successful record), 1 means differences, and 2 means a read, validation or limit error. The single-file commands above remain unchanged.

[GitHub directory checks](https://github.com/TechNovaLabsX/EvidenceLedger/actions/runs/48580980290) exercise synthetic additions, removals, edits, symlinks, limits and invalid baseline paths.
