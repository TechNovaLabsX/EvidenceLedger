# File Guard

An offline file integrity tool by TechNova Labs. This repository is named EvidenceLedger.

Run with Python 3.10+ and no extra packages:

    python file_guard.py record README.md > baseline.json
    python file_guard.py verify README.md baseline.json
    python -m unittest -v

A record contains size and SHA-256, not the path or contents. Verification only reads the file you specify. Regular files up to 32 MiB; manifest up to 4 KiB. A match says the bytes match the baseline, not that the baseline is trustworthy. Keep a trusted baseline separate from the file you check. Do not publish private files or manifests.
