"""Fails if a critical module has less than 85 % of its branches covered.

Usage: pytest --cov --cov-report=json && python tests/scripts/branches.py coverage.json
"""

import json
import sys

CRITICAL = ("records", "merkle", "log", "verify", "files", "keys", "backup", "anchor", "witness")

files = json.load(open(sys.argv[1]))["files"]
low = False
for name in CRITICAL:
    summary = files[f"src/tamperlog/{name}.py"]["summary"]
    share = 100 * summary["covered_branches"] / summary["num_branches"]
    low |= share < 85
    print(f"{name:8} {share:5.1f} % of {summary['num_branches']} branches")
sys.exit(low)
