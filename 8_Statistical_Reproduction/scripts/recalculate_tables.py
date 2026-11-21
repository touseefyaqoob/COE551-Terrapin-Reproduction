#!/usr/bin/env python3
"""Recalculate deployment and vulnerability statistics from the released Terrapin aggregate scan."""

import hashlib
import json
import sys
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def print_table(title: str, mapping: dict, total: int, success: int) -> None:
    print(f"\n=== {title} ===")
    print(f"{'Category':<30} {'Count':>12} {'% of Total':>12} {'% of Success':>14}")
    print("-" * 72)
    for key, val in sorted(mapping.items(), key=lambda kv: kv[1], reverse=True):
        pct_total = (val / total) * 100
        pct_succ = (val / success) * 100
        print(f"{key:<30} {val:>12,} {pct_total:>11.2f}% {pct_succ:>13.2f}%")


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 recalculate_tables.py <path-to-20231010_zgrab2_22_clean.acc.json>")

    json_path = Path(sys.argv[1])
    with json_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    total = data["total_host_count"]
    status = data["ssh"]["status"]
    success = status["success"]
    kex = data["ssh"]["kex"]

    print("=== Dataset Metadata ===")
    print(f"File:             {json_path.name}")
    print(f"SHA-256:          {sha256_file(json_path)}")
    print(f"Scan Window:      {data.get('scan_start')} -> {data.get('scan_end')}")
    print(f"Total Hosts:      {total:,}")
    print(f"Status Breakdown: {status}")

    print_table("Terrapin Vulnerability & Exploitability (kex.terrapin)", kex["terrapin"], total, success)
    print_table("Supported Encryption Modes (kex.supported_modes)", kex["supported_modes"], total, success)
    print_table("Preferred Encryption Modes (kex.preferred_modes)", kex["preferred_modes"], total, success)

    top_supported_families = dict(sorted(kex["supported_cipher_families"].items(), key=lambda kv: kv[1], reverse=True)[:10])
    top_preferred_families = dict(sorted(kex["preferred_cipher_families"].items(), key=lambda kv: kv[1], reverse=True)[:10])
    print_table("Top 10 Supported Cipher Families", top_supported_families, total, success)
    print_table("Top 10 Preferred Cipher Families", top_preferred_families, total, success)


if __name__ == "__main__":
    main()
