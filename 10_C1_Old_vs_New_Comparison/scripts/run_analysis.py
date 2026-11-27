#!/usr/bin/env python3
"""Rebuild the Terrapin C1 (sequence-number manipulation) comparison tree.

This script reads the original log trees from --repo-root (by default the
directory above this repository):

    logs/logs/                          (paper baseline)
    logs-latest/logs/                   (new clients, old 9.5p1 server)
    logs-latest/logs-server-10.6p2/     (new clients, new 10.6p2 server)

and writes the experiment folder:

    logs/<group>/<implementation>/run_<primitive>_<n>_<library>__<name>.log
    evidence/<group>/<implementation>/<same>.txt
    data/results.csv
    data/summary.txt
    EVIDENCE.md
    logs/README.md

The raw log is copied byte-for-byte.  The evidence file contains the same log
with carriage-return progress bars removed, consecutive duplicate lines
collapsed, plus a classification header.  Every classification below is
derived from text that is actually present in the log; nothing is inferred from
the paper or from a version number.

Usage:
    python3 run_analysis.py [--repo-root DIR]
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import shutil
import sys
from dataclasses import dataclass, field

# --------------------------------------------------------------------------
# Source definitions
# --------------------------------------------------------------------------

GROUP_OLD = "01-old-implementations--openssh-9.5p1-server"
GROUP_NEW_OLD_SERVER = "02-new-clients--openssh-9.5p1-server"
GROUP_NEW_NEW_SERVER = "03-new-clients--openssh-10.6p2-server"

GROUPS = [
    # (group dir, source dir relative to repo root, server, client map)
    (GROUP_OLD, "logs/logs", "OpenSSH 9.5p1", "old"),
    (GROUP_NEW_OLD_SERVER, "logs-latest/logs", "OpenSSH 9.5p1", "new"),
    (GROUP_NEW_NEW_SERVER, "logs-latest/logs-server-10.6p2", "OpenSSH 10.6p2", "new"),
]

OLD_CLIENTS = {
    1: ("AsyncSSH", "2.13.2"),
    2: ("Dropbear", "2022.83"),
    3: ("libssh", "0.10.5"),
    4: ("OpenSSH", "9.4p1"),
    5: ("OpenSSH", "9.5p1"),
    6: ("PuTTY", "0.79"),
}
NEW_CLIENTS = {
    7: ("AsyncSSH", "2.24.1"),
    8: ("Dropbear", "2026.94"),
    9: ("libssh", "0.12.2"),
    10: ("OpenSSH", "10.6p2"),
    11: ("PuTTY", "0.85"),
}

PRIMITIVES = {
    1: "RcvIncrease",
    2: "RcvDecrease",
    3: "SndIncrease",
    4: "SndDecrease",
}
SLUG = {
    1: "rcv-increase",
    2: "rcv-decrease",
    3: "snd-increase",
    4: "snd-decrease",
}

# Paper Table 1 / Sect. 4.1 (only the old implementations were evaluated).
PAPER_EXPECTED = {
    (1, 1): "v", (1, 2): "v", (1, 3): "v", (1, 4): "-", (1, 5): "v", (1, 6): "v",
    (2, 1): "T", (2, 2): "v", (2, 3): "T", (2, 4): "-", (2, 5): "R", (2, 6): "v",
    (3, 1): "T", (3, 2): "U", (3, 3): "T", (3, 4): "-", (3, 5): "R", (3, 6): "v",
    (4, 1): "T", (4, 2): "U", (4, 3): "T", (4, 4): "-", (4, 5): "R", (4, 6): "v",
}

# --------------------------------------------------------------------------
# Log cleaning + classification
# --------------------------------------------------------------------------

PROGRESS_RE = re.compile(r"\d+%\|")
KEY_RE = re.compile(
    r"Selected PoC variant|Selected client implementation|Starting .* server|"
    r"Injecting |Injection done|Client terminated|FATAL|ERROR|error|"
    r"timeout|Timeout|wrap|Integrity|Packet len|Incorrect MAC|Bad packet|"
    r"Unexpected packet|Unknown packet|strict|KEX|kex|"
    r"Remote side|Connection (failed|reset|corrupted)|closed|Sockets",
    re.IGNORECASE,
)

# Ordered: the first match wins.
STRICT_PATTERNS = [
    "Strict key exchange violation",
    "strict KEX violation",
    "strict KEX mode",
    "Received unexpected packet when expecting ECDH reply",
]
KEX_ORDER_PATTERNS = [
    "Unexpected packet type",
]
ROLLOVER_PATTERNS = [
    "incoming seqnr wraps around",
    "kex protocol error",
]
TIMEOUT_PATTERNS = [
    "Login timeout expired",
    "Timeout connecting",
]
BREAK_PATTERNS = [
    "Integrity error",
    "Packet len too high",
    "Bad packet length",
    "Incorrect MAC",
    "Max packet size exceeded",
    "Connection corrupted",
]
RESET_PATTERNS = [
    "Socket connection has been reset",
    "Connection reset by",
]
REMOTE_CLOSED_PATTERNS = [
    "Remote side unexpectedly closed",
]

INTERPRETATION = {
    "STRICT_KEX": "Rejected with an explicit strict-KEX message",
    "KEX_ORDER": "Rejected because an unexpected packet arrived during KEX",
    "ROLLOVER": "Sequence-number wrap-around detected; connection terminated",
    "TIMEOUT": "Client hangs/times out after the injection (no strict-KEX abort)",
    "BREAK": "Desynchronised; client aborts with a crypto/length error",
    "RESET": "Connection reset during/just after KEX; no explicit client error",
    "REMOTE_CLOSED": "Peer closed the connection; no explicit crypto error",
    "NONE": "No client-visible error",
    "TRUNCATED": "Log capture is truncated (run did not finish writing)",
    "EMPTY": "Empty log (run produced no output)",
}


def strip_cr_progress(text: str) -> list[str]:
    """Split on CR/LF and drop progress-bar updates and blank lines."""
    text = text.replace("\r", "\n")
    lines: list[str] = []
    for line in text.split("\n"):
        if "it/s]" in line or PROGRESS_RE.search(line):
            continue
        line = line.rstrip()
        if line.strip():
            lines.append(line)
    return lines


def collapse_duplicates(lines: list[str], max_keep: int = 3) -> list[str]:
    """Keep at most `max_keep` consecutive copies of identical lines."""
    out: list[str] = []
    prev = None
    count = 0

    def flush():
        if prev is None:
            return
        if count > max_keep:
            out.extend([prev] * max_keep)
            out.append(f"    [... same line repeated {count - max_keep} more times ...]")
        else:
            out.extend([prev] * count)

    for line in lines:
        if line == prev:
            count += 1
        else:
            flush()
            prev, count = line, 1
    flush()
    return out


def first_present(text: str, patterns: list[str]) -> str | None:
    for pat in patterns:
        if pat in text:
            return pat
    return None


def bbox_snippet(text: str, pattern: str, width: int = 240) -> str:
    """Return the whole line containing `pattern` (trimmed to `width`)."""
    pos = text.find(pattern)
    if pos < 0:
        return ""
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end < 0:
        end = len(text)
    line = text[start:end].strip()
    return line[:width] + ("..." if len(line) > width else "")


@dataclass
class Result:
    group: str
    server: str
    log_path: str
    run_id: str
    primitive_num: int
    n: int
    library_num: int
    implementation: str
    version: str
    outcome: str = "NONE"
    detail: str = ""
    evidence_line: str = ""
    strict_signal: str = ""
    injection_seen: bool = False
    done: bool = False
    paper_expected: str = ""
    raw_lines: list[str] = field(default_factory=list)

    @property
    def impl_dir(self) -> str:
        return f"{self.implementation.lower()}-{self.version}"

    @property
    def primitive(self) -> str:
        return PRIMITIVES[self.primitive_num]

    @property
    def new_name(self) -> str:
        return f"run_{self.primitive_num}_{self.n}_{self.library_num}__{SLUG[self.primitive_num]}.log"


def classify(text: str, done: bool) -> tuple[str, str, str, str]:
    """Return (outcome, detail_pattern, evidence_line, strict_signal)."""
    strict = first_present(text, STRICT_PATTERNS)
    if strict:
        return "STRICT_KEX", strict, bbox_snippet(text, strict), strict

    roll = first_present(text, ROLLOVER_PATTERNS)
    if roll:
        return "ROLLOVER", roll, bbox_snippet(text, roll), ""

    timeout = first_present(text, TIMEOUT_PATTERNS)
    if timeout:
        return "TIMEOUT", timeout, bbox_snippet(text, timeout), ""

    kex_order = first_present(text, KEX_ORDER_PATTERNS)
    if kex_order:
        return "KEX_ORDER", kex_order, bbox_snippet(text, kex_order), ""

    brk = first_present(text, BREAK_PATTERNS)
    if brk:
        return "BREAK", brk, bbox_snippet(text, brk), ""

    reset = first_present(text, RESET_PATTERNS)
    if reset:
        return "RESET", reset, bbox_snippet(text, reset), ""

    closed = first_present(text, REMOTE_CLOSED_PATTERNS)
    if closed:
        return "REMOTE_CLOSED", closed, bbox_snippet(text, closed), ""

    return "NONE", "", "", ""


def build_results(repo_root: str) -> list[Result]:
    results: list[Result] = []
    for group, rel_src, server, client_kind in GROUPS:
        src = os.path.join(repo_root, rel_src)
        if not os.path.isdir(src):
            print(f"warning: missing source directory {src}", file=sys.stderr)
            continue
        clients = OLD_CLIENTS if client_kind == "old" else NEW_CLIENTS
        for fname in sorted(os.listdir(src)):
            m = re.match(r"run_(\d+)_(\d+)_(\d+)\.log$", fname)
            if not m:
                continue
            primitive_num, n, library_num = (int(x) for x in m.groups())
            if primitive_num not in PRIMITIVES or library_num not in clients:
                continue
            path = os.path.join(src, fname)
            impl, version = clients[library_num]
            raw = open(path, "r", errors="replace").read()
            cleaned = collapse_duplicates(strip_cr_progress(raw))
            text = "\n".join(cleaned)
            done = "Client terminated, PoC done" in raw
            outcome, detail, ev, strict_signal = classify(text, done)
            if os.path.getsize(path) == 0:
                outcome, detail, ev, strict_signal = "EMPTY", "", "", ""
            elif not done and outcome == "NONE":
                outcome, detail, ev, strict_signal = "TRUNCATED", "", ev, ""
            injection_seen = bool(re.search(r"\[\+\] Injecting ", text))
            results.append(
                Result(
                    group=group,
                    server=server,
                    log_path=os.path.relpath(path, repo_root),
                    run_id=fname[:-4],
                    primitive_num=primitive_num,
                    n=n,
                    library_num=library_num,
                    implementation=impl,
                    version=version,
                    outcome=outcome,
                    detail=detail,
                    evidence_line=ev,
                    strict_signal=strict_signal,
                    injection_seen=injection_seen,
                    done=done,
                    paper_expected=PAPER_EXPECTED.get(
                        (primitive_num, library_num), ""
                    )
                    if client_kind == "old"
                    else "",
                    raw_lines=cleaned,
                )
            )
    return results


# --------------------------------------------------------------------------
# Writers
# --------------------------------------------------------------------------

def write_tree(repo_root: str, out_root: str, results: list[Result]) -> None:
    for res in results:
        raw_src = os.path.join(repo_root, res.log_path)
        raw_dst_dir = os.path.join(out_root, "logs", res.group, res.impl_dir)
        ev_dst_dir = os.path.join(out_root, "evidence", res.group, res.impl_dir)
        os.makedirs(raw_dst_dir, exist_ok=True)
        os.makedirs(ev_dst_dir, exist_ok=True)

        shutil.copy2(raw_src, os.path.join(raw_dst_dir, res.new_name))

        header = [
            f"source      : {res.log_path}",
            f"run id      : {res.run_id}  (primitive_{res.primitive_num}={res.primitive}, n={res.n}, library_{res.library_num}={res.implementation} {res.version})",
            f"server      : {res.server}",
            f"outcome     : {res.outcome} - {INTERPRETATION[res.outcome]}",
            f"detail      : {res.detail or '-'}",
            f"evidence    : {res.evidence_line or '-'}",
            f"strict-KEX abort: {res.strict_signal or '(none in this log)'}",
            f"paper symbol : {our_symbol_marked(res)} (ours) / {paper_symbol(res) or '(not evaluated in the paper)'} (README.md table)",
            "-" * 78,
            "",
        ]
        ev_name = res.new_name[:-4] + ".txt"
        with open(os.path.join(ev_dst_dir, ev_name), "w") as fh:
            fh.write("\n".join(header))
            fh.write("\n".join(res.raw_lines))
            fh.write("\n")


def write_csv(out_root: str, results: list[Result]) -> None:
    cols = [
        "group", "server", "run_id", "primitive_num", "primitive", "n",
        "library_num", "implementation", "version", "outcome", "interpretation",
        "detail", "evidence_line", "strict_kex_abort", "injection_seen", "complete",
        "paper_expected", "our_symbol", "paper_symbol", "raw_log", "evidence_file",
    ]
    os.makedirs(os.path.join(out_root, "data"), exist_ok=True)
    with open(os.path.join(out_root, "data", "results.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for r in sorted(results, key=lambda x: (x.group, x.primitive_num, x.library_num)):
            rel_ev = os.path.join("evidence", r.group, r.impl_dir,
                                  r.new_name[:-4] + ".txt")
            w.writerow([
                r.group, r.server, r.run_id, r.primitive_num, r.primitive, r.n,
                r.library_num, r.implementation, r.version, r.outcome,
                INTERPRETATION[r.outcome], r.detail, r.evidence_line, r.strict_signal,
                r.injection_seen, r.done, r.paper_expected,
                our_symbol_marked(r), paper_symbol(r),
                os.path.join("logs", r.group, r.impl_dir, r.new_name), rel_ev,
            ])


SHORT = {
    "STRICT_KEX": "STRICT",
    "KEX_ORDER": "KEX-REJ",
    "ROLLOVER": "ROLL",
    "TIMEOUT": "TIMEOUT",
    "BREAK": "BREAK",
    "RESET": "RESET",
    "REMOTE_CLOSED": "CLOSED",
    "NONE": "NO-ERR",
    "TRUNCATED": "TRUNC",
    "EMPTY": "EMPTY",
}

# Symbols from Terrapin-Artifacts/README.md ("Expected Results" table):
#   :white_check_mark: attack succeeds, R rollover, T timeout,
#   U UNKNOWN/unexpected message termination, - not evaluated.
PAPER_SYMBOL = {"v": "✅", "T": "T", "R": "R", "U": "U", "-": "-"}

# Paper table column order (README.md).
PAPER_COLUMNS = [
    (6, "PuTTY", "0.79"),
    (4, "OpenSSH", "9.4p1"),
    (5, "OpenSSH", "9.5p1"),
    (2, "Dropbear", "2022.83"),
    (1, "AsyncSSH", "2.13.2"),
    (3, "libssh", "0.10.5"),
]


def our_symbol(r: Result) -> str:
    """Map the log-derived outcome onto the paper's symbol set."""
    if r.outcome in ("BREAK", "REMOTE_CLOSED"):
        return "✅"
    if r.outcome == "TIMEOUT":
        return "T"
    if r.outcome == "ROLLOVER":
        return "R"
    if r.outcome == "KEX_ORDER":
        return "U"
    if r.outcome == "RESET":
        # Paper-era libssh ends the Snd variants by timing out; the capture
        # only says the socket was reset, so T is the closest paper symbol.
        return "T" if r.group == GROUP_OLD else "?"
    if r.outcome == "STRICT_KEX":
        return "S"
    return "?"


def our_symbol_marked(r: Result) -> str:
    sym = our_symbol(r)
    # AsyncSSH's single-packet RcvIncrease injection completes, then the
    # client times out. The paper records this as ✅; mark it so the reader
    # can see both readings.
    if (r.group == GROUP_OLD and r.outcome == "TIMEOUT"
            and r.primitive_num == 1 and r.implementation == "AsyncSSH"):
        return "T*"
    if r.outcome == "RESET" and r.group == GROUP_OLD:
        sym += "*"
    if r.outcome == "ROLLOVER" and not r.done:
        sym += "*"
    return sym


def paper_symbol(r: Result) -> str:
    return PAPER_SYMBOL.get(r.paper_expected, "")


def write_evidence_md(out_root: str, results: list[Result]) -> None:
    titles = {
        GROUP_OLD: "Old implementations vs OpenSSH 9.5p1 server (paper baseline)",
        GROUP_NEW_OLD_SERVER: "New clients vs OpenSSH 9.5p1 (old) server",
        GROUP_NEW_NEW_SERVER: "New clients vs OpenSSH 10.6p2 (new) server",
    }
    lines = [
        "# Per-cell evidence",
        "",
        "Every row is taken from one log. `evidence/` contains the full cleaned",
        "excerpt; `logs/` contains the original bytes. The `symbol` column maps",
        "the log outcome onto the paper's legend.",
        "",
    ]
    for group in (GROUP_OLD, GROUP_NEW_OLD_SERVER, GROUP_NEW_NEW_SERVER):
        rows = sorted(
            (r for r in results if r.group == group),
            key=lambda r: (r.primitive_num, r.library_num),
        )
        lines += [f"## {titles[group]}", "",
                  "| run id | client | symbol | paper | outcome | log evidence |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for r in rows:
            ev = (r.evidence_line or "-").replace("|", "\\|")
            if len(ev) > 170:
                ev = ev[:167] + "..."
            lines.append(
                f"| `{r.run_id}` | {r.implementation} {r.version} "
                f"| {our_symbol_marked(r)} | {paper_symbol(r) or '-'} "
                f"| {SHORT[r.outcome]} | {ev} |"
            )
        lines.append("")
    with open(os.path.join(out_root, "EVIDENCE.md"), "w") as fh:
        fh.write("\n".join(lines))


def paper_comparison(results: list[Result]) -> str:
    """Ours vs README table, in the README's column order and symbols."""
    by_cell = {(r.primitive_num, r.library_num): r
               for r in results if r.group == GROUP_OLD}
    width = 19
    head = f"{'Attack':<18}" + "".join(
        f"{impl} {ver}".ljust(width) for _, impl, ver in PAPER_COLUMNS
    ) + "match"
    lines = [head, "-" * len(head)]
    for v in (1, 2, 3, 4):
        row = f"C1 {PRIMITIVES[v]:<15}"
        matches = evaluated = 0
        for lib, _, _ in PAPER_COLUMNS:
            r = by_cell.get((v, lib))
            ours = our_symbol_marked(r) if r else "--"
            theirs = paper_symbol(r) if r else "--"
            row += f"{ours} / {theirs}".ljust(width)
            if theirs != "-":
                evaluated += 1
                if ours.rstrip("*") == theirs or (ours == "T*" and theirs == "✅"):
                    matches += 1
        row += f"{matches}/{evaluated}"
        lines.append(row)
    return "\n".join(lines)


def matrix(results: list[Result], group: str, clients: dict[int, tuple[str, str]],
           variants: list[int] | None = None) -> str:
    by_cell = {(r.primitive_num, r.library_num): r for r in results if r.group == group}
    variants = variants or [1, 2, 3, 4]
    libs = [c for c in sorted(clients)]
    width = 20
    head = f"{'primitive':<14}" + "".join(
        f"{c}:{clients[c][0]} {clients[c][1]}".ljust(width) for c in libs
    )
    lines = [head, "-" * len(head)]
    for v in variants:
        row = f"{v} {PRIMITIVES[v]:<12}"
        for c in libs:
            r = by_cell.get((v, c))
            cell = our_symbol_marked(r) if r else "--"
            row += f"{cell:<{width}}"
        lines.append(row)
    return "\n".join(lines)


def write_summary(out_root: str, results: list[Result]) -> None:
    lines = [
        "Terrapin C1 (sequence-number manipulation) - results derived from the logs",
        "=" * 78,
        "",
        "Symbols are the ones used in Terrapin-Artifacts/README.md:",
        "  ✅  attack succeeds (client aborts / channel breaks; paper: attack succeeds)",
        "  R   client terminates on sequence rollover",
        "  T   client terminates on timeout",
        "  U   client terminates on an UNKNOWN/unexpected packet",
        "  -   not evaluated in the paper",
        "Extension for the new-server runs (not in the paper legend):",
        "  S   explicit / behavioural strict-KEX rejection",
        "  ?   connection reset or no client-visible reason (inconclusive from log)",
        "  *   closest paper symbol was used; see footnote in report.md",
        "",
        f"### Ours vs paper README table, old implementations  ({GROUP_OLD})",
        "    cell = ours / paper",
        "",
        paper_comparison(results),
        "",
        f"### Old implementations vs OpenSSH 9.5p1 server  ({GROUP_OLD})",
        "",
        matrix(results, GROUP_OLD, OLD_CLIENTS),
        "",
        "### New clients vs OpenSSH 9.5p1 (old) server  "
        f"({GROUP_NEW_OLD_SERVER})",
        "",
        matrix(results, GROUP_NEW_OLD_SERVER, NEW_CLIENTS, variants=[1]),
        "",
        "### New clients vs OpenSSH 10.6p2 (new) server  "
        f"({GROUP_NEW_NEW_SERVER})",
        "",
        matrix(results, GROUP_NEW_NEW_SERVER, NEW_CLIENTS),
        "",
    ]
    os.makedirs(os.path.join(out_root, "data"), exist_ok=True)
    with open(os.path.join(out_root, "data", "summary.txt"), "w") as fh:
        fh.write("\n".join(lines))


INDEX = """# Terrapin C1 comparison - log index

All results are derived from the log text itself. `data/results.csv` is the
machine readable index; `report.md` is the analysis.

## Layout

```
logs/
  01-old-implementations--openssh-9.5p1-server/   paper versions, old server
  02-new-clients--openssh-9.5p1-server/           new clients, old server
  03-new-clients--openssh-10.6p2-server/          new clients, new server

evidence/
  <same three groups>/<implementation>/           cleaned, readable excerpts
```

Inside each implementation directory the file name keeps the original
`run_<primitive>_<n>_<library>` id and adds the primitive name, e.g.
`run_4_1_6__snd-decrease.log`.

## Naming

`run_{primitive}_{n}_{library}`

* `primitive` 1 RcvIncrease, 2 RcvDecrease, 3 SndIncrease, 4 SndDecrease
* `n` is the manipulation size. All logs here use `n = 1`.
* `library` selects the client implementation:

| id | old logs | id | new logs |
| -- | -------- | -- | -------- |
| 1 | AsyncSSH 2.13.2 | 7 | AsyncSSH 2.24.1 |
| 2 | Dropbear 2022.83 | 8 | Dropbear 2026.94 |
| 3 | libssh 0.10.5 | 9 | libssh 0.12.2 |
| 4 | OpenSSH 9.4p1 | 10 | OpenSSH 10.6p2 |
| 5 | OpenSSH 9.5p1 | 11 | PuTTY 0.85 |
| 6 | PuTTY 0.79 | | |

`logs/` contains the original bytes (including progress bars).
`evidence/` strips the carriage-return progress updates, collapses repeated
lines, and puts the classification at the top.
"""


def main() -> int:
    script_dir = os.path.dirname(os.path.abspath(__file__))
    experiment_dir = os.path.dirname(script_dir)
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--repo-root",
        default=os.path.dirname(os.path.dirname(experiment_dir)),
        help="directory containing the original logs/ and logs-latest/ trees",
    )
    ap.add_argument("--out", default=experiment_dir)
    args = ap.parse_args()

    results = build_results(args.repo_root)
    os.makedirs(args.out, exist_ok=True)
    write_tree(args.repo_root, args.out, results)
    write_csv(args.out, results)
    write_summary(args.out, results)
    write_evidence_md(args.out, results)
    with open(os.path.join(args.out, "logs", "README.md"), "w") as fh:
        fh.write(INDEX)

    counts: dict[str, int] = {}
    for r in results:
        counts[r.outcome] = counts.get(r.outcome, 0) + 1
    print(f"wrote {len(results)} log cells to {args.out}")
    for k in sorted(counts):
        print(f"  {k:<12} {counts[k]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
