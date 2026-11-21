# Statistical Reproduction — Scan Pipeline Validation & Aggregate Recalculation

## 1. Objective

This module reproduces the deployment-measurement and statistical evaluation components of the Terrapin paper without conducting an unauthorized global internet scan. It covers two complementary verification tasks:

1. **Part A — Scan Aggregation Pipeline Validation (Point 7):** Executes the authors' Dockerized `scan_util.py` pipeline on the supplied 100-host `zgrab2` sample (`sample.json`) and diffs the generated output against the authors' reference aggregate (`sample.acc.json`).
2. **Part B — Independent Recalculation of Global Statistics (Point 8):** Parses the authors' released October 10, 2023 IPv4 port-22 aggregate dataset (`20231010_zgrab2_22_clean.acc.json`, covering **15,164,217 hosts**) using an independent Python script to verify the vulnerability, exploitability, encryption-mode, and cipher-family percentages reported in the paper.

Both checks succeeded: the `scan_util.py` pipeline reproduced the reference aggregate identically aside from execution timestamps, and the independent recalculation confirmed that **71.55%** of scanned hosts supported a vulnerable mode, **68.03%** supported an exploitable mode, and **57.73%** preferred an exploitable mode (led by `chacha20-poly1305` at **57.64%**).

## 2. Experimental configuration

| Parameter | Configuration |
|---|---|
| Aggregation tool | `terrapin-artifacts/scan-util:latest` (`python:3.12-alpine`) |
| Pipeline script | `scan/scan_util.py` |
| Sample input | `sample/sample.json` (100 hosts) |
| Reference aggregate | `sample/sample.acc.json` |
| Full aggregate dataset | `paper/20231010_zgrab2_22_clean.acc.json` (10.5 MB) |
| Full dataset SHA-256 | `22030c71c23231896e38ddd9e60e479062ca2da315d8f369a6efe667076c2f34` |
| Original scan window | `2023-10-10T11:03:00+00:00` to `2023-10-10T16:52:37+00:00` |
| Artifact commit ID | `9907c80fa7e4184a29ceac352947ea51a49dce6a` |

### Preserved artifacts

| File | Purpose |
|---|---|
| [Sample raw & aggregate JSONs](data/) | `sample.json`, `sample.acc.json`, and newly generated `sample-ae.acc.json` |
| [Sample diff log](logs/sample_diff.txt) | Unified diff proving only `eval_start` and `eval_end` differ |
| [Recalculated statistics log](logs/recalculated_statistics.txt) | Full terminal output and SHA-256 verification for the 15.16M-host dataset |
| [Scan pipeline & recalculation scripts](scripts/) | `scan_util.py`, `Dockerfile`, `requirements.txt`, and `recalculate_tables.py` |
| [Terminal evidence](evidence/) | Screenshots of Docker aggregation, diff output, and recalculated tables |

*(Note: To keep the repository lightweight, the 10.5 MB `20231010_zgrab2_22_clean.acc.json` file is referenced by its SHA-256 digest rather than duplicated into `data/`.)*

## 3. Part A — Scan aggregation pipeline validation (Point 7)

### Execution commands

Built and executed from `Terrapin-Artifacts/scan`:

```bash
docker build -t terrapin-artifacts/scan-util .
docker run --rm -v "$(pwd)/sample:/input" terrapin-artifacts/scan-util evaluate \
  -i /input/sample.json -o /input/sample-ae.acc.json
diff -u sample/sample.acc.json sample/sample-ae.acc.json
```

### Recorded diff (`logs/sample_diff.txt`)

```diff
--- sample/sample.acc.json      2026-10-30 21:52:29.167381970 +0300
+++ sample/sample-ae.acc.json   2026-11-22 00:24:41.718741028 +0300
@@ -1,8 +1,8 @@
 {
   "scan_start": "2023-10-10T11:03:00+00:00",
   "scan_end": "2023-10-10T11:03:00+00:00",
-  "eval_start": "2024-03-19T22:38:33.917870",
-  "eval_end": "2024-03-19T22:38:33.934880",
+  "eval_start": "2026-11-21T21:24:41.696143",
+  "eval_end": "2026-11-21T21:24:41.718969",
   "anonymized": false,
   "total_host_count": 100,
   "ssh": {
```

Across all 100 sample hosts and every nested field under `ssh`, zero discrepancies occurred. The only modified lines are the `eval_start` and `eval_end` execution timestamps, confirming deterministic behavior of the authors' aggregation code.

## 4. Part B — Recalculation of global deployment statistics (Point 8)

### Execution command

```bash
python3 scripts/recalculate_tables.py paper/20231010_zgrab2_22_clean.acc.json
```

### Dataset metadata

| Field | Value |
|---|---|
| Total scanned hosts (`total_host_count`) | 15,164,217 |
| Handshake `success` | 14,536,612 (95.86%) |
| Handshake `unknown-error` | 627,605 (4.14%) |

### Terrapin vulnerability and exploitability (`kex.terrapin`)

| Category | Host Count | % of Total Hosts (15,164,217) | % of Successful Handshakes (14,536,612) |
|---|---:|---:|---:|
| `vulnerable_supported` | 10,850,583 | 71.55% | 74.64% |
| `exploitable_supported` | 10,315,817 | 68.03% | 70.96% |
| `vulnerable_preferred` | 9,583,969 | 63.20% | 65.93% |
| `exploitable_preferred` | 8,754,130 | 57.73% | 60.22% |

### Supported encryption modes (`kex.supported_modes`)

| Encryption Mode | Host Count | % of Total Hosts |
|---|---:|---:|
| `ctr_etm` | 10,685,112 | 70.46% |
| `gcm` | 10,450,591 | 68.92% |
| `chacha20_poly1305` | 10,247,879 | 67.58% |
| `ctr_eam` | 4,260,070 | 28.09% |
| `cbc_etm` | 2,614,452 | 17.24% |
| `cbc_eam` | 1,592,470 | 10.50% |
| `stream_eam` | 782,935 | 5.16% |
| `stream_etm` | 222,437 | 1.47% |

### Preferred encryption modes (`kex.preferred_modes`)

| Encryption Mode | Host Count | % of Total Hosts |
|---|---:|---:|
| `chacha20_poly1305` | 8,739,960 | 57.64% |
| `ctr_eam` | 3,964,017 | 26.14% |
| `gcm` | 1,219,573 | 8.04% |
| `ctr_etm` | 828,299 | 5.46% |
| `cbc_eam` | 359,518 | 2.37% |
| `cbc_etm` | 14,170 | 0.09% |
| `unknown` | 2,196 | 0.01% |
| `stream_eam` | 573 | 0.00% |

### Top 10 supported and preferred cipher families

| Cipher Family | Supported Count | % of Total | Preferred Count | % of Total |
|---|---:|---:|---:|---:|
| `aes-ctr` | 14,866,472 | 98.04% | 4,785,874 | 31.56% |
| `aes-gcm` | 10,450,629 | 68.92% | 1,219,599 | 8.04% |
| `chacha20-poly1305` | 10,247,904 | 67.58% | 8,739,985 | 57.64% |
| `aes-cbc` | 4,069,607 | 26.84% | 236,545 | 1.56% |
| `3des-cbc` | 3,664,310 | 24.16% | 109,485 | 0.72% |
| `blowfish-cbc` | 2,943,721 | 19.41% | 2,072 | 0.01% |
| `cast128-cbc` | 2,705,475 | 18.61% | — | — |
| `rc4` | 1,005,377 | 6.63% | 2,113 | 0.01% |
| `3des-ctr` | 441,851 | 2.91% | 5,783 | 0.04% |
| `twofish-cbc` | 253,014 | 1.67% | 25,071 | 0.17% |

## 5. Key analytical observations

1. **Denominator verification (`total_host_count` vs. `status.success`):** The `aes-ctr` supported count (`14,866,472`) exceeds the number of `status.success` hosts (`14,536,612`, yielding `102.27%`). This confirms that `zgrab2` recorded `KEXINIT` algorithm lists even for hosts whose subsequent handshake phase ended in `unknown-error`, and therefore `total_host_count` (`15,164,217`) is the mathematically consistent denominator for all `kex` percentages.
2. **Exact composition of `exploitable_preferred`:** Summing the two preferred exploitable modes—`chacha20_poly1305` (`8,739,960`) and `cbc_etm` (`14,170`)—equals **8,754,130**, matching `kex.terrapin.exploitable_preferred` (**57.73%**) to the exact host.
3. **Vulnerable vs. exploitable gap:** While `63.20%` of servers preferred a sequence-number-vulnerable mode (`vulnerable_preferred`), `57.73%` preferred an actively exploitable mode (`exploitable_preferred`). The `5.46%` gap aligns with `ctr_etm` (`828,299` hosts, `5.46%`), which is vulnerable to counter manipulation under the protocol analysis but does not yield the same practical extension-downgrade exploitability as `chacha20_poly1305` or `cbc_etm`.

## 6. Evidence scope and conclusion

This reproduction validates both the data-processing pipeline (`scan_util.py` on the 100-host sample) and the global summary statistics derived from the authors' released 15.16M-host aggregate file. Repeating the raw internet-wide IPv4 port-22 cipher scan (Point 9) and the 830,000-host extension-negotiation survey (Point 10) was intentionally omitted: performing global port-22 scans from a single VM lacks institutional scanning authorization and infrastructure, and a 2026 scan would reflect post-disclosure strict-KEX patching rather than reproducing the October 2023 baseline.