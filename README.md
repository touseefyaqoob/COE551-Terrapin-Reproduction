# COE551 — Terrapin Attack (CVE-2023-48795) Reproduction & Mitigation Study

## 1. Project Overview

This repository documents a structured, artifact-based reproduction and mitigation validation of the **Terrapin** SSH prefix-truncation attack, originally presented in:

> Fabian Bäumer, Marcus Brinkmann, and Jörg Schwenk, *"Terrapin Attack: Breaking SSH Channel Integrity By Sequence Number Manipulation,"* USENIX Security Symposium 2024.

All attack and pipeline experiments were reproduced in isolated Docker containers using host networking (`--network host`) on top of the official authors' artifact repository (`Terrapin-Artifacts`, commit `9907c80fa7e4184a29ceac352947ea51a49dce6a`), extended with an independent statistical recalculation script and a patched OpenSSH 9.6p1 strict key exchange (`strict kex`) validation suite.

## 2. Repository Map & Master Results Summary

Every experiment folder follows a uniform layout containing a self-contained `report.md`, preserved raw `logs/`, reproduced `scripts/`, and terminal `evidence/` screenshots.

| # | Folder | Scope / Attack Variant | Target Implementations | Key Verified Result |
|---:|---|---|---|---|
| 1 | [1_Environment_Setup](1_Environment_Setup/) | Artifact & Docker image build | OpenSSH 9.4p1/9.5p1, AsyncSSH 2.13.2, Dropbear 2022.83 | Reproducible container environment built from official artifacts |
| 2 | [2_Experiment_1_Receive_Counter_Increase](2_Experiment_1_Receive_Counter_Increase/) | Sequence-number manipulation primitive | Vulnerable SSH transport | Confirmed receive counter increment via pre-`NEWKEYS` packet injection |
| 3 | [3_Experiment_2_ChaCha20_Downgrade](3_Experiment_2_ChaCha20_Downgrade/) | Extension downgrade (`chacha20-poly1305@openssh.com`) | OpenSSH 9.5p1 | Deterministic removal of server `SSH_MSG_EXT_INFO` without MAC failure |
| 4 | [4_Experiment_3_CBC_EtM_UNKNOWN](4_Experiment_3_CBC_EtM_UNKNOWN/) | Probabilistic CBC-EtM downgrade (UNKNOWN) | OpenSSH 9.5p1 (`aes128-cbc` + `hmac-sha2-256-etm`) | **7 / 10,000 (0.07%)** authentication-stage continuations |
| 5 | [5_Experiment_4_CBC_EtM_PING](5_Experiment_4_CBC_EtM_PING/report.md) | Probabilistic CBC-EtM downgrade (PING/PONG) | OpenSSH 9.5p1 (`aes128-cbc` + `hmac-sha2-256-etm`) | **83 / 10,000 (0.83%)** continuations ($11.86\times$ increase over UNKNOWN) |
| 6 | [6_Experiment_5_Rogue_Extension](6_Experiment_5_Rogue_Extension/report.md) | AsyncSSH Rogue Extension Negotiation (CVE-2023-46445) | AsyncSSH 2.13.2 client & server | Client accepted `server-sig-algs: chosen@attacker.com` before `Completed key exchange` |
| 7 | [7_Experiment_6_Rogue_Session](7_Experiment_6_Rogue_Session/report.md) | AsyncSSH Rogue Session Attack (CVE-2023-46446) | AsyncSSH 2.13.2 client & server | Client connected as `victim`, server authenticated `attacker` (`Welcome to my SSH server, attacker!`) |
| 8 | [8_Statistical_Reproduction](8_Statistical_Reproduction/report.md) | Scan pipeline validation & global table recalculation | `scan_util.py` + 15,164,217-host aggregate JSON | Exact sample diff (timestamps only); confirmed **71.55%** vulnerable supported, **57.73%** exploitable preferred |
| 9 | [9_Mitigation_Validation](9_Mitigation_Validation/report.md) | Strict Key Exchange (`kex-strict`) countermeasure | OpenSSH 9.6p1 (patched) vs. 9.5p1 (vulnerable) | Bilateral 9.6p1 aborts immediately (`strict KEX violation: unexpected packet type 2`); unilateral 9.6p1 server remains vulnerable |
| 10 | [10_C1_Old_vs_New_Comparison](10_C1_Old_vs_New_Comparison/report.md) | C1 sequence-number primitives: paper-era vs. latest libraries | AsyncSSH, Dropbear, libssh, OpenSSH, PuTTY (old & new versions) | All five current clients still break against the old 9.5p1 server; the 10.6p2 server rejects every captured C1 variant via strict KEX |

## 3. Key Findings for Demo Showcase

1. **Deterministic vs. Probabilistic Extension Downgrade (Folders 3–5):**
   * Against `chacha20-poly1305@openssh.com`, deleting `SSH_MSG_EXT_INFO` succeeds deterministically because each packet is encrypted independently using its sequence number.
   * Against `aes128-cbc` with Encrypt-then-MAC, deleting `EXT_INFO` corrupts the first plaintext block of the next packet due to missing CBC chaining state. Switching from the short `UNKNOWN` probe (**0.07%**, 7/10,000) to OpenSSH `PING`/`PONG` (**0.83%**, 83/10,000) increased the empirical continuation rate by **$11.86\times$**.

2. **Implementation-Specific Escalations in AsyncSSH 2.13.2 (Folders 6–7):**
   * Combining Terrapin prefix truncation with AsyncSSH 2.13.2 state-machine flaws escalates impact from extension removal to arbitrary extension injection (CVE-2023-46445) and silent login redirection into an attacker-controlled account (CVE-2023-46446).

3. **Global Deployment Impact Verification (Folder 8):**
   * Validating `scan_util.py` on the supplied 100-host `zgrab2` sample matched the authors' reference output identically aside from `eval_start` and `eval_end` timestamps.
   * Independently recalculating the October 10, 2023 IPv4 port-22 aggregate dataset (**15,164,217** hosts, SHA-256 verified) confirmed that **68.03%** of scanned servers supported an exploitable mode and **57.73%** preferred one (`chacha20_poly1305` at **57.64%** plus `cbc_etm` at **0.09%**).

4. **Strict KEX Mitigation & Bilateral Deployment Requirement (Folder 9):**
   * Compiling OpenSSH 9.6p1 from the identical `impl/openssh/Dockerfile` proved that `kex-strict` deterministically aborts the ChaCha20-Poly1305 downgrade upon pre-`NEWKEYS` `SSH_MSG_IGNORE` injection (`unexpected packet type 2 (seqnr 1)`).
   * Testing a vulnerable 9.5p1 client against a patched 9.6p1 server confirmed that **both** endpoints must advertise `kex-strict` for protection to activate.

5. **C1 Old-vs-New Implementation Comparison (Folder 10):**
   * Re-deriving the paper's C1 table cell-by-cell from captured logs matched **5/5** evaluated cells for every primitive against the paper-era libraries.
   * Every current client (AsyncSSH 2.24.1, Dropbear 2026.94, libssh 0.12.2, OpenSSH 10.6p2, PuTTY 0.85) still desynchronises against the old OpenSSH 9.5p1 server, because the server does not offer `kex-strict-s-v00@openssh.com`.
   * Against the new OpenSSH 10.6p2 server, all captured C1 variants are rejected and no crypto-length error appears, confirming that **client upgrades alone are insufficient** and strict KEX must be negotiated by both peers.

## 4. Standard Folder Structure

Each module in this repository follows a consistent layout for auditability:

```text
<N_Experiment_Name>/
├── evidence/   # Terminal screenshots for presentation & demo verification
├── logs/       # Raw client, server, proxy, diff, and summary outputs
├── scripts/    # Exact launcher, PoC proxy, or analysis scripts executed
├── data/       # (Folder 8) Sample input and reference/reproduced JSON files
└── report.md   # Technical write-up, configuration table, results, and scope notes
```

## 5. Scope & Ethical Boundaries

* All exploit reproductions were executed strictly within local loopback Docker containers (`127.0.0.1:2200` and `127.0.0.1:2201`).
* Live internet-wide IPv4 port-22 scans were intentionally not repeated; instead, the authors' aggregation pipeline was validated on the supplied 100-host sample and global figures were independently recalculated from the released anonymized aggregate dataset.