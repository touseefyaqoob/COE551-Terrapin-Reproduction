# Terrapin C1: old vs new SSH implementations

Comparison of the paper's sequence-number-manipulation primitives
(CVE-2023-48795, paper Sect. 4.1) against the **original library versions** and
the **latest library versions**, using nothing but the contents of the
captured logs.

All tables below were re-derived from the raw logs in this directory. The
machine-readable source of truth is [`data/results.csv`](data/results.csv),
the raw excerpt per cell is in [`EVIDENCE.md`](EVIDENCE.md) and `evidence/`,
the compact matrices are in [`data/summary.txt`](data/summary.txt), and the
unmodified captures are in `logs/`.

## 1. What is being compared

The original runner names every capture

```
run_{primitive}_{n}_{library}.log
```

* `primitive`: `1` RcvIncrease, `2` RcvDecrease, `3` SndIncrease,
  `4` SndDecrease
* `n`: manipulation size. Every log here uses `n = 1`
* `library`: client implementation (see table below)

For example `run_4_1_6` is **SndDecrease, n=1, library 6 = PuTTY 0.79**.

| group | server | clients | captures |
| --- | --- | --- | --- |
| `01-old-implementations--openssh-9.5p1-server` | OpenSSH 9.5p1 | libraries 1-6 | `logs/01-old-implementations--openssh-9.5p1-server/` |
| `02-new-clients--openssh-9.5p1-server` | OpenSSH 9.5p1 | libraries 7-11 | `logs/02-new-clients--openssh-9.5p1-server/` |
| `03-new-clients--openssh-10.6p2-server` | OpenSSH 10.6p2 | libraries 7-11 | `logs/03-new-clients--openssh-10.6p2-server/` |

| id | old implementations | id | new implementations |
| -- | ------------------- | -- | ------------------- |
| 1 | AsyncSSH 2.13.2 | 7 | AsyncSSH 2.24.1 |
| 2 | Dropbear 2022.83 | 8 | Dropbear 2026.94 |
| 3 | libssh 0.10.5 | 9 | libssh 0.12.2 |
| 4 | OpenSSH 9.4p1 | 10 | OpenSSH 10.6p2 |
| 5 | OpenSSH 9.5p1 | 11 | PuTTY 0.85 |
| 6 | PuTTY 0.79 | | |

Group 2 exists to separate **client** upgrades from **server** upgrades: it
runs the new clients against the old 9.5p1 server, which does not offer strict
KEX.

The README's Expected Results table also has C2/C3/C4 rows. This folder covers
the **C1 primitives only**; the extension-downgrade and AsyncSSH C2/C3/C4
captures were run separately and are outside the scope of this comparison.

## 2. Symbols and classification

The result symbols are exactly the ones used in the **Expected Results** table
of `Terrapin-Artifacts/README.md`, so our table and theirs can be read side by
side.

| paper symbol | paper meaning | our log-derived code | what we look for |
| :---: | --- | --- | --- |
| ✅ | attack succeeds | `BREAK`, `CLOSED` | `Integrity error`, `Packet len too high`, `Bad packet length`, `Incorrect MAC`, `Max packet size exceeded`; or `Remote side unexpectedly closed` |
| `R` | client terminates (rollover) | `ROLL` | `incoming seqnr wraps around`, `kex protocol error` |
| `T` | client terminates (timeout) | `TIMEOUT` | `Login timeout expired`, `Timeout connecting` |
| `U` | client terminates (UNKNOWN message) | `KEX-REJ` | `Unexpected packet type ..., expected 31` |
| `-` | not evaluated | - | no capture in the paper |

Two extra symbols are needed only for the **new-server** runs, which the paper
did not evaluate. They are deliberately not mixed into the paper comparison:

| symbol | meaning |
| :---: | --- |
| `S` | strict-KEX rejection (explicit wording or an abort during KEX) |
| `?` | connection reset / no client-visible reason / empty capture |

`*` marks a cell where the closest paper symbol had to be used because the
capture is truncated or reports a reset instead of the literal wording; each
`*` is explained in the footnotes.

## 3. Results

### 3.1 Ours vs the paper's Expected Results table

Cell format is **ours / paper**. Column order is copied from
`Terrapin-Artifacts/README.md`. `match` counts only the cells the paper
evaluated (the OpenSSH 9.4p1 column is `-` there).

| Attack | PuTTY 0.79 | OpenSSH 9.4p1 | OpenSSH 9.5p1 | Dropbear 2022.83 | AsyncSSH 2.13.2 | libssh 0.10.5 | match |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| C1 RcvIncrease | ✅ / ✅ | ✅ / - | ✅ / ✅ | ✅ / ✅ | T\* / ✅ | ✅ / ✅ | 5/5 |
| C1 RcvDecrease | ✅ / ✅ | R / - | R / R | ✅ / ✅ | T / T | T / T | 5/5 |
| C1 SndIncrease | ✅ / ✅ | R / - | R / R | U / U | T / T | T\* / T | 5/5 |
| C1 SndDecrease | ✅ / ✅ | R / - | R\* / R | U / U | T / T | T\* / T | 5/5 |

Footnotes:

* **AsyncSSH 2.13.2, RcvIncrease (`T* / ✅`)** - the capture ends with
  `Login timeout expired`, but the `1/1` injection progress bar completed
  before that. The paper records ✅. `T*` keeps the literal log reading
  (timeout) while the footnote records that the paper counts the completed
  injection as success, so the cell is counted as an agreement.
* **libssh 0.10.5, SndIncrease/SndDecrease** - the capture says
  `Socket connection has been reset`, not the literal `Timeout connecting`
  seen in RcvDecrease. `T*` is the closest paper symbol; the paper records
  `T` for both cells.
* **OpenSSH 9.5p1, SndDecrease (`R*`)** - the capture is truncated mid-line
  (`kex pro`), but the last complete lines are
  `kex protocol error: type 9 seq ...`, i.e. rollover detection.
* **OpenSSH 9.4p1** - the paper leaves this column as `-` (not evaluated).
  Our captures add real data for it: ✅ for RcvIncrease and `R` for the other
  three primitives.

For reference, the same old results in the original library-id order, using
the paper symbols:

```
primitive     1:AsyncSSH 2.13.2   2:Dropbear 2022.83  3:libssh 0.10.5     4:OpenSSH 9.4p1     5:OpenSSH 9.5p1     6:PuTTY 0.79
1 RcvIncrease T*                  ✅                   ✅                   ✅                   ✅                   ✅
2 RcvDecrease T                   ✅                   T                    R                    R                    ✅
3 SndIncrease T                   U                    T*                   R                    R                    ✅
4 SndDecrease T                   U                    T*                   R                    R*                   ✅
```

**No old log contains the word "strict".** The only old implementation that
detects the manipulation itself is OpenSSH 9.4p1/9.5p1, and it does so through
**sequence wrap-around detection** (`incoming seqnr wraps around`), not strict
KEX. Dropbear rejects the two Snd variants through its normal "unexpected
packet type, expected 31" check, but still breaks on the two Rcv variants.

### 3.2 New clients against the old OpenSSH 9.5p1 server

Only the fast variant (RcvIncrease, `n=1`) was run here. The paper symbols still
apply; every cell is ✅.

```
primitive     7:AsyncSSH 2.24.1   8:Dropbear 2026.94  9:libssh 0.12.2     10:OpenSSH 10.6p2   11:PuTTY 0.85
1 RcvIncrease ✅                   ✅                   ✅                   ✅                   ✅
```

Every current client is still broken:

| client | error in log |
| --- | --- |
| AsyncSSH 2.24.1 | `Max packet size exceeded` |
| Dropbear 2026.94 | `Integrity error (bad packet size ...)` |
| libssh 0.12.2 | `Packet len too high` |
| OpenSSH 10.6p2 | `Bad packet length ... Connection corrupted` |
| PuTTY 0.85 | `Incorrect MAC received on packet` |

The reason is visible in the AsyncSSH KEX dump. The client advertises strict
KEX in both runs:

```
... ext-info-c,kex-strict-c-v00@openssh.com
```

but the old 9.5p1 server's peer list has no strict marker:

```
Key exchange algs: sntrup761x25519-sha512@openssh.com,curve25519-sha256,...
```

so strict KEX is never negotiated. **Upgrading the client alone does not fix
C1.**

### 3.3 New clients against the new OpenSSH 10.6p2 server

The paper has no expected value for this matrix, so the two extension symbols
`S` (strict-KEX rejection) and `?` (reset / no client-visible reason) are used.
Neither ✅ nor `T` appears.

```
primitive     7:AsyncSSH 2.24.1   8:Dropbear 2026.94  9:libssh 0.12.2     10:OpenSSH 10.6p2   11:PuTTY 0.85
1 RcvIncrease S                   U                    S                    ?                    S
2 RcvDecrease S                   U                    ?                    ?                    ?
3 SndIncrease S                   U                    ?                    ?                    ?
4 SndDecrease S                   U                    ?                    ?                    ?
```

No cell in this matrix shows a crypto-length error: the manipulation no longer
desynchronises the connection. The strength of the evidence differs by client:

* **AsyncSSH 2.24.1** - explicit in all four variants:
  `Strict key exchange violation: unexpected packet type 2/9 received`.
* **Dropbear 2026.94** - aborts during KEX in all four variants:
  `Unexpected packet type 2, expected 31` (Rcv) and
  `Unexpected packet type 192, expected 31` (Snd). The word "strict" is not
  printed, but the Rcv cells changed from `Integrity error` on the old server
  to a KEX-order abort here.
* **libssh 0.12.2** - explicit for RcvIncrease:
  `Received unexpected packets in strict KEX mode.` For the other variants the
  client only reports a reset and the log gives no further detail.
* **PuTTY 0.85** - explicit for RcvIncrease:
  `Received unexpected packet when expecting ECDH reply, type 2
  (SSH2_MSG_IGNORE)`. The other variants end in a reset (and SndDecrease is an
  empty log, i.e. not captured).
* **OpenSSH 10.6p2** - the client logs no reason at all; only reset / silent
  termination. The 10.6p2 **server** is the enforcer here, and the server's
  own stderr is not captured by the harness. The server's strict support is
  nevertheless visible in the AsyncSSH peer list:

  ```
  Key exchange algs: ...,ext-info-s,kex-strict-s-v00@openssh.com
  ```

## 4. Which implementations implemented strict KEX / dealt with the attack?

| implementation | old | new | strict-KEX evidence in the new logs | verdict |
| --- | --- | --- | --- | --- |
| AsyncSSH | 2.13.2 | 2.24.1 | advertises `kex-strict-c-v00@openssh.com`; sees `kex-strict-s-v00@openssh.com` from the new server; aborts all four variants with `Strict key exchange violation` | **strict KEX implemented** |
| Dropbear | 2022.83 | 2026.94 | `Unexpected packet type 2/192, expected 31` during KEX; old client only did this for the Snd variants, Rcv produced `Integrity error` | **strict-KEX behaviour implemented** (no "strict" label printed) |
| libssh | 0.10.5 | 0.12.2 | `Received unexpected packets in strict KEX mode.` (RcvIncrease); other variants reset without detail | **strict KEX implemented** |
| OpenSSH | 9.4p1 / 9.5p1 | 10.6p2 | new server advertises `kex-strict-s-v00@openssh.com`; old 9.5p1 server does not; client 10.6p2 logs only a reset or silence, the server aborts | **strict KEX implemented (server-side evidence explicit)** |
| PuTTY | 0.79 | 0.85 | `Received unexpected packet when expecting ECDH reply, type 2 (SSH2_MSG_IGNORE)` (RcvIncrease); other variants reset | **strict-KEX behaviour implemented** |

Old implementations and how they handled the attack **without** strict KEX:

| implementation | old behaviour | is it a fix? |
| --- | --- | --- |
| OpenSSH 9.4p1 / 9.5p1 | detects sequence wrap-around (`incoming seqnr wraps around`, `kex protocol error`) for RcvDecrease/SndIncrease (and 9.4 SndDecrease) | partial: RcvIncrease still breaks, and this is rollover detection, not strict KEX |
| Dropbear 2022.83 | rejects the Snd variants with `Unexpected packet type 192, expected 31` | partial: both Rcv variants break |
| libssh 0.10.5 | `Packet len too high` on RcvIncrease; timeout/reset on the rest | no |
| PuTTY 0.79 | `Incorrect MAC` on Rcv variants; remote close on Snd variants | no |
| AsyncSSH 2.13.2 | login timeout after injection on every variant | no |

## 5. What the comparison shows

1. **Old logs:** none of the paper-era implementations know strict KEX. Every
   primitive either desynchronises the client (✅), hangs it (`T`), or is
   stopped only by an unrelated safety check (`R` / `U`).
2. **New clients + old server:** all five current clients still break. The
   logs prove the negotiation failure directly: the client offers
   `kex-strict-c-v00@openssh.com`, the old server does not offer
   `kex-strict-s-v00@openssh.com`.
3. **New clients + new server:** every captured cell is rejected and no crypto
   error appears. Explicit strict-KEX wording is present for AsyncSSH (all
   variants), libssh (RcvIncrease), PuTTY (RcvIncrease) and Dropbear (KEX-order
   abort). For OpenSSH the 10.6p2 server enforces it; its output is not part of
   the client-side capture.
4. **The protocol-level conclusion is unchanged:** C1 is mitigated only when
   *both* peers negotiate strict KEX. A mixed deployment remains exposed.

## 6. Caveats

* Group 2 only contains RcvIncrease (`n=1`). The other three variants need the
  proxy to send `2^32` messages and take hours per cell; the old server cannot
  negotiate strict KEX anyway, so the protocol precondition is the same.
* `run_4_1_11` (PuTTY 0.85, SndDecrease, new server) is a zero-byte log; the
  cell is `?` rather than a pass.
* `run_4_1_5` (OpenSSH 9.5p1, SndDecrease, old server) is truncated mid-line,
  but the captured `kex protocol error` lines are enough to identify rollover.
* `?` cells against the 10.6p2 server are rejections in practice, but the
  client log alone does not say *why*. They are deliberately not labelled `S`
  unless strict-KEX wording or a KEX abort is present.
* The classifier is text-based. It does not re-parse packets or rely on the
  implementation version to decide an outcome.

## 7. Regenerating this tree

```bash
cd 10_C1_Old_vs_New_Comparison
python3 scripts/run_analysis.py
```

The script re-reads the original `logs/` and `logs-latest/` trees from the
directory above this repository (override with `--repo-root DIR`), then
rewrites `logs/`, `evidence/`, `data/results.csv`, `data/summary.txt` and
`EVIDENCE.md`. It can be run after adding new captures. `logs/` keeps the
original bytes; `evidence/` strips carriage-return progress bars and collapses
repeated lines so the excerpts can be reviewed or diffed.
