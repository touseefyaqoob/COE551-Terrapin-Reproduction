# Mitigation Validation — Strict Key Exchange (OpenSSH 9.6p1)

## 1. Objective

This experiment validates the **strict key exchange (`strict kex`)** countermeasure introduced to mitigate the Terrapin prefix-truncation attack (CVE-2023-48795). Rather than altering the underlying cipher modes (`chacha20-poly1305@openssh.com` or CBC-EtM), `strict kex` hardens the initial SSH handshake by prohibiting unexpected messages before `NEWKEYS` and resetting packet sequence numbers to zero upon entering the encrypted channel.

Using the exact same `ext-downgrade-chacha20-poly1305` MitM proxy from Experiment 2 against freshly compiled **OpenSSH 9.6p1** containers, this evaluation demonstrates three outcomes:

1. **Patched baseline (9.6p1 $\rightarrow$ 9.6p1, direct):** Both peers negotiate `strict kex`, exchange `SSH2_MSG_EXT_INFO` (`server-sig-algs`), and proceed cleanly to authentication.
2. **Bilateral mitigation under attack (9.6p1 $\rightarrow$ PoC proxy $\rightarrow$ 9.6p1):** The patched client immediately detects the proxy's injected `SSH_MSG_IGNORE` packet (type `2`) and aborts with `strict KEX violation: unexpected packet type 2 (seqnr 1)`.
3. **Unilateral deployment under attack (9.5p1 $\rightarrow$ PoC proxy $\rightarrow$ 9.6p1):** Upgrading only the server fails to prevent the attack—because the 9.5p1 client does not advertise `kex-strict-c-v00@openssh.com`, `strict kex` remains inactive and the proxy silently strips `SSH2_MSG_EXT_INFO`.

## 2. Experimental configuration

| Parameter | Configuration |
|---|---|
| Patched client / server | OpenSSH 9.6p1 (compiled via `impl/openssh/Dockerfile` with `VERSION=9.6p1`) |
| Vulnerable client (Case 3) | OpenSSH 9.5p1 (`terrapin-artifacts/openssh-client:9.5p1`) |
| Server cipher | `chacha20-poly1305@openssh.com` |
| Client cipher / MAC | `chacha20-poly1305@openssh.com,aes128-cbc` / `hmac-sha2-256-etm@openssh.com` |
| MitM proxy | `terrapin-artifacts/ext-downgrade-chacha20-poly1305:latest` |
| Server / proxy endpoints | `127.0.0.1:2200` (server) / `127.0.0.1:2201` (proxy) |
| Networking | Docker host networking (`--network host`) |
| Username / mode | `victim` (`BatchMode=yes`) |

Compiling OpenSSH 9.6p1 using the exact same `impl/openssh/Dockerfile`, host keys, and Debian Bullseye base image as the vulnerable 9.5p1 containers isolates the `strict kex` patch as the sole variable between runs.

### Recorded execution

```bash
bash scripts/test-strict-kex-mitigation.sh
```

### Preserved artifacts

| File | Purpose |
|---|---|
| [Mitigation validation script](scripts/test-strict-kex-mitigation.sh) | Automates all three test cases and extracts key client/server log lines |
| [Summary transcript](logs/mitigation_summary.txt) | Combined terminal output of all three cases |
| [Per-case raw logs](logs/) | Full `-vvv` client logs, `-d` server logs, and proxy logs for Cases 1–3 |
| [Terminal evidence](evidence/strict_kex_validation.png) | Screenshot showing strict KEX negotiation, abort, and mixed-version bypass |

## 3. How strict key exchange blocks Terrapin

OpenSSH 9.6p1 implements the `kex-strict` extension using two pseudo-algorithms advertised in `SSH_MSG_KEXINIT`:

* Client indicator: `kex-strict-c-v00@openssh.com`
* Server indicator: `kex-strict-s-v00@openssh.com`

When **both** peers advertise their respective indicators, two rules take effect during the initial key exchange:

1. **Strict message filtering:** Transport-layer messages that are not strictly required for key exchange—including `SSH_MSG_IGNORE` (type `2`), `SSH_MSG_DEBUG` (type `4`), and `SSH_MSG_UNIMPLEMENTED` (type `3`)—are forbidden prior to `SSH_MSG_NEWKEYS`. Receiving any unexpected message triggers an immediate `SSH2_MSG_DISCONNECT`.
2. **Sequence-number reset:** Immediately after `SSH_MSG_NEWKEYS`, both send and receive packet sequence counters reset to `0`, preventing any pre-`NEWKEYS` packet injection from shifting sequence numbers in the encrypted channel.

## 4. Recorded results

### Case 1 — Patched baseline (`9.6p1` direct to `9.6p1`)

```text
debug2: KEX algorithms: ...,ext-info-c,kex-strict-c-v00@openssh.com
debug2: KEX algorithms: ...,ext-info-s,kex-strict-s-v00@openssh.com
debug1: Sending SSH2_MSG_EXT_INFO
debug1: SSH2_MSG_EXT_INFO received
debug3: kex_input_ext_info: extension server-sig-algs
debug1: kex_ext_info_client_parse: server-sig-algs=<ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256>
victim@127.0.0.1: Permission denied (publickey,password,keyboard-interactive).
```

Both endpoints negotiate `kex-strict`, exchange `SSH2_MSG_EXT_INFO` intact, and proceed normally to user authentication.

### Case 2 — Bilateral mitigation under attack (`9.6p1` $\rightarrow$ PoC proxy $\rightarrow$ `9.6p1`)

```text
debug2: KEX algorithms: ...,ext-info-c,kex-strict-c-v00@openssh.com
debug2: KEX algorithms: ...,ext-info-s,kex-strict-s-v00@openssh.com
Disconnecting 127.0.0.1 port 2201: strict KEX violation: unexpected packet type 2 (seqnr 1)
debug2: sshpkt_disconnect: sending SSH2_MSG_DISCONNECT: strict KEX violation: unexpected packet type 2 (seqnr 1)
```

Server log confirmation:

```text
Received disconnect from 127.0.0.1 port 36240:2: strict KEX violation: unexpected packet type 2 (seqnr 1) [preauth]
```

As soon as the ChaCha20-Poly1305 PoC proxy injects `SSH_MSG_IGNORE` (SSH message type `2`) at sequence number `1` during the unencrypted handshake, the OpenSSH 9.6p1 client enforces strict KEX and terminates the connection immediately before authentication can begin.

### Case 3 — Unilateral server patch under attack (`9.5p1` $\rightarrow$ PoC proxy $\rightarrow$ `9.6p1`)

```text
debug2: KEX algorithms: ...,ext-info-s,kex-strict-s-v00@openssh.com
victim@127.0.0.1: Permission denied (publickey,password,keyboard-interactive).
```

Server log confirmation:

```text
debug1: Sending SSH2_MSG_EXT_INFO [preauth]
```

Although the patched 9.6p1 server advertises `kex-strict-s-v00@openssh.com` and transmits `SSH2_MSG_EXT_INFO`, the unpatched 9.5p1 client never advertises `kex-strict-c-v00@openssh.com`. Strict KEX is therefore not activated; the proxy deletes the server's `SSH2_MSG_EXT_INFO` (absent from the client log), and the client silently proceeds to authentication (`Permission denied`).

### Side-by-side summary

| Case | Client | Server | Proxy | `kex-strict` Active | `EXT_INFO` Received | Outcome |
|---|---|---|---|---|---|---|
| Case 1 | 9.6p1 | 9.6p1 | No | Yes | Yes (`server-sig-algs`) | Normal handshake & auth |
| Case 2 | 9.6p1 | 9.6p1 | Yes | Yes | No (aborted early) | **Attack blocked** (`strict KEX violation: unexpected packet type 2`) |
| Case 3 | 9.5p1 | 9.6p1 | Yes | No | No (silently stripped) | **Attack succeeded** (reached auth without `EXT_INFO`) |

## 5. Evidence scope and conclusion

Full `-vvv` client logs, `-d` server logs, proxy logs, and the consolidated summary transcript are preserved in `logs/`, along with the automated test script in `scripts/`. Together, Cases 1–3 confirm both the effectiveness and the deployment requirement of `strict kex`:

* **Effectiveness:** When both peers run OpenSSH 9.6p1+, `strict kex` deterministically blocks the Terrapin ChaCha20-Poly1305 extension downgrade at the moment of pre-`NEWKEYS` packet injection.
* **Bilateral requirement:** Patching only the server (or only the client) leaves the connection vulnerable to Terrapin, demonstrating why both endpoints must be upgraded—or vulnerable cipher modes disabled as an interim workaround—to fully eliminate exposure.