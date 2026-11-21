# Experiment 5 — AsyncSSH Rogue Extension Negotiation

## 1. Objective

This experiment reproduces the AsyncSSH rogue extension negotiation attack (CVE-2023-46445, Section 6.1 of the paper). Unlike the generic Terrapin extension downgrade that only removes the server's `SSH_MSG_EXT_INFO`, this attack combines prefix truncation with an AsyncSSH client state-machine flaw to replace the server's extension parameters with attacker-chosen values.

The completed run confirmed that the AsyncSSH 2.13.2 client accepted the injected `server-sig-algs: chosen@attacker.com` extension prior to completing key exchange and continued normally into the SSH channel without raising an integrity or authentication error.

## 2. Experimental configuration

| Parameter | Configuration |
|---|---|
| Client | AsyncSSH 2.13.2 |
| Server | AsyncSSH 2.13.2 |
| Server endpoint | 127.0.0.1:2200 |
| Client's proxy endpoint | 127.0.0.1:2201 |
| Attack variant | AsyncSSH Rogue Extension Negotiation |
| Artifact commit ID | `9907c80fa7e4184a29ceac352947ea51a49dce6a` |
| Networking | Docker host networking |
| Username | victim |

In the baseline run, the client connects directly to the AsyncSSH server on port 2200. In the attacked run, the client connects to the PoC MitM proxy on port 2201, which relays traffic to the server on port 2200 while manipulating the handshake and initial encrypted traffic.

### Recorded execution

The experiment was launched from the official artifact repository with:

```bash
bash scripts/test-asyncssh-rogue-ext-negotiation.sh
```

The script runs automatically without interactive prompts.

### Preserved artifacts

| File | Purpose |
|---|---|
| [Experiment launcher](scripts/test-asyncssh-rogue-ext-negotiation.sh) | Automates the direct and proxied AsyncSSH 2.13.2 runs and generates log diffs |
| [Rogue extension PoC](scripts/rogue_extension_negotiation.py) | MitM proxy injecting the rogue `EXT_INFO` and stripping the server's `EXT_INFO` |
| [Raw logs and diffs](logs/) | Preserved direct, proxied, proxy, and diff logs captured from `.tmp/` |
| [Terminal evidence](evidence/) | Screenshots documenting execution and diff comparison |

## 3. Evaluation method

The launcher executes two isolated connection attempts using the same AsyncSSH 2.13.2 client and server Docker images:

1. **Direct baseline run:** Starts the AsyncSSH 2.13.2 server on `127.0.0.1:2200`, connects the AsyncSSH 2.13.2 client as `victim`, records both server and client logs, and stops the containers.
2. **Proxied attack run:** Restarts the AsyncSSH 2.13.2 server on `127.0.0.1:2200`, launches the rogue extension negotiation proxy on `127.0.0.1:2201`, connects the client to port `2201` as `victim`, and records server, client, and proxy logs.
3. **Differential comparison:** Computes `diff` outputs comparing the unmodified and tampered server logs and client logs, then opens all seven files in `less` for inspection.

## 4. Attack mechanism

This attack escalates Terrapin prefix truncation by exploiting a state-machine vulnerability in AsyncSSH 2.13.2 (CVE-2023-46445):

1. **Unauthenticated `EXT_INFO` injection:** Before `NEWKEYS` is exchanged and encryption is activated, the MitM proxy injects a crafted `SSH_MSG_EXT_INFO` message containing `server-sig-algs: chosen@attacker.com` toward the client. Because AsyncSSH 2.13.2 fails to reject unauthenticated `EXT_INFO` messages during the handshake, the client processes the injected extensions immediately and increments its receive sequence counter (`C.Rcv`) by 1.
2. **Sequence-number realignment via prefix truncation:** After `NEWKEYS` activates the secure channel, the server transmits its genuine encrypted `SSH_MSG_EXT_INFO` packet. The proxy deletes this packet from the encrypted stream. Because `C.Rcv` was already incremented by 1 during the handshake, the client's receive counter realigns with the server's send counter (`S.Snd`) for all subsequent encrypted messages.
3. **Silent continuation:** MAC verification succeeds on all following packets, so neither peer detects the substitution, and the client retains the attacker-supplied extension values.

## 5. Recorded result

The preserved client diff (`logs/terrapin-artifacts-client.txt.diff`) records the exact divergence between the direct connection (`<`, port 2200) and the proxied connection (`>`, port 2201):

```diff
8,11c8,11
< INFO:asyncssh:Opening SSH connection to 127.0.0.1, port 2200
< INFO:asyncssh:[conn=0] Connected to SSH server at 127.0.0.1, port 2200
< INFO:asyncssh:[conn=0]   Local address: 127.0.0.1, port 50796
< INFO:asyncssh:[conn=0]   Peer address: 127.0.0.1, port 2200
---
> INFO:asyncssh:Opening SSH connection to 127.0.0.1, port 2201
> INFO:asyncssh:[conn=0] Connected to SSH server at 127.0.0.1, port 2201
> INFO:asyncssh:[conn=0]   Local address: 127.0.0.1, port 33768
> INFO:asyncssh:[conn=0]   Peer address: 127.0.0.1, port 2201
44d43
< DEBUG:asyncssh:[conn=0] Completed key exchange
46,47c45,46
< DEBUG:asyncssh:[conn=0]   global-requests-ok: 
< DEBUG:asyncssh:[conn=0]   server-sig-algs: sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,ssh-ed25519,ssh-ed448,ecdsa-sha2-nistp521,ecdsa-sha2-nistp384,ecdsa-sha2-nistp256,ecdsa-sha2-1.3.132.0.10,rsa-sha2-256,rsa-sha2-512,ssh-rsa-sha224@ssh.com,ssh-rsa-sha256@ssh.com,ssh-rsa-sha384@ssh.com,ssh-rsa-sha512@ssh.com,ssh-rsa,ssh-dss,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,ssh-ed25519,ssh-ed448,ecdsa-sha2-nistp521,ecdsa-sha2-nistp384,ecdsa-sha2-nistp256,ecdsa-sha2-1.3.132.0.10,rsa-sha2-256,rsa-sha2-512,ssh-rsa-sha224@ssh.com,ssh-rsa-sha256@ssh.com,ssh-rsa-sha384@ssh.com,ssh-rsa-sha512@ssh.com,ssh-rsa
---
> DEBUG:asyncssh:[conn=0]   server-sig-algs: chosen@attacker.com
> DEBUG:asyncssh:[conn=0] Completed key exchange
60d58
< DEBUG:asyncssh:[conn=0, chan=0] Reading from channel started
62a61
> DEBUG:asyncssh:[conn=0, chan=0] Reading from channel started
67c66
< Connecting to 127.0.0.1:2200 as victim
---
> Connecting to 127.0.0.1:2201 as victim
```

| Observation | Unmodified connection (port 2200) | Attacked connection (port 2201) |
|---|---|---|
| `EXT_INFO` processing order | Received **after** `Completed key exchange` | Received **before** `Completed key exchange` |
| `global-requests-ok` extension | Present | Absent |
| `server-sig-algs` value | Full AsyncSSH server algorithm list | `chosen@attacker.com` |
| Session progression | `Reading from channel started` | `Reading from channel started` |

Two details in this diff provide direct proof of the exploit:

* **Extension substitution:** The genuine server-advertised `server-sig-algs` list and `global-requests-ok` entry disappear completely in the attacked run and are replaced by `chosen@attacker.com`.
* **Pre-`NEWKEYS` acceptance:** In the normal log, `Completed key exchange` precedes the parsed extensions. In the attacked log, `server-sig-algs: chosen@attacker.com` is logged *before* `Completed key exchange`, confirming that the client processed the attacker's unauthenticated packet during the handshake.

## 6. Evidence scope and conclusion

All seven raw log and diff files produced by the official evaluation script are preserved in `logs/`, alongside the launcher and MitM proxy implementation in `scripts/`. This evidence directly validates Claim C3 from the USENIX Security '24 paper and artifact appendix: an active MitM attacker can exploit the combination of Terrapin prefix truncation and AsyncSSH 2.13.2's permissive handshake state machine to inject arbitrary `EXT_INFO` parameters without disrupting the SSH session.

As noted in the paper, this specific escalation relies on the AsyncSSH implementation flaw (patched in AsyncSSH 2.14.1) in addition to the underlying Terrapin protocol weakness, and therefore does not generalize as an arbitrary extension injection against implementations that strictly reject pre-`NEWKEYS` `EXT_INFO` messages.