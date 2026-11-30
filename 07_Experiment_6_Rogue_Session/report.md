# Experiment 6 — AsyncSSH Rogue Session Attack

## 1. Objective

This experiment reproduces the AsyncSSH rogue session attack (CVE-2023-46446, Section 6.2 of the paper). By combining Terrapin prefix truncation with a server-side state-machine flaw in AsyncSSH 2.13.2, an active MitM attacker who holds a valid account on the same server can silently redirect a victim's SSH login into an attacker-controlled session.

The completed run confirmed that while the client initiated a connection as `victim`, the AsyncSSH 2.13.2 server authenticated the session as `attacker` and returned `Welcome to my SSH server, attacker!` to the victim's client without triggering any protocol or integrity error.

## 2. Experimental configuration

| Parameter | Configuration |
|---|---|
| Client | AsyncSSH 2.13.2 |
| Server | AsyncSSH 2.13.2 |
| Server endpoint | 127.0.0.1:2200 |
| Client's proxy endpoint | 127.0.0.1:2201 |
| Attack variant | AsyncSSH Rogue Session Attack |
| Artifact commit ID | `9907c80fa7e4184a29ceac352947ea51a49dce6a` |
| Networking | Docker host networking |
| Client-intended username | victim |
| Injected attacker username | attacker |

In the baseline run, the client connects directly to the AsyncSSH 2.13.2 server on port 2200 as `victim`. In the attacked run, the client connects to the PoC MitM proxy on port 2201, which relays traffic to port 2200 while manipulating handshake and authentication messages.

### Recorded execution

The experiment was launched from the official artifact repository with:

```bash
bash scripts/test-asyncssh-rogue-session-attack.sh
```

The script runs automatically without interactive prompts.

### Preserved artifacts

| File | Purpose |
|---|---|
| [Experiment launcher](scripts/test-asyncssh-rogue-session-attack.sh) | Automates direct and proxied AsyncSSH 2.13.2 runs and generates log diffs |
| [Rogue session PoC](scripts/) | MitM proxy injecting `USERAUTH_REQUEST` before `NEWKEYS` and dropping client `EXT_INFO` |
| [Raw logs and diffs](logs/) | Preserved direct, proxied, proxy, and diff logs captured from `.tmp/` |
| [Terminal evidence](evidence/) | Screenshots of launcher output, server diff, and client diff |

## 3. Evaluation method

The launcher executes two isolated connection attempts using the AsyncSSH 2.13.2 client and server Docker images:

1. **Direct baseline run:** Starts the AsyncSSH 2.13.2 server on `127.0.0.1:2200`, connects the AsyncSSH 2.13.2 client as `victim`, records server and client logs, and stops the containers.
2. **Proxied attack run:** Restarts the AsyncSSH 2.13.2 server on `127.0.0.1:2200`, starts the rogue session attack proxy on `127.0.0.1:2201`, connects the client to port `2201` as `victim`, and records server, client, and proxy logs.
3. **Differential comparison:** Generates `diff` outputs comparing the unmodified and tampered server and client logs, opening all seven files in `less`.

## 4. Attack mechanism

This attack escalates Terrapin prefix truncation by exploiting a server-side state-machine vulnerability in AsyncSSH 2.13.2 (CVE-2023-46446):

1. **Pre-`NEWKEYS` authentication injection:** Before the client sends `NEWKEYS`, the MitM proxy injects a valid `SSH_MSG_USERAUTH_REQUEST` containing the `attacker` account's password credentials toward the server. Due to a state-machine flaw, AsyncSSH 2.13.2 accepts this unauthenticated request early, increments its receive sequence counter (`S.Rcv`) by 1, and defers processing until the authentication service is requested.
2. **Prefix truncation to realign sequence numbers:** Once encryption starts, the client sends its encrypted `SSH_MSG_EXT_INFO` (`global-requests-ok`) packet. The proxy deletes this packet from the client-to-server encrypted stream, bringing `S.Rcv` and `C.Snd` back into alignment so all subsequent MAC checks succeed.
3. **Authentication race avoidance:** When the client requests `ssh-userauth`, the server processes the deferred `attacker` password request first and returns `SSH_MSG_USERAUTH_SUCCESS`. The proxy delays the victim's own authentication request so the server silently ignores it, leaving the victim logged into the `attacker` account.

## 5. Recorded result

### Server diff (`logs/terrapin-artifacts-server.txt.diff`)

```diff
48a49
> INFO:asyncssh:[conn=0] Beginning auth for user attacker
50,51d50
< DEBUG:asyncssh:[conn=0] Received extension info
< DEBUG:asyncssh:[conn=0]   global-requests-ok: 
53,54c52
< INFO:asyncssh:[conn=0] Beginning auth for user victim
< DEBUG:__main__:User 'victim' has no authorized_keys file.
---
> DEBUG:__main__:User 'attacker' has no authorized_keys file.
56,60c54,57
< DEBUG:asyncssh:[conn=0] Remaining auth methods: keyboard-interactive,password
< DEBUG:asyncssh:[conn=0] Trying keyboard-interactive auth
< DEBUG:__main__:Validating password for user 'victim'.
< DEBUG:__main__:Password for user 'victim' is correct.
< INFO:asyncssh:[conn=0] Auth for user victim succeeded
---
> DEBUG:asyncssh:[conn=0] Trying password auth
> DEBUG:__main__:Validating password for user 'attacker'.
> DEBUG:__main__:Password for user 'attacker' is correct.
> INFO:asyncssh:[conn=0] Auth for user attacker succeeded
66c63
< DEBUG:asyncssh:[conn=0, chan=0] Sending 34 data bytes
---
> DEBUG:asyncssh:[conn=0, chan=0] Sending 36 data bytes
```

### Client diff (`logs/terrapin-artifacts-client.txt.diff`)

```diff
50,52d49
< DEBUG:asyncssh:[conn=0] Remaining auth methods: keyboard-interactive,password
< DEBUG:asyncssh:[conn=0] Preferred auth methods: gssapi-keyex,gssapi-with-mic,hostbased,publickey,keyboard-interactive,password
< DEBUG:asyncssh:[conn=0] Trying keyboard-interactive auth
60c57
< DEBUG:asyncssh:[conn=0, chan=0] Received 34 data bytes
---
> DEBUG:asyncssh:[conn=0, chan=0] Received 36 data bytes
67,68c64,65
< Connecting to 127.0.0.1:2200 as victim
< Welcome to my SSH server, victim!
---
> Connecting to 127.0.0.1:2201 as victim
> Welcome to my SSH server, attacker!
```

### Direct comparison

| Observation | Unmodified connection (port 2200) | Attacked connection (port 2201) |
|---|---|---|
| Client `EXT_INFO` (`global-requests-ok`) at server | Received | Absent (truncated by proxy) |
| Server authentication method | `keyboard-interactive` for `victim` | `password` for `attacker` |
| Authenticated server identity | `victim` | `attacker` |
| Channel payload size | 34 bytes | 36 bytes |
| Client terminal banner | `Welcome to my SSH server, victim!` | `Welcome to my SSH server, attacker!` |

Three specific details in these diffs confirm the full exploit chain:

* **Prefix truncation on the client-to-server channel:** `Received extension info` (`global-requests-ok`) disappears completely from the attacked server log, confirming the proxy deleted the client's first encrypted message to compensate for the injected `USERAUTH_REQUEST`.
* **Hijacked authentication path:** In the baseline run, the client negotiates `keyboard-interactive` auth as `victim`. In the attacked run, the server immediately validates the attacker's injected `password` auth request and logs `Auth for user attacker succeeded` without the client ever entering `keyboard-interactive` authentication.
* **Confirmed session redirection:** Although the client reports `Connecting to 127.0.0.1:2201 as victim`, the server returns the 36-byte banner `Welcome to my SSH server, attacker!` instead of the 34-byte `victim` banner.

## 6. Evidence scope and conclusion

All seven raw log and diff files from the official script are preserved in `logs/`, alongside the launcher and PoC scripts in `scripts/` and terminal screenshots in `evidence/`. These results directly validate Claim C4 from the USENIX Security '24 paper and artifact appendix.

As emphasized in the paper, this escalation is not a universal impact of Terrapin against every SSH server: it requires both a vulnerable encryption mode and the AsyncSSH 2.13.2 server state-machine flaw (patched in AsyncSSH 2.14.1), as well as the attacker already possessing valid credentials on the target server.