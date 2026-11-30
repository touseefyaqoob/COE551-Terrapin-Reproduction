# Per-cell evidence

Every row is taken from one log. `evidence/` contains the full cleaned
excerpt; `logs/` contains the original bytes. The `symbol` column maps
the log outcome onto the paper's legend.

## Old implementations vs OpenSSH 9.5p1 server (paper baseline)

| run id | client | symbol | paper | outcome | log evidence |
| --- | --- | --- | --- | --- | --- |
| `run_1_1_1` | AsyncSSH 2.13.2 | T* | ✅ | TIMEOUT | INFO:asyncssh:[conn=0] Login timeout expired |
| `run_1_1_2` | Dropbear 2022.83 | ✅ | ✅ | BREAK | dbclient: Connection to victim@127.0.0.1:2201 exited: Integrity error (bad packet size 74919509) |
| `run_1_1_3` | libssh 0.10.5 | ✅ | ✅ | BREAK | Connection failed : read_packet(): Packet len too high(1553209769 5c9419a9) |
| `run_1_1_4` | OpenSSH 9.4p1 | ✅ | - | BREAK | Bad packet length 810699659. |
| `run_1_1_5` | OpenSSH 9.5p1 | ✅ | ✅ | BREAK | Bad packet length 2903757734. |
| `run_1_1_6` | PuTTY 0.79 | ✅ | ✅ | BREAK | FATAL ERROR: Incorrect MAC received on packet |
| `run_2_1_1` | AsyncSSH 2.13.2 | T | T | TIMEOUT | SSH connection failed: Login timeout expired |
| `run_2_1_2` | Dropbear 2022.83 | ✅ | ✅ | BREAK | dbclient: Connection to victim@127.0.0.1:2201 exited: Integrity error (bad packet size 687095729) |
| `run_2_1_3` | libssh 0.10.5 | T | T | TIMEOUT | Connection failed : Timeout connecting to 127.0.0.1 |
| `run_2_1_4` | OpenSSH 9.4p1 | R | - | ROLL | incoming seqnr wraps around |
| `run_2_1_5` | OpenSSH 9.5p1 | R | R | ROLL | incoming seqnr wraps around |
| `run_2_1_6` | PuTTY 0.79 | ✅ | ✅ | BREAK | FATAL ERROR: Incorrect MAC received on packet |
| `run_3_1_1` | AsyncSSH 2.13.2 | T | T | TIMEOUT | SSH connection failed: Login timeout expired |
| `run_3_1_2` | Dropbear 2022.83 | U | U | KEX-REJ | dbclient: Connection to victim@127.0.0.1:2201 exited: Unexpected packet type 192, expected 31 |
| `run_3_1_3` | libssh 0.10.5 | T* | T | RESET | [!] Socket connection has been reset. Closing sockets. |
| `run_3_1_4` | OpenSSH 9.4p1 | R | - | ROLL | incoming seqnr wraps around |
| `run_3_1_5` | OpenSSH 9.5p1 | R | R | ROLL | incoming seqnr wraps around |
| `run_3_1_6` | PuTTY 0.79 | ✅ | ✅ | CLOSED | FATAL ERROR: Remote side unexpectedly closed network connection |
| `run_4_1_1` | AsyncSSH 2.13.2 | T | T | TIMEOUT | INFO:asyncssh:[conn=0] Login timeout expired |
| `run_4_1_2` | Dropbear 2022.83 | U | U | KEX-REJ | dbclient: Connection to victim@127.0.0.1:2201 exited: Unexpected packet type 192, expected 31 |
| `run_4_1_3` | libssh 0.10.5 | T* | T | RESET | [!] Socket connection has been reset. Closing sockets. |
| `run_4_1_4` | OpenSSH 9.4p1 | R | - | ROLL | kex protocol error: type 9 seq 2 |
| `run_4_1_5` | OpenSSH 9.5p1 | R* | R | ROLL | kex protocol error: type 9 seq 2 |
| `run_4_1_6` | PuTTY 0.79 | ✅ | ✅ | CLOSED | FATAL ERROR: Remote side unexpectedly closed network connection |

## New clients vs OpenSSH 9.5p1 (old) server

| run id | client | symbol | paper | outcome | log evidence |
| --- | --- | --- | --- | --- | --- |
| `run_1_1_7` | AsyncSSH 2.24.1 | ✅ | - | BREAK | INFO:asyncssh:[conn=0] Sending disconnect: Max packet size exceeded (2) |
| `run_1_1_8` | Dropbear 2026.94 | ✅ | - | BREAK | dbclient: Connection to victim@127.0.0.1:2201 exited: Integrity error (bad packet size 1790264175) |
| `run_1_1_9` | libssh 0.12.2 | ✅ | - | BREAK | Connection failed : read_packet(): Packet len too high(4049709748 f161aab4) |
| `run_1_1_10` | OpenSSH 10.6p2 | ✅ | - | BREAK | Bad packet length 1431410428. |
| `run_1_1_11` | PuTTY 0.85 | ✅ | - | BREAK | FATAL ERROR: Incorrect MAC received on packet |

## New clients vs OpenSSH 10.6p2 (new) server

| run id | client | symbol | paper | outcome | log evidence |
| --- | --- | --- | --- | --- | --- |
| `run_1_1_7` | AsyncSSH 2.24.1 | S | - | STRICT | INFO:asyncssh:[conn=0] Sending disconnect: Strict key exchange violation: unexpected packet type 2 received (2) |
| `run_1_1_8` | Dropbear 2026.94 | U | - | KEX-REJ | dbclient: Connection to victim@127.0.0.1:2201 exited: Unexpected packet type 2, expected 31 |
| `run_1_1_9` | libssh 0.12.2 | S | - | STRICT | Connection failed : Received unexpected packets in strict KEX mode. |
| `run_1_1_10` | OpenSSH 10.6p2 | ? | - | NO-ERR | - |
| `run_1_1_11` | PuTTY 0.85 | S | - | STRICT | FATAL ERROR: Received unexpected packet when expecting ECDH reply, type 2 (SSH2_MSG_IGNORE) |
| `run_2_1_7` | AsyncSSH 2.24.1 | S | - | STRICT | INFO:asyncssh:[conn=0] Connection failure: Strict key exchange violation: unexpected packet type 2 received |
| `run_2_1_8` | Dropbear 2026.94 | U | - | KEX-REJ | dbclient: Connection to victim@127.0.0.1:2201 exited: Unexpected packet type 2, expected 31 |
| `run_2_1_9` | libssh 0.12.2 | ? | - | NO-ERR | - |
| `run_2_1_10` | OpenSSH 10.6p2 | ? | - | RESET | [!] Socket connection has been reset. Closing sockets. |
| `run_2_1_11` | PuTTY 0.85 | ? | - | RESET | [!] Socket connection has been reset. Closing sockets. |
| `run_3_1_7` | AsyncSSH 2.24.1 | S | - | STRICT | INFO:asyncssh:[conn=0] Sending disconnect: Strict key exchange violation: unexpected packet type 9 received (2) |
| `run_3_1_8` | Dropbear 2026.94 | U | - | KEX-REJ | dbclient: Connection to victim@127.0.0.1:2201 exited: Unexpected packet type 192, expected 31 |
| `run_3_1_9` | libssh 0.12.2 | ? | - | RESET | [!] Socket connection has been reset. Closing sockets. |
| `run_3_1_10` | OpenSSH 10.6p2 | ? | - | NO-ERR | - |
| `run_3_1_11` | PuTTY 0.85 | ? | - | NO-ERR | - |
| `run_4_1_7` | AsyncSSH 2.24.1 | S | - | STRICT | INFO:asyncssh:[conn=0] Connection failure: Strict key exchange violation: unexpected packet type 9 received |
| `run_4_1_8` | Dropbear 2026.94 | U | - | KEX-REJ | dbclient: Connection to victim@127.0.0.1:2201 exited: Unexpected packet type 192, expected 31 |
| `run_4_1_9` | libssh 0.12.2 | ? | - | RESET | [!] Socket connection has been reset. Closing sockets. |
| `run_4_1_10` | OpenSSH 10.6p2 | ? | - | RESET | [!] Socket connection has been reset. Closing sockets. |
| `run_4_1_11` | PuTTY 0.85 | ? | - | EMPTY | - |
