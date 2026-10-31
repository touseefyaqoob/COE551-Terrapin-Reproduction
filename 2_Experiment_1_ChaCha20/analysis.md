# ChaCha20-Poly1305 Extension Downgrade Analysis

## Observation
By analyzing the packet diffs between a normal and an attacked connection, we observed the attacker successfully injecting an `SSH2_MSG_IGNORE` packet into the handshake.

## Impact
This sequence number manipulation caused the client to silently drop the `SSH2_MSG_EXT_INFO` packet containing the server's signature algorithms. The connection continued uninterrupted, proving a successful extension downgrade attack against ChaCha20-Poly1305.
