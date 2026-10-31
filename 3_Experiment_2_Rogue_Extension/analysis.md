# AsyncSSH Rogue Extension Negotiation Analysis

## Observation
By analyzing the packet diffs between the normal and attacked connections, we observed that the attacker successfully intercepted and modified the `SSH2_MSG_EXT_INFO` message. The client log showed an altered `server-sig-algs` list injected by the attacker.

## Impact
The client accepted this attacker-chosen extension information without noticing the manipulation. This proves that due to implementation flaws in AsyncSSH, an attacker can dictate the negotiated extensions, undermining the integrity of the secure channel.
