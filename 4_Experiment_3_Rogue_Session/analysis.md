# AsyncSSH Rogue Session Attack Analysis

## Observation
By analyzing the server and client logs, we observed a change in the authenticated identity. In the unmodified connection, the session logged in as the expected `victim` account. In the attacked connection, the session was manipulated to authenticate under the `attacker` account instead.

## Impact
This demonstrates a severe escalation where an attacker can forward their own authenticated session into the victim's connection. This specific attack relies on both the Terrapin sequence number manipulation and an additional AsyncSSH implementation flaw, assuming the attacker already has an account on the server.
