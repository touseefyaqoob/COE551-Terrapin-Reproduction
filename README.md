# COE 551: Terrapin Attack Reproduction (CVE-2023-48795)

**Team Members:** [Insert M1 Name], [Insert M2 Name], [Insert M3 Name]
**Course:** COE 551 

This repository contains the reproduction artifacts, offline benchmark logs, and analytical data for the Terrapin Attack (CVE-2023-48795). The project demonstrates how prefix truncation and sequence number manipulation can be used to silently downgrade SSH connection security or hijack sessions entirely. 

## Repository Navigation & Presentation Logs

We have isolated each phase of our reproduction into dedicated directories. During the presentation, these directories serve as our "live" demonstration logs, isolating the exact `diff` changes that prove the attacks succeeded.

*   **[1_Environment_Setup](./1_Environment_Setup/)**
    *   Contains our `setup_notes.md` detailing the Docker network configurations and dependencies used to create the isolated attacker, client, and server environments.
*   **[2_Experiment_1_ChaCha20_Downgrade](./2_Experiment_1_ChaCha20_Downgrade/)**
    *   **Objective:** Demonstrates the silent removal of the `EXT_INFO` packet to disable keystroke timing protection[cite: 1, 3].
    *   **Focus:** Shows how ChaCha20-Poly1305 is perfectly exploitable with a 100% success rate because it uses the manipulated sequence number directly for its integrity math[cite: 1, 3]. 
*   **[3_Experiment_2_Rogue_Extension](./3_Experiment_2_Rogue_Extension/)**
    *   **Objective:** Exploits a specific coding bug in the AsyncSSH client to force it to accept a malicious, attacker-chosen extension packet[cite: 1, 3].
*   **[4_Experiment_3_Rogue_Session](./4_Experiment_3_Rogue_Session/)**
    *   **Objective:** Exploits an AsyncSSH server vulnerability to hand a victim the keys to the attacker's shell account, allowing the attacker to secretly monitor keystrokes[cite: 1, 3].
*   **[5_Experiment_4_CBC_EtM_Probabilistic](./5_Experiment_4_CBC_EtM_Probabilistic/)** *(Offline Benchmark)*
    *   **Objective:** Contrasts the ChaCha20 attack by testing the probabilistic nature of the CBC-EtM encryption mode[cite: 1, 3]. 
    *   **Focus:** Showcases our overnight batch trials comparing the 0.03% success rate using an `UNKNOWN` message injection against the 83.8% success rate using a larger `PING` injection[cite: 1, 3].
*   **[6_Statistical_Reproduction](./6_Statistical_Reproduction/)**
    *   **Objective:** Validates the original authors' data-processing pipeline by feeding their provided sample batch into the `scan_util.py` script and recalculating the global vulnerability percentages from their aggregate data[cite: 1, 3].

## Core Technical Concepts Analyzed

Beyond the practical exploits logged above, our presentation covers a critical evaluation of the protocol's theoretical vulnerabilities:
1.  **Encryption-Mode Discrepancies:** Why AES-GCM remains immune to Terrapin by utilizing a hidden internal counter instead of the SSH sequence number[cite: 1, 3].
2.  **Empty `SERVICE_ACCEPT` Quirks:** How dangerously relaxed clients (like OpenSSH and PuTTY) accept scrambled, blank permission slips, enabling the CBC-EtM downgrade[cite: 1, 3].
3.  **Mitigation & Full-Transcript MACs:** An evaluation of the authors' proposed defense mechanism, which demands a tamper-proof master receipt of all setup-phase packets to prevent invisible box injections[cite: 1, 3].
