# LogSentinel — Synthetic Security Log Datasets

This directory contains deterministic, controlled synthetic laboratory log datasets for testing defensive log collection, parsing, event correlation, and threat detection.

> **Safety Notice**: All log entries are completely synthetic. No actual network scans, authentication attacks, or system exploitation occurred to generate these files. All IP addresses use RFC 1918 private networking ranges.

---

## Dataset Overview & Expected Security Behavior

### 1. `auth_normal.log` — Normal Baseline Traffic
- **Purpose**: Represents clean, benign system authentication activity.
- **Source IPs**: `192.168.1.50`, `192.168.1.51`
- **Target Users**: `parth`, `devops`, `root`
- **Services**: `systemd-logind`, `sshd`, `sudo`, `CRON`
- **Expected Alert Count**: `0` alerts
- **Expected Rule Matches**: None (Clean Baseline)

---

### 2. `auth_bruteforce.log` — SSH Brute-Force Simulation
- **Purpose**: Tests SSH brute-force detection (`RULE_01`) across threshold boundaries.
- **Sequences**:
  - `192.168.1.105`: 3 failures (Below threshold $\rightarrow$ 0 alerts)
  - `192.168.1.110`: 6 failures (At/above HIGH threshold $\rightarrow$ **HIGH** alert)
  - `192.168.1.150`: 16 failures (At/above CRITICAL threshold $\rightarrow$ **CRITICAL** alert)
- **Target Users**: `devuser`, `admin`, `root`
- **Expected Rules**: `RULE_01` (SSH Brute-Force Detection)

---

### 3. `auth_spray.log` — Multi-Account Password Spraying Simulation
- **Purpose**: Tests multi-account password spray detection (`RULE_03`).
- **Sequences**:
  - `10.0.4.10`: 2 distinct usernames (`userA`, `userB`) (Below threshold $\rightarrow$ 0 alerts)
  - `10.0.4.50`: 5 distinct usernames (`alice`, `bob`, `charlie`, `david`, `admin`, `sysadmin`, `service`) within 1 minute ($\ge 3$ distinct users threshold $\rightarrow$ **CRITICAL** alert)
- **Expected Rules**: `RULE_03` (Multi-Account Password Spray)

---

### 4. `auth_sudo_abuse.log` — Suspicious Sudo Activity Simulation
- **Purpose**: Tests sudo failure detection (`RULE_04`) across severity thresholds.
- **Sequences**:
  - `parth`: Normal sudo execution (`/usr/bin/apt update`) $\rightarrow$ 0 alerts
  - `tempuser`: 1 failed sudo attempt $\rightarrow$ **MEDIUM** alert
  - `guest`: 3 failed sudo attempts in 1 minute ($\ge 3$ failures threshold $\rightarrow$ **HIGH** alert)
- **Expected Rules**: `RULE_04` (Suspicious Sudo Activity)

---

### 5. `auth_mixed_attack.log` — Multi-Vector Attack Simulation
- **Purpose**: Combines multiple threat vectors into a single sequential timeline.
- **Vectors Tested**:
  1. `192.168.1.200`: SSH Brute-Force (`admin` user) $\rightarrow$ `RULE_01` (**HIGH**)
  2. `192.168.1.200`: Successful authentication after repeated failures (`admin` user) $\rightarrow$ `RULE_02` (**HIGH**)
  3. `10.0.5.99`: Multi-account password spray (`user1`-`user4`) $\rightarrow$ `RULE_03` (**CRITICAL**)
  4. `analyst`: Suspicious sudo failures ($\ge 3$ attempts) $\rightarrow$ `RULE_04` (**HIGH**)
  5. `172.16.0.50`: Intense SSH brute-force (16 attempts) $\rightarrow$ `RULE_01` (**CRITICAL**)
  6. System-Wide: System authentication failure spike ($>20$ failures) $\rightarrow$ `RULE_05` (**MEDIUM**)
