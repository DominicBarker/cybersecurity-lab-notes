# Lab 01: Ubuntu Auth Log Triage & False-Positive Tuning

- **Date:** 2026-12-25
- **Environment:** Ubuntu 26.04 LTS VM (VirtualBox), Python 3 stdlib
- **MITRE ATT&CK:** T1110.001 (Brute Force: Password Guessing), T1548.003 (Sudo and Sudo Caching)

## Goal
Run a custom Python auth log analyzer (`scripts/auth_log_analyzer.py`) against live Ubuntu authentication telemetry, verify SSH brute-force and privilege-change detections, and eliminate noisy false positives.

## Key Findings & Fixes
1. **Modern OpenSSH & systemd journal handling:** Ubuntu 26.04 logs SSH auth events under `sshd-session` in `systemd-journal` rather than classic `sshd` in `/var/log/auth.log`. Updated the parser to support both classic syslog and ISO-8601 timestamps plus both `sshd` and `sshd-session`, and added my user to `systemd-journal` so log collection runs without `sudo`.
2. **False-positive tuning (83% noise reduction):** Running `sudo journalctl ... -t useradd -t usermod` triggered 15 false-positive `HIGH` alerts because the initial `SUSPICIOUS_SUDO_PATTERNS` rule matched `useradd`/`usermod` anywhere in the command string (including arguments). Tightened the regex to match only when those binaries are actually invoked (command start, chained with `;`/`&&`/`||`/`|`, or via `-c`).

## Verified Results
- **Before tuning:** 18 `HIGH` alerts (15 false positives from `journalctl` filter flags + 3 true positives).
- **After tuning:** 3 `HIGH` alerts, 0 false positives:
  - `T1110.001`: 9 failed SSH logins from `127.0.0.1` targeting invalid user `testuser`
  - `T1548.003`: 2 real `/usr/sbin/usermod -aG systemd-journal` privilege changes
