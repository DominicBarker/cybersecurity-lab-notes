#!/usr/bin/env python3
"""
Linux Auth Log Analyzer
=======================
A small, dependency-free triage tool for Ubuntu/Debian /var/log/auth.log.

What it does
------------
1. Parses every line of a syslog-style auth log into (timestamp, host, program, message).
2. Tracks SSH authentication: accepted logins and failed attempts, grouped by source IP.
3. Flags SSH brute-force sources: any IP with >= --threshold failed attempts (default 5),
   and raises the severity if that same IP later logged in successfully
   (a possible successful brute force -> MITRE ATT&CK T1110.001).
4. Flags suspicious sudo commands (reading /etc/shadow, piping downloads to a shell,
   adding users, opening shells, etc.) -> T1548.003 / T1003.008.
5. Flags account and privilege changes: useradd, usermod group additions,
   password changes -> T1136.001 / T1098.

Usage
-----
    python3 auth_log_analyzer.py sample_auth.log
    python3 auth_log_analyzer.py sample_auth.log --threshold 3 --out report.md

Standard library only - no pip installs required.
"""

import argparse
import ipaddress
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime

# ---------------------------------------------------------------------------
# Regular expressions for the log formats we care about.
# A typical Ubuntu auth.log line looks like:
#   Dec 14 22:14:09 web01 sshd[1902]: Failed password for invalid user admin from 203.0.113.45 port 40122 ssh2
# ---------------------------------------------------------------------------
LINE_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})))\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<prog>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<msg>.*)$"
)

SSH_FAILED_RE = re.compile(
    r"Failed (?P<method>password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port \d+"
)
SSH_ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port \d+"
)
SUDO_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s+TTY=(?P<tty>\S*)\s*;\s*PWD=(?P<pwd>\S*)\s*;\s*"
    r"USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$"
)
SUDO_FAIL_RE = re.compile(r"^\s*(?P<user>\S+)\s*:\s+.*(?:authentication failure|incorrect password)")
USERADD_RE = re.compile(r"new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)")
USERMOD_GROUP_RE = re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")
USERDEL_RE = re.compile(r"delete user '(?P<user>[^']+)'")
PASSWD_RE = re.compile(r"password changed for (?P<user>\S+)")

PRIVILEGED_GROUPS = {"sudo", "wheel", "admin", "root", "adm"}

# (pattern, short reason, severity) - checked against every sudo COMMAND.
SUSPICIOUS_SUDO_PATTERNS = [
    (re.compile(r"/etc/(shadow|gshadow|sudoers)\b"), "reads or edits credential/privilege files", "HIGH"),
    (re.compile(r"\b(curl|wget)\b.*\|\s*(ba|z|da)?sh\b"), "downloads and pipes a remote script to a shell", "CRITICAL"),
    (re.compile(r"\b(nc|ncat|netcat|socat)\b"), "network tool often used for reverse shells", "HIGH"),
    (re.compile(r"(?:^|(?:;|&&|\|\||\|)\s*|-c\s+[\x27\"]?)(?:/\S*/)?(useradd|adduser|usermod|visudo|passwd)\b"), "changes accounts or sudo privileges", "HIGH"),
    (re.compile(r"\bchmod\s+(\+s|[0-7]?[4-7][0-7]{3})\b"), "sets SUID bit or world-writable permissions", "HIGH"),
    (re.compile(r"\bbase64\s+(-d|--decode)\b"), "decodes an obfuscated payload", "MEDIUM"),
    (re.compile(r"\b(ba|z)?sh\s+-i\b|\bpython3?\s+-c\b.*pty"), "interactive shell / TTY upgrade", "MEDIUM"),
    (re.compile(r"\bhistory\s+-c\b|>\s*/var/log/"), "clears history or tampers with logs", "HIGH"),
    (re.compile(r"authorized_keys"), "modifies SSH authorized_keys (persistence)", "HIGH"),
    (re.compile(r"\bcrontab\b"), "edits scheduled tasks (possible persistence)", "MEDIUM"),
]

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


# RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
# Python marks them "private", but in sample logs they stand in for real internet
# addresses, so we treat them as external.
DOCUMENTATION_NETS = [ipaddress.ip_network(n) for n in
                     ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def is_external_ip(ip):
    """Return True if the IP is public/internet-facing (not LAN, loopback, or link-local)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if any(addr in net for net in DOCUMENTATION_NETS if net.version == addr.version):
        return True
    return not (addr.is_private or addr.is_loopback or addr.is_link_local)


def analyze(path, threshold=5):
    """Read the log file and return a dictionary of findings."""
    findings = {
        "file": path,
        "threshold": threshold,
        "total_lines": 0,
        "parsed_lines": 0,
        "unparsed_lines": 0,
        "ssh_failed": [],
        "ssh_accepted": [],
        "sudo_commands": [],
        "sudo_failures": [],
        "account_changes": [],
        "alerts": [],
    }
    failed_by_ip = defaultdict(list)
    accepted_by_ip = defaultdict(list)

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for lineno, raw in enumerate(fh, start=1):
            raw = raw.rstrip("\n")
            if not raw.strip():
                continue
            findings["total_lines"] += 1
            m = LINE_RE.match(raw)
            if not m:
                findings["unparsed_lines"] += 1
                continue
            findings["parsed_lines"] += 1
            prog = m.group("prog")
            msg = m.group("msg")
            ts = m.group("ts")
            host = m.group("host")

            # ---- SSH events -------------------------------------------------
            if prog in ("sshd", "sshd-session"):
                fm = SSH_FAILED_RE.search(msg)
                if fm:
                    ev = {"line": lineno, "ts": ts, "host": host, "user": fm.group("user"),
                          "ip": fm.group("ip"), "invalid_user": "invalid user" in msg}
                    findings["ssh_failed"].append(ev)
                    failed_by_ip[ev["ip"]].append(ev)
                    continue
                am = SSH_ACCEPTED_RE.search(msg)
                if am:
                    ev = {"line": lineno, "ts": ts, "host": host, "user": am.group("user"),
                          "ip": am.group("ip"), "method": am.group("method")}
                    findings["ssh_accepted"].append(ev)
                    accepted_by_ip[ev["ip"]].append(ev)
                    continue

            # ---- sudo events ------------------------------------------------
            if prog == "sudo":
                sm = SUDO_RE.match(msg)
                if sm:
                    ev = {"line": lineno, "ts": ts, "host": host, "user": sm.group("user"),
                          "target": sm.group("target"), "pwd": sm.group("pwd"),
                          "cmd": sm.group("cmd").strip()}
                    findings["sudo_commands"].append(ev)
                    for pattern, reason, severity in SUSPICIOUS_SUDO_PATTERNS:
                        if pattern.search(ev["cmd"]):
                            findings["alerts"].append({
                                "severity": severity, "category": "Suspicious sudo",
                                "ts": ts, "line": lineno,
                                "detail": f"{ev['user']} ran sudo as {ev['target']}: `{ev['cmd']}` - {reason}",
                                "mitre": "T1548.003 Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
                            })
                            break
                    continue
                if SUDO_FAIL_RE.match(msg):
                    findings["sudo_failures"].append({"line": lineno, "ts": ts, "msg": msg})
                    continue

            # ---- account / group changes ------------------------------------
            if prog in ("useradd", "adduser"):
                um = USERADD_RE.search(msg)
                if um:
                    findings["account_changes"].append({
                        "line": lineno, "ts": ts, "kind": "user created",
                        "user": um.group("user"), "detail": msg})
                    findings["alerts"].append({
                        "severity": "MEDIUM", "category": "Account change", "ts": ts, "line": lineno,
                        "detail": f"New local user created: {um.group('user')} (UID {um.group('uid')})",
                        "mitre": "T1136.001 Create Account: Local Account",
                    })
            elif prog == "usermod":
                gm = USERMOD_GROUP_RE.search(msg)
                if gm:
                    group = gm.group("group")
                    user = gm.group("user")
                    privileged = group in PRIVILEGED_GROUPS
                    findings["account_changes"].append({
                        "line": lineno, "ts": ts, "kind": "group membership added",
                        "user": user, "detail": msg})
                    # usermod logs both a "group" and a "shadow group" line; keep one alert per pair.
                    already = any(a["category"] == "Privilege change" and f"User {user} " in a["detail"]
                                  and f"'{group}'" in a["detail"] for a in findings["alerts"])
                    if not already:
                        findings["alerts"].append({
                            "severity": "HIGH" if privileged else "LOW",
                            "category": "Privilege change", "ts": ts, "line": lineno,
                            "detail": f"User {user} added to group '{group}'"
                                      + (" (privileged group)" if privileged else ""),
                            "mitre": "T1098 Account Manipulation",
                        })
            elif prog == "userdel":
                dm = USERDEL_RE.search(msg)
                if dm:
                    findings["account_changes"].append({"line": lineno, "ts": ts, "kind": "user deleted",
                                                        "user": dm.group("user"), "detail": msg})
            elif prog == "passwd":
                pm = PASSWD_RE.search(msg)
                if pm:
                    findings["account_changes"].append({"line": lineno, "ts": ts, "kind": "password changed",
                                                        "user": pm.group("user"), "detail": msg})

    # ---- brute-force correlation -------------------------------------------
    findings["failed_by_ip"] = {ip: len(evs) for ip, evs in failed_by_ip.items()}
    findings["brute_force_ips"] = []
    for ip, evs in failed_by_ip.items():
        if len(evs) < threshold:
            continue
        users = sorted({e["user"] for e in evs})
        later_success = [a for a in accepted_by_ip.get(ip, []) if a["line"] > evs[0]["line"]]
        severity = "CRITICAL" if later_success else "HIGH"
        entry = {
            "ip": ip, "failures": len(evs), "users": users,
            "first": evs[0]["ts"], "last": evs[-1]["ts"],
            "external": is_external_ip(ip),
            "success_after": later_success, "severity": severity,
        }
        findings["brute_force_ips"].append(entry)
        detail = (f"{len(evs)} failed SSH logins from {ip} "
                  f"({'external' if entry['external'] else 'internal'}) between {evs[0]['ts']} and {evs[-1]['ts']}; "
                  f"targeted users: {', '.join(users)}")
        if later_success:
            s = later_success[0]
            detail += f". SUCCESSFUL login as '{s['user']}' from the same IP at {s['ts']} - possible compromise"
        findings["alerts"].append({
            "severity": severity, "category": "SSH brute force", "ts": evs[0]["ts"],
            "line": evs[0]["line"], "detail": detail,
            "mitre": "T1110.001 Brute Force: Password Guessing",
        })

    # Successful external logins not tied to a brute-force burst are still worth a look.
    flagged_ips = {b["ip"] for b in findings["brute_force_ips"]}
    for ev in findings["ssh_accepted"]:
        if is_external_ip(ev["ip"]) and ev["ip"] not in flagged_ips:
            findings["alerts"].append({
                "severity": "MEDIUM", "category": "External SSH login", "ts": ev["ts"], "line": ev["line"],
                "detail": f"Successful {ev['method']} login for {ev['user']} from external IP {ev['ip']}",
                "mitre": "T1078 Valid Accounts",
            })

    findings["alerts"].sort(key=lambda a: (SEVERITY_ORDER.get(a["severity"], 9), a["line"]))
    return findings


def severity_counts(alerts):
    c = Counter(a["severity"] for a in alerts)
    return {s: c.get(s, 0) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}


def print_summary(f):
    """Print a crisp console triage summary."""
    bar = "=" * 68
    print(bar)
    print(" LINUX AUTH LOG TRIAGE SUMMARY")
    print(bar)
    print(f" Log file             : {f['file']}")
    print(f" Lines parsed         : {f['parsed_lines']} of {f['total_lines']}")
    print(f" SSH accepted logins  : {len(f['ssh_accepted'])}")
    print(f" SSH failed logins    : {len(f['ssh_failed'])}")
    print(f" sudo commands        : {len(f['sudo_commands'])}")
    print(f" Account changes      : {len(f['account_changes'])}")
    print(f" Brute-force threshold: {f['threshold']} failures per source IP")
    print("-" * 68)
    print(" Failed SSH attempts by source IP:")
    if f["failed_by_ip"]:
        for ip, n in sorted(f["failed_by_ip"].items(), key=lambda kv: -kv[1]):
            tag = " <-- BRUTE FORCE" if n >= f["threshold"] else ""
            scope = "external" if is_external_ip(ip) else "internal"
            print(f"   {ip:<18} {n:>3}  ({scope}){tag}")
    else:
        print("   (none)")
    print("-" * 68)
    counts = severity_counts(f["alerts"])
    print(f" ALERTS: {len(f['alerts'])}  "
          f"[CRITICAL {counts['CRITICAL']} | HIGH {counts['HIGH']} | "
          f"MEDIUM {counts['MEDIUM']} | LOW {counts['LOW']}]")
    for i, a in enumerate(f["alerts"], start=1):
        print(f" {i}. [{a['severity']}] {a['category']} @ {a['ts']} (line {a['line']})")
        print(f"      {a['detail']}")
        print(f"      MITRE: {a['mitre']}")
    print("-" * 68)
    if counts["CRITICAL"]:
        verdict = "CRITICAL - signs of successful compromise. Escalate and begin incident response."
    elif counts["HIGH"]:
        verdict = "HIGH - suspicious activity needs analyst review."
    elif f["alerts"]:
        verdict = "REVIEW - low/medium findings only."
    else:
        verdict = "CLEAR - no suspicious authentication activity detected."
    print(f" VERDICT: {verdict}")
    print(bar)


def md_escape(text):
    return str(text).replace("|", "\\|")


def build_markdown(f):
    """Build a Markdown report suitable for labs/ in the portfolio repo."""
    counts = severity_counts(f["alerts"])
    out = []
    out.append("# Linux Auth Log Analysis Report\n")
    out.append(f"- **Source log:** `{f['file']}`")
    out.append(f"- **Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M')} (local time)")
    out.append(f"- **Lines parsed:** {f['parsed_lines']} of {f['total_lines']}")
    out.append(f"- **Brute-force threshold:** {f['threshold']} failed attempts per source IP\n")
    out.append("## Summary\n")
    out.append("| Metric | Count |")
    out.append("|---|---|")
    out.append(f"| SSH accepted logins | {len(f['ssh_accepted'])} |")
    out.append(f"| SSH failed logins | {len(f['ssh_failed'])} |")
    out.append(f"| sudo commands executed | {len(f['sudo_commands'])} |")
    out.append(f"| Account / group changes | {len(f['account_changes'])} |")
    out.append(f"| Alerts (Critical / High / Medium / Low) | {len(f['alerts'])} "
               f"({counts['CRITICAL']} / {counts['HIGH']} / {counts['MEDIUM']} / {counts['LOW']}) |\n")

    out.append("## Alerts\n")
    if f["alerts"]:
        out.append("| # | Severity | Category | Time | Line | Detail | MITRE ATT&CK |")
        out.append("|---|---|---|---|---|---|---|")
        for i, a in enumerate(f["alerts"], start=1):
            out.append(f"| {i} | {a['severity']} | {a['category']} | {a['ts']} | {a['line']} | "
                       f"{md_escape(a['detail'])} | {a['mitre']} |")
    else:
        out.append("No alerts.")
    out.append("")

    out.append("## Failed SSH Attempts by Source IP\n")
    out.append("| Source IP | Failures | Scope | Brute force? |")
    out.append("|---|---|---|---|")
    for ip, n in sorted(f["failed_by_ip"].items(), key=lambda kv: -kv[1]):
        out.append(f"| {ip} | {n} | {'external' if is_external_ip(ip) else 'internal'} | "
                   f"{'YES' if n >= f['threshold'] else 'no'} |")
    out.append("")

    out.append("## Successful SSH Logins\n")
    out.append("| Time | User | Source IP | Method |")
    out.append("|---|---|---|---|")
    for e in f["ssh_accepted"]:
        out.append(f"| {e['ts']} | {e['user']} | {e['ip']} | {e['method']} |")
    out.append("")

    out.append("## sudo Commands\n")
    out.append("| Time | User | As | Command |")
    out.append("|---|---|---|---|")
    for e in f["sudo_commands"]:
        out.append(f"| {e['ts']} | {e['user']} | {e['target']} | `{md_escape(e['cmd'])}` |")
    out.append("")

    out.append("## Account and Group Changes\n")
    if f["account_changes"]:
        out.append("| Time | Change | User | Detail |")
        out.append("|---|---|---|---|")
        for e in f["account_changes"]:
            out.append(f"| {e['ts']} | {e['kind']} | {e['user']} | {md_escape(e['detail'])} |")
    else:
        out.append("None observed.")
    out.append("")

    out.append("## Recommended Next Steps\n")
    out.append("1. Confirm with the system owner whether any flagged sudo commands or new accounts were authorized.")
    out.append("2. If a brute-force source later logged in successfully, treat the account as compromised: "
               "disable it, rotate credentials and SSH keys, and review commands run in that session.")
    out.append("3. Check for persistence: new users, new sudo group members, `authorized_keys`, cron jobs.")
    out.append("4. Consider blocking the attacking IP and enforcing key-only SSH with fail2ban or equivalent.")
    out.append("")
    out.append("*Generated by auth_log_analyzer.py - DominicBarker/cybersecurity-lab-notes*")
    return "\n".join(out) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Triage a Linux auth.log for SSH brute force, suspicious sudo, and account changes.")
    parser.add_argument("logfile", help="path to an auth.log file (e.g. sample_auth.log)")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failed SSH attempts from one IP before it is flagged as brute force (default: 5)")
    parser.add_argument("--out", help="optional path to write a Markdown report (e.g. report.md)")
    args = parser.parse_args(argv)

    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    try:
        findings = analyze(args.logfile, threshold=args.threshold)
    except FileNotFoundError:
        print(f"error: file not found: {args.logfile}", file=sys.stderr)
        return 2
    except PermissionError:
        print(f"error: permission denied: {args.logfile}", file=sys.stderr)
        return 2

    print_summary(findings)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(build_markdown(findings))
        print(f" Markdown report written to: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
