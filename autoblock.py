#!/usr/bin/env python3
"""
AutoBlock - a lightweight intrusion-prevention service (fail2ban-style).

Watches an SSH auth log, counts failed logins per source IP inside a sliding
window, and blocks offenders with iptables/ip6tables. Bans expire
automatically and escalate for repeat offenders.

Usage:
  sudo python autoblock.py run                       # live mode, follows the log
  python autoblock.py run --dry-run                  # log actions, change nothing
  python autoblock.py replay sample_auth.log --dry-run   # process a log file once
  python autoblock.py status                         # show active bans

MITRE ATT&CK: T1110 (Brute Force), T1110.001 (Password Guessing)
Only use on systems you own or administer.
"""
import argparse
import ipaddress
import json
import logging
import os
import re
import signal
import subprocess
import sys
import time
from collections import defaultdict, deque

import yaml

log = logging.getLogger("autoblock")

DEFAULT_CONFIG = {
    "log_file": "/var/log/auth.log",
    "max_retry": 5,             # failures allowed inside find_time
    "find_time": 60,            # sliding window, seconds
    "ban_time": 600,            # first ban length, seconds
    "repeat_multiplier": 2,     # ban doubles for each repeat offence
    "max_ban_time": 86400,      # cap: 24h
    "whitelist": ["127.0.0.1/32", "::1/128"],
    "chain": "AUTOBLOCK",
    "state_file": "state.json",
    "audit_log": "audit.jsonl",
}

# Each pattern must capture a named group "ip" (and optionally "user").
PATTERNS = [
    ("ssh_failed_password",
     re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+")),
    ("ssh_preauth_drop",
     re.compile(r"(?:Connection closed by|Disconnected from) authenticating user (?P<user>\S+) (?P<ip>[0-9a-fA-F:.]+) port \d+ \[preauth\]")),
]


def load_config(path):
    cfg = dict(DEFAULT_CONFIG)
    if path and os.path.exists(path):
        with open(path) as f:
            cfg.update(yaml.safe_load(f) or {})
    return cfg


# --------------------------------------------------------------------------- firewall backend
class Blocker:
    """Applies bans with iptables/ip6tables. Never uses a shell; IPs are validated first."""

    def __init__(self, chain, dry_run=False):
        self.chain, self.dry_run = chain, dry_run

    @staticmethod
    def _tool(ip):
        return "ip6tables" if ipaddress.ip_address(ip).version == 6 else "iptables"

    def _run(self, args, quiet=False):
        if self.dry_run:
            log.info("[dry-run] %s", " ".join(args))
            return True
        result = subprocess.run(args, capture_output=True, text=True)
        if result.returncode != 0 and not quiet:
            log.error("command failed: %s -> %s", " ".join(args), result.stderr.strip())
        return result.returncode == 0

    def setup(self):
        """Create our own chain, hook it into INPUT, and start from a clean slate."""
        for tool in ("iptables", "ip6tables"):
            self._run([tool, "-N", self.chain], quiet=True)           # fails harmlessly if it exists
            if self.dry_run or not self._run([tool, "-C", "INPUT", "-j", self.chain], quiet=True):
                self._run([tool, "-I", "INPUT", "1", "-j", self.chain])
            self._run([tool, "-F", self.chain])

    def block(self, ip):
        tool = self._tool(ip)
        rule = [tool, "-A", self.chain, "-s", ip, "-j", "DROP"]
        return self._run(rule)

    def unblock(self, ip):
        tool = self._tool(ip)
        return self._run([tool, "-D", self.chain, "-s", ip, "-j", "DROP"], quiet=True)


# --------------------------------------------------------------------------- detection engine
class AutoBlocker:
    def __init__(self, cfg, blocker):
        self.cfg, self.blocker = cfg, blocker
        self.attempts = defaultdict(deque)     # ip -> timestamps of recent failures
        self.bans = {}                         # ip -> {"expires", "duration", "strike"}
        self.strikes = defaultdict(int)        # ip -> number of past bans
        self.whitelist = [ipaddress.ip_network(n, strict=False) for n in cfg["whitelist"]]
        self._auto_whitelist_current_ssh_session()

    def _auto_whitelist_current_ssh_session(self):
        """Avoid locking yourself out: never ban the IP you are SSH'd in from."""
        parts = os.environ.get("SSH_CLIENT", "").split()
        if parts:
            try:
                self.whitelist.append(ipaddress.ip_network(parts[0]))
                log.info("auto-whitelisted current SSH client %s", parts[0])
            except ValueError:
                pass

    def is_whitelisted(self, ip):
        addr = ipaddress.ip_address(ip)
        return any(addr.version == n.version and addr in n for n in self.whitelist)

    # ---- state persistence
    def load_state(self, now=None):
        now = now or time.time()
        path = self.cfg["state_file"]
        if not os.path.exists(path):
            return
        with open(path) as f:
            state = json.load(f)
        self.strikes.update(state.get("strikes", {}))
        for ip, info in state.get("bans", {}).items():
            if info["expires"] > now and self.blocker.block(ip):   # re-apply still-active bans
                self.bans[ip] = info
        log.info("restored %d active ban(s) from state", len(self.bans))

    def save_state(self):
        tmp = self.cfg["state_file"] + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"bans": self.bans, "strikes": dict(self.strikes)}, f, indent=2)
        os.replace(tmp, self.cfg["state_file"])                    # atomic write

    def audit(self, action, ip, **extra):
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "action": action, "ip": ip, **extra}
        with open(self.cfg["audit_log"], "a") as f:
            f.write(json.dumps(entry) + "\n")                      # json escapes attacker-controlled text

    # ---- core logic
    def handle_line(self, line, now=None):
        now = now if now is not None else time.time()
        for name, pattern in PATTERNS:
            m = pattern.search(line)
            if not m:
                continue
            ip = m.group("ip")
            try:
                ipaddress.ip_address(ip)                            # reject anything that is not a real IP
            except ValueError:
                return None
            if self.is_whitelisted(ip) or ip in self.bans:
                return None
            window = self.attempts[ip]
            window.append(now)
            while window and now - window[0] > self.cfg["find_time"]:
                window.popleft()
            if len(window) >= self.cfg["max_retry"]:
                return self.ban(ip, name, m.group("user")[:32], now)
            return None
        return None

    def ban(self, ip, rule, user, now):
        strikes = self.strikes[ip]
        duration = min(self.cfg["ban_time"] * self.cfg["repeat_multiplier"] ** strikes,
                       self.cfg["max_ban_time"])
        if not self.blocker.block(ip):
            return None
        self.bans[ip] = {"expires": now + duration, "duration": duration, "strike": strikes + 1}
        self.strikes[ip] += 1
        self.attempts.pop(ip, None)
        log.warning("BANNED %s for %ss (offence #%d, rule=%s)", ip, duration, strikes + 1, rule)
        self.audit("ban", ip, rule=rule, user=user, duration=duration, strike=strikes + 1)
        self.save_state()
        return ip

    def expire(self, now=None):
        now = now if now is not None else time.time()
        for ip, info in list(self.bans.items()):
            if info["expires"] <= now:
                self.blocker.unblock(ip)
                del self.bans[ip]
                log.info("UNBANNED %s (ban expired)", ip)
                self.audit("unban", ip)
                self.save_state()


# --------------------------------------------------------------------------- log following
def follow(path, running):
    """Yield new lines like `tail -F`; yields None on idle ticks; survives log rotation."""
    f = open(path)
    f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino
    while running():
        line = f.readline()
        if line:
            yield line
            continue
        yield None
        time.sleep(1)
        try:
            if os.stat(path).st_ino != inode:                       # rotated
                f.close()
                f = open(path)
                inode = os.fstat(f.fileno()).st_ino
        except FileNotFoundError:
            pass
    f.close()


# --------------------------------------------------------------------------- CLI
def main():
    ap = argparse.ArgumentParser(description="AutoBlock - automated brute-force blocker")
    ap.add_argument("--config", default="config.yaml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="follow the log and block offenders")
    r.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("replay", help="process an existing log file once")
    p.add_argument("logfile")
    p.add_argument("--dry-run", action="store_true")
    sub.add_parser("status", help="show active bans")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cfg = load_config(args.config)

    if args.cmd == "status":
        if os.path.exists(cfg["state_file"]):
            bans = json.load(open(cfg["state_file"])).get("bans", {})
            for ip, info in bans.items():
                print(f"{ip:<40} expires in {int(info['expires'] - time.time())}s  (offence #{info['strike']})")
            if not bans:
                print("No active bans.")
        else:
            print("No state file yet.")
        return

    if not args.dry_run and os.geteuid() != 0:
        sys.exit("Root privileges are required to edit firewall rules (or use --dry-run).")

    blocker = Blocker(cfg["chain"], dry_run=args.dry_run)
    engine = AutoBlocker(cfg, blocker)
    blocker.setup()
    engine.load_state()

    if args.cmd == "replay":
        with open(args.logfile) as f:
            for line in f:
                engine.handle_line(line)
        log.info("replay finished: %d IP(s) banned", len(engine.bans))
        return

    state = {"run": True}
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: state.update(run=False))
    log.info("watching %s (max_retry=%s, find_time=%ss, ban_time=%ss)",
             cfg["log_file"], cfg["max_retry"], cfg["find_time"], cfg["ban_time"])
    last_expire = 0
    for line in follow(cfg["log_file"], lambda: state["run"]):
        if line:
            engine.handle_line(line)
        if time.time() - last_expire >= 1:
            engine.expire()
            last_expire = time.time()
    engine.save_state()
    log.info("stopped; bans remain in place and are saved to %s", cfg["state_file"])


if __name__ == "__main__":
    main()
