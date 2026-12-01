import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from autoblock import AutoBlocker, DEFAULT_CONFIG


class FakeBlocker:
    def __init__(self):
        self.blocked, self.unblocked = [], []

    def block(self, ip):
        self.blocked.append(ip)
        return True

    def unblock(self, ip):
        self.unblocked.append(ip)
        return True


def fail(ip, user="root"):
    return f"Mar  1 10:00:00 host sshd[1]: Failed password for {user} from {ip} port 5555 ssh2"


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.delenv("SSH_CLIENT", raising=False)
    cfg = dict(DEFAULT_CONFIG, state_file=str(tmp_path / "s.json"), audit_log=str(tmp_path / "a.jsonl"),
               whitelist=["10.0.0.0/8"])
    return AutoBlocker(cfg, FakeBlocker())


def test_bans_after_threshold(engine):
    for i in range(5):
        engine.handle_line(fail("203.0.113.9"), now=100 + i)
    assert engine.blocker.blocked == ["203.0.113.9"]


def test_below_threshold_not_banned(engine):
    for i in range(4):
        engine.handle_line(fail("203.0.113.9"), now=100 + i)
    assert engine.blocker.blocked == []


def test_slow_attempts_outside_window_not_banned(engine):
    for i in range(10):
        engine.handle_line(fail("203.0.113.9"), now=i * 30)   # 1 failure per 30s, window is 60s
    assert engine.blocker.blocked == []


def test_whitelisted_ip_never_banned(engine):
    for i in range(20):
        engine.handle_line(fail("10.1.2.3"), now=i)
    assert engine.blocker.blocked == []


def test_ban_expires_and_next_ban_is_longer(engine):
    for i in range(5):
        engine.handle_line(fail("198.51.100.7"), now=i)
    assert engine.bans["198.51.100.7"]["duration"] == 600
    engine.expire(now=700)
    assert engine.blocker.unblocked == ["198.51.100.7"]
    for i in range(5):
        engine.handle_line(fail("198.51.100.7"), now=800 + i)
    assert engine.bans["198.51.100.7"]["duration"] == 1200


def test_ipv6_supported(engine):
    for i in range(5):
        engine.handle_line(fail("2001:db8::1"), now=i)
    assert engine.blocker.blocked == ["2001:db8::1"]


def test_garbage_ip_is_rejected(engine):
    line = "Failed password for root from 1.2.3.4.5.6 port 22"
    for i in range(10):
        engine.handle_line(line, now=i)
    assert engine.blocker.blocked == []


def test_malicious_username_cannot_inject(engine):
    for i in range(5):
        engine.handle_line(fail("203.0.113.50", user="x;rm${IFS}-rf"), now=i)
    assert engine.blocker.blocked == ["203.0.113.50"]
