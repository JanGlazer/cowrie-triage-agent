"""The offline demo must keep working: synthetic logs -> loader -> tier 1 -> tier 2 (replayed model)."""
import json
import os
import sqlite3
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "demo", "run_demo.py")
DOC_RANGES = ("192.0.2.", "198.51.100.", "203.0.113.", "172.30.0.")


def test_demo_runs_offline_end_to_end(tmp_path):
    out = tmp_path / "demo"
    env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
    env["ANTHROPIC_API_KEY"] = ""          # no key: any real API call would fail
    res = subprocess.run([sys.executable, DEMO, "--keep", str(out)], env=env,
                         capture_output=True, text=True, timeout=120)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "3/3 verdicts" in res.stdout
    assert "would alert" in res.stdout                      # plain-code alert stub, not a model tool

    db = sqlite3.connect(out / "data" / "cowrie.db")
    rows = db.execute("SELECT status, classification, model FROM analysis ORDER BY group_key").fetchall()
    assert rows == [("ok", "malware_dropper", "offline-replay"), ("ok", "spam_relay", "offline-replay"),
                    ("ok", "malware_dropper", "offline-replay")]
    assert db.execute("SELECT COUNT(*) FROM triage WHERE needs_analysis = 1 AND analyzed_at IS NULL").fetchone()[0] == 0
    ips = {r[0] for r in db.execute("SELECT src_ip FROM sessions")}
    assert ips and all(ip.startswith(DOC_RANGES) for ip in ips)


def test_synthetic_logs_use_only_documentation_addresses(tmp_path):
    path = tmp_path / "cowrie.json"
    subprocess.run([sys.executable, os.path.join(ROOT, "demo", "synthetic_logs.py"), str(path)], check=True,
                   capture_output=True)
    for line in path.read_text().splitlines():
        ev = json.loads(line)
        for k in ("src_ip", "dst_ip"):
            if k in ev:
                assert ev[k].startswith(DOC_RANGES), ev
