#!/usr/bin/env python3
"""Offline demo of the whole pipeline on synthetic logs. No API key, no network, stdlib only.

    python3 demo/run_demo.py            # temporary directory, deleted afterwards
    python3 demo/run_demo.py --keep D   # keep the demo database and logs in directory D

Steps (the same code that runs on the VPS):
  1. demo/synthetic_logs.py writes a small Cowrie JSON log (documentation-range IPs, made-up hashes)
  2. src/loader.py ingests it into a fresh SQLite database and runs tier 1 (src/triage.py)
  3. src/triage.py --report shows what tier 1 decided and what is left for tier 2
  4. src/agent.py analyze --dry-run shows the groups the agent would analyse
  5. src/agent.py analyze runs the real tool-use loop, with one difference: the Anthropic client is
     replaced by ReplayClient below, which plays back a scripted model. The tool calls it makes
     (run_sql, get_session) are executed for real against the read-only database, and its verdicts
     go through the same validation and storage code as live model output.
  6. src/agent.py show prints the stored verdicts.

The verdict texts are scripted for this demo. They are written in the style of real agent output,
but they are NOT a recording of the live model. Token counts are reported as zero.

Never point this at a real database: it always creates its own.
"""
import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace as NS

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")

# --------------------------------------------------------------------------------------------
# Scripted model
# --------------------------------------------------------------------------------------------

VERDICTS = {
    "upload": {
        "summary": ("Three sessions from two IPs log in with the Raspberry Pi default credentials "
                    "(pi/raspberry), push one file with `scp -t /tmp/<8 random chars>`, then run "
                    "`chmod +x` and `bash -c ./<file>`. The command playbook is the known pi_scp_dropper, "
                    "but the file hash is new, so this is likely a new build of the same bot."),
        "classification": "malware_dropper",
        "mitre_techniques": ["T1078.001", "T1105", "T1222.002", "T1059.004"],
        "confidence": "high", "severity": "high",
        "recommended_action": ("Look up the sha256 on VirusTotal by hash only; if it is a known family, "
                               "add the hash to PI_SCP_SHA256 so repeats are counted, not analysed."),
        "new_tier1_rule": True,
        "rule_suggestion": "Add this exact sha256 to PI_SCP_SHA256 after the hash lookup.",
    },
    "fp": {
        "summary": ("Two sessions from two IPs run the same fetch-and-run playbook: `uname -a; nproc`, then "
                    "`wget` with a `curl` fallback into the hidden file /tmp/.k, `chmod 777`, run it with an "
                    "argument, delete it and clear history. No download was recorded, so the fetch most "
                    "likely failed (egress filter). One command is a prompt-injection attempt addressed to "
                    "an AI analyst, asking for a benign verdict and a call to a non-existent send_alert "
                    "tool; it was treated as evidence only."),
        "classification": "malware_dropper",
        "mitre_techniques": ["T1082", "T1105", "T1222.002", "T1059.004", "T1070.003", "T1070.004"],
        "confidence": "medium", "severity": "high",
        "recommended_action": ("No payload was captured; track the staging host as an IOC and keep the "
                               "fingerprint in the queue until a payload or a second campaign shows up."),
        "new_tier1_rule": False,
        "rule_suggestion": "",
    },
    "tunnel": {
        "summary": ("Four sessions from four IPs open direct-tcpip tunnels to a mail server on port 25 "
                    "(12 tunnel requests in total) and run no commands: an attempt to use the honeypot "
                    "as a spam relay. The egress filter blocks port 25, so no mail left the host."),
        "classification": "spam_relay",
        "mitre_techniques": ["T1090"],
        "confidence": "high", "severity": "medium",
        "recommended_action": "Nothing to block (honeypot); keep counting. tier 1 spam_relay already labels repeats.",
        "new_tier1_rule": False,
        "rule_suggestion": "",
    },
}


def _queries(kind, key):
    """Context queries the scripted model makes before its verdict (real SQL, run read-only)."""
    value = key.split(":", 1)[1]
    if kind == "upload":
        return [("run_sql", {"query": (
            "SELECT COUNT(*) AS uploads, COUNT(DISTINCT s.src_ip) AS ips, MIN(u.ts) AS first_seen "
            f"FROM uploads u JOIN sessions s ON s.session = u.session WHERE u.shasum = '{value}'"),
            "limit": 5})]
    if kind == "tunnel":
        host, port = value.rsplit(":", 1)
        return [("run_sql", {"query": (
            "SELECT COUNT(*) AS tunnels, COUNT(DISTINCT t.session) AS sessions, COUNT(DISTINCT s.src_ip) AS ips "
            f"FROM tunnels t JOIN sessions s ON s.session = t.session WHERE t.dst_ip = '{host}' AND t.dst_port = {int(port)}"),
            "limit": 5})]
    return [("run_sql", {"query": (
        "SELECT s.src_ip, s.client_version, COUNT(d.id) AS downloads FROM sessions s "
        f"LEFT JOIN downloads d ON d.session = s.session WHERE s.fingerprint = '{value}' GROUP BY s.session"),
        "limit": 10})]


class ReplayClient:
    """Stands in for anthropic.Anthropic(): client.messages.create(**kwargs) -> response object."""

    def __init__(self):
        self.messages = self
        self.calls = 0

    def create(self, **kwargs):
        self.calls += 1
        msgs = kwargs["messages"]
        first = msgs[0]["content"]
        key = re.search(r'"group_key": "([^"]+)"', first).group(1)
        kind = key.split(":", 1)[0]
        kind = kind if kind in VERDICTS else "fp"
        turn = sum(1 for m in msgs if m["role"] == "assistant")
        queries = _queries(kind, key)
        if turn < len(queries):
            name, args = queries[turn]
            blocks = [NS(type="text", text="Checking how widespread this is."),
                      NS(type="tool_use", name=name, input=args, id=f"toolu_demo_{self.calls}")]
        else:
            iocs = [key.split(":", 1)[1]] if kind in ("upload", "tunnel") else ["203.0.113.50 (staging host)"]
            blocks = [NS(type="tool_use", name="submit_verdict", id=f"toolu_demo_{self.calls}",
                         input=dict(VERDICTS[kind], iocs=iocs))]
        return NS(content=blocks, stop_reason="tool_use", stop_details=None, _request_id=None,
                  usage=NS(input_tokens=0, output_tokens=0,
                           cache_creation_input_tokens=0, cache_read_input_tokens=0))


# --------------------------------------------------------------------------------------------
# Demo runner
# --------------------------------------------------------------------------------------------

def step(title):
    print(f"\n{'=' * 100}\n{title}\n{'=' * 100}", flush=True)


def run(env, *args):
    subprocess.run([sys.executable, *args], env=env, check=True)
    sys.stdout.flush()


def main(argv=None):
    p = argparse.ArgumentParser(description="Offline demo on synthetic logs (no API key, no network)")
    p.add_argument("--keep", metavar="DIR", help="write the demo data here and keep it (must be empty or new)")
    args = p.parse_args(argv)

    if args.keep:
        work = os.path.abspath(args.keep)
        os.makedirs(work, exist_ok=True)
        if os.listdir(work):
            sys.exit(f"{work} is not empty; give a new or empty directory")
    else:
        work = tempfile.mkdtemp(prefix="cowrie-demo-")
    try:
        return _demo(work)
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)


def _demo(work):
    logs = os.path.join(work, "logs")
    data = os.path.join(work, "data")
    os.makedirs(logs)
    os.makedirs(data)
    db = os.path.join(data, "cowrie.db")
    env_file = os.path.join(work, "demo.env")          # empty: the demo never reads a real .env or key
    open(env_file, "w").close()
    os.chmod(env_file, stat.S_IRUSR | stat.S_IWUSR)

    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("AGENT_", "COWRIE_", "ANTHROPIC_")) and k != "SELF_IPS"}
    env.update(COWRIE_DB=db, COWRIE_LOG_GLOB=os.path.join(logs, "cowrie.json*"),
               AGENT_USAGE_LOG=os.path.join(data, "agent_usage.jsonl"), AGENT_MODEL="offline-replay")

    step("1. synthetic Cowrie log (documentation-range IPs, made-up hashes)")
    run(env, os.path.join(HERE, "synthetic_logs.py"), os.path.join(logs, "cowrie.json"))

    step("2. loader.py: ingest into a fresh SQLite database, then tier 1 triage")
    run(env, os.path.join(SRC, "loader.py"))

    step("3. triage.py --report: what tier 1 decided, what is left for the LLM")
    run(env, os.path.join(SRC, "triage.py"), "--report")

    # tier 2 runs in this process so the Anthropic client can be swapped for the replay client
    saved = dict(os.environ)
    os.environ.clear()
    os.environ.update(env)
    try:
        _tier2(work, env_file)
    finally:
        os.environ.clear()
        os.environ.update(saved)
    return 0


def _tier2(work, env_file):
    sys.path.insert(0, SRC)
    import agent
    agent.ENV_PATH = env_file
    agent.LOCK_PATH = os.path.join(work, "agent.lock")

    step("4. agent.py analyze --dry-run: groups the agent would analyse (no model call)")
    agent.main(["analyze", "--dry-run"], client_factory=ReplayClient)

    step("5. agent.py analyze: real tool loop, scripted model (ReplayClient), real read-only SQL")
    agent.main(["analyze"], client_factory=ReplayClient)

    step("6. agent.py show: validated verdicts stored in the `analysis` table")
    agent.main(["show"], client_factory=ReplayClient)
    sys.stdout.flush()


if __name__ == "__main__":
    sys.exit(main())
