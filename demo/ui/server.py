#!/usr/bin/env python3
"""Local web UI for live demos of the personhood-gated CIP-179 proof of concept.

    python3 demo/ui/server.py          # http://127.0.0.1:8765 (POP_UI_PORT changes the port)

POP_UI_BIND (default 127.0.0.1) sets the address the server listens on; set it to 0.0.0.0 only
inside a container whose port is published on the host's loopback (docker run -p
127.0.0.1:8765:8765). From another machine, use an SSH tunnel (ssh -L 8765:127.0.0.1:8765 host)
instead of a wider bind.

The server only orchestrates and displays. Every action runs the commands demo/run-demo.sh runs:
the `pop` binary, the devnet scripts, cardano-cli and the demo's adversary helpers, each as an
argument list (never through a shell), one action at a time, with live output. The values the
pages show come from pop's output, the files pop writes, the cardano-cli queries pop and the demo
make, and the tally's report (the table in demo/ui/README.md lists each source).

Isolation: pop runs with --state demo/ui/state and --deployment
demo/ui/state/deploy/deployment.json, so `pop onchain build` writes its build copy and scripts to
demo/ui/state/deploy/ and nothing under demo/state/, demo/output/, deploy/ or artifacts/ is
written. The UI's own files (journal, job logs, attack artifacts) live in demo/ui/state/ui/.

Security: binds 127.0.0.1 unless POP_UI_BIND says otherwise, rejects requests whose Host header is
not localhost or 127.0.0.1 with the server's port (DNS rebinding; whatever the bind address),
requires the header `X-Pop-UI: 1` on every POST (CSRF; no CORS headers are sent), and builds every
command from constants and whitelisted values. It has no authentication: whoever can connect to
the port can run the demo's actions, hence the loopback default.

Python 3.9 or later, standard library only.
"""

from __future__ import annotations

import datetime
import decimal
import http.server
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
from pathlib import Path

sys.dont_write_bytecode = True

# ----------------------------------------------------------------------------------- paths
REPO = Path(__file__).resolve().parents[2]
UI_DIR = REPO / "demo" / "ui"
STATIC_DIR = UI_DIR / "static"
STATE_REL = "demo/ui/state"
STATE = REPO / STATE_REL
DEPLOY_REL = STATE_REL + "/deploy/deployment.json"
DEPLOYMENT = REPO / DEPLOY_REL
UI_STATE = STATE / "ui"
JOBS_DIR = UI_STATE / "jobs"
ATTACKS_REL = STATE_REL + "/ui/attacks"
POP_REL = "target/release/pop"
SURVEY_SPEC = "demo/fixtures/pilot-survey.json"
ADVERSARY = "demo/lib/adversary.py"
REPLAY = "demo/lib/small_order_replay.py"

# The listening address: loopback by default. POP_UI_BIND=0.0.0.0 (or another IP address) is for a
# container whose published port is bound to the host's loopback; the Host-header check below is
# the same for every bind address.
HOST = os.environ.get("POP_UI_BIND", "127.0.0.1").strip() or "127.0.0.1"
try:
    HOST_IP = ipaddress.ip_address(HOST)
except ValueError:
    sys.exit(f"POP_UI_BIND must be an IP address such as 127.0.0.1 or 0.0.0.0, not {HOST!r}")
try:
    PORT = int(os.environ.get("POP_UI_PORT", "8765"))
    if not 1024 <= PORT <= 65535:
        raise ValueError
except ValueError:
    sys.exit("POP_UI_PORT must be a port number between 1024 and 65535")

# ------------------------------------------------------------------------------- scenario
ISSUER = "mock-nid"
ISSUER_DISPLAY = "Mock National ID Authority"
# name, display name, date of birth, national id, the answer the demo script gives
PERSONS = [
    ("alice", "Alice", "1990-04-12", "NID-001", "Yes"),
    ("bob", "Bob", "1985-11-30", "NID-002", "No"),
    ("carol", "Carol", "2001-02-28", "NID-003", "Yes"),
    ("dave", "Dave", "1979-07-01", "NID-004", "Yes"),
    ("erin", "Erin", "1996-09-09", "NID-005", "No"),
    ("frank", "Frank", "2012-01-01", "NID-006", "Yes"),
]
MALLORY = ("mallory", "Mallory", "1988-03-03", "NID-001")
PEOPLE = {p[0]: {"display": p[1], "dob": p[2], "nid": p[3], "planned": p[4]} for p in PERSONS}
PEOPLE["mallory"] = {"display": MALLORY[1], "dob": MALLORY[2], "nid": MALLORY[3], "planned": None}
VOTERS = [p[0] for p in PERSONS] + ["mallory"]
# wallet, display name, ADA, ledger vote, survey answer
DREPS = [("whale", "Whale", 9000, "no", "No"), ("minnow", "Minnow", 300, "yes", "Yes")]
STEP_ORDER = ["devnet", "build", "deploy", "issuer", "credentials", "dreps", "survey", "drep_votes"]
STEP_TITLES = {
    "devnet": "Start a fresh devnet",
    "build": "Build the CLI and keep the Groth16 keys",
    "deploy": "Build and deploy the on-chain scripts",
    "issuer": "Register the issuer",
    "credentials": "Issue credentials (Mallory refused)",
    "dreps": "Register the DReps",
    "survey": "Create the survey and the Info action",
    "drep_votes": "DReps vote on the Info action",
}
ANSWER_RE = re.compile(r"^[A-Za-z0-9 _-]{1,32}$")
TAG_RE = re.compile(r"^[0-9a-f]{16}-[0-9]{1,5}$")
JOB_ID_RE = re.compile(r"^j[0-9]{4}-[0-9]{8}T[0-9]{6}Z$")
PKG_RE = re.compile(r"^pkg-[0-9a-f]{16}\.json$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# the refusals run-demo.sh expects, each with its own message
PAT_MALLORY = r"PAV oracle: identifier already holds a credential for another PRF key"
PAT_FRANK = r"does not make the holder eligible on day"
PAT_WITHDRAWAL = r"the script for withdrawal 0 .*failed with"
PAT_MINT = r"the script for policyId 0 .*failed with"
MIDNIGHT_GUARD_MS = 20 * 60 * 1000
DAY_MS = 86_400_000


# -------------------------------------------------------------------------- environment
def load_env() -> dict:
    """The environment for every command: this process's, plus what devnet/env.sh exports (the
    file is sourced by a constant bash script, its path passed as an argument), plus pop's
    isolation variables."""
    env = dict(os.environ)
    try:
        r = subprocess.run(
            ["/bin/bash", "-c", '. "$1" >/dev/null 2>&1 && env -0', "env.sh", str(REPO / "devnet" / "env.sh")],
            capture_output=True, timeout=20, cwd=str(REPO))
        if r.returncode == 0:
            for item in r.stdout.split(b"\0"):
                if b"=" in item:
                    k, v = item.split(b"=", 1)
                    key = k.decode("utf-8", "replace")
                    if key not in ("_", "SHLVL", "PWD", "OLDPWD"):
                        env[key] = v.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        pass
    env["POP_REPO"] = str(REPO)
    env["POP_STATE"] = str(STATE)
    env["POP_DEPLOYMENT"] = str(DEPLOYMENT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    return env


ENV = load_env()
MAGIC = ENV.get("TESTNET_MAGIC", "42")
YACI = ENV.get("YACI_STORE_URL", "http://localhost:8080/api/v1").rstrip("/")


def rel(p) -> str:
    """A path relative to the repository root when it is inside it (commands run there)."""
    s = str(p)
    root = str(REPO) + os.sep
    return s[len(root):] if s.startswith(root) else s


CLI = rel(ENV.get("CARDANO_CLI", str(REPO / "devnet/.home/cardano-node/bin/cardano-cli")))


def pop(*args) -> list:
    """A `pop` command with the UI's own state directory and deployment file."""
    return [POP_REL, "--state", STATE_REL, "--deployment", DEPLOY_REL, *[str(a) for a in args]]


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ms_to_midnight(now=None) -> int:
    t = int((now or time.time()) * 1000)
    return DAY_MS - t % DAY_MS


def read_json(path, default=None, exact_ints=False):
    """A JSON file, or `default`. With `exact_ints`, numbers written in exponent form (cardano-cli
    prints big integers like 2.87…e76 with every digit) are read exactly."""
    try:
        with open(path, encoding="utf-8") as f:
            if exact_ints:
                return json.load(f, parse_float=decimal.Decimal)
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json_atomic(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, sort_keys=False, default=str)
        f.write("\n")
    os.replace(tmp, path)


def parse_kv(text: str) -> dict:
    """pop's `key: value` result lines (stdout); every value of a repeated key is kept."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9_]+): (.*)$", line)
        if m:
            out.setdefault(m.group(1), []).append(m.group(2).strip())
    return out


def human_error(res) -> str:
    """The reason of a failed command in one or two readable sentences."""
    text = (res.err or "") + "\n" + (res.out or "")
    msg = None
    for line in text.splitlines():
        if line.startswith("error: "):
            msg = line[len("error: "):].strip()
    which = re.search(r"the script for (withdrawal|policyId) [^\n]*?failed with", text)
    why = re.search(r"The machine terminated[^\n]*", text)
    if which:
        part = which.group(0).replace(" failed with", " failed")
        script = part + (": " + why.group(0).strip() if why else "")
        return (msg + " — " + script) if msg and "transaction build" not in msg else script
    if msg:
        return msg
    for line in reversed(text.splitlines()):
        if "ERROR:" in line:
            return line.split("ERROR:", 1)[1].strip()
    lines = [x.strip() for x in text.splitlines() if x.strip()]
    tail = lines[-1] if lines else "no output"
    return f"exit {res.rc}: {tail[:400]}"


def lovelace_of(text) -> int:
    """`548773 Lovelace` or `0 Lovelace` (cardano-cli debug view) as an integer."""
    try:
        return int(str(text).split()[0])
    except (ValueError, IndexError):
        return 0


# ------------------------------------------------------------------------- shared state
VERSION = [0]
VERSION_LOCK = threading.Lock()


def bump() -> None:
    with VERSION_LOCK:
        VERSION[0] += 1


class Journal:
    """The UI's record of the scenario (demo/ui/state/ui/journal.json): what pop printed that no
    state file keeps (refusals, proving times, confirmations) and which person a package belongs
    to. Everything else is read from pop's state files when a page asks."""

    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.RLock()
        self.data = self._load()

    @staticmethod
    def empty() -> dict:
        return {"version": 1, "created": now_iso(), "steps": {}, "done": {}, "scenario": {},
                "people": {}, "dreps": {}, "attacks": {}, "stake": None, "tally": None,
                "survey_show": None, "relayer_wallet": None, "issuer": None}

    def _load(self) -> dict:
        d = read_json(self.path)
        base = self.empty()
        if isinstance(d, dict):
            base.update(d)
        return base

    def save(self) -> None:
        with self.lock:
            write_json_atomic(self.path, self.data)
        bump()

    def get(self, *keys, default=None):
        """A copy of the value at `keys` (callers never share the journal's own objects)."""
        with self.lock:
            cur = self.data
            for k in keys:
                if not isinstance(cur, dict) or k not in cur:
                    return default
                cur = cur[k]
            return json.loads(json.dumps(cur, default=str)) if isinstance(cur, (dict, list)) else cur

    def set(self, keys, value) -> None:
        with self.lock:
            cur = self.data
            for k in keys[:-1]:
                if not isinstance(cur.get(k), dict):
                    cur[k] = {}
                cur = cur[k]
            cur[keys[-1]] = value
            self.save()

    def update(self, fn) -> None:
        with self.lock:
            fn(self.data)
            self.save()

    def reset(self) -> None:
        with self.lock:
            self.data = self.empty()
            self.save()

    def snapshot(self) -> dict:
        with self.lock:
            return json.loads(json.dumps(self.data, default=str))


J = Journal(UI_STATE / "journal.json")


def person_rounds(name: str) -> list:
    return J.get("people", name, "rounds", default=[]) or []


def save_round(name: str, rid: str, patch: dict) -> None:
    def fn(d):
        p = d["people"].setdefault(name, {})
        rounds = p.setdefault("rounds", [])
        for r in rounds:
            if r["id"] == rid:
                r.update(patch)
                return
        raise KeyError(rid)
    J.update(fn)


def new_round(name: str, kind: str, answer: str) -> str:
    holder = {}

    def fn(d):
        p = d["people"].setdefault(name, {})
        rounds = p.setdefault("rounds", [])
        rid = f"r{len(rounds) + 1}"
        rounds.append({"id": rid, "kind": kind, "answer": answer, "created": now_iso()})
        holder["rid"] = rid
    J.update(fn)
    return holder["rid"]


# ------------------------------------------------------------------------------- jobs
class StepFailed(Exception):
    pass


class Cancelled(Exception):
    pass


class BadRequest(Exception):
    def __init__(self, message, code="bad_request", status=400):
        super().__init__(message)
        self.code = code
        self.status = status


class Result:
    def __init__(self, rc, out, err, secs):
        self.rc, self.out, self.err, self.secs = rc, out, err, secs
        self.kv = parse_kv(out)

    def get(self, key, default=None):
        v = self.kv.get(key)
        return v[-1] if v else default


class Job:
    MAX_LINES = 30000
    MAX_LINE = 6000

    def __init__(self, jid, kind, title, params):
        self.id, self.kind, self.title, self.params = jid, kind, title, params
        self.status = "running"
        self.started, self.ended = time.time(), None
        self.error = None
        self.message = None
        self.steps = []
        self.lines = []
        self.lock = threading.Lock()
        self.cancel = threading.Event()
        self.cancellable = False

    # -- log
    def _line(self, stream, text, step=None):
        with self.lock:
            if len(self.lines) >= self.MAX_LINES:
                return
            if len(text) > self.MAX_LINE:
                text = text[:self.MAX_LINE] + f" … ({len(text) - self.MAX_LINE} more characters)"
            s = step if step is not None else len(self.steps) - 1
            self.lines.append({"n": len(self.lines), "s": s, "t": stream, "x": text})

    def say(self, text: str) -> None:
        """A narration line, as run-demo.sh prints between its steps."""
        for line in text.splitlines() or [""]:
            self._line("note", line)

    # -- commands
    def run(self, label, argv, expect="ok", pattern=None, timeout=900, note=None) -> Result:
        """Runs one command (an argument list, in the repository root) with live output.
        expect: "ok" (must succeed), "fail" (an expected refusal, matched against `pattern`, as
        run-demo.sh's step_fail), or "any"."""
        if self.cancel.is_set():
            raise Cancelled()
        argv = [str(a) for a in argv]
        step = {"i": len(self.steps), "label": label, "cmd": shlex.join(argv), "expect": expect, "note": note,
                "start": time.time(), "end": None, "exit": None, "secs": None, "outcome": "running", "reason": None}
        with self.lock:
            self.steps.append(step)
        self._line("step", label, step["i"])  # a marker: the console shows the transcript in order
        bump()
        out_buf, err_buf = [], []
        try:
            p = subprocess.Popen(argv, cwd=str(REPO), env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", bufsize=1)
        except OSError as e:
            step.update(end=time.time(), exit=-1, secs=0.0, outcome="failed", reason=str(e))
            self._line("err", f"cannot run {argv[0]}: {e}", step["i"])
            raise StepFailed(f"{label}: cannot run {argv[0]} ({e})")

        def pump(stream, tag, buf):
            for line in iter(stream.readline, ""):
                buf.append(line)
                self._line(tag, line.rstrip("\n"), step["i"])
            stream.close()

        threads = [threading.Thread(target=pump, args=(p.stdout, "out", out_buf), daemon=True),
                   threading.Thread(target=pump, args=(p.stderr, "err", err_buf), daemon=True)]
        for t in threads:
            t.start()
        try:
            rc = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            rc = p.wait()
            self._line("note", f"timed out after {timeout} s; stopped", step["i"])
        for t in threads:
            t.join(timeout=10)
        secs = round(time.time() - step["start"], 1)
        step.update(end=time.time(), exit=rc, secs=secs)
        res = Result(rc, "".join(out_buf), "".join(err_buf), secs)
        try:
            if expect == "ok":
                step["outcome"] = "ok" if rc == 0 else "failed"
                if rc != 0:
                    step["reason"] = human_error(res)
                    raise StepFailed(f"{label}: {step['reason']}")
            elif expect == "fail":
                if rc == 0:
                    step["outcome"] = "unexpected"
                    step["reason"] = "expected a refusal, but the command succeeded"
                    raise StepFailed(f"{label} was expected to be refused, but it succeeded")
                if pattern and not re.search(pattern, res.out + res.err):
                    step["outcome"] = "failed"
                    step["reason"] = human_error(res)
                    raise StepFailed(f"{label} failed, but not with the expected refusal: {step['reason']}")
                step["outcome"] = "refused"
                step["reason"] = human_error(res)
            else:
                step["outcome"] = "ok" if rc == 0 else "tolerated"
                if rc != 0:
                    step["reason"] = human_error(res)
        finally:
            self._line("meta", f"[exit {rc}, {secs} s]", step["i"])
            bump()
        return res

    def sleep(self, seconds: float) -> None:
        if self.cancel.wait(seconds):
            raise Cancelled()

    # -- views
    def summary(self) -> dict:
        with self.lock:
            return self.summary_unlocked()

    def view(self, since: int) -> dict:
        with self.lock:
            v = self.summary_unlocked()
            v["lines"] = self.lines[since:] if since >= 0 else []
            v["total"] = len(self.lines)
            v["steps_detail"] = [dict(s) for s in self.steps]
            return v

    def summary_unlocked(self) -> dict:
        cur = self.steps[-1] if self.steps else None
        return {"id": self.id, "kind": self.kind, "title": self.title, "status": self.status,
                "started": self.started, "ended": self.ended, "error": self.error, "message": self.message,
                "steps": len(self.steps), "current": cur["label"] if cur and cur["outcome"] == "running" else None,
                "current_cmd": cur["cmd"] if cur and cur["outcome"] == "running" else None,
                "current_start": cur["start"] if cur else None, "cancellable": self.cancellable, "params": self.params}

    def to_file(self) -> dict:
        with self.lock:
            d = self.summary_unlocked()
            d["lines"] = list(self.lines)
            d["total"] = len(self.lines)
            d["steps_detail"] = [dict(s) for s in self.steps]
            return d


class Runner:
    """At most one job at a time; finished jobs are kept in memory and in ui/jobs/."""

    def __init__(self):
        self.lock = threading.Lock()
        self.current = None
        self.jobs = {}
        self.order = []
        self.counter = 0
        self._load_history()

    def _load_history(self):
        if not JOBS_DIR.is_dir():
            return
        for f in sorted(JOBS_DIR.glob("j*.json"))[-60:]:
            d = read_json(f)
            if isinstance(d, dict) and JOB_ID_RE.match(str(d.get("id", ""))):
                if d.get("status") == "running":
                    d["status"] = "interrupted"
                    d["error"] = "the server stopped while this action ran"
                self.jobs[d["id"]] = d
                self.order.append(d["id"])
                try:
                    self.counter = max(self.counter, int(d["id"][1:5]))
                except ValueError:
                    pass

    def busy(self):
        with self.lock:
            return self.current if self.current is not None and self.current.status == "running" else None

    def start(self, kind, title, fn, kwargs):
        with self.lock:
            if self.current is not None and self.current.status == "running":
                raise BadRequest(f"Another action is running: {self.current.title}. Wait for it to finish.",
                                 code="busy", status=409)
            self.counter += 1
            jid = f"j{self.counter:04d}-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
            job = Job(jid, kind, title, kwargs)
            self.current = job
            self.jobs[jid] = job
            self.order.append(jid)
            if len(self.order) > 80:
                old = self.order.pop(0)
                self.jobs.pop(old, None)
        threading.Thread(target=self._execute, args=(job, fn, kwargs), daemon=True).start()
        bump()
        return job

    def _execute(self, job, fn, kwargs):
        try:
            msg = fn(job, **kwargs)
            job.status = "ok"
            job.message = msg if isinstance(msg, str) else None
        except Cancelled:
            job.status = "cancelled"
            job.error = "Stopped before it finished."
        except StepFailed as e:
            job.status = "failed"
            job.error = str(e)
        except Exception as e:  # noqa: BLE001 - report every failure on the page
            job.status = "failed"
            job.error = f"internal error of the UI server: {e}"
            for line in traceback.format_exc().splitlines():
                job._line("err", line)
        finally:
            job.ended = time.time()
            self.persist(job)
            bump()

    def persist(self, job):
        try:
            write_json_atomic(JOBS_DIR / f"{job.id}.json", job.to_file())
        except OSError:
            pass

    def get(self, jid):
        return self.jobs.get(jid)

    def summaries(self):
        out = []
        for jid in reversed(self.order):
            j = self.jobs.get(jid)
            if j is None:
                continue
            if isinstance(j, Job):
                out.append(j.summary())
            else:
                out.append({k: j.get(k) for k in ("id", "kind", "title", "status", "started", "ended", "error",
                                                   "message", "steps", "params")})
        return out

    def forget_all_but(self, keep):
        with self.lock:
            self.jobs = {keep.id: keep}
            self.order = [keep.id]


RUNNER = Runner()


# ----------------------------------------------------------------------- devnet status
STATUS = {"devnet": "unknown", "checked": 0.0, "tip": None, "tip_at": None, "slot_length_ms": None,
          "epoch_length": None, "system_start": None, "error": None}
STATUS_LOCK = threading.Lock()
LAST_CLIENT = [0.0]


def _quiet(argv, timeout=30):
    try:
        r = subprocess.run(argv, cwd=str(REPO), env=ENV, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.SubprocessError) as e:
        return -1, "", str(e)


def poll_status() -> dict:
    """devnet/status.sh --quiet (0 running and healthy, 1 stopped, 2 running but not healthy) and
    `pop chain tip`; slot length and epoch length from devnet/slot.py info, once per chain."""
    rc, _, _ = _quiet(["devnet/status.sh", "--quiet"])
    state = {0: "running", 1: "stopped", 2: "starting"}.get(rc, "unknown")
    tip, err = None, None
    if state in ("running", "starting"):
        if (REPO / POP_REL).is_file():
            rc2, out, e2 = _quiet(pop("chain", "tip"))
        else:  # before the CLI is built: the node's own tip (no system start)
            rc2, out, e2 = _quiet([CLI, "query", "tip", "--testnet-magic", MAGIC])
        if rc2 == 0:
            try:
                tip = json.loads(out)
                if "slotsToEpochEnd" in tip and "slots_to_epoch_end" not in tip:
                    tip["slots_to_epoch_end"] = tip.get("slotsToEpochEnd")
            except ValueError:
                tip = None
        else:
            err = (e2.strip().splitlines() or [""])[-1][:300]
    with STATUS_LOCK:
        known = STATUS.get("system_start")
    slot_info = None
    if tip and tip.get("system_start") and tip.get("system_start") != known:
        rc3, out3, _ = _quiet(["python3", "devnet/slot.py", "info"])
        if rc3 == 0:
            try:
                slot_info = json.loads(out3)
            except ValueError:
                slot_info = None
    with STATUS_LOCK:
        # status.sh exits 2 while the devnet starts, and when a component lags (e.g. Yaci Store under
        # load); a node that answers with its tip counts as running
        STATUS["devnet"] = "running" if tip else ("stopped" if state == "stopped" else state)
        STATUS["healthy"] = state == "running"
        STATUS["checked"] = time.time()
        STATUS["tip"] = tip
        STATUS["tip_at"] = time.time() if tip else None
        STATUS["error"] = err
        if tip and tip.get("system_start"):
            STATUS["system_start"] = tip["system_start"]
        if slot_info:
            STATUS["slot_length_ms"] = slot_info.get("slotLengthMs")
            STATUS["epoch_length"] = slot_info.get("epochLength")
        if state == "stopped":
            STATUS["system_start"] = None
        return dict(STATUS)


def poller() -> None:
    while True:
        try:
            if time.time() - LAST_CLIENT[0] < 120 or RUNNER.busy():
                poll_status()
        except Exception:  # noqa: BLE001 - the poller must keep running
            pass
        time.sleep(3)


def status_now(max_age=8.0) -> dict:
    with STATUS_LOCK:
        fresh = time.time() - STATUS["checked"] < max_age
        s = dict(STATUS)
    return s if fresh else poll_status()


# --------------------------------------------------------------------- preconditions
def need_devnet():
    s = status_now()
    if s["devnet"] != "running":
        raise BadRequest("The devnet is not running. Start it on the Overview screen (Prepare scenario, or step 1).",
                         code="devnet")
    started = J.get("steps", "devnet", "system_start")
    if started and s.get("system_start") and started != s["system_start"]:
        raise BadRequest("The running chain is not the one this scenario was prepared on. Reset the scenario and "
                         "prepare it again.", code="chain")
    return s


def need_steps(*names):
    for n in names:
        if not J.get("steps", n, "done"):
            raise BadRequest(f"Run “{STEP_TITLES[n]}” first (Overview).", code="step")


def need_cli():
    if not (REPO / POP_REL).is_file():
        raise BadRequest("target/release/pop does not exist yet: run step 2, “Build the CLI”, first.", code="cli")


def survey_ref():
    s = J.get("scenario", "survey")
    if not s:
        raise BadRequest("Create the survey first (Overview, step 7).", code="survey")
    return s


def survey_options() -> list:
    show = J.get("survey_show") or {}
    qs = show.get("questions") or []
    if qs and qs[0].get("options"):
        return [str(o) for o in qs[0]["options"]]
    return ["Yes", "No", "Abstain"]


def check_answer(answer) -> str:
    if not isinstance(answer, str) or not ANSWER_RE.match(answer) or answer not in survey_options():
        raise BadRequest(f"The answer must be one of the survey's options: {', '.join(survey_options())}.")
    return answer


def check_person(name, allowed=None) -> str:
    allowed = allowed or VOTERS
    if not isinstance(name, str) or name not in allowed:
        raise BadRequest(f"Unknown person; choose one of {', '.join(allowed)}.")
    return name


def credential_path(name) -> Path:
    return STATE / "holders" / name / "credentials" / f"{ISSUER}.json"


def need_credential(name):
    if not credential_path(name).is_file():
        refused = J.get("people", name, "issuance", "refused")
        if refused:
            raise BadRequest(f"{PEOPLE[name]['display']} has no credential: the issuer refused the request "
                             f"({refused}).", code="credential")
        raise BadRequest(f"{PEOPLE[name]['display']} has no credential yet (Overview step 5, or the Issuer screen).",
                         code="credential")


def midnight_guard(force):
    left = ms_to_midnight()
    if left < MIDNIGHT_GUARD_MS and not force:
        raise BadRequest(
            f"Only {left // 60000} min remain in the UTC day. An attestation is valid only within its UTC day, so "
            "a vote prepared now may not reach the chain in time. Wait for the next UTC day (as run-demo.sh does) "
            "or go ahead anyway.", code="near_midnight", status=409)


def deployment() -> dict:
    d = read_json(DEPLOYMENT)
    if not isinstance(d, dict):
        raise BadRequest("No deployment yet: run step 3, “Build and deploy the on-chain scripts”.", code="deploy")
    return d


# ---------------------------------------------------------------------- small helpers
def wallet(name) -> dict:
    return read_json(STATE / "wallets" / name / "wallet.json") or {}


def wallet_exists(name) -> bool:
    return (STATE / "wallets" / name / "wallet.json").is_file()


def once(job, key, fn):
    """Runs fn() unless the journal records `key` as done (a re-run of a step resumes)."""
    if J.get("done", key):
        job.say(f"(already done earlier: {key})")
        return J.get("done", key)
    r = fn()
    J.set(("done", key), now_iso())
    return r


def new_wallet(job, name):
    if wallet_exists(name):
        job.say(f"(wallet {name} exists)")
        return
    job.run(f"wallet.new.{name}", pop("wallet", "new", name))


def fund(job, name, ada, key=None):
    once(job, key or f"fund.{name}", lambda: job.run(f"wallet.fund.{name}", pop("wallet", "fund", name, str(ada))))


def largest_utxo(job, label, address) -> str:
    r = job.run(label, [CLI, "conway", "query", "utxo", "--address", address, "--testnet-magic", MAGIC,
                        "--output-json"])
    d = json.loads(r.out or "{}")
    if not d:
        raise StepFailed(f"{address} holds no UTxO")
    return max(d, key=lambda k: d[k]["value"]["lovelace"])


def tx_view(job, label, flag, path) -> dict:
    """cardano-cli debug transaction view of a file pop wrote (offline; as demo/lib/tx_costs.py)."""
    r = job.run(label, [CLI, "debug", "transaction", "view", flag, path])
    try:
        return json.loads(r.out)
    except ValueError:
        return {}


def envelope_bytes(path) -> int:
    d = read_json(REPO / path) if not str(path).startswith("/") else read_json(path)
    try:
        return len(d["cborHex"]) // 2
    except (TypeError, KeyError):
        return 0


def pp_limits() -> dict:
    """maxTxExecutionUnits from a protocol-parameters.json that pop wrote (cardano-cli query)."""
    best = None
    for p in sorted((STATE / "tx").glob("*/protocol-parameters.json")) if (STATE / "tx").is_dir() else []:
        best = p
    d = read_json(best) if best else None
    if isinstance(d, dict) and d.get("maxTxExecutionUnits"):
        return {"steps": d["maxTxExecutionUnits"].get("steps"), "memory": d["maxTxExecutionUnits"].get("memory"),
                "max_tx_size": d.get("maxTxSize"), "source": rel(best)}
    return {}


def label17(meta):
    """The response of a label-17 payload in cardano-cli's debug view, as numbers (byte strings
    are not decoded here; pop vote cosign compares the bytes)."""
    try:
        tag, items = meta[0], meta[1]
        resp = items[0]
        d = {}
        for pair in resp:
            d[pair[0]] = pair[1]
        answers = d.get(4)
        return {"payload_tag": tag, "spec_version": d.get(0), "role": d.get(2),
                "credential_type": d.get(3)[0] if isinstance(d.get(3), list) else None,
                "answers": answers if isinstance(answers, list) else None}
    except (TypeError, IndexError, KeyError):
        return None


def summarize_view(view: dict, dep: dict) -> dict:
    attest = (dep.get("pop_attest") or {}).get("hash")
    units, others = None, []
    for r in view.get("redeemers") or []:
        purpose = r.get("purpose") or {}
        name = next(iter(purpose)) if isinstance(purpose, dict) and purpose else str(purpose)
        cred = (purpose.get(name) or {}).get("credential", {}) if isinstance(purpose, dict) else {}
        eu = (r.get("redeemer") or {}).get("execution units") or {}
        entry = {"purpose": name, "script": cred.get("scriptHash"), "steps": eu.get("steps"),
                 "memory": eu.get("memory")}
        if cred.get("scriptHash") == attest:
            units = entry
        else:
            others.append(entry)
    signers = []
    for k, v in view.items():
        if k.startswith("required signers") and isinstance(v, list):
            signers = v
    vr = view.get("validity range") or {}
    return {
        "fee": lovelace_of(view.get("fee")),
        "attest_units": units, "other_redeemers": others,
        "withdrawals": [{"address": w.get("address"), "lovelace": lovelace_of(w.get("amount"))}
                        for w in view.get("withdrawals") or []],
        "required_signers": signers,
        "validity": {"lower": vr.get("lower bound"), "upper": vr.get("upper bound")},
        "reference_inputs": view.get("reference inputs") or [],
        "inputs": view.get("inputs") or [],
        "collateral": view.get("collateral inputs") or [],
        "outputs": len(view.get("outputs") or []),
        "label17": label17((view.get("metadata") or {}).get("17")),
    }


# ----------------------------------------------------------------- scenario: the steps
def clear_scenario(job):
    """Deletes demo/ui/state except the job logs (as run-demo.sh resets demo/state)."""
    if not str(STATE.resolve()).startswith(str(UI_DIR.resolve()) + os.sep):
        raise StepFailed(f"refusing to clear {STATE}: it is not inside {UI_DIR}")
    if STATE.is_dir():
        for child in STATE.iterdir():
            if child.name == "ui" and child.is_dir() and not child.is_symlink():
                for c in child.iterdir():
                    if c.name != "jobs":
                        _remove(c)
            else:
                _remove(child)
    J.reset()
    job.say(f"cleared {STATE_REL}/ (wallets, keys, credentials, deployment, journal; the action logs are kept)")


def _remove(p: Path):
    if p.is_symlink() or p.is_file():
        p.unlink()
    elif p.is_dir():
        shutil.rmtree(p)


def chain_tip(job, label="chain.tip") -> dict:
    r = job.run(label, pop("chain", "tip"))
    try:
        return json.loads(r.out)
    except ValueError:
        raise StepFailed("pop chain tip printed no JSON")


def step_devnet(job):
    job.say("A disposable single-node Conway devnet (Yaci DevKit, protocol version 11 as on mainnet).")
    job.say("A fresh start deletes the previous chain, so the scenario's state is cleared as well.")
    job.run("devnet.stop", ["devnet/stop.sh"])
    clear_scenario(job)
    job.run("devnet.start", ["devnet/start.sh"], timeout=420)
    tip = chain_tip(job)
    J.set(("steps", "devnet"), {"done": now_iso(), "system_start": tip.get("system_start"),
                                "epoch": tip.get("epoch"), "slot": tip.get("slot")})
    poll_status()


def step_build(job):
    job.say("The release binary, as run-demo.sh builds it (a no-op when it is up to date).")
    job.run("cli.build", ["cargo", "build", "--release", "-p", "pop-cli"], timeout=3600)
    v = job.run("cli.version", [POP_REL, "--version"])
    r = job.run("setup", pop("setup"))
    J.set(("steps", "build"), {"done": now_iso(), "circuit_id": r.get("circuit_id"), "pop": v.out.strip()})
    job.say(f"Groth16 keys kept (the verifying key must stay stable); circuit_id {r.get('circuit_id')}")


def step_deploy(job):
    job.say("pop onchain build compiles a copy of onchain/ into the UI's deploy directory "
            f"({STATE_REL}/deploy/), refuses scripts that differ from the published blueprint, and checks every "
            "hash with cardano-cli.")
    r = job.run("onchain.build", pop("onchain", "build"))
    new_wallet(job, "funder")
    fund(job, "funder", 1000)
    d = job.run("deploy", pop("deploy", "--funder", "funder"))
    J.set(("steps", "deploy"), {"done": now_iso(), "registry_policy": r.get("registry_policy"),
                                "pop_attest_hash": r.get("pop_attest_hash"), "circuit_id": r.get("circuit_id"),
                                "pop_attest_ref": d.get("pop_attest_ref"),
                                "issuer_registry_ref": d.get("issuer_registry_ref")})
    job.say("Reference scripts published and pop_attest's reward account registered (its publish handler ran).")


def step_issuer(job):
    job.say(f"{ISSUER_DISPLAY} ({ISSUER}): a zkbk Schnorr/Jubjub key whose mock PAV oracle certifies at most one "
            "PRF key per national id.")
    if not (STATE / "issuers" / ISSUER / "issuer.secret.json").is_file():
        job.run("issuer.init", pop("issuer", "init", ISSUER))
    fund(job, f"{ISSUER}-admin", 100)
    reg = STATE / "issuers" / ISSUER / "registry.json"
    if not reg.is_file():
        r = job.run("issuer.register", pop("issuer", "register", ISSUER))
        job.say(f"On-chain issuer registry entry: {r.get('issuer_ref')}")
    read_registry(job)
    J.set(("steps", "issuer"), {"done": now_iso()})
    job.say("At registration issuer_registry checked that ipk is a Jubjub point not of small order and that the "
            "datum's prf_base is H(ipk), from a hint (SPEC v1.2 §6.1).")


def read_registry(job):
    """The registry address's UTxOs: the query pop issuer register makes to read the entry back."""
    dep = deployment()
    r = job.run("registry.read", [CLI, "conway", "query", "utxo", "--address", dep["issuer_registry"]["address"],
                                  "--testnet-magic", MAGIC, "--output-json"])
    (UI_STATE).mkdir(parents=True, exist_ok=True)
    (UI_STATE / "registry-utxos.json").write_text(r.out, encoding="utf-8")
    J.set(("issuer", "registry_read"), {"at": now_iso(), "job": job.id})


def issue_one(job, name):
    info = PEOPLE[name]
    hd = STATE / "holders" / name
    if credential_path(name).is_file():
        job.say(f"{info['display']} already holds a credential")
        return
    if not (hd / "holder.secret.json").is_file():
        job.run(f"holder.init.{name}", pop("holder", "init", name))
    req = f"{STATE_REL}/holders/{name}/requests/{ISSUER}.json"
    job.run(f"holder.request.{name}", pop("holder", "request", name, "--issuer", ISSUER, "--full-name",
                                          info["display"], "--dob", info["dob"], "--citizenship", "1", "--id",
                                          info["nid"]))
    r = job.run(f"issuer.issue.{name}", pop("issuer", "issue", ISSUER, "--request", req))
    cred = rel(r.get("credential", ""))
    a = job.run(f"holder.accept.{name}", pop("holder", "accept", name, "--credential", cred))
    J.set(("people", name, "issuance"), {
        "ok": True, "at": now_iso(), "job": job.id, "credential_issuer_copy": cred, "nid": info["nid"],
        "admission": r.get("admission"), "revocation_id": r.get("revocation_id"),
        "adult_since": r.get("adult_since"), "expiry": r.get("expiry"),
        "eligible_today": a.get("eligible_today")})


def mallory_attempt(job):
    name, display, dob, nid = MALLORY
    job.say("Mallory asks for a SECOND credential under Alice's national id (NID-001) with a fresh key K.")
    if not (STATE / "holders" / name / "holder.secret.json").is_file():
        job.run(f"holder.init.{name}", pop("holder", "init", name))
    req = f"{STATE_REL}/holders/{name}/requests/{ISSUER}.json"
    job.run(f"holder.request.{name}", pop("holder", "request", name, "--issuer", ISSUER, "--full-name", display,
                                          "--dob", dob, "--citizenship", "1", "--id", nid))
    r = job.run(f"issuer.issue.{name}", pop("issuer", "issue", ISSUER, "--request", req), expect="fail",
                pattern=PAT_MALLORY)
    J.set(("people", name, "issuance"), {"ok": False, "at": now_iso(), "job": job.id, "nid": nid,
                                         "refused": human_error(r)})
    job.say("Refused as expected: one PRF key per national id (a different P_U for a known id is not a renewal).")


def step_credentials(job):
    job.say("Issuance is off-chain: Schnorr proofs of knowledge of K and of the holder key (SPEC §3.1).")
    for name in [p[0] for p in PERSONS]:
        issue_one(job, name)
    job.say("Alice to Erin are adults with unexpired credentials; Frank (born 2012-01-01) gets one too, but "
            "cannot attest.")
    if not J.get("people", "mallory", "issuance"):
        mallory_attempt(job)
    J.set(("steps", "credentials"), {"done": now_iso()})


def step_dreps(job):
    job.say("Whale delegates 9,000 ADA to its own DRep; Minnow delegates 300 ADA.")
    for w, *_ in DREPS:
        new_wallet(job, w)
    for w, _, ada, *_ in DREPS:
        fund(job, w, ada)
    for w, display, *_ in DREPS:
        drep_file = STATE / "wallets" / w / "drep.json"
        if not drep_file.is_file():
            r = job.run(f"drep.register.{w}", pop("drep", "register", w))
            J.set(("dreps", w, "registration"), {"drep_id": r.get("drep_id"), "drep_key_hash": r.get("drep_key_hash"),
                                                 "tx_id": r.get("tx_id"), "at": now_iso()})
    J.set(("steps", "dreps"), {"done": now_iso()})


def step_survey(job):
    job.say("The owner, the proposer and the relayer get wallets. The relayer gets three UTxOs, so a vote "
            "transaction that was built but never submitted does not block the next one (pop relay build reserves "
            "the inputs of pending builds until they expire).")
    for w in ("owner", "proposer", "relayer"):
        new_wallet(job, w)
    fund(job, "owner", 100)
    fund(job, "proposer", 300)
    fund(job, "relayer", 500)
    fund(job, "relayer", 100, key="fund.relayer.extra1")
    fund(job, "relayer", 100, key="fund.relayer.extra2")
    act_relayer_show(job)
    if J.get("scenario", "survey") and J.get("scenario", "action"):
        job.say("(survey and Info action exist)")
    else:
        job.say("A CIP-179 v5 survey (one single-choice question, roles DRep and Keyholder, key 9 naming the "
                "issuer's entry) and an Info action whose anchor links it, in the same epoch: the pair is tried up "
                "to three times, as run-demo.sh does.")
        survey = action = None
        r2 = None
        end_epoch = None
        for attempt in (1, 2, 3):
            r = job.run(f"survey.create.try{attempt}", pop("survey", "create", "--owner", "owner", "--spec",
                                                           SURVEY_SPEC, "--min-epoch-slots", "150"))
            survey, end_epoch = r.get("survey_ref"), r.get("end_epoch")
            r2 = job.run(f"gov.info_action.try{attempt}", pop("gov", "info-action", "--proposer", "proposer",
                                                              "--survey", survey), expect="any")
            if r2.rc == 0:
                action = r2.get("gov_action_id")
                break
            job.say(f"info-action did not align (the epoch likely rolled over); recreating the survey "
                    f"(attempt {attempt})")
        if not action:
            raise StepFailed("gov info-action failed in all 3 attempts (an epoch boundary each time, or another "
                             "error such as a busy anchor port 41179; see the console)")
        J.set(("scenario",), {"survey": survey, "end_epoch": end_epoch, "action": action,
                              "proposed_in": r2.get("proposed_in"), "expires_after": r2.get("expires_after"),
                              "anchor_url": r2.get("anchor_url"), "anchor_hash": r2.get("anchor_hash"),
                              "at": now_iso()})
    show = job.run("survey.show", pop("survey", "show", J.get("scenario", "survey")))
    try:
        J.set(("survey_show",), json.loads(show.out))
    except ValueError:
        pass
    J.set(("steps", "survey"), {"done": now_iso()})
    job.say(f"end_epoch = {J.get('scenario', 'end_epoch')} = the Info action's expiry epoch "
            "(checked by gov info-action).")


def step_drep_votes(job):
    s, a = J.get("scenario", "survey"), J.get("scenario", "action")
    job.say("Whale votes No, Minnow votes Yes: the stake-weighted ledger signal. Each also answers the survey as "
            "a DRep (role 0) in the same transaction.")
    for w, display, ada, vote, answer in DREPS:
        def go(w=w, vote=vote, answer=answer):
            resp = json.dumps({"survey": s, "answers": {"0": answer}})
            r = job.run(f"drep.vote.{w}", pop("drep", "vote", w, "--action", a, "--vote", vote,
                                                "--survey-response", resp))
            J.set(("dreps", w, "vote"), {"vote": vote, "answer": answer, "tx_id": r.get("tx_id"), "at": now_iso(),
                                         "job": job.id})
        once(job, f"drep.vote.{w}", go)
    J.set(("steps", "drep_votes"), {"done": now_iso()})


STEP_FNS = {"devnet": step_devnet, "build": step_build, "deploy": step_deploy, "issuer": step_issuer,
            "credentials": step_credentials, "dreps": step_dreps, "survey": step_survey,
            "drep_votes": step_drep_votes}


def act_prepare(job):
    for name in STEP_ORDER:
        job.say("")
        job.say(f"== {STEP_ORDER.index(name) + 1}. {STEP_TITLES[name]} ==")
        STEP_FNS[name](job)
    return "The scenario is ready: the persons can vote."


def act_step(job, step):
    STEP_FNS[step](job)


# ------------------------------------------------------------------------- person votes
def latest_round(name, pred=None):
    for r in reversed(person_rounds(name)):
        if pred is None or pred(r):
            return r
    return None


def proof_facts(package_rel) -> dict:
    p = read_json(REPO / package_rel) or {}
    att = p.get("attestation") or {}
    e = att.get("entry") or {}
    sizes = {k: len(e.get(k, "")) // 2 for k in ("proof_a", "proof_b", "proof_c")}
    return {"proof_bytes": sum(sizes.values()), "proof_parts": sizes,
            "redeemer_bytes": len(att.get("redeemer_cbor", "")) // 2,
            "metadata_bytes": len(p.get("response_metadata_cbor", "")) // 2,
            "h2c_counter": (e.get("h2c") or {}).get("counter")}


def act_vote_prepare(job, person, answer, new_key=False):
    s = J.get("scenario", "survey")
    kind = "attested-new-key" if new_key else "attested"
    rid = new_round(person, kind, answer)
    args = ["vote", "prepare", person, "--survey", s, "--issuer", ISSUER, "--answers",
            json.dumps({"0": answer})]
    if new_key:
        args.append("--new-key")
    expect, pattern = ("fail", PAT_FRANK) if person == "frank" else ("ok", None)
    job.say(f"{PEOPLE[person]['display']} proves the Groth16 attestation: a fresh key kh for this survey, the "
            "72 MB proving key, one proof, checked natively against the on-chain registry datum.")
    try:
        r = job.run(f"vote.prepare.{person}", pop(*args), expect=expect, pattern=pattern)
    except StepFailed as e:
        save_round(person, rid, {"prepare": {"ok": False, "error": str(e), "job": job.id, "at": now_iso()}})
        raise
    if expect == "fail":
        save_round(person, rid, {"refusal": {"message": human_error(r), "secs": r.secs, "job": job.id, "at": now_iso()}})
        job.say("Refused as expected, before any proof: the credential does not make Frank adult on the voting "
                "day, so the circuit would be unsatisfiable.")
        return "Refused as expected: not adult on the voting day."
    load = re.search(r"proving key loaded in ([0-9.]+)s", r.err)
    prove = re.search(r"attestation proved in ([0-9.]+)s", r.err)
    pkg = rel(r.get("package", ""))
    today = r.get("today", "")
    m = re.match(r"(\d+) \(([0-9-]+)\)", today)
    facts = {"ok": True, "package": pkg, "package_name": os.path.basename(pkg), "kh": r.get("kh"),
             "nullifier": r.get("nullifier"), "today": int(m.group(1)) if m else None,
             "today_date": m.group(2) if m else None, "key_load_s": float(load.group(1)) if load else None,
             "prove_s": float(prove.group(1)) if prove else None, "total_s": r.secs, "job": job.id, "at": now_iso()}
    facts.update(proof_facts(pkg))
    save_round(person, rid, {"prepare": facts})
    job.say(f"{person}: kh={facts['kh']} nullifier={facts['nullifier']}")
    return f"Proof ready: {facts['proof_bytes']} bytes, proved in {facts['prove_s']} s."


def act_vote_change(job, person, answer):
    s = J.get("scenario", "survey")
    rid = new_round(person, "change", answer)
    job.say(f"{PEOPLE[person]['display']} changes the answer: a new response by the same kh, no new proof (the key "
            "is already bound to the nullifier).")
    try:
        r = job.run(f"vote.change.{person}", pop("vote", "change", person, "--survey", s, "--answers",
                                                 json.dumps({"0": answer})))
    except StepFailed as e:
        save_round(person, rid, {"prepare": {"ok": False, "error": str(e), "job": job.id, "at": now_iso()}})
        raise
    pkg = rel(r.get("package", ""))
    facts = {"ok": True, "package": pkg, "package_name": os.path.basename(pkg), "kh": r.get("kh"),
             "nullifier": None, "job": job.id, "at": now_iso(), "total_s": r.secs}
    facts.update(proof_facts(pkg))
    save_round(person, rid, {"prepare": facts})
    return "New answer package ready (no proof needed)."


def find_round_by_package(package_name):
    for name in VOTERS:
        for r in person_rounds(name):
            if (r.get("prepare") or {}).get("package_name") == package_name:
                return name, r
    return None, None


def act_relay_build(job, person, rid):
    rnd = next(r for r in person_rounds(person) if r["id"] == rid)
    pkg = rnd["prepare"]["package"]
    job.say("The relayer checks the package, verifies the proof against the on-chain registry datum before paying, "
            "and builds the transaction; cardano-cli runs pop_attest with the ledger's evaluator.")
    r = job.run("relay.build", pop("relay", "build", "relayer", "--package", pkg))
    body = rel(r.get("tx_body", ""))
    note = next((ln for ln in r.err.splitlines() if ln.startswith(("attested vote:", "vote change:"))), None)
    validity = read_json(REPO / os.path.dirname(body) / "validity.json") or {}
    view = tx_view(job, "tx.view", "--tx-body-file", body)
    summary = summarize_view(view, read_json(DEPLOYMENT) or {})
    posix = None
    if note:
        m = re.search(r"POSIX \[(\d+), (\d+)\)", note)
        if m:
            posix = [int(m.group(1)), int(m.group(2))]
    tip = validity.get("tip")
    upper = int(r.get("invalid_hereafter") or 0)
    build = {"tx_body": body, "tx_dir": os.path.dirname(body), "tx_id": r.get("tx_id"), "invalid_hereafter": upper,
             "invalid_before": validity.get("invalid_before"), "tip": tip,
             "ttl": (upper - tip) if isinstance(tip, int) and upper else None, "note": note, "posix": posix,
             "body_bytes": envelope_bytes(body), "job": job.id, "at": now_iso()}
    build.update(summary)
    save_round(person, rid, {"build": build})
    u = summary.get("attest_units") or {}
    return (f"Transaction {str(r.get('tx_id'))[:12]}… built: fee {summary['fee']:,} lovelace"
            + (f", pop_attest {u.get('steps'):,} CPU steps" if u.get("steps") else ""))


def act_vote_cosign(job, person, rid):
    rnd = next(r for r in person_rounds(person) if r["id"] == rid)
    body = rnd["build"]["tx_body"]
    job.say("The voter checks what the body carries (its own response and attestation, on pop_attest's withdrawal, "
            "with a near upper validity bound) and witnesses it with kh.")
    r = job.run(f"vote.cosign.{person}", pop("vote", "cosign", person, "--tx", body))
    save_round(person, rid, {"cosign": {"witness": rel(r.get("witness", "")), "tx_id": r.get("tx_id"),
                                        "invalid_hereafter": r.get("invalid_hereafter"), "job": job.id,
                                        "at": now_iso()}})
    return "Co-signed: the witness goes back to the relayer."


def act_relay_submit(job, person, rid):
    rnd = next(r for r in person_rounds(person) if r["id"] == rid)
    body, wit = rnd["build"]["tx_body"], rnd["cosign"]["witness"]
    job.say("The relayer adds its own witness, submits, and waits until the node and Yaci Store have the "
            "transaction; the node runs pop_attest again.")
    r = job.run("relay.submit", pop("relay", "submit", "relayer", "--tx", body, "--witness", wit))
    m = re.search(r"confirmed (\w+) in block (\d+) \(slot (\d+)\) after ([0-9.]+)s", r.err)
    signed = os.path.join(os.path.dirname(body), "signed.json")
    sub = {"tx_id": r.get("tx_id"), "block": int(m.group(2)) if m else None, "slot": int(m.group(3)) if m else None,
           "confirm_s": float(m.group(4)) if m else None, "signed_bytes": envelope_bytes(signed),
           "signed": signed, "job": job.id, "at": now_iso()}
    save_round(person, rid, {"submit": sub})
    act_relayer_show(job)
    return f"Included in block {sub['block']} (slot {sub['slot']})." if m else "Submitted."


def round_for(person, phase):
    """The round a phase applies to: the latest round, if it is at that phase."""
    r = latest_round(person)
    if r is None:
        raise BadRequest(f"{PEOPLE[person]['display']} has not prepared a vote yet.")
    prep = r.get("prepare") or {}
    if not prep.get("ok"):
        raise BadRequest(f"{PEOPLE[person]['display']}'s latest attempt has no package (see the console).")
    if phase == "build":
        if r.get("build"):
            raise BadRequest("This package was already built into a transaction.")
    elif phase == "cosign":
        if not r.get("build"):
            raise BadRequest("Send the package to the relayer first.")
        if r.get("cosign"):
            raise BadRequest("Already co-signed.")
    elif phase == "submit":
        if not r.get("cosign"):
            raise BadRequest("Co-sign the transaction first.")
        if r.get("submit"):
            raise BadRequest("Already submitted.")
    return r["id"]


def act_vote_all(job, person, answer, new_key=False):
    """vote prepare, relay build, vote cosign, relay submit in one action (run-demo.sh's person_vote)."""
    act_vote_prepare(job, person, answer, new_key)
    rid = latest_round(person)["id"]
    act_relay_build(job, person, rid)
    act_vote_cosign(job, person, rid)
    msg = act_relay_submit(job, person, rid)
    return f"{PEOPLE[person]['display']} voted {answer}. {msg}"


def act_change_all(job, person, answer):
    act_vote_change(job, person, answer)
    rid = latest_round(person)["id"]
    act_relay_build(job, person, rid)
    act_vote_cosign(job, person, rid)
    msg = act_relay_submit(job, person, rid)
    return f"{PEOPLE[person]['display']} changed the answer to {answer}. {msg}"


# ----------------------------------------------------------------------------- attacks
def act_sybil(job, answer):
    s = survey_ref()
    opts = survey_options()
    option = opts.index(answer)
    job.say("A Sybil with no personhood: wallet sybil1 answers as a plain CIP-179 Keyholder, WITHOUT any "
            "attestation. pop always attests, so the transaction is built with demo/lib/adversary.py and cardano-cli, "
            "as run-demo.sh does.")
    new_wallet(job, "sybil1")
    fund(job, "sybil1", 50)
    w = wallet("sybil1")
    d = ATTACKS_REL + "/sybil"
    (REPO / d).mkdir(parents=True, exist_ok=True)
    job.run("sybil.response.cbor", ["python3", ADVERSARY, "plain-response", "--survey", s, "--kh",
                                    w["payment_key_hash"], "--option", str(option), "--out", f"{d}/response.cbor"])
    tx_in = largest_utxo(job, "sybil.utxo", w["address"])
    job.run("sybil.build", [CLI, "conway", "transaction", "build", "--testnet-magic", MAGIC, "--tx-in", tx_in,
                            "--metadata-cbor-file", f"{d}/response.cbor", "--required-signer-hash",
                            w["payment_key_hash"], "--change-address", w["address"], "--out-file", f"{d}/body.json"])
    job.run("sybil.sign", [CLI, "conway", "transaction", "sign", "--tx-body-file", f"{d}/body.json",
                           "--signing-key-file", f"{STATE_REL}/wallets/sybil1/payment.skey", "--testnet-magic", MAGIC,
                           "--out-file", f"{d}/signed.json"])
    t = job.run("sybil.txid", [CLI, "conway", "transaction", "txid", "--tx-file", f"{d}/signed.json",
                               "--output-json"])
    txid = json.loads(t.out)["txhash"]
    job.run("sybil.submit", [CLI, "conway", "transaction", "submit", "--testnet-magic", MAGIC, "--tx-file",
                             f"{d}/signed.json"])
    block = wait_confirmed(job, txid)
    view = tx_view(job, "sybil.view", "--tx-file", f"{d}/signed.json")
    J.set(("attacks", "sybil"), {"ok": True, "tx_id": txid, "kh": w["payment_key_hash"], "answer": answer,
                                 "block": block, "fee": lovelace_of(view.get("fee")),
                                 "signed_bytes": envelope_bytes(f"{d}/signed.json"), "job": job.id, "at": now_iso()})
    return f"Sybil response {txid[:12]}… on chain (block {block}): valid CIP-179, but no attestation binds its key."


def wait_confirmed(job, txid):
    """Waits until the node has output #0 and Yaci Store has indexed the transaction (run-demo.sh's wait_utxo
    and wait_indexed)."""
    q = [CLI, "conway", "query", "utxo", "--tx-in", f"{txid}#0", "--testnet-magic", MAGIC, "--output-json"]
    job.say("$ " + shlex.join(q) + "   (repeated every 0.5 s, at most 120 s)")
    for _ in range(240):
        rc, out, _ = _quiet(q)
        if rc == 0 and txid in out:
            break
        job.sleep(0.5)
    else:
        raise StepFailed(f"output {txid}#0 did not appear within 120 s")
    url = f"{YACI}/txs/{txid}"
    job.say(f"GET {url}   (repeated every 0.5 s until Yaci Store has indexed it, at most 60 s)")
    for _ in range(120):
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                block = json.load(resp).get("block_height")
                job.say(f"in the ledger; indexed in block {block}")
                return block
        except Exception:  # noqa: BLE001 - not indexed yet
            job.sleep(0.5)
    raise StepFailed(f"Yaci Store did not index {txid} within 60 s")


def act_forgery(job):
    rnd = latest_round("carol", lambda r: r["kind"].startswith("attested") and (r.get("prepare") or {}).get("ok"))
    pkg = rnd["prepare"]["package"]
    d = ATTACKS_REL + "/forgery"
    (REPO / d).mkdir(parents=True, exist_ok=True)
    job.say("Two forgeries that pop_attest rejects when the relayer builds them, both reusing Carol's package. "
            "cardano-cli conway transaction build runs the ledger's Plutus evaluator with the node's protocol "
            "parameters and UTxO before anything is submitted, so neither forgery reaches the node.")
    r = job.run("relay.build.carol_for_attacks", pop("relay", "build", "relayer", "--package", pkg))
    ca_dir = os.path.dirname(rel(r.get("tx_body", "")))
    args = [ln for ln in (REPO / ca_dir / "build-args.txt").read_text(encoding="utf-8").split("\n") if ln]
    relayer_kh = wallet("relayer")["payment_key_hash"]

    def replace_after(flag, value):
        out, prev = [], None
        for a in args:
            out.append(value if prev == flag else a)
            prev = a
        return out

    results = {}
    job.say("(a) relay Carol's attestation, but require a DIFFERENT signer (Carol's kh missing):")
    a_args = replace_after("--required-signer-hash", relayer_kh)
    (REPO / d / "attack_a.args").write_text("\n".join(a_args) + "\n", encoding="utf-8")
    ra = job.run("attack.wrong_signer", [CLI, "conway", "transaction", "build", "--testnet-magic", MAGIC, *a_args,
                                         "--out-file", f"{d}/attack_a.body"], expect="fail", pattern=PAT_WITHDRAWAL)
    results["wrong_signer"] = {"refused": True, "reason": human_error(ra),
                               "rule": "pop_attest requires att.voter in required_signers (SPEC §6.2 item 3)"}
    job.say("(b) relay Carol's attestation with its nullifier + q (the same value mod q):")
    t = job.run("attack.tamper_redeemer", ["python3", ADVERSARY, "tamper-redeemer", "--package", pkg, "--bump", "q",
                                           "--out", f"{d}/tampered-redeemer.cbor"])
    m = re.search(r"nullifier (\d+) -> (\d+)", t.err)
    b_args = replace_after("--withdrawal-reference-tx-in-redeemer-cbor-file", f"{d}/tampered-redeemer.cbor")
    (REPO / d / "attack_b.args").write_text("\n".join(b_args) + "\n", encoding="utf-8")
    rb = job.run("attack.tampered_nullifier", [CLI, "conway", "transaction", "build", "--testnet-magic", MAGIC,
                                               *b_args, "--out-file", f"{d}/attack_b.body"], expect="fail",
                 pattern=PAT_WITHDRAWAL)
    results["tampered_nullifier"] = {"refused": True, "reason": human_error(rb),
                                     "nullifier": m.group(1) if m else None, "tampered": m.group(2) if m else None,
                                     "rule": "the range check 0 ≤ nullifier < q (SPEC §2.3, §6.2 item 2)"}
    J.set(("attacks", "forgery"), {"ok": True, "carol_package": os.path.basename(pkg), "relay_tx": r.get("tx_id"),
                                   "relayer_kh": relayer_kh, "results": results, "job": job.id, "at": now_iso()})
    return "Both forgeries were refused by pop_attest at build; nothing was submitted."


def act_small_order(job):
    dep = deployment()
    policy = dep["registry_policy"]
    so_run = ATTACKS_REL + "/small-order-run"
    so = so_run + "/small-order"
    (REPO / so).mkdir(parents=True, exist_ok=True)
    job.say("An adversary (wallet squatter) registers issuer keys of SMALL ORDER: the identity (0, 1) and (0, q-1) "
            "of order 2. The circuit binds the issuer key only through ipk_x, so an entry with x = 0 would let "
            "anyone forge credentials. Each Register is correct in every other respect; pop-core refuses such keys, "
            "so demo/lib/adversary.py writes the files and cardano-cli builds the transaction. Control: a key of "
            "prime order, built the same way (not submitted).")
    new_wallet(job, "squatter")
    fund(job, "squatter", 20)
    w = wallet("squatter")
    seed = largest_utxo(job, "small_order.seed", w["address"])
    job.run("small_order.pp", [CLI, "conway", "query", "protocol-parameters", "--testnet-magic", MAGIC,
                               "--out-file", f"{so}/pp.json"])
    keys = {}
    for key in ("prime", "identity", "order2"):
        f = job.run(f"small_order.{key}.files", ["python3", ADVERSARY, "register-entry", "--key", key, "--seed", seed,
                                                 "--wallet", f"{STATE_REL}/wallets/squatter/wallet.json",
                                                 "--deployment", DEPLOY_REL, "--pp", f"{so}/pp.json",
                                                 "--out-dir", f"{so}/{key}"])
        args = [ln for ln in (REPO / so / key / "build-args.txt").read_text(encoding="utf-8").split("\n") if ln]
        build = [CLI, "conway", "transaction", "build", "--testnet-magic", MAGIC, *args, "--out-file",
                 f"{so}/{key}/body.json"]
        rules = [ln[len("rule: "):] for ln in f.out.splitlines() if ln.startswith("rule: ")]
        if key == "prime":
            r = job.run("small_order.prime.build", build)
            (REPO / so / key / "build.out").write_text(r.out, encoding="utf-8")
            (REPO / so / key / "build.exit").write_text(f"{r.rc}\n", encoding="utf-8")
            keys[key] = {"accepted": True, "detail": r.out.strip(), "rules": rules}
        else:
            r = job.run(f"small_order.{key}.build", build, expect="fail", pattern=PAT_MINT)
            (REPO / so / key / "build.err").write_text(r.err, encoding="utf-8")
            (REPO / so / key / "build.exit").write_text(f"{r.rc}\n", encoding="utf-8")
            by_registry = (f"Script hash: 581c{policy}" in r.err) and (f"ScriptInfo: MintingScript {policy}" in r.err)
            if not by_registry:
                raise StepFailed(f"the {key} Register was refused, but not by issuer_registry {policy} minting")
            keys[key] = {"accepted": False, "reason": human_error(r), "rules": rules}
    reg = job.run("small_order.registry", [CLI, "conway", "query", "utxo", "--address",
                                           dep["issuer_registry"]["address"], "--testnet-magic", MAGIC,
                                           "--output-json"])
    (REPO / so / "registry-utxos.json").write_text(reg.out, encoding="utf-8")
    entries = json.loads(reg.out or "{}")
    job.say("Which rule refused them: each refused build printed the script and its whole script context; they "
            "are replayed offline with the deployed issuer_registry and with a build of it without the small-order "
            "line (demo/lib/small_order_replay.py).")
    rp = job.run("small_order.replay", ["python3", REPLAY, so_run], timeout=600)
    J.set(("attacks", "small_order"), {"ok": True, "keys": keys, "registry_utxos": len(entries),
                                       "replay": [ln for ln in rp.out.splitlines() if ln.strip()][-8:],
                                       "job": job.id, "at": now_iso()})
    return "Both small-order Registers were refused by issuer_registry; the prime-order control passed."


# ------------------------------------------------------------------------ tally & waits
def drep_hash(w):
    d = read_json(STATE / "wallets" / w / "drep.json") or {}
    return d.get("drep_key_hash")


def yaci_dreps() -> dict:
    out = {}
    for page in range(0, 50):
        with urllib.request.urlopen(f"{YACI}/governance-state/dreps?count=100&page={page}", timeout=10) as resp:
            items = json.load(resp)
        for x in items:
            out[x.get("drep_hash")] = x.get("voting_power")
        if len(items) < 100:
            break
    return out


def stake_query(job=None):
    """The node's DRep stake distribution (the query pop tally makes) and Yaci Store's."""
    argv = [CLI, "conway", "query", "drep-stake-distribution", "--all-dreps", "--testnet-magic", MAGIC,
            "--output-json"]
    if job is not None and job.kind == "query_stake":
        r = job.run("drep.stake", argv)
        rc, out = r.rc, r.out
    else:
        rc, out, _ = _quiet(argv)
    node = {}
    if rc == 0:
        try:
            node = {k.rsplit("-", 1)[-1]: v for k, v in json.loads(out).items()}
        except ValueError:
            node = {}
    try:
        yaci = yaci_dreps()
    except Exception:  # noqa: BLE001 - Yaci Store not reachable
        yaci = {}
    tip = (status_now().get("tip") or {})
    res = {"at": now_iso(), "epoch": tip.get("epoch"), "dreps": {}}
    for w, display, *_ in DREPS:
        h = drep_hash(w)
        res["dreps"][w] = {"hash": h, "node": node.get(h), "yaci": yaci.get(h)}
    wv, nv = res["dreps"]["whale"], res["dreps"]["minnow"]
    res["ready"] = bool(wv["node"] and nv["node"] and wv["node"] > nv["node"] > 0
                        and (wv["yaci"], nv["yaci"]) == (wv["node"], nv["node"]))
    J.set(("stake",), res)
    return res


def act_query_stake(job):
    res = stake_query(job)
    return "Both DReps are in the stake distribution." if res["ready"] else \
        "The stake distribution does not include both DReps yet (it is taken at the next epoch boundary)."


def act_wait_snapshot(job, then_tally=False):
    job.cancellable = True
    job.say("Waiting until the DRep stake distribution reflects both delegations (an epoch snapshot): the node's "
            "distribution, which the tally sums, and Yaci Store's, which it cross-checks and which lags the epoch "
            "boundary. As run-demo.sh: every 10 s, at most 15 minutes.")
    argv = [CLI, "conway", "query", "drep-stake-distribution", "--all-dreps", "--testnet-magic", MAGIC,
            "--output-json"]
    job.say("$ " + shlex.join(argv))
    job.say(f"GET {YACI}/governance-state/dreps?count=100&page=N")
    t0 = time.time()
    ok = False
    for i in range(90):
        res = stake_query()
        tip = status_now().get("tip") or {}
        w, n = res["dreps"]["whale"], res["dreps"]["minnow"]
        job.say(f"poll {i + 1}: node Whale {w['node']} Minnow {n['node']}; Yaci Store Whale {w['yaci']} "
                f"Minnow {n['yaci']} (epoch {tip.get('epoch')}, {tip.get('slots_to_epoch_end')} slots to its end)")
        if res["ready"]:
            ok = True
            break
        job.sleep(10)
    if not ok:
        raise StepFailed("the DRep stake distribution did not reflect both delegations within 15 minutes")
    job.say(f"stake distribution ready after {time.time() - t0:.0f} s (node and Yaci Store agree)")
    job.cancellable = False
    if then_tally:
        return act_tally(job)
    return "Both DReps are in the stake distribution."


def act_tally(job):
    s = survey_ref()
    job.say("pop tally: Ogmios chain-sync for order and validity, Yaci Store's label-17 bytes (used only if they "
            "reproduce the auxiliary-data hash), the CIP-179 v5 rules, the personhood rule (SPEC §8), and the "
            "stake-weighted DRep votes next to it, never merged.")
    r = job.run("tally", pop("tally", "--survey", s))
    report_dir = os.path.dirname(rel(r.get("report", "")))
    off = job.run("tally.offline", pop("tally", "--offline", report_dir))
    J.set(("tally",), {"dir": report_dir, "tag": os.path.basename(report_dir), "at": now_iso(), "job": job.id,
                       "offline": off.out.strip(), "summary": {k: v[-1] for k, v in r.kv.items()}})
    return "Tally written: " + report_dir


def act_wait_midnight(job):
    job.cancellable = True
    left = ms_to_midnight()
    if left >= MIDNIGHT_GUARD_MS:
        job.say(f"{left // 60000} min remain in the UTC day: no need to wait.")
        return "No need to wait."
    job.say(f"Within 20 minutes of UTC midnight: waiting {left // 1000 + 15} s for the next day so that every "
            "attestation shares one `today` (as run-demo.sh does).")
    end = time.time() + left / 1000 + 15
    while time.time() < end:
        job.sleep(min(30.0, max(0.1, end - time.time())))
        job.say(f"{max(0, int(end - time.time()))} s to go")
    return "A new UTC day has begun."


def act_relayer_show(job):
    r = job.run("relayer.show", pop("wallet", "show", "relayer"))
    try:
        J.set(("relayer_wallet",), {"at": now_iso(), "wallet": json.loads(r.out)[0]})
    except (ValueError, IndexError):
        pass


def act_relayer_fund(job):
    job.run("wallet.fund.relayer", pop("wallet", "fund", "relayer", "100"))
    act_relayer_show(job)
    return "The relayer got another 100 ADA UTxO."


def act_issue(job, person):
    if person == "mallory":
        mallory_attempt(job)
        return "Refused as expected."
    issue_one(job, person)
    return f"{PEOPLE[person]['display']} holds a credential."


def act_stop(job):
    job.run("devnet.stop", ["devnet/stop.sh"])
    poll_status()
    return "The devnet is stopped."


def act_reset(job):
    job.say("Reset: stop the devnet and delete demo/ui/state.")
    job.run("devnet.stop", ["devnet/stop.sh"])
    if STATE.is_dir():
        shutil.rmtree(STATE)
    J.reset()
    RUNNER.forget_all_but(job)
    poll_status()
    job.say(f"deleted {STATE_REL}/")
    return "The scenario is reset: the devnet is stopped and demo/ui/state is empty."


# ------------------------------------------------------------------------ action table
def v_none(p):
    return {}


def v_step(p):
    step = p.get("step")
    if step not in STEP_FNS:
        raise BadRequest("Unknown step.")
    return {"step": step}


def v_person_answer(p):
    person = check_person(p.get("person"), [x[0] for x in PERSONS])
    answer = p.get("answer") or PEOPLE[person]["planned"]
    return {"person": person, "answer": check_answer(answer)}


def pre_scenario(kw=None):
    need_cli()
    need_devnet()
    need_steps("deploy", "issuer", "credentials", "survey")


def pre_vote(kw):
    pre_scenario()
    need_credential(kw["person"])
    if kw["person"] != "frank":
        midnight_guard(kw.get("force"))


def v_vote(p):
    kw = v_person_answer(p)
    kw["force"] = bool(p.get("force"))
    return kw


def v_new_key(p):
    kw = v_vote({"person": "bob", "answer": p.get("answer") or "Yes", "force": p.get("force")})
    kw["new_key"] = True
    return kw


def pre_new_key(kw):
    pre_vote(kw)
    if not any((r.get("submit") or {}).get("tx_id") for r in person_rounds("bob")
               if r["kind"].startswith("attested")):
        raise BadRequest("Bob must vote with his first key before he can attest a second one.")


def pre_change(kw):
    pre_scenario()
    if not any((r.get("submit") or {}).get("tx_id") for r in person_rounds(kw["person"])):
        raise BadRequest(f"{PEOPLE[kw['person']]['display']} has no vote on chain yet: there is nothing to change.")


def v_phase(phase):
    def v(p):
        if p.get("package"):
            name = p["package"]
            if not isinstance(name, str) or not PKG_RE.match(name):
                raise BadRequest("Unknown package.")
            person, rnd = find_round_by_package(name)
            if person is None:
                raise BadRequest("Unknown package.")
            latest = latest_round(person)
            if latest is None or latest["id"] != rnd["id"]:
                raise BadRequest("This package is not the voter's latest one; only the latest can be relayed.")
        else:
            person = check_person(p.get("person"), [x[0] for x in PERSONS])
        return {"person": person, "rid": round_for(person, phase)}
    return v


def pre_relay(kw):
    pre_scenario()


def pre_forgery(kw):
    pre_scenario()
    if not latest_round("carol", lambda r: r["kind"].startswith("attested") and (r.get("prepare") or {}).get("ok")):
        raise BadRequest("Carol must generate her proof first: both forgeries reuse her package.")


def pre_sybil(kw):
    pre_scenario()


def pre_tally(kw):
    need_cli()
    need_devnet()
    survey_ref()


def pre_wait(kw):
    need_cli()
    need_devnet()
    need_steps("dreps")


def pre_devnet_any(kw):
    pass


def pre_issue(kw):
    need_cli()
    need_devnet()
    need_steps("issuer")


def v_issue(p):
    return {"person": check_person(p.get("person"))}


def v_sybil(p):
    answer = p.get("answer") or "Yes"
    return {"answer": check_answer(answer)}


def pre_step(kw):
    step = kw["step"]
    if step in ("devnet", "build"):  # the build needs no chain
        if step == "devnet":
            pre_prepare(kw)
        return
    need_cli()
    need_steps("devnet")
    need_devnet()
    need_steps(*STEP_ORDER[1:STEP_ORDER.index(step)])


def pre_prepare(kw):
    if not (REPO / "artifacts/keys/attest.pk").is_file() or not (REPO / "artifacts/keys/attest.vk").is_file():
        raise BadRequest("artifacts/keys/attest.pk or attest.vk is missing (git checkout -- artifacts/keys restores "
                         "it); the demo never runs a new Groth16 setup.")


ACTIONS = {
    "prepare": ("Prepare scenario", act_prepare, v_none, pre_prepare),
    "step": (lambda kw: STEP_TITLES[kw["step"]], act_step, v_step, pre_step),
    "issue": (lambda kw: f"Issue a credential to {PEOPLE[kw['person']]['display']}", act_issue, v_issue, pre_issue),
    "vote_prepare": (lambda kw: f"{PEOPLE[kw['person']]['display']}: generate proof", act_vote_prepare, v_vote,
                     pre_vote),
    "relay_build": (lambda kw: f"Relayer builds {PEOPLE[kw['person']]['display']}'s transaction", act_relay_build,
                    v_phase("build"), pre_relay),
    "vote_cosign": (lambda kw: f"{PEOPLE[kw['person']]['display']}: co-sign", act_vote_cosign, v_phase("cosign"),
                    pre_relay),
    "relay_submit": (lambda kw: f"Relayer submits {PEOPLE[kw['person']]['display']}'s transaction", act_relay_submit,
                     v_phase("submit"), pre_relay),
    "vote_all": (lambda kw: f"{PEOPLE[kw['person']]['display']} votes {kw['answer']}", act_vote_all, v_vote,
                 pre_vote),
    "vote_change": (lambda kw: f"{PEOPLE[kw['person']]['display']}: change the answer to {kw['answer']}",
                    act_vote_change, v_person_answer, pre_change),
    "change_all": (lambda kw: f"{PEOPLE[kw['person']]['display']} changes the answer to {kw['answer']}",
                   act_change_all, v_person_answer, pre_change),
    "double_vote": (lambda kw: f"Bob votes {kw['answer']} with a second key", act_vote_all, v_new_key,
                    pre_new_key),
    "sybil": (lambda kw: f"Sybil answers {kw['answer']} without personhood", act_sybil, v_sybil, pre_sybil),
    "forgery": ("Forged attestations (Carol's package)", act_forgery, v_none, pre_forgery),
    "small_order": ("Issuer keys of small order", act_small_order, v_none,
                    lambda kw: (need_cli(), need_devnet(), need_steps("deploy"))),
    "query_stake": ("Query the DRep stake distribution", act_query_stake, v_none, pre_wait),
    "wait_snapshot": ("Wait for the stake snapshot", act_wait_snapshot, v_none, pre_wait),
    "wait_and_tally": ("Wait for the stake snapshot, then tally", lambda job: act_wait_snapshot(job, True), v_none,
                       lambda kw: (pre_wait(kw), survey_ref())),
    "tally": ("Run the tally", act_tally, v_none, pre_tally),
    "wait_midnight": ("Wait for the next UTC day", act_wait_midnight, v_none, pre_devnet_any),
    "relayer_show": ("Refresh the relayer wallet", act_relayer_show, v_none,
                     lambda kw: (need_cli(), need_devnet(), need_steps("survey"))),
    "relayer_fund": ("Fund the relayer (+100 ADA)", act_relayer_fund, v_none,
                     lambda kw: (need_cli(), need_devnet(), need_steps("survey"))),
    "stop": ("Stop the devnet", act_stop, v_none, pre_devnet_any),
    "reset": ("Reset scenario", act_reset, v_none, pre_devnet_any),
}


def start_action(name, params) -> Job:
    if name not in ACTIONS:
        raise BadRequest("Unknown action.")
    if not isinstance(params, dict):
        raise BadRequest("params must be an object.")
    title, fn, validate, check = ACTIONS[name]
    kwargs = validate(params)
    busy = RUNNER.busy()
    if busy:
        raise BadRequest(f"Another action is running: {busy.title}. Wait for it to finish.", code="busy", status=409)
    check(kwargs)
    kwargs.pop("force", None)
    t = title(kwargs) if callable(title) else title
    return RUNNER.start(name, t, fn, kwargs)


# ----------------------------------------------------------------------------- views
def to_hex32(v) -> str:
    try:
        return format(int(v), "064x")
    except (TypeError, ValueError, decimal.InvalidOperation):
        return ""


def issuer_view() -> dict:
    d = STATE / "issuers" / ISSUER
    out = {"name": ISSUER, "display": ISSUER_DISPLAY, "info": read_json(d / "issuer.json"),
           "public": read_json(d / "issuer.public.json"), "registry": read_json(d / "registry.json"),
           "pav": read_json(d / "pav.json"), "entry": None}
    reg = out["registry"] or {}
    utxos = read_json(UI_STATE / "registry-utxos.json", exact_ints=True)
    if isinstance(utxos, dict) and reg.get("asset_name"):
        for txin, u in utxos.items():
            tokens = (u.get("value") or {}).get(reg.get("registry_policy"), {})
            if reg["asset_name"] in tokens:
                fields = ((u.get("inlineDatum") or {}).get("fields")) or []
                try:
                    out["entry"] = {
                        "utxo": txin, "lovelace": int((u.get("value") or {}).get("lovelace", 0)),
                        "ipk_x": to_hex32(fields[0]["int"]), "ipk_y": to_hex32(fields[1]["int"]),
                        "prf_base_x": to_hex32(fields[2]["int"]), "prf_base_y": to_hex32(fields[3]["int"]),
                        "revocation_root": str(int(fields[4]["int"])), "admin": fields[5]["bytes"],
                        "info": fields[6]["bytes"], "datum_hash": u.get("inlineDatumhash"),
                        "source": "cardano-cli conway query utxo --address <registry address> --output-json"}
                except (KeyError, IndexError, TypeError, ValueError):
                    out["entry"] = None
    out["registry_read"] = J.get("issuer", "registry_read")
    return out


def person_view(name) -> dict:
    info = PEOPLE[name]
    hd = STATE / "holders" / name
    cred = read_json(credential_path(name))
    req = read_json(hd / "requests" / f"{ISSUER}.json")
    return {"name": name, "display": info["display"], "dob": info["dob"], "nid": info["nid"],
            "planned": info["planned"], "has_holder": (hd / "holder.secret.json").is_file(),
            "request": {"identifier": req.get("identifier"), "attributes": req.get("attributes")} if req else None,
            "credential": {"attributes": cred.get("attributes"), "schema_id": cred.get("schema_id"),
                           "issuer_pk": cred.get("issuer_pk"), "root": cred.get("root")} if cred else None,
            "issuance": J.get("people", name, "issuance"), "rounds": person_rounds(name)}


def packages_view() -> list:
    out = []
    d = STATE / "packages"
    if not d.is_dir():
        return out
    for f in sorted(d.glob("pkg-*.json"), key=lambda p: p.stat().st_mtime):
        p = read_json(f) or {}
        att = p.get("attestation") or {}
        name, rnd = find_round_by_package(f.name)
        out.append({"file": f.name, "kh": p.get("voter_kh"), "today": p.get("today"),
                    "created_at": p.get("created_at"), "attested": bool(att), "nullifier": att.get("nullifier"),
                    "issuer": att.get("issuer"), "redeemer_bytes": len(att.get("redeemer_cbor", "")) // 2,
                    "metadata_bytes": len(p.get("response_metadata_cbor", "")) // 2,
                    "round": {"person": name, "id": rnd["id"], "build": rnd.get("build"), "cosign": rnd.get("cosign"),
                              "submit": rnd.get("submit")} if rnd else None})
    return out


def governance_view() -> dict:
    out = {"survey": J.get("survey_show"), "scenario": J.get("scenario"), "action": None, "anchor": None,
           "dreps": []}
    a = J.get("scenario", "action")
    if a:
        rec = read_json(STATE / "gov" / f"{a.replace('#', '-')}.json")
        out["action"] = rec
        if rec and rec.get("anchor_file"):
            anchor_path = Path(rec["anchor_file"])
            if str(anchor_path.resolve()).startswith(str(STATE.resolve())):
                doc = read_json(anchor_path)
                if isinstance(doc, dict):
                    out["anchor"] = {"body": doc.get("body"), "hashAlgorithm": doc.get("hashAlgorithm"),
                                     "file": rel(anchor_path)}
    for w, display, ada, vote, answer in DREPS:
        out["dreps"].append({"wallet": w, "display": display, "ada": ada, "planned_vote": vote,
                             "planned_answer": answer, "drep": read_json(STATE / "wallets" / w / "drep.json"),
                             "address": wallet(w).get("address"), "registration": J.get("dreps", w, "registration"),
                             "vote": J.get("dreps", w, "vote")})
    out["stake"] = J.get("stake")
    return out


def legend() -> dict:
    m = {}
    for name in VOTERS:
        for r in person_rounds(name):
            kh = (r.get("prepare") or {}).get("kh")
            if kh:
                m.setdefault(kh, PEOPLE[name]["display"])
    s = J.get("attacks", "sybil", "kh")
    if s:
        m[s] = "Sybil"
    for w, display, *_ in DREPS:
        h = drep_hash(w)
        if h:
            m[h] = f"DRep {display}"
    return m


def results_view() -> dict:
    t = J.get("tally")
    if not t:
        return None
    d = REPO / t["dir"]
    report, ledger = read_json(d / "report.json"), read_json(d / "ledger.json")
    if not isinstance(report, dict):
        return None
    ph = report.get("personhood") or {}

    def options(q):
        res = (q or {}).get("result") or {}
        return [{"label": o.get("label"), "count": o.get("count")} for o in res.get("options") or []]

    roles = {r.get("role"): r for r in report.get("roles") or []}
    kq = ((roles.get("keyholder") or {}).get("questions") or [None])[0]
    dq = ((roles.get("drep") or {}).get("questions") or [None])[0]
    pq = (ph.get("questions") or [None])[0]
    stake = None
    for a in (ledger or {}).get("actions") or []:
        if a.get("attached"):
            stake = {"action": a.get("action_id"), "totals": a.get("totals"), "complete": a.get("complete"),
                     "sources_agree": a.get("sources_agree"), "power_source": a.get("power_source"),
                     "dreps": [{"hash": (x.get("drep") or {}).get("hash"), "vote": x.get("vote"), "tx": x.get("tx"),
                                "power": x.get("voting_power_node"), "yaci": x.get("voting_power_yaci")}
                               for x in a.get("dreps") or []]}
    audit = []
    for a in ph.get("attestation_audit") or []:
        st = a.get("status") or {}
        audit.append({"tx": (a.get("tx") or {}).get("tx_hash"), "slot": (a.get("tx") or {}).get("slot"),
                      "voter_kh": a.get("voter_kh"), "nullifier": a.get("nullifier"), "today": a.get("today"),
                      "status": st.get("status"), "by_tx": st.get("by_tx"), "reason": st.get("reason")})
    responses = []
    for e in report.get("audit") or []:
        if e.get("role") != "keyholder":
            continue
        responses.append({"tx": (e.get("id") or {}).get("tx_hash"), "slot": e.get("slot"),
                          "kh": (e.get("credential") or {}).get("hash"), "cip179_counted": e.get("counted"),
                          "cip179_reason": e.get("reason"),
                          "verdict": (e.get("personhood") or {}).get("verdict")})
    return {
        "dir": t["dir"], "tag": t["tag"], "at": t.get("at"), "offline": t.get("offline"),
        "status": report.get("status"), "notes": report.get("notes"), "current_epoch": report.get("current_epoch"),
        "end_epoch": (report.get("definition") or {}).get("end_epoch"), "label": report.get("label"),
        "question": (pq or kq or {}).get("prompt"),
        "personhood": {"status": ph.get("status"), "reason": ph.get("reason"), "persons": ph.get("persons"),
                       "counted": ph.get("counted_responses"), "seen": ph.get("attestations_seen"),
                       "accepted": ph.get("attestations_accepted"), "options": options(pq),
                       "per_issuer": ph.get("per_issuer")},
        "keyholder": {"counted": (roles.get("keyholder") or {}).get("counted"), "options": options(kq)},
        "drep_role": {"counted": (roles.get("drep") or {}).get("counted"), "options": options(dq)},
        "stake": stake, "audit": audit, "responses": responses, "excluded": report.get("excluded"),
        "exclusion_summary": report.get("exclusion_summary"), "ignored": report.get("ignored_transactions"),
        "inputs": (ledger or {}).get("inputs"), "sources": (ledger or {}).get("sources"),
    }


def deployment_view():
    d = read_json(DEPLOYMENT)
    if not isinstance(d, dict):
        return None
    return {"file": DEPLOY_REL, "built_at": d.get("built_at"), "aiken_version": d.get("aiken_version"),
            "sources": d.get("sources"), "circuit_id": d.get("circuit_id"), "registry_policy": d.get("registry_policy"),
            "issuer_registry": {k: (d.get("issuer_registry") or {}).get(k) for k in ("hash", "address", "size")},
            "pop_attest": {k: (d.get("pop_attest") or {}).get(k) for k in ("hash", "template_hash",
                                                                            "reward_address", "size")},
            "network_magic": d.get("network_magic"), "chain": d.get("chain")}


def checklist() -> list:
    steps = J.get("steps", default={}) or {}
    people = {n: person_rounds(n) for n in VOTERS}

    def voted(n, kinds=("attested",)):
        return any(r["kind"] in kinds and (r.get("submit") or {}).get("tx_id") for r in people[n])

    items = [(f"step.{s}", STEP_TITLES[s], bool((steps.get(s) or {}).get("done")), "prepare") for s in STEP_ORDER]
    for n, display, _, _, planned in PERSONS[:5]:
        items.append((f"vote.{n}", f"{display} votes {planned}", voted(n), "vote"))
    items.append(("vote.frank", "Frank is refused (underage)", any(r.get("refusal") for r in people["frank"]), "vote"))
    items.append(("change.alice", "Alice changes her answer (same kh, no new proof)", voted("alice", ("change",)),
                  "vote"))
    items.append(("double.bob", "Bob attests a second key (double vote)", voted("bob", ("attested-new-key",)),
                  "attack"))
    items.append(("attack.sybil", "A Sybil answers without personhood", bool(J.get("attacks", "sybil")), "attack"))
    items.append(("attack.forgery", "Forged attestations are refused", bool(J.get("attacks", "forgery")), "attack"))
    items.append(("attack.small_order", "Issuer keys of small order are refused",
                  bool(J.get("attacks", "small_order")), "attack"))
    items.append(("stake", "The stake snapshot includes both DReps", bool((J.get("stake") or {}).get("ready")),
                  "tally"))
    items.append(("tally", "Tally: stake-weighted next to one person, one vote", bool(J.get("tally")), "tally"))
    return [{"key": k, "label": l, "done": d, "group": g} for k, l, d, g in items]


def full_state() -> dict:
    s = status_now(30)
    return {
        "version": VERSION[0], "repo": str(REPO), "state_dir": STATE_REL, "deployment_file": DEPLOY_REL,
        "steps": J.get("steps", default={}), "step_order": STEP_ORDER, "step_titles": STEP_TITLES,
        "scenario": J.get("scenario", default={}), "checklist": checklist(), "deployment": deployment_view(),
        "issuer": issuer_view(), "people": {n: person_view(n) for n in VOTERS}, "packages": packages_view(),
        "relayer_wallet": J.get("relayer_wallet"), "governance": governance_view(), "results": results_view(),
        "attacks": J.get("attacks", default={}), "legend": legend(), "limits": pp_limits(),
        "options": survey_options(), "cli_built": (REPO / POP_REL).is_file(),
        "chain_matches": (not J.get("steps", "devnet", "system_start")) or
                         (s.get("system_start") in (None, J.get("steps", "devnet", "system_start"))),
    }


def status_payload() -> dict:
    s = status_now(30)
    busy = RUNNER.busy()
    last = RUNNER.summaries()[:1]
    return {"version": VERSION[0], "devnet": s["devnet"], "tip": s["tip"], "tip_at": s["tip_at"],
            "slot_length_ms": s["slot_length_ms"], "epoch_length": s["epoch_length"],
            "system_start": s["system_start"], "error": s["error"], "checked": s["checked"],
            "server_time": time.time(), "ms_to_midnight": ms_to_midnight(),
            "job": busy.summary() if busy else None, "last_job": last[0] if last else None}


# ------------------------------------------------------------------------------- HTTP
STATIC_FILES = {"index.html": "text/html; charset=utf-8", "app.js": "text/javascript; charset=utf-8",
                "style.css": "text/css; charset=utf-8", "fonts/Figtree-Variable.woff2": "font/woff2"}
CSP_APP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
           "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
CSP_REPORT = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ALLOWED_ORIGINS = {f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "pop-ui"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quiet: only errors and actions are logged
        pass

    # -- helpers
    def _send(self, status, body: bytes, ctype, csp=CSP_APP, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", csp)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status, obj):
        self._send(status, json.dumps(obj, default=str).encode("utf-8"), "application/json; charset=utf-8")

    def _error(self, status, message, code="error"):
        self._json(status, {"error": message, "code": code})

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if host not in ALLOWED_HOSTS:
            self._send(403, b"forbidden host\n", "text/plain; charset=utf-8")
            return False
        return True

    # -- GET
    def do_GET(self):
        if not self._host_ok():
            return
        url = urllib.parse.urlsplit(self.path)
        path, q = url.path, urllib.parse.parse_qs(url.query)
        try:
            if path in ("/", "/index.html"):
                return self._static("index.html")
            if path.startswith("/static/"):
                name = path[len("/static/"):]
                if name in STATIC_FILES:
                    return self._static(name)
                return self._error(404, "not found")
            if path == "/favicon.ico":
                return self._send(204, b"", "image/x-icon")
            if path.startswith("/api/"):
                LAST_CLIENT[0] = time.time()
            if path == "/api/status":
                return self._json(200, status_payload())
            if path == "/api/state":
                return self._json(200, full_state())
            if path == "/api/jobs":
                return self._json(200, {"jobs": RUNNER.summaries()})
            if path == "/api/job":
                jid = (q.get("id") or [""])[0]
                try:
                    since = max(0, int((q.get("since") or ["0"])[0] or 0))
                except ValueError:
                    return self._error(400, "bad since")
                if not JOB_ID_RE.match(jid):
                    return self._error(400, "bad job id")
                job = RUNNER.get(jid)
                if job is None:
                    f = JOBS_DIR / f"{jid}.json"
                    d = read_json(f)
                    if not isinstance(d, dict):
                        return self._error(404, "no such job")
                    d["lines"] = (d.get("lines") or [])[since:]
                    return self._json(200, d)
                if isinstance(job, dict):
                    d = read_json(JOBS_DIR / f"{jid}.json") or job
                    d = dict(d)
                    d["lines"] = (d.get("lines") or [])[since:]
                    return self._json(200, d)
                return self._json(200, job.view(since))
            m = re.match(r"^/report/([0-9a-f]{16}-[0-9]{1,5})/report\.html$", path)
            if m and TAG_RE.match(m.group(1)):
                f = STATE / "reports" / m.group(1) / "report.html"
                if f.is_file():
                    return self._send(200, f.read_bytes(), "text/html; charset=utf-8", csp=CSP_REPORT)
                return self._error(404, "no report yet")
            return self._error(404, "not found")
        except Exception as e:  # noqa: BLE001
            traceback.print_exc()
            return self._error(500, f"server error: {e}")

    def do_HEAD(self):
        self.do_GET()

    def _static(self, name):
        f = STATIC_DIR / name
        try:
            body = f.read_bytes()
        except OSError:
            return self._error(404, "missing static file")
        self._send(200, body, STATIC_FILES[name])

    # -- POST
    def do_POST(self):
        if not self._host_ok():
            return
        if self.headers.get("X-Pop-UI") != "1":
            return self._error(403, "missing the X-Pop-UI header", "csrf")
        origin = self.headers.get("Origin")
        if origin is not None and origin not in ALLOWED_ORIGINS:
            return self._error(403, "cross-origin request refused", "csrf")
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            return self._error(415, "send JSON")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0 or n > 65536:
            return self._error(413, "request too large")
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return self._error(400, "invalid JSON")
        LAST_CLIENT[0] = time.time()
        path = urllib.parse.urlsplit(self.path).path
        try:
            if path == "/api/action":
                if not isinstance(body, dict):
                    raise BadRequest("send an object")
                job = start_action(body.get("action"), body.get("params") or {})
                print(f"[{now_iso()}] action {body.get('action')} -> {job.id}: {job.title}", flush=True)
                return self._json(202, {"job": job.summary()})
            if path == "/api/cancel":
                busy = RUNNER.busy()
                if not busy or not busy.cancellable:
                    raise BadRequest("Nothing to stop: only waits can be stopped.")
                busy.cancel.set()
                return self._json(200, {"ok": True})
            return self._error(404, "not found")
        except BadRequest as e:
            return self._json(e.status, {"error": str(e), "code": e.code})
        except Exception as e:  # noqa: BLE001
            traceback.print_exc()
            return self._error(500, f"server error: {e}")


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    address_family = socket.AF_INET6 if HOST_IP.version == 6 else socket.AF_INET


def main():
    os.chdir(REPO)
    try:
        httpd = Server((HOST, PORT), Handler)
    except OSError as e:
        sys.exit(f"cannot listen on {HOST}:{PORT}: {e} (POP_UI_PORT changes the port, POP_UI_BIND the address)")
    threading.Thread(target=poller, daemon=True).start()
    where = f"[{HOST}]:{PORT}" if HOST_IP.version == 6 else f"{HOST}:{PORT}"
    print(f"pop demo UI on http://127.0.0.1:{PORT}/  (listening on {where}; repository {REPO})", flush=True)
    if not HOST_IP.is_loopback:
        print(f"WARNING: POP_UI_BIND={HOST} accepts connections from outside this host, and the UI has no "
              "authentication. Use it only inside a container whose port is published on the host's loopback "
              f"(docker run -p 127.0.0.1:{PORT}:{PORT}). Browsers must use http://127.0.0.1:{PORT}/ or "
              f"http://localhost:{PORT}/ (other Host headers are refused).", flush=True)
    print(f"state: {STATE_REL}/  deployment: {DEPLOY_REL}  (Ctrl-C stops the server; the devnet keeps running)",
          flush=True)
    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        print("server stopped", flush=True)


if __name__ == "__main__":
    main()
