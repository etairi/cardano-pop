#!/usr/bin/env python3
"""Lifecycle regression tests for the devnet scripts. Run it through verify/lifecycle.sh.

Each check reproduces a finding of the independent review of 2026-10-02 and asserts the fixed
behaviour. The devnet must be STOPPED when this starts (it refuses otherwise, so it never disturbs a
devnet someone else is using); it is started three times and left stopped.

  unit.procs        verify/test_procs.py: process classification on synthetic process tables
  unit.lib          lib.sh helpers in a bash harness: record_tip on the genesis tip the review
                    captured (no abort under `set -e`, no truncated file), stability_window on empty /
                    truncated / missing records, is_positive_int
  args.start        start.sh --timeout abc: refused before anything is launched
  args.topup        topup.sh <addr> 00: input error; 007 passes validation (normalised to 7)
  client.stopped    stopped devnet + a client `$CARDANO_CLI ... txid` waiting on stdin: status.sh says
                    STOPPED (exit 1) and stop.sh leaves the client alone
  client.stopped.poll
                    40 x status.sh --quiet while a client polls `query tip` every 0.2 s: all exit 1
  client.poll_start start.sh while a client polls `cardano-cli query tip` every 0.1 s: starts (exit 0)
  session           every devnet process is in the process group recorded in .home/run/devnet.pgid,
                    led by yaci-cli and different from the caller's group
  args.reset        reset.sh --timeout abc on the running devnet: refused, devnet untouched
  topup.leading0    topup.sh <addr> 007 funds 7 ADA
  sigint            start.sh run as a foreground job (own process group, SIGINT default) gets SIGINT
                    20 s in: exits 130 with the background message, the devnet still becomes healthy
  lock.concurrent   two start.sh launched together: one starts, the other waits for the lifecycle
                    lock and then refuses ("already running"); exactly one yaci-cli runs
  stop              stop.sh, status.sh exit 1, and e2e.py's independent leftover scan is clean
Outputs: logs/lifecycle-<UTC>/{transcript.log, summary.json, REPORT.md, *.txt}.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import e2e  # noqa: E402  (Run, leftovers, versions, keygen, enterprise_addr, utxos)

DEVNET, CLI, MAGIC, E = e2e.DEVNET, e2e.CLI, e2e.MAGIC, e2e.E
GENESIS_TIP = '{"epoch":0,"era":"Conway","slotInEpoch":0,"slotsToEpochEnd":300,"syncProgress":"61.89"}'


def script(name: str) -> str:
    return os.path.join(DEVNET, name)


def status(run: e2e.Run) -> int:
    return run.sh([script("status.sh"), "--quiet"], check=False, cwd=DEVNET).returncode


def procs_table() -> list[list[str]]:
    out = subprocess.run(["python3", script("procs.py"), "table"], capture_output=True, text=True, check=True).stdout
    return [line.split(None, 4) for line in out.splitlines()]


def spawn(cmd: str) -> subprocess.Popen:
    """A client shell pipeline in its own session (so it can be killed as a group)."""
    return subprocess.Popen(["/bin/sh", "-c", cmd], start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def kill_group(p: subprocess.Popen) -> None:
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    p.wait()


def wait_for(pred, timeout: float, step: float = 0.2) -> bool:
    t0 = time.time()
    while time.time() - t0 < timeout:
        if pred():
            return True
        time.sleep(step)
    return False


def client_pids(fragment: str) -> list[int]:
    out = subprocess.run(["ps", "-axww", "-o", "pid=,command="], capture_output=True, text=True).stdout
    return [int(line.split(None, 1)[0]) for line in out.splitlines()
            if line.split(None, 1)[1:] and line.split(None, 1)[1].startswith(CLI) and fragment in line]


LIB_HARNESS = r'''
. "$1/lib.sh"
POP_RUN_DIR="$2"; mkdir -p "$POP_RUN_DIR"; f="$POP_RUN_DIR/last-stop.json"
ok() { echo "PASS $*"; }; bad() { echo "FAIL $*"; }
echo '{"slot": 1}' >"$f"
node_tip() { printf '%s\n' "$3"; }
out="$( (set -e; record_tip; echo after) 2>&1 )"
case "$out" in *"tip not recorded"*after) [ ! -e "$f" ] && [ ! -e "$f.tmp" ] && ok "record_tip genesis tip: returns, no file left: $out" || bad "record_tip genesis: file left";; *) bad "record_tip genesis: $out";; esac
node_tip() { printf '%s\n' '{"block":945,"epoch":3,"era":"Conway","hash":"fc41","slot":947,"syncProgress":"100.00"}'; }
record_tip 2>/dev/null; grep -q '"slot": 947' "$f" && ok "record_tip normal tip: $(cat "$f")" || bad "record_tip normal tip"
node_tip() { return 1; }
record_tip 2>/dev/null && [ ! -e "$f" ] && ok "record_tip node down: returns 0, no file" || bad "record_tip node down"
SHELLEY_GENESIS="$2/sg.json"
python3 -c 'import json,sys,time; from datetime import datetime,timezone
json.dump({"systemStart": datetime.fromtimestamp(time.time()-1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
 "slotLength": 1, "securityParam": 1200, "activeSlotsCoeff": 1.0}, open(sys.argv[1], "w"))' "$SHELLEY_GENESIS"
for case_ in ":2" '{"slot": :2' '{"slot": 900}:0' '[1]:2'; do
  content="${case_%:*}"; want="${case_##*:}"; printf '%s' "$content" >"$f"; rc=0; msg="$(stability_window)" || rc=$?
  [ "$rc" = "$want" ] && ok "stability_window [$content] -> $rc ($msg)" || bad "stability_window [$content] -> $rc, want $want"
done
echo '{"slot": -999999}' >"$f"; rc=0; msg="$(stability_window)" || rc=$?
[ "$rc" = 1 ] && ok "stability_window expired -> 1 ($msg)" || bad "stability_window expired -> $rc"
rm -f "$f"; rc=0; msg="$(stability_window)" || rc=$?
[ "$rc" = 2 ] && ok "stability_window missing -> 2" || bad "stability_window missing -> $rc"
for v in 007:7 00:no 1.5:no abc:no 99999999999:99999999999 100000000000:no; do
  in="${v%%:*}"; want="${v##*:}"; if is_positive_int "$in" 11; then got=$((10#$in)); else got=no; fi
  [ "$got" = "$want" ] && ok "is_positive_int $in -> $got" || bad "is_positive_int $in -> $got, want $want"
done
'''


def check_units(run: e2e.Run) -> None:
    p = run.sh(["python3", os.path.join(HERE, "test_procs.py")], check=False)
    last = (p.stderr.strip().splitlines() or ["?"])[-1]
    run.check("unit.procs", p.returncode == 0, f"verify/test_procs.py exit {p.returncode}: {last}",
              output=p.stderr[-1500:])
    tmp = os.path.join(run.work, "libtest")
    os.makedirs(tmp, exist_ok=True)
    p = run.sh(["/bin/bash", "-c", LIB_HARNESS, "lib-harness", DEVNET, tmp, GENESIS_TIP], check=False)
    lines = [ln for ln in p.stdout.splitlines() if ln.startswith(("PASS", "FAIL"))]
    run.save("unit.lib.txt", p.stdout + p.stderr)
    run.check("unit.lib", bool(lines) and all(ln.startswith("PASS") for ln in lines),
              f"{sum(ln.startswith('PASS') for ln in lines)} of {len(lines)} harness assertions pass; "
              f"{[ln for ln in lines if ln.startswith('FAIL')]}", lines=lines)


def check_args_stopped(run: e2e.Run) -> None:
    def latest_log() -> str | None:
        try:
            return os.readlink(os.path.join(DEVNET, "logs", "yaci-cli.log"))
        except OSError:
            return None

    before = latest_log()
    p = run.sh([script("start.sh"), "--timeout", "abc"], check=False, cwd=DEVNET)
    after = latest_log()
    run.check("args.start", p.returncode == 1 and "--timeout needs a positive integer" in p.stderr
              and before == after and status(run) == 1,
              f"./start.sh --timeout abc -> exit {p.returncode}, '{p.stderr.strip()[-110:]}'; no launch "
              f"(logs/yaci-cli.log unchanged: {before == after}; status.sh --quiet {status(run)})")
    e2e.keygen(run, "lc")
    addr = e2e.enterprise_addr(run, "lc")
    p0 = run.sh([script("topup.sh"), addr, "00", "--no-wait"], check=False, cwd=DEVNET)
    p7 = run.sh([script("topup.sh"), addr, "007", "--no-wait"], check=False, cwd=DEVNET)
    run.check("args.topup", p0.returncode == 1 and "must be a positive integer" in p0.stderr
              and p7.returncode == 1 and "not running" in p7.stderr,
              f"topup.sh 00 -> exit {p0.returncode} '{p0.stderr.strip()[-90:]}'; topup.sh 007 (devnet stopped) "
              f"-> exit {p7.returncode} '{p7.stderr.strip()[-60:]}' (validation passed)")


def check_clients_stopped(run: e2e.Run) -> None:
    client = spawn(f'sleep 30 | "{CLI}" conway transaction txid --tx-file /dev/stdin')
    try:
        seen = wait_for(lambda: client_pids("transaction txid"), 10)
        cpid = client_pids("transaction txid")
        st = run.sh([script("status.sh")], check=False, cwd=DEVNET)
        sp = run.sh([script("stop.sh")], check=False, cwd=DEVNET)
        alive = bool(client_pids("transaction txid"))
        run.check("client.stopped", seen and st.returncode == 1 and "devnet: STOPPED" in st.stdout
                  and sp.returncode == 0 and "not running" in sp.stderr and alive,
                  f"client {cpid} = $CARDANO_CLI conway transaction txid (waiting on stdin): status.sh exit "
                  f"{st.returncode} '{st.stdout.splitlines()[0] if st.stdout else ''}'; stop.sh exit {sp.returncode} "
                  f"'{sp.stderr.strip()[-60:]}'; client still alive after stop.sh: {alive}")
    finally:
        kill_group(client)
    poller = spawn(f'while :; do "{CLI}" query tip --testnet-magic {MAGIC} >/dev/null 2>&1; sleep 0.2; done')
    try:
        codes = []
        hits = 0
        for _ in range(40):
            hits += bool(client_pids("query tip"))
            codes.append(status(run))
        run.check("client.stopped.poll", codes == [1] * 40,
                  f"40 x status.sh --quiet with a client polling query tip every 0.2 s: exit codes "
                  f"{ {c: codes.count(c) for c in set(codes)} } (client cardano-cli visible at {hits} of the 40 calls)")
    finally:
        kill_group(poller)


def check_poll_start(run: e2e.Run) -> None:
    poller = spawn(f'while :; do "{CLI}" query tip --testnet-magic {MAGIC} >/dev/null 2>&1; sleep 0.1; done')
    try:
        t0 = time.time()
        p = run.sh([script("start.sh")], check=False, cwd=DEVNET)
        run.save("poll_start.out.txt", p.stdout + "\n" + p.stderr)
        run.check("client.poll_start", p.returncode == 0 and "devnet ready" in p.stderr,
                  f"./start.sh while a client polls query tip every 0.1 s: exit {p.returncode} after "
                  f"{time.time() - t0:.0f}s; '{[ln for ln in p.stderr.splitlines() if 'ready' in ln or 'ERROR' in ln][-1:]}'")
    finally:
        kill_group(poller)


def check_session(run: e2e.Run) -> None:
    rec = int(open(os.path.join(DEVNET, ".home", "run", "devnet.pgid")).read())
    last = json.load(open(os.path.join(DEVNET, ".home", "run", "last-start.json")))
    rows = procs_table()
    groups = {r[2] for r in rows}
    leader = [r for r in rows if int(r[0]) == rec]
    own = os.getpgrp()
    run.save("session.procs.txt", "\n".join(" ".join(r) for r in rows) + "\n")
    run.check("session", len(rows) >= 11 and groups == {str(rec)} and leader and leader[0][3] == "yaci-cli"
              and rec != own and last.get("pgid") == rec,
              f"{len(rows)} devnet processes, process groups {sorted(groups)} = devnet.pgid {rec} "
              f"(leader: {leader[0][3] if leader else None}); caller's group {own}; last-start.json pgid "
              f"{last.get('pgid')}; rules {sorted({r[3] for r in rows})}")


def check_running_args_topup(run: e2e.Run) -> None:
    sys_before = json.load(open(E["SHELLEY_GENESIS"]))["systemStart"]
    p = run.sh([script("reset.sh"), "--timeout", "abc"], check=False, cwd=DEVNET)
    sys_after = json.load(open(E["SHELLEY_GENESIS"]))["systemStart"]
    st = status(run)
    run.check("args.reset", p.returncode == 1 and "--timeout needs a positive integer" in p.stderr
              and st == 0 and sys_before == sys_after,
              f"./reset.sh --timeout abc on the running devnet -> exit {p.returncode} "
              f"'{p.stderr.strip().splitlines()[-1][11:] if p.stderr.strip() else ''}'; "
              f"afterwards status.sh --quiet {st}, systemStart unchanged: {sys_before == sys_after}")
    addr = open(os.path.join(run.work, "lc.addr")).read().strip()
    p = run.sh([script("topup.sh"), addr, "007"], check=False, cwd=DEVNET)
    bal = sum(u["value"]["lovelace"] for u in e2e.utxos(run, addr).values())
    run.check("topup.leading0", p.returncode == 0 and bal == 7_000_000,
              f"./topup.sh <addr> 007 -> exit {p.returncode}; node balance {bal} lovelace; "
              f"'{[ln for ln in p.stderr.splitlines() if 'accepted' in ln][-1:]}'")


def check_sigint(run: e2e.Run) -> None:
    run.sh([script("stop.sh")], check=False, cwd=DEVNET)
    out, err = os.path.join(run.out, "sigint.stdout.txt"), os.path.join(run.out, "sigint.stderr.txt")
    with open(out, "w") as fo, open(err, "w") as fe:
        # A foreground job of an interactive shell: its own process group, SIGINT at default.
        p = subprocess.Popen([script("start.sh")], cwd=DEVNET, stdout=fo, stderr=fe, start_new_session=True,
                             preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        time.sleep(20)
        running_at_int = [r for r in procs_table()]
        os.killpg(p.pid, signal.SIGINT)
        t0 = time.time()
        try:
            rc = p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            rc = None
        exited_after = time.time() - t0
    stderr = open(err).read()
    run.tlog.write(f"$ start.sh (own group, SIGINT at 20 s) -> {rc}\n{stderr[-1500:]}\n")
    t1 = time.time()
    healthy = wait_for(lambda: status(run) == 0, 240, step=3)
    groups = {r[2] for r in procs_table()}
    run.check("sigint", rc == 130 and "keeps starting in the background" in stderr and healthy
              and str(p.pid) not in groups,
              f"start.sh got SIGINT (to its process group) 20 s after launch with {len(running_at_int)} devnet "
              f"processes up: exit {rc} after {exited_after:.1f}s with the background message: "
              f"{'keeps starting in the background' in stderr}; devnet healthy {time.time() - t1:.0f}s later: "
              f"{healthy}; devnet groups {sorted(groups)} vs start.sh's group {p.pid}")


def check_concurrent(run: e2e.Run) -> None:
    run.sh([script("stop.sh")], check=False, cwd=DEVNET)
    files = []
    procs = []
    for name in ("a", "b"):
        fo = open(os.path.join(run.out, f"concurrent.{name}.stderr.txt"), "w")
        files.append(fo)
        procs.append(subprocess.Popen([script("start.sh")], cwd=DEVNET, stdout=subprocess.DEVNULL, stderr=fo))
    rcs = [p.wait(timeout=900) for p in procs]
    for fo in files:
        fo.close()
    errs = [open(os.path.join(run.out, f"concurrent.{n}.stderr.txt")).read() for n in ("a", "b")]
    yaci = [r for r in procs_table() if r[3] == "yaci-cli"]
    win_err = next((e for e, rc in zip(errs, rcs) if rc == 0), "")
    lose_err = next((e for e, rc in zip(errs, rcs) if rc != 0), "")
    ok = (sorted(rcs) == [0, 1] and len(yaci) == 1 and "File exists" not in "".join(errs)
          and "waiting for the devnet lifecycle lock" in lose_err and "already running" in lose_err
          and "devnet ready" in win_err and status(run) == 0)
    run.check("lock.concurrent", ok,
              f"two ./start.sh launched together: exit codes {rcs}; the other one: "
              f"{[ln[11:] for ln in lose_err.splitlines() if 'lifecycle lock' in ln][:1]} then "
              f"{[ln[11:] for ln in lose_err.splitlines() if 'ERROR' in ln][:1]}; "
              f"yaci-cli processes {len(yaci)}; winner ready: {'devnet ready' in win_err}")


def check_stop(run: e2e.Run) -> None:
    p = run.sh([script("stop.sh")], check=False, cwd=DEVNET)
    st = status(run)
    left = e2e.leftovers()
    run.save("stop.leftovers.json", left)
    clean = not (left["listeners"] or left["programs"] or left["cwd"] or left["pgidFile"] or left["group"])
    run.check("stop", p.returncode == 0 and st == 1 and clean,
              f"./stop.sh exit {p.returncode}; status.sh --quiet {st}; independent scan clean: {clean}; "
              f"'{[ln[11:] for ln in p.stderr.splitlines() if 'kill' in ln][:1]}'", leftovers=left)


def main() -> int:
    out = os.path.join(DEVNET, "logs", "lifecycle-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    os.makedirs(out, exist_ok=True)
    run = e2e.Run(out)
    env0 = e2e.versions(run)
    run.save("environment.json", env0)
    run.log(f"lifecycle tests: {out}")
    run.log(f"environment: {json.dumps(env0)}")
    if status(run) != 1:
        run.log("the devnet is running (or the scan failed): refusing to disturb it; ./stop.sh first")
        return 2
    t0 = time.time()
    try:
        check_units(run)
        check_args_stopped(run)
        check_clients_stopped(run)
        check_poll_start(run)
        check_session(run)
        check_running_args_topup(run)
        check_sigint(run)
        check_concurrent(run)
    except Exception as e:  # noqa: BLE001
        run.record("aborted", "FAIL", f"{type(e).__name__}: {e}")
    finally:
        check_stop(run)
    res = run.results
    summary = {"environment": env0, "uptimeAtEnd": e2e.versions(run)["uptime"],
               "seconds": round(time.time() - t0), "results": res}
    run.save("summary.json", summary)
    count = {s: sum(r["status"] == s for r in res) for s in ("PASS", "FAIL")}
    lines = [f"# Lifecycle regression tests: {os.path.basename(out)}", "",
             f"Generated by `verify/lifecycle.py`. Duration {summary['seconds']} s. "
             f"Result: {count['PASS']} PASS, {count['FAIL']} FAIL.", "",
             f"Environment: `{json.dumps(env0)}`; uptime at end `{summary['uptimeAtEnd']}`.", "",
             "| status | check | result |", "|---|---|---|"]
    lines += [f"| {r['status']} | `{r['id']}` | {r['summary'].replace('|', '/')} |" for r in res]
    run.save("REPORT.md", "\n".join(lines) + "\n")
    run.log(f"done in {summary['seconds']}s: {count['PASS']} PASS, {count['FAIL']} FAIL -> {out}")
    return 1 if count["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
