#!/usr/bin/env python3
"""Find the processes of the local devnet. Used by lib.sh (devnet_pids, stop_processes).

    procs.py [--home DIR] [--link PATH] [--yaci-cli BIN] [--pgid-file FILE] pids | pgid | table

  pids    PIDs of every devnet process, one per line, ascending (nothing if none)
  pgid    the devnet's recorded process-group id, if that group still looks like the devnet
  table   pid, ppid, pgid, the rule that selected the process, and its command line

A process belongs to the devnet iff it is

  (a) a member of the devnet's process group. start.sh runs yaci-cli in a new session (lib.sh
      yaci_cli_exec --new-session), and the launcher records the group id in .home/run/devnet.pgid.
      Every process yaci-cli starts inherits that group: all 11 processes of a running devnet were
      observed in one group. The record is trusted only while some member of the group also
      matches rule (b), so a group id recycled after a crash or a reboot never selects unrelated
      processes;
  (b) a devnet program, recognised by its executable path, first argument and working directory
      (on the command line as ps shows it, after an x86_64 emulator if one comes first:
      EMULATORS):
        - this checkout's yaci-cli binary, any arguments (`download` too: it binds port 10000);
        - a component executable under the yaci home (spelled through the link or the real path)
          whose working directory is inside the yaci home, as yaci-cli starts them all (observed):
              cardano-node                           only `cardano-node run ...`
              cardano-submit-api, ogmios, kupo,
              yaci-store-n2c, yaci-store-all, yano   anything except a --version or --help call
      Client tools from the same bundle (cardano-cli, `cardano-node --version`) never match, so a
      client running $CARDANO_CLI does not make a stopped devnet look running, and neither does a
      separate node someone runs from the bundle in another directory. This rule also finds crash
      orphans and a devnet started without start.sh;
  (c) a descendant of a process selected by (a) or (b): the `sh` wrappers and `tee`.

The calling process and its ancestors are never listed. yaci-cli's own pid files (.home/pids) are
not used: after a crash or a reboot their PIDs may belong to unrelated processes.
"""

from __future__ import annotations

import argparse
import os
import platform
import subprocess
import sys
from dataclasses import dataclass

HERE = os.path.dirname(os.path.realpath(__file__))
# The npm package's yaci-cli builds, as lib.sh's POP_PLATFORM names them.
YACI_PLATFORMS = {("Darwin", "arm64"): "macos-arm64", ("Linux", "x86_64"): "linux-x64"}


def default_yaci_cli() -> str:
    """This checkout's yaci-cli for the running platform (lib.sh passes --yaci-cli explicitly)."""
    name = YACI_PLATFORMS.get((platform.system(), platform.machine()), "unsupported")
    return os.path.join(HERE, "node_modules", "@bloxbean", "yaci-devkit-" + name, "yaci-cli")

# Component executables relative to the yaci home, and how their first argument is judged.
COMPONENTS = {
    "cardano-node/bin/cardano-node": "run",
    "cardano-node/bin/cardano-submit-api": "service",
    "components/ogmios/bin/ogmios": "service",
    "components/kupo/bin/kupo": "service",
    "components/store/yaci-store-n2c": "service",
    "components/store/yaci-store-all": "service",
    "components/yano/yano": "service",
}
# First arguments that make a component call a short-lived client call.
CLIENT_CALLS = {"--version", "-v", "-V", "version", "--help", "-h", "help"}
# User-mode emulators that binfmt_misc may put in front of an x86_64 program when the linux/amd64
# Docker image runs on an arm64 host. The kernel starts the emulator with the program's path as an
# argument, so /proc/<pid>/cmdline, and therefore ps, can read "<emulator> <program path>
# [<argv[0]>] <arguments>", where argv[0] is repeated when the handler has the P (preserve-argv0)
# flag (Linux, Documentation/admin-guide/binfmt-misc.rst). Observed with Docker Desktop's Rosetta
# (2026-10-07): what ps shows depends on who runs it. A user's own processes showed their command
# lines, while root's ps in the container showed that user's processes as "/run/rosetta/rosetta
# /usr/bin/bash bash -lc ..." (and the user's ps showed root's PID 1 so). QEMU's names are those
# of its user-mode emulators; QEMU itself was not tried this way.
EMULATORS = {"rosetta", "qemu-x86_64", "qemu-x86_64-static", "qemu-amd64", "qemu-amd64-static"}


def program_words(command: str) -> list[str]:
    """The command line's words, without a leading x86_64 emulator (see EMULATORS)."""
    words = command.split()
    if len(words) >= 2 and os.path.basename(words[0]) in EMULATORS:
        words = words[1:]
        if len(words) >= 2 and words[1] == words[0]:  # argv[0] preserved (P flag)
            words = words[:1] + words[2:]
    return words


@dataclass(frozen=True)
class Proc:
    pid: int
    ppid: int
    pgid: int
    command: str


@dataclass(frozen=True)
class Devnet:
    """Where this checkout's devnet lives: home spellings and executables with their rules."""
    homes: tuple[str, ...]
    exes: dict[str, str]

    @classmethod
    def of(cls, home: str, link: str, yaci_cli: str) -> "Devnet":
        link = link.rstrip("/")
        homes = {os.path.realpath(home), link, os.path.abspath(link),
                 # /tmp is a symlink to /private/tmp on macOS: a second spelling of the link
                 os.path.join(os.path.realpath(os.path.dirname(os.path.abspath(link))), os.path.basename(link))}
        exes = {os.path.join(h, rel): rule for h in homes for rel, rule in COMPONENTS.items()}
        exes[yaci_cli] = exes[os.path.realpath(yaci_cli)] = "any"
        return cls(tuple(sorted(homes)), exes)

    def program(self, command: str) -> str | None:
        """Rule (b) without the working-directory test: 'yaci-cli', 'component' or None."""
        words = program_words(command)
        if not words or words[0] not in self.exes:
            return None
        rule, first = self.exes[words[0]], (words[1] if len(words) > 1 else "")
        if rule == "any":
            return "yaci-cli"
        if rule == "run":
            return "component" if first == "run" else None
        return None if first in CLIENT_CALLS else "component"

    def inside(self, path: str | None) -> bool:
        return bool(path) and any((path + "/").startswith(h + "/") for h in self.homes)

    def rule_b(self, p: Proc, cwd_of: dict[int, str]) -> str | None:
        """Rule (b): 'yaci-cli', 'component' (executable, first argument and cwd match) or None."""
        r = self.program(p.command)
        return r if r == "yaci-cli" or (r == "component" and self.inside(cwd_of.get(p.pid))) else None


def parse_ps(text: str) -> list[Proc]:
    """Parse `ps -axww -o pid=,ppid=,pgid=,command=` output."""
    procs = []
    for line in text.splitlines():
        parts = line.split(None, 3)
        if len(parts) < 3 or not all(p.isdigit() for p in parts[:3]):
            continue
        procs.append(Proc(int(parts[0]), int(parts[1]), int(parts[2]), parts[3] if len(parts) > 3 else ""))
    return procs


def parse_lsof_cwd(text: str) -> dict[int, str]:
    """Parse `lsof -a -nP -p <pids> -d cwd -Fpn` output into {pid: cwd}."""
    cwd, pid = {}, None
    for line in text.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            pid = int(line[1:])
        elif line.startswith("n") and pid is not None:
            cwd[pid] = line[1:]
    return cwd


def ancestors(procs: list[Proc], pid: int) -> set[int]:
    """`pid` and all its ancestors that appear in the table."""
    parent = {p.pid: p.ppid for p in procs}
    seen = set()
    while pid > 1 and pid not in seen:
        seen.add(pid)
        pid = parent.get(pid, 0)
    return seen


def valid_group(procs: list[Proc], dn: Devnet, cwd_of: dict[int, str], recorded: int | None) -> int | None:
    """Rule (a): the recorded group id if some member of that group matches rule (b)."""
    if recorded is None:
        return None
    return recorded if any(dn.rule_b(p, cwd_of) for p in procs if p.pgid == recorded) else None


def classify(procs: list[Proc], dn: Devnet, cwd_of: dict[int, str], recorded: int | None,
             exclude: set[int]) -> dict[int, str]:
    """{pid: rule} for every devnet process; rules 'yaci-cli', 'component', 'group', 'descendant'."""
    selected: dict[int, str] = {}
    group = valid_group(procs, dn, cwd_of, recorded)
    for p in procs:
        rule = dn.rule_b(p, cwd_of)
        if rule:
            selected[p.pid] = rule
        elif group is not None and p.pgid == group:
            selected[p.pid] = "group"
    grew = True
    while grew:  # rule (c): descendants, to a fixed point (the table is not in tree order)
        grew = False
        for p in procs:
            if p.pid not in selected and p.ppid in selected:
                selected[p.pid] = "descendant"
                grew = True
    return {pid: rule for pid, rule in selected.items() if pid not in exclude}


def read_pgid(path: str) -> int | None:
    try:
        with open(path, encoding="ascii") as f:
            text = f.read().strip()
    except (OSError, UnicodeDecodeError):
        return None
    return int(text) if text.isdigit() and int(text) > 1 else None


def scan(dn: Devnet) -> tuple[list[Proc], dict[int, str]]:
    """The process table, and the working directories of the component candidates (one lsof call)."""
    out = subprocess.run(["ps", "-axww", "-o", "pid=,ppid=,pgid=,command="],
                         capture_output=True, text=True, check=True).stdout
    procs = parse_ps(out)
    cands = [p.pid for p in procs if dn.program(p.command) == "component"]
    if not cands:
        return procs, {}
    out = subprocess.run(["lsof", "-a", "-nP", "-p", ",".join(map(str, cands)), "-d", "cwd", "-Fpn"],
                         capture_output=True, text=True).stdout   # exit 1 if a candidate just exited
    return procs, parse_lsof_cwd(out)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--home", default=os.path.join(HERE, ".home"), help="real yaci home (default: .home)")
    ap.add_argument("--link", default=os.environ.get("POP_YDK_LINK", "/tmp/pop-ydk"), help="short home link")
    ap.add_argument("--yaci-cli", default=default_yaci_cli(),
                    help="yaci-cli binary (default: the npm package's build for this platform)")
    ap.add_argument("--pgid-file", default=None, help="recorded process group (default: <home>/run/devnet.pgid)")
    ap.add_argument("what", choices=["pids", "pgid", "table"])
    args = ap.parse_args(argv)

    dn = Devnet.of(args.home, args.link, args.yaci_cli)
    procs, cwd_of = scan(dn)
    recorded = read_pgid(args.pgid_file or os.path.join(args.home, "run", "devnet.pgid"))
    if args.what == "pgid":
        group = valid_group(procs, dn, cwd_of, recorded)
        if group is not None:
            print(group)
        return 0
    found = classify(procs, dn, cwd_of, recorded, ancestors(procs, os.getpid()))
    by_pid = {p.pid: p for p in procs}
    for pid in sorted(found):
        if args.what == "pids":
            print(pid)
        else:
            p = by_pid[pid]
            print(f"{p.pid:>7} {p.ppid:>7} {p.pgid:>7} {found[pid]:<10} {p.command[:160]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
