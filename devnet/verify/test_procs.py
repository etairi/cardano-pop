#!/usr/bin/env python3
"""Unit tests for procs.py (devnet process identification). No devnet needed.

    python3 verify/test_procs.py -v

The synthetic process tables mirror the one captured from a running devnet on 2026-10-02
(11 processes: yaci-cli, 4 `sh` wrappers, cardano-node, tee, cardano-submit-api, Ogmios, Kupo,
yaci-store-n2c; all component executables spelled through /tmp/pop-ydk; every component's working
directory inside the yaci home), plus the scenarios of the independent review: client cardano-cli
runs, a recycled process-group id, crash orphans, and a separate node run from the bundle.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
import procs  # noqa: E402

DEVNET = "/Users/u/research/cardano/devnet"
HOME = DEVNET + "/.home"
LINK = "/tmp/pop-ydk"
# The link's second spelling: /tmp is a symlink to /private/tmp on macOS, a directory on Linux.
REAL_LINK = os.path.join(os.path.realpath("/tmp"), "pop-ydk")
YACI = DEVNET + "/node_modules/@bloxbean/yaci-devkit-macos-arm64/yaci-cli"
CLI = HOME + "/cardano-node/bin/cardano-cli"
CLUSTER = HOME + "/local-clusters/default"

# pid, ppid, pgid, command. Group 500 = the devnet session started by start.sh (leader = yaci-cli).
DEVNET_TABLE = [
    (500, 1, 500, YACI + " -Dspring.config.import=optional:file:x -Dyaci.cli.plutus-costmodels-path=y script fresh.cmds"),
    (510, 500, 500, "sh node.sh"),
    (511, 510, 500, LINK + "/cardano-node/bin/cardano-node run --config configuration.json --port 3001"),
    (512, 510, 500, "tee -a node.log"),
    (520, 500, 500, "sh submit-api.sh"),
    (521, 520, 500, LINK + "/cardano-node/bin/cardano-submit-api --config submit-api-config.yaml --port 8090"),
    (530, 500, 500, "sh ogmios.sh"),
    (531, 530, 500, LINK + "/components/ogmios/bin/ogmios --node-socket node/node.sock --port 1337"),
    (540, 500, 500, "sh kupo.sh"),
    (541, 540, 500, LINK + "/components/kupo/bin/kupo --ogmios-host 0.0.0.0 --port 1442"),
    (550, 500, 500, LINK + "/components/store/yaci-store-n2c"),
]
DEVNET_PIDS = {p[0] for p in DEVNET_TABLE}
# Working directories as lsof reports them (real paths), observed for every devnet process.
DEVNET_CWD = {500: HOME, 510: CLUSTER + "/node", 511: CLUSTER + "/node", 512: CLUSTER + "/node",
              520: CLUSTER, 521: CLUSTER, 530: CLUSTER, 531: CLUSTER, 540: CLUSTER, 541: CLUSTER,
              550: HOME + "/components/store"}
# Unrelated processes: a login shell (group 900) running a client cardano-cli, a tail of a devnet
# log, version calls, and a separate genesis node run from the bundle in a scratch directory.
OTHERS = [
    (900, 1, 900, "-zsh"),
    (901, 900, 901, "sleep 25"),
    (902, 900, 901, CLI + " conway transaction txid --tx-file /dev/stdin"),
    (903, 900, 903, "tail -f " + CLUSTER + "/node/node.log"),
    (904, 900, 904, HOME + "/cardano-node/bin/cardano-node --version"),
    (905, 900, 905, LINK + "/components/ogmios/bin/ogmios --version"),
    (906, 900, 906, HOME + "/cardano-node/bin/cardano-node run --config configuration.json --port 3101"),
]
OTHERS_CWD = {902: "/Users/u", 903: "/Users/u", 904: "/Users/u", 905: "/Users/u", 906: "/scratch/gn/node"}
ALL_CWD = {**DEVNET_CWD, **OTHERS_CWD}


def table(*rows):
    return [procs.Proc(*r) for r in rows]


class Classify(unittest.TestCase):
    def setUp(self):
        self.dn = procs.Devnet.of(HOME, LINK, YACI)

    def found(self, rows, recorded=None, exclude=(), cwd=None):
        return procs.classify(table(*rows), self.dn, ALL_CWD if cwd is None else cwd, recorded, set(exclude))

    def test_running_devnet_all_processes(self):
        got = self.found(DEVNET_TABLE + OTHERS, recorded=500)
        self.assertEqual(set(got), DEVNET_PIDS)
        self.assertEqual(got[500], "yaci-cli")
        self.assertEqual(got[511], "component")
        self.assertEqual(got[512], "group")

    def test_client_cardano_cli_does_not_count_when_stopped(self):
        # Review finding: `$CARDANO_CLI ...` made a stopped devnet look RUNNING.
        self.assertEqual(self.found(OTHERS), {})
        self.assertEqual(self.found(OTHERS, recorded=500), {})

    def test_version_calls_are_clients(self):
        rows = [(1, 0, 1, HOME + "/components/kupo/bin/kupo --version"),
                (2, 0, 2, LINK + "/cardano-node/bin/cardano-submit-api --help"),
                (3, 0, 3, LINK + "/components/yano/yano -h"),
                (4, 0, 4, HOME + "/cardano-node/bin/cardano-node"),
                (5, 0, 5, HOME + "/cardano-node/bin/cardano-cli query tip")]
        self.assertEqual(self.found(rows, cwd={i: CLUSTER for i in range(1, 6)}), {})

    def test_component_spellings(self):
        rows = [(1, 0, 1, HOME + "/components/kupo/bin/kupo --port 1442"),
                (2, 0, 2, REAL_LINK + "/components/ogmios/bin/ogmios --port 1337"),
                (3, 0, 3, LINK + "/components/yano/yano -Dyano.block-producer.script-evaluator=scalus"),
                (4, 0, 4, LINK + "/components/store/yaci-store-n2c"),
                (5, 0, 5, YACI + " download -c ogmios kupo"),
                (6, 0, 6, "/other/checkout/.home/components/kupo/bin/kupo --port 1442")]
        cwd = {1: CLUSTER, 2: CLUSTER, 3: HOME + "/components/yano", 4: HOME + "/components/store",
               5: "/tmp/pop-dltest.x", 6: CLUSTER}
        self.assertEqual(set(self.found(rows, cwd=cwd)), {1, 2, 3, 4, 5})

    def test_separate_node_from_the_bundle_is_not_the_devnet(self):
        # A genesis node run from .home's cardano-node in a scratch directory (used to replay the
        # review's stop.sh finding) is not part of this devnet; the same program inside the yaci
        # home is (e.g. an orphan of a crashed devnet).
        node = (906, 900, 906, HOME + "/cardano-node/bin/cardano-node run --port 3101")
        self.assertEqual(self.found([node]), {})
        self.assertEqual(set(self.found([node], cwd={906: CLUSTER + "/node"})), {906})
        self.assertEqual(self.found([node], cwd={}), {})  # cwd unknown (process just exited)

    def test_recycled_group_id_selects_nothing(self):
        # devnet.pgid says 900, but group 900 is now a login shell: no member matches rule (b).
        self.assertEqual(self.found(OTHERS, recorded=900), {})
        self.assertIsNone(procs.valid_group(table(*OTHERS), self.dn, ALL_CWD, 900))

    def test_crash_orphans_found_without_yaci_cli(self):
        # yaci-cli SIGKILLed: its children are re-parented to launchd (ppid 1) but keep group 500.
        rows = [r if r[1] != 500 else (r[0], 1, r[2], r[3]) for r in DEVNET_TABLE if r[0] != 500]
        got = self.found(rows + OTHERS, recorded=500)
        self.assertEqual(set(got), DEVNET_PIDS - {500})
        self.assertEqual(got[530], "group")  # `sh ogmios.sh`, an orphaned wrapper

    def test_devnet_started_by_old_scripts_without_group_record(self):
        # Before the fix the devnet shared the caller's group (here the login shell's, 900).
        rows = [(r[0], r[1], 900, r[3]) for r in DEVNET_TABLE] + OTHERS
        got = self.found(rows, recorded=None)
        self.assertEqual(set(got), DEVNET_PIDS)  # yaci-cli + components + their descendants only

    def test_caller_and_ancestors_excluded(self):
        got = self.found(DEVNET_TABLE, recorded=500, exclude={500, 1})
        self.assertNotIn(500, got)
        self.assertIn(511, got)

    def test_emulator_in_front(self):
        # The linux/amd64 image on an arm64 host: binfmt_misc puts the emulator first, and with the
        # P flag argv[0] again, as observed for a non-root user's processes under Docker Desktop's
        # Rosetta ("/run/rosetta/rosetta /usr/bin/bash bash -lc ..."). Client calls stay clients;
        # an orphan without the P flag is still found.
        for q in ("/run/rosetta/rosetta ", "/usr/bin/qemu-x86_64 "):
            self.check_emulator(q)

    def check_emulator(self, q):
        node = LINK + "/cardano-node/bin/cardano-node"
        rows = [(500, 1, 500, q + YACI + " " + YACI + " -Dspring.config.import=x script fresh.cmds"),
                (510, 500, 500, q + "/usr/bin/sh sh node.sh"),
                (511, 510, 500, q + node + " " + node + " run --port 3001"),
                (541, 1, 541, q + LINK + "/components/kupo/bin/kupo --port 1442"),
                (904, 900, 904, q + node + " " + node + " --version"),
                (902, 900, 901, q + CLI + " " + CLI + " query tip")]
        got = self.found(rows, recorded=500, cwd={**ALL_CWD, 541: CLUSTER, 904: CLUSTER})
        self.assertEqual(set(got), {500, 510, 511, 541})
        self.assertEqual((got[500], got[511], got[541]), ("yaci-cli", "component", "component"))

    def test_launcher_before_exec_is_not_yet_a_devnet(self):
        # Between setsid and exec the group holds only the Python launcher: not trusted yet
        # (start.sh waits until yaci-cli is visible).
        rows = [(500, 400, 500, "python3 -I -c import os ...")]
        self.assertEqual(self.found(rows, recorded=500), {})


class Parsing(unittest.TestCase):
    def test_parse_ps(self):
        text = "  500     1   500 /x/yaci-cli -Da=b script f\n   12  11   12 sh\nbogus line\n  7 1 7\n"
        got = procs.parse_ps(text)
        self.assertEqual(got[0], procs.Proc(500, 1, 500, "/x/yaci-cli -Da=b script f"))
        self.assertEqual(got[1].command, "sh")
        self.assertEqual(got[2], procs.Proc(7, 1, 7, ""))
        self.assertEqual(len(got), 3)

    def test_program_words(self):
        pw = procs.program_words
        self.assertEqual(pw("/usr/bin/qemu-x86_64 /a/kupo /a/kupo --port 1"), ["/a/kupo", "--port", "1"])
        self.assertEqual(pw("/run/rosetta/rosetta /usr/bin/bash bash -lc x"), ["/usr/bin/bash", "bash", "-lc", "x"])
        self.assertEqual(pw("/run/rosetta/rosetta /a/yaci-cli /a/yaci-cli -Dx=y"), ["/a/yaci-cli", "-Dx=y"])
        self.assertEqual(pw("qemu-x86_64-static /a/kupo --port 1"), ["/a/kupo", "--port", "1"])
        self.assertEqual(pw("/a/kupo --port 1"), ["/a/kupo", "--port", "1"])
        self.assertEqual(pw("/usr/bin/qemu-x86_64"), ["/usr/bin/qemu-x86_64"])
        self.assertEqual(pw("/usr/bin/qemu-aarch64 /a/kupo"), ["/usr/bin/qemu-aarch64", "/a/kupo"])
        self.assertEqual(pw(""), [])

    def test_default_yaci_cli(self):
        path = procs.default_yaci_cli()
        self.assertTrue(path.endswith("/yaci-cli"))
        self.assertIn("/node_modules/@bloxbean/yaci-devkit-", path)

    def test_parse_lsof_cwd(self):
        text = "p511\nfcwd\nn/a/.home/local-clusters/default/node\np531\nfcwd\nn/a/.home/local-clusters/default\n"
        self.assertEqual(procs.parse_lsof_cwd(text), {511: "/a/.home/local-clusters/default/node",
                                                       531: "/a/.home/local-clusters/default"})

    def test_inside(self):
        dn = procs.Devnet.of(HOME, LINK, YACI)
        self.assertTrue(dn.inside(HOME))
        self.assertTrue(dn.inside(CLUSTER + "/node"))
        self.assertTrue(dn.inside(REAL_LINK + "/components"))
        self.assertFalse(dn.inside(HOME + "x/node"))   # prefix of a different directory
        self.assertFalse(dn.inside(None))
        self.assertFalse(dn.inside(""))

    def test_read_pgid(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "devnet.pgid")
            self.assertIsNone(procs.read_pgid(f))
            for text, want in (("4242\n", 4242), ("", None), ("1\n", None), ("0", None), ("x1", None)):
                with open(f, "w") as fh:
                    fh.write(text)
                self.assertEqual(procs.read_pgid(f), want, text)

    def test_ancestors(self):
        t = table((10, 1, 10, "a"), (11, 10, 10, "b"), (12, 11, 10, "c"), (13, 10, 10, "d"))
        self.assertEqual(procs.ancestors(t, 12), {10, 11, 12})


if __name__ == "__main__":
    unittest.main()
