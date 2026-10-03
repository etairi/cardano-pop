#!/usr/bin/env python3
"""Slot <-> POSIX-time helper for the local devnet (stdlib only).

Reads systemStart, slotLength, epochLength, securityParam and activeSlotsCoeff from the Shelley
genesis of the running devnet (default: $SHELLEY_GENESIS from env.sh, i.e.
$YACI_CLI_HOME/local-clusters/default/node/genesis/shelley-genesis.json). Yaci DevKit's companion
bootstrap rewrites systemStart (it shifts genesis back 3 epochs), so read it only after
start.sh reported the devnet ready.

The devnet runs every era from slot 0 with one slot length (Ogmios eraSummaries in VERIFIED.md),
so the ledger's conversion is affine:

    posix_ms(slot) = systemStart_ms + slot * slotLength_ms
    slot(t)        = floor((t - systemStart_ms) / slotLength_ms)

posix_ms(slot) is exactly what a Plutus V3 script sees for a validity bound placed at that slot:
`invalid_before = s` becomes the inclusive lower bound posix_ms(s), and `invalid_hereafter = s`
becomes the exclusive upper bound posix_ms(s) (SPEC.md §6.2 rule 4).

Commands (all print JSON, except `now`, `to-slot`, `to-posix` and `epoch`, which print one integer):
    info                    genesis parameters, stability windows and the current slot/epoch
    summary                 the same as one human-readable line
    now                     current slot (wall clock)
    to-slot  <posix_ms>     slot containing that instant
    to-posix <slot>         POSIX ms at the start of that slot
    epoch    <slot>         epoch containing that slot
    day-window <day>        slot bounds satisfying SPEC §6.2 rule 4 for day number <day>
    validity [--ttl N]      a validity interval for "today" (UTC day of the wall clock):
                            invalid_before = first slot of the day window,
                            invalid_hereafter = min(now + N, last allowed), N default 600
Options: --genesis <file> to read another shelley-genesis.json.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from datetime import datetime, timezone

DAY_MS = 86_400_000  # SPEC.md notation: D = 86 400 000 ms per day


def default_genesis() -> str:
    path = os.environ.get("SHELLEY_GENESIS")
    if path:
        return path
    here = os.path.dirname(os.path.realpath(__file__))
    return os.path.join(here, ".home", "local-clusters", "default", "node", "genesis",
                        "shelley-genesis.json")


class Genesis:
    """The time-related fields of a Shelley genesis file."""

    def __init__(self, path: str):
        with open(path, encoding="utf-8") as f:
            g = json.load(f)
        self.path = path
        start = datetime.fromisoformat(g["systemStart"].replace("Z", "+00:00"))
        self.system_start_iso = g["systemStart"]
        # systemStart has whole seconds in practice; keep ms precision anyway.
        self.system_start_ms = int(round(start.timestamp() * 1000))
        self.slot_length_ms = int(round(float(g["slotLength"]) * 1000))
        self.epoch_length = int(g["epochLength"])
        self.security_param = int(g["securityParam"])
        self.active_slots_coeff = float(g["activeSlotsCoeff"])
        self.network_magic = g.get("networkMagic")
        if self.slot_length_ms <= 0:
            raise ValueError("slotLength must be positive")

    def slot_of(self, posix_ms: int) -> int:
        """Slot containing the instant posix_ms (floor)."""
        return (posix_ms - self.system_start_ms) // self.slot_length_ms

    def posix_of(self, slot: int) -> int:
        """POSIX ms at the start of slot (what the ledger hands to Plutus for a bound at slot)."""
        return self.system_start_ms + slot * self.slot_length_ms

    def epoch_of(self, slot: int) -> int:
        return slot // self.epoch_length

    def stability_window(self) -> int:
        """3k/f slots (cardano-ledger computeStabilityWindow): the resume horizon."""
        return math.ceil(3 * self.security_param / self.active_slots_coeff)

    def randomness_window(self) -> int:
        """4k/f slots (cardano-ledger computeRandomnessStabilisationWindow)."""
        return math.ceil(4 * self.security_param / self.active_slots_coeff)

    def day_window(self, day: int) -> dict:
        """Slot bounds for SPEC §6.2 rule 4 with `today = day`.

        Any invalid_before >= lower and invalid_hereafter <= upper (exclusive bound) gives
        lower_posix >= day*D and upper_posix <= (day+1)*D.
        """
        lo_ms, hi_ms = day * DAY_MS, (day + 1) * DAY_MS
        lower = -((self.system_start_ms - lo_ms) // self.slot_length_ms)  # ceil((lo - start)/len)
        upper = (hi_ms - self.system_start_ms) // self.slot_length_ms     # floor((hi - start)/len)
        # Slots are non-negative: if the chain started during this day, its first slot is the
        # earliest bound (posix_of(0) = systemStart >= day*D, so rule 4 still holds).
        lower = max(lower, 0)
        if upper <= lower:
            raise ValueError(f"day {day} has no slot window on this chain")
        return {
            "day": day,
            "invalidBeforeMin": lower,
            "invalidHereafterMax": upper,
            "lowerPosixMs": self.posix_of(lower),
            "upperPosixMs": self.posix_of(upper),
            "dayStartPosixMs": lo_ms,
            "dayEndPosixMs": hi_ms,
        }


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--genesis", default=default_genesis(), help="shelley-genesis.json to read")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("info")
    sub.add_parser("summary")
    sub.add_parser("now")
    a = sub.add_parser("to-slot"); a.add_argument("posix_ms", type=int)
    a = sub.add_parser("to-posix"); a.add_argument("slot", type=int)
    a = sub.add_parser("epoch"); a.add_argument("slot", type=int)
    a = sub.add_parser("day-window"); a.add_argument("day", type=int)
    a = sub.add_parser("validity"); a.add_argument("--ttl", type=int, default=600,
                                                  help="max slots from now (default 600)")
    args = p.parse_args(argv)

    try:
        g = Genesis(args.genesis)
    except FileNotFoundError:
        print(f"genesis not found: {args.genesis} (is the devnet created? run ./start.sh)", file=sys.stderr)
        return 2

    cmd = args.cmd or "info"
    t = now_ms()
    if cmd == "info":
        s = g.slot_of(t)
        print(json.dumps({
            "genesis": g.path,
            "networkMagic": g.network_magic,
            "systemStart": g.system_start_iso,
            "systemStartPosixMs": g.system_start_ms,
            "slotLengthMs": g.slot_length_ms,
            "epochLength": g.epoch_length,
            "securityParam": g.security_param,
            "activeSlotsCoeff": g.active_slots_coeff,
            "stabilityWindowSlots": g.stability_window(),
            "randomnessStabilisationWindowSlots": g.randomness_window(),
            "nowPosixMs": t,
            "nowSlot": s,
            "nowEpoch": g.epoch_of(s),
            "nowDay": t // DAY_MS,
        }, indent=2))
    elif cmd == "summary":
        s = g.slot_of(t)
        print(f"systemStart {g.system_start_iso}  slotLength {g.slot_length_ms} ms  "
              f"epochLength {g.epoch_length}  k {g.security_param}  f {g.active_slots_coeff}  "
              f"stability window {g.stability_window()} slots  now: slot {s}, epoch {g.epoch_of(s)}")
    elif cmd == "now":
        print(g.slot_of(t))
    elif cmd == "to-slot":
        print(g.slot_of(args.posix_ms))
    elif cmd == "to-posix":
        print(g.posix_of(args.slot))
    elif cmd == "epoch":
        print(g.epoch_of(args.slot))
    elif cmd == "day-window":
        print(json.dumps(g.day_window(args.day), indent=2))
    elif cmd == "validity":
        day = t // DAY_MS
        w = g.day_window(day)
        cur = g.slot_of(t)
        hereafter = min(cur + args.ttl, w["invalidHereafterMax"])
        if hereafter <= cur:
            print("too close to the end of the UTC day for a usable interval", file=sys.stderr)
            return 1
        print(json.dumps({
            "today": day,
            "nowSlot": cur,
            "invalidBefore": w["invalidBeforeMin"],
            "invalidHereafter": hereafter,
            "lowerPosixMs": g.posix_of(w["invalidBeforeMin"]),
            "upperPosixMs": g.posix_of(hereafter),
        }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
