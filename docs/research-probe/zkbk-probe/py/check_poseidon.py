#!/usr/bin/env python3
"""Compares arkworks' Poseidon constants for BLS12-381 Fr, t=3, R_F=8, R_P=57 (out/poseidon_t3.json,
written by the Rust `poseidon` probe) with the reference parameters of the Poseidon authors
(hadeshash code/poseidonperm_x5_255_3.sage, saved in refs/), and runs the reference permutation
(same round structure as the .sage file) on [0, 1, 2]."""
import ast
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ark_json = json.load(open(os.path.join(ROOT, "out", "poseidon_t3.json")))
ref = open(os.path.join(ROOT, "refs", "poseidonperm_x5_255_3.sage")).read()

p = int(re.search(r"prime = (0x[0-9a-f]+)", ref).group(1), 16)
t = int(re.search(r"^t = (\d+)", ref, re.M).group(1))
R_F = int(re.search(r"^R_F = (\d+)", ref, re.M).group(1))
R_P = int(re.search(r"^R_P = (\d+)", ref, re.M).group(1))
rc = [int(x, 16) for x in ast.literal_eval(re.search(r"round_constants = (\[.*?\])\n", ref).group(1))]
mds = [[int(x, 16) for x in row] for row in ast.literal_eval(re.search(r"MDS_matrix = (\[\[.*?\]\])\n", ref).group(1))]
print(f"reference file: t={t}, R_F={R_F}, R_P={R_P}, {len(rc)} round constants, prime = BLS12-381 Fr: {p == 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001}")

a_rc = [int(x, 16) for x in ark_json["ark_flat"]]
a_mds = [[int(x, 16) for x in row] for row in ark_json["mds"]]
print("round constants identical (arkworks ark[round][i] flattened == reference round_constants):", a_rc == rc)
print("MDS identical:", a_mds == mds)


def perm(state):
    state = list(state)
    c = 0
    half = R_F // 2
    for r in range(R_F + R_P):
        for i in range(t):
            state[i] = (state[i] + rc[c]) % p
            c += 1
        if r < half or r >= half + R_P:
            state = [pow(s, 5, p) for s in state]
        else:
            state[0] = pow(state[0], 5, p)
        state = [sum(mds[i][j] * state[j] for j in range(t)) % p for i in range(t)]
    return state


ref_out = perm([0, 1, 2])
ark_out = [int(x, 16) for x in ark_json["perm_0_1_2"]]
print("reference perm([0,1,2]) == arkworks permutation of state [0,1,2]:", ref_out == ark_out)
print("perm([0,1,2]) =", [hex(v) for v in ref_out])
