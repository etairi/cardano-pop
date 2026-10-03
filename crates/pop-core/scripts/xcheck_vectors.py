#!/usr/bin/env python3
"""Independent cross-check of the vectors that `gen-vectors` writes to artifacts/vectors (SPEC v1.1;
SPEC v1.2 changed no vector format, it added the registry's small-order check, checked here too).

    python3 crates/pop-core/scripts/xcheck_vectors.py        # from the repository root

Recomputes, without any pop-core code:
* H(ipk) = hash_to_curve_b256(T_IPK || LE32(ipk.x)) and its Register hint, the asset name and the
  CBOR of the Register redeemer and of the issuer datum, with the independent Python references of
  the on-chain component (onchain/scripts/h2c_ref.py, onchain/scripts/plutus_data.py; imported
  read-only, no bytecode written);
* the zkbk Schnorr signatures of SPEC v1.1 (the issuer's authorization in the datum's info, pi_pk)
  and pi_PRF, with a Jubjub Schnorr verifier written here from zkbk's definition:
  e = Blake2s(ser(pk) || ser(R') || msg), R' = [s]G + [e mod l]pk, ser = x LE32 || y LE32,
  signature bytes = s LE32 || e (G is recovered from the sample issuer's key pair);
* the sample credential's pseudonym and the PAV record.
Exits 0 iff every check passes. Standard library only.
"""
import hashlib
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, "onchain", "scripts"))
import h2c_ref as H  # noqa: E402
import plutus_data as P  # noqa: E402

ART = os.path.join(ROOT, "artifacts", "vectors")
Q, L, D = H.Q, H.ELL, H.D
T_IPK = b"CIP179-POP/ipk/v1"
T_AUTH = b"CIP179-POP/registry-auth/v1"
T_POK = b"CIP179-POP/issue-pok/v1"
T_POK_PK = b"CIP179-POP/issue-pok-pk/v1"

ok_all = True


def check(name, cond):
    global ok_all
    print(("PASS " if cond else "FAIL ") + name)
    ok_all &= bool(cond)


def le32(n):
    return n.to_bytes(32, "little")


def ser(p):
    return le32(p[0]) + le32(p[1])


def decompress(hexs):
    """arkworks compressed Jubjub point: y LE32 with the top bit set iff x > (q-1)/2."""
    b = bytearray(bytes.fromhex(hexs))
    flag = b[31] >> 7
    b[31] &= 0x7F
    y = int.from_bytes(b, "little")
    u = (y * y - 1) * H.inv(1 + D * y * y) % Q
    r = H.sqrt(u)
    assert r is not None, "not on the curve"
    x = r if (r > (Q - 1) // 2) == bool(flag) else (Q - r) % Q
    p = (x, y)
    assert H.on_curve(p)
    return p


def schnorr_verify(G, pk, msg, sig):
    s = int.from_bytes(sig[:32], "little")
    e = sig[32:64]
    if s >= L:
        return False
    r = H.add(H.mul(s, G), H.mul(int.from_bytes(e, "little") % L, pk))
    return hashlib.blake2s(ser(pk) + ser(r) + msg).digest() == e


att = json.load(open(f"{ART}/attestation.json"))
reg = att["registry_register"]
datum = att["issuer"]["datum"]
isec = json.load(open(f"{ART}/sample/issuer.secret.json"))
req = json.load(open(f"{ART}/sample/issue_request.json"))
cred = json.load(open(f"{ART}/sample/credential.json"))
ipub = json.load(open(f"{ART}/sample/issuer.public.json"))

ipk = decompress(isec["pk"])
check("issuer pk (secret file) = datum (ipk_x, ipk_y)", ipk == (int(datum["ipk_x"]), int(datum["ipk_y"])))
sk = int(isec["sk"], 16)
G = H.mul(pow(sk, -1, L), ipk)  # the generator, recovered from the sample key pair
check("recovered G has order l", H.mul(L, G) == (0, 1) and G != (0, 1))

# H(ipk) = hash_to_curve_b256(T_IPK || LE32(ipk.x)) and its hint (independent implementation)
inp = T_IPK + le32(ipk[0])
check("registry_register.h2c_input = T_IPK || LE32(ipk_x)", reg["h2c_input"] == inp.hex())
h, h_counter = H.hash_to_curve(inp)
check("datum prf_base = h2c_ref.hash_to_curve(T_IPK || LE32(ipk_x))", h == (int(datum["prf_base_x"]), int(datum["prf_base_y"])))
check("issuer.public.json prf_base = H(ipk)", decompress(ipub["prf_base"]) == h)
ref = H.make_hint(inp)
ours = reg["prf_hint"]
be = lambda s: int(s, 16)  # pop-core JSON: BE32 hex
check(f"hint counter = {ref['counter']} (>= 2 skips) = h2c_ref.hash_to_curve counter", ours["counter"] == ref["counter"] == h_counter and ref["counter"] >= 2)
check("hint skips identical (root <= (q-1)/2 convention)", [be(s) for s in ours["skips"]] == ref["skips"])
check("hint x..y8 identical", all(be(ours[k]) == ref[k] for k in ["x", "x2", "y2", "x4", "y4", "x8", "y8"]))
check("h2c_ref.verify_hint(pop-core hint) = H(ipk)", H.verify_hint(inp, ref) == h)
check("ipk on the curve", H.on_curve(ipk))
check("ipk not of small order (SPEC v1.2 §6.1: x != 0, y != 0, x^2 + y^2 != 0) and of prime order l",
      not H.is_small_order(ipk) and H.point_order(ipk) == L)
# the copycat base -H(ipk) and the other-root hint
other = dict(ref, x=(Q - ref["x"]) % Q, x2=(Q - ref["x2"]) % Q, x4=(Q - ref["x4"]) % Q, x8=(Q - ref["x8"]) % Q)
neg = reg["negative"]["copycat_minus_h"]
check("copycat base = -H(ipk)", (int(neg["prf_base_x"]), int(neg["prf_base_y"])) == ((Q - h[0]) % Q, h[1]))
def refused(hint):
    try:
        H.verify_hint(inp, hint)
        return False
    except H.HintError as e:
        print("     (h2c_ref: %s)" % e)
        return True


check("other-root hint (it would give -H) is refused by h2c_ref, at the root check", refused(other))

# asset name and CBOR (independent encoder)
seed = reg["seed"]
txid = bytes.fromhex(seed["transaction_id"])
check("asset name = B256(T_ASSET || seed)", H.registry_asset_name(txid, seed["output_index"]).hex() == reg["asset_name"])
hint_pd = P.h2c_hint(ref)
mint = P.Constr(0, [P.Constr(0, [txid, seed["output_index"]]), hint_pd])
check("Register { seed, prf_hint } CBOR = plutus_data.py", P.cbor(mint).hex() == reg["mint_redeemer_cbor"])
d = {k: int(datum[k]) for k in ["ipk_x", "ipk_y", "prf_base_x", "prf_base_y", "revocation_root"]}
d.update(admin=datum["admin"], info=datum["info"])
check("IssuerDatum CBOR = plutus_data.py", P.cbor(P.issuer_datum(d)).hex() == reg["datum_cbor"] == att["issuer"]["datum_cbor"])
dneg = dict(d, prf_base_x=int(neg["prf_base_x"]), info=b"copycat".hex())
check("copycat datum CBOR = plutus_data.py", P.cbor(P.issuer_datum(dneg)).hex() == neg["datum_cbor"])

# authorization: zkbk Schnorr signature by ipk on T_AUTH || asset_name || admin
admin = bytes.fromhex(reg["admin"])
info = bytes.fromhex(reg["info"])
msg = T_AUTH + bytes.fromhex(reg["asset_name"]) + admin
check("info (64 B) verifies under ipk on T_AUTH || asset_name || admin", len(info) == 64 and schnorr_verify(G, ipk, msg, info))
check("... and not for another admin", not schnorr_verify(G, ipk, T_AUTH + bytes.fromhex(reg["asset_name"]) + bytes(28), info))

# issuance request: pi_PRF and pi_pk (SPEC 3.1)
assert req["version"] == 2
p_u = decompress(req["prf_point"])
pk_u = decompress(req["holder_pk"])
check("request is for the sample issuer", decompress(req["issuer_pk"]) == ipk)
r_prf = decompress(req["pok_prf"]["r"])
s_prf = int(req["pok_prf"]["s"], 16)
c = int.from_bytes(hashlib.blake2b(T_POK + ser(ipk) + ser(h) + ser(p_u) + ser(pk_u) + ser(r_prf)).digest(), "little") % L
check("pi_PRF: [s]H(ipk) = R + [c]P_U", H.mul(s_prf, h) == H.add(r_prf, H.mul(c, p_u)))
pok_pk = bytes.fromhex(req["pok_pk"])
check("pi_pk: Schnorr by pk_U on T_POK_PK || enc(ipk) || enc(P_U) || enc(pk_U)", schnorr_verify(G, pk_u, T_POK_PK + ser(ipk) + ser(p_u) + ser(pk_u), pok_pk))
check("pi_pk does not verify under ipk", not schnorr_verify(G, ipk, T_POK_PK + ser(ipk) + ser(p_u) + ser(pk_u), pok_pk))

# credential: pseudonym = LE32(x(P_U)), pk leaf = LE32(pk_U.x), P_U = [K]H(ipk) with the holder's K
hsec = json.load(open(f"{ART}/sample/holder.secret.json"))
K = int(hsec["prf_key"], 16)
check("P_U = [K]·H(ipk)", H.mul(K, h) == p_u)
check("credential pseudonym = LE32(x(P_U))", cred["attributes"]["pseudonym"] == le32(p_u[0]).hex())
check("credential pk = LE32(pk_U.x)", cred["attributes"]["pk"] == le32(pk_u[0]).hex())
check("credential revocation_id = 1 (PAV record)", cred["attributes"]["revocation_id"] == 1)
pav = json.load(open(f"{ART}/sample/pav.json"))
check("PAV records identifier -> (P_U, revocation_id)", pav["records"]["sample-id:0001"] == {"prf_point": req["prf_point"], "revocation_id": 1})

print("ALL PASS" if ok_all else "SOME CHECKS FAILED")
sys.exit(0 if ok_all else 1)
