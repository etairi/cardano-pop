#!/usr/bin/env python3
"""Validate the CIP-179 PoP-amendment test vectors (structure and cross-file consistency).

Usage:
    python3 validate_vectors.py

1. JSON Schema (needs the `jsonschema` package; skipped with a notice if it is missing):
   the definition and response vectors against the unmodified CIP-179 v5 schemas in
   docs/references/CIP-0179-v5/schemas (a v5 definition allows unknown keys such as 9), and
   definition key 9 against ../personhood-policy.schema.json.
2. Semantic checks (standard library only), following CIP-0179-updated.md and docs/SPEC.md
   (v1.2): text limits, ascending keys, key 9 only with role 4, the response/attestation/registry/
   transaction-context agreement, range checks of SPEC §6.2, the validity window, the attestation
   after the survey definition, the H2CHint (re-checked with gen_vectors.verify_hint), the derived
   statement and nullifier, the registry entry (ipk on the curve and not of small order, asset
   name from the Register seed, H(ipk) from the Register hint, the issuer's authorization signature
   in info), the deployment data of "Accepted deployments" (circuit_id of the verifying key, one
   registry policy id) and the variants that carry data (the other root for H(ctx) and for
   H(ipk), a copycat entry, an issuer key of small order).
3. The CBOR diagnostic examples of CIP-0179-updated.md show the vectors' values: the attestation
   redeemer and the registry entry are compared with the vectors' CBOR (byte strings abbreviated
   to their first 4 and last 2 bytes, as in the CIP), the definition and response examples are
   searched for the vectors' verifier, circuit_id, registry policy id, issuer, survey reference
   and key hash.
4. If the repository's published blueprint onchain/plutus.json is present (it is not once the
   vectors move into the CIP's directory; the check then prints SKIP): the deployment's
   registryPolicy and verifierTemplateHash are the hashes, blake2b_224(0x03 ‖ script), of its
   issuer_registry and of its pop_attest before parameter application. The applied verifier hash
   is not recomputed here (that needs UPLC parameter application; see gen_vectors.py).
The Groth16 equation is checked separately by check_proof.py (it needs a pairing).
Exit status 0 iff every check passes.
"""

import hashlib
import json
import pathlib
import re
import sys

sys.dont_write_bytecode = True  # keep the examples directory free of __pycache__
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gen_vectors as gv  # noqa: E402

EX = pathlib.Path(__file__).resolve().parent.parent
V5_SCHEMAS = EX.parent / "references" / "CIP-0179-v5" / "schemas"
CIP = EX.parent.parent / "CIP-0179-updated.md"
BLUEPRINT = EX.parent.parent / "onchain" / "plutus.json"  # the reference implementation's published scripts
failures = []


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        failures.append(name)


def load(name):
    return json.loads((EX / name).read_text(encoding="utf-8"))


def schema_checks(survey, response):
    try:
        import jsonschema
        from referencing import Registry, Resource
    except ImportError:
        print("SKIP JSON Schema checks: install `jsonschema` to run them")
        return
    resources = []
    for path in sorted(V5_SCHEMAS.glob("*.json")):
        contents = json.loads(path.read_text(encoding="utf-8"))
        resources.append((contents["$id"], Resource.from_contents(contents)))
    registry = Registry().with_resources(resources)

    def valid(schema_id, instance):
        schema = registry.contents(schema_id)
        validator = jsonschema.Draft202012Validator(schema, registry=registry)
        errors = list(validator.iter_errors(instance))
        for e in errors:
            print("     ", e.message)
        return not errors

    check("survey vector valid against CIP-179 v5 survey-details.schema.json",
          valid("survey-details.schema.json", survey))
    check("response vector valid against CIP-179 v5 survey-response.schema.json",
          valid("survey-response.schema.json", response))
    policy_schema = json.loads((EX / "personhood-policy.schema.json").read_text(encoding="utf-8"))
    errors = list(jsonschema.Draft202012Validator(policy_schema).iter_errors(survey["17"][1][0]["9"]))
    for e in errors:
        print("     ", e.message)
    check("definition key 9 valid against personhood-policy.schema.json", not errors)


def texts(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for v in value:
            yield from texts(v)


def main():
    survey, response = load("survey-personhood-keyholder.json"), load("response-keyholder-attested.json")
    redeemer, txctx = load("attestation-redeemer.json"), load("txctx-personhood-attestation.json")
    schema_checks(survey, response)

    d = survey["17"][1][0]
    r = response["17"][1][0]
    check("definition keys ascending", [int(k) for k in d] == sorted(int(k) for k in d))
    check("response keys ascending", [int(k) for k in r] == sorted(int(k) for k in r))
    check("definition texts <= 64 bytes",
          all(len(t.encode()) <= 64 for k in ("2", "3", "7") for t in texts(d[k])))
    check("spec_version 5 on definition and response", d["0"] == 5 and r["0"] == 5)
    check("key 9 present only with role 4 eligible", "9" not in d or 4 in d["4"])
    verifier, circuit_id, issuers, sybil_model = d["9"]
    check("sybil_model is 0 (the only value defined)", sybil_model == 0)

    kh = r["3"][1]
    check("response is a Keyholder response with a key credential", r["2"] == 4 and r["3"][0] == 0)
    check("response answers question 0 with a valid option", r["4"] == [[1, 0, 0]] and len(d["7"][0][2]) == 3)
    check("response survey_ref matches the transaction context", r["1"] == txctx["surveyRef"])

    check("redeemer is a non-empty list", list(redeemer) == ["list"] and len(redeemer["list"]) >= 1)
    att = redeemer["list"][0]
    f = att["fields"]
    check("Attestation = Constr 0 with 10 fields", att["constructor"] == 0 and len(f) == 10)
    blen = lambda i: len(bytes.fromhex(f[i]["bytes"]))  # noqa: E731
    check("byte lengths 32/32/28/48/96/48 (SPEC §6.2)",
          [blen(i) for i in (0, 2, 3, 7, 8, 9)] == [32, 32, 28, 48, 96, 48])
    survey_index, today, nullifier = f[1]["int"], f[4]["int"], f[5]["int"]
    check("ranges: survey_index < 2^16, nullifier < q, today < 2^32",
          0 <= survey_index < 1 << 16 and 0 <= nullifier < gv.Q and 0 <= today < 1 << 32)
    check("attestation survey_ref matches the response", [f[0]["bytes"], survey_index] == r["1"])
    check("attestation voter is the response key", f[3]["bytes"] == kh)
    check("attestation issuer is an accepted issuer of key 9",
          any(f[2]["bytes"] == asset for _, asset in issuers))

    h = f[6]
    hint = _hint(h)
    check("H2CHint = Constr 0 with 9 fields", h["constructor"] == 0 and len(h["fields"]) == 9)
    ctx = gv.ctx_bytes(bytes.fromhex(f[0]["bytes"]), survey_index)
    h_ctx = gv.verify_hint(ctx, hint)
    dv = txctx["derived"]
    check("H2CHint passes the SPEC §2.2 checks and yields the recorded H(ctx)",
          h_ctx is not None and [str(c) for c in h_ctx] == [dv["hCtx"]["x"], dv["hCtx"]["y"]])
    check("ctx bytes as recorded", ctx.hex() == dv["ctxBytesHex"])
    stmt = gv.statement(bytes.fromhex(f[0]["bytes"]), survey_index, bytes.fromhex(kh))
    check("statement recomputes (SPEC §5.1)", str(stmt) == dv["statement"])
    check("nullifier BE32 hex matches the redeemer",
          dv["nullifierBe32Hex"] == nullifier.to_bytes(32, "big").hex() and dv["nullifier"] == str(nullifier))
    check("public inputs in SPEC §5.2 order",
          dv["publicInputs"] == [dv["ipk"]["x"], dv["statement"], dv["nullifier"], dv["hIpk"]["x"],
                                 dv["hIpk"]["y"], dv["hCtx"]["x"], dv["hCtx"]["y"], str(today)])

    tx = txctx["transaction"]
    check("transaction is valid (is_valid = true)", tx["isValid"] is True)
    check("kh is a required signer (mechanism A; verifier check 3)", kh in tx["requiredSigners"])
    w = tx["withdrawals"][0]
    check("withdrawal from the verifier's reward account, redeemer tag reward",
          w["stakeCredential"] == [1, verifier] and w["redeemerTag"] == "reward")
    check("redeemer CBOR encodes the redeemer JSON",
          w["redeemerCborHex"] == gv.pd_cbor(_from_json(redeemer)).hex())
    ref = tx["referenceInputs"][0]
    check("reference input holds the issuer NFT named by key 9",
          [[a["policyId"], a["assetName"]] for a in ref["assets"]] == [issuers[0]] and ref["assets"][0]["quantity"] == 1)
    dat = ref["inlineDatum"]
    vals = [x.get("int") for x in dat["fields"][:5]]
    check("IssuerDatum = Constr 0 [ipk_x, ipk_y, prf_base_x, prf_base_y, revocation_root, admin(28), info]",
          dat["constructor"] == 0 and len(dat["fields"]) == 7 and all(0 <= v < gv.Q for v in vals)
          and len(bytes.fromhex(dat["fields"][5]["bytes"])) == 28)
    ipk = (vals[0], vals[1])
    admin, info = bytes.fromhex(dat["fields"][5]["bytes"]), bytes.fromhex(dat["fields"][6]["bytes"])
    check("ipk is a point of the Jubjub curve and not of small order (registry Register checks, SPEC v1.2 §6.1)",
          gv.on_curve(ipk) and gv.not_small_order(ipk))
    check("registry prf_base = H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x)) (registry check; "
          "defence in depth for tools)",
          gv.hash_to_curve_b256(gv.ipk_bytes(ipk))[0] == (vals[2], vals[3]))
    check("ipk in the datum matches the derived public input",
          [str(vals[0]), str(vals[1])] == [dv["ipk"]["x"], dv["ipk"]["y"]])
    vi = tx["validityInterval"]
    check("validity interval lies within day `today` (SPEC §6.2 item 4)",
          vi["lowerBoundPosixMs"] >= today * gv.DAY_MS and vi["upperBoundPosixMs"] <= (today + 1) * gv.DAY_MS
          and vi["upperBoundInclusive"] is False)
    check("inclusion inside the validity interval and epoch <= end_epoch",
          vi["invalidBeforeSlot"] <= tx["inclusion"]["slot"] < vi["invalidHereafterSlot"]
          and tx["inclusion"]["epoch"] <= d["5"])
    dp, ap = txctx["surveyDefinitionPosition"], txctx["attestationPosition"]
    check("the attestation follows the survey definition in chain order (slot, tx index)",
          (dp["slot"], dp["txIndexInBlock"]) < (ap["slot"], ap["txIndexInBlock"]) and dp["epoch"] < d["5"])

    # The registry entry (CIP "Issuer registry"): Register redeemer with the H(ipk) hint, authorization.
    reg = txctx["registryEntry"]
    rm = reg["registerRedeemer"]
    seed_ref, prf_hint_json = rm["fields"] if rm.get("constructor") == 0 and len(rm["fields"]) == 2 else (None, None)
    check("Register redeemer = Constr 0 [OutputReference, H2CHint]",
          seed_ref is not None and seed_ref["constructor"] == 0 and len(seed_ref["fields"]) == 2
          and prf_hint_json["constructor"] == 0 and len(prf_hint_json["fields"]) == 9)
    check("Register redeemer CBOR encodes its JSON", reg["registerRedeemerCborHex"] == gv.pd_cbor(_from_json(rm)).hex())
    seed = [seed_ref["fields"][0]["bytes"], seed_ref["fields"][1]["int"]]
    asset = gv.registry_asset_name(bytes.fromhex(seed[0]), seed[1])
    check("registry NFT asset name = blake2b_256(T_ASSET ‖ seed) for the Register seed",
          seed == reg["registrySeed"] and asset.hex() == reg["assetName"] == ref["assets"][0]["assetName"]
          and reg["policyId"] == ref["assets"][0]["policyId"])
    check("ipkBytes = T_IPK ‖ LE32(ipk.x)",
          reg["ipkBytesHex"] == dv["ipkBytesHex"] == gv.ipk_bytes(ipk).hex())
    prf_hint = _hint(prf_hint_json)
    h_ipk = gv.verify_hint(gv.ipk_bytes(ipk), prf_hint)
    check("Register prf_hint passes the SPEC §2.2 checks and yields the datum's PRF base",
          h_ipk == (vals[2], vals[3]) and reg["hIpk"] == dv["hIpk"]
          == {"x": str(vals[2]), "y": str(vals[3]), "counter": prf_hint["counter"]})
    auth = reg["authorization"]
    msg = gv.auth_message(asset, admin)
    check("authorization message = T_AUTH ‖ asset_name ‖ admin", auth["messageHex"] == msg.hex()
          and reg["admin"] == admin.hex())
    check("info is the issuer's authorization: ipk in the prime-order subgroup, info a valid zkbk Schnorr "
          "signature by ipk (64 bytes)",
          auth["info"] == info.hex() and len(info) == 64 and gv.authorization_ok(ipk, asset, admin, info)
          and auth["valid"] is True and txctx["expected"]["issuerEntriesAuthorized"] == {asset.hex(): True})

    # Accepted deployments (CIP): the data a tool needs for items 1-3.
    dep = txctx["deployment"]
    vk_fields = dep["verifyingKey"]["fields"]
    vk = {k: vk_fields[i]["bytes"] for i, k in enumerate(("alpha", "beta", "gamma", "delta"))}
    vk["ic"] = [p["bytes"] for p in vk_fields[4]["list"]]
    check("VerifyingKey = Constr 0 [alpha 48, beta 96, gamma 96, delta 96, 9 x IC 48]",
          dep["verifyingKey"]["constructor"] == 0
          and [len(bytes.fromhex(vk[k])) for k in ("alpha", "beta", "gamma", "delta")] == [48, 96, 96, 96]
          and len(vk["ic"]) == 9 and all(len(bytes.fromhex(p)) == 48 for p in vk["ic"]))
    check("key 9 circuit_id = blake2b_256 of the verifying key (item 1 data)",
          gv.circuit_id(vk).hex() == circuit_id == dep["circuitId"])
    check("verifying key CBOR encodes the verifying key JSON",
          dep["verifyingKeyCborHex"] == gv.pd_cbor(_from_json(dep["verifyingKey"])).hex())
    check("every issuer_ref names the deployment's single registry policy id (item 2 data)",
          {p for p, _ in issuers} == {dep["registryPolicy"]} and ref["assets"][0]["policyId"] == dep["registryPolicy"])
    check("key 9 verifier is the deployment's verifier (item 3 data)", verifier == dep["verifier"])
    pp = txctx["personhoodPolicy"]
    check("transaction context's personhoodPolicy equals definition key 9",
          [pp["verifier"], pp["circuitId"], pp["issuers"], pp["sybilModel"]] == d["9"])

    # Test secrets reproduce the public values.
    ts = txctx["testSecrets"]
    check("ipk = [issuerSecretKey]·G", gv.ed_mul(int(ts["issuerSecretKey"]), gv.GEN) == ipk)
    check("nullifier = x([holderPrfKey]·H(ctx))",
          h_ctx is not None and gv.ed_mul(int(ts["holderPrfKey"]), h_ctx)[0] == nullifier)
    check("issuer pseudonym = x([holderPrfKey]·H(ipk))",
          gv.ed_mul(int(ts["holderPrfKey"]), (vals[2], vals[3]))[0] == int(ts["issuerPseudonym"]))

    # The other-root variant: -H(ctx) passes everything but the root check; its nullifier is q - n.
    other = [x for x in txctx["variants"] if "otherRootHint" in x]
    if other:
        o_hint = _hint_strings(other[0]["otherRootHint"])
        minus_h = gv.verify_hint(ctx, o_hint, root_check=False)
        check("other-root hint: rejected by the hint checks, accepted without the root check, yields -H(ctx)",
              gv.verify_hint(ctx, o_hint) is None and h_ctx is not None
              and minus_h == ((gv.Q - h_ctx[0]) % gv.Q, h_ctx[1]))
        check("other-root nullifier = x([K]·(-H(ctx))) = q - nullifier",
              minus_h is not None
              and gv.ed_mul(int(ts["holderPrfKey"]), minus_h)[0] == int(other[0]["otherRootNullifier"])
              == gv.Q - nullifier)
    else:
        check("the other-root variant is present", False)

    # The other root for H(ipk): an entry with the PRF base -H(ipk) would let every holder prove with
    # -K (same pseudonym) and get the nullifier q - n; the registry's root check refuses it.
    other_prf = [x for x in txctx["variants"] if "otherRootPrfHint" in x]
    if other_prf:
        k = int(ts["holderPrfKey"])
        o_prf = _hint_strings(other_prf[0]["otherRootPrfHint"])
        minus_h_ipk = gv.verify_hint(gv.ipk_bytes(ipk), o_prf, root_check=False)
        check("other-root prf_hint: rejected by the hint checks, accepted without the root check, yields -H(ipk)",
              gv.verify_hint(gv.ipk_bytes(ipk), o_prf) is None and minus_h_ipk == ((gv.Q - vals[2]) % gv.Q, vals[3]))
        check("with the PRF base -H(ipk), the key -K certifies the same pseudonym and gives the nullifier q - n",
              minus_h_ipk is not None and h_ctx is not None
              and gv.ed_mul(gv.L - k, minus_h_ipk)[0] == int(ts["issuerPseudonym"])
              and gv.ed_mul(gv.L - k, h_ctx)[0] == gv.Q - nullifier)
    else:
        check("the other-root H(ipk) variant is present", False)

    # A copycat entry (same key, another seed and admin, info copied) is not authorized.
    copy = [x for x in txctx["variants"] if "copycatEntry" in x]
    if copy:
        c = copy[0]["copycatEntry"]
        c_asset = gv.registry_asset_name(bytes.fromhex(c["registrySeed"][0]), c["registrySeed"][1])
        c_info = bytes.fromhex(c["info"])
        check("copycat entry: its own asset name; the copied info does not authorize it",
              c_asset.hex() == c["assetName"] != asset.hex() and c["authorized"] is False
              and not gv.authorization_ok(ipk, c_asset, bytes.fromhex(c["admin"]), c_info)
              and gv.authorization_ok(ipk, asset, admin, c_info))
    else:
        check("the copycat-entry variant is present", False)

    # An issuer key of small order (SPEC v1.2 §6.1): its hint verifies, so only the small-order check
    # of Register refuses it; an "authorization" under it needs no secret key.
    so = [x for x in txctx["variants"] if "smallOrderEntry" in x]
    if so:
        e = so[0]["smallOrderEntry"]
        s_ipk, minus_one = (int(e["ipk"]["x"]), int(e["ipk"]["y"])), (0, gv.Q - 1)
        s_in = bytes.fromhex(e["ipkBytesHex"])
        srm = e["registerRedeemer"]
        s_seed, s_hint_json = srm["fields"]
        s_h = gv.verify_hint(s_in, _hint(s_hint_json))
        sd = e["inlineDatum"]["fields"]
        s_asset = gv.registry_asset_name(bytes.fromhex(e["registrySeed"][0]), e["registrySeed"][1])
        s_admin, s_info = bytes.fromhex(e["admin"]), bytes.fromhex(sd[6]["bytes"])
        check("small-order entry: ipk = (0, 1) and (0, q - 1) are curve points of small order, refused by the "
              "Register check, with the same ipk_bytes",
              s_ipk == gv.IDENTITY and gv.on_curve(s_ipk) and gv.on_curve(minus_one)
              and not gv.not_small_order(s_ipk) and not gv.not_small_order(minus_one)
              and s_in == gv.ipk_bytes(s_ipk) == gv.ipk_bytes(minus_one))
        check("small-order entry: its prf_hint passes the hint checks and yields the datum's PRF base, so only "
              "the small-order check refuses it",
              s_h is not None and [str(c) for c in s_h] == [e["hIpk"]["x"], e["hIpk"]["y"]]
              and [x.get("int") for x in sd[:5]] == [s_ipk[0], s_ipk[1], s_h[0], s_h[1], 0]
              and [s_seed["fields"][0]["bytes"], s_seed["fields"][1]["int"]] == e["registrySeed"]
              and s_asset.hex() == e["assetName"] and sd[5]["bytes"] == e["admin"])
        check("small-order entry: datum and Register redeemer CBOR encode their JSON",
              e["inlineDatumCborHex"] == gv.pd_cbor(_from_json(e["inlineDatum"])).hex()
              and e["registerRedeemerCborHex"] == gv.pd_cbor(_from_json(srm)).hex())
        check("small-order entry: info, made without any secret key, verifies as a zkbk Schnorr signature under "
              "the identity but is not an authorization",
              gv.schnorr_verify(s_ipk, gv.auth_message(s_asset, s_admin), s_info)
              and not gv.authorization_ok(s_ipk, s_asset, s_admin, s_info) and e["authorized"] is False)
    else:
        check("the small-order variant is present", False)

    blueprint_checks(dep)
    cip_example_checks(survey, response, txctx)

    check("generator reproduces the files (gen_vectors --check)",
          all((EX / n).read_text(encoding="utf-8") == gv.dump(o) for n, o in gv.build().items()))

    print("\n%d failure(s)" % len(failures))
    sys.exit(1 if failures else 0)


HINT_FIELDS = ("counter", "skips", "x", "x2", "y2", "x4", "y4", "x8", "y8")


def blueprint_checks(dep):
    """The deployment's script hashes against the repository's published blueprint, if present."""
    if not BLUEPRINT.exists():
        print("SKIP blueprint cross-check: %s is not present" % BLUEPRINT)
        return
    validators = json.loads(BLUEPRINT.read_text(encoding="utf-8"))["validators"]

    def script_hash(title):
        code = next(v["compiledCode"] for v in validators if v["title"] == title)
        return hashlib.blake2b(b"\x03" + bytes.fromhex(code), digest_size=28).hexdigest()

    check("registryPolicy = blake2b_224(0x03 ‖ issuer_registry) of the published blueprint onchain/plutus.json",
          script_hash("issuer_registry.issuer_registry.mint") == dep["registryPolicy"])
    check("verifierTemplateHash = blake2b_224(0x03 ‖ pop_attest before parameter application) of the published "
          "blueprint", script_hash("pop_attest.pop_attest.withdraw") == dep["verifierTemplateHash"])


def abbrev(b: bytes) -> str:
    """A byte string as the CIP's examples abbreviate it: h'<first 4 bytes>...<last 2 bytes>'."""
    return "h'%s...%s'" % (b[:4].hex(), b[-2:].hex()) if len(b) > 6 else "h'%s'" % b.hex()


def cbor_diag(b: bytes, i: int = 0):
    """Diagnostic notation of the Plutus-data CBOR subset (unsigned and negative integers, byte
    strings, arrays, tags; definite and indefinite lengths), byte strings abbreviated. Returns
    (text, next offset)."""
    head, i = b[i], i + 1
    major, info = head >> 5, head & 31

    def argument(i):
        if info < 24:
            return info, i
        n = {24: 1, 25: 2, 26: 4, 27: 8}[info]
        return int.from_bytes(b[i:i + n], "big"), i + n

    def items(i):
        """The elements of an array, or the chunks of an indefinite-length byte string."""
        out = []
        if info == 31:
            while b[i] != 0xFF:
                s, i = cbor_diag(b, i)
                out.append(s)
            return out, i + 1
        n, i = argument(i)
        for _ in range(n):
            s, i = cbor_diag(b, i)
            out.append(s)
        return out, i

    if major in (0, 1):
        v, i = argument(i)
        return str(v if major == 0 else -1 - v), i
    if major == 2:
        if info == 31:
            chunks, i = items(i)
            return "(_ " + ", ".join(chunks) + ")", i
        n, i = argument(i)
        return abbrev(b[i:i + n]), i + n
    if major == 4:
        elems, i = items(i)
        return ("[_ " if info == 31 else "[") + ", ".join(elems) + "]", i
    if major == 6:
        tag, i = argument(i)
        s, i = cbor_diag(b, i)
        return "%d(%s)" % (tag, s), i
    raise ValueError("unexpected CBOR major type %d" % major)


def diag_of(cbor_hex: str) -> str:
    b = bytes.fromhex(cbor_hex)
    s, end = cbor_diag(b)
    if end != len(b):
        raise ValueError("trailing bytes")
    return s


def cip_examples():
    """The cbor-diag blocks of each "#### <title> (PoP)" example section of the CIP."""
    text = CIP.read_text(encoding="utf-8")
    sections = re.findall(r"^#### ([^\n]+?) \(PoP\)\n(.*?)(?=^#### |^</div>)", text, re.S | re.M)
    return {title: re.findall(r"```cbor-diag\n(.*?)```", body, re.S) for title, body in sections}


def without_comments(diag: str) -> str:
    return re.sub(r"\s+", "", re.sub(r"/[^/]*/", "", diag))


def cip_example_checks(survey, response, txctx):
    """The CBOR diagnostic examples of the CIP show the vectors' values (abbreviated)."""
    if not CIP.exists():
        check("CIP text %s exists" % CIP.name, False)
        return
    ex = cip_examples()

    def same(title, blocks, cbor_hexes):
        want = [diag_of(h) for h in cbor_hexes]
        ok = len(blocks) == len(want) and all(without_comments(b) == without_comments(w)
                                              for b, w in zip(blocks, want))
        check("CIP '%s' example(s) = the vectors' CBOR (abbreviated)" % title, ok)
        if not ok:
            for w in want:
                print("      expected, comments aside:", w)

    same("Attestation redeemer", ex.get("Attestation redeemer", []),
         [txctx["transaction"]["withdrawals"][0]["redeemerCborHex"]])
    same("Registry entry", ex.get("Registry entry", []),
         [txctx["registryEntry"]["registerRedeemerCborHex"],
          txctx["transaction"]["referenceInputs"][0]["inlineDatumCborHex"]])
    d9 = survey["17"][1][0]["9"]
    sdef = ex.get("Survey definition with a personhood policy", [""])[0]
    check("CIP survey-definition example shows the vector's verifier, circuit_id, registry policy id and issuer "
          "asset name", all(abbrev(bytes.fromhex(h)) in sdef for h in (d9[0], d9[1], d9[2][0][0], d9[2][0][1])))
    r = response["17"][1][0]
    resp = ex.get("Keyholder response with a personhood attestation", [""])[0]
    check("CIP response example shows the vector's survey_ref and kh",
          abbrev(bytes.fromhex(r["1"][0])) in resp and abbrev(bytes.fromhex(r["3"][1])) in resp)


def _hint(h):
    """H2CHint from cardano-cli detailed JSON to the dict gen_vectors.verify_hint takes."""
    return dict(zip(HINT_FIELDS, [x["int"] if "int" in x else [s["int"] for s in x["list"]] for x in h["fields"]]))


def _hint_strings(h):
    """A hint whose integers are decimal strings (the variants of the transaction context)."""
    return {k: ([int(s) for s in h[k]] if k == "skips" else int(h[k])) for k in HINT_FIELDS}


def _from_json(j):
    if "constructor" in j:
        return gv.Constr(j["constructor"], [_from_json(x) for x in j["fields"]])
    if "int" in j:
        return j["int"]
    if "bytes" in j:
        return bytes.fromhex(j["bytes"])
    if "list" in j:
        return [_from_json(x) for x in j["list"]]
    raise ValueError(j)


if __name__ == "__main__":
    main()
