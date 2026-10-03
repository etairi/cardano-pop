//// Protocol constants of docs/SPEC.md v1.2 (preamble, §2.1, §5.1, §6; unchanged since v1.1).
////
//// The integer constants were checked against arkworks 0.5 and in Python
//// (`scripts/h2c_ref.py selftest`); `constants.test.ak` re-checks the derived ones here.

use aiken/primitive/bytearray

// ----------------------------------------------------------------------------- fields and curves

/// `q`: order of the BLS12-381 scalar field Fr, which is also the base field of Jubjub. Groth16
/// public inputs, datum integers and hint values are canonical integers in `[0, q)` (SPEC §2.3).
pub const q: Int =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001

/// `(q − 1) / 2`. A square root `r ≠ 0` is the "greatest" of `{r, q − r}` (arkworks
/// `get_point_from_y_unchecked`) iff `r > q_half` (SPEC §2.2).
pub const q_half: Int = ( q - 1 ) / 2

/// Jubjub coefficient `d = −10240/10241 mod q` of `a·x² + y² = 1 + d·x²·y²` with `a = −1`.
/// `d` is a non-square and `−1` a square mod `q`, so the addition law is complete.
pub const jubjub_d: Int =
  0x2a9318e74bfa2b48f5fd9207e6bd7fd4292d7f6d37579d2601065fd6d6343eb1

/// `g = 7`, a quadratic non-residue mod `q` (`7^((q−1)/2) ≡ −1`): a hint value `s` with
/// `s² = g·u` proves that `u ≠ 0` is a non-residue (SPEC §2.2).
pub const non_residue: Int = 7

// ----------------------------------------------------------------------------- bounds

/// `D`: milliseconds per day; `day(t) = ⌊t / D⌋` for a POSIX time `t` in ms (SPEC notation).
pub const day_ms: Int = 86_400_000

/// `today < 2³²` (SPEC §5.2 input 7, §6.2 item 2).
pub const today_limit: Int = 4_294_967_296

/// `survey_index < 65536` (CIP-179 `uint .size 2`; SPEC §5.1).
pub const survey_index_limit: Int = 65_536

/// The largest hash-to-curve counter the chain accepts (SPEC §2.2): counters 0 … 32 are 33
/// attempts, each failing with probability about 1/2, so an input has no valid hint with
/// probability about `2⁻³³` (liveness only).
pub const h2c_max_counter: Int = 32

/// Byte lengths of SPEC §6 fields.
pub const tx_id_length: Int = 32

pub const asset_name_length: Int = 32

pub const key_hash_length: Int = 28

pub const g1_length: Int = 48

pub const g2_length: Int = 96

// ----------------------------------------------------------------------------- domain tags (§2.1)

/// `T_H2C`, domain tag of `hash_to_curve_b256`.
pub const t_h2c: ByteArray = "CIP179-POP/ddh/hash-to-curve-b256/v1"

/// `T_CTX`, prefix of `ctx_bytes`.
pub const t_ctx: ByteArray = "CIP179-POP/ctx/survey/v1"

/// `T_IPK`, prefix of the `H(ipk)` input `T_IPK ‖ LE32(ipk_x)` (SPEC §2.3, §6.1).
pub const t_ipk: ByteArray = "CIP179-POP/ipk/v1"

/// `T_STMT`, prefix of the statement digest.
pub const t_stmt: ByteArray = "CIP179-POP/statement/v1"

/// `T_ASSET`, prefix of the registry NFT asset name.
pub const t_asset: ByteArray = "CIP179-POP/issuer/v1"

/// `T_H2C ‖ 0x00`: prefix of the first BLAKE2b-256 call of `hash_to_curve_b256`.
pub const h2c_prefix_0: ByteArray = bytearray.concat(t_h2c, #"00")

/// `T_H2C ‖ 0x01`: prefix of the second BLAKE2b-256 call of `hash_to_curve_b256`.
pub const h2c_prefix_1: ByteArray = bytearray.concat(t_h2c, #"01")
