//// Re-derives the SPEC constants on-chain-style (exp_mod_integer is test-only here).

use aiken/builtin
use aiken/primitive/bytearray
use pop/constants.{
  h2c_prefix_0, h2c_prefix_1, jubjub_d, non_residue, q, q_half, t_asset, t_ctx,
  t_h2c, t_ipk, t_stmt,
}

test q_is_bls12_381_scalar_field_order() {
  q == 52435875175126190479447740508185965837690552500527637822603658699938581184513
}

test q_half_is_half_of_q_minus_one() {
  2 * q_half + 1 == q
}

test d_is_minus_10240_over_10241() {
  ( jubjub_d * 10241 + 10240 ) % q == 0
}

test d_is_a_non_square() {
  builtin.exp_mod_integer(jubjub_d, q_half, q) == q - 1
}

test minus_one_is_a_square() {
  builtin.exp_mod_integer(q - 1, q_half, q) == 1
}

test g_is_a_non_residue() {
  builtin.exp_mod_integer(non_residue, q_half, q) == q - 1
}

test tags_are_the_spec_strings() {
  and {
    t_h2c == "CIP179-POP/ddh/hash-to-curve-b256/v1",
    t_ctx == "CIP179-POP/ctx/survey/v1",
    t_ipk == "CIP179-POP/ipk/v1",
    t_stmt == "CIP179-POP/statement/v1",
    t_asset == "CIP179-POP/issuer/v1",
    bytearray.length(t_h2c) == 36,
    bytearray.length(t_ipk) == 17,
  }
}

test h2c_prefixes_append_one_byte() {
  and {
    h2c_prefix_0 == #"4349503137392d504f502f6464682f686173682d746f2d63757276652d623235362f763100",
    h2c_prefix_1 == #"4349503137392d504f502f6464682f686173682d746f2d63757276652d623235362f763101",
  }
}
