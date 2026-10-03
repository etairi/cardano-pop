use aiken/builtin
use aiken/collection/list

/// MSM over a List<G1Element> built in Aiken (via list.map).
pub fn msm_list(points: List<ByteArray>, scalars: List<Int>) -> ByteArray {
  builtin.bls12_381_g1_compress(
    builtin.bls12_381_g1_multi_scalar_mul(
      scalars,
      list.map(points, builtin.bls12_381_g1_uncompress),
    ),
  )
}
