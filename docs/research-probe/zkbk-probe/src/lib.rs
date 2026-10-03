//! Probe crate for the zkbk fork's `fp-snark` (branch bls12-381-credentials).
//!
//! * `show_vrc`      : verbatim copy of `fp-snark/tests/common/show_vrc.rs`.
//! * `instrumented`  : the same `ShowCircuit::generate_constraints`, statement for statement, with
//!                     `cs.num_constraints()` recorded around every section.
//! * `breakdown`     : re-implementations of the Schnorr verify gadget and of one Merkle opening,
//!                     step by step, to split their cost further (cross-checked against the real
//!                     gadgets' totals).

pub mod show_vrc;
pub mod instrumented;
pub mod breakdown;
