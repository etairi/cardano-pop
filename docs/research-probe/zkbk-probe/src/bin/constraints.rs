//! Constraint breakdown of the ShowVRC circuit (fp-snark/tests/common/show_vrc.rs).

use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem, SynthesisMode};
use zkbk_probe::breakdown::*;
use zkbk_probe::instrumented::*;
use zkbk_probe::show_vrc::*;

fn print_rows(title: &str, rows: &[(String, usize, usize)]) {
    println!("\n== {title} ==");
    println!("{:>9} {:>9}  section", "constr.", "witness");
    for (label, c, w) in rows {
        println!("{:>9} {:>9}  {}", c, w, label);
    }
    let total: usize = rows.iter().map(|r| r.1).sum();
    println!("{:>9}            TOTAL", total);
}

fn main() {
    // ---- original circuit (verbatim copy), prove mode ----
    let cs = ConstraintSystem::<ConstraintF>::new_ref();
    setup_witness(&Scenario::honest()).generate_constraints(cs.clone()).unwrap();
    let total = cs.num_constraints();
    println!(
        "ORIGINAL ShowCircuit: {} constraints, {} witness vars, {} public inputs (excl. ONE), satisfied = {}",
        total,
        cs.num_witness_variables(),
        cs.num_instance_variables() - 1,
        cs.is_satisfied().unwrap()
    );
    // setup mode must give the same shape
    let cs_setup = ConstraintSystem::<ConstraintF>::new_ref();
    cs_setup.set_mode(SynthesisMode::Setup);
    setup_witness(&Scenario::honest()).generate_constraints(cs_setup.clone()).unwrap();
    println!("setup-mode constraints: {} (same shape: {})", cs_setup.num_constraints(), cs_setup.num_constraints() == total);
    let n = total + cs.num_instance_variables();
    println!(
        "Groth16 QAP domain: next_pow2(constraints + instance vars) = next_pow2({}) = {} (2^{})",
        n,
        n.next_power_of_two(),
        n.next_power_of_two().trailing_zeros()
    );

    // ---- instrumented copy ----
    let cs2 = ConstraintSystem::<ConstraintF>::new_ref();
    let m = generate_constraints_instrumented(setup_witness(&Scenario::honest()), cs2.clone()).unwrap();
    assert!(cs2.is_satisfied().unwrap(), "instrumented circuit must be satisfied");
    assert_eq!(m.total(), total, "instrumented total must equal the original circuit's");
    assert_eq!(cs2.num_witness_variables(), cs.num_witness_variables());
    print_rows("ShowVRC per-section constraints (instrumented copy; total == original)", &m.rows);

    // grouped
    let groups: [(&str, &dyn Fn(&str) -> bool); 7] = [
        ("Merkle openings (5x alloc + membership + root eq)", &|l: &str| l.starts_with("Merkle")),
        ("parse_leaf (5 leaves)", &|l: &str| l.starts_with("parse_leaf")),
        ("issuer Schnorr verify (incl. allocations)", &|l: &str| l.starts_with("issuer Schnorr")),
        ("holder Schnorr verify (incl. allocations)", &|l: &str| l.starts_with("holder Schnorr")),
        ("DDH PRF (key alloc + 2 evaluations)", &|l: &str| l.starts_with("PRF key") || l.starts_with("DDH PRF")),
        ("predicates", &|l: &str| l.starts_with("predicate")),
        ("public inputs", &|l: &str| l.starts_with("public input")),
    ];
    println!("\n== grouped ==");
    let mut accounted = 0;
    for (name, f) in groups.iter() {
        let s: usize = m.rows.iter().filter(|r| f(&r.0)).map(|r| r.1).sum();
        accounted += s;
        println!("{:>9}  {}", s, name);
    }
    println!("{:>9}  glue (byte decompositions / equalities binding root, keys, statement, pseudonyms)", total - accounted);
    println!("{:>9}  TOTAL", total);

    // ---- Merkle opening breakdown ----
    let c = setup_witness(&Scenario::honest());
    println!(
        "\nMerkle tree: {} leaves (after pad_leaves_to_pow2), auth_path len {}, position bits {}",
        8,
        c.openings[0].path.auth_path.len(),
        c.openings[0].path.auth_path.len() + 1
    );
    for k in [0usize, 2] {
        let (rows, reference) = merkle_breakdown(&c, k).unwrap();
        let s: usize = rows.iter().map(|r| r.1).sum();
        print_rows(&format!("Merkle opening of leaf {} (re-implementation)", OPENED_ATTRIBUTES[k]), &rows);
        println!("reference (library alloc + generate_constraints_at_position): {reference}; match = {}", s == reference);
        assert_eq!(s, reference);
    }

    // ---- Schnorr breakdown ----
    let imsg = issuer_message(&c.schema, &c.db.commitment());
    let (rows, reference) = schnorr_breakdown(&c.schnorr_parameters, &c.issuer_public_key, &imsg, &c.certification).unwrap();
    let s: usize = rows.iter().map(|r| r.1).sum();
    print_rows("issuer Schnorr verify (re-implementation, 72-byte message)", &rows);
    println!("reference (library gadget incl. allocations): {reference}; match = {}", s == reference);
    assert_eq!(s, reference);
    let hmsg = encode_statement(&c.statement_digest);
    let (rows, reference) = schnorr_breakdown(&c.schnorr_parameters, &c.user_public_key, &hmsg, &c.attestation).unwrap();
    let s: usize = rows.iter().map(|r| r.1).sum();
    print_rows("holder Schnorr verify (re-implementation, 32-byte message)", &rows);
    println!("reference (library gadget incl. allocations): {reference}; match = {}", s == reference);
    assert_eq!(s, reference);

    // ---- predicates ----
    print_rows("parse_leaf per type and predicate helpers (show_vrc schema)", &predicate_costs().unwrap());

    // ---- variable bound ----
    let (rows, sat) = variable_date_bound((1991, 3, 14), (2008, 9, 21)).unwrap();
    print_rows("variable (public-input) date bound: dob 1991-03-14 <= 2008-09-21", &rows);
    println!("satisfied (expected true): {sat}");
    let (_, sat) = variable_date_bound((2008, 9, 22), (2008, 9, 21)).unwrap();
    println!("dob 2008-09-22 <= bound 2008-09-21 satisfied (expected false): {sat}");
    let (_, sat) = variable_date_bound((2008, 9, 21), (2008, 9, 21)).unwrap();
    println!("dob 2008-09-21 <= bound 2008-09-21 satisfied (expected true): {sat}");

    // ---- cheaper variable bound ----
    let (rows, sat) = variable_date_bound_cheap((1991, 3, 14), (2008, 9, 21)).unwrap();
    print_rows("cheaper variable bound (difference range check): dob 1991-03-14 <= 2008-09-21", &rows);
    println!("satisfied (expected true): {sat}");
    let (_, sat) = variable_date_bound_cheap((2008, 9, 22), (2008, 9, 21)).unwrap();
    println!("cheap: dob 2008-09-22 <= 2008-09-21 satisfied (expected false): {sat}");
    let (_, sat) = variable_date_bound_cheap((2008, 9, 21), (2008, 9, 21)).unwrap();
    println!("cheap: dob 2008-09-21 <= 2008-09-21 satisfied (expected true): {sat}");
    let (_, sat) = variable_date_bound_cheap((9999, 12, 31), (1, 1, 1)).unwrap();
    println!("cheap: dob 9999-12-31 <= 0001-01-01 satisfied (expected false): {sat}");
}
