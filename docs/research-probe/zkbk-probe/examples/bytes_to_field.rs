fn main() {
    let ok: ark_bls12_381::Fr = fp_snark::utils::bytes_to_field::<ark_bls12_381::Fr, 4>(&[0xff; 31]);
    println!("bytes_to_field([0xff; 31]) = {ok}");
    let r = std::panic::catch_unwind(|| fp_snark::utils::bytes_to_field::<ark_bls12_381::Fr, 4>(&[0xff; 32]));
    println!("bytes_to_field([0xff; 32]) panics: {}", r.is_err());
}
