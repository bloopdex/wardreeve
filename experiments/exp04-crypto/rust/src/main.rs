//! EXP-04 (research only): Rust side of the crypto cost comparison.
use argon2::{Algorithm, Argon2, Params, Version};
use aws_lc_rs::{rand::SystemRandom, rsa, signature::*};
use std::{hint::black_box, time::Instant};

fn bench(name: &str, n: usize, mut f: impl FnMut()) {
    f();
    let mut d: Vec<f64> = (0..n).map(|_| { let t = Instant::now(); f(); t.elapsed().as_nanos() as f64 / 1000.0 }).collect();
    d.sort_by(f64::total_cmp);
    println!("{name:<34} p50 {:9.1} us  p95 {:9.1} us", d[n / 2], d[n * 95 / 100]);
}
fn main() {
    for (m, t, p) in [(19, 2, 1), (46, 1, 1), (64, 3, 1)] {
        let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(m * 1024, t, p, Some(32)).unwrap());
        bench(&format!("argon2id m={m}MiB t={t} p={p}"), 30, || {
            let mut o = [0u8; 32];
            a.hash_password_into(b"correct horse battery", &[0; 16], &mut o).unwrap();
            black_box(o);
        });
    }
    let (rng, msg) = (SystemRandom::new(), b"header.payload");
    let rk = RsaKeyPair::generate(rsa::KeySize::Rsa2048).unwrap();
    let mut sig = vec![0; rk.public_modulus_len()];
    bench("RS256 sign (2048)", 1000, || rk.sign(&RSA_PKCS1_SHA256, &rng, msg, &mut sig).unwrap());
    let pk = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, rk.public_key().as_ref().to_vec());
    bench("RS256 verify", 1000, || pk.verify(msg, &sig).unwrap());
    let ek = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let es = ek.sign(&rng, msg).unwrap();
    bench("ES256 sign", 1000, || { black_box(ek.sign(&rng, msg).unwrap()); });
    let ep = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, ek.public_key().as_ref().to_vec());
    bench("ES256 verify", 1000, || ep.verify(msg, es.as_ref()).unwrap());
    let dk = Ed25519KeyPair::generate().unwrap();
    let ds = dk.sign(msg);
    bench("EdDSA sign", 1000, || { black_box(dk.sign(msg)); });
    let dp = UnparsedPublicKey::new(&ED25519, dk.public_key().as_ref().to_vec());
    bench("EdDSA verify", 1000, || dp.verify(msg, ds.as_ref()).unwrap());
}
