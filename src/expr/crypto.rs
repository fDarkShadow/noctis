//! Crypto / encoding builtin functions for the feed engine.
//!
//! Registered into the Rhai engine alongside the string builtins so feeds can
//! compute digests, HMACs and base64 inside `script` steps and `condition:`
//! expressions (e.g. verify a signed token, derive an expected hash, decode a
//! base64 blob from a response). All take/return strings; digests return lowercase
//! hex. Backed by the RustCrypto crates.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use rhai::Engine;
use sha2::{Digest, Sha256};

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn digest_hex<D: Digest>(data: &str) -> String {
    let mut h = D::new();
    h.update(data.as_bytes());
    to_hex(&h.finalize())
}

fn hmac_sha256_hex(key: &str, msg: &str) -> String {
    // new_from_slice accepts any key length for HMAC, so this cannot fail here.
    match Hmac::<Sha256>::new_from_slice(key.as_bytes()) {
        Ok(mut mac) => {
            mac.update(msg.as_bytes());
            to_hex(&mac.finalize().into_bytes())
        }
        Err(_) => String::new(),
    }
}

/// HMAC-SHA1 over RAW bytes: key and message are hex strings (whitespace and
/// `:` ignored), the MAC is returned as lowercase hex. Binary protocols (IPMI
/// RAKP, SNMPv3 …) key and sign byte strings that are not valid UTF-8, which the
/// text-in `hmac_sha256` cannot carry. Malformed hex yields "".
fn hmac_sha1_hex(key_hex: &str, msg_hex: &str) -> String {
    let (Some(key), Some(msg)) = (decode_hex_strict(key_hex), decode_hex_strict(msg_hex)) else {
        return String::new();
    };
    match Hmac::<sha1::Sha1>::new_from_slice(&key) {
        Ok(mut mac) => {
            mac.update(&msg);
            to_hex(&mac.finalize().into_bytes())
        }
        Err(_) => String::new(),
    }
}

/// MD5 / SHA-1 over RAW bytes given as hex; digest as lowercase hex. The text-in
/// `md5` / `sha1` hash the UTF-8 of their argument, which cannot carry binary
/// key material (RDP Standard Security key derivation hashes random bytes).
/// Malformed hex yields "".
fn raw_digest_hex<D: Digest>(data_hex: &str) -> String {
    match decode_hex_strict(data_hex) {
        Some(bytes) => {
            let mut h = D::new();
            h.update(&bytes);
            to_hex(&h.finalize())
        }
        None => String::new(),
    }
}

/// `rc4_hex(key_hex, data_hex, skip)` — RC4 over raw bytes: the keystream of
/// `key` with its first `skip` bytes discarded, XORed with `data`, as hex. RC4
/// is a stream cipher whose state runs across packets, so a feed that encrypts
/// several packets with one key passes the number of bytes it already
/// encrypted as `skip` (RDP Standard Security, MS-RDPBCGR 5.3.6). Malformed
/// hex, an empty key, a key over 256 bytes or a `skip` outside 0..=16 MiB
/// yields "".
fn rc4_hex(key_hex: &str, data_hex: &str, skip: i64) -> String {
    let (Some(key), Some(data)) = (decode_hex_strict(key_hex), decode_hex_strict(data_hex)) else {
        return String::new();
    };
    // `skip` runs natively, outside Rhai's operation budget: cap it (16 MiB).
    if key.is_empty() || key.len() > 256 || !(0..=16 << 20).contains(&skip) {
        return String::new();
    }
    let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j: u8 = 0;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    let mut next = || {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        s[s[i as usize].wrapping_add(s[j as usize]) as usize]
    };
    for _ in 0..skip {
        next();
    }
    let out: Vec<u8> = data.iter().map(|b| b ^ next()).collect();
    to_hex(&out)
}

/// `rsa_public_le_hex(msg_hex, exp_hex, mod_hex)` — raw (unpadded) RSA public
/// operation msg^exp mod n, every operand and the result as LITTLE-endian hex,
/// the result zero-padded to the modulus length. That is the byte order and
/// padding of the RDP Standard Security client random (MS-RDPBCGR 5.3.4.1):
/// the server's proprietary certificate carries a little-endian modulus and
/// exponent. A zero or malformed modulus, or one over 8192 bits (exponent over
/// 64 bytes), yields "".
fn rsa_public_le_hex(msg_hex: &str, exp_hex: &str, mod_hex: &str) -> String {
    use openssl::bn::{BigNum, BigNumContext};
    let (Some(mut m), Some(mut e), Some(mut n)) = (
        decode_hex_strict(msg_hex),
        decode_hex_strict(exp_hex),
        decode_hex_strict(mod_hex),
    ) else {
        return String::new();
    };
    // Bounded so a hostile server's certificate cannot stall the scan in modexp.
    if n.len() > 1024 || e.len() > 64 || m.len() > 1024 {
        return String::new();
    }
    let width = n.len();
    m.reverse();
    e.reverse();
    n.reverse();
    let run = || -> Result<Vec<u8>, openssl::error::ErrorStack> {
        let (m, e, n) = (
            BigNum::from_slice(&m)?,
            BigNum::from_slice(&e)?,
            BigNum::from_slice(&n)?,
        );
        let mut r = BigNum::new()?;
        let mut ctx = BigNumContext::new()?;
        r.mod_exp(&m, &e, &n, &mut ctx)?;
        Ok(r.to_vec())
    };
    if n.iter().all(|b| *b == 0) {
        return String::new();
    }
    match run() {
        Ok(mut be) => {
            be.reverse();
            be.resize(width, 0);
            to_hex(&be)
        }
        Err(_) => String::new(),
    }
}

/// `aes128_cbc_encrypt_hex(key_hex, iv_hex, data_hex)` — AES-128-CBC over raw
/// bytes with NO padding added: `data` must be a multiple of 16 bytes, so a TLS
/// record builder pads (MAC-then-pad) itself. Returns the ciphertext as hex;
/// a key/IV that is not 16 bytes, a data length that is not a non-empty multiple
/// of 16 (or over 64 KiB) or malformed hex yields "".
fn aes128_cbc_encrypt_hex(key_hex: &str, iv_hex: &str, data_hex: &str) -> String {
    use openssl::symm::{Cipher, Crypter, Mode};
    let (Some(key), Some(iv), Some(data)) = (
        decode_hex_strict(key_hex),
        decode_hex_strict(iv_hex),
        decode_hex_strict(data_hex),
    ) else {
        return String::new();
    };
    if key.len() != 16
        || iv.len() != 16
        || data.is_empty()
        || data.len() % 16 != 0
        || data.len() > 65536
    {
        return String::new();
    }
    let run = || -> Result<Vec<u8>, openssl::error::ErrorStack> {
        let cipher = Cipher::aes_128_cbc();
        let mut c = Crypter::new(cipher, Mode::Encrypt, &key, Some(&iv))?;
        c.pad(false);
        let mut out = vec![0u8; data.len() + cipher.block_size()];
        let mut n = c.update(&data, &mut out)?;
        n += c.finalize(&mut out[n..])?;
        out.truncate(n);
        Ok(out)
    };
    run().map(|o| to_hex(&o)).unwrap_or_default()
}

/// `aes256_cbc_decrypt_hex(key_hex, iv_hex, data_hex)` — AES-256-CBC decryption
/// over raw bytes with NO padding removed (the feed cuts to the length its
/// protocol announces). For devices whose protocol uses a fixed, published key.
/// A key that is not 32 bytes, an IV that is not 16, a data length that is not a
/// non-empty multiple of 16 (or over 64 KiB) or malformed hex yields "".
fn aes256_cbc_decrypt_hex(key_hex: &str, iv_hex: &str, data_hex: &str) -> String {
    use openssl::symm::{Cipher, Crypter, Mode};
    let (Some(key), Some(iv), Some(data)) = (
        decode_hex_strict(key_hex),
        decode_hex_strict(iv_hex),
        decode_hex_strict(data_hex),
    ) else {
        return String::new();
    };
    if key.len() != 32
        || iv.len() != 16
        || data.is_empty()
        || data.len() % 16 != 0
        || data.len() > 65536
    {
        return String::new();
    }
    let run = || -> Result<Vec<u8>, openssl::error::ErrorStack> {
        let cipher = Cipher::aes_256_cbc();
        let mut c = Crypter::new(cipher, Mode::Decrypt, &key, Some(&iv))?;
        c.pad(false);
        let mut out = vec![0u8; data.len() + cipher.block_size()];
        let mut n = c.update(&data, &mut out)?;
        n += c.finalize(&mut out[n..])?;
        out.truncate(n);
        Ok(out)
    };
    run().map(|o| to_hex(&o)).unwrap_or_default()
}

/// `des_ecb_encrypt_hex(key_hex, data_hex)` — single DES, ECB, NO padding, over
/// raw bytes given as hex; ciphertext as hex. The key is exactly 8 bytes and is
/// used as given: the VNC "VNC Authentication" (RFB security type 2) challenge
/// response reverses the bits of each password byte first (pad/truncate the
/// password to 8 bytes) — do that in the feed. `data` must be a non-empty
/// multiple of 8 bytes (RFB: the 16-byte challenge) and at most 64 KiB; a wrong
/// key length, data length or malformed hex yields "".
///
/// NOTE: DES is intentionally used here only for legacy VNC/RFB interoperability.
/// Do not reuse this helper for general-purpose encryption.
#[allow(clippy::disallowed_methods)]
fn des_ecb_encrypt_hex(key_hex: &str, data_hex: &str) -> String {
    use des::cipher::{Block, BlockCipherEncrypt, KeyInit};
    let (Some(key), Some(data)) = (decode_hex_strict(key_hex), decode_hex_strict(data_hex)) else {
        return String::new();
    };
    if key.len() != 8 || data.is_empty() || data.len() % 8 != 0 || data.len() > 65536 {
        return String::new();
    }
    let Ok(cipher) = des::Des::new_from_slice(&key) else {
        return String::new();
    };
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(8) {
        let mut block = Block::<des::Des>::try_from(chunk).expect("8-byte chunk");
        cipher.encrypt_block(&mut block);
        out.extend_from_slice(&block);
    }
    to_hex(&out)
}

/// `rsa_pkcs1_encrypt_hex(msg_hex, exp_hex, mod_hex)` — RSA public-key
/// ENCRYPTION with PKCS#1 v1.5 (type 2, random non-zero padding), every operand
/// and the result big-endian hex, the result as long as the modulus. This is the
/// TLS `ClientKeyExchange` of a static-RSA cipher suite (the 48-byte premaster
/// secret encrypted under the server certificate's key). A message too long for
/// the modulus, a modulus over 8192 bits or malformed hex yields "".
fn rsa_pkcs1_encrypt_hex(msg_hex: &str, exp_hex: &str, mod_hex: &str) -> String {
    use openssl::bn::BigNum;
    use openssl::rsa::{Padding, Rsa};
    let (Some(m), Some(e), Some(n)) = (
        decode_hex_strict(msg_hex),
        decode_hex_strict(exp_hex),
        decode_hex_strict(mod_hex),
    ) else {
        return String::new();
    };
    if n.is_empty() || n.len() > 1024 || e.is_empty() || e.len() > 64 {
        return String::new();
    }
    let run = || -> Result<Vec<u8>, openssl::error::ErrorStack> {
        let rsa = Rsa::from_public_components(BigNum::from_slice(&n)?, BigNum::from_slice(&e)?)?;
        let mut out = vec![0u8; rsa.size() as usize];
        let len = rsa.public_encrypt(&m, &mut out, Padding::PKCS1)?;
        out.truncate(len);
        Ok(out)
    };
    run().map(|o| to_hex(&o)).unwrap_or_default()
}

/// `tls12_prf_hex(secret_hex, label, seed_hex, len)` — the TLS 1.2 PRF
/// (RFC 5246 §5, P_SHA256) producing `len` bytes as hex: `label` is the ASCII
/// label ("master secret", "key expansion", "client finished"), `seed_hex` the
/// concatenated seed bytes. Malformed hex or a `len` outside 1..=1024 yields "".
fn tls12_prf_hex(secret_hex: &str, label: &str, seed_hex: &str, len: i64) -> String {
    let (Some(secret), Some(seed)) = (decode_hex_strict(secret_hex), decode_hex_strict(seed_hex))
    else {
        return String::new();
    };
    if !(1..=1024).contains(&len) {
        return String::new();
    }
    let mut label_seed = label.as_bytes().to_vec();
    label_seed.extend_from_slice(&seed);
    let mac = |data: &[u8]| -> Vec<u8> {
        // HMAC accepts a key of any length.
        let mut m = Hmac::<Sha256>::new_from_slice(&secret).expect("hmac key");
        m.update(data);
        m.finalize().into_bytes().to_vec()
    };
    let mut out = Vec::new();
    let mut a = mac(&label_seed);
    while out.len() < len as usize {
        let mut block = a.clone();
        block.extend_from_slice(&label_seed);
        out.extend_from_slice(&mac(&block));
        a = mac(&a);
    }
    out.truncate(len as usize);
    to_hex(&out)
}

/// SCRAM-SHA-256 client proof (RFC 5802 / 7677), base64 — the `p=` attribute of
/// the client-final message. `server_first` supplies the salt and iteration
/// count; PostgreSQL's default password authentication needs binary PBKDF2 and
/// HMAC that the text builtins cannot express. A malformed or excessive
/// (> 100,000 iterations) server message yields "".
fn scram_sha256_proof(
    password: &str,
    client_first_bare: &str,
    server_first: &str,
    client_final_without_proof: &str,
) -> String {
    let attr = |key: &str| server_first.split(',').find_map(|a| a.strip_prefix(key));
    let salt = attr("s=").and_then(|s| STANDARD.decode(s).ok());
    let iterations = attr("i=").and_then(|i| i.parse::<u32>().ok());
    let (Some(mut salt), Some(iterations @ 1..=100_000)) = (salt, iterations) else {
        return String::new();
    };
    let mac = |key: &[u8], msg: &[u8]| -> Vec<u8> {
        let mut m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
        m.update(msg);
        m.finalize().into_bytes().to_vec()
    };
    salt.extend_from_slice(&1u32.to_be_bytes());
    let mut u = mac(password.as_bytes(), &salt);
    let mut salted = u.clone();
    for _ in 1..iterations {
        u = mac(password.as_bytes(), &u);
        salted.iter_mut().zip(&u).for_each(|(a, b)| *a ^= b);
    }
    let client_key = mac(&salted, b"Client Key");
    let stored_key = Sha256::digest(&client_key);
    let auth_message = format!("{client_first_bare},{server_first},{client_final_without_proof}");
    let signature = mac(&stored_key, auth_message.as_bytes());
    let proof: Vec<u8> = client_key
        .iter()
        .zip(&signature)
        .map(|(a, b)| a ^ b)
        .collect();
    STANDARD.encode(proof)
}

/// Register the crypto/encoding builtins onto `engine`.
pub fn register(engine: &mut Engine) {
    engine.register_fn("md5", |s: &str| digest_hex::<md5::Md5>(s));
    engine.register_fn("sha1", |s: &str| digest_hex::<sha1::Sha1>(s));
    engine.register_fn("sha256", |s: &str| digest_hex::<Sha256>(s));
    engine.register_fn("sha512", |s: &str| digest_hex::<sha2::Sha512>(s));
    engine.register_fn("hmac_sha256", hmac_sha256_hex);
    engine.register_fn("hmac_sha1_hex", hmac_sha1_hex);
    engine.register_fn("md5_hex", raw_digest_hex::<md5::Md5>);
    engine.register_fn("sha1_hex", raw_digest_hex::<sha1::Sha1>);
    engine.register_fn("rc4_hex", rc4_hex);
    engine.register_fn("rsa_public_le_hex", rsa_public_le_hex);
    engine.register_fn("aes128_cbc_encrypt_hex", aes128_cbc_encrypt_hex);
    engine.register_fn("aes256_cbc_decrypt_hex", aes256_cbc_decrypt_hex);
    engine.register_fn("des_ecb_encrypt_hex", des_ecb_encrypt_hex);
    engine.register_fn("rsa_pkcs1_encrypt_hex", rsa_pkcs1_encrypt_hex);
    engine.register_fn("tls12_prf_hex", tls12_prf_hex);
    engine.register_fn("scram_sha256_proof", scram_sha256_proof);

    engine.register_fn("base64_encode", |s: &str| STANDARD.encode(s.as_bytes()));
    // Lossy: invalid base64 or non-UTF8 output yields "" (feeds test the result).
    engine.register_fn("base64_decode", |s: &str| {
        STANDARD
            .decode(s.as_bytes())
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    });
    // base64_encode_hex(hex) → base64 of the RAW bytes a hex string decodes to.
    // Bridges the pack/`p*`/`hexstr` builtins (which all work in hex) to base64,
    // so a feed can assemble a binary blob as hex and emit it base64-encoded in a
    // text field (e.g. a serialized-object payload carried inside a SOAP body).
    // Whitespace and `:` separators are ignored; malformed hex yields "".
    engine.register_fn("base64_encode_hex", |h: &str| match decode_hex_strict(h) {
        Some(bytes) => STANDARD.encode(&bytes),
        None => String::new(),
    });
}

/// Decode a hex string (whitespace/`:` ignored) into bytes; `None` on bad input.
fn decode_hex_strict(s: &str) -> Option<Vec<u8>> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    // Non-ASCII input would split a char in the byte slicing below (panic).
    if !cleaned.len().is_multiple_of(2) || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match u8::from_str_radix(&cleaned[i..i + 2], 16) {
            Ok(b) => out.push(b),
            Err(_) => return None,
        }
        i += 2;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rhai::Engine;

    fn eng() -> Engine {
        let mut e = Engine::new();
        register(&mut e);
        e
    }

    fn eval_str(code: &str) -> String {
        eng().eval::<String>(code).expect("eval ok")
    }

    #[test]
    fn digests_match_known_vectors() {
        assert_eq!(eval_str(r#"md5("")"#), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            eval_str(r#"sha1("abc")"#),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            eval_str(r#"sha256("abc")"#),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            eval_str(r#"sha512("abc")"#),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn scram_sha256_proof_rfc7677_vector() {
        // through the engine, as a feed calls it
        let proof = eval_str(
            r#"scram_sha256_proof("pencil", "n=user,r=rOprNGfwEbeRWgbNEkqO",
                "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
                "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0")"#,
        );
        assert_eq!(proof, "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=");
        // malformed salt, excessive iteration count
        for server in ["r=a,s=???,i=1", "r=a,s=AAAA,i=99999999"] {
            let code = format!(r#"scram_sha256_proof("x", "a", "{server}", "b")"#);
            assert_eq!(eval_str(&code), "");
        }
    }

    #[test]
    fn hmac_sha256_known_vector() {
        // RFC 4231-style: key "key", data "The quick brown fox jumps over the lazy dog"
        assert_eq!(
            eval_str(r#"hmac_sha256("key", "The quick brown fox jumps over the lazy dog")"#),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }

    #[test]
    fn hmac_sha1_hex_known_vectors() {
        // RFC 2202 test case 1: key = 0x0b * 20, data = "Hi There".
        assert_eq!(
            eval_str(
                r#"hmac_sha1_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "4869205468657265")"#
            ),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        // RFC 2202 test case 2: key "Jefe", data "what do ya want for nothing?".
        assert_eq!(
            eval_str(
                r#"hmac_sha1_hex("4a656665", "7768617420646f2079612077616e7420666f72206e6f7468696e673f")"#
            ),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        // Empty key (blank password) is valid HMAC input.
        assert_eq!(
            eval_str(r#"hmac_sha1_hex("", "")"#),
            "fbdb1d1b18aa6c08324b7d64b71fb76370690e1d"
        );
        // Non-UTF-8 bytes are fine; malformed hex yields "".
        assert_eq!(strlen_of(r#"hmac_sha1_hex("ff00", "80ff")"#), 40);
        assert_eq!(eval_str(r#"hmac_sha1_hex("zz", "00")"#), "");
        assert_eq!(eval_str(r#"hmac_sha1_hex("00", "0")"#), "");
        // Non-ASCII input is malformed, not a panic.
        assert_eq!(eval_str(r#"hmac_sha1_hex("a\u00e90", "00")"#), "");
    }

    #[test]
    fn raw_digests_hash_bytes_not_text() {
        // "abc" as hex → the usual vectors.
        assert_eq!(
            eval_str(r#"md5_hex("616263")"#),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            eval_str(r#"sha1_hex("616263")"#),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        // Non-UTF-8 bytes hash as bytes.
        assert_eq!(
            eval_str(r#"md5_hex("ff")"#),
            "00594fd4f42ba43fc1ca0427a0576295"
        );
        assert_eq!(
            eval_str(r#"md5_hex("")"#),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(eval_str(r#"sha1_hex("0")"#), "");
    }

    #[test]
    fn des_ecb_known_vectors_and_bounds() {
        // Classic DES known answer: key 133457799BBCDFF1, plaintext 0123456789ABCDEF.
        assert_eq!(
            eval_str(r#"des_ecb_encrypt_hex("133457799bbcdff1", "0123456789abcdef")"#),
            "85e813540f0ab405"
        );
        // Two blocks encrypt independently (ECB).
        assert_eq!(
            eval_str(
                r#"des_ecb_encrypt_hex("133457799bbcdff1", "0123456789abcdef0123456789abcdef")"#
            ),
            "85e813540f0ab40585e813540f0ab405"
        );
        assert_eq!(
            eval_str(r#"des_ecb_encrypt_hex("1334", "0123456789abcdef")"#),
            ""
        );
        assert_eq!(
            eval_str(r#"des_ecb_encrypt_hex("133457799bbcdff1", "0123")"#),
            ""
        );
        assert_eq!(
            eval_str(r#"des_ecb_encrypt_hex("133457799bbcdff1", "")"#),
            ""
        );
        assert_eq!(
            eval_str(r#"des_ecb_encrypt_hex("133457799bbcdff1", "zz")"#),
            ""
        );
    }

    #[test]
    fn aes128_cbc_known_vector_and_bounds() {
        // NIST SP 800-38A F.2.1, first block.
        let k = "2b7e151628aed2a6abf7158809cf4f3c";
        let iv = "000102030405060708090a0b0c0d0e0f";
        assert_eq!(
            eval_str(&format!(
                r#"aes128_cbc_encrypt_hex("{k}", "{iv}", "6bc1bee22e409f96e93d7e117393172a")"#
            )),
            "7649abac8119b246cee98e9b12e9197d"
        );
        // Second block chains on the first ciphertext (F.2.1 block 2).
        assert_eq!(
            eval_str(&format!(
                r#"aes128_cbc_encrypt_hex("{k}", "{iv}", "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")"#
            )),
            "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
        );
        assert_eq!(
            eval_str(&format!(r#"aes128_cbc_encrypt_hex("{k}", "{iv}", "6bc1")"#)),
            ""
        );
        assert_eq!(
            eval_str(&format!(
                r#"aes128_cbc_encrypt_hex("2b7e", "{iv}", "{iv}")"#
            )),
            ""
        );
        assert_eq!(
            eval_str(&format!(r#"aes128_cbc_encrypt_hex("{k}", "{iv}", "zz")"#)),
            ""
        );
    }

    #[test]
    fn aes256_cbc_decrypt_known_vector_and_bounds() {
        // NIST SP 800-38A F.2.6, first two blocks.
        let k = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
        let iv = "000102030405060708090a0b0c0d0e0f";
        assert_eq!(
            eval_str(&format!(
                r#"aes256_cbc_decrypt_hex("{k}", "{iv}", "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d")"#
            )),
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
        );
        for bad in [
            format!(r#"aes256_cbc_decrypt_hex("{k}", "{iv}", "6bc1")"#),
            format!(r#"aes256_cbc_decrypt_hex("2b7e", "{iv}", "{iv}")"#),
            format!(r#"aes256_cbc_decrypt_hex("{k}", "{iv}", "zz")"#),
        ] {
            assert_eq!(eval_str(&bad), "");
        }
    }

    #[test]
    fn tls12_prf_known_vector() {
        // Widely used TLS 1.2 PRF (SHA-256) test vector.
        assert_eq!(
            eval_str(
                r#"tls12_prf_hex("9bbe436ba940f017b17652849a71db35", "test label", "a0ba9f936cda311827a6f796ffd5198c", 100)"#
            ),
            "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66"
        );
        assert_eq!(eval_str(r#"tls12_prf_hex("00", "x", "00", 0)"#), "");
        assert_eq!(eval_str(r#"tls12_prf_hex("zz", "x", "00", 8)"#), "");
    }

    #[test]
    fn rsa_pkcs1_encrypt_roundtrip() {
        use openssl::rsa::{Padding, Rsa};
        let key = Rsa::generate(1024).unwrap();
        let n = to_hex(&key.n().to_vec());
        let e = to_hex(&key.e().to_vec());
        let msg = "0303aabbccddeeff";
        let ct = eval_str(&format!(r#"rsa_pkcs1_encrypt_hex("{msg}", "{e}", "{n}")"#));
        assert_eq!(ct.len(), 256, "ciphertext is modulus-sized");
        let ct_bytes = decode_hex_strict(&ct).unwrap();
        let mut out = vec![0u8; key.size() as usize];
        let len = key
            .private_decrypt(&ct_bytes, &mut out, Padding::PKCS1)
            .unwrap();
        assert_eq!(to_hex(&out[..len]), msg);
        // Random padding: two encryptions differ.
        let ct2 = eval_str(&format!(r#"rsa_pkcs1_encrypt_hex("{msg}", "{e}", "{n}")"#));
        assert_ne!(ct, ct2);
        // Too long for the modulus, and malformed hex.
        let long = "00".repeat(200);
        assert_eq!(
            eval_str(&format!(r#"rsa_pkcs1_encrypt_hex("{long}", "{e}", "{n}")"#)),
            ""
        );
        assert_eq!(
            eval_str(&format!(r#"rsa_pkcs1_encrypt_hex("zz", "{e}", "{n}")"#)),
            ""
        );
    }

    #[test]
    fn rc4_known_vectors_and_skip() {
        // Wikipedia vectors: Key/"Plaintext", Wiki/"pedia", Secret/"Attack at dawn".
        assert_eq!(
            eval_str(r#"rc4_hex("4b6579", "506c61696e74657874", 0)"#),
            "bbf316e8d940af0ad3"
        );
        assert_eq!(
            eval_str(r#"rc4_hex("57696b69", "7065646961", 0)"#),
            "1021bf0420"
        );
        assert_eq!(
            eval_str(r#"rc4_hex("536563726574", "41747461636b206174206461776e", 0)"#),
            "45a01f645fc35b383552544b9bf5"
        );
        // Encrypting in two parts with skip == one pass.
        assert_eq!(eval_str(r#"rc4_hex("4b6579", "506c61", 0)"#), "bbf316");
        assert_eq!(
            eval_str(r#"rc4_hex("4b6579", "696e74657874", 3)"#),
            "e8d940af0ad3"
        );
        assert_eq!(eval_str(r#"rc4_hex("", "00", 0)"#), "");
        assert_eq!(eval_str(r#"rc4_hex("4b", "zz", 0)"#), "");
        assert_eq!(eval_str(r#"rc4_hex("4b", "00", -1)"#), "");
        assert_eq!(eval_str(r#"rc4_hex("4b", "00", 16777217)"#), "");
    }

    #[test]
    fn rsa_public_le_known_vector() {
        // n = 3233 (61*53), e = 17, m = 65 → 2790 (textbook RSA). LE hex: n = a10c,
        // e = 11, m = 41, c = 0x0ae6 → e60a.
        assert_eq!(eval_str(r#"rsa_public_le_hex("41", "11", "a10c")"#), "e60a");
        // Result padded to the modulus width: 2^17 mod 3233 = 1752 = 0x06d8.
        assert_eq!(
            eval_str(r#"rsa_public_le_hex("02", "11", "a10c0000")"#),
            "d8060000"
        );
        assert_eq!(eval_str(r#"rsa_public_le_hex("02", "11", "0000")"#), "");
        assert_eq!(eval_str(r#"rsa_public_le_hex("02", "1", "a10c")"#), "");
        // Oversized modulus is refused (8193 bits).
        let big = format!(r#"rsa_public_le_hex("02", "11", "{}")"#, "f".repeat(2050));
        assert_eq!(eval_str(&big), "");
    }

    fn strlen_of(code: &str) -> usize {
        eval_str(code).len()
    }

    #[test]
    fn base64_roundtrip() {
        assert_eq!(eval_str(r#"base64_encode("hello")"#), "aGVsbG8=");
        assert_eq!(eval_str(r#"base64_decode("aGVsbG8=")"#), "hello");
        assert_eq!(eval_str(r#"base64_decode("!!not base64!!")"#), ""); // invalid → ""
    }

    #[test]
    fn base64_encode_hex_known_vectors() {
        // "hello" == 68656c6c6f → aGVsbG8=
        assert_eq!(eval_str(r#"base64_encode_hex("68656c6c6f")"#), "aGVsbG8=");
        // Raw binary that is NOT valid UTF-8 (Java serialization magic ac ed 00 05)
        // still encodes correctly — this is the whole point of the builtin.
        assert_eq!(eval_str(r#"base64_encode_hex("aced0005")"#), "rO0ABQ==");
        // separators ignored
        assert_eq!(eval_str(r#"base64_encode_hex("ac:ed 00 05")"#), "rO0ABQ==");
        // odd length / bad hex → ""
        assert_eq!(eval_str(r#"base64_encode_hex("abc")"#), "");
        assert_eq!(eval_str(r#"base64_encode_hex("zz")"#), "");
    }
}
