//! RFC 6238 time-based one-time passwords: SHA-1, six digits, 30 seconds,
//! which is what every authenticator app supports.
use aws_lc_rs::hmac;
use rand::RngCore;

const STEP_SECS: u64 = 30;
const DIGITS: u32 = 1_000_000;
/// 160 bits, the length RFC 4226 recommends.
const SECRET_LEN: usize = 20;

pub fn new_secret() -> Vec<u8> {
    let mut secret = vec![0u8; SECRET_LEN];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    secret
}

fn code_at(secret: &[u8], step: u64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let tag = tag.as_ref();
    // Dynamic truncation, RFC 4226 section 5.3.
    let at = usize::from(tag[tag.len() - 1] & 0x0f);
    let word = u32::from_be_bytes([tag[at] & 0x7f, tag[at + 1], tag[at + 2], tag[at + 3]]);
    word % DIGITS
}

/// The step `code` is valid for, one step either side of `now`. A step at or
/// before `last_step` was used already, so a watched code cannot be replayed.
pub fn verify(secret: &[u8], code: &str, now: u64, last_step: u64) -> Option<u64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = now / STEP_SECS;
    [current, current.saturating_sub(1), current + 1]
        .into_iter()
        .filter(|step| *step > last_step)
        .find(|step| {
            super::same(
                format!("{:06}", code_at(secret, *step)).as_bytes(),
                code.as_bytes(),
            )
        })
}

/// RFC 4648 base32 without padding, as authenticator apps expect.
pub fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[(buffer >> bits) as usize & 31]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[(buffer << (5 - bits)) as usize & 31]));
    }
    out
}

/// The `otpauth:` URI in the enrolment QR code.
pub fn uri(secret: &[u8], account: &str, issuer: &str) -> String {
    let encode = |text: &str| {
        url::form_urlencoded::byte_serialize(text.as_bytes())
            .collect::<String>()
            .replace('+', "%20")
    };
    format!(
        "otpauth://totp/{issuer}:{account}?secret={}&issuer={issuer}&algorithm=SHA1&digits=6&period=30",
        base32(secret),
        issuer = encode(issuer),
        account = encode(account),
    )
}

/// The code an authenticator app shows at `now`.
pub fn code_now(secret: &[u8], now: u64) -> String {
    format!("{:06}", code_at(secret, now / STEP_SECS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6238_vectors() {
        let secret = b"12345678901234567890";
        for (at, code) in [
            (59, 287_082),
            (1_111_111_109, 81_804),
            (1_111_111_111, 50_471),
            (1_234_567_890, 5_924),
            (2_000_000_000, 279_037),
            (20_000_000_000, 353_130),
        ] {
            assert_eq!(code_at(secret, at / STEP_SECS), code, "{at}");
        }
    }

    #[test]
    fn a_code_works_once_and_only_near_its_time() {
        let secret = new_secret();
        let now = 1_800_000_000;
        let code = code_now(&secret, now);
        let step = verify(&secret, &code, now, 0).unwrap();
        assert_eq!(verify(&secret, &code, now, step), None, "replayed");
        assert!(verify(&secret, &code, now + 30, 0).is_some());
        assert_eq!(verify(&secret, &code, now + 90, 0), None);
        for bad in ["", "12345", "1234567", "abcdef", "１２３４５６"] {
            assert_eq!(verify(&secret, bad, now, 0), None, "{bad}");
        }
    }

    #[test]
    fn base32_matches_rfc_4648() {
        for (text, encoded) in [("f", "MY"), ("fo", "MZXQ"), ("foobar", "MZXW6YTBOI")] {
            assert_eq!(base32(text.as_bytes()), encoded);
        }
        let uri = uri(b"foobar", "a b@x.example", "Currawong");
        assert!(uri.starts_with("otpauth://totp/Currawong:a%20b%40x.example?secret=MZXW6YTBOI&"));
    }
}
