//! A certificate's signed assertion: what MSAL's `JwtAssertionCreator`
//! signs with PyJWT, byte for byte.
//!
//! The header holds `alg` (`RS256`), `typ` (`JWT`), the public certificates
//! as `x5c` when given, and the certificate's SHA-1 thumbprint as `x5t`
//! (base64url, padded), its members sorted as PyJWT sorts them; the claims
//! are `aud` (the token endpoint), `iss` and `sub` (the application),
//! `exp` (ten minutes on), `iat` and `jti`, in that order, the times as
//! Python's floats. Both are written as PyJWT writes them: no space between
//! members, each character past ASCII escaped.

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use rustls_pki_types::PrivateKeyDer;
use rustls_pki_types::pem::PemObject;

use super::EntraError;
use crate::python_json::quoted;

/// How long an assertion is valid, in seconds: MSAL's `expires_in`.
const LIFETIME: f64 = 600.0;

/// What a certificate signs with.
pub(super) struct Signer {
    key: RsaKeyPair,
    /// The certificate's SHA-1 thumbprint, as `x5t` writes it.
    x5t: String,
    /// The public certificates, as `x5c` writes them, when given.
    x5c: Option<Vec<String>>,
}

impl Signer {
    /// The signer of a certificate whose SHA-1 `thumbprint` is hexadecimal,
    /// whose RSA `private_key` is PEM (PKCS#8 or PKCS#1), and whose
    /// `public` certificates, when given, are PEM.
    ///
    /// # Errors
    ///
    /// [`EntraError::Configuration`] for a thumbprint that is no
    /// hexadecimal, a key that is no RSA key ring takes, or public
    /// certificates that hold a private key.
    pub(super) fn of(
        thumbprint: &str,
        private_key: &str,
        public: Option<&str>,
    ) -> Result<Self, EntraError> {
        let digest = hexadecimal(thumbprint).ok_or(EntraError::Configuration)?;
        let der = PrivateKeyDer::from_pem_slice(private_key.as_bytes())
            .map_err(|_| EntraError::Configuration)?;
        let key = match &der {
            PrivateKeyDer::Pkcs8(der) => RsaKeyPair::from_pkcs8(der.secret_pkcs8_der()),
            PrivateKeyDer::Pkcs1(der) => RsaKeyPair::from_der(der.secret_pkcs1_der()),
            _ => return Err(EntraError::Configuration),
        };
        Ok(Self {
            key: key.map_err(|_| EntraError::Configuration)?,
            x5t: URL_SAFE.encode(digest),
            x5c: public.map(certificates).transpose()?,
        })
    }

    /// The assertion asking `audience` for a token of `client_id`, signed at
    /// `now` (seconds since 1970) with `id` as its `jti`.
    ///
    /// # Errors
    ///
    /// [`EntraError::Configuration`] when the key cannot sign.
    pub(super) fn assertion(
        &self,
        audience: &str,
        client_id: &str,
        now: f64,
        id: &str,
    ) -> Result<String, EntraError> {
        let mut header = String::from(r#"{"alg":"RS256","typ":"JWT""#);
        if let Some(x5c) = &self.x5c {
            header.push_str(r#","x5c":["#);
            for (at, certificate) in x5c.iter().enumerate() {
                if at > 0 {
                    header.push(',');
                }
                quoted(&mut header, certificate);
            }
            header.push(']');
        }
        header.push_str(r#","x5t":"#);
        quoted(&mut header, &self.x5t);
        header.push('}');
        let mut claims = String::from("{");
        for (name, value) in [("aud", audience), ("iss", client_id), ("sub", client_id)] {
            quoted(&mut claims, name);
            claims.push(':');
            quoted(&mut claims, value);
            claims.push(',');
        }
        claims.push_str(&format!(
            r#""exp":{},"iat":{},"jti":"#,
            float(now + LIFETIME),
            float(now)
        ));
        quoted(&mut claims, id);
        claims.push('}');
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let mut signature = vec![0; self.key.public().modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signed.as_bytes(),
                &mut signature,
            )
            .map_err(|_| EntraError::Configuration)?;
        Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

impl std::fmt::Debug for Signer {
    /// The thumbprint, never the key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("x5t", &self.x5t)
            .finish_non_exhaustive()
    }
}

/// The bytes `text` writes in hexadecimal, as Python's `binascii.a2b_hex`
/// reads them.
fn hexadecimal(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let digit = |byte: u8| char::from(byte).to_digit(16);
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::try_from(digit(pair[0])? * 16 + digit(pair[1])?).ok())
        .collect()
}

/// The certificates `public` holds, as MSAL's `extract_certs` reads them:
/// the text between each `-----BEGIN CERTIFICATE-----` and
/// `-----END CERTIFICATE-----`, its letters in any case, stripped; else the
/// whole text stripped, unless it holds a private key.
fn certificates(public: &str) -> Result<Vec<String>, EntraError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let folded = public.to_ascii_uppercase();
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(begin) = folded[from..].find(BEGIN) {
        let start = from + begin + BEGIN.len();
        let body_end = folded[start..].find('-').map(|at| start + at);
        match body_end {
            Some(at) if folded[at..].starts_with(END) && at > start => {
                found.push(public[start..at].trim().to_owned());
                from = at + END.len();
            }
            Some(at) => from = at,
            None => break,
        }
    }
    if !found.is_empty() {
        return Ok(found);
    }
    if public.contains("PRIVATE KEY") {
        return Err(EntraError::Configuration);
    }
    Ok(vec![public.trim().to_owned()])
}

/// `value` as Python's `repr` of a float writes a time in seconds since
/// 1970: its shortest digits, `.0` when it is whole.
fn float(value: f64) -> String {
    format!("{value:?}")
}

/// The standard base64 of `bytes`, which a test reads a certificate with.
#[cfg(test)]
pub(super) fn standard(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "failed fixtures fail the test")]
mod tests {
    use super::*;

    // Python: msal.application.extract_certs(text), for each text.
    #[test]
    fn certificates_are_read_as_msal_reads_them() {
        let two = "-----BEGIN CERTIFICATE-----\nAAA\nBBB\n-----END CERTIFICATE-----\n\
                   -----begin certificate----- CCC -----end certificate-----";
        assert_eq!(certificates(two).unwrap(), ["AAA\nBBB", "CCC"]);
        assert_eq!(certificates("  MIIB  \n").unwrap(), ["MIIB"]);
        assert_eq!(
            certificates("-----BEGIN PRIVATE KEY-----"),
            Err(EntraError::Configuration)
        );
    }

    #[test]
    fn a_thumbprint_is_read_as_binascii_reads_it() {
        assert_eq!(hexadecimal("0aFf"), Some(vec![10, 255]));
        assert_eq!(hexadecimal("abc"), None);
        assert_eq!(hexadecimal("zz"), None);
    }

    #[test]
    fn a_time_is_written_as_python_writes_a_float() {
        assert_eq!(float(1_767_225_600.0), "1767225600.0");
        assert_eq!(float(1_767_225_600.123_456), "1767225600.123456");
    }
}
