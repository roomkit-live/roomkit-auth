//! The identity a server process calls Microsoft APIs as, through Microsoft
//! Entra's client credentials, and the bearer token it is asked with: what
//! MSAL (1.37) gives RoomKit's Python Teams provider, under botbuilder.
//!
//! The application proves itself with a client secret, or with a
//! certificate's signed assertion ([`assertion`]). Its tenant's OpenID
//! configuration names the token endpoint: it is asked at the first token
//! and kept once read. A token is kept while five minutes or more of it are
//! left, as MSAL keeps it; past the time Entra said to refresh it at
//! (`refresh_in`), it is asked again, the kept one given back when Entra
//! refuses or cannot be reached. One token request runs at a time.
//!
//! The requests are MSAL's ([`wire`]), named by the client the caller says
//! it is. They wait up to 120 seconds to connect and for each read, where
//! MSAL waits without bound.

mod assertion;
mod error;
#[cfg(test)]
mod tests;
mod wire;

use std::sync::Arc;
use std::time::Duration;

use reqwest::header::HeaderValue;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;

pub use error::EntraError;

use crate::Secret;
use crate::pace::Pace;
use crate::tls::tls_config;
use assertion::Signer;
use wire::Sender;

/// Where every authority is.
const AUTHORITY_HOST: &str = "https://login.microsoftonline.com";

/// A token with fewer seconds left than this is asked again: MSAL's.
const KEPT_WHILE: f64 = 300.0;

/// How long a token Entra gives without its lifetime lasts, in seconds.
const DEFAULT_LIFETIME: i64 = 600;

/// How long a request waits to connect and for each read.
const TIMEOUT: Duration = Duration::from_secs(120);

/// The type of a client assertion.
const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Who asks: an application of Microsoft Entra, in a tenant, for a scope.
#[derive(Clone, Copy, Debug)]
pub struct EntraApplication<'a> {
    /// The application's (client) id.
    pub client_id: &'a str,
    /// The tenant its tokens are asked of: its id or domain, such as
    /// `botframework.com`.
    pub tenant: &'a str,
    /// The scope the token is asked for, such as
    /// `https://api.botframework.com/.default`.
    pub scope: &'a str,
}

/// A certificate an application proves itself with.
#[derive(Clone, Copy)]
pub struct EntraCertificate<'a> {
    /// Its SHA-1 thumbprint, in hexadecimal.
    pub thumbprint: &'a str,
    /// Its RSA private key, PKCS#8 or PKCS#1, in PEM.
    pub private_key: &'a str,
    /// The public certificate, in PEM, sent in the assertion (`x5c`) so that
    /// Entra may check it by its subject and its issuer.
    pub public_certificate: Option<&'a str>,
}

impl std::fmt::Debug for EntraCertificate<'_> {
    /// The thumbprint, never the key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntraCertificate")
            .field("thumbprint", &self.thumbprint)
            .finish_non_exhaustive()
    }
}

/// A Microsoft Entra identity: an application of a tenant, and the token
/// it calls with. Cloning it shares its token.
#[derive(Clone, Debug)]
pub struct MicrosoftEntra {
    inner: Arc<Inner>,
}

/// The ids an assertion's `jti` is drawn from.
type Ids = Arc<dyn Fn() -> String + Send + Sync>;

struct Inner {
    client_id: String,
    authority: String,
    scope: String,
    credential: Credential,
    agent: HeaderValue,
    sender: Sender,
    ids: Ids,
    held: tokio::sync::Mutex<Held>,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MicrosoftEntra")
            .field("client_id", &self.client_id)
            .field("authority", &self.authority)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// How the application proves itself.
#[derive(Debug)]
enum Credential {
    Secret(Secret),
    Certificate(Box<Signer>),
}

/// What the identity keeps between tokens.
#[derive(Debug, Default)]
struct Held {
    /// The token endpoint the OpenID configuration named, once read.
    token_endpoint: Option<String>,
    granted: Option<Granted>,
}

/// A token, and the whole seconds since 1970 it expires and is refreshed
/// at, as MSAL counts them.
#[derive(Debug)]
struct Granted {
    token: Secret,
    expires_on: i64,
    refresh_on: Option<i64>,
}

impl MicrosoftEntra {
    /// The identity of `application`, proved by its client `secret`; its
    /// requests name `client` in their `User-Agent`. Nothing is asked yet.
    ///
    /// # Errors
    ///
    /// [`EntraError::Configuration`] for a tenant that makes no authority
    /// URL, or a `client` that is no value of a header.
    pub fn client_secret(
        application: EntraApplication<'_>,
        secret: &str,
        client: &str,
    ) -> Result<Self, EntraError> {
        Self::of(
            application,
            Credential::Secret(Secret(secret.to_owned())),
            client,
        )
    }

    /// The identity of `application`, proved by `certificate`; its requests
    /// name `client`. Nothing is asked yet.
    ///
    /// # Errors
    ///
    /// [`EntraError::Configuration`] for a thumbprint that is no
    /// hexadecimal, a private key that is no RSA key of 2048 bits or more,
    /// a public certificate that holds a private key, a tenant that makes
    /// no authority URL, or a `client` that is no value of a header.
    pub fn certificate(
        application: EntraApplication<'_>,
        certificate: EntraCertificate<'_>,
        client: &str,
    ) -> Result<Self, EntraError> {
        let signer = Signer::of(
            certificate.thumbprint,
            certificate.private_key,
            certificate.public_certificate,
        )?;
        Self::of(
            application,
            Credential::Certificate(Box::new(signer)),
            client,
        )
    }

    fn of(
        application: EntraApplication<'_>,
        credential: Credential,
        client: &str,
    ) -> Result<Self, EntraError> {
        let authority = format!("{AUTHORITY_HOST}/{}", application.tenant);
        reqwest::Url::parse(&authority).map_err(|_| EntraError::Configuration)?;
        let agent = HeaderValue::from_str(client).map_err(|_| EntraError::Configuration)?;
        let sender = Sender {
            http: client_named(agent.clone(), false)?,
            origin: None,
            pace: Pace::default(),
        };
        Ok(Self {
            inner: Arc::new(Inner {
                client_id: application.client_id.to_owned(),
                authority,
                scope: application.scope.to_owned(),
                credential,
                agent,
                sender,
                ids: Arc::new(drawn_id),
                held: tokio::sync::Mutex::new(Held::default()),
            }),
        })
    }

    /// The authority the identity asks: `https://login.microsoftonline.com/`
    /// and its tenant.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.inner.authority
    }

    /// A token: the one kept while five minutes or more of it are left and
    /// Entra's time to refresh it has not come, else a new one.
    ///
    /// # Errors
    ///
    /// [`EntraError::Network`] for a request that got no answer;
    /// [`EntraError::NoAuthorityConfiguration`],
    /// [`EntraError::MissingEndpoint`] or [`EntraError::Status`] for an
    /// OpenID configuration that cannot be read; [`EntraError::Status`],
    /// [`EntraError::Refused`] or [`EntraError::Protocol`] for a token
    /// endpoint that gives no token.
    pub async fn access_token(&self) -> Result<Secret, EntraError> {
        let mut held = self.inner.held.lock().await;
        let now = (self.inner.sender.pace.now)();
        let kept = held.granted.as_ref().filter(|kept| fresh(kept, now));
        let aging = kept
            .and_then(|kept| kept.refresh_on)
            .is_some_and(|on| seconds(on) < now);
        let kept = kept.map(|kept| kept.token.clone());
        if let Some(kept) = kept.as_ref().filter(|_| !aging) {
            return Ok(kept.clone());
        }
        match self.granted(&mut held, now).await {
            Ok(granted) => {
                let token = granted.token.clone();
                held.granted = Some(granted);
                Ok(token)
            }
            // MSAL gives back the token it was refreshing when Entra refused
            // or could not be reached.
            Err(EntraError::Refused { .. } | EntraError::Network) if kept.is_some() => {
                kept.ok_or(EntraError::Network)
            }
            Err(error) => Err(error),
        }
    }

    /// A new token, asked at `now`, the token endpoint read first if it is
    /// not kept.
    async fn granted(&self, held: &mut Held, now: f64) -> Result<Granted, EntraError> {
        let endpoint = match &held.token_endpoint {
            Some(endpoint) => endpoint.clone(),
            None => {
                let endpoint = self.token_endpoint().await?;
                held.token_endpoint = Some(endpoint.clone());
                endpoint
            }
        };
        let inner = &self.inner;
        let assertion;
        let mut form = vec![
            ("client_id", inner.client_id.as_str()),
            ("grant_type", "client_credentials"),
        ];
        match &inner.credential {
            Credential::Secret(secret) => {
                form.extend([
                    ("client_info", "1"),
                    ("client_secret", secret.expose_secret()),
                ]);
            }
            Credential::Certificate(signer) => {
                assertion = signer.assertion(&endpoint, &inner.client_id, now, &(inner.ids)())?;
                form.extend([
                    ("client_assertion", assertion.as_str()),
                    ("client_info", "1"),
                    ("client_assertion_type", JWT_BEARER),
                ]);
            }
        }
        form.push(("scope", inner.scope.as_str()));
        let answer = inner.sender.posted(&endpoint, &form).await?;
        read_token(&answer, now)
    }

    /// The token endpoint the tenant's OpenID configuration names, read as
    /// MSAL reads it.
    async fn token_endpoint(&self) -> Result<String, EntraError> {
        let url = format!(
            "{}/v2.0/.well-known/openid-configuration",
            self.inner.authority
        );
        let answer = self.inner.sender.got(&url).await?;
        match answer.status {
            200 => {}
            400..=499 => return Err(EntraError::NoAuthorityConfiguration),
            status if status >= 500 => return Err(EntraError::Status(status)),
            _ => return Err(EntraError::Protocol),
        }
        let configuration = answer
            .object()
            .ok_or(EntraError::NoAuthorityConfiguration)?;
        for named in ["authorization_endpoint", "token_endpoint"] {
            if !configuration.contains_key(named) {
                return Err(EntraError::MissingEndpoint(named));
            }
        }
        let endpoint = configuration.get("token_endpoint").and_then(Value::as_str);
        endpoint.map(str::to_owned).ok_or(EntraError::Protocol)
    }

    /// The identity as a replay of recorded cases drives it: every request
    /// sent to `origin`, a loopback address, over plain HTTP, through no
    /// proxy, each to its path; its clock and its waits `pace`'s, and the
    /// `jti` of its assertions drawn from `ids`.
    ///
    /// # Errors
    ///
    /// [`EntraError::Configuration`] for an origin that is no loopback URL,
    /// or an identity already shared by a clone.
    #[doc(hidden)]
    pub fn replaying(
        mut self,
        origin: &str,
        pace: Pace,
        ids: Arc<dyn Fn() -> String + Send + Sync>,
    ) -> Result<Self, EntraError> {
        let origin = reqwest::Url::parse(origin).map_err(|_| EntraError::Configuration)?;
        let loopback = match origin.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        let inner = Arc::get_mut(&mut self.inner).ok_or(EntraError::Configuration)?;
        if !loopback || origin.scheme() != "http" {
            return Err(EntraError::Configuration);
        }
        inner.sender = Sender {
            http: client_named(inner.agent.clone(), true)?,
            origin: Some(origin),
            pace,
        };
        inner.ids = ids;
        Ok(self)
    }
}

/// Whether `kept` may still be sent at `now`: five minutes or more left.
fn fresh(kept: &Granted, now: f64) -> bool {
    seconds(kept.expires_on) - now >= KEPT_WHILE
}

/// A date in whole seconds, as the clock reads it.
fn seconds(date: i64) -> f64 {
    #[expect(clippy::cast_precision_loss, reason = "a date in seconds")]
    let date = date as f64;
    date
}

/// The token a token endpoint's `answer` grants at `now`, read as MSAL
/// reads it.
fn read_token(answer: &wire::Answer, now: f64) -> Result<Granted, EntraError> {
    if answer.status >= 500 {
        return Err(EntraError::Status(answer.status));
    }
    let said = answer.object().ok_or(EntraError::Protocol)?;
    let Some(token) = said.get("access_token") else {
        return Err(EntraError::Refused {
            error: said.get("error").map(text_of),
            description: said.get("error_description").map(text_of),
        });
    };
    let token = token.as_str().ok_or(EntraError::Protocol)?;
    // MSAL counts whole seconds, its clock read down to one.
    #[expect(clippy::cast_possible_truncation, reason = "a date in seconds")]
    let now = now.floor() as i64;
    let lifetime = match said.get("expires_in") {
        None => DEFAULT_LIFETIME,
        Some(seconds) => python_int(seconds).ok_or(EntraError::Protocol)?,
    };
    let refresh_in = said.get("refresh_in").map(python_int);
    let refresh_in = refresh_in
        .map(|seconds| seconds.ok_or(EntraError::Protocol))
        .transpose()?;
    Ok(Granted {
        token: Secret(token.to_owned()),
        expires_on: now.saturating_add(lifetime),
        refresh_on: refresh_in.map(|seconds| now.saturating_add(seconds)),
    })
}

/// `value` as Python's `int()` reads a lifetime: a whole number, a float
/// cut toward zero, or a text of a whole number.
fn python_int(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64().or_else(|| {
            #[expect(clippy::cast_possible_truncation, reason = "Python's int() cuts")]
            number
                .as_f64()
                .filter(|seconds| seconds.is_finite())
                .map(|seconds| seconds.trunc() as i64)
        }),
        Value::String(text) => text.trim().parse().ok(),
        Value::Bool(flag) => Some(i64::from(*flag)),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

/// What a refusal names: a text as it is, any other value as its JSON.
fn text_of(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

/// A random `jti`, as Python's `uuid.uuid4()` writes one.
fn drawn_id() -> String {
    let mut bytes = [0_u8; 16];
    // A failure of the system's random source leaves zeros, still an id.
    let _drawn = SystemRandom::new().fill(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// The client of the requests, named `agent`; `direct`, through no proxy.
fn client_named(agent: HeaderValue, direct: bool) -> Result<reqwest::Client, EntraError> {
    let builder = reqwest::Client::builder()
        .tls_backend_preconfigured(tls_config().ok_or(EntraError::Configuration)?)
        .no_gzip()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(TIMEOUT)
        .read_timeout(TIMEOUT)
        .user_agent(agent);
    let builder = if direct { builder.no_proxy() } else { builder };
    builder.build().map_err(|_| EntraError::Configuration)
}
