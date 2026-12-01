#![expect(clippy::unwrap_used, reason = "failed fixtures fail the test")]
//! A Microsoft Entra identity against a local Entra. The assertions
//! expected are MSAL's (1.37.0, PyJWT 2.15), signed with the test key of the
//! fixtures at 2026-01-01T00:00:00Z, the `jti` drawn as
//! `00000000-0000-4000-8000-000000000001`:
//! `JwtAssertionCreator(key, "RS256", sha1_thumbprint=THUMBPRINT,
//! headers=headers).create_normal_assertion(AUDIENCE, "app-1")`, `headers`
//! `{}` or `{"x5c": extract_certs(certificate)}`.

use std::collections::VecDeque;
use std::sync::Mutex;

use axum::{Router, extract::State, http::StatusCode, response::IntoResponse};
use serde_json::json;

use super::*;

/// The fixtures' clock: 2026-01-01T00:00:00Z.
const CLOCK: f64 = 1_767_225_600.0;

/// The token endpoint Entra's OpenID configuration names.
const AUDIENCE: &str = "https://login.microsoftonline.com/tenant-guid-1/oauth2/v2.0/token";

const THUMBPRINT: &str = "E6CA9F37B937E150726AF0870D9E8C315E9ADC0F";

const WITHOUT_X5C: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsIng1dCI6IjVzcWZON2szNFZCeWF2Q0hEWjZNTVY2YTNBOD0ifQ.eyJhdWQiOiJodHRwczovL2xvZ2luLm1pY3Jvc29mdG9ubGluZS5jb20vdGVuYW50LWd1aWQtMS9vYXV0aDIvdjIuMC90b2tlbiIsImlzcyI6ImFwcC0xIiwic3ViIjoiYXBwLTEiLCJleHAiOjE3NjcyMjYyMDAuMCwiaWF0IjoxNzY3MjI1NjAwLjAsImp0aSI6IjAwMDAwMDAwLTAwMDAtNDAwMC04MDAwLTAwMDAwMDAwMDAwMSJ9.KL9BMSTjqkjSNQqOixQxvLLyddqJjvuJ7tJehX8CVkXifZgbGdyj9G8u5GVzwtgQfOgY2XVK0E1_HiuWWlYBWkQEbuvj9tLXfrD5iouKz-nXZdgcKImu9u5r9UdVN4xfbyumdmM5eeKI4z00NnibGIxCGCfr5Fi7aUrq5BxwEu8CjThPBVt4JNYqo4fkHARZ37GEYjuUVFrKB0pAyVJis4I0Q0SuLYmHc2UoDIzhOSuz-UAJEDbM7bDn4T0fHlPOnb448fGlyQ-MpkbeoTlVq3eFml3S7a0wRUiASsV7yboCKwmAK0_xd2bRnk1WRR7mPP1HBDlxELeZH4PbtSIJCQ";

const WITH_X5C: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsIng1YyI6WyJNSUlDcVRDQ0FaR2dBd0lCQWdJQkFUQU5CZ2txaGtpRzl3MEJBUXNGQURBWU1SWXdGQVlEVlFRRERBMTBaWE4wXG5MVzl1YkhrdFlYQndNQjRYRFRJMk1ERXdNVEF3TURBd01Gb1hEVE0xTVRJek1EQXdNREF3TUZvd0dERVdNQlFHXG5BMVVFQXd3TmRHVnpkQzF2Ym14NUxXRndjRENDQVNJd0RRWUpLb1pJaHZjTkFRRUJCUUFEZ2dFUEFEQ0NBUW9DXG5nZ0VCQUxpenNNN3B2Wm1NT2ZrZ0FnNittUjhxVkwzQWVJcVB6cjRYWWNSZXJPbXV2elhWL1lyMSt4QjdkKy9rXG5DUE91aTZMSUxnc2tjNFE4OUowQVF0NmJCc2FBM2dZWGlNamtJZjlFWWd0c004MFFXaG1Sa1FNemJLcXpuby8yXG5lZ2t5eldDYS9HOU5hKy96MlpOeGQ0d1N3MXBsbEtyakNGMGtqbGtHZFQ0TlhyQ1NYbGhFQ0toamE1MjN1cTF6XG5hWXc3WHFRSzFpSko3UVBxaU5wYnNuc1BhbUlMc3JjcWVraUJrMnU0U0JQY25rT3JsUDJsRU1vYjVvUmtvL2RnXG5aUitmYnQzbEE0amZrMDVrTXZ6Q0JpMkhHcGlldXQvRWdrYzh3U21KR2RGYlhodFUyNlRYME9hdy9tb0NyWFM5XG5jSjZqOG9LQjcvWVpjUVM5RFBoSEIzV01PSjhDQXdFQUFUQU5CZ2txaGtpRzl3MEJBUXNGQUFPQ0FRRUFMUExIXG5vdVdNNHJ0MDZzOXk0UlpyL2hvbUFFSjFHdWd1Nk0wWDRyY2VKekhHZFZZbEJLTnNJbW00ZjRmWCswUEdtS29wXG5BWWRUMVBsMDZmbEdzak1RTm5nZ2IxUSs0SXhHaytoZ3NvNXhSMFpURnFXcTJnZDYrRmtsZFgwR05pajhGNHFVXG5HT1dTVHFkSEllTVd3L0g1TXhzVWNiUGNMVFFvbHIwTTZKNGxzcXh2QXluQ3YrWnBkdTI4RkllRGJEc0h1eGh4XG52dDBVTzBlWGNrY2srejcwUlJicmhMT2Y1YVNmQXNtbktCSGErMGQvMXNVQVdkTjlqS0RKQnB6VzN6OElxKzIxXG5yYVpNY2tTNVg4b2FPTnBwN3VoYlpGblRDenBKRXFid2NCTi9RbU9KYVJEREpVcW41Zm9qRmZjVzh6V2xPQmE3XG5Mai8rMDBpbjZwSXZaMTNMMWc9PSJdLCJ4NXQiOiI1c3FmTjdrMzRWQnlhdkNIRFo2TU1WNmEzQTg9In0.eyJhdWQiOiJodHRwczovL2xvZ2luLm1pY3Jvc29mdG9ubGluZS5jb20vdGVuYW50LWd1aWQtMS9vYXV0aDIvdjIuMC90b2tlbiIsImlzcyI6ImFwcC0xIiwic3ViIjoiYXBwLTEiLCJleHAiOjE3NjcyMjYyMDAuMCwiaWF0IjoxNzY3MjI1NjAwLjAsImp0aSI6IjAwMDAwMDAwLTAwMDAtNDAwMC04MDAwLTAwMDAwMDAwMDAwMSJ9.Wcl14FXYmZD0cpkwxU3Mu-TFkxxXNeXv-FB1eGb40sCVnbFWYRKp9HJCxT0-wt0qpHDquATRKqJ6Di5fCisT3EOsyfAWpEMJfxmCvqmIKIgPLjg8ffQ6XsSGwedze41qKG82b2SpiAVjRbSyspV5Mi0srnH9ah2lfCwSKyFFhR_A37w8W3gn0dwCFGAQ7xRnbPUAkPN0J6fn5L9zYCFE0yUwv9wZRBuZ56tUEnZMQXL-V4G6x0rfbmVGZGI8aOhK5ss5gCvuYtJeStIF11S8upxS2a5Vqo3FR7NwuJgcFPX2jz8i-RXfkQobxj-lM1hV6jfV8U2JlrUCoAdBu1BDWw";

const APPLICATION: EntraApplication<'static> = EntraApplication {
    client_id: "app-1",
    tenant: "botframework.com",
    scope: "https://api.botframework.com/.default",
};

/// The test key of the fixtures, PKCS#1, in PEM.
fn private_key() -> String {
    let der = assertion::standard(include_bytes!("../../tests/fixtures/test-only-rsa.der"));
    let lines: Vec<&str> = der
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\n",
        lines.join("\n")
    )
}

const CERTIFICATE: &str = include_str!("../../tests/fixtures/test-only-certificate.pem");

/// A request the local Entra was sent: its method, its path, its `Accept`,
/// its `User-Agent` and its body.
type Asked = (String, String, String, String, String);

/// A local Entra that answers each request with the next of its answers.
#[derive(Clone, Default)]
struct Entra {
    answers: Arc<Mutex<VecDeque<(StatusCode, String)>>>,
    asked: Arc<Mutex<Vec<Asked>>>,
}

async fn answered(
    State(entra): State<Entra>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
    body: String,
) -> impl IntoResponse {
    let header = |name: &str| {
        let value = headers.get(name).and_then(|value| value.to_str().ok());
        value.unwrap_or_default().to_owned()
    };
    let asked = (
        method.to_string(),
        uri.path().to_owned(),
        header("accept"),
        header("user-agent"),
        body,
    );
    entra.asked.lock().unwrap().push(asked);
    let next = entra.answers.lock().unwrap().pop_front();
    next.unwrap_or((StatusCode::IM_A_TEAPOT, String::new()))
}

struct Replayed {
    identity: MicrosoftEntra,
    entra: Entra,
    clock: Arc<Mutex<f64>>,
}

impl Replayed {
    fn asked(&self) -> Vec<Asked> {
        self.entra.asked.lock().unwrap().clone()
    }

    fn at(&self, now: f64) {
        *self.clock.lock().unwrap() = now;
    }

    async fn token(&self) -> Result<String, EntraError> {
        let token = self.identity.access_token().await?;
        Ok(token.expose_secret().to_owned())
    }
}

async fn replayed(identity: MicrosoftEntra, answers: Vec<(StatusCode, String)>) -> Replayed {
    let entra = Entra::default();
    entra.answers.lock().unwrap().extend(answers);
    let app = Router::new().fallback(answered).with_state(entra.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    let clock = Arc::new(Mutex::new(CLOCK));
    let read = Arc::clone(&clock);
    let pace = Pace {
        now: Arc::new(move || *read.lock().unwrap()),
        wait: Arc::new(|_| Box::pin(std::future::ready(()))),
    };
    let ids = Arc::new(|| "00000000-0000-4000-8000-000000000001".to_owned());
    let identity = identity.replaying(&origin, pace, ids).unwrap();
    Replayed {
        identity,
        entra,
        clock,
    }
}

fn by_secret() -> MicrosoftEntra {
    MicrosoftEntra::client_secret(APPLICATION, "s~cret value", "fixture-client/1").unwrap()
}

fn by_certificate(public_certificate: Option<&str>) -> MicrosoftEntra {
    let key = private_key();
    let certificate = EntraCertificate {
        thumbprint: THUMBPRINT,
        private_key: &key,
        public_certificate,
    };
    MicrosoftEntra::certificate(APPLICATION, certificate, "fixture-client/1").unwrap()
}

fn configuration() -> (StatusCode, String) {
    let configuration = json!({
        "token_endpoint": AUDIENCE,
        "authorization_endpoint": "https://login.microsoftonline.com/tenant-guid-1/oauth2/v2.0/authorize",
    });
    (StatusCode::OK, configuration.to_string())
}

fn granted(token: &str, more: Value) -> (StatusCode, String) {
    let mut body = json!({"token_type": "Bearer", "access_token": token});
    body.as_object_mut()
        .unwrap()
        .extend(more.as_object().cloned().unwrap_or_default());
    (StatusCode::OK, body.to_string())
}

fn answer(status: u16, body: &str) -> (StatusCode, String) {
    (StatusCode::from_u16(status).unwrap(), body.to_owned())
}

#[tokio::test]
async fn a_secret_s_token_is_asked_as_msal_asks_it() {
    let answers = vec![configuration(), granted("t-1", json!({"expires_in": 3599}))];
    let run = replayed(by_secret(), answers).await;
    assert_eq!(run.token().await.unwrap(), "t-1");
    let configuration_path = "/botframework.com/v2.0/.well-known/openid-configuration";
    let form = "client_id=app-1&grant_type=client_credentials&client_info=1\
                &client_secret=s~cret+value&scope=https%3A%2F%2Fapi.botframework.com%2F.default";
    let agent = "fixture-client/1";
    assert_eq!(
        run.asked(),
        [
            (
                "GET".into(),
                configuration_path.into(),
                "*/*".into(),
                agent.into(),
                String::new()
            ),
            (
                "POST".into(),
                "/tenant-guid-1/oauth2/v2.0/token".into(),
                "application/json".into(),
                agent.into(),
                form.into()
            ),
        ]
    );
}

#[tokio::test]
async fn a_certificate_s_assertion_is_msal_s() {
    for (public, assertion) in [(None, WITHOUT_X5C), (Some(CERTIFICATE), WITH_X5C)] {
        let answers = vec![configuration(), granted("t-1", json!({}))];
        let run = replayed(by_certificate(public), answers).await;
        assert_eq!(run.token().await.unwrap(), "t-1");
        let form = format!(
            "client_id=app-1&grant_type=client_credentials&client_assertion={assertion}\
             &client_info=1&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A\
             client-assertion-type%3Ajwt-bearer&scope=https%3A%2F%2Fapi.botframework.com%2F.default"
        );
        assert_eq!(run.asked()[1].4, form);
    }
}

// MSAL keeps a token while five minutes or more of it are left, and its
// tenant's configuration for good.
#[tokio::test]
async fn a_token_is_kept_while_five_minutes_of_it_are_left() {
    let answers = vec![
        configuration(),
        granted("t-1", json!({"expires_in": "3599"})),
        granted("t-2", json!({"expires_in": 3599.9})),
    ];
    let run = replayed(by_secret(), answers).await;
    assert_eq!(run.token().await.unwrap(), "t-1");
    run.at(CLOCK + 3299.0);
    assert_eq!(run.token().await.unwrap(), "t-1");
    run.at(CLOCK + 3299.5);
    assert_eq!(run.token().await.unwrap(), "t-2");
    assert_eq!(run.asked().len(), 3);
}

#[tokio::test]
async fn a_token_without_its_lifetime_lasts_ten_minutes() {
    let answers = vec![
        configuration(),
        granted("t-1", json!({})),
        granted("t-2", json!({})),
    ];
    let run = replayed(by_secret(), answers).await;
    assert_eq!(run.token().await.unwrap(), "t-1");
    run.at(CLOCK + 300.0);
    assert_eq!(run.token().await.unwrap(), "t-1");
    run.at(CLOCK + 300.5);
    assert_eq!(run.token().await.unwrap(), "t-2");
}

// Past the time Entra said to refresh it at, a token is asked again; the
// kept one is given back while Entra refuses.
#[tokio::test]
async fn a_token_past_its_refresh_is_asked_again_and_kept_on_a_refusal() {
    let refused = answer(400, r#"{"error": "temporarily_unavailable"}"#);
    let answers = vec![
        configuration(),
        granted("t-1", json!({"expires_in": 7200, "refresh_in": 3600})),
        refused,
        granted("t-2", json!({"expires_in": 7200})),
    ];
    let run = replayed(by_secret(), answers).await;
    assert_eq!(run.token().await.unwrap(), "t-1");
    run.at(CLOCK + 3600.0);
    assert_eq!(run.token().await.unwrap(), "t-1");
    run.at(CLOCK + 3601.0);
    assert_eq!(run.token().await.unwrap(), "t-1");
    assert_eq!(run.token().await.unwrap(), "t-2");
    assert_eq!(run.asked().len(), 4);
}

#[tokio::test]
async fn a_configuration_that_cannot_be_read_fails_as_msal_fails() {
    let not_found = answer(404, r#"{"error": "invalid_tenant"}"#);
    let no_json = answer(200, "<html>sign in</html>");
    let no_endpoint = answer(200, r#"{"authorization_endpoint": "x"}"#);
    // MSAL reads authorization_endpoint first.
    let neither = answer(200, "{}");
    for (answered, failure) in [
        (not_found, EntraError::NoAuthorityConfiguration),
        (no_json, EntraError::NoAuthorityConfiguration),
        (answer(503, "busy"), EntraError::Status(503)),
        (no_endpoint, EntraError::MissingEndpoint("token_endpoint")),
        (
            neither,
            EntraError::MissingEndpoint("authorization_endpoint"),
        ),
    ] {
        let run = replayed(by_secret(), vec![answered]).await;
        assert_eq!(run.token().await, Err(failure));
    }
}

// A configuration that failed is asked again at the next token.
#[tokio::test]
async fn a_failed_configuration_is_asked_again() {
    let answers = vec![
        answer(503, "busy"),
        configuration(),
        granted("t-1", json!({})),
    ];
    let run = replayed(by_secret(), answers).await;
    assert_eq!(run.token().await, Err(EntraError::Status(503)));
    assert_eq!(run.token().await.unwrap(), "t-1");
}

#[tokio::test]
async fn a_token_endpoint_that_gives_no_token_fails_as_msal_fails() {
    let refused = r#"{"error": "invalid_client", "error_description": "AADSTS7000215: bad"}"#;
    for (answered, failure) in [
        (
            answer(401, refused),
            EntraError::Refused {
                error: Some("invalid_client".into()),
                description: Some("AADSTS7000215: bad".into()),
            },
        ),
        (
            answer(200, r#"{"token_type": "Bearer"}"#),
            EntraError::Refused {
                error: None,
                description: None,
            },
        ),
        (answer(500, refused), EntraError::Status(500)),
        (answer(400, "<html>no</html>"), EntraError::Protocol),
    ] {
        let run = replayed(by_secret(), vec![configuration(), answered]).await;
        assert_eq!(run.token().await, Err(failure));
    }
}

#[tokio::test]
async fn an_unreachable_entra_is_a_network_failure() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let ids = Arc::new(|| "id".to_owned());
    let identity = by_secret()
        .replaying(&origin, Pace::default(), ids)
        .unwrap();
    assert_eq!(
        identity.access_token().await.map(|_| ()),
        Err(EntraError::Network)
    );
}

#[test]
fn a_configuration_that_cannot_be_used_is_refused() {
    fn wrong<'a>(
        thumbprint: &'a str,
        private_key: &'a str,
        public_certificate: Option<&'a str>,
    ) -> EntraCertificate<'a> {
        EntraCertificate {
            thumbprint,
            private_key,
            public_certificate,
        }
    }
    let key = private_key();
    for certificate in [
        wrong("E6CA9F37", "no key", None),
        wrong("not hexadecimal", &key, None),
        wrong(THUMBPRINT, &key, Some("-----BEGIN PRIVATE KEY-----")),
    ] {
        let built = MicrosoftEntra::certificate(APPLICATION, certificate, "fixture-client/1");
        assert_eq!(built.map(|_| ()), Err(EntraError::Configuration));
    }
    let bad_client = MicrosoftEntra::client_secret(APPLICATION, "s", "bad\nclient");
    assert_eq!(bad_client.map(|_| ()), Err(EntraError::Configuration));
}

#[test]
fn a_debug_shows_no_secret() {
    let shown = format!("{:?}", by_secret());
    assert!(!shown.contains("s~cret"), "{shown}");
}

/// A local Entra that answers its first `answered` requests with the
/// configuration and closes every connection after, the request read and
/// no answer given: how many requests of each method it read.
async fn cutting(answered: usize) -> (String, Arc<Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let methods = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&methods);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut read = vec![0; 4096];
            let length = stream.read(&mut read).await.unwrap();
            let request = String::from_utf8_lossy(&read[..length]).into_owned();
            let method = request.split(' ').next().unwrap_or_default().to_owned();
            let count = {
                let mut seen = seen.lock().unwrap();
                seen.push(method);
                seen.len()
            };
            if count <= answered {
                let body = configuration().1;
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
        }
    });
    (origin, methods)
}

// A configuration whose answer was lost is asked again; a token form that
// may have reached Entra is never posted twice.
#[tokio::test]
async fn a_lost_answer_is_asked_again_for_the_configuration_alone() {
    let ids = || Arc::new(|| "id".to_owned());
    let (origin, methods) = cutting(0).await;
    let identity = by_secret()
        .replaying(&origin, Pace::default(), ids())
        .unwrap();
    assert_eq!(
        identity.access_token().await.map(|_| ()),
        Err(EntraError::Network)
    );
    assert_eq!(*methods.lock().unwrap(), ["GET", "GET"]);
    let (origin, methods) = cutting(1).await;
    let identity = by_secret()
        .replaying(&origin, Pace::default(), ids())
        .unwrap();
    assert_eq!(
        identity.access_token().await.map(|_| ()),
        Err(EntraError::Network)
    );
    assert_eq!(*methods.lock().unwrap(), ["GET", "POST"]);
}
