//! The requests of a Microsoft Entra identity, as MSAL sends them on
//! `requests`: the OpenID configuration asked (`Accept: */*`) and tried
//! again once when no connection was made or no answer came; the token form
//! posted (`Accept: application/json`), encoded as `requests` encodes it,
//! and tried again once when no connection was made, a post that may have
//! reached Entra never being sent twice.

use std::fmt::Write as _;

use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderValue};
use serde_json::{Map, Value};

use super::EntraError;
use crate::pace::Pace;

/// How many times a request is sent at most: MSAL's `requests` session
/// tries again once.
const TRIES: u32 = 2;

/// The most bytes of an answer read.
const ANSWER_LIMIT: usize = 64 * 1024;

/// An answer: its status and its body.
pub(super) struct Answer {
    pub(super) status: u16,
    pub(super) body: Vec<u8>,
}

impl Answer {
    /// The body, when it is a JSON object.
    pub(super) fn object(&self) -> Option<Map<String, Value>> {
        match serde_json::from_slice(&self.body) {
            Ok(Value::Object(object)) => Some(object),
            _ => None,
        }
    }
}

/// Where the requests go and how.
#[derive(Debug)]
pub(super) struct Sender {
    pub(super) http: reqwest::Client,
    /// Where a replay sends every request instead, over plain HTTP, each to
    /// its path and its query.
    pub(super) origin: Option<reqwest::Url>,
    pub(super) pace: Pace,
}

impl Sender {
    /// The URL `url` is sent to: itself, or the replay's origin.
    fn target(&self, url: &str) -> Result<reqwest::Url, EntraError> {
        let mut target = reqwest::Url::parse(url).map_err(|_| EntraError::Configuration)?;
        if let Some(origin) = &self.origin {
            let path = target.path().to_owned();
            let query = target.query().map(str::to_owned);
            target = origin.clone();
            target.set_path(&path);
            target.set_query(query.as_deref());
        }
        Ok(target)
    }

    /// What `url` answers a `GET`.
    ///
    /// # Errors
    ///
    /// [`EntraError::Network`] when no answer came, after its tries.
    pub(super) async fn got(&self, url: &str) -> Result<Answer, EntraError> {
        let target = self.target(url)?;
        let mut tried = 0;
        loop {
            tried += 1;
            let request = self.http.get(target.clone()).header(ACCEPT, "*/*");
            match request.send().await {
                Ok(answer) => return bounded(answer).await,
                Err(_) if tried < TRIES => {}
                Err(_) => return Err(EntraError::Network),
            }
        }
    }

    /// What `url` answers the form `pairs` posted.
    ///
    /// # Errors
    ///
    /// [`EntraError::Network`] when no answer came, after its tries.
    pub(super) async fn posted(
        &self,
        url: &str,
        pairs: &[(&str, &str)],
    ) -> Result<Answer, EntraError> {
        let target = self.target(url)?;
        let body = form(pairs);
        let mut tried = 0;
        loop {
            tried += 1;
            let request = self
                .http
                .post(target.clone())
                .header(ACCEPT, "application/json")
                .header(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/x-www-form-urlencoded"),
                )
                .body(body.clone());
            match request.send().await {
                Ok(answer) => return bounded(answer).await,
                Err(error) if error.is_connect() && tried < TRIES => {}
                Err(_) => return Err(EntraError::Network),
            }
        }
    }
}

/// The status and at most [`ANSWER_LIMIT`] bytes of the body of `answer`.
async fn bounded(mut answer: reqwest::Response) -> Result<Answer, EntraError> {
    let status = answer.status().as_u16();
    let mut body = Vec::new();
    while let Some(chunk) = answer.chunk().await.map_err(|_| EntraError::Network)? {
        if body.len() + chunk.len() > ANSWER_LIMIT {
            return Err(EntraError::Protocol);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Answer { status, body })
}

/// The form `pairs` as `requests` writes it: each name and value encoded as
/// Python's `quote_plus`, the pairs in order, joined by `&`.
pub(super) fn form(pairs: &[(&str, &str)]) -> String {
    let encoded: Vec<String> = pairs
        .iter()
        .map(|(name, value)| format!("{}={}", quote_plus(name), quote_plus(value)))
        .collect();
    encoded.join("&")
}

/// `text` as Python's `quote_plus` writes it: a letter, a digit and `_.-~`
/// as they are, a space as `+`, any other byte of its UTF-8 as `%XX`.
fn quote_plus(text: &str) -> String {
    let mut written = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                written.push(char::from(byte));
            }
            b' ' => written.push('+'),
            other => {
                // Writing to a `String` does not fail.
                let _infallible = write!(written, "%{other:02X}");
            }
        }
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    // Python: requests.models.RequestEncodingMixin._encode_params(pairs)
    #[test]
    fn a_form_is_written_as_requests_writes_it() {
        let pairs = [
            ("client_secret", "a~b c+d/é*"),
            ("scope", "https://api.botframework.com/.default"),
        ];
        assert_eq!(
            form(&pairs),
            "client_secret=a~b+c%2Bd%2F%C3%A9%2A&scope=https%3A%2F%2Fapi.botframework.com%2F.default"
        );
    }
}
