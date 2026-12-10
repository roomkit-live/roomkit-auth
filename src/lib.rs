#![doc = include_str!("../README.md")]
#[cfg(feature = "accounts")]
mod callback;
mod error;
#[cfg(feature = "accounts")]
mod google;
#[cfg(feature = "google-cloud")]
mod google_cloud;
#[cfg(feature = "accounts")]
mod http;
#[cfg(feature = "microsoft-entra")]
mod microsoft_entra;
#[cfg(any(feature = "google-cloud", feature = "microsoft-entra"))]
mod pace;
#[cfg(any(feature = "google-cloud", feature = "microsoft-entra"))]
mod python_json;
#[cfg(feature = "accounts")]
pub use google::{Google, GoogleAccount};
#[cfg(feature = "accounts")]
mod loopback;
#[cfg(feature = "accounts")]
mod remote;
mod secret;
#[cfg(feature = "accounts")]
mod signin;
#[cfg(feature = "accounts")]
mod store;
#[cfg(any(
    feature = "accounts",
    feature = "google-cloud",
    feature = "microsoft-entra"
))]
mod tls;
#[cfg(feature = "accounts")]
mod vault;

#[cfg(feature = "accounts")]
use jsonwebtoken::jwk::JwkSet;

pub use error::Error;
#[cfg(feature = "google-cloud")]
pub use google_cloud::GoogleCloud;
#[cfg(feature = "google-cloud")]
#[doc(hidden)]
pub use google_cloud::{Environment, File, Variable};
#[cfg(feature = "microsoft-entra")]
pub use microsoft_entra::{EntraApplication, EntraCertificate, EntraError, MicrosoftEntra};
#[cfg(any(feature = "google-cloud", feature = "microsoft-entra"))]
#[doc(hidden)]
pub use pace::{Clock, Pace, Wait};
#[cfg(feature = "accounts")]
pub use remote::RemoteSignIn;
pub use secret::Secret;
#[cfg(feature = "accounts")]
pub use signin::SignIn;
#[cfg(feature = "accounts")]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(feature = "accounts")]
use std::{path::Path, sync::Arc};
#[cfg(feature = "accounts")]
use store::{Record, Store, Tokens};
#[cfg(feature = "accounts")]
use vault::Vault;

/// Trusted inference root. Never forward these tokens to a configurable URL.
#[cfg(feature = "accounts")]
pub const CHATGPT_API_ROOT: &str = http::RESOURCE;

#[cfg(feature = "accounts")]
/// Metadata safe to display, based on a verified ID token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// Stable opaque local ID.
    pub id: String,
    /// Optional email label; never used as a registration identity.
    pub email: Option<String>,
    /// Whether credentials remain locally.
    pub connected: bool,
    /// Whether the grant authorizes ChatGPT plan usage.
    pub plan_usage: bool,
}
#[cfg(feature = "accounts")]
/// An available model. Catalogue order is preserved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Model {
    /// Slug for inference.
    pub id: String,
    /// Display name.
    pub name: String,
}
#[cfg(feature = "accounts")]
/// Local credentials are removed in either case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignOut {
    /// Remote revocation confirmed, or already disconnected.
    Revoked,
    /// Local sign-out succeeded; remote revocation could not be confirmed.
    LocalOnly,
}
#[cfg(feature = "accounts")]
/// Where an account manager keeps its accounts' tokens. The directory always
/// holds the rest, `accounts.json`, and the lock that processes sharing it
/// take to renew tokens.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Storage {
    /// Tokens in `accounts.json` with the rest, unencrypted, in a directory
    /// only its owner can access. Unix only.
    #[default]
    File,
    /// Tokens in the system keychain: the macOS Keychain, Windows Credential
    /// Manager or the Secret Service on Linux. `accounts.json` keeps what is
    /// not secret. Needs the `keychain` feature.
    #[cfg(feature = "keychain")]
    Keychain {
        /// The service the keychain files the entries under, such as the
        /// application's reverse-DNS identifier: up to 256 bytes, no control
        /// characters.
        service: String,
    },
}
#[cfg(feature = "accounts")]
impl Storage {
    /// Keep tokens in the system keychain, under the application's service
    /// name.
    ///
    /// ```no_run
    /// use roomkit_auth::{ChatGpt, Error, Storage};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let storage = Storage::keychain("com.example.app");
    /// let auth = match ChatGpt::with_storage("/path/to/app-state/auth", "Example App", storage) {
    ///     // No fallback happens by itself: choosing the file is the application's call.
    ///     Err(Error::KeychainUnavailable) => {
    ///         eprintln!("No keychain: credentials are kept in the authentication directory");
    ///         ChatGpt::new("/path/to/app-state/auth", "Example App")?
    ///     }
    ///     other => other?,
    /// };
    /// # let _ = auth;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "keychain")]
    pub fn keychain(service: impl Into<String>) -> Self {
        Self::Keychain {
            service: service.into(),
        }
    }
    fn vault(&self) -> Result<Option<Arc<dyn Vault>>, Error> {
        match self {
            Self::File => Ok(None),
            #[cfg(feature = "keychain")]
            Self::Keychain { service } if http::text(service, 256) => {
                Ok(Some(Arc::new(vault::Keyring::new(service.clone()))))
            }
            #[cfg(feature = "keychain")]
            Self::Keychain { .. } => Err(Error::Configuration),
        }
    }
}
#[cfg(feature = "accounts")]
/// Account manager. Processes sharing a directory serialize token rotation.
#[derive(Clone, Debug)]
pub struct ChatGpt {
    inner: Arc<Inner>,
}
#[cfg(feature = "accounts")]
#[derive(Debug)]
struct Inner {
    store: Store,
    http: http::Http,
    app_name: String,
}

#[cfg(feature = "accounts")]
impl ChatGpt {
    /// Open private storage without network access or implicit sign-in.
    /// Tokens are kept in the directory, as [`Storage::File`].
    pub fn new(directory: impl AsRef<Path>, app_name: impl Into<String>) -> Result<Self, Error> {
        Self::with_storage(directory, app_name, Storage::File)
    }
    /// Open private storage like [`ChatGpt::new`], keeping tokens where
    /// `storage` says.
    ///
    /// On the keychain, opening checks that it can store an entry, and moves
    /// into it the tokens `accounts.json` still holds from file storage,
    /// under the directory's lock. These calls block, and macOS may ask the
    /// person to allow access, so open the manager at startup or on a blocking
    /// thread, not on an async executor. When no keychain can store an entry,
    /// this returns [`Error::KeychainUnavailable`] and moves no token.
    pub fn with_storage(
        directory: impl AsRef<Path>,
        app_name: impl Into<String>,
        storage: Storage,
    ) -> Result<Self, Error> {
        let app_name = app_name.into();
        if !http::text(&app_name, 100) {
            return Err(Error::Configuration);
        }
        Self::open(directory.as_ref(), app_name, storage.vault()?)
    }
    fn open(
        directory: &Path,
        app_name: String,
        vault: Option<Arc<dyn Vault>>,
    ) -> Result<Self, Error> {
        let http = http::Http::new()?;
        Ok(Self {
            inner: Arc::new(Inner {
                store: Store::new(directory, vault)?,
                http,
                app_name,
            }),
        })
    }
    /// The account manager as a test drives it: discovery, sign-in, renewals,
    /// revocations and the model list sent to a fake issuer at `origin`, a
    /// loopback root URL over plain HTTP, through no proxy, with the API root
    /// at its `/v1`. The Python bindings' tests run their full sign-in on it.
    ///
    /// # Errors
    ///
    /// [`Error::Configuration`] for an origin that is no loopback root URL, or
    /// a manager already shared by a clone.
    #[doc(hidden)]
    pub fn replaying(mut self, origin: &str) -> Result<Self, Error> {
        let inner = Arc::get_mut(&mut self.inner).ok_or(Error::Configuration)?;
        inner.http = http::Http::replaying(origin)?;
        Ok(self)
    }
    /// List registrations, including disconnected accounts; never returns tokens.
    pub fn accounts(&self) -> Result<Vec<Account>, Error> {
        Ok(self
            .inner
            .store
            .read()?
            .accounts
            .values()
            .map(|r| r.account())
            .collect())
    }
    /// Start browser sign-in, optionally reauthorizing a specific account.
    /// Open [`SignIn::url`] and await [`SignIn::wait`]. Drop cancels the listener.
    /// A new sign-in that the service ties to a saved registration, with the same
    /// verified subject and issued client ID, updates its entry and keeps its ID.
    /// Another registration of one login, such as another workspace, keeps its own.
    pub async fn sign_in(&self, account: Option<&str>) -> Result<SignIn, Error> {
        signin::begin(self.clone(), account).await
    }
    /// Resolve a bearer token before each generation, including tool rounds.
    /// Started refreshes persist rotation even if the caller is cancelled.
    pub async fn access_token(&self, account: &str) -> Result<Secret, Error> {
        let this = self.clone();
        let account = account.to_owned();
        tokio::spawn(async move { this.refresh(&account).await })
            .await
            .map_err(|_| Error::Cancelled)?
    }
    /// Discover listed models for this account, refreshing its token first.
    pub async fn models(&self, account: &str) -> Result<Vec<Model>, Error> {
        self.inner
            .http
            .models(&self.access_token(account).await?)
            .await
    }
    /// Revoke refresh credentials, then clear local tokens. Keeps identity and
    /// client ID for reauthorization; [`ChatGpt::remove_account`] deletes them
    /// too. Cleanup survives caller cancellation.
    pub async fn sign_out(&self, account: &str) -> Result<SignOut, Error> {
        let this = self.clone();
        let account = account.to_owned();
        tokio::spawn(async move { this.revoke(&account, false).await })
            .await
            .map_err(|_| Error::Cancelled)?
    }
    /// Revoke credentials like [`ChatGpt::sign_out`], then delete everything
    /// stored for this account: tokens, identity, email and client ID. A sign-in
    /// still pending for it ends in [`Error::Cancelled`]. Signing in again
    /// registers the account anew under a new ID.
    pub async fn remove_account(&self, account: &str) -> Result<SignOut, Error> {
        let this = self.clone();
        let account = account.to_owned();
        tokio::spawn(async move { this.revoke(&account, true).await })
            .await
            .map_err(|_| Error::Cancelled)?
    }
    async fn refresh(&self, account: &str) -> Result<Secret, Error> {
        let store = &self.inner.store;
        let lease = store.lock().await?;
        let mut data = store.read()?;
        let record = data
            .accounts
            .get_mut(account)
            .ok_or(Error::SignInRequired)?;
        let old = record.tokens.as_mut().ok_or(Error::SignInRequired)?;
        if !old.plan_usage() {
            return Err(Error::PlanUsageRequired);
        }
        store.load(&data.host, old).await?;
        if old.expires_at > now()?.saturating_add(60) {
            return Ok(old.access()?.clone());
        }
        let old = record.tokens.as_ref().ok_or(Error::SignInRequired)?;
        // Whatever fails up to here leaves the refresh token unspent.
        let http = &self.inner.http;
        let discovery = http.discovery().await?;
        let keys = http.keys(&discovery).await?;
        let tokens = match self.rotate(record, old, &discovery, &keys).await {
            // Unusable, or spent on an identity that failed verification:
            // keeping it would only replay it.
            Err(error @ (Error::SignInRequired | Error::Identity)) => {
                record.tokens = None;
                record.revision = uuid::Uuid::new_v4().to_string();
                store.write(&lease, &data).await?;
                return Err(error);
            }
            other => other?,
        };
        let result = if tokens.plan_usage() {
            Ok(tokens.access()?.clone())
        } else {
            Err(Error::PlanUsageRequired)
        };
        record.tokens = Some(tokens);
        record.revision = uuid::Uuid::new_v4().to_string();
        store.write(&lease, &data).await?;
        result
    }
    /// Spend the refresh token. The service rotates it on use, so the caller
    /// fetches what can fail on the network first: after the grant, only local
    /// verification stands between the new tokens and the store.
    async fn rotate(
        &self,
        record: &Record,
        old: &Tokens,
        discovery: &http::Discovery,
        keys: &JwkSet,
    ) -> Result<Tokens, Error> {
        let http = &self.inner.http;
        let (refresh, id) = (old.refresh()?, old.id()?);
        let grant = http
            .grant(
                discovery,
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", &record.client_id),
                    ("refresh_token", refresh.expose_secret()),
                    ("resource", &http.resource),
                ],
            )
            .await?;
        if let Some(id) = &grant.id_token {
            let claims = http.identity(keys, id, &record.client_id, None)?;
            if claims.sub != record.subject {
                return Err(Error::Identity);
            }
        }
        Ok(Tokens::new(
            grant.access_token,
            grant.refresh_token.unwrap_or_else(|| refresh.clone()),
            grant.id_token.unwrap_or_else(|| id.clone()),
            now()?.saturating_add(grant.expires_in),
            grant
                .scope
                .map(|s| scopes(&s))
                .unwrap_or_else(|| old.scopes.clone()),
        ))
    }
    async fn revoke(&self, account: &str, forget: bool) -> Result<SignOut, Error> {
        let store = &self.inner.store;
        let lease = store.lock().await?;
        let mut data = store.read()?;
        let record = data
            .accounts
            .get_mut(account)
            .ok_or(Error::SignInRequired)?;
        let result = match record.tokens.as_mut() {
            Some(tokens) => match store.load(&data.host, tokens).await {
                Ok(()) => self.revoke_grant(&record.client_id, tokens).await,
                // Without its refresh token, the grant cannot be revoked here.
                Err(error) => Err(error),
            },
            None => Ok(()),
        };
        if forget {
            data.accounts.remove(account);
        } else {
            record.tokens = None;
            record.revision = uuid::Uuid::new_v4().to_string();
        }
        store.write(&lease, &data).await?;
        Ok(if result.is_ok() {
            SignOut::Revoked
        } else {
            SignOut::LocalOnly
        })
    }
    async fn revoke_grant(&self, client_id: &str, tokens: &Tokens) -> Result<(), Error> {
        let discovery = self.inner.http.discovery().await?;
        self.inner
            .http
            .revoke(&discovery, client_id, tokens.refresh()?)
            .await
    }
}
#[cfg(feature = "accounts")]
fn scopes(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}
#[cfg(feature = "accounts")]
fn now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Configuration)
}
#[cfg(all(test, feature = "accounts"))]
mod tests;
