//! The system keychain, behind a seam that tests fill with memory.
//!
//! Every call blocks, and on macOS may wait for the person to allow access:
//! the store makes them from a blocking thread, never on an async executor.

use std::fmt;

use zeroize::Zeroizing;

/// A failure that carries nothing: neither the entry's name nor its value.
#[derive(Debug)]
pub(crate) struct VaultError;

/// Named secrets of one keychain service.
pub(crate) trait Vault: fmt::Debug + Send + Sync {
    /// The entry's bytes, or `None` when there is no such entry.
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError>;
    /// Create the entry, or replace its value.
    fn set(&self, name: &str, secret: &[u8]) -> Result<(), VaultError>;
    /// Delete the entry. One that does not exist is no failure.
    fn delete(&self, name: &str) -> Result<(), VaultError>;
}

/// The keychain of the platform, through keyring's native stores.
#[cfg(feature = "keychain")]
#[derive(Debug)]
pub(crate) struct Keyring {
    service: String,
}

#[cfg(feature = "keychain")]
impl Keyring {
    pub fn new(service: String) -> Self {
        Self { service }
    }
}

#[cfg(feature = "keychain")]
impl Vault for Keyring {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        native::get(&self.service, name)
    }

    fn set(&self, name: &str, secret: &[u8]) -> Result<(), VaultError> {
        native::set(&self.service, name, secret)
    }

    fn delete(&self, name: &str) -> Result<(), VaultError> {
        native::delete(&self.service, name)
    }
}

/// Each entry is built on the platform's own credential type, never through
/// keyring's default builder: another crate enabling a keyring feature could
/// turn that into the kernel keyring, which forgets on reboot, or the mock.
#[cfg(all(
    feature = "keychain",
    any(
        target_os = "macos",
        windows,
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd"
    )
))]
mod native {
    use keyring::{Entry, Error};
    use zeroize::Zeroizing;

    use super::VaultError;

    fn entry(service: &str, name: &str) -> Result<Entry, VaultError> {
        #[cfg(target_os = "macos")]
        let credential = keyring::macos::MacCredential::new_with_target(None, service, name);
        #[cfg(windows)]
        let credential = keyring::windows::WinCredential::new_with_target(None, service, name);
        #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
        let credential =
            keyring::secret_service::SsCredential::new_with_target(None, service, name);
        Ok(Entry::new_with_credential(Box::new(
            credential.map_err(|_| VaultError)?,
        )))
    }

    pub fn get(service: &str, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        match entry(service, name)?.get_secret() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(Error::NoEntry) => Ok(None),
            Err(_) => Err(VaultError),
        }
    }

    pub fn set(service: &str, name: &str, secret: &[u8]) -> Result<(), VaultError> {
        entry(service, name)?
            .set_secret(secret)
            .map_err(|_| VaultError)
    }

    pub fn delete(service: &str, name: &str) -> Result<(), VaultError> {
        match entry(service, name)?.delete_credential() {
            Ok(()) | Err(Error::NoEntry) => Ok(()),
            Err(_) => Err(VaultError),
        }
    }
}

/// A platform without a native store: opening in keychain mode fails.
#[cfg(all(
    feature = "keychain",
    not(any(
        target_os = "macos",
        windows,
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd"
    ))
))]
mod native {
    use zeroize::Zeroizing;

    use super::VaultError;

    pub fn get(_: &str, _: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        Err(VaultError)
    }

    pub fn set(_: &str, _: &str, _: &[u8]) -> Result<(), VaultError> {
        Err(VaultError)
    }

    pub fn delete(_: &str, _: &str) -> Result<(), VaultError> {
        Err(VaultError)
    }
}
