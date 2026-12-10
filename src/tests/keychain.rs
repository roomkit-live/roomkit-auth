//! Keychain storage, against a vault in memory that tells which generations
//! the file named at each call.
use super::*;
use crate::{
    store::{CHUNK, Data, PROBE, Record, Store, Tokens, host_key},
    vault::{Vault, VaultError},
};
use std::{
    collections::BTreeSet,
    fmt,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Call {
    Set(String),
    Delete(String),
}

#[derive(Default)]
struct Memory {
    entries: Mutex<BTreeMap<String, Vec<u8>>>,
    /// Each set and delete, and whether the file named its generation then.
    calls: Mutex<Vec<(Call, bool)>>,
    file: Mutex<Option<PathBuf>>,
    /// Every call fails, as with no keychain service.
    unavailable: AtomicBool,
    /// Reads fail, as when access is refused.
    unreadable: AtomicBool,
    /// Sets that succeed before the following ones fail.
    sets_left: Mutex<Option<usize>>,
    /// Deletes do nothing, as when the process dies first.
    frozen: AtomicBool,
    /// After this many more sets, open the file to group and others, which
    /// the store then refuses to write: the keychain is written, the file not.
    sabotage: Mutex<Option<usize>>,
    /// How long each set takes.
    delay: Mutex<Option<Duration>>,
}

impl fmt::Debug for Memory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Memory")
    }
}

impl Vault for Memory {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        if self.unavailable.load(Ordering::SeqCst) || self.unreadable.load(Ordering::SeqCst) {
            return Err(VaultError);
        }
        Ok(self
            .entries
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .map(Zeroizing::new))
    }

    fn set(&self, name: &str, secret: &[u8]) -> Result<(), VaultError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(VaultError);
        }
        if let Some(delay) = *self.delay.lock().unwrap() {
            std::thread::sleep(delay);
        }
        if let Some(left) = &mut *self.sets_left.lock().unwrap() {
            if *left == 0 {
                return Err(VaultError);
            }
            *left -= 1;
        }
        self.record(Call::Set(name.into()));
        self.entries
            .lock()
            .unwrap()
            .insert(name.into(), secret.to_vec());
        let mut sabotage = self.sabotage.lock().unwrap();
        if let Some(left) = &mut *sabotage {
            *left -= 1;
            if *left == 0 {
                *sabotage = None;
                set_mode(self.file.lock().unwrap().as_ref().unwrap(), 0o644);
            }
        }
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<(), VaultError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(VaultError);
        }
        if !self.frozen.load(Ordering::SeqCst) {
            self.record(Call::Delete(name.into()));
            self.entries.lock().unwrap().remove(name);
        }
        Ok(())
    }
}

impl Memory {
    fn record(&self, call: Call) {
        let (Call::Set(name) | Call::Delete(name)) = &call;
        let named = match (&*self.file.lock().unwrap(), generation(name)) {
            (Some(path), Some(generation)) => std::fs::read_to_string(path)
                .map(|file| file.contains(generation))
                .unwrap_or(false),
            _ => false,
        };
        self.calls.lock().unwrap().push((call, named));
    }

    fn watch(&self, path: PathBuf) {
        *self.file.lock().unwrap() = Some(path);
    }

    fn names(&self) -> Vec<String> {
        self.entries.lock().unwrap().keys().cloned().collect()
    }

    fn values(&self) -> String {
        let entries = self.entries.lock().unwrap();
        entries
            .values()
            .map(|value| String::from_utf8_lossy(value).into_owned())
            .collect()
    }

    fn take_calls(&self) -> Vec<(Call, bool)> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) {}

/// `roomkit-auth:<host>:<generation>:<kind>:<index>`
fn generation(name: &str) -> Option<&str> {
    name.split(':').nth(2)
}

/// Every byte under the directory, whatever the file.
fn disk(directory: &Path) -> String {
    let mut bytes = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(path) = pending.pop() {
        for entry in std::fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            } else {
                bytes.extend(std::fs::read(entry.path()).unwrap());
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// No token on disk: neither the fixture's opaque ones nor a JWT (`{"` in
/// base64, which no other value stored here contains).
fn assert_no_secret_on_disk(directory: &Path) {
    let disk = disk(directory);
    for secret in [
        "access-initial",
        "refresh-initial",
        "access-rotated",
        "refresh-rotated",
        "eyJ",
    ] {
        assert!(!disk.contains(secret), "{secret} on disk");
    }
}

fn reopen(f: &Fixture, vault: &Arc<Memory>) -> ChatGpt {
    let mut auth = ChatGpt::open(
        &f._directory.path().join("auth"),
        "Example App".into(),
        Some(vault.clone()),
    )
    .unwrap();
    Arc::get_mut(&mut auth.inner).unwrap().http = f.auth.inner.http.clone();
    auth
}

fn file(f: &Fixture) -> PathBuf {
    f._directory.path().join("auth/accounts.json")
}

fn generation_of(f: &Fixture, account: &str) -> String {
    let data = f.auth.inner.store.read().unwrap();
    let tokens = data.accounts[account].tokens.as_ref().unwrap();
    tokens.entries().unwrap().generation.clone()
}

async fn keychain_fixture() -> (Fixture, Arc<Memory>) {
    let vault = Arc::new(Memory::default());
    let f = Fixture::on(vault.clone()).await;
    vault.watch(file(&f));
    (f, vault)
}

#[tokio::test]
async fn the_keychain_holds_every_secret_and_the_file_none() {
    let (f, vault) = keychain_fixture().await;
    let account = f.login().await;
    assert!(account.connected && account.plan_usage);
    assert_no_secret_on_disk(f._directory.path());
    assert!(vault.values().contains("refresh-initial") && vault.values().contains("eyJ"));
    let stored: Value = serde_json::from_slice(&std::fs::read(file(&f)).unwrap()).unwrap();
    let tokens = &stored["accounts"][&account.id]["tokens"];
    let mut keys: Vec<_> = tokens.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["expires_at", "keychain", "scopes"]);
    assert_eq!(tokens["keychain"]["access"], 1);
    assert_eq!(
        stored["accounts"][&account.id]["client_id"],
        "issued-client"
    );
    assert_eq!(
        f.auth
            .access_token(&account.id)
            .await
            .unwrap()
            .expose_secret(),
        "access-initial"
    );
    f.expire(&account.id).await;
    assert_eq!(
        f.auth
            .access_token(&account.id)
            .await
            .unwrap()
            .expose_secret(),
        "access-rotated"
    );
    assert_no_secret_on_disk(f._directory.path());
    let reopened = reopen(&f, &vault);
    assert_eq!(reopened.accounts().unwrap(), std::slice::from_ref(&account));
    assert_eq!(
        reopened
            .access_token(&account.id)
            .await
            .unwrap()
            .expose_secret(),
        "access-rotated"
    );
    assert_eq!(reopened.models(&account.id).await.unwrap().len(), 2);
    // A sign-in again replaces the grant: one generation stays.
    let (pending, query) = f.start(Some(&account.id)).await;
    assert!(query.contains_key("id_token_hint"));
    f.finish(pending, &query, "issued-client").await.unwrap();
    assert_no_secret_on_disk(f._directory.path());
    assert_eq!(vault.names().len(), 3);
    assert_eq!(
        f.auth.sign_out(&account.id).await.unwrap(),
        SignOut::Revoked
    );
    assert_eq!(f.revocations()[0]["token"], "refresh-initial");
    assert!(vault.names().is_empty());
    assert!(!f.auth.accounts().unwrap()[0].connected);
}

#[tokio::test]
async fn a_secret_longer_than_a_windows_credential_spans_several_entries() {
    let directory = tempfile::tempdir().unwrap();
    let vault = Arc::new(Memory::default());
    let store = Store::new(&directory.path().join("auth"), Some(vault.clone())).unwrap();
    let access = "a".repeat(6000);
    let refresh = "r".repeat(CHUNK);
    // A two-byte character straddles the first boundary.
    let id = format!("x{}", "é".repeat(1500));
    let mut data = store.read().unwrap();
    data.accounts.insert(
        "local-id".into(),
        record("local-id", &access, &refresh, &id),
    );
    {
        let lease = store.lock().await.unwrap();
        store.write(&lease, &data).await.unwrap();
    }
    let entries = vault.entries.lock().unwrap().clone();
    assert_eq!(entries.len(), 3 + 1 + 2);
    assert!(
        entries
            .values()
            .all(|value| value.len() <= CHUNK && CHUNK < 2560)
    );
    let host = host_key(&data.host).unwrap();
    assert!(entries.keys().all(|name| name.contains(&host)));
    let mut data = store.read().unwrap();
    let tokens = data.accounts.get_mut("local-id").unwrap();
    let tokens = tokens.tokens.as_mut().unwrap();
    let counts = tokens.entries().unwrap().clone();
    assert_eq!((counts.access, counts.refresh, counts.id), (3, 1, 2));
    assert_eq!(tokens.access().unwrap_err(), Error::SignInRequired);
    let mut damaged = tokens.clone();
    store.load(&data.host, tokens).await.unwrap();
    assert_eq!(tokens.access().unwrap().expose_secret(), access);
    assert_eq!(tokens.refresh().unwrap().expose_secret(), refresh);
    assert_eq!(tokens.id().unwrap().expose_secret(), id);
    // A missing or shortened entry fails the whole secret.
    let middle = format!("roomkit-auth:{host}:{}:access:1", counts.generation);
    let saved = vault.entries.lock().unwrap()[&middle].clone();
    vault.entries.lock().unwrap().remove(&middle);
    let mut missing = damaged.clone();
    assert_eq!(
        store.load(&data.host, &mut missing).await.unwrap_err(),
        Error::SignInRequired
    );
    vault
        .entries
        .lock()
        .unwrap()
        .insert(middle, saved[..100].to_vec());
    assert_eq!(
        store.load(&data.host, &mut damaged).await.unwrap_err(),
        Error::SignInRequired
    );
}

fn record(id: &str, access: &str, refresh: &str, token: &str) -> Record {
    Record {
        id: id.into(),
        client_id: "issued-client".into(),
        issuer: "https://issuer.example".into(),
        subject: "account-one".into(),
        email: None,
        revision: "first".into(),
        tokens: Some(Tokens::new(
            Secret(access.into()),
            Secret(refresh.into()),
            Secret(token.into()),
            1,
            vec!["openid".into()],
        )),
    }
}

#[tokio::test]
async fn a_cancelled_write_keeps_the_lock_until_its_keychain_work_ends() {
    let directory = tempfile::tempdir().unwrap();
    let vault = Arc::new(Memory::default());
    let store = Store::new(&directory.path().join("auth"), Some(vault.clone())).unwrap();
    let mut data = store.read().unwrap();
    data.accounts
        .insert("local-id".into(), record("local-id", "a", "r", "i"));
    *vault.delay.lock().unwrap() = Some(Duration::from_millis(100));
    let writer = tokio::spawn({
        let store = store.clone();
        async move {
            let lease = store.lock().await.unwrap();
            store.write(&lease, &data).await
        }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    writer.abort();
    // The next holder of the lock finds the write whole.
    let _lease = store.lock().await.unwrap();
    let written = store.read().unwrap();
    assert!(
        written.accounts["local-id"]
            .tokens
            .as_ref()
            .unwrap()
            .entries()
            .is_some()
    );
    assert_eq!(vault.names().len(), 3);
}

#[tokio::test]
async fn a_renewal_writes_a_new_generation_then_the_file_then_deletes_the_old() {
    let (f, vault) = keychain_fixture().await;
    let account = f.login().await;
    let first = generation_of(&f, &account.id);
    f.expire(&account.id).await;
    vault.take_calls();
    f.auth.access_token(&account.id).await.unwrap();
    let second = generation_of(&f, &account.id);
    assert_ne!(first, second);
    let calls = vault.take_calls();
    let sets: Vec<_> = calls
        .iter()
        .take_while(|(call, _)| matches!(call, Call::Set(_)))
        .collect();
    assert_eq!(sets.len(), 3);
    for (call, named) in &sets {
        let Call::Set(name) = call else { continue };
        assert_eq!(generation(name), Some(second.as_str()));
        // Not over entries the file names: none named this generation yet.
        assert!(!named, "{name}");
    }
    let deletes = &calls[3..];
    assert_eq!(deletes.len(), 3);
    for (call, named) in deletes {
        let Call::Delete(name) = call else {
            unreachable!("only deletes follow the sets")
        };
        assert_eq!(generation(name), Some(first.as_str()));
        // The file had moved to the new generation already.
        assert!(!named, "{name}");
    }
    assert!(
        vault
            .names()
            .iter()
            .all(|name| generation(name) == Some(&second))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_crash_between_the_keychain_and_the_file_leaves_the_previous_grant_usable() {
    let (f, vault) = keychain_fixture().await;
    let account = f.login().await;
    let first = generation_of(&f, &account.id);
    f.expire(&account.id).await;
    // The new entries are written, the file cannot be, and nothing cleans up.
    *vault.sabotage.lock().unwrap() = Some(3);
    vault.frozen.store(true, Ordering::SeqCst);
    let error = f.auth.access_token(&account.id).await.unwrap_err();
    set_mode(&file(&f), 0o600);
    vault.frozen.store(false, Ordering::SeqCst);
    assert_eq!(error, Error::Storage);
    assert_eq!(generation_of(&f, &account.id), first);
    let orphans: Vec<_> = vault
        .names()
        .into_iter()
        .filter(|name| generation(name) != Some(&first))
        .collect();
    assert_eq!(orphans.len(), 3);
    // The next process finds the grant the file names whole.
    let next = reopen(&f, &vault);
    assert_eq!(
        next.access_token(&account.id)
            .await
            .unwrap()
            .expose_secret(),
        "access-rotated"
    );
    let third = generation_of(&f, &account.id);
    assert!(third != first && orphans.iter().all(|o| generation(o) != Some(&third)));
    assert!(vault.names().iter().all(|n| generation(n) != Some(&first)));
}

#[tokio::test]
async fn a_failed_keychain_write_keeps_the_previous_grant_and_leaves_no_entry() {
    let (f, vault) = keychain_fixture().await;
    let account = f.login().await;
    let before = vault.names();
    f.expire(&account.id).await;
    *vault.sets_left.lock().unwrap() = Some(1);
    assert_eq!(
        f.auth.access_token(&account.id).await.unwrap_err(),
        Error::KeychainUnavailable
    );
    assert_eq!(vault.names(), before);
    *vault.sets_left.lock().unwrap() = None;
    assert!(f.auth.accounts().unwrap()[0].connected);
    assert_eq!(
        f.auth
            .access_token(&account.id)
            .await
            .unwrap()
            .expose_secret(),
        "access-rotated"
    );
    // A sign-in whose tokens cannot be kept stores nothing.
    *vault.sets_left.lock().unwrap() = Some(0);
    let (pending, query) = f.start(None).await;
    f.set_subject("account-two");
    let result = f.finish(pending, &query, "second-client").await;
    assert_eq!(result.unwrap_err(), Error::KeychainUnavailable);
    assert_eq!(f.auth.accounts().unwrap().len(), 1);
}

#[tokio::test]
async fn missing_or_unreadable_entries_read_as_signed_out() {
    let (f, vault) = keychain_fixture().await;
    let account = f.login().await;
    let refresh = vault
        .names()
        .into_iter()
        .find(|name| name.contains(":refresh:"))
        .unwrap();
    vault.entries.lock().unwrap().remove(&refresh);
    assert_eq!(
        f.auth.access_token(&account.id).await.unwrap_err(),
        Error::SignInRequired
    );
    assert_eq!(
        f.auth.models(&account.id).await.unwrap_err(),
        Error::SignInRequired
    );
    // The hint is gone with the entries; signing in again starts afresh.
    let (pending, query) = f.start(Some(&account.id)).await;
    assert!(!query.contains_key("id_token_hint"));
    f.finish(pending, &query, "issued-client").await.unwrap();
    assert_eq!(
        f.auth
            .access_token(&account.id)
            .await
            .unwrap()
            .expose_secret(),
        "access-initial"
    );
    // Entries that cannot be read, or that hold no text.
    vault.unreadable.store(true, Ordering::SeqCst);
    assert_eq!(
        f.auth.access_token(&account.id).await.unwrap_err(),
        Error::SignInRequired
    );
    vault.unreadable.store(false, Ordering::SeqCst);
    let access = vault
        .names()
        .into_iter()
        .find(|name| name.contains(":access:"))
        .unwrap();
    vault.entries.lock().unwrap().insert(access, vec![0xff]);
    assert_eq!(
        f.auth.access_token(&account.id).await.unwrap_err(),
        Error::SignInRequired
    );
    // Signing out cannot revoke without the refresh token, and still clears.
    vault.unreadable.store(true, Ordering::SeqCst);
    let revocations = f.revocations().len();
    assert_eq!(
        f.auth.sign_out(&account.id).await.unwrap(),
        SignOut::LocalOnly
    );
    assert_eq!(f.revocations().len(), revocations);
    assert!(!f.auth.accounts().unwrap()[0].connected);
    assert!(vault.names().is_empty());
}

#[tokio::test]
async fn opening_on_the_keychain_moves_the_file_tokens_into_it_under_the_lock() {
    let f = Fixture::new().await;
    let account = f.login().await;
    let path = f._directory.path().join("auth");
    assert!(disk(&path).contains("refresh-initial"));
    let vault = Arc::new(Memory::default());
    let lease = f.auth.inner.store.lock().await.unwrap();
    let opening = tokio::task::spawn_blocking({
        let (path, vault) = (path.clone(), vault.clone());
        move || ChatGpt::open(&path, "Example App".into(), Some(vault))
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!opening.is_finished());
    assert!(vault.names().is_empty());
    drop(lease);
    let mut moved = opening.await.unwrap().unwrap();
    Arc::get_mut(&mut moved.inner).unwrap().http = f.auth.inner.http.clone();
    assert_no_secret_on_disk(&path);
    assert_eq!(vault.names().len(), 3);
    assert!(!vault.names().contains(&PROBE.to_owned()));
    assert_eq!(moved.accounts().unwrap(), std::slice::from_ref(&account));
    assert_eq!(
        moved
            .access_token(&account.id)
            .await
            .unwrap()
            .expose_secret(),
        "access-initial"
    );
    // File storage cannot reach the keychain: the account reads as signed
    // out there, and what it writes keeps the entries named.
    assert_eq!(
        f.auth.access_token(&account.id).await.unwrap_err(),
        Error::SignInRequired
    );
    f.auth.sign_in(Some(&account.id)).await.unwrap();
    assert!(disk(&path).contains("\"keychain\""));
    assert_eq!(
        moved
            .access_token(&account.id)
            .await
            .unwrap()
            .expose_secret(),
        "access-initial"
    );
}

#[tokio::test]
async fn two_directories_on_one_service_never_share_an_entry() {
    let vault = Arc::new(Memory::default());
    let first = Fixture::on(vault.clone()).await;
    let second = Fixture::on(vault.clone()).await;
    let one = first.login().await;
    let other = second.login().await;
    let hosts: BTreeSet<_> = vault
        .names()
        .iter()
        .map(|name| name.split(':').nth(1).unwrap().to_owned())
        .collect();
    assert_eq!(hosts.len(), 2);
    assert_eq!(vault.names().len(), 6);
    first.auth.remove_account(&one.id).await.unwrap();
    assert_eq!(vault.names().len(), 3);
    assert_eq!(
        second
            .auth
            .access_token(&other.id)
            .await
            .unwrap()
            .expose_secret(),
        "access-initial"
    );
}

#[tokio::test]
async fn an_unavailable_keychain_fails_the_opening_with_its_own_error() {
    let f = Fixture::new().await;
    f.login().await;
    let path = f._directory.path().join("auth");
    let before = std::fs::read(path.join("accounts.json")).unwrap();
    let vault = Arc::new(Memory::default());
    vault.unavailable.store(true, Ordering::SeqCst);
    let error = ChatGpt::open(&path, "Example App".into(), Some(vault.clone())).unwrap_err();
    assert_eq!(error, Error::KeychainUnavailable);
    assert!(error.to_string().contains("keychain"));
    assert_eq!(
        Google::fixture_on(f._directory.path(), &f.peer.issuer, Some(vault)).unwrap_err(),
        Error::KeychainUnavailable
    );
    // Nothing moved: the file still serves file storage.
    assert_eq!(std::fs::read(path.join("accounts.json")).unwrap(), before);
    assert!(f.auth.accounts().unwrap()[0].connected);
    #[cfg(feature = "keychain")]
    for service in ["", "bad\nservice"] {
        assert_eq!(
            ChatGpt::with_storage(&path, "Example App", Storage::keychain(service)).unwrap_err(),
            Error::Configuration
        );
    }
}

#[tokio::test]
async fn google_keeps_its_tokens_in_the_keychain_apart_from_chatgpt() {
    let (f, vault) = keychain_fixture().await;
    f.login().await;
    let chatgpt = vault.names();
    let google =
        Google::fixture_on(f._directory.path(), &f.peer.issuer, Some(vault.clone())).unwrap();
    f.peer.wire.lock().unwrap().scope = Some(super::google::CLOUD.into());
    let id = super::google::consent(&f, &google, None).await.unwrap().id;
    assert_no_secret_on_disk(f._directory.path());
    let added: Vec<_> = vault
        .names()
        .into_iter()
        .filter(|name| !chatgpt.contains(name))
        .collect();
    assert_eq!(added.len(), 3);
    let host = |name: &str| name.split(':').nth(1).unwrap().to_owned();
    assert_ne!(host(&added[0]), host(&chatgpt[0]));
    let store = Store::new(&f._directory.path().join("google"), Some(vault.clone())).unwrap();
    let mut data: Data = store.read().unwrap();
    data.accounts
        .get_mut(&id)
        .unwrap()
        .tokens
        .as_mut()
        .unwrap()
        .expires_at = 1;
    {
        let lease = store.lock().await.unwrap();
        store.write(&lease, &data).await.unwrap();
    }
    assert_eq!(
        google.access_token(&id).await.unwrap().expose_secret(),
        "access-rotated"
    );
    assert_no_secret_on_disk(f._directory.path());
    assert_eq!(google.sign_out(&id).await.unwrap(), SignOut::Revoked);
    assert_eq!(
        f.peer.wire.lock().unwrap().forms.last().unwrap()["token"],
        "refresh-rotated"
    );
    assert_eq!(vault.names(), chatgpt);
}

/// The system keychain itself, which the CI does not offer. On macOS:
/// `cargo test --all-features -- --ignored the_system_keychain`. On Linux,
/// inside an unlocked Secret Service session (for instance gnome-keyring
/// under `dbus-run-session`); on Windows, as a signed-in user.
#[cfg(feature = "keychain")]
#[tokio::test]
#[ignore = "writes to the system keychain"]
async fn the_system_keychain_keeps_and_forgets_the_tokens() {
    let service = format!("roomkit-auth-test-{}", uuid::Uuid::new_v4().simple());
    let f = Fixture::open(|path| {
        ChatGpt::with_storage(path, "Example App", Storage::keychain(service.clone()))
    })
    .await;
    let account = f.login().await;
    assert_no_secret_on_disk(f._directory.path());
    f.expire(&account.id).await;
    assert_eq!(
        f.auth
            .access_token(&account.id)
            .await
            .unwrap()
            .expose_secret(),
        "access-rotated"
    );
    let data = f.auth.inner.store.read().unwrap();
    let host = host_key(&data.host).unwrap();
    let names = data.accounts[&account.id]
        .tokens
        .as_ref()
        .unwrap()
        .entries()
        .unwrap()
        .names(&host);
    let keyring = crate::vault::Keyring::new(service.clone());
    assert!(
        names
            .iter()
            .all(|name| keyring.get(name).unwrap().is_some())
    );
    // A secret over the Windows limit, through the real store.
    let directory = tempfile::tempdir().unwrap();
    let store = Store::new(&directory.path().join("auth"), Some(Arc::new(keyring))).unwrap();
    let mut long = store.read().unwrap();
    let mut record = data.accounts[&account.id].clone();
    record.tokens = Some(Tokens::new(
        Secret("a".repeat(6000)),
        Secret("r".into()),
        Secret("i".into()),
        1,
        Vec::new(),
    ));
    long.accounts.insert(record.id.clone(), record);
    {
        let lease = store.lock().await.unwrap();
        store.write(&lease, &long).await.unwrap();
        let mut read = store.read().unwrap();
        let tokens = read.accounts.get_mut(&account.id).unwrap();
        let tokens = tokens.tokens.as_mut().unwrap();
        assert_eq!(tokens.entries().unwrap().access, 3);
        store.load(&long.host, tokens).await.unwrap();
        assert_eq!(tokens.access().unwrap().expose_secret().len(), 6000);
        long.accounts.clear();
        store.write(&lease, &long).await.unwrap();
    }
    f.auth.remove_account(&account.id).await.unwrap();
    let keyring = crate::vault::Keyring::new(service);
    assert!(
        names
            .iter()
            .all(|name| keyring.get(name).unwrap().is_none())
    );
}
