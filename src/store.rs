use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use fs2::FileExt;
use serde::{Deserialize, Serialize, Serializer, ser::SerializeStruct};
use zeroize::Zeroizing;

use crate::{
    Account, Error, Secret,
    secret::plain,
    vault::{Vault, VaultError},
};

/// Accounts one directory can hold.
pub(crate) const MAX_ACCOUNTS: usize = 64;
const FILE: &str = "accounts.json";
const LOCK: &str = "accounts.lock";
const MAX_FILE: usize = 2 * 1024 * 1024;
/// Bytes per keychain entry, under the 2560 bytes of a Windows credential.
pub(crate) const CHUNK: usize = 2048;
/// Entries per secret: 32 KiB, the longest token a grant may carry.
const MAX_CHUNKS: u8 = 16;
/// The secrets of a grant, in the order the file counts their entries.
const KINDS: [&str; 3] = ["access", "refresh", "id"];
/// The entry an opening writes and deletes to learn that the keychain works.
pub(crate) const PROBE: &str = "roomkit-auth:probe";

/// The private directory of one account manager. In keychain mode the
/// tokens' secrets live in the vault and the file keeps the rest.
#[derive(Clone, Debug)]
pub(crate) struct Store {
    path: PathBuf,
    vault: Option<Arc<dyn Vault>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Data {
    version: u32,
    pub host: String,
    pub accounts: BTreeMap<String, Record>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub id: String,
    pub client_id: String,
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub revision: String,
    pub tokens: Option<Tokens>,
}

/// A grant. Its secrets may still be in the keychain: [`Store::load`] reads
/// them, and until then the accessors answer [`Error::SignInRequired`].
#[derive(Clone, Deserialize)]
#[serde(try_from = "StoredTokens")]
pub(crate) struct Tokens {
    pub expires_at: u64,
    pub scopes: Vec<String>,
    secrets: Secrets,
}

#[derive(Clone)]
enum Secrets {
    /// In memory, and in the keychain entries named if they are already there.
    Held {
        access: Secret,
        refresh: Secret,
        id: Secret,
        entries: Option<Entries>,
    },
    /// In the keychain entries named, not read yet.
    Stored(Entries),
}

/// Where a grant's secrets are in the keychain: one generation of entries,
/// and how many entries each secret spans.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entries {
    pub generation: String,
    pub access: u8,
    pub refresh: u8,
    pub id: u8,
}

/// The file's tokens: their secrets in clear (file mode) or the entries that
/// hold them (keychain mode), never both.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredTokens {
    #[serde(default, deserialize_with = "plain::optional")]
    access: Option<Secret>,
    #[serde(default, deserialize_with = "plain::optional")]
    refresh: Option<Secret>,
    #[serde(default, deserialize_with = "plain::optional")]
    id: Option<Secret>,
    expires_at: u64,
    scopes: Vec<String>,
    #[serde(default)]
    keychain: Option<Entries>,
}

impl TryFrom<StoredTokens> for Tokens {
    type Error = &'static str;

    fn try_from(stored: StoredTokens) -> Result<Self, Self::Error> {
        let secrets = match (stored.access, stored.refresh, stored.id, stored.keychain) {
            (Some(access), Some(refresh), Some(id), None) => Secrets::Held {
                access,
                refresh,
                id,
                entries: None,
            },
            (None, None, None, Some(entries)) if entries.valid() => Secrets::Stored(entries),
            _ => return Err("invalid tokens"),
        };
        Ok(Self {
            expires_at: stored.expires_at,
            scopes: stored.scopes,
            secrets,
        })
    }
}

/// Field for field what earlier versions wrote, so that a file-mode file
/// comes back byte for byte; the entries only when the keychain holds them.
impl Serialize for Tokens {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut fields = serializer.serialize_struct("Tokens", 5)?;
        match &self.secrets {
            Secrets::Held {
                access,
                refresh,
                id,
                entries: None,
            } => {
                fields.serialize_field("access", access.expose_secret())?;
                fields.serialize_field("refresh", refresh.expose_secret())?;
                fields.serialize_field("id", id.expose_secret())?;
                fields.serialize_field("expires_at", &self.expires_at)?;
                fields.serialize_field("scopes", &self.scopes)?;
            }
            Secrets::Held {
                entries: Some(entries),
                ..
            }
            | Secrets::Stored(entries) => {
                fields.serialize_field("expires_at", &self.expires_at)?;
                fields.serialize_field("scopes", &self.scopes)?;
                fields.serialize_field("keychain", entries)?;
            }
        }
        fields.end()
    }
}

impl Data {
    /// Find the entry for a new sign-in: the one its registration already has,
    /// which keeps its local ID, or a new one if there is room. A registration
    /// is the verified subject with the issued client ID: a subject does not
    /// identify a workspace, so one login can hold several.
    pub fn place(&self, mut record: Record) -> Result<Record, Error> {
        let saved = self.accounts.values().find(|saved| {
            saved.issuer == record.issuer
                && saved.subject == record.subject
                && saved.client_id == record.client_id
        });
        match saved {
            Some(saved) => record.id = saved.id.clone(),
            None if self.accounts.len() >= MAX_ACCOUNTS => return Err(Error::AccountLimit),
            None => {}
        }
        Ok(record)
    }

    /// Whether a secret is in memory but in no keychain entry: one read from a
    /// file-mode file, or one just granted.
    fn unstored(&self) -> bool {
        self.accounts.values().any(|record| {
            record
                .tokens
                .as_ref()
                .is_some_and(|tokens| matches!(tokens.secrets, Secrets::Held { entries: None, .. }))
        })
    }

    fn generations(&self) -> impl Iterator<Item = &Entries> {
        self.accounts
            .values()
            .filter_map(|record| record.tokens.as_ref()?.entries())
    }
}

impl Record {
    pub fn account(&self) -> Account {
        Account {
            id: self.id.clone(),
            email: self.email.clone(),
            connected: self.tokens.is_some(),
            plan_usage: self.tokens.as_ref().is_some_and(Tokens::plan_usage),
        }
    }
}

impl Tokens {
    pub fn new(
        access: Secret,
        refresh: Secret,
        id: Secret,
        expires_at: u64,
        scopes: Vec<String>,
    ) -> Self {
        Self {
            expires_at,
            scopes,
            secrets: Secrets::Held {
                access,
                refresh,
                id,
                entries: None,
            },
        }
    }

    pub fn plan_usage(&self) -> bool {
        ["resource.invoke", "chatgpt.tokens.use.direct"]
            .iter()
            .all(|required| self.scopes.iter().any(|scope| scope == required))
    }

    pub fn access(&self) -> Result<&Secret, Error> {
        self.held().map(|(access, _, _)| access)
    }

    pub fn refresh(&self) -> Result<&Secret, Error> {
        self.held().map(|(_, refresh, _)| refresh)
    }

    pub fn id(&self) -> Result<&Secret, Error> {
        self.held().map(|(_, _, id)| id)
    }

    /// The keychain entries holding the secrets, if they are there.
    pub fn entries(&self) -> Option<&Entries> {
        match &self.secrets {
            Secrets::Held { entries, .. } => entries.as_ref(),
            Secrets::Stored(entries) => Some(entries),
        }
    }

    fn held(&self) -> Result<(&Secret, &Secret, &Secret), Error> {
        match &self.secrets {
            Secrets::Held {
                access,
                refresh,
                id,
                ..
            } => Ok((access, refresh, id)),
            Secrets::Stored(_) => Err(Error::SignInRequired),
        }
    }
}

impl Entries {
    fn valid(&self) -> bool {
        self.generation.len() == 32
            && self
                .generation
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && self.counts().iter().all(|n| (1..=MAX_CHUNKS).contains(n))
    }

    fn counts(&self) -> [u8; 3] {
        [self.access, self.refresh, self.id]
    }

    /// The names of every entry of this generation, in the order written.
    pub fn names(&self, host: &str) -> Vec<String> {
        KINDS
            .iter()
            .zip(self.counts())
            .flat_map(|(kind, count)| {
                (0..count).map(move |index| name(host, &self.generation, kind, index))
            })
            .collect()
    }
}

/// An entry's name: the store's own random host ID keeps two directories on
/// one keychain service apart, and each generation is new.
fn name(host: &str, generation: &str, kind: &str, index: u8) -> String {
    format!("roomkit-auth:{host}:{generation}:{kind}:{index}")
}

/// The host ID of a keychain-mode file, as it goes into entry names.
pub(crate) fn host_key(host: &str) -> Result<String, Error> {
    host.strip_prefix("urn:uuid:")
        .and_then(|uuid| uuid::Uuid::parse_str(uuid).ok())
        .map(|uuid| uuid.simple().to_string())
        .ok_or(Error::Storage)
}

/// Holding the file keeps the OS advisory lock, including across processes.
/// A keychain write shares it, so that the lock outlives a cancelled caller
/// until the write's blocking work ends.
pub(crate) struct Lease {
    file: Arc<fs::File>,
}

impl Store {
    /// Open the directory, creating it if needed. With a vault, check that it
    /// can store an entry, then move into it the secrets a file-mode file still
    /// holds, under the lock. Blocking: the vault and the lock are waited on.
    pub fn new(path: &Path, vault: Option<Arc<dyn Vault>>) -> Result<Self, Error> {
        let store = Self {
            path: path.into(),
            vault,
        };
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path).map_err(|_| Error::Storage)?;
        let metadata = fs::symlink_metadata(path).map_err(|_| Error::Storage)?;
        if !metadata.is_dir() || !store.private(&metadata) {
            return Err(Error::Storage);
        }
        if let Some(vault) = &store.vault {
            vault
                .set(PROBE, b"probe")
                .map_err(|_| Error::KeychainUnavailable)?;
            let _ = vault.delete(PROBE);
            if store.read()?.unstored() {
                let _lease = store.lock_blocking()?;
                let data = store.read()?;
                if data.unstored() {
                    store.write_now(&data)?;
                }
            }
        }
        Ok(store)
    }

    pub async fn lock(&self) -> Result<Lease, Error> {
        let file = self.lock_file()?;
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if try_lock(&file)? {
                    return Ok(Lease {
                        file: Arc::new(file),
                    });
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .map_err(|_| Error::Busy)?
    }

    /// [`Store::lock`] for a caller outside the async executor.
    fn lock_blocking(&self) -> Result<Lease, Error> {
        let file = self.lock_file()?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if try_lock(&file)? {
                return Ok(Lease {
                    file: Arc::new(file),
                });
            }
            if Instant::now() >= deadline {
                return Err(Error::Busy);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn lock_file(&self) -> Result<fs::File, Error> {
        let path = self.path.join(LOCK);
        self.check_file(&path)?;
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path).map_err(|_| Error::Storage)?;
        if !self.private(&file.metadata().map_err(|_| Error::Storage)?) {
            return Err(Error::Storage);
        }
        Ok(file)
    }

    /// Read the file alone: in keychain mode the secrets stay in the keychain
    /// until [`Store::load`].
    pub fn read(&self) -> Result<Data, Error> {
        let path = self.path.join(FILE);
        if !self.check_file(&path)? {
            return Ok(Data {
                version: 1,
                host: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                accounts: BTreeMap::new(),
            });
        }
        let file = fs::File::open(path).map_err(|_| Error::Storage)?;
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(MAX_FILE as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Storage)?;
        if bytes.len() > MAX_FILE {
            return Err(Error::Storage);
        }
        let data: Data = serde_json::from_slice(&bytes).map_err(|_| Error::Storage)?;
        if data.version != 1
            || data.accounts.len() > MAX_ACCOUNTS
            || !data.host.starts_with("urn:uuid:")
        {
            return Err(Error::Storage);
        }
        if self.vault.is_some() {
            host_key(&data.host)?;
        }
        Ok(data)
    }

    /// Read the secrets of tokens whose secrets are still in the keychain, off
    /// the async executor. Missing or unreadable entries, or a store without
    /// the keychain, leave the account signed out: [`Error::SignInRequired`].
    pub async fn load(&self, host: &str, tokens: &mut Tokens) -> Result<(), Error> {
        let Secrets::Stored(entries) = &tokens.secrets else {
            return Ok(());
        };
        let vault = self.vault.clone().ok_or(Error::SignInRequired)?;
        let host = host_key(host).map_err(|_| Error::SignInRequired)?;
        let entries = entries.clone();
        let (access, refresh, id, entries) = tokio::task::spawn_blocking(move || {
            let [access, refresh, id] = fetch(vault.as_ref(), &host, &entries)?;
            Ok::<_, Error>((access, refresh, id, entries))
        })
        .await
        .map_err(|_| Error::Cancelled)??;
        tokens.secrets = Secrets::Held {
            access,
            refresh,
            id,
            entries: Some(entries),
        };
        Ok(())
    }

    /// Write under the lease; readers see either complete version. In
    /// keychain mode this runs off the async executor, holding the lease until
    /// it ends even if the caller is cancelled meanwhile.
    pub async fn write(&self, lease: &Lease, data: &Data) -> Result<(), Error> {
        if self.vault.is_none() {
            return self.write_now(data);
        }
        let (store, data, lock) = (self.clone(), data.clone(), lease.file.clone());
        tokio::task::spawn_blocking(move || {
            let result = store.write_now(&data);
            drop(lock);
            result
        })
        .await
        .map_err(|_| Error::Cancelled)?
    }

    /// Blocking. In keychain mode the new secrets go to new entries first,
    /// then the file names them, then the entries it named before and names
    /// no more are deleted, best effort: a crash at any point leaves a file
    /// whose entries are all there. Entries the file currently names are
    /// never written over.
    fn write_now(&self, data: &Data) -> Result<(), Error> {
        let Some(vault) = &self.vault else {
            return self.persist(&serialize(data)?);
        };
        let previous = self.read()?;
        let host = host_key(&data.host)?;
        let mut stored = data.clone();
        let mut written = Vec::new();
        for tokens in stored
            .accounts
            .values_mut()
            .filter_map(|r| r.tokens.as_mut())
        {
            if let Secrets::Held {
                access,
                refresh,
                id,
                entries: None,
            } = &tokens.secrets
            {
                match put(vault.as_ref(), &host, [access, refresh, id], &mut written) {
                    Ok(entries) => tokens.secrets = Secrets::Stored(entries),
                    Err(error) => {
                        forget(vault.as_ref(), &written);
                        return Err(error);
                    }
                }
            }
        }
        if let Err(error) = serialize(&stored).and_then(|bytes| self.persist(&bytes)) {
            forget(vault.as_ref(), &written);
            return Err(error);
        }
        let kept: BTreeSet<&str> = stored.generations().map(|e| &*e.generation).collect();
        if let Ok(previous_host) = host_key(&previous.host) {
            for entries in previous.generations() {
                if !kept.contains(&*entries.generation) {
                    forget(vault.as_ref(), &entries.names(&previous_host));
                }
            }
        }
        Ok(())
    }

    fn persist(&self, bytes: &[u8]) -> Result<(), Error> {
        let path = self.path.join(FILE);
        self.check_file(&path)?;
        if bytes.len() > MAX_FILE {
            return Err(Error::Storage);
        }
        let mut temporary =
            tempfile::NamedTempFile::new_in(&self.path).map_err(|_| Error::Storage)?;
        temporary.write_all(bytes).map_err(|_| Error::Storage)?;
        temporary.as_file().sync_all().map_err(|_| Error::Storage)?;
        temporary.persist(path).map_err(|_| Error::Storage)?;
        // Windows cannot open a directory as a file to sync it.
        #[cfg(unix)]
        fs::File::open(&self.path)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error::Storage)?;
        Ok(())
    }

    fn check_file(&self, path: &Path) -> Result<bool, Error> {
        match fs::symlink_metadata(path) {
            Ok(metadata)
                if metadata.is_file()
                    && self.private(&metadata)
                    && metadata.len() <= MAX_FILE as u64 =>
            {
                Ok(true)
            }
            Ok(_) => Err(Error::Storage),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(Error::Storage),
        }
    }

    /// Unix: the mode gives group and others nothing. Elsewhere the crate
    /// cannot check access, so only keychain mode, whose file holds no secret,
    /// takes the directory.
    fn private(&self, metadata: &fs::Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode() & 0o077 == 0
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            self.vault.is_some()
        }
    }
}

/// Whether the lock was taken; `false` while another holds it.
fn try_lock(file: &fs::File) -> Result<bool, Error> {
    match file.try_lock_exclusive() {
        Ok(()) => Ok(true),
        // Windows reports contention as a lock violation, not as WouldBlock.
        Err(e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.raw_os_error() == fs2::lock_contended_error().raw_os_error() =>
        {
            Ok(false)
        }
        Err(_) => Err(Error::Storage),
    }
}

fn serialize(data: &Data) -> Result<Zeroizing<Vec<u8>>, Error> {
    serde_json::to_vec(data)
        .map(Zeroizing::new)
        .map_err(|_| Error::Storage)
}

/// Write a grant's secrets under a new generation, recording each name in
/// `written` before writing it, so that a failure can take them all back.
fn put(
    vault: &dyn Vault,
    host: &str,
    secrets: [&Secret; 3],
    written: &mut Vec<String>,
) -> Result<Entries, Error> {
    let generation = uuid::Uuid::new_v4().simple().to_string();
    let mut counts = [0; 3];
    for ((kind, secret), count) in KINDS.iter().zip(secrets).zip(&mut counts) {
        let bytes = secret.expose_secret().as_bytes();
        let chunks: Vec<&[u8]> = if bytes.is_empty() {
            vec![bytes]
        } else {
            bytes.chunks(CHUNK).collect()
        };
        *count = u8::try_from(chunks.len())
            .ok()
            .filter(|n| *n <= MAX_CHUNKS)
            .ok_or(Error::Storage)?;
        for (index, chunk) in (0..).zip(chunks) {
            let name = name(host, &generation, kind, index);
            written.push(name.clone());
            vault
                .set(&name, chunk)
                .map_err(|_| Error::KeychainUnavailable)?;
        }
    }
    let [access, refresh, id] = counts;
    Ok(Entries {
        generation,
        access,
        refresh,
        id,
    })
}

/// Read a generation back. Each secret's entries but the last are full, and
/// a missing, short or unreadable one fails the whole.
fn fetch(vault: &dyn Vault, host: &str, entries: &Entries) -> Result<[Secret; 3], Error> {
    let read = |kind: &str, count: u8| -> Result<Secret, Error> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(usize::from(count) * CHUNK));
        for index in 0..count {
            let chunk = vault
                .get(&name(host, &entries.generation, kind, index))
                .map_err(|VaultError| Error::SignInRequired)?
                .ok_or(Error::SignInRequired)?;
            let last = index + 1 == count;
            if chunk.len() > CHUNK || (!last && chunk.len() != CHUNK) {
                return Err(Error::SignInRequired);
            }
            bytes.extend_from_slice(&chunk);
        }
        String::from_utf8(std::mem::take(&mut *bytes))
            .map(Secret)
            .map_err(|error| {
                drop(Zeroizing::new(error.into_bytes()));
                Error::SignInRequired
            })
    };
    Ok([
        read(KINDS[0], entries.access)?,
        read(KINDS[1], entries.refresh)?,
        read(KINDS[2], entries.id)?,
    ])
}

/// Delete entries, best effort: one left behind holds a secret no file names.
fn forget(vault: &dyn Vault, names: &[String]) {
    for name in names {
        let _ = vault.delete(name);
    }
}
