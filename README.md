# RoomKit Auth

**Browser sign-in for local Rust applications using ChatGPT or Google.**

[![CI](https://github.com/roomkit-live/roomkit-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/roomkit-live/roomkit-auth/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/roomkit-auth)](https://crates.io/crates/roomkit-auth)
[![docs.rs](https://img.shields.io/docsrs/roomkit-auth)](https://docs.rs/roomkit-auth)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/roomkit-live/roomkit-auth/blob/main/LICENSE)
[![MSRV: 1.92](https://img.shields.io/badge/MSRV-1.92-orange.svg)](https://github.com/roomkit-live/roomkit-auth/blob/main/Cargo.toml)

RoomKit Auth implements [Sign in with ChatGPT](https://developers.openai.com/siwc/token-sharing-open-source)
for applications that run on the user's own machine. The person approves your
application in their browser, and your application gets an access token for
OpenAI's Responses API that draws on their ChatGPT plan. You need no OpenAI API
key or client secret, and your application gets no access to their ChatGPT
conversations.

The crate handles the parts that are easy to get wrong: registering your
application, verifying who signed in, storing credentials safely, renewing
tokens and revoking them. Your application keeps the rest: opening the browser,
its interface and the model requests.

The crate was written for
[RoomKit](https://github.com/roomkit-live/roomkit) applications but does not
depend on RoomKit: it works in any Rust application that uses Tokio. A Python
package wraps its ChatGPT sign-in for asyncio programs: see [Python](#python).

> **Early development.** The API may change before 1.0. OpenAI's flow also has
> [preview limitations](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations)
> and [conditions](#openais-conditions) your application must follow.

## Google accounts and Gemini

Register your application once in Google Cloud as a **Desktop app** OAuth client.
Pass its client ID and installed-app client secret to `Google::new`. A native
client cannot keep this published credential confidential. Each user authorizes
access in the browser with PKCE. `Google::sign_in`, `SignIn::remote`,
`Google::accounts`, `Google::access_token` and `Google::sign_out` handle the
account lifecycle and use separate private storage from ChatGPT.

For the Gemini Developer API, send the access token as a bearer token to
`generativelanguage.googleapis.com` and supply the user's quota project in
`x-goog-user-project`. Enable the Generative Language API on that project
and grant the user permission to consume its services. See Google's
[Gemini OAuth guide](https://ai.google.dev/gemini-api/docs/oauth).

## Google Cloud identities for servers

The `google-cloud` feature gives the identity a server process calls Google
Cloud APIs as, such as Gemini on Vertex AI, with no browser and no storage:
`GoogleCloud::service_account(contents, client)` reads a service-account key
file's contents, `GoogleCloud::application_default(client)` finds
Application Default Credentials as google-auth finds them (the file
`GOOGLE_APPLICATION_CREDENTIALS` names, gcloud's file, the metadata server),
`borrowing(email)` borrows a service account with either, and
`access_token()` returns a token for the `cloud-platform` scope. The key signs an assertion that Google's token
endpoint exchanges for the token, which is kept until shortly before it
expires. This follows Google's
[OAuth 2.0 for server to server applications](https://developers.google.com/identity/protocols/oauth2/service-account)
as google-auth implements it. The feature needs neither `jsonwebtoken` nor a C
compiler: it signs with ring.

```toml
roomkit-auth = { version = "0.1", default-features = false, features = ["google-cloud"] }
```

The browser sign-in of ChatGPT and Google accounts is the default `accounts`
feature.

## Microsoft Entra identities for servers

The `microsoft-entra` feature gives the identity a server process calls
Microsoft APIs as, such as a Teams bot calling the Bot Framework, through
Microsoft Entra's client credentials:
`MicrosoftEntra::client_secret(application, secret, client)` proves the
application with its client secret, `MicrosoftEntra::certificate(application,
certificate, client)` with a certificate's signed assertion, and
`access_token()` returns a token for the application's scope. The tenant's
OpenID configuration names the token endpoint; a token is kept while five
minutes or more of it are left. This follows Microsoft's
[client credentials flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow)
as MSAL for Python asks it. A refusal names Entra's error code and
description, which say why the application was refused; no failure holds a
URL, a token or a secret.

```toml
roomkit-auth = { version = "0.1", default-features = false, features = ["microsoft-entra"] }
```

## When it fits

It fits an open-source or locally hosted application, such as a command-line tool
or a desktop application. The browser may run on the same machine or on another
computer when using the manual callback described below.

It does not fit:

- **a paid or remotely hosted application:** OpenAI asks you to complete its
  [interest form](https://openai.com/form/sign-in-with-chatgpt-interest/) first;
- **Windows with file storage:** `ChatGpt::new` returns `Error::Storage`, because
  the crate cannot check there who may read the directory. Keychain storage works
  on Windows: see [Storage](#storage).

## Install

```sh
cargo add roomkit-auth
cargo add tokio --features macros,rt
```

This needs Rust 1.92 or newer and a C compiler for the cryptography libraries.
For [keychain storage](#storage), add the `keychain` feature
(`cargo add roomkit-auth --features keychain`). On Linux and the BSDs it links
libdbus, so building needs its headers and pkg-config: `libdbus-1-dev` and
`pkg-config` on Debian and Ubuntu, `dbus-devel` on Fedora.

## Quick start

This complete program signs in once, then reuses the saved account on later runs.
Your application opens the browser itself: the crate only gives it the URL.

```rust,no_run
use roomkit_auth::ChatGpt;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A private directory of your application, and its actual name, which people
    // see when they approve it.
    let auth = ChatGpt::new("/path/to/app-state/auth", "Example App")?;

    // Use the saved account if it is ready. Otherwise sign in, passing a saved
    // account's ID so that it keeps its registration.
    let account = match auth.accounts()?.into_iter().next() {
        Some(account) if account.connected && account.plan_usage => account,
        saved => {
            let sign_in = auth.sign_in(saved.as_ref().map(|a| a.id.as_str())).await?;
            // A local URL. Open it in the user's browser, or show it to them.
            println!("Continue with ChatGPT: {}", sign_in.url());
            sign_in.wait().await?
        }
    };

    for model in auth.models(&account.id).await? {
        println!("{} ({})", model.name, model.id);
    }

    // Call this before each model request, including tool rounds: it renews the
    // token when needed.
    let token = auth.access_token(&account.id).await?;
    let (bearer, root) = (token.expose_secret(), roomkit_auth::CHATGPT_API_ROOT);
    println!("Token ready, {} bytes. Send it to {root} and nowhere else.", bearer.len());
    Ok(())
}
```

Three things to know when you adapt it:

- **The directory must be private.** `ChatGpt::new` creates it with mode `0700` if
  it is missing, and refuses an existing one that group or others can access. So
  use a dedicated directory inside your application's state directory, not a
  shared one such as `~/.config`.
- **Credentials can stop working.** `access_token` then returns
  `Error::SignInRequired` or `Error::Identity`: call `sign_in(Some(id))`.
- **People can refuse plan usage.** Plan usage is the permission to make requests
  on their ChatGPT plan, and they can sign in without granting it. `wait()` still
  succeeds, with `account.plan_usage` set to `false`, and `models` and
  `access_token` return `Error::PlanUsageRequired`. Use `sign_in(Some(id))` to ask
  again: `sign_in(None)` would create another registration.

### Sign in from another computer

For an SSH session, obtain `let remote = sign_in.remote()` and show `remote.url()`
instead of the loopback start URL. Open it in the laptop's browser. After consent,
the browser redirects to `127.0.0.1` and may show a connection error. Copy the
complete URL from its address bar into a private input in the host application,
then call `remote.submit_callback(&callback_url)` and await `sign_in.wait()`.

The callback contains a one-use authorization code, not an access or refresh
token. It must match the attempt's callback address and state. The original PKCE,
nonce, client ID and identity checks still apply. Invalid pasted URLs leave the
attempt open; a valid callback can be submitted once. Dropping the sign-in or its
wait future cancels the attempt, which otherwise expires after ten minutes.
The copied authorization link omits saved identity tokens and email hints, so
returning users select the account in the browser. Hosts must keep both URLs out
of logs and callback submissions out of conversation history.

To try the flow from a clone of this repository, run
`cargo run --example sign_in -- ~/.local/state/roomkit-auth-example`, with a path
that does not exist yet. It signs in for real and lists your models. The automated
tests never contact OpenAI: they use a local fake issuer and a clearly marked,
public test signing key.

## Python

The `roomkit-auth` Python package, module `roomkit_auth`, wraps the ChatGPT
sign-in for asyncio programs, on Python 3.12 or newer. Its
native extension is this crate with the `accounts` and `keychain` features only, so it
holds no Google Cloud or Microsoft Entra identity. The release includes wheels for Linux x86_64, macOS arm64 and Windows x86_64.
On Windows, use `keychain=service` for account storage. Building from source needs Rust 1.92 or newer and a C compiler.

```sh
python -m pip install roomkit-auth==0.2.0
```

The quick start above, in Python:

```python
import asyncio
import webbrowser

import roomkit_auth


async def main() -> None:
    auth = roomkit_auth.ChatGpt("/path/to/app-state/auth", "Example App")
    saved = next(iter(auth.accounts()), None)
    if saved and saved.connected and saved.plan_usage:
        account = saved
    else:
        sign_in = await auth.sign_in(saved.id if saved else None)
        webbrowser.open(sign_in.url)  # or show it, under "Continue with ChatGPT"
        account = await sign_in.wait()

    for model in await auth.models(account.id):
        print(f"{model.name} ({model.id})")

    # Before each model request, tool rounds included: it renews the token.
    token = await auth.access_token(account.id)
    print(f"Token ready, {len(token)} characters, for {roomkit_auth.CHATGPT_API_ROOT}")


asyncio.run(main())
```

| Python | Rust |
| --- | --- |
| `ChatGpt(directory, app_name)` | `ChatGpt::new`. A relative directory is resolved when opened. |
| `ChatGpt(directory, app_name, keychain=service)` | `ChatGpt::with_storage` with `Storage::keychain(service)`: tokens in the system keychain. Opening blocks (it probes the keychain): open at startup or off the event loop. |
| `accounts() -> list[Account]` | `accounts()`. `Account` is a frozen dataclass: `id`, `email`, `connected`, `plan_usage`. |
| `await sign_in(account=None) -> SignIn` | `sign_in` |
| `SignIn.url`, `SignIn.remote_url` | `url()`, `remote().url()` |
| `SignIn.submit_callback(url)` | `remote().submit_callback(url)` |
| `await SignIn.wait() -> Account` | `wait()`, once per sign-in |
| `SignIn.cancel()` | dropping the `SignIn` |
| `await access_token(account) -> str` | `access_token(id)` |
| `await models(account) -> list[Model]` | `models(id)`. `Model` is a frozen dataclass: `id`, `name`. |
| `await sign_out(account)`, `await remove_account(account)` | the same; `"revoked"` or `"local_only"` |

Cancelling the task that awaits `wait()`, calling `cancel()`, or dropping the
`SignIn` before `wait()` cancels the sign-in and stops its listener; a renewal
or a revocation that has started still finishes its storage work. The token is
the only secret that reaches Python, and Python cannot clear a string's memory:
keep it for the request, send it to `CHATGPT_API_ROOT` only, and never log it.
No exception, `repr` or log line of the package holds a token or a URL.

Each error is an exception, all of them `AuthError`s with the crate's message:

| Exception | Crate error |
| --- | --- |
| `SignInRequiredError` | `SignInRequired` |
| `IdentityError`, a `SignInRequiredError` | `Identity` |
| `PlanUsageRequiredError` | `PlanUsageRequired` |
| `SignInDeniedError` | `Denied` |
| `SignInTimeoutError` | `Timeout` |
| `SignInCancelledError` | `Cancelled` |
| `InvalidCallbackError` | `InvalidCallback` |
| `ConfigurationError` | `Configuration` |
| `StorageError` | `Storage` |
| `KeychainUnavailableError` | `KeychainUnavailable` |
| `BusyError` | `Busy` |
| `AccountLimitError` | `AccountLimit` |
| `NetworkError`, a `ServiceError` | `Network` |
| `HttpError`, a `ServiceError`, with `status` | `Http(status)` |
| `ProtocolError`, a `ServiceError` | `Protocol` |
| `ForkedProcessError` | none: a call in a process forked after its parent's first call |

`make python-check` builds the wheel and tests it installed, against a local fake
issuer; it needs [uv](https://docs.astral.sh/uv/).

## How it works

1. `sign_in` starts a listener on `127.0.0.1` and returns a local URL, which your
   application opens in the browser or shows to the person.
2. That URL redirects to OpenAI. The person signs in and approves your application
   under the name you gave, which they can edit. On a first sign-in, OpenAI issues
   a client ID for your application: this is a *registration*.
3. OpenAI sends the browser back to the listener. The crate exchanges the code for
   tokens, verifies the identity in the signed ID token and saves the account, and
   `wait()` returns it.
4. Before each model request, `access_token` returns a valid access token. When it
   renews one, OpenAI also replaces the refresh token, and the crate saves the new
   one under a lock that processes sharing the directory respect.

## Make a model request

The crate stops at the token. Send model requests to the
[Responses API](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference)
yourself, with `store: false` and `stream: true`, as this flow requires. The root
is `roomkit_auth::CHATGPT_API_ROOT`, and `$ACCESS_TOKEN` stands for
`token.expose_secret()`:

```sh
curl --no-buffer https://api.openai.com/v1/responses \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "<id from auth.models()>",
    "input": [{"role": "user", "content": "Hello"}],
    "store": false,
    "stream": true
  }'
```

Which models exist depends on the signed-in account, so list them with
`models()` instead of hard-coding one. OpenAI documents the [errors these requests
can return](https://developers.openai.com/siwc/token-sharing-open-source/errors-and-recovery),
such as a 403 when plan usage is unavailable for the user and a 429 at the usage
limit, and what to do about each.

## API overview

| Call | What it does |
| --- | --- |
| `ChatGpt::new(directory, app_name)` | Opens the private directory, creating it if needed. No network access. |
| `ChatGpt::with_storage(directory, app_name, storage)` | The same, keeping tokens where `storage` says: see [Storage](#storage). |
| `accounts()` | Lists saved accounts, including signed-out ones. Never returns tokens. |
| `sign_in(None)` | Adds an account through the browser, or updates it if that registration is already saved. |
| `sign_in(Some(id))` | Signs in again to a saved account. If it lacks plan usage, OpenAI asks the person to approve again. |
| `access_token(id)` | Returns a valid bearer token, renewing it when it is about to expire. |
| `models(id)` | Lists the models the service shows for this account, in its order. |
| `sign_out(id)` | Tries to revoke the application's access, then clears the tokens in any case. Keeps the account for a later sign-in. |
| `remove_account(id)` | Tries to revoke the application's access, then deletes everything stored for the account. |

`sign_in` returns a `SignIn`. Open `url()`, then await `wait()`, which returns the
`Account` once it is verified and stored. Dropping a `SignIn` cancels it, and it
expires after ten minutes.

`sign_out` and `remove_account` return `SignOut::Revoked`, or `SignOut::LocalOnly`
if OpenAI did not confirm the revocation. In that case, tell the person they can
disconnect the application in their ChatGPT settings.

An `Account` is one registration: a verified ChatGPT login together with the
client ID OpenAI issued for it. Signing in again under the same registration
updates it and keeps its ID. One login can have several, for example one per
ChatGPT workspace, and they can share an email address. So save `Account::id` in
your configuration to refer to an account, and use `email` only as a label. One
directory holds up to 64 accounts.

The [API documentation](https://docs.rs/roomkit-auth) has the details.

## Handle errors

Show errors with `{error}`: returning one from `main`, as the quick start does,
prints only its name. Every message is safe to show to the user: none contains a
token, a URL or a response from the service. The enum may grow, so keep a catch-all
arm.

| Error | What it means | What to do |
| --- | --- | --- |
| `SignInRequired` | The account is signed out, its token can no longer be used, or it does not exist. | Check `accounts()`, then `sign_in(Some(id))` or `sign_in(None)`. |
| `PlanUsageRequired` | The person did not grant plan usage, or a renewal no longer includes it. | `sign_in(Some(id))` if they choose to enable it. |
| `Identity` | The signed-in identity could not be verified. | Sign in again. |
| `Denied` | The person declined in the browser. | Offer a new attempt. |
| `Timeout` | The sign-in was not finished within ten minutes. | Offer a new attempt. |
| `Cancelled` | The account changed during the sign-in: it was removed or signed out, or its token was renewed. | Offer a new attempt. |
| `AccountLimit` | The directory holds 64 accounts, so `sign_in(None)` is refused. | `sign_in(Some(id))` for a saved account, or `remove_account` to free a place. Signing out does not free one. |
| `Storage` | The directory or a file in it is open to group or others, is a symlink, is corrupt or cannot be written, or file storage was chosen on Windows. | Check the modes (`0700` directory, `0600` files) and that `accounts.json` comes from this crate. |
| `Busy` | Another task or process held the credential lock for 30 seconds. | Try again. |
| `Network` | The service could not be reached, or the local listener could not start. | Try again later. |
| `Http(status)` | The service refused the request. | Try again later after a 5xx or a 429. After another 4xx, do not repeat the same request. |
| `Protocol` | The service answered in an unexpected way. | Try again later. |
| `Configuration` | The application name is empty, over 100 bytes or contains control characters, or the system setup is invalid. | Fix the configuration. |
| `KeychainUnavailable` | With keychain storage: no keychain can store an entry (no Secret Service, an SSH session), it is locked, or access was refused. | Ask the person to unlock it, or open the directory with file storage and tell them. |

## Storage

An account manager keeps its accounts in `accounts.json`, in the directory you
choose, next to the lock file `accounts.lock`. Where the tokens go is chosen when
it is opened:

- **File, the default** (`ChatGpt::new`, or `Storage::File`): the tokens are in
  `accounts.json` with the rest, unencrypted. Unix only.
- **System keychain**, with the `keychain` feature:
  `ChatGpt::with_storage(directory, app_name, Storage::keychain("com.example.app"))`,
  and `Google::with_storage` likewise. The tokens go to the macOS Keychain,
  Windows Credential Manager or the Secret Service on Linux, under the service
  name you give, such as your application's reverse-DNS identifier.

On the keychain, `accounts.json` keeps only what is not secret: each account's ID,
email, issuer, subject, the client ID OpenAI issued, its revision, the tokens'
expiry and scopes, and where the keychain holds them. `accounts()` reads it alone,
without the keychain. The lock stays too: OpenAI replaces the refresh token on
every renewal, so processes must still take turns to renew one.

**Entries.** Each account's access, refresh and ID tokens are entries named
`roomkit-auth:<host>:<generation>:<access|refresh|id>:<n>` under your service. The
host is the directory's own random ID, so two directories on one service never
share an entry. Windows Credential Manager holds at most 2560 bytes per entry and
an ID token can be longer, so each token is split into entries of 2048 bytes,
whose count the file records. New tokens go to a new generation; the file then
names it, and the previous generation is deleted after. The file therefore always
names complete entries: a crash at any point leaves the account usable, at worst
with an unnamed generation left behind in the keychain.

**Opening.** Opening on the keychain writes and deletes an entry to check that the
keychain works. If `accounts.json` still holds tokens from file storage, it moves
them into the keychain and rewrites the file without them, under the lock. The
reverse is never automatic: file storage cannot reach the keychain, and reads an
account whose tokens are there as signed out, leaving its entries named. Open a
directory with one storage only.

**No fallback.** When no keychain can store an entry, opening returns
`Error::KeychainUnavailable` and moves no token. The crate never falls back to the
file by itself: your application may open the directory with `Storage::File`
instead, and should tell the person their tokens are then kept in a file.

**Missing entries.** Entries that are missing or cannot be read, for example
deleted by the person or refused at a prompt, make `access_token` return
`SignInRequired`. `accounts()`, which reads the file alone, still lists the account
as connected until it signs in again or out. `sign_out` then returns
`SignOut::LocalOnly`, since revoking the grant needs its refresh token.

**Blocking.** Keychain calls block, and macOS may ask the person to allow access,
for instance after your application's code signature changes. Opening makes them
on the calling thread, so open the manager at startup or on a blocking thread.
The other methods make them on Tokio's blocking pool, never on the async executor.

**Platforms.**

- macOS: the login keychain. It may be locked in an SSH session, which gives
  `KeychainUnavailable`.
- Windows: Credential Manager. File storage stays refused there, because the crate
  cannot read the directory's access list; keychain storage takes the directory
  without checking it. Keep the directory in the user's profile, such as under
  `%LOCALAPPDATA%`, whose inherited access list keeps other users out: the file
  holds no token, but it names the accounts.
- Linux and the BSDs: the Secret Service (GNOME Keyring, KWallet, KeePassXC),
  through libdbus. A headless or SSH session usually has none, which gives
  `KeychainUnavailable`.

## Credentials and security

With file storage, credentials are stored **unencrypted** in `accounts.json`; with
keychain storage, the tokens are in the keychain and the file holds none. On Unix,
in either case, the crate creates the directory with mode `0700` and its files with
mode `0600`. It refuses symlinks, and any directory or file whose mode gives group
or others access; it checks the mode, not the owner. Writes are atomic, and
processes sharing a directory take turns through the lock.

- Keep the directory out of projects, source control, logs and shared backups.
- Keep the `SignIn::url` address out of logs. It holds no token, but anyone who
  reads it while the attempt is pending can interfere with that attempt.
- Send tokens only to `CHATGPT_API_ROOT`.

`Secret`, the token type, hides its value in `Debug`, implements no serialization
trait and clears its memory on drop. A refresh or a revocation that has started
finishes its storage work even if the caller is cancelled.

Report vulnerabilities privately, as described in
[SECURITY.md](https://github.com/roomkit-live/roomkit-auth/blob/main/SECURITY.md).

## OpenAI's conditions

This crate's license covers its code, not access to OpenAI's service. RoomKit
Auth is an independent project, not affiliated with or endorsed by OpenAI. Your
application is responsible for following OpenAI's terms:

- OpenAI documents this flow as ChatGPT plan usage [for open-source and locally
  hosted apps](https://developers.openai.com/siwc/token-sharing-open-source).
- The flow has [preview limitations](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations)
  on the fields, tools and inputs it accepts.
- Label the sign-in action **Continue with ChatGPT**, as the
  [UI/UX guidelines](https://developers.openai.com/siwc/ui-ux-guidelines) say.

What an account can do depends on its plan, its granted scopes and the models
available to it. The crate does not promise eligibility or a fixed model list.

## Contributing

Bug reports, documentation and fixes are welcome: see
[CONTRIBUTING.md](https://github.com/roomkit-live/roomkit-auth/blob/main/CONTRIBUTING.md),
the [Code of Conduct](https://github.com/roomkit-live/roomkit-auth/blob/main/CODE_OF_CONDUCT.md)
and the [changelog](https://github.com/roomkit-live/roomkit-auth/blob/main/CHANGELOG.md).

## License

[MIT](https://github.com/roomkit-live/roomkit-auth/blob/main/LICENSE)
