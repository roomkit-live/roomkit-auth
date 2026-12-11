# Changelog

## 0.2.0

- Keychain storage, behind the `keychain` feature: `ChatGpt::with_storage` and
  `Google::with_storage` with `Storage::keychain(service)` keep the tokens in the macOS
  Keychain, Windows Credential Manager or the Linux Secret Service, and in
  `accounts.json` only what is not secret. Opening moves a file's tokens into the
  keychain; a keychain that cannot store an entry is `Error::KeychainUnavailable`, with
  no fallback to the file. Windows is supported with keychain storage. On Linux and the
  BSDs, the feature links libdbus. File storage, still the default, writes the same
  files as before.
- Python bindings, the `roomkit-auth` package (module `roomkit_auth`, built from
  `bindings/python` with the `accounts` and `keychain` features only): the ChatGPT sign-in for asyncio
  programs, with an exception per error, type stubs, and a cancelled `wait()` that
  cancels the sign-in. `ChatGpt(..., keychain=service)` keeps the tokens in the
  system keychain (`KeychainUnavailableError` when it cannot). Install the package with `python -m pip install roomkit-auth==0.2.0`.

- `MicrosoftEntra`, behind the `microsoft-entra` feature: the identity of a Microsoft
  Entra application for a server process, proved by a client secret or a certificate,
  and a renewed token for its scope, asked as MSAL for Python asks it.

- `GoogleCloud::application_default` finds Application Default Credentials as google-auth
  finds them: a key, a user's credentials, a borrowed account, or the metadata server;
  `borrowing` borrows a service account. External accounts are not taken yet.

- `GoogleCloud`, behind the `google-cloud` feature: the identity of a service-account
  key for a server process, and a renewed token for the `cloud-platform` scope. The
  account sign-in is the default `accounts` feature.

- Connect Google accounts using an installed application OAuth client, renew Gemini API access and revoke grants.

- Sign in from another computer with `SignIn::remote()`: open the authorization
  link there and submit its complete callback URL. The same PKCE and identity
  checks apply, and copied links omit retained identity tokens and email hints.

## 0.1.0

- Sign in with ChatGPT for local applications: browser consent on a loopback
  callback, verified identity and one entry per registration.
- Token refresh with rotation under a cross-process lock, revocation, and
  account-specific model discovery.
- `sign_out` keeps an account for reauthorization; `remove_account` deletes it.
- `sign_in(Some(id))` asks for consent again when an account lacks plan usage.
