//! How asking a token of Microsoft Entra fails.

/// A failure of a Microsoft Entra identity. It never holds a URL, a token
/// or a secret; a refusal holds what Entra named of it, its error code and
/// its description, which say why the application was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EntraError {
    /// The application, its secret, its certificate or its tenant cannot be
    /// used.
    #[error("Invalid Microsoft Entra configuration")]
    Configuration,
    /// A request got no answer, after its tries.
    #[error("Cannot reach Microsoft Entra; check your connection")]
    Network,
    /// The tenant's OpenID configuration was refused (a status of 400 to
    /// 499) or is no JSON: MSAL takes the authority for no authority.
    #[error("Microsoft Entra has no OpenID configuration for this authority")]
    NoAuthorityConfiguration,
    /// The tenant's OpenID configuration does not name an endpoint MSAL
    /// reads: `authorization_endpoint`, then `token_endpoint`.
    #[error("Microsoft Entra's OpenID configuration names no {0}")]
    MissingEndpoint(&'static str),
    /// The OpenID configuration answered a status of 500 or more, or the
    /// token endpoint did: MSAL reads no further.
    #[error("Microsoft Entra returned HTTP {0}")]
    Status(u16),
    /// The token endpoint answered no token: the error and the description
    /// it named, if it named them.
    #[error(
        "Microsoft Entra answered no token: {}",
        error.as_deref().unwrap_or("no error named")
    )]
    Refused {
        /// The answer's `error`, its JSON text when it is no text.
        error: Option<String>,
        /// The answer's `error_description`, its JSON text when it is no
        /// text.
        description: Option<String>,
    },
    /// An answer that is not what the protocol says: too large, or a token
    /// answer that is no JSON object.
    #[error("Invalid response from Microsoft Entra")]
    Protocol,
}
