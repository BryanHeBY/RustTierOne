//! OpenID Connect authorization for a ZeroTier controller's version 1 challenge.
//!
//! Start with [`Client::begin`], send the browser to the URL in [`PendingLogin`],
//! then exchange the callback for an authorized [`Session`]. The host owns
//! browser navigation, the callback endpoint, and the node's configuration refresh.

#![warn(missing_docs)]

mod http_client;
mod session;

pub use session::Session;

use std::time::Duration;

use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
use openidconnect::{
    AuthType, ClientId, CsrfToken, EndpointMaybeSet, EndpointNotSet, EndpointSet, IssuerUrl, Nonce,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
};
use reqwest::Url;
use rusttier::OidcChallenge;
use subtle::ConstantTimeEq;

use http_client::{BoundedHttp, METADATA_LIMIT};
use session::Exchange;

type ProviderClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// A failure during provider discovery, token exchange, or network authorization.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The HTTPS client failed to initialize.
    #[error("could not initialize OIDC HTTP client")]
    HttpClient,
    /// The controller challenge contains missing or invalid data.
    #[error("invalid OIDC challenge from the network controller")]
    Challenge,
    /// The login callback URL could not be parsed.
    #[error("invalid OIDC callback URL")]
    Redirect,
    /// Provider discovery failed or returned an invalid authorization endpoint.
    #[error("could not load OpenID provider metadata")]
    Discovery,
    /// The browser returned an invalid state value or an empty authorization code.
    #[error("the OIDC callback does not match this login attempt")]
    Callback,
    /// The provider rejected the token request.
    #[error("the OpenID provider rejected the token request")]
    TokenExchange,
    /// The provider token endpoint may respond successfully after recovery.
    #[error("the OpenID provider token endpoint is temporarily unavailable")]
    TokenUnavailable,
    /// The provider's ID token failed a claim or signature check.
    #[error("could not verify the OpenID provider's ID token")]
    InvalidToken,
    /// The network authorization service failed to confirm authorization.
    #[error("the network authorization service rejected the login")]
    Authorization,
    /// The authorization service may accept the same request after recovery.
    #[error("the network authorization service is temporarily unavailable")]
    AuthorizationUnavailable,
    /// The network authorization service reported an unavailable seat.
    #[error("the network authorization service requires an available seat")]
    Capacity,
    /// The provider did not return a token that can renew the session.
    #[error("the OpenID provider did not supply a refresh token")]
    MissingRefreshToken,
}

/// Starts browser login attempts using a reusable HTTPS client.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
}

impl Client {
    /// Create an HTTPS client for provider discovery and authorization requests.
    pub fn new() -> Result<Self, Error> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .timeout(Duration::from_secs(12))
            .build()
            .map_err(|_| Error::HttpClient)?;
        Ok(Self { http })
    }

    /// Discover the issuer and create a PKCE authorization URL for this attempt.
    ///
    /// `network` must match the network ID embedded in the controller challenge.
    /// `redirect` is the browser callback URL registered with the provider.
    pub async fn begin(
        &self,
        network: u64,
        challenge: &OidcChallenge,
        redirect: &str,
    ) -> Result<PendingLogin, Error> {
        let (controller_state, suffix) =
            challenge.state.rsplit_once('_').ok_or(Error::Challenge)?;
        if controller_state.is_empty()
            || suffix.len() != 16
            || u64::from_str_radix(suffix, 16).ok() != Some(network)
            || challenge.nonce.is_empty()
            || challenge.client_id.is_empty()
        {
            return Err(Error::Challenge);
        }
        let authorization_service = https_url(&challenge.authorization_service_url)?;
        https_url(&challenge.issuer_url)?;
        let issuer = IssuerUrl::new(challenge.issuer_url.clone()).map_err(|_| Error::Challenge)?;
        let redirect = RedirectUrl::new(redirect.to_owned()).map_err(|_| Error::Redirect)?;
        let metadata = CoreProviderMetadata::discover_async(
            issuer,
            &BoundedHttp::new(&self.http, METADATA_LIMIT),
        )
        .await
        .map_err(|_| Error::Discovery)?;
        https_url(metadata.authorization_endpoint().as_str()).map_err(|_| Error::Discovery)?;
        let client = CoreClient::from_provider_metadata(
            metadata.clone(),
            ClientId::new(challenge.client_id.clone()),
            None,
        )
        .set_redirect_uri(redirect)
        .set_auth_type(AuthType::RequestBody);
        let (pkce, verifier) = PkceCodeChallenge::new_random_sha256();
        let challenge_nonce = Nonce::new(challenge.nonce.clone());
        let mut request = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                move || challenge_nonce,
            )
            .set_pkce_challenge(pkce);
        for scope in provider_scopes(&challenge.provider) {
            request = request.add_scope(Scope::new((*scope).to_owned()));
        }
        let (authorization_url, state, nonce) = request.url();
        Ok(PendingLogin {
            authorization_url,
            state,
            verifier,
            controller_state: controller_state.to_owned(),
            exchange: Exchange::new(
                self.http.clone(),
                client,
                metadata,
                authorization_service,
                nonce,
            ),
        })
    }
}

fn https_url(value: &str) -> Result<Url, Error> {
    let url = Url::parse(value).map_err(|_| Error::Challenge)?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::Challenge);
    }
    Ok(url)
}

fn provider_scopes(provider: &str) -> &'static [&'static str] {
    match provider {
        "okta" => &["profile", "email", "groups", "offline_access"],
        "keycloak" => &["profile", "email"],
        "onelogin" => &["profile", "email", "groups"],
        _ => &["profile", "email", "offline_access"],
    }
}

/// A single browser attempt with its own callback state and PKCE verifier.
pub struct PendingLogin {
    authorization_url: Url,
    state: CsrfToken,
    verifier: PkceCodeVerifier,
    controller_state: String,
    exchange: Exchange,
}

impl PendingLogin {
    /// Return the provider URL the host should open in the browser.
    pub fn authorization_url(&self) -> &Url {
        &self.authorization_url
    }

    /// Check whether a browser callback belongs to this attempt.
    pub fn matches_state(&self, state: &str) -> bool {
        bool::from(self.state.secret().as_bytes().ct_eq(state.as_bytes()))
    }

    /// Consume the login using the browser callback's state and authorization code.
    ///
    /// After verifying the provider's ID token, this submits it to the network
    /// authorization service and returns a session on acceptance.
    pub async fn exchange(self, state: &str, code: String) -> Result<Session, Error> {
        self.exchange_if(state, code, || std::future::ready(true))
            .await
    }

    /// Exchange the code and confirm that the challenge still applies before
    /// each authorization attempt, including after temporary controller errors.
    pub async fn exchange_if<F: std::future::Future<Output = bool>>(
        self,
        state: &str,
        code: String,
        still_current: impl Fn() -> F,
    ) -> Result<Session, Error> {
        if !self.matches_state(state) || code.is_empty() {
            return Err(Error::Callback);
        }
        self.exchange
            .complete_login(code, self.verifier, &self.controller_state, still_current)
            .await
    }
}
