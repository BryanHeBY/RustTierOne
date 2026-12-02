//! OpenID Connect authorization for a ZeroTier controller's version 1 challenge.

use std::time::Duration;

use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreProviderMetadata, CoreTokenResponse,
};
use openidconnect::{
    AccessTokenHash, AuthType, AuthorizationCode, ClientId, CsrfToken, EndpointMaybeSet,
    EndpointNotSet, EndpointSet, IssuerUrl, Nonce, NonceVerifier, OAuth2TokenResponse,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RefreshToken, Scope, TokenResponse,
};
use reqwest::{StatusCode, Url};
use rusttier::OidcChallenge;
use subtle::ConstantTimeEq;

type ProviderClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("could not initialize OIDC HTTP client")]
    HttpClient,
    #[error("invalid OIDC challenge from the network controller")]
    Challenge,
    #[error("invalid OIDC callback URL")]
    Redirect,
    #[error("could not load OpenID provider metadata")]
    Discovery,
    #[error("the OIDC callback does not match this login attempt")]
    Callback,
    #[error("the OpenID provider rejected the token request")]
    TokenExchange,
    #[error("could not verify the OpenID provider's ID token")]
    InvalidToken,
    #[error("the network authorization service rejected the login")]
    Authorization,
    #[error("the network authorization service requires an available seat")]
    Capacity,
    #[error("the OpenID provider did not supply a refresh token")]
    MissingRefreshToken,
}

#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
}

impl Client {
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
        let metadata = CoreProviderMetadata::discover_async(issuer, &self.http)
            .await
            .map_err(|_| Error::Discovery)?;
        https_url(metadata.authorization_endpoint().as_str()).map_err(|_| Error::Discovery)?;
        let client = CoreClient::from_provider_metadata(
            metadata,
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
            session: Exchange {
                http: self.http.clone(),
                client,
                authorization_service,
                nonce,
            },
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

pub struct PendingLogin {
    authorization_url: Url,
    state: CsrfToken,
    verifier: PkceCodeVerifier,
    controller_state: String,
    session: Exchange,
}

impl PendingLogin {
    pub fn authorization_url(&self) -> &Url {
        &self.authorization_url
    }

    pub fn matches_state(&self, state: &str) -> bool {
        bool::from(self.state.secret().as_bytes().ct_eq(state.as_bytes()))
    }

    /// Consume the browser login and submit a verified ID token to the controller.
    pub async fn exchange(self, state: &str, code: String) -> Result<Session, Error> {
        if !self.matches_state(state) || code.is_empty() {
            return Err(Error::Callback);
        }
        let response = self
            .session
            .client
            .exchange_code(AuthorizationCode::new(code))
            .map_err(|_| Error::TokenExchange)?
            .set_pkce_verifier(self.verifier)
            .request_async(&self.session.http)
            .await
            .map_err(|_| Error::TokenExchange)?;
        let token = self.session.verify_token(&response, &self.session.nonce)?;
        self.session
            .authorize(&token, &self.controller_state, false)
            .await?;
        Ok(Session {
            subject: token.subject,
            expires_at_ms: token.expires_at_ms,
            refresh_token: response.refresh_token().cloned(),
            exchange: self.session,
        })
    }
}

struct Exchange {
    http: reqwest::Client,
    client: ProviderClient,
    authorization_service: Url,
    nonce: Nonce,
}

struct VerifiedToken {
    id_token: String,
    subject: String,
    expires_at_ms: u64,
}

impl Exchange {
    fn verify_token(
        &self,
        response: &CoreTokenResponse,
        nonce: impl NonceVerifier,
    ) -> Result<VerifiedToken, Error> {
        let id_token = response.id_token().ok_or(Error::InvalidToken)?;
        let verifier = self.client.id_token_verifier();
        let claims = id_token
            .claims(&verifier, nonce)
            .map_err(|_| Error::InvalidToken)?;
        if let Some(expected) = claims.access_token_hash() {
            let algorithm = id_token.signing_alg().map_err(|_| Error::InvalidToken)?;
            let key = id_token
                .signing_key(&verifier)
                .map_err(|_| Error::InvalidToken)?;
            let actual = AccessTokenHash::from_token(response.access_token(), algorithm, key)
                .map_err(|_| Error::InvalidToken)?;
            if actual != *expected {
                return Err(Error::InvalidToken);
            }
        }
        Ok(VerifiedToken {
            id_token: id_token.to_string(),
            subject: claims.subject().as_str().to_owned(),
            expires_at_ms: claims
                .expiration()
                .timestamp_millis()
                .try_into()
                .map_err(|_| Error::InvalidToken)?,
        })
    }

    async fn authorize(
        &self,
        token: &VerifiedToken,
        state: &str,
        refresh: bool,
    ) -> Result<(), Error> {
        let mut fields = vec![("id_token", token.id_token.as_str()), ("state", state)];
        if refresh {
            fields.push(("extra_nonce", self.nonce.secret()));
        }
        let mut response = self
            .http
            .post(self.authorization_service.clone())
            .form(&fields)
            .send()
            .await
            .map_err(|_| Error::Authorization)?;
        if response.status() == StatusCode::PAYMENT_REQUIRED {
            return Err(Error::Capacity);
        }
        if !response.status().is_success() {
            return Err(Error::Authorization);
        }
        if !refresh {
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| Error::Authorization)? {
                if chunk.len() > 65_536 - body.len() {
                    return Err(Error::Authorization);
                }
                body.extend_from_slice(&chunk);
            }
            let response: serde_json::Map<String, serde_json::Value> =
                serde_json::from_slice(&body).map_err(|_| Error::Authorization)?;
            if response.contains_key("errorMessage") {
                return Err(Error::Authorization);
            }
        }
        Ok(())
    }
}

pub struct Session {
    subject: String,
    expires_at_ms: u64,
    refresh_token: Option<RefreshToken>,
    exchange: Exchange,
}

impl Session {
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    pub fn can_refresh(&self) -> bool {
        self.refresh_token.is_some()
    }

    /// Refresh the provider session and submit the replacement ID token to the controller.
    pub async fn refresh(&mut self) -> Result<(), Error> {
        let refresh_token = self
            .refresh_token
            .as_ref()
            .ok_or(Error::MissingRefreshToken)?;
        let response = self
            .exchange
            .client
            .exchange_refresh_token(refresh_token)
            .map_err(|_| Error::TokenExchange)?
            .request_async(&self.exchange.http)
            .await
            .map_err(|_| Error::TokenExchange)?;
        let token = self
            .exchange
            .verify_token(&response, |nonce: Option<&Nonce>| {
                nonce.map_or(Ok(()), |nonce| (&self.exchange.nonce).verify(Some(nonce)))
            })?;
        if token.subject != self.subject {
            return Err(Error::InvalidToken);
        }
        if let Some(replacement) = response.refresh_token() {
            self.refresh_token = Some(replacement.clone());
        }
        self.exchange.authorize(&token, "refresh", true).await?;
        self.expires_at_ms = token.expires_at_ms;
        Ok(())
    }
}
