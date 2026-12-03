//! Token exchange, claim verification, and controller authorization for a browser login.

use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use openidconnect::core::{
    CoreIdTokenVerifier, CoreJsonWebKeySet, CoreProviderMetadata, CoreTokenResponse,
};
use openidconnect::{
    AccessTokenHash, AsyncHttpClient, AuthorizationCode, ClaimsVerificationError, HttpClientError,
    HttpRequest, HttpResponse, Nonce, NonceVerifier, OAuth2TokenResponse, PkceCodeVerifier,
    RefreshToken, RequestTokenError, SignatureVerificationError, TokenResponse,
};
use reqwest::{StatusCode, Url};

use super::{Error, ProviderClient};

const KEY_PUBLICATION_TIMEOUT: Duration = Duration::from_secs(60);
const INITIAL_AUTHORIZATION_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) struct Exchange {
    http: reqwest::Client,
    client: ProviderClient,
    metadata: CoreProviderMetadata,
    authorization_service: Url,
    nonce: Nonce,
}

struct VerifiedToken {
    id_token: String,
    subject: String,
    expires_at_ms: u64,
}

enum VerificationFailure {
    UnknownKey,
    Invalid,
}

// OAuth2's parsed error can omit the status of a non-JSON token response.
struct TokenEndpoint {
    client: reqwest::Client,
    temporary_status: AtomicBool,
}

impl<'c> AsyncHttpClient<'c> for TokenEndpoint {
    type Error = HttpClientError<reqwest::Error>;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let result = self.client.call(request).await?;
            let status = result.status();
            self.temporary_status.store(
                status.is_server_error()
                    || matches!(
                        status,
                        StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
                    ),
                Ordering::Relaxed,
            );
            Ok(result)
        })
    }
}

impl Exchange {
    pub(super) fn new(
        http: reqwest::Client,
        client: ProviderClient,
        metadata: CoreProviderMetadata,
        authorization_service: Url,
        nonce: Nonce,
    ) -> Self {
        Self {
            http,
            client,
            metadata,
            authorization_service,
            nonce,
        }
    }

    pub(super) async fn complete_login<F: Future<Output = bool>>(
        mut self,
        code: String,
        verifier: PkceCodeVerifier,
        controller_state: &str,
        still_current: impl Fn() -> F,
    ) -> Result<Session, Error> {
        let response = self
            .client
            .exchange_code(AuthorizationCode::new(code))
            .map_err(|_| Error::TokenExchange)?
            .set_pkce_verifier(verifier)
            .request_async(&self.http)
            .await
            .map_err(|_| Error::TokenExchange)?;
        // Keep the consumed code's response while the issuer publishes its key.
        // The caller can cancel this future on challenge replacement or leave.
        let token = tokio::time::timeout(KEY_PUBLICATION_TIMEOUT, async {
            loop {
                if !still_current().await {
                    return Err(Error::Challenge);
                }
                match self.verify_token(&response, false).await {
                    Err(Error::Discovery) => tokio::time::sleep(Duration::from_millis(500)).await,
                    result => break result,
                }
            }
        })
        .await
        .map_err(|_| Error::Discovery)??;
        let deadline = tokio::time::Instant::now()
            + INITIAL_AUTHORIZATION_TIMEOUT.min(Duration::from_millis(
                token.expires_at_ms.saturating_sub(unix_ms()),
            ));
        tokio::time::timeout_at(deadline, async {
            let mut backoff = Duration::from_millis(250);
            loop {
                if !still_current().await {
                    return Err(Error::Challenge);
                }
                match self.authorize(&token, controller_state, false).await {
                    Err(Error::AuthorizationUnavailable) => {
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(Duration::from_secs(5));
                    }
                    result => return result,
                }
            }
        })
        .await
        .map_err(|_| Error::AuthorizationUnavailable)??;
        Ok(Session {
            subject: token.subject,
            expires_at_ms: token.expires_at_ms,
            refresh_token: response.refresh_token().cloned(),
            pending_refresh: None,
            pending_authorization: None,
            exchange: self,
        })
    }

    async fn verify_token(
        &mut self,
        response: &CoreTokenResponse,
        refresh: bool,
    ) -> Result<VerifiedToken, Error> {
        match self.verify_with(response, refresh, self.metadata.jwks()) {
            Ok(token) => Ok(token),
            Err(VerificationFailure::Invalid) => Err(Error::InvalidToken),
            Err(VerificationFailure::UnknownKey) => {
                // Fetch only from the issuer's discovered URI and verify the same response once.
                let keys = CoreJsonWebKeySet::fetch_async(self.metadata.jwks_uri(), &self.http)
                    .await
                    .map_err(|_| Error::Discovery)?;
                let token = self
                    .verify_with(response, refresh, &keys)
                    .map_err(|failure| match failure {
                        VerificationFailure::UnknownKey => Error::Discovery,
                        VerificationFailure::Invalid => Error::InvalidToken,
                    })?;
                self.metadata = self.metadata.clone().set_jwks(keys);
                Ok(token)
            }
        }
    }

    fn verify_with(
        &self,
        response: &CoreTokenResponse,
        refresh: bool,
        keys: &CoreJsonWebKeySet,
    ) -> Result<VerifiedToken, VerificationFailure> {
        let invalid = |_| VerificationFailure::Invalid;
        let id_token = response.id_token().ok_or(VerificationFailure::Invalid)?;
        let verifier = CoreIdTokenVerifier::new_public_client(
            self.client.client_id().clone(),
            self.metadata.issuer().clone(),
            keys.clone(),
        )
        .set_allowed_algs(
            self.metadata
                .id_token_signing_alg_values_supported()
                .clone(),
        );
        let claims = id_token
            .claims(&verifier, |nonce: Option<&Nonce>| {
                if refresh && nonce.is_none() {
                    Ok(())
                } else {
                    (&self.nonce).verify(nonce)
                }
            })
            .map_err(|error| match error {
                ClaimsVerificationError::SignatureVerification(
                    SignatureVerificationError::NoMatchingKey,
                ) => VerificationFailure::UnknownKey,
                _ => VerificationFailure::Invalid,
            })?;
        if let Some(expected) = claims.access_token_hash() {
            let algorithm = id_token
                .signing_alg()
                .map_err(|_| VerificationFailure::Invalid)?;
            let key = id_token
                .signing_key(&verifier)
                .map_err(|_| VerificationFailure::Invalid)?;
            let actual = AccessTokenHash::from_token(response.access_token(), algorithm, key)
                .map_err(|_| VerificationFailure::Invalid)?;
            if actual != *expected {
                return Err(VerificationFailure::Invalid);
            }
        }
        Ok(VerifiedToken {
            id_token: id_token.to_string(),
            subject: claims.subject().as_str().to_owned(),
            expires_at_ms: claims
                .expiration()
                .timestamp_millis()
                .try_into()
                .map_err(invalid)?,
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
            .map_err(|_| Error::AuthorizationUnavailable)?;
        if response.status() == StatusCode::PAYMENT_REQUIRED {
            return Err(Error::Capacity);
        }
        if response.status().is_server_error()
            || matches!(
                response.status(),
                StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
            )
        {
            return Err(Error::AuthorizationUnavailable);
        }
        if !response.status().is_success() {
            return Err(Error::Authorization);
        }
        if !refresh {
            // An initial authorization can report a rejection inside a success response.
            let mut body = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|_| Error::AuthorizationUnavailable)?
            {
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

/// An authorized login with the provider credentials needed for renewal.
pub struct Session {
    subject: String,
    expires_at_ms: u64,
    refresh_token: Option<RefreshToken>,
    pending_refresh: Option<(Instant, CoreTokenResponse)>,
    pending_authorization: Option<VerifiedToken>,
    exchange: Exchange,
}

impl Session {
    /// Return the current ID token's expiration in milliseconds since the Unix epoch.
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// Report whether the provider supplied a refresh token.
    pub fn can_refresh(&self) -> bool {
        self.refresh_token.is_some()
    }

    /// Report whether a replacement response can still be verified or submitted.
    ///
    /// This recovery window is independent of the expiration of the existing lease.
    pub fn renewal_pending(&self) -> bool {
        self.pending_refresh
            .as_ref()
            .is_some_and(|(received, _)| received.elapsed() < KEY_PUBLICATION_TIMEOUT)
            || self.pending_authorization.is_some()
    }

    /// Refresh the provider session and submit the replacement ID token to the controller.
    ///
    /// Renewal requires a refresh token and an ID token for the same subject.
    /// On success, hosts can request a fresh network configuration from the node.
    pub async fn refresh(&mut self) -> Result<(), Error> {
        self.refresh_if(|| ready(true)).await
    }

    /// Refresh, checking that the host still accepts this challenge before submission.
    pub async fn refresh_if<F: Future<Output = bool>>(
        &mut self,
        still_current: impl FnOnce() -> F,
    ) -> Result<(), Error> {
        if self
            .pending_authorization
            .as_ref()
            .is_some_and(|token| token.expires_at_ms <= unix_ms())
        {
            self.pending_authorization = None;
        }
        if self.pending_authorization.is_none() {
            self.verify_refresh().await?;
        }
        let token = self.pending_authorization.as_ref().unwrap();
        if !still_current().await {
            self.pending_authorization = None;
            self.refresh_token = None;
            return Err(Error::Challenge);
        }
        if token.expires_at_ms <= unix_ms() {
            self.pending_authorization = None;
            return Err(Error::TokenUnavailable);
        }
        let authorized = self.exchange.authorize(token, "refresh", true).await;
        if matches!(authorized, Err(Error::AuthorizationUnavailable)) {
            return authorized;
        }
        let token = self.pending_authorization.take().unwrap();
        authorized?;
        self.expires_at_ms = token.expires_at_ms;
        Ok(())
    }

    async fn verify_refresh(&mut self) -> Result<(), Error> {
        if self.pending_refresh.is_none() {
            let refresh_token = self
                .refresh_token
                .as_ref()
                .ok_or(Error::MissingRefreshToken)?;
            let http = TokenEndpoint {
                client: self.exchange.http.clone(),
                temporary_status: AtomicBool::new(false),
            };
            let response = self
                .exchange
                .client
                .exchange_refresh_token(refresh_token)
                .map_err(|_| Error::TokenExchange)?
                .request_async(&http)
                .await
                .map_err(|error| match error {
                    RequestTokenError::ServerResponse(ref response)
                        if response.error().as_ref() == "invalid_grant" =>
                    {
                        Error::TokenExchange
                    }
                    RequestTokenError::ServerResponse(ref response)
                        if matches!(
                            response.error().as_ref(),
                            "temporarily_unavailable" | "server_error"
                        ) =>
                    {
                        Error::TokenUnavailable
                    }
                    RequestTokenError::Request(_) => Error::TokenUnavailable,
                    _ if http.temporary_status.load(Ordering::Relaxed) => Error::TokenUnavailable,
                    _ => Error::TokenExchange,
                })?;
            self.pending_refresh = Some((Instant::now(), response));
        }
        // A successful exchange can consume a one-time credential. Keep its
        // response while the provider publishes its new signing key.
        let (received, response) = self.pending_refresh.as_ref().unwrap();
        if received.elapsed() >= KEY_PUBLICATION_TIMEOUT {
            self.pending_refresh = None;
            self.refresh_token = None;
            return Err(Error::Discovery);
        }
        let result = self.exchange.verify_token(response, true).await;
        if matches!(result, Err(Error::Discovery)) {
            return result.map(|_| ());
        }
        let (_, response) = self.pending_refresh.take().unwrap();
        let token = result?;
        if token.subject != self.subject {
            return Err(Error::InvalidToken);
        }
        if let Some(replacement) = response.refresh_token() {
            self.refresh_token = Some(replacement.clone());
        }
        self.pending_authorization = Some(token);
        Ok(())
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
