//! Token exchange, claim verification, and controller authorization for a browser login.

use openidconnect::core::CoreTokenResponse;
use openidconnect::{
    AccessTokenHash, AuthorizationCode, Nonce, NonceVerifier, OAuth2TokenResponse,
    PkceCodeVerifier, RefreshToken, TokenResponse,
};
use reqwest::{StatusCode, Url};

use super::{Error, ProviderClient};

pub(super) struct Exchange {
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
    pub(super) fn new(
        http: reqwest::Client,
        client: ProviderClient,
        authorization_service: Url,
        nonce: Nonce,
    ) -> Self {
        Self {
            http,
            client,
            authorization_service,
            nonce,
        }
    }

    pub(super) async fn complete_login(
        self,
        code: String,
        verifier: PkceCodeVerifier,
        controller_state: &str,
    ) -> Result<Session, Error> {
        let response = self
            .client
            .exchange_code(AuthorizationCode::new(code))
            .map_err(|_| Error::TokenExchange)?
            .set_pkce_verifier(verifier)
            .request_async(&self.http)
            .await
            .map_err(|_| Error::TokenExchange)?;
        let token = self.verify_token(&response, &self.nonce)?;
        self.authorize(&token, controller_state, false).await?;
        Ok(Session {
            subject: token.subject,
            expires_at_ms: token.expires_at_ms,
            refresh_token: response.refresh_token().cloned(),
            exchange: self,
        })
    }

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
            // An initial authorization can report a rejection inside a success response.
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

/// An authorized login with the provider credentials needed for renewal.
pub struct Session {
    subject: String,
    expires_at_ms: u64,
    refresh_token: Option<RefreshToken>,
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

    /// Refresh the provider session and submit the replacement ID token to the controller.
    ///
    /// Renewal requires a refresh token and an ID token for the same subject.
    /// On success, hosts can request a fresh network configuration from the node.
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
