//! Exchange refresh credentials and verify ID tokens with the issuer's signing keys.

use openidconnect::core::{CoreIdTokenVerifier, CoreJsonWebKeySet, CoreTokenResponse};
use openidconnect::{
    AccessTokenHash, ClaimsVerificationError, Nonce, NonceVerifier, OAuth2TokenResponse,
    RefreshToken, RequestTokenError, SignatureVerificationError, TokenResponse,
};

use crate::Error;
use crate::http_client::{BoundedHttp, Error as HttpError, METADATA_LIMIT, TOKEN_LIMIT};

use super::Exchange;

pub(super) struct VerifiedToken {
    pub(super) id_token: String,
    pub(super) subject: String,
    pub(super) expires_at_ms: u64,
}

enum VerificationFailure {
    UnknownKey,
    Invalid,
}

impl Exchange {
    pub(super) async fn request_refresh(
        &mut self,
        refresh_token: &RefreshToken,
    ) -> Result<CoreTokenResponse, Error> {
        // OAuth2's parsed error can omit the status of a non-JSON response.
        let http = BoundedHttp::new(&self.http, TOKEN_LIMIT);
        let response = self
            .client
            .exchange_refresh_token(refresh_token)
            .map_err(|_| Error::TokenExchange)?
            .request_async(&http)
            .await;
        let hints = http.hints();
        self.record_retry(hints.retry_after);
        response.map_err(|error| match error {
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
            RequestTokenError::Request(HttpError::ResponseTooLarge) if !hints.temporary => {
                Error::TokenExchange
            }
            RequestTokenError::Request(_) => Error::TokenUnavailable,
            _ if hints.temporary => Error::TokenUnavailable,
            _ => Error::TokenExchange,
        })
    }

    pub(super) async fn verify_token(
        &mut self,
        response: &CoreTokenResponse,
        refresh: bool,
    ) -> Result<VerifiedToken, Error> {
        self.record_retry(None);
        match self.verify_with(response, refresh, self.metadata.jwks()) {
            Ok(token) => Ok(token),
            Err(VerificationFailure::Invalid) => Err(Error::InvalidToken),
            Err(VerificationFailure::UnknownKey) => {
                // Fetch only from the issuer's discovered URI and verify the same response once.
                let http = BoundedHttp::new(&self.http, METADATA_LIMIT);
                let keys = CoreJsonWebKeySet::fetch_async(self.metadata.jwks_uri(), &http).await;
                self.record_retry(http.hints().retry_after);
                let keys = keys.map_err(|_| Error::Discovery)?;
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
}
