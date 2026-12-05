//! Read Vault KV records and verify writes at the configured identity endpoint.

use std::io;
use std::time::Duration;

use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::settings::Credentials;
use super::{IdentityData, Settings, Vault};

const MAX_RESPONSE_BYTES: usize = 16 * 1024;

pub(super) struct Record {
    pub(super) identity: Option<IdentityData>,
    pub(super) public: Option<String>,
    pub(super) version: u64,
}

impl Vault {
    pub fn configure(settings: Option<&Settings>) -> io::Result<Option<Self>> {
        let Some(Credentials {
            endpoint,
            token,
            versioned,
        }) = Credentials::resolve(settings)?
        else {
            return Ok(None);
        };
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| io::Error::other("could not initialize the Vault HTTP client"))?;
        Ok(Some(Self {
            client,
            endpoint,
            token,
            versioned,
        }))
    }

    fn request(&self, method: Method) -> reqwest::RequestBuilder {
        self.client
            .request(method, self.endpoint.clone())
            .header("X-Vault-Token", self.token.clone())
    }

    pub(super) async fn read(&self) -> io::Result<Option<Record>> {
        let mut response = self.request(Method::GET).send().await.map_err(vault_io)?;
        match response.status() {
            StatusCode::NOT_FOUND => return Ok(None),
            StatusCode::OK => {}
            status => {
                return Err(io::Error::other(format!(
                    "Vault identity read returned {status}"
                )));
            }
        }
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(vault_io)? {
            if chunk.len() > MAX_RESPONSE_BYTES - bytes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Vault identity record is too large",
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        #[derive(Deserialize)]
        struct Response<T> {
            data: T,
        }
        #[derive(Deserialize)]
        struct Versioned<T> {
            data: T,
            metadata: Version,
        }
        #[derive(Deserialize)]
        struct Version {
            version: u64,
        }
        #[derive(Deserialize)]
        struct Fields<'a> {
            secret: Option<&'a str>,
            public: Option<&'a str>,
        }
        let invalid =
            |_| io::Error::new(io::ErrorKind::InvalidData, "invalid Vault identity record");
        let (fields, version) = if self.versioned {
            let record = serde_json::from_slice::<Response<Versioned<Fields<'_>>>>(&bytes)
                .map_err(invalid)?
                .data;
            if record.metadata.version == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Vault KV v2 record version",
                ));
            }
            (record.data, record.metadata.version)
        } else {
            (
                serde_json::from_slice::<Response<Fields<'_>>>(&bytes)
                    .map_err(invalid)?
                    .data,
                0,
            )
        };
        let identity = fields
            .secret
            .filter(|secret| !secret.is_empty())
            .map(|secret| IdentityData::parse(secret.as_bytes()))
            .transpose()?;
        Ok(Some(Record {
            identity,
            public: fields.public.map(str::to_owned),
            version,
        }))
    }

    pub(super) async fn write_verified(
        &self,
        identity: &IdentityData,
        expected: u64,
    ) -> io::Result<Record> {
        #[derive(serde::Serialize)]
        struct Fields<'a> {
            secret: &'a str,
            public: &'a str,
        }
        #[derive(serde::Serialize)]
        struct Cas {
            cas: u64,
        }
        #[derive(serde::Serialize)]
        struct Versioned<'a> {
            options: Cas,
            data: Fields<'a>,
        }
        let fields = Fields {
            secret: &identity.secret,
            public: &identity.public,
        };
        let body = if self.versioned {
            serde_json::to_vec(&Versioned {
                options: Cas { cas: expected },
                data: fields,
            })
        } else {
            serde_json::to_vec(&fields)
        }
        .map_err(io::Error::other)?;
        let response = self
            .request(Method::POST)
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(vault_io)?;
        let status = response.status();
        if self.versioned && status == StatusCode::BAD_REQUEST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Vault rejected the conditional identity write",
            ));
        }
        if !matches!(status, StatusCode::OK | StatusCode::NO_CONTENT) {
            return Err(io::Error::other(format!(
                "Vault identity write returned {status}"
            )));
        }
        if let Some(record) = self.read().await?.filter(|record| {
            record
                .identity
                .as_ref()
                .is_some_and(|remote| remote.secret == identity.secret)
                && record.public.as_deref() == Some(&identity.public)
                && (!self.versioned || record.version > expected)
        }) {
            Ok(record)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Vault did not retain the complete identity",
            ))
        }
    }
}

fn vault_io(error: reqwest::Error) -> io::Error {
    if error.is_timeout() {
        io::Error::new(io::ErrorKind::TimedOut, "Vault request timed out")
    } else {
        io::Error::other("Vault request failed")
    }
}
