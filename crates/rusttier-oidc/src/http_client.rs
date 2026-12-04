//! Adapt provider HTTP requests while bounding buffered response bodies.

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use openidconnect::{AsyncHttpClient, HttpRequest, HttpResponse};
use reqwest::StatusCode;
use reqwest::header::{HeaderMap, RETRY_AFTER};

pub(super) const METADATA_LIMIT: usize = 256 * 1024;
pub(super) const TOKEN_LIMIT: usize = 128 * 1024;

pub(super) fn temporary_status(status: StatusCode) -> bool {
    status.is_server_error()
        || matches!(
            status,
            StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
        )
}

pub(super) fn retry_after(headers: &HeaderMap, now: SystemTime) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(now).unwrap_or_default())
}

#[derive(Clone, Copy, Default)]
pub(super) struct ResponseHints {
    pub(super) temporary: bool,
    pub(super) retry_after: Option<Duration>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("provider HTTP transport failed")]
    Transport(#[from] reqwest::Error),
    #[error("could not represent the provider's HTTP response")]
    Response(#[from] http::Error),
    #[error("provider HTTP response exceeds the size limit")]
    ResponseTooLarge,
}

pub(super) struct BoundedHttp<'a> {
    client: &'a reqwest::Client,
    limit: usize,
    hints: Mutex<ResponseHints>,
}

impl<'a> BoundedHttp<'a> {
    pub(super) fn new(client: &'a reqwest::Client, limit: usize) -> Self {
        Self {
            client,
            limit,
            hints: Mutex::default(),
        }
    }

    pub(super) fn hints(&self) -> ResponseHints {
        *self.hints.lock().unwrap()
    }
}

impl<'c> AsyncHttpClient<'c> for BoundedHttp<'_> {
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let mut response = self.client.execute(request.try_into()?).await?;
            let status = response.status();
            let temporary = temporary_status(status);
            *self.hints.lock().unwrap() = ResponseHints {
                temporary,
                retry_after: if temporary {
                    retry_after(response.headers(), SystemTime::now())
                } else {
                    None
                },
            };
            if response
                .content_length()
                .is_some_and(|length| length > self.limit as u64)
            {
                return Err(Error::ResponseTooLarge);
            }
            let mut result = http::Response::builder()
                .status(status)
                .version(response.version());
            result.headers_mut().unwrap().clone_from(response.headers());
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if chunk.len() > self.limit - body.len() {
                    return Err(Error::ResponseTooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(result.body(body)?)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parses_delta_and_http_date_retry_hints() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mut headers = HeaderMap::new();
        assert_eq!(retry_after(&headers, now), None);
        for (header, expected) in [
            ("8".to_owned(), Some(Duration::from_secs(8))),
            (
                httpdate::fmt_http_date(now + Duration::from_secs(9)),
                Some(Duration::from_secs(9)),
            ),
            (
                httpdate::fmt_http_date(now - Duration::from_secs(9)),
                Some(Duration::ZERO),
            ),
            ("-1".to_owned(), None),
            ("bogus".to_owned(), None),
        ] {
            headers.insert(RETRY_AFTER, header.parse().unwrap());
            assert_eq!(retry_after(&headers, now), expected);
        }
    }

    #[tokio::test]
    #[ignore = "requires a loopback TCP listener"]
    async fn checks_declared_and_streamed_lengths_and_allows_retry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for body in [
                b"Content-Length: 9\r\n\r\n".as_slice(),
                b"Transfer-Encoding: chunked\r\n\r\n4\r\n0123\r\n5\r\n45678\r\n0\r\n\r\n",
                b"Transfer-Encoding: chunked\r\n\r\n4\r\n0123\r\n4\r\n4567\r\n0\r\n\r\n",
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(socket.read_u8().await.unwrap());
                }
                let mut reply = b"HTTP/1.1 200 OK\r\nConnection: close\r\n".to_vec();
                reply.extend_from_slice(body);
                socket.write_all(&reply).await.unwrap();
            }
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let bounded = BoundedHttp::new(&client, 8);
        let request = || {
            http::Request::get(format!("http://{address}"))
                .body(Vec::new())
                .unwrap()
        };
        for _ in 0..2 {
            assert!(matches!(
                bounded.call(request()).await,
                Err(Error::ResponseTooLarge)
            ));
        }
        assert_eq!(bounded.call(request()).await.unwrap().body(), b"01234567");
        server.await.unwrap();
    }
}
