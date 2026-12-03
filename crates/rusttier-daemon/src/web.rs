//! Serve the opt-in web application from the daemon's local asset directory.

use std::borrow::Cow;
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use futures_util::stream;
use percent_encoding::percent_decode_str;
use rustix::fs::{Mode, OFlags, mkdirat, open, openat};
use rustix::io::Errno;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);
const INDEX: &str = "index.html";
const MAX_RANGES: usize = 1024;

pub fn router(home: &Path) -> io::Result<Router> {
    let home = open(
        home,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    match mkdirat(&home, "app", Mode::RWXU) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    let app = File::from(openat(&home, "app", DIRECTORY, Mode::empty())?);
    Ok(Router::new()
        .route("/app", any(serve))
        .route("/app/", any(serve))
        .route("/app/{*path}", any(serve))
        .with_state(Arc::new(app)))
}

async fn serve(State(app): State<Arc<File>>, request: Request) -> Response {
    let method = request.method();
    if !matches!(*method, Method::GET | Method::HEAD) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let uri = request.uri().path();
    let slash = uri.ends_with('/');
    let Some(components) = uri["/app".len()..]
        .split('/')
        .filter(|component| !component.is_empty())
        .map(decode_component)
        .collect::<Option<Vec<_>>>()
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let selected = tokio::task::spawn_blocking(move || select_file(&app, &components, slash)).await;
    match selected {
        Ok(Selection::File(asset)) => {
            file_response(asset, request.headers(), *method == Method::HEAD)
        }
        Ok(Selection::Redirect) => (
            StatusCode::MOVED_PERMANENTLY,
            [(header::LOCATION, format!("{uri}/"))],
        )
            .into_response(),
        Ok(Selection::Missing) => StatusCode::NOT_FOUND.into_response(),
        Ok(Selection::MissingIndex) | Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn decode_component(raw: &str) -> Option<String> {
    let value = percent_decode_str(raw).decode_utf8().ok()?;
    (!matches!(value.as_ref(), "." | "..")
        && !value
            .chars()
            .any(|ch| matches!(ch, '/' | '\\') || ch.is_control()))
    .then(|| value.into_owned())
}

enum Selection {
    File(Asset),
    Redirect,
    Missing,
    MissingIndex,
}

struct Asset {
    file: File,
    length: u64,
    content_type: &'static str,
}

fn select_file(app: &File, components: &[String], slash: bool) -> Selection {
    let components: Vec<_> = components.iter().map(String::as_str).collect();
    let Some((&name, parent)) = components.split_last() else {
        return open_asset(app, &[], INDEX).map_or(Selection::Missing, Selection::File);
    };
    let direct = if slash {
        open_asset(app, &components, INDEX)
    } else {
        open_asset(app, parent, name)
    };
    if let Some(asset) = direct {
        return Selection::File(asset);
    }
    if !components.iter().all(|part| {
        part.bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'_' | b'-' | b'|'))
    }) {
        return Selection::Missing;
    }
    if slash {
        open_asset(app, &components[..1], INDEX).map_or(Selection::MissingIndex, Selection::File)
    } else {
        open_asset(app, parent, &format!("{name}.html"))
            .map_or(Selection::Redirect, Selection::File)
    }
}

fn open_asset(app: &File, parent: &[&str], name: &str) -> Option<Asset> {
    // Open each component relative to an already opened directory so path
    // replacement and symlinks cannot redirect a request outside the app.
    let mut directory = None;
    for &component in parent {
        let current = directory.as_ref().unwrap_or(app);
        directory = Some(File::from(
            openat(current, component, DIRECTORY, Mode::empty()).ok()?,
        ));
    }
    let flags =
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    let file = File::from(
        openat(
            directory.as_ref().unwrap_or(app),
            name,
            flags,
            Mode::empty(),
        )
        .ok()?,
    );
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let content_type = match Path::new(name).extension().and_then(|value| value.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("js") || ext.eq_ignore_ascii_case("mjs") => {
            "text/javascript"
        }
        _ => mime_guess::from_path(name)
            .first_raw()
            .unwrap_or("application/octet-stream"),
    };
    Some(Asset {
        file,
        length: metadata.len(),
        content_type,
    })
}

enum Part {
    Header(Bytes),
    Data { offset: u64, length: u64 },
}

impl Part {
    fn len(&self) -> u64 {
        match self {
            Self::Header(bytes) => bytes.len() as u64,
            Self::Data { length, .. } => *length,
        }
    }
}

fn byte_ranges(value: &str, length: u64) -> Option<Vec<(u64, u64)>> {
    let final_byte = length.checked_sub(1)?;
    let value = value.strip_prefix("bytes=")?;
    if value.starts_with(char::is_whitespace) {
        return None;
    }
    let mut ranges = Vec::new();
    let mut overlaps = 0;
    let mut max_end = 0;
    for part in value.split(',') {
        let (first, last) = part.trim_start().split_once('-')?;
        if ranges.len() == MAX_RANGES
            || !first
                .bytes()
                .chain(last.bytes())
                .all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let (start, end) = if first.is_empty() {
            (length.checked_sub(last.parse::<u64>().ok()?)?, final_byte)
        } else {
            let end = if last.is_empty() {
                final_byte
            } else {
                last.parse().ok()?
            };
            (first.parse().ok()?, end)
        };
        if start > end || end > final_byte {
            return None;
        }
        if let Some(&(previous_start, _)) = ranges.last() {
            if start <= previous_start {
                return None;
            }
            overlaps += usize::from(start <= max_end);
            if overlaps > 2 {
                return None;
            }
        }
        max_end = max_end.max(end);
        ranges.push((start, end));
    }
    Some(ranges)
}

#[cfg(test)]
#[test]
fn ranges_count_overlaps_with_earlier_wider_intervals() {
    assert!(byte_ranges("bytes=0-100,1-1,2-2,3-3", 101).is_none());
    assert!(byte_ranges("bytes=0-100,1-1,2-2", 101).is_some());
}

fn file_response(asset: Asset, headers: &HeaderMap, head: bool) -> Response {
    let Asset {
        file,
        length,
        content_type,
    } = asset;
    let mut media_type = Cow::Borrowed(content_type);
    let mut response = Response::builder().header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    if head {
        response = response.header(header::ACCEPT_RANGES, "bytes");
    }
    let parts = if let Some(value) = headers.get(header::RANGE) {
        let ranges = value
            .to_str()
            .ok()
            .and_then(|value| byte_ranges(value, length));
        let Some(ranges) = ranges else {
            return invalid_range(length);
        };
        response = response.status(StatusCode::PARTIAL_CONTENT);
        if let [(start, end)] = ranges.as_slice() {
            response = response.header(
                header::CONTENT_RANGE,
                format!("bytes {start}-{end}/{length}"),
            );
            vec![Part::Data {
                offset: *start,
                length: end - start + 1,
            }]
        } else {
            let mut random = [0u8; 16];
            if getrandom::fill(&mut random).is_err() {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            let boundary = hex::encode(random);
            media_type = Cow::Owned(format!("multipart/byteranges; boundary={boundary}"));
            let mut parts = Vec::with_capacity(ranges.len() * 3 + 1);
            for (start, end) in ranges {
                parts.push(Part::Header(Bytes::from(format!(
                    "--{boundary}\r\nContent-Type: {content_type}\r\nContent-Range: bytes {start}-{end}/{length}\r\n\r\n"
                ))));
                parts.push(Part::Data {
                    offset: start,
                    length: end - start + 1,
                });
                parts.push(Part::Header(Bytes::from_static(b"\r\n")));
            }
            parts.push(Part::Header(Bytes::from(format!("--{boundary}--\r\n"))));
            parts
        }
    } else {
        vec![Part::Data { offset: 0, length }]
    };
    let Some(body_length) = parts
        .iter()
        .try_fold(0u64, |length, part| length.checked_add(part.len()))
    else {
        return invalid_range(length);
    };
    response
        .header(header::CONTENT_TYPE, media_type.as_ref())
        .header(header::CONTENT_LENGTH, body_length)
        .body(if head {
            Body::empty()
        } else {
            file_body(file, parts)
        })
        .expect("valid file response")
}

fn invalid_range(length: u64) -> Response {
    (
        StatusCode::RANGE_NOT_SATISFIABLE,
        [(header::CONTENT_RANGE, format!("bytes */{length}"))],
    )
        .into_response()
}

fn file_body(file: File, parts: Vec<Part>) -> Body {
    let file = tokio::fs::File::from_std(file);
    let state = (file, parts.into_iter(), 0u64);
    Body::from_stream(stream::try_unfold(
        state,
        |(mut file, mut parts, mut remaining)| async move {
            while remaining == 0 {
                match parts.next() {
                    Some(Part::Header(bytes)) => return Ok(Some((bytes, (file, parts, 0)))),
                    Some(Part::Data { offset, length }) => {
                        file.seek(io::SeekFrom::Start(offset)).await?;
                        remaining = length;
                    }
                    None => return Ok(None),
                }
            }
            let mut buffer = vec![0; remaining.min(64 * 1024) as usize];
            let read = file.read(&mut buffer).await?;
            if read == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            buffer.truncate(read);
            Ok(Some((
                Bytes::from(buffer),
                (file, parts, remaining - read as u64),
            )))
        },
    ))
}
