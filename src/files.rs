//! Serving a directory: the `root` location action and `error_page` bodies.
//!
//! cauterp's locations used to do exactly two things — forward to a backend or
//! answer a bare status. A `root` location adds a third: read the file the
//! request path names out of a configured directory and send it, which is what
//! static sites, SPAs, and hand-written error pages need.
//!
//! The security boundary is the root directory, and it is enforced on the
//! *resolved* path, not on the requested string:
//!
//!   1. The request path is percent-decoded once. `%2e%2e` and `%2e%2e%2f`
//!      decode to `..` and `/`, so they are caught by the same segment check as
//!      a literal `../` — there is no second, weaker decoding pass anywhere.
//!   2. Any `..` segment rejects the request outright. Collapsing `a/../b` is
//!      not attempted: a request that tries to walk up has no file-serving
//!      business here, and rejecting it keeps the rule one line long.
//!   3. The candidate is canonicalised (so symlinks are followed) and must
//!      still start with the canonicalised root. A symlink pointing out of the
//!      root is therefore a miss, not an escape.
//!
//! A miss is a `404` — unless the location sets `spa`, in which case the index
//! file is served with `200` so a client-side router can handle the route. The
//! traversal rejections above are deliberately *not* given the SPA treatment:
//! answering a traversal attempt with the application shell teaches an attacker
//! nothing and costs one code path.
//!
//! The rest is HTTP/1.1 cache and range semantics (RFC 9110): `ETag` and
//! `Last-Modified` with their conditional requests, single-range `Range` /
//! `If-Range`, `HEAD`, and `Content-Type` from the file extension. Bodies are
//! streamed from the file in 64 KiB frames rather than buffered, because the
//! point of serving files is that they may be large; `error_page` bodies are
//! read whole, because error documents are small by definition.

use std::collections::HashMap;
use std::io::SeekFrom;
use std::path::{Component, Path, PathBuf};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use pin_project_lite::pin_project;
use rama::bytes::Bytes;
use rama::error::BoxError;
use rama::http::body::{Frame, SizeHint};
use rama::http::{Body, HeaderValue, Method, Request, Response, StatusCode, StreamingBody, header};
use tokio::io::{AsyncRead, AsyncSeekExt, ReadBuf};

/// Index file served for a directory request when a location sets no `index`.
pub const DEFAULT_INDEX: &str = "index.html";

/// Bytes read from the file per `poll_frame`. Large enough that the per-frame
/// overhead disappears under a gigabit link, small enough that a slow client
/// never pins a megabyte of disk read per connection.
const CHUNK_SIZE: usize = 64 * 1024;

/// Resolved `root` location: where to read files from, and how to treat a
/// directory or a miss. Built once at config load ([`StaticFiles::from_config`])
/// so a bad root fails loudly — including `--validate` — instead of at the
/// first request.
#[derive(Debug, Clone)]
pub struct StaticFiles {
    /// Absolute directory that bounds every lookup. Canonicalised per request
    /// rather than at load time so a root created after startup (a mounted
    /// volume, a deploy) starts working without a reload; the cost is one
    /// `canonicalize` syscall per file request.
    pub root: PathBuf,
    /// File names tried in order for a directory request. Never empty (a
    /// directory request that finds none is a miss, or the SPA fallback).
    pub index: Vec<String>,
    /// Serve the index with `200` for a path that resolves to nothing. Off by
    /// default: a plain static site must keep answering `404` for typos.
    pub spa: bool,
    /// Render an HTML listing for a directory with no index file.
    pub autoindex: bool,
}

impl StaticFiles {
    /// Validate a config `root` location into its resolved form.
    ///
    /// Rejections, all at config load so `--validate` catches them:
    ///   - a relative `root` (its meaning would depend on the daemon's cwd);
    ///   - an empty `index` list (nothing would ever be served for a directory);
    ///   - an index entry that is not a plain file name (`a/b`, `..`, `.`), since
    ///     it is joined onto the resolved directory and must not be able to
    ///     change which directory is being listed.
    pub fn from_config(
        root: &str,
        index: Option<&[String]>,
        spa: bool,
        autoindex: bool,
    ) -> Result<Self, BoxError> {
        let root_path = Path::new(root);
        if !root_path.is_absolute() {
            return Err(format!(
                "location root {root:?}: must be an absolute path (a relative root would \
                 depend on the directory cauterp happens to be started from)"
            )
            .into());
        }
        let index = match index {
            Some(names) => names.to_vec(),
            None => vec![DEFAULT_INDEX.to_string()],
        };
        if index.is_empty() {
            return Err(format!(
                "location root {root:?}: `index` must name at least one file \
                 (omit `index` to get [{DEFAULT_INDEX:?}])"
            )
            .into());
        }
        for name in &index {
            let path = Path::new(name);
            let plain = matches!(
                (path.components().count(), path.components().next()),
                (1, Some(Component::Normal(_)))
            );
            if !plain {
                return Err(format!(
                    "location root {root:?}: index {name:?} must be a plain file name \
                     inside the root (no path separators, no `.` or `..`)"
                )
                .into());
            }
        }
        Ok(Self {
            root: root_path.to_path_buf(),
            index,
            spa,
            autoindex,
        })
    }
}

/// Validate the `error_page` table: status code -> absolute file path.
///
/// Keys are strings in YAML (`"404": /404.html`) and are parsed here so
/// `"0404"` and `"404"` collide loudly instead of one silently winning. Only
/// 4xx/5xx are accepted: mapping a `200` would mean rewriting successful
/// responses, which is not what an error page is.
pub fn resolve_error_pages(
    map: &HashMap<String, String>,
    owner: &str,
) -> Result<HashMap<u16, PathBuf>, BoxError> {
    let mut pages = HashMap::with_capacity(map.len());
    for (key, file) in map {
        let status: u16 = key.trim().parse().map_err(|_| {
            format!("error_page {key:?} in {owner}: the key must be an HTTP status code")
        })?;
        if !(400..=599).contains(&status) {
            return Err(format!(
                "error_page {key:?} in {owner}: only 4xx and 5xx statuses can be remapped"
            )
            .into());
        }
        let path = PathBuf::from(file);
        if !path.is_absolute() {
            return Err(format!(
                "error_page {key:?} in {owner}: {file:?} must be an absolute path"
            )
            .into());
        }
        if pages.insert(status, path).is_some() {
            return Err(format!(
                "error_page in {owner}: status {status} is mapped twice (keys are \
                 numeric; {key:?} duplicates another entry)"
            )
            .into());
        }
    }
    Ok(pages)
}

/// Build the body for a configured `error_page`, or `None` when the file cannot
/// be read (the caller then keeps its original, usually empty, response — a
/// broken error page must not turn a 404 into a 500).
///
/// The original status is preserved, so `404: /404.html` is a 404 with the
/// file's body. `Content-Type` follows the file extension and defaults to
/// `text/html` for the extensionless case that an error document usually is.
/// The body is buffered: error documents are small, and one allocation is
/// cheaper than a streaming wrapper for a page nobody downloads twice.
pub async fn error_page_response(status: StatusCode, path: &Path) -> Option<Response> {
    let bytes = tokio::fs::read(path).await.ok()?;
    let content_type = mime_guess::from_path(path)
        .first_raw()
        .unwrap_or("text/html");
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, bytes.len().to_string())
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(bytes))
        .ok()
}

/// Percent-decode a request path into path segments, plus whether it named a
/// directory (had a trailing `/`).
///
/// Returns `None` for anything that must not be resolved against the root:
/// invalid percent escapes, non-UTF-8, a NUL byte, or a `..` segment. Encoding
/// is decoded *before* splitting, so `%2e%2e%2f` becomes `../` and is rejected
/// by the same rule as the literal form; an encoded `/` inside a segment is
/// decoded into a separator and cannot be used to hide a name from the
/// per-segment check.
fn decode_segments(raw: &str) -> Option<(Vec<String>, bool)> {
    let decoded = percent_decode_str(raw).decode_utf8().ok()?;
    if decoded.contains('\0') {
        return None;
    }
    let trailing_slash = decoded.ends_with('/');
    let mut segments = Vec::new();
    for segment in decoded.split('/') {
        match segment {
            "" | "." => {}
            ".." => return None,
            name => segments.push(name.to_string()),
        }
    }
    Some((segments, trailing_slash))
}

/// The canonicalised root directory. Canonicalising the root first means the
/// containment check compares resolved paths on both sides: if the root is
/// itself reached through a symlink, a file inside it still matches.
struct Root {
    canonical: PathBuf,
}

impl Root {
    async fn open(path: &Path) -> Option<Self> {
        let canonical = tokio::fs::canonicalize(path).await.ok()?;
        if !canonical.is_dir() {
            return None;
        }
        Some(Self { canonical })
    }

    /// Resolve `rel` inside the root. `None` when it does not exist, is not
    /// readable as metadata, or canonicalises to something outside the root
    /// (a symlink pointing out). Returns the file/directory flag so the caller
    /// does not need a second metadata call.
    async fn resolve(&self, rel: &Path) -> Option<(PathBuf, bool)> {
        let real = tokio::fs::canonicalize(self.canonical.join(rel))
            .await
            .ok()?;
        if !real.starts_with(&self.canonical) {
            return None;
        }
        let meta = tokio::fs::metadata(&real).await.ok()?;
        Some((real, meta.is_dir()))
    }
}

/// Serve `req` from a `root` location. Never fails: every rejection is a
/// status, because this runs inside an `Infallible` service.
pub async fn serve(req: &Request, cfg: &StaticFiles) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, "GET, HEAD")
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }

    let raw = req.uri().path_or_root();
    let Some((segments, trailing_slash)) = decode_segments(raw.as_ref()) else {
        return empty_response(StatusCode::NOT_FOUND);
    };
    let Some(root) = Root::open(&cfg.root).await else {
        return empty_response(StatusCode::NOT_FOUND);
    };

    let mut rel = PathBuf::new();
    for segment in &segments {
        rel.push(segment);
    }

    match root.resolve(&rel).await {
        Some((path, true)) => {
            // A directory URL without its trailing slash breaks every relative
            // link on the page, so send the client to the canonical URL first
            // (nginx does the same).
            if !trailing_slash {
                return directory_redirect(req);
            }
            for name in &cfg.index {
                if let Some((file, false)) = root.resolve(&rel.join(name)).await {
                    return file_response(req, &file).await;
                }
            }
            if cfg.autoindex {
                return listing_response(&path, &segments).await;
            }
            spa_or_not_found(req, &root, cfg).await
        }
        Some((path, false)) => file_response(req, &path).await,
        None => spa_or_not_found(req, &root, cfg).await,
    }
}

/// A path that resolved to nothing: the index for an SPA, else `404`. Used both
/// for a miss and for a directory with no index file and no `autoindex`.
async fn spa_or_not_found(req: &Request, root: &Root, cfg: &StaticFiles) -> Response {
    if cfg.spa
        && let Some(name) = cfg.index.first()
        && let Some((index, false)) = root.resolve(Path::new(name)).await
    {
        return file_response(req, &index).await;
    }
    empty_response(StatusCode::NOT_FOUND)
}

/// `301` to the same path with a trailing slash, keeping the query string.
fn directory_redirect(req: &Request) -> Response {
    let path = req.uri().path_or_root();
    let mut location = String::with_capacity(path.len() + 1);
    location.push_str(&path);
    location.push('/');
    let query = req.uri().query_or_empty();
    if !query.is_empty() {
        location.push('?');
        location.push_str(&query);
    }
    let Ok(value) = HeaderValue::from_str(&location) else {
        return empty_response(StatusCode::NOT_FOUND);
    };
    Response::builder()
        .status(StatusCode::MOVED_PERMANENTLY)
        .header(header::LOCATION, value)
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Answer with a file: conditional headers, then a single byte range if one was
/// requested and still valid, then the bytes themselves.
async fn file_response(req: &Request, path: &Path) -> Response {
    let Ok(meta) = tokio::fs::metadata(path).await else {
        return empty_response(StatusCode::NOT_FOUND);
    };
    if !meta.is_file() {
        return empty_response(StatusCode::NOT_FOUND);
    }
    let len = meta.len();
    let mtime = meta.modified().ok();
    let etag = etag_for(len, mtime);

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::ACCEPT_RANGES, "bytes");
    if let Ok(value) = HeaderValue::from_str(&etag) {
        builder = builder.header(header::ETAG, value);
    }
    if let Some(last_modified) = mtime.and_then(http_date)
        && let Ok(value) = HeaderValue::from_str(&last_modified)
    {
        builder = builder.header(header::LAST_MODIFIED, value);
    }

    if is_not_modified(req, &etag, mtime) {
        return builder
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .unwrap_or_else(|_| empty_response(StatusCode::NOT_FOUND));
    }

    if let Some(mime) = mime_guess::from_path(path).first_raw()
        && let Ok(value) = HeaderValue::from_str(mime)
    {
        builder = builder.header(header::CONTENT_TYPE, value);
    }

    let range = req
        .headers()
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .filter(|_| if_range_holds(req, &etag, mtime));
    let spec = match range {
        Some(value) => parse_range(value, len),
        None => RangeSpec::Full,
    };
    let (start, end) = match spec {
        RangeSpec::Full => (0, len.saturating_sub(1)),
        RangeSpec::Bytes { start, end } => (start, end),
        RangeSpec::Invalid | RangeSpec::Unsatisfiable => {
            return builder
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{len}"))
                .body(Body::empty())
                .unwrap_or_else(|_| empty_response(StatusCode::RANGE_NOT_SATISFIABLE));
        }
    };

    let partial = !matches!(spec, RangeSpec::Full);
    let length = if len == 0 { 0 } else { end - start + 1 };
    if partial {
        builder = builder
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{len}"));
    }
    builder = builder.header(header::CONTENT_LENGTH, length.to_string());

    if req.method() == Method::HEAD || length == 0 {
        return builder
            .body(Body::empty())
            .unwrap_or_else(|_| empty_response(StatusCode::NOT_FOUND));
    }

    let Ok(mut file) = tokio::fs::File::open(path).await else {
        return empty_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    if start > 0 && file.seek(SeekFrom::Start(start)).await.is_err() {
        return empty_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    builder
        .body(Body::new(FileBody::new(file, length)))
        .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

/// `ETag` derived from size and modification time. Quoted (RFC 9110 §8.8.3),
/// so `If-None-Match` can compare it literally, and stable across restarts so a
/// warm cache keeps working. A file rewritten with the same size inside the
/// same nanosecond is not a case worth a content hash.
fn etag_for(len: u64, mtime: Option<SystemTime>) -> String {
    let (secs, nanos) = match mtime.and_then(|t| t.duration_since(UNIX_EPOCH).ok()) {
        Some(d) => (d.as_secs(), d.subsec_nanos()),
        None => (0, 0),
    };
    format!("\"{len:x}-{secs:x}-{nanos:x}\"")
}

/// `If-None-Match` first, then `If-Modified-Since` — per RFC 9110 §13.2.2 a
/// validator header takes precedence over the date, so a client sending both
/// gets the ETag answer.
fn is_not_modified(req: &Request, etag: &str, mtime: Option<SystemTime>) -> bool {
    if let Some(value) = req
        .headers()
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        return etag_matches(value, etag);
    }
    if let (Some(value), Some(modified)) = (
        req.headers()
            .get(header::IF_MODIFIED_SINCE)
            .and_then(|v| v.to_str().ok()),
        mtime,
    ) && let (Some(since), Some(secs)) = (parse_http_date(value), modified_secs(modified))
    {
        return secs <= since;
    }
    false
}

/// Whether a `Range` header applies. With no `If-Range` it always does; with
/// one, the range is honoured only while the representation is unchanged —
/// `If-Range` is a strong validator (RFC 9110 §13.1.5), so a `W/` ETag never
/// qualifies and a date must match the `Last-Modified` second exactly.
fn if_range_holds(req: &Request, etag: &str, mtime: Option<SystemTime>) -> bool {
    let Some(value) = req
        .headers()
        .get(header::IF_RANGE)
        .and_then(|v| v.to_str().ok())
    else {
        return true;
    };
    let value = value.trim();
    if value.starts_with('"') {
        return value == etag;
    }
    match (parse_http_date(value), mtime.and_then(modified_secs)) {
        (Some(date), Some(modified)) => date == modified,
        _ => false,
    }
}

/// Does an `If-None-Match` value name this ETag? `*` matches any representation,
/// and weak comparison (`W/"..."`) is the correct mode for a cache validator.
fn etag_matches(header_value: &str, etag: &str) -> bool {
    header_value.split(',').any(|candidate| {
        let candidate = candidate.trim();
        candidate == "*" || candidate.trim_start_matches("W/") == etag
    })
}

/// What a `Range` header asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeSpec {
    /// No usable range: send the whole representation with `200`.
    Full,
    /// A satisfiable single range, inclusive on both ends.
    Bytes { start: u64, end: u64 },
    /// Syntactically valid but past the end (or an empty file): `416`.
    Unsatisfiable,
    /// Not a `bytes` range we understand: `416`, per this proxy's policy of
    /// refusing what it cannot serve correctly rather than guessing.
    Invalid,
}

/// Parse a single `bytes=` range against a body of `len` bytes. Multi-range
/// requests are answered with the full representation: multipart/byteranges is
/// not implemented, and a `200` is always a valid answer to a `Range` request.
pub fn parse_range(value: &str, len: u64) -> RangeSpec {
    let Some(spec) = value.trim().strip_prefix("bytes=") else {
        return RangeSpec::Invalid;
    };
    let spec = spec.trim();
    if spec.contains(',') {
        return RangeSpec::Full;
    }
    let Some((first, last)) = spec.split_once('-') else {
        return RangeSpec::Invalid;
    };
    let (first, last) = (first.trim(), last.trim());

    if first.is_empty() {
        let Ok(suffix) = last.parse::<u64>() else {
            return RangeSpec::Invalid;
        };
        if suffix == 0 || len == 0 {
            return RangeSpec::Unsatisfiable;
        }
        return RangeSpec::Bytes {
            start: len - suffix.min(len),
            end: len - 1,
        };
    }

    let Ok(start) = first.parse::<u64>() else {
        return RangeSpec::Invalid;
    };
    if len == 0 || start >= len {
        return RangeSpec::Unsatisfiable;
    }
    let end = if last.is_empty() {
        len - 1
    } else {
        match last.parse::<u64>() {
            Ok(end) => end.min(len - 1),
            Err(_) => return RangeSpec::Invalid,
        }
    };
    if start > end {
        return RangeSpec::Unsatisfiable;
    }
    RangeSpec::Bytes { start, end }
}

/// Directory listing for `autoindex`. Names are HTML-escaped for display and
/// percent-encoded for the link, because a filename may contain `&`, `<`, or a
/// space and neither place may break on it. The `..` entry is omitted at the
/// root, where it would point above the root.
async fn listing_response(dir: &Path, segments: &[String]) -> Response {
    let Ok(mut entries) = tokio::fs::read_dir(dir).await else {
        return empty_response(StatusCode::NOT_FOUND);
    };
    let mut names: Vec<(String, bool)> = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_dir = entry
            .file_type()
            .await
            .map(|kind| kind.is_dir())
            .unwrap_or(false);
        names.push((name, is_dir));
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));

    let mut html = String::with_capacity(256 + names.len() * 96);
    html.push_str("<!doctype html><html><head><meta charset=\"utf-8\"><title>Index of /");
    html.push_str(&escape_html(&segments.join("/")));
    html.push_str("</title></head><body><h1>Index of /");
    html.push_str(&escape_html(&segments.join("/")));
    html.push_str("</h1><ul>");
    if !segments.is_empty() {
        html.push_str("<li><a href=\"../\">../</a></li>");
    }
    for (name, is_dir) in &names {
        let slash = if *is_dir { "/" } else { "" };
        html.push_str("<li><a href=\"");
        html.push_str(&utf8_percent_encode(name, PATH_SEGMENT).to_string());
        html.push_str(slash);
        html.push_str("\">");
        html.push_str(&escape_html(name));
        html.push_str(slash);
        html.push_str("</a></li>");
    }
    html.push_str("</ul></body></html>");

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_LENGTH, html.len().to_string())
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(html))
        .unwrap_or_else(|_| empty_response(StatusCode::NOT_FOUND))
}

/// Percent-encode set for one path segment: everything outside the RFC 3986
/// unreserved characters. Encoding is always legal, and it keeps a filename
/// with `?`, `#`, or `&` from changing the meaning of the link.
const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Escape text for HTML element content and attribute values.
fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn empty_response(status: StatusCode) -> Response {
    Response::builder()
        .status(status)
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn modified_secs(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// IMF-fixdate, the only HTTP date format that needs to be *produced* (RFC
/// 9110 §5.6.7). `time`'s built-in RFC 2822 formatter writes a numeric offset
/// where HTTP requires the literal `GMT`.
const HTTP_DATE: &[time::format_description::FormatItem<'static>] = time::macros::format_description!(
    "[weekday repr:short], [day padding:zero] [month repr:short] [year] [hour repr:24 padding:zero]:[minute padding:zero]:[second padding:zero] GMT"
);

fn http_date(time: SystemTime) -> Option<String> {
    time::OffsetDateTime::from(time).format(HTTP_DATE).ok()
}

fn parse_http_date(value: &str) -> Option<u64> {
    let parsed = time::PrimitiveDateTime::parse(value.trim(), HTTP_DATE).ok()?;
    Some(parsed.assume_utc().unix_timestamp().max(0) as u64)
}

pin_project! {
    /// Response body streaming exactly `remaining` bytes from an open file, one
    /// [`CHUNK_SIZE`] frame at a time. `size_hint` is exact, so the HTTP server
    /// keeps the `Content-Length` the response already declares instead of
    /// falling back to chunked encoding.
    struct FileBody {
        #[pin]
        file: tokio::fs::File,
        remaining: u64,
    }
}

impl FileBody {
    fn new(file: tokio::fs::File, remaining: u64) -> Self {
        Self { file, remaining }
    }
}

impl StreamingBody for FileBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        if *this.remaining == 0 {
            return Poll::Ready(None);
        }
        let want = (*this.remaining).min(CHUNK_SIZE as u64) as usize;
        let mut buffer = vec![0u8; want];
        let mut read = ReadBuf::new(&mut buffer);
        match this.file.poll_read(cx, &mut read) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err.into()))),
            Poll::Ready(Ok(())) => {
                let filled = read.filled().len();
                if filled == 0 {
                    // The file shrank under us. Ending the body early is the
                    // only honest answer: the declared length is no longer true.
                    *this.remaining = 0;
                    return Poll::Ready(None);
                }
                *this.remaining -= filled as u64;
                buffer.truncate(filled);
                Poll::Ready(Some(Ok(Frame::data(Bytes::from(buffer)))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama::http::body::util::BodyExt;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    /// Unique directory per test (tests run in parallel), removed by the test.
    fn temp_dir() -> PathBuf {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "cauterp-files-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn request(method: Method, uri: &str, headers: &[(&str, &str)]) -> Request {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(Body::empty()).expect("request")
    }

    fn files(root: &Path, spa: bool, autoindex: bool) -> StaticFiles {
        StaticFiles::from_config(root.to_str().unwrap(), None, spa, autoindex).expect("config")
    }

    async fn body_bytes(resp: Response) -> Bytes {
        resp.into_body()
            .collect()
            .await
            .expect("collect body")
            .to_bytes()
    }

    // --- path decoding -----------------------------------------------------

    #[test]
    fn decode_segments_percent_decodes_and_drops_empty_segments() {
        let (segments, trailing) = decode_segments("/a%20b//c/").expect("decoded");
        assert_eq!(segments, vec!["a b".to_string(), "c".to_string()]);
        assert!(trailing);
    }

    #[test]
    fn decode_segments_rejects_dotdot_traversal() {
        assert!(decode_segments("/../etc/passwd").is_none());
        assert!(decode_segments("/a/../../etc/passwd").is_none());
    }

    #[test]
    fn decode_segments_rejects_encoded_dotdot_traversal() {
        assert!(decode_segments("/%2e%2e/etc/passwd").is_none());
        assert!(decode_segments("/%2E%2E%2Fetc/passwd").is_none());
        assert!(decode_segments("/safe/%2e%2e/%2e%2e/etc").is_none());
    }

    #[test]
    fn decode_segments_rejects_nul_and_bad_utf8() {
        assert!(decode_segments("/a%00b").is_none());
        assert!(decode_segments("/%ff").is_none());
    }

    // --- resolution against a real directory -------------------------------

    #[tokio::test]
    async fn serve_returns_the_file_for_a_hit() {
        let dir = temp_dir();
        std::fs::write(dir.join("hello.txt"), b"hello").unwrap();
        let resp = serve(
            &request(Method::GET, "/hello.txt", &[]),
            &files(&dir, false, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain"
        );
        assert_eq!(resp.headers().get(header::CONTENT_LENGTH).unwrap(), "5");
        assert_eq!(body_bytes(resp).await, Bytes::from_static(b"hello"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn serve_answers_404_for_a_miss() {
        let dir = temp_dir();
        let resp = serve(
            &request(Method::GET, "/missing.txt", &[]),
            &files(&dir, false, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn serve_spa_falls_back_to_the_index() {
        let dir = temp_dir();
        std::fs::write(dir.join("index.html"), b"<app>").unwrap();
        let resp = serve(
            &request(Method::GET, "/some/route", &[]),
            &files(&dir, true, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await, Bytes::from_static(b"<app>"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn serve_spa_without_an_index_file_still_answers_404() {
        let dir = temp_dir();
        let resp = serve(
            &request(Method::GET, "/nope", &[]),
            &files(&dir, true, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn serve_rejects_traversal_above_the_root() {
        let dir = temp_dir();
        let outside = dir.parent().unwrap().join("cauterp-files-outside.txt");
        std::fs::write(&outside, b"secret").unwrap();
        let resp = serve(
            &request(Method::GET, "/../cauterp-files-outside.txt", &[]),
            &files(&dir, true, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        std::fs::remove_file(outside).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn serve_rejects_encoded_traversal() {
        let dir = temp_dir();
        let resp = serve(
            &request(Method::GET, "/%2e%2e/%2e%2e/etc/passwd", &[]),
            &files(&dir, false, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serve_rejects_a_symlink_out_of_the_root() {
        let dir = temp_dir();
        let outside = dir.parent().unwrap().join("cauterp-files-link-target.txt");
        std::fs::write(&outside, b"secret").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("link.txt")).unwrap();
        let resp = serve(
            &request(Method::GET, "/link.txt", &[]),
            &files(&dir, false, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        std::fs::remove_file(dir.join("link.txt")).unwrap();
        std::fs::remove_file(outside).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn serve_directory_request_resolves_the_index() {
        let dir = temp_dir();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/index.html"), b"sub index").unwrap();
        let resp = serve(
            &request(Method::GET, "/sub/", &[]),
            &files(&dir, false, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await, Bytes::from_static(b"sub index"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn serve_directory_without_trailing_slash_redirects() {
        let dir = temp_dir();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let resp = serve(
            &request(Method::GET, "/sub", &[]),
            &files(&dir, false, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/sub/");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn serve_autoindex_escapes_names_and_hides_root_parent() {
        let dir = temp_dir();
        std::fs::write(dir.join("a<b>.txt"), b"x").unwrap();
        std::fs::create_dir_all(dir.join("dir")).unwrap();
        let resp = serve(&request(Method::GET, "/", &[]), &files(&dir, false, true)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let html = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(html.contains("a&lt;b&gt;.txt"), "{html}");
        assert!(html.contains("a%3Cb%3E.txt"), "{html}");
        assert!(html.contains("dir/"), "{html}");
        assert!(!html.contains("href=\"../\""), "root listing must omit ..");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn serve_head_has_no_body_but_declares_the_length() {
        let dir = temp_dir();
        std::fs::write(dir.join("hello.txt"), b"hello").unwrap();
        let resp = serve(
            &request(Method::HEAD, "/hello.txt", &[]),
            &files(&dir, false, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(header::CONTENT_LENGTH).unwrap(), "5");
        assert!(body_bytes(resp).await.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn serve_rejects_methods_other_than_get_and_head() {
        let dir = temp_dir();
        let resp = serve(
            &request(Method::POST, "/x", &[]),
            &files(&dir, false, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(resp.headers().get(header::ALLOW).unwrap(), "GET, HEAD");
        std::fs::remove_dir_all(dir).unwrap();
    }

    // --- conditionals ------------------------------------------------------

    #[test]
    fn not_modified_matches_etag_and_wildcard() {
        let mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let etag = etag_for(5, Some(mtime));
        let req = request(Method::GET, "/", &[("if-none-match", etag.as_str())]);
        assert!(is_not_modified(&req, &etag, Some(mtime)));
        let req = request(Method::GET, "/", &[("if-none-match", "*")]);
        assert!(is_not_modified(&req, &etag, Some(mtime)));
        let req = request(Method::GET, "/", &[("if-none-match", "\"other\"")]);
        assert!(!is_not_modified(&req, &etag, Some(mtime)));
    }

    #[test]
    fn not_modified_compares_if_modified_since_by_second() {
        let mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_000) + Duration::from_millis(500);
        let date = http_date(mtime).unwrap();
        assert_eq!(date, "Tue, 14 Nov 2023 22:13:20 GMT");
        let req = request(Method::GET, "/", &[("if-modified-since", date.as_str())]);
        assert!(is_not_modified(
            &req,
            &etag_for(5, Some(mtime)),
            Some(mtime)
        ));
        let older = request(
            Method::GET,
            "/",
            &[("if-modified-since", "Tue, 14 Nov 2023 22:13:19 GMT")],
        );
        assert!(!is_not_modified(
            &older,
            &etag_for(5, Some(mtime)),
            Some(mtime)
        ));
    }

    #[tokio::test]
    async fn serve_conditional_request_answers_304_without_a_body() {
        let dir = temp_dir();
        std::fs::write(dir.join("a.txt"), b"abc").unwrap();
        let meta = std::fs::metadata(dir.join("a.txt")).unwrap();
        let etag = etag_for(meta.len(), meta.modified().ok());
        let resp = serve(
            &request(Method::GET, "/a.txt", &[("if-none-match", etag.as_str())]),
            &files(&dir, false, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(resp.headers().get(header::ETAG).unwrap(), etag.as_str());
        assert!(body_bytes(resp).await.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    // --- ranges ------------------------------------------------------------

    #[test]
    fn parse_range_reads_first_last_and_suffix_forms() {
        assert_eq!(
            parse_range("bytes=0-9", 100),
            RangeSpec::Bytes { start: 0, end: 9 }
        );
        assert_eq!(
            parse_range("bytes=5-", 100),
            RangeSpec::Bytes { start: 5, end: 99 }
        );
        assert_eq!(
            parse_range("bytes=-5", 100),
            RangeSpec::Bytes { start: 95, end: 99 }
        );
    }

    #[test]
    fn parse_range_clamps_the_end_to_the_body() {
        assert_eq!(
            parse_range("bytes=90-200", 100),
            RangeSpec::Bytes { start: 90, end: 99 }
        );
        assert_eq!(
            parse_range("bytes=-500", 100),
            RangeSpec::Bytes { start: 0, end: 99 }
        );
    }

    #[test]
    fn parse_range_rejects_invalid_and_unsatisfiable() {
        assert_eq!(parse_range("bytes=abc", 100), RangeSpec::Invalid);
        assert_eq!(parse_range("items=0-9", 100), RangeSpec::Invalid);
        assert_eq!(parse_range("bytes=0", 100), RangeSpec::Invalid);
        assert_eq!(parse_range("bytes=200-300", 100), RangeSpec::Unsatisfiable);
        assert_eq!(parse_range("bytes=5-2", 100), RangeSpec::Unsatisfiable);
        assert_eq!(parse_range("bytes=-0", 100), RangeSpec::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-0", 0), RangeSpec::Unsatisfiable);
    }

    #[test]
    fn parse_range_declines_multi_range() {
        assert_eq!(parse_range("bytes=0-1,4-5", 100), RangeSpec::Full);
    }

    #[tokio::test]
    async fn serve_range_answers_206_with_content_range() {
        let dir = temp_dir();
        std::fs::write(dir.join("a.txt"), b"0123456789").unwrap();
        let resp = serve(
            &request(Method::GET, "/a.txt", &[("range", "bytes=2-4")]),
            &files(&dir, false, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes 2-4/10"
        );
        assert_eq!(resp.headers().get(header::CONTENT_LENGTH).unwrap(), "3");
        assert_eq!(body_bytes(resp).await, Bytes::from_static(b"234"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn serve_unsatisfiable_range_answers_416() {
        let dir = temp_dir();
        std::fs::write(dir.join("a.txt"), b"0123456789").unwrap();
        let resp = serve(
            &request(Method::GET, "/a.txt", &[("range", "bytes=99-")]),
            &files(&dir, false, false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            resp.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes */10"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    // --- config validation -------------------------------------------------

    #[test]
    fn static_files_defaults_the_index_and_rejects_a_relative_root() {
        let cfg = StaticFiles::from_config("/srv/www", None, false, false).unwrap();
        assert_eq!(cfg.index, vec!["index.html".to_string()]);
        assert!(StaticFiles::from_config("srv/www", None, false, false).is_err());
    }

    #[test]
    fn static_files_rejects_index_entries_that_escape_the_directory() {
        let bad = vec!["../index.html".to_string()];
        assert!(StaticFiles::from_config("/srv/www", Some(&bad), false, false).is_err());
        let nested = vec!["sub/index.html".to_string()];
        assert!(StaticFiles::from_config("/srv/www", Some(&nested), false, false).is_err());
        let empty: Vec<String> = Vec::new();
        assert!(StaticFiles::from_config("/srv/www", Some(&empty), false, false).is_err());
    }

    #[test]
    fn error_pages_parse_valid_maps_and_reject_bad_entries() {
        let mut ok = HashMap::new();
        ok.insert("404".to_string(), "/404.html".to_string());
        let pages = resolve_error_pages(&ok, "example.local").unwrap();
        assert_eq!(pages[&404], PathBuf::from("/404.html"));

        let mut relative = HashMap::new();
        relative.insert("404".to_string(), "404.html".to_string());
        assert!(resolve_error_pages(&relative, "example.local").is_err());

        let mut bad_status = HashMap::new();
        bad_status.insert("418abc".to_string(), "/x.html".to_string());
        assert!(resolve_error_pages(&bad_status, "example.local").is_err());

        let mut ok_status = HashMap::new();
        ok_status.insert("200".to_string(), "/x.html".to_string());
        assert!(resolve_error_pages(&ok_status, "example.local").is_err());
    }

    #[tokio::test]
    async fn error_page_response_keeps_the_status_and_reads_the_file() {
        let dir = temp_dir();
        std::fs::write(dir.join("404.html"), b"<h1>gone</h1>").unwrap();
        let resp = error_page_response(StatusCode::NOT_FOUND, &dir.join("404.html"))
            .await
            .expect("error page");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/html"
        );
        assert_eq!(body_bytes(resp).await, Bytes::from_static(b"<h1>gone</h1>"));
        assert!(
            error_page_response(StatusCode::NOT_FOUND, &dir.join("missing.html"))
                .await
                .is_none()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
