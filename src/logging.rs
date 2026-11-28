//! Logging: daily-rotating access and error log files with gzip archival and
//! retention, plus request identity.
//!
//! Two file appenders are created under `log_dir`:
//!   - `access.log.YYYY-MM-DD` — one entry per proxied HTTP request
//!   - `error.log.YYYY-MM-DD` — warnings and errors from the proxy and rama
//!
//! A background task wakes hourly, gzips any log file whose date suffix is
//! before today, and then deletes archived (`.gz`) files that have fallen out
//! of the retention window (`--log-retain-days`, default 14; `0` keeps archives
//! forever). The current day's file stays uncompressed for active appending
//! while older files are compressed in place — matching nginx + logrotate.
//!
//! `RUST_LOG` controls the verbosity of the error-file (default WARN) and stderr
//! (default INFO) layers. Access log entries are always emitted to the
//! `access.log` file regardless of `RUST_LOG` (the file layer filters on the
//! `cauterp::access` target only, not on level), so no request goes unlogged.
//! Access entries are also mirrored to stderr so they reach journald
//! (`journalctl -u cauterp`) under the default `RUST_LOG=info`; the file keeps a
//! clean, nginx-style format (no level/target prefix) while the journal line
//! carries level+target for easy `journalctl -g` filtering.
//!
//! `--log-format` (`LOG_FORMAT`) selects the access-log line shape:
//!   - `text` (default): `key=value` fields after a `request` message, matching
//!     the historical access log.
//!   - `json`: one structured JSON object per request, for log aggregation.
//!   - `combined`: Apache/NCSA common-log line extended with referer and user
//!     agent, so goaccess/awstats-style tooling can read the file as-is.
//!
//! Every access line carries a request id ([`resolve_request_id`]): the
//! client's `X-Request-ID` when it is well formed, otherwise one minted per
//! request from the process start time and a counter. The proxy forwards it to
//! the backend and echoes it on the response, so a single id links the access
//! line, the upstream WARN for a 5xx, and whatever the backend logged.

use std::fmt;
use std::io;
use std::io::IsTerminal;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::ValueEnum;
use rama::error::{BoxError, ErrorContext};
use rama::http::Version;
use time::OffsetDateTime;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter;
use tracing_subscriber::{EnvFilter, Layer, layer::SubscriberExt, util::SubscriberInitExt};

/// The tracing target used for access-log events. Events emitted with this target
/// are routed exclusively to `access.log`; everything else goes to `error.log`
/// and stderr.
pub const ACCESS_LOG_TARGET: &str = "cauterp::access";

/// Wire header carrying the request id. It is both accepted from the client
/// (when well formed) and set on the request forwarded to the backend.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Default retention window for archived (`.gz`) log files, in days.
pub const DEFAULT_LOG_RETAIN_DAYS: u32 = 14;

/// The request id assigned to an in-flight request, stored on the request
/// extensions by the proxy so every log line emitted while serving it — the
/// rejection WARNs included, which never reach the access log — can name the
/// same id.
#[derive(Debug, Clone)]
pub struct RequestId(String);

impl RequestId {
    pub fn new(id: String) -> Self {
        Self(id)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl rama::extensions::Extension for RequestId {}

/// Shape of one access-log line, selected by `--log-format` / `LOG_FORMAT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "lower")]
pub enum LogFormat {
    /// `key=value` fields after a `request` message (the historical format).
    Text,
    /// One structured JSON object per request.
    Json,
    /// Apache/NCSA combined log line.
    Combined,
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Combined => "combined",
        })
    }
}

/// The selected format, set once by [`init_logging`] and read by
/// [`emit_access`]. A process-wide cell rather than a field on the proxy: the
/// tracing subscriber is itself global, and the format is a startup-only CLI
/// setting that a reload never changes.
static LOG_FORMAT: AtomicU8 = AtomicU8::new(0);

fn set_log_format(format: LogFormat) {
    let code = match format {
        LogFormat::Text => 0,
        LogFormat::Json => 1,
        LogFormat::Combined => 2,
    };
    LOG_FORMAT.store(code, Ordering::Relaxed);
}

fn log_format() -> LogFormat {
    match LOG_FORMAT.load(Ordering::Relaxed) {
        1 => LogFormat::Json,
        2 => LogFormat::Combined,
        _ => LogFormat::Text,
    }
}

/// Holds the `WorkerGuard`s for the non-blocking file writers. Must be kept
/// alive for the lifetime of the program — dropping it flushes and stops the
/// background writer threads.
pub struct LogGuards {
    _access: WorkerGuard,
    _error: WorkerGuard,
}

/// Initialise the global tracing subscriber with:
///   - daily-rotating `access.log` (only `cauterp::access` target, no level/target),
///   - daily-rotating `error.log` (WARN+ non-access),
///   - stderr / journald mirror (INFO+ everything, including access; respects
///     `RUST_LOG`).
///
/// `format` selects the access-line shape (see [`LogFormat`]); only
/// `LogFormat::Json` switches the sinks to JSON, `Text` and `Combined` are both
/// one plain line per event. Also spawns the single background task that
/// compresses old log files and enforces `retain_days`.
///
/// Returns `Err` (instead of panicking) if the log directory is not writable,
/// so the caller can print a clear, actionable message to stderr/journald
/// and exit cleanly — rather than a restart-loop of truncated panics.
pub fn init_logging(
    log_dir: &Path,
    format: LogFormat,
    retain_days: u32,
) -> Result<LogGuards, BoxError> {
    // Ensure the log directory exists. If we can't create it (e.g. the cauterp
    // user doesn't have permission to mkdir under /var/log), return a clear
    // error with the exact fix command instead of letting the appender panic
    // later with an unhelpful, truncated message.
    std::fs::create_dir_all(log_dir).context(format!(
        "cannot create log directory {}; ensure it exists and is writable by \
         the cauterp user, e.g.:\n  sudo install -d -o cauterp -g cauterp -m 0750 {}",
        log_dir.display(),
        log_dir.display(),
    ))?;

    // Verify the directory is actually writable by creating and removing a
    // test file. create_dir_all can succeed (dir already exists) but the
    // directory might still be owned by root with no write permission for the
    // cauterp user — this catches that case early with the same clear message.
    let test_file = log_dir.join(".cauterp_write_test");
    std::fs::write(&test_file, b"").context(format!(
        "log directory {} is not writable by the cauterp user; fix with:\n  \
             sudo install -d -o cauterp -g cauterp -m 0750 {}",
        log_dir.display(),
        log_dir.display(),
    ))?;
    std::fs::remove_file(&test_file).ok();

    // --- Access log (daily rolling, non-blocking) ---
    // Use the Builder API (not RollingFileAppender::new) because `new()`
    // calls `.expect()` and panics on failure. The builder's `.build()`
    // returns a Result, so a permissions failure here becomes a clean
    // error message + exit(1) instead of a panic + restart-loop.
    let access_appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("access.log")
        .build(log_dir)
        .context(format!(
            "cannot create access log file in {}; ensure the directory is writable \
             by the cauterp user, e.g.:\n  sudo install -d -o cauterp -g cauterp -m 0750 {}",
            log_dir.display(),
            log_dir.display(),
        ))?;
    let (access_nb, access_guard) =
        tracing_appender::non_blocking::NonBlocking::new(access_appender);

    // --- Error log (daily rolling, non-blocking) ---
    let error_appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("error.log")
        .build(log_dir)
        .context(format!(
            "cannot create error log file in {}; ensure the directory is writable \
             by the cauterp user, e.g.:\n  sudo install -d -o cauterp -g cauterp -m 0750 {}",
            log_dir.display(),
            log_dir.display(),
        ))?;
    let (error_nb, error_guard) = tracing_appender::non_blocking::NonBlocking::new(error_appender);

    // Target-based filters: access events vs everything else. Cloned into both
    // format branches below (FilterFn and EnvFilter are cheaply Clone).
    let is_access = filter::filter_fn(|meta| meta.target() == ACCESS_LOG_TARGET);
    let non_access = filter::filter_fn(|meta| meta.target() != ACCESS_LOG_TARGET);

    // RUST_LOG controls error-file (default WARN) and stderr/journald (default
    // INFO). The access file layer filters on target only (no level filter), so
    // access entries always reach the file regardless of RUST_LOG.
    let error_env = EnvFilter::builder()
        .with_default_directive(tracing::level_filters::LevelFilter::WARN.into())
        .from_env_lossy();
    let stderr_env = EnvFilter::builder()
        .with_default_directive(tracing::level_filters::LevelFilter::INFO.into())
        .from_env_lossy();

    set_log_format(format);

    // Only `json` changes the fmt layer's format type parameter, so the two
    // branches produce different concrete layer types — the subscriber tree is
    // therefore built in two branches (each ends in `.init()`, returning
    // `()`, so the if/else arms unify on `()`).
    if format == LogFormat::Json {
        tracing_subscriber::registry()
            // Access log file: only cauterp::access, clean, JSON.
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(access_nb)
                    .with_ansi(false)
                    .with_target(false)
                    .with_level(false)
                    .json()
                    .with_filter(is_access.clone()),
            )
            // Error log file: WARN+ non-access, JSON.
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(error_nb)
                    .with_ansi(false)
                    .json()
                    .with_filter(non_access.clone())
                    .with_filter(error_env.clone()),
            )
            // stderr / journald: INFO+ everything (incl. access), JSON.
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .json()
                    .with_filter(stderr_env.clone()),
            )
            .init();
    } else {
        tracing_subscriber::registry()
            // Access log file: only cauterp::access, no level/target prefix.
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(access_nb)
                    .with_ansi(false)
                    .with_target(false)
                    .with_level(false)
                    .with_filter(is_access),
            )
            // Error log file: WARN+ non-access.
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(error_nb)
                    .with_ansi(false)
                    .with_filter(non_access)
                    .with_filter(error_env),
            )
            // stderr / journald: INFO+ everything (incl. access), so access
            // lines reach journald. Target+level are shown (the fmt default) so
            // `journalctl -u cauterp -g cauterp::access` and `-g "WARN|ERROR"`
            // both work. Colour only when stderr really is a terminal:
            // `tracing-subscriber` defaults to ANSI whenever `NO_COLOR` is
            // unset, which would put escape codes around every field value and
            // break `grep 'sni=None'`-style matching on a redirected
            // stderr/journald capture.
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_ansi(std::io::stderr().is_terminal())
                    .with_filter(stderr_env),
            )
            .init();
    }

    // Spawn the single background log-archival task (gzip + retention).
    spawn_log_archiver(log_dir.to_path_buf(), retain_days);

    Ok(LogGuards {
        _access: access_guard,
        _error: error_guard,
    })
}

// --- Request identity --------------------------------------------------------

/// Resolve the request id for one request: the client-supplied value when it
/// satisfies [`valid_request_id`], otherwise a freshly minted one.
///
/// A supplied id is only accepted when it is 8..=64 characters of
/// `[A-Za-z0-9._-]`. Anything else is replaced rather than sanitised: an id
/// carrying spaces, quotes or control characters would be the one field an
/// attacker could use to forge or split access-log lines, and a proxy that
/// rewrites it keeps the log trustworthy without rejecting the request.
pub fn resolve_request_id(supplied: Option<&str>) -> String {
    supplied
        .filter(|id| valid_request_id(id))
        .map(str::to_owned)
        .unwrap_or_else(mint_request_id)
}

/// Whether `id` may be used verbatim as a request id: 8 to 64 characters, all
/// from `[A-Za-z0-9._-]`.
fn valid_request_id(id: &str) -> bool {
    (8..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Mint a request id from the process start time (`<epoch seconds>` in hex) and
/// a per-process counter, e.g. `68a1b2c3-1e`.
///
/// No RNG is involved: uniqueness inside the process comes from the counter, and
/// across restarts from the start second. Ids are therefore stable-shaped and
/// cheap enough to mint on every request that does not carry a usable one.
fn mint_request_id() -> String {
    static PROCESS_START: OnceLock<String> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(1);

    let start = PROCESS_START.get_or_init(|| {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        format!("{secs:08x}")
    });
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{start}-{seq:x}")
}

// --- Access-line rendering ---------------------------------------------------

/// One access-log record. Built by the proxy once the response body has
/// finished streaming, then rendered by [`render_text`] / [`render_combined`]
/// (or emitted as structured fields in JSON mode) by [`emit_access`].
///
/// Timings are whole [`Duration`]s here and rounded to integer milliseconds at
/// render time, so the renderers are pure and the proxies of a request are
/// captured once, at the point they are known.
pub struct AccessLine<'a> {
    /// The client IP actually used (PROXY-protocol address when enabled, else
    /// the TCP peer). Apache's `%h` field in `combined`.
    pub remote_addr: Option<IpAddr>,
    pub method: &'a str,
    /// Origin-form request target (`/path?query`) for the combined request line.
    pub target: &'a str,
    /// Path only, the historical `path` field.
    pub path: &'a str,
    pub version: Version,
    pub domain: &'a str,
    pub backend: Option<&'a str>,
    /// Status sent to the client (the proxy synthesises 502/504 itself).
    pub status: u16,
    /// Status the backend answered with, `None` when the proxy synthesised the
    /// response (backend unreachable, timed out, or an unparseable upstream URI).
    pub upstream_status: Option<u16>,
    /// Upstream error text for the 5xx WARN; `None` on success.
    pub upstream_error: Option<&'a str>,
    pub bytes: u64,
    /// Total request time (headers + body), nginx's `$request_time`.
    pub duration: Duration,
    /// Total upstream time (dispatch to last body byte), nginx's
    /// `$upstream_response_time`.
    pub upstream: Option<Duration>,
    /// Dispatch to backend response headers, nginx's `$upstream_header_time`.
    pub upstream_headers: Option<Duration>,
    pub retries: u32,
    pub tls_version: Option<&'a str>,
    pub ja3: Option<&'a str>,
    pub ja4: Option<&'a str>,
    pub referer: &'a str,
    pub user_agent: &'a str,
    pub request_id: &'a str,
    pub timestamp: OffsetDateTime,
}

/// Render one access line in the default `text` shape: a `request` message
/// followed by `key=value` fields. The field set and order are unchanged from
/// the pre-format-selection log, with the request id and upstream facts
/// appended.
pub fn render_text(line: &AccessLine<'_>) -> String {
    let duration_ms = line.duration.as_secs_f64() * 1000.0;
    format!(
        "request remote_addr={:?} method={} path={} domain={} backend={} \
         status={} bytes={} duration_ms={duration_ms:.3} referer={} user_agent={} \
         request_id={} upstream_status={} upstream_ms={} upstream_headers_ms={} \
         retries={} tls_version={} ja3={} ja4={}",
        line.remote_addr,
        line.method,
        line.path,
        line.domain,
        line.backend.unwrap_or("-"),
        line.status,
        line.bytes,
        line.referer,
        line.user_agent,
        line.request_id,
        opt_u64(line.upstream_status.map(u64::from)),
        opt_u64(line.upstream.map(ms)),
        opt_u64(line.upstream_headers.map(ms)),
        line.retries,
        line.tls_version.unwrap_or("-"),
        line.ja3.unwrap_or("-"),
        line.ja4.unwrap_or("-"),
    )
}

/// Render one access line in Apache/NCSA combined form:
///
/// ```text
/// host - - [d/Mon/Y:H:M:S +0000] "METHOD target HTTP/x.y" status bytes "referer" "user-agent" request_ms upstream_ms request_id
/// ```
///
/// `request_ms` / `upstream_ms` and `request_id` are appended after the
/// standard combined fields, which the usual tooling ignores; `upstream_ms` is
/// `-` when there was no upstream response. Absent header values are `-`, and
/// quotes and backslashes inside the request target, referer and user agent are
/// backslash-escaped so a header value cannot break the line's field structure.
/// The timestamp is UTC (the `+0000` offset is literal).
pub fn render_combined(line: &AccessLine<'_>) -> String {
    const TIMESTAMP: &[time::format_description::FormatItem<'static>] = time::macros::format_description!(
        "[day]/[month repr:short]/[year]:[hour]:[minute]:[second]"
    );
    let stamp = line.timestamp.format(TIMESTAMP).unwrap_or_default();
    let client = line
        .remote_addr
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "-".to_string());
    format!(
        "{client} - - [{stamp} +0000] \"{} {} {:?}\" {} {} \"{}\" \"{}\" {} {} {}",
        line.method,
        escape(line.target),
        line.version,
        line.status,
        line.bytes,
        escape(line.referer),
        escape(line.user_agent),
        ms(line.duration),
        opt_u64(line.upstream.map(ms)),
        line.request_id,
    )
}

/// Emit one access record to the access log (and, in `text`/`combined` mode, the
/// stderr mirror), then the accompanying WARN for a 5xx.
///
/// The 5xx WARN goes to the error log with the same request id: an access line
/// alone cannot say *why* an upstream failed, and the error log is where the
/// backend's error text and the same id make the two findable together.
pub fn emit_access(line: &AccessLine<'_>) {
    match log_format() {
        LogFormat::Text => tracing::info!(target: ACCESS_LOG_TARGET, "{}", render_text(line)),
        LogFormat::Combined => {
            tracing::info!(target: ACCESS_LOG_TARGET, "{}", render_combined(line))
        }
        LogFormat::Json => emit_json_access(line),
    }

    if line.status >= 500 {
        tracing::warn!(
            request_id = %line.request_id,
            domain = %line.domain,
            backend = %line.backend.unwrap_or("-"),
            status = line.status,
            error = %line.upstream_error.unwrap_or("-"),
            "upstream request failed",
        );
    }
}

/// Emit one access record as structured fields, which the JSON sink serialises
/// as one object. Kept separate from [`emit_access`] so the field set can be
/// asserted against a capturing subscriber without touching the process-wide
/// format.
fn emit_json_access(line: &AccessLine<'_>) {
    tracing::info!(
        target: ACCESS_LOG_TARGET,
        remote_addr = ?line.remote_addr,
        method = %line.method,
        path = %line.path,
        domain = %line.domain,
        backend = %line.backend.unwrap_or("-"),
        status = line.status,
        bytes = line.bytes,
        duration_ms = format!("{:.3}", line.duration.as_secs_f64() * 1000.0),
        referer = %line.referer,
        user_agent = %line.user_agent,
        request_id = %line.request_id,
        upstream_status = line.upstream_status.map(u64::from),
        upstream_ms = line.upstream.map(ms),
        upstream_headers_ms = line.upstream_headers.map(ms),
        retries = line.retries,
        tls_version = %line.tls_version.unwrap_or("-"),
        ja3 = %line.ja3.unwrap_or("-"),
        ja4 = %line.ja4.unwrap_or("-"),
        "request",
    );
}

/// Escape the characters that would otherwise break a quoted combined-log
/// field: backslash first (so the escaping itself is unambiguous), then the
/// double quote.
fn escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn ms(duration: Duration) -> u64 {
    duration.as_millis() as u64
}

fn opt_u64(value: Option<u64>) -> String {
    value.map_or_else(|| "-".to_string(), |v| v.to_string())
}

// --- Log file archival (gzip compression and retention) -----------------------

/// Spawn the background task that wakes every hour, gzips any log file whose
/// date suffix is before today, and deletes archives older than `retain_days`.
fn spawn_log_archiver(log_dir: PathBuf, retain_days: u32) {
    tokio::spawn(async move {
        loop {
            if let Err(e) = archive_old_logs(&log_dir, retain_days) {
                tracing::warn!(
                    error = %e,
                    log_dir = %log_dir.display(),
                    "failed to archive old log files",
                );
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
}

/// One archival pass: compress yesterday-and-older files, then enforce the
/// retention window. Both steps share this single task so the log directory has
/// exactly one writer/remover and the two never race each other.
fn archive_old_logs(log_dir: &Path, retain_days: u32) -> io::Result<()> {
    compress_old_logs(log_dir)?;
    delete_expired_archives(log_dir, retain_days)
}

/// Gzip all log files in `log_dir` whose `YYYY-MM-DD` date suffix is before
/// today. Today's file is left uncompressed because it is being actively
/// written to by the `RollingFileAppender`.
fn compress_old_logs(log_dir: &Path) -> io::Result<()> {
    let today = today_utc();
    for entry in std::fs::read_dir(log_dir)? {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        // Skip already-compressed files.
        if name.ends_with(".gz") {
            continue;
        }
        // Skip today's file — it's being actively written to.
        if log_file_date(name) == Some(today) {
            continue;
        }
        // Compress it in place.
        if let Err(e) = gzip_file(&path) {
            tracing::warn!(
                file = %path.display(),
                error = %e,
                "failed to gzip old log file",
            );
        }
    }
    Ok(())
}

/// Delete archived log files (`*.gz`) whose date suffix is at least
/// `retain_days` days before today. `retain_days == 0` disables deletion, like
/// the other `0`-means-off limits in the CLI.
fn delete_expired_archives(log_dir: &Path, retain_days: u32) -> io::Result<()> {
    if retain_days == 0 {
        return Ok(());
    }
    let names: Vec<String> = std::fs::read_dir(log_dir)?
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            Some(name)
        })
        .collect();
    for name in expired_archives(names, today_utc(), retain_days) {
        let path = log_dir.join(&name);
        if let Err(e) = std::fs::remove_file(&path) {
            tracing::warn!(
                file = %path.display(),
                error = %e,
                "failed to delete expired log archive",
            );
        }
    }
    Ok(())
}

/// Select the archived log file names that fall outside the retention window:
/// `.gz` files whose `YYYY-MM-DD` suffix is `retain_days` or more days before
/// `today`. Future-dated names are kept (a clock skew must never delete the
/// file the daemon is about to write into). Pure, so the retention policy is
/// testable without touching a filesystem.
fn expired_archives(
    names: impl IntoIterator<Item = String>,
    today: time::Date,
    retain_days: u32,
) -> Vec<String> {
    if retain_days == 0 {
        return Vec::new();
    }
    let retain = i64::from(retain_days);
    names
        .into_iter()
        .filter(|name| {
            // Only archives are ever deleted: an uncompressed file may be one a
            // gzip attempt could not handle, and losing it would lose the log.
            if !name.ends_with(".gz") {
                return false;
            }
            let Some(date) = log_file_date(name) else {
                return false;
            };
            (today - date).whole_days() >= retain
        })
        .collect()
}

/// The `YYYY-MM-DD` date suffix of a log file name (`access.log.2026-11-01` or
/// `access.log.2026-11-01.gz`), or `None` for a name that carries no such
/// suffix.
///
/// Parsed by hand rather than with `Date::parse`: the latter needs this crate's
/// `time` dependency to enable its `parsing` feature, and the couple of
/// components here do not justify widening a feature only the archival task
/// would use.
fn log_file_date(name: &str) -> Option<time::Date> {
    let stem = name.strip_suffix(".gz").unwrap_or(name);
    let date_part = stem.rsplit('.').next()?;
    let mut parts = date_part.split('-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month = time::Month::try_from(parts.next()?.parse::<u8>().ok()?).ok()?;
    let day: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    time::Date::from_calendar_date(year, month, day).ok()
}

/// Compress a single file to `<path>.gz`, then remove the original.
/// If the `.gz` already exists (e.g. from a previous partial run), the
/// original is still removed to avoid duplicate work.
fn gzip_file(path: &Path) -> io::Result<()> {
    let gz_path: PathBuf = {
        let mut s = path.as_os_str().to_owned();
        s.push(".gz");
        s.into()
    };

    // If the .gz already exists, just remove the uncompressed original.
    if gz_path.exists() {
        std::fs::remove_file(path)?;
        return Ok(());
    }

    let input = std::fs::File::open(path)?;
    let mut reader = io::BufReader::new(input);

    let output = std::fs::File::create(&gz_path)?;
    let mut encoder =
        flate2::write::GzEncoder::new(io::BufWriter::new(output), flate2::Compression::default());

    std::io::copy(&mut reader, &mut encoder)?;
    encoder.finish()?;

    // Only remove the original after the gzip is fully written.
    std::fs::remove_file(path)?;
    Ok(())
}

/// Today's UTC date. The exact midnight boundary does not affect correctness —
/// a file from "yesterday" UTC is simply compressed slightly earlier or later
/// relative to local midnight — and UTC keeps the policy deterministic across
/// timezones and across the DST shifts in `TZ`.
fn today_utc() -> time::Date {
    OffsetDateTime::now_utc().date()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// A fixed access line: GET a 200 from a backend, with every field set.
    fn sample_line() -> AccessLine<'static> {
        AccessLine {
            remote_addr: Some(IpAddr::from([203, 0, 113, 7])),
            method: "GET",
            target: "/a/b?c=1",
            path: "/a/b",
            version: Version::HTTP_11,
            domain: "example.local",
            backend: Some("127.0.0.1:8080"),
            status: 200,
            upstream_status: Some(200),
            upstream_error: None,
            bytes: 512,
            duration: Duration::from_micros(12_345),
            upstream: Some(Duration::from_micros(4_900)),
            upstream_headers: Some(Duration::from_micros(1_200)),
            retries: 0,
            tls_version: Some("TLSv1.3"),
            ja3: Some("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"),
            ja4: Some("t13d1516h2_8daaf6152771_02713d6af862"),
            referer: "https://ref.example/?q=1",
            user_agent: "curl/8.5.0",
            request_id: "68a1b2c3-1",
            timestamp: time::macros::datetime!(2026-11-28 22:47:31 UTC),
        }
    }

    // --- Text renderer --------------------------------------------------------

    #[test]
    fn render_text_has_every_field_in_order() {
        let text = render_text(&sample_line());
        assert_eq!(
            text,
            "request remote_addr=Some(203.0.113.7) method=GET path=/a/b \
             domain=example.local backend=127.0.0.1:8080 status=200 bytes=512 \
             duration_ms=12.345 referer=https://ref.example/?q=1 user_agent=curl/8.5.0 \
             request_id=68a1b2c3-1 upstream_status=200 upstream_ms=4 \
             upstream_headers_ms=1 retries=0 tls_version=TLSv1.3 \
             ja3=a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4 \
             ja4=t13d1516h2_8daaf6152771_02713d6af862"
        );
    }

    #[test]
    fn render_text_uses_dash_for_missing_upstream_facts() {
        let mut line = sample_line();
        line.remote_addr = None;
        line.backend = None;
        line.upstream = None;
        line.upstream_headers = None;
        line.upstream_status = None;
        line.tls_version = None;
        line.ja3 = None;
        line.ja4 = None;
        line.referer = "-";
        line.user_agent = "-";
        let text = render_text(&line);
        assert!(text.starts_with("request remote_addr=None method=GET path=/a/b"));
        assert!(text.contains("backend=- status=200 bytes=512"));
        assert!(text.contains("referer=- user_agent=- request_id=68a1b2c3-1"));
        assert!(text.contains(
            "upstream_status=- upstream_ms=- upstream_headers_ms=- retries=0 \
             tls_version=- ja3=- ja4=-"
        ));
    }

    // --- Combined renderer ----------------------------------------------------

    #[test]
    fn render_combined_is_an_apache_line() {
        let line = sample_line();
        assert_eq!(
            render_combined(&line),
            "203.0.113.7 - - [28/Nov/2026:22:47:31 +0000] \"GET /a/b?c=1 HTTP/1.1\" \
             200 512 \"https://ref.example/?q=1\" \"curl/8.5.0\" 12 4 68a1b2c3-1"
        );
    }

    #[test]
    fn render_combined_dashes_absent_values() {
        let mut line = sample_line();
        line.remote_addr = None;
        line.upstream = None;
        line.referer = "-";
        line.user_agent = "-";
        let out = render_combined(&line);
        assert_eq!(
            out,
            "- - - [28/Nov/2026:22:47:31 +0000] \"GET /a/b?c=1 HTTP/1.1\" \
             200 512 \"-\" \"-\" 12 - 68a1b2c3-1"
        );
    }

    #[test]
    fn render_combined_escapes_quotes_and_backslashes_in_target() {
        let mut line = sample_line();
        line.target = "/a/\"quoted\"/back\\slash";
        line.referer = "https://ref.example/\"q\"";
        let out = render_combined(&line);
        assert!(out.contains(r#""GET /a/\"quoted\"/back\\slash HTTP/1.1""#));
        assert!(out.contains(r#""https://ref.example/\"q\"""#));
    }

    #[test]
    fn render_combined_renders_every_status_class() {
        for (status, upstream_status) in
            [(301, Some(301)), (404, Some(404)), (502, None), (504, None)]
        {
            let mut line = sample_line();
            line.status = status;
            line.upstream_status = upstream_status;
            let out = render_combined(&line);
            assert!(out.contains(&format!(" HTTP/1.1\" {status} ")), "{out}");
        }
    }

    #[test]
    fn render_combined_reports_http2_requests_verbatim() {
        let mut line = sample_line();
        line.version = Version::HTTP_2;
        assert!(render_combined(&line).contains("\"GET /a/b?c=1 HTTP/2.0\""));
    }

    // --- Request ids ----------------------------------------------------------

    #[test]
    fn request_id_accepts_well_formed_client_value() {
        let longest = "x".repeat(64);
        for id in [
            "01234567",
            "A.B_c-D.0123456789",
            "correlation-id-0001",
            longest.as_str(),
        ] {
            assert!(valid_request_id(id), "{id}");
            assert_eq!(resolve_request_id(Some(id)), id);
        }
    }

    #[test]
    fn request_id_rejects_short_illegal_and_empty_values() {
        let too_long = "x".repeat(65);
        for id in [
            "",
            "abc1234",
            "abc 12345",
            "abc\"12345",
            "abc\t123456",
            "abc\n12345",
            "abc/12345",
            "abc:12345",
            "ünïcode-id",
            too_long.as_str(),
        ] {
            assert!(!valid_request_id(id), "{id:?}");
            // A rejected value is replaced, never echoed back.
            let minted = resolve_request_id(Some(id));
            assert_ne!(minted, id);
            assert!(valid_request_id(&minted), "{minted}");
        }
    }

    #[test]
    fn minted_request_ids_are_unique_and_well_formed() {
        let ids: Vec<String> = (0..500).map(|_| resolve_request_id(None)).collect();
        let unique: HashSet<&String> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len());
        for id in &ids {
            assert!(valid_request_id(id), "{id}");
        }
    }

    // --- Retention ------------------------------------------------------------

    #[test]
    fn retention_expires_archives_outside_the_window() {
        let today = time::macros::date!(2026 - 11 - 28);
        let names: Vec<String> = [
            "access.log.2026-11-28.gz", // today
            "access.log.2026-11-27.gz", // 1 day
            "access.log.2026-11-14.gz", // exactly retain_days
            "access.log.2026-11-13.gz", // just outside
            "error.log.2026-10-01.gz",  // long gone
            "access.log.2026-11-28",    // not an archive
            "access.log.2026-11-13",    // outside the window but never archived
            "notes.txt",                // no date suffix
            "access.log.2026-12-05.gz", // future-dated: keep
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        let expired = expired_archives(names, today, 14);
        assert_eq!(
            expired,
            vec![
                "access.log.2026-11-14.gz".to_string(),
                "access.log.2026-11-13.gz".to_string(),
                "error.log.2026-10-01.gz".to_string(),
            ]
        );
    }

    #[test]
    fn retention_zero_days_keeps_every_archive() {
        let today = time::macros::date!(2026 - 11 - 28);
        let names = vec!["access.log.2020-01-01.gz".to_string()];
        assert!(expired_archives(names, today, 0).is_empty());
    }

    #[test]
    fn log_file_date_reads_plain_and_archived_names() {
        assert_eq!(
            log_file_date("access.log.2026-11-01"),
            Some(time::macros::date!(2026 - 11 - 01))
        );
        assert_eq!(
            log_file_date("access.log.2026-11-01.gz"),
            Some(time::macros::date!(2026 - 11 - 01))
        );
        assert_eq!(log_file_date("access.log"), None);
        assert_eq!(log_file_date("control.sock"), None);
    }

    // --- JSON -----------------------------------------------------------------

    /// Collect everything written by a JSON subscriber into one buffer, so the
    /// emitted field set can be asserted without touching the global subscriber.
    struct SharedBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl io::Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("buffer").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn json_access_line_carries_the_new_fields() {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = SharedBuf(buf.clone());
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .without_time()
            .with_writer(move || SharedBuf(writer.0.clone()))
            .finish();

        let line = sample_line();
        tracing::subscriber::with_default(subscriber, || emit_json_access(&line));

        let out = String::from_utf8(buf.lock().expect("buffer").clone()).expect("utf-8");
        for field in [
            "\"request_id\":\"68a1b2c3-1\"",
            "\"upstream_status\":200",
            "\"upstream_ms\":4",
            "\"upstream_headers_ms\":1",
            "\"retries\":0",
            "\"tls_version\":\"TLSv1.3\"",
            "\"ja3\":\"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4\"",
            "\"ja4\":\"t13d1516h2_8daaf6152771_02713d6af862\"",
            "\"domain\":\"example.local\"",
            "\"backend\":\"127.0.0.1:8080\"",
            "\"status\":200",
            "\"bytes\":512",
        ] {
            assert!(out.contains(field), "missing {field} in {out}");
        }
    }
}
