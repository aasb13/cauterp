//! Logging: daily-rotating access and error log files with gzip archival.
//!
//! Two file appenders are created under `log_dir`:
//!   - `access.log.YYYY-MM-DD` — one structured entry per proxied HTTP request
//!   - `error.log.YYYY-MM-DD` — warnings and errors from the proxy and rama
//!
//! A background task wakes hourly and gzips any log file whose date suffix is before
//! today, so the current day's file stays uncompressed for active appending while older
//! files are compressed in place — matching nginx + logrotate behaviour.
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
//! Set `LOG_FORMAT=json` to switch all three sinks to structured JSON lines
//! (for log aggregation); the default is human-readable.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rama::error::{BoxError, ErrorContext};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter;
use tracing_subscriber::{EnvFilter, Layer, fmt, layer::SubscriberExt, util::SubscriberInitExt};

/// The tracing target used for access-log events. Events emitted with this target
/// are routed exclusively to `access.log`; everything else goes to `error.log`
/// and stderr.
pub const ACCESS_LOG_TARGET: &str = "cauterp::access";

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
/// `LOG_FORMAT=json` switches all three sinks to structured JSON; otherwise
/// human-readable. Also spawns a background task that gzips old log files.
///
/// Returns `Err` (instead of panicking) if the log directory is not writable,
/// so the caller can print a clear, actionable message to stderr/journald
/// and exit cleanly — rather than a restart-loop of truncated panics.
pub fn init_logging(log_dir: &Path) -> Result<LogGuards, BoxError> {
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

    // LOG_FORMAT=json switches all sinks to structured JSON (for log
    // aggregation); any other value / unset keeps the default human-readable
    // format. `.json()` changes the fmt layer's format type parameter, so the
    // two formats produce different concrete layer types — the subscriber tree
    // is therefore built in two branches (each ends in `.init()`, returning
    // `()`, so the if/else arms unify on `()`).
    let json = std::env::var("LOG_FORMAT")
        .map(|v| v == "json")
        .unwrap_or(false);

    if json {
        tracing_subscriber::registry()
            // Access log file: only cauterp::access, clean, JSON.
            .with(
                fmt::layer()
                    .with_writer(access_nb)
                    .with_ansi(false)
                    .with_target(false)
                    .with_level(false)
                    .json()
                    .with_filter(is_access.clone()),
            )
            // Error log file: WARN+ non-access, JSON.
            .with(
                fmt::layer()
                    .with_writer(error_nb)
                    .with_ansi(false)
                    .json()
                    .with_filter(non_access.clone())
                    .with_filter(error_env.clone()),
            )
            // stderr / journald: INFO+ everything (incl. access), JSON.
            .with(
                fmt::layer()
                    .with_writer(std::io::stderr)
                    .json()
                    .with_filter(stderr_env.clone()),
            )
            .init();
    } else {
        tracing_subscriber::registry()
            // Access log file: only cauterp::access, no level/target prefix.
            .with(
                fmt::layer()
                    .with_writer(access_nb)
                    .with_ansi(false)
                    .with_target(false)
                    .with_level(false)
                    .with_filter(is_access),
            )
            // Error log file: WARN+ non-access.
            .with(
                fmt::layer()
                    .with_writer(error_nb)
                    .with_ansi(false)
                    .with_filter(non_access)
                    .with_filter(error_env),
            )
            // stderr / journald: INFO+ everything (incl. access), so access
            // lines reach journald. Target+level are shown (the fmt default) so
            // `journalctl -u cauterp -g cauterp::access` and `-g "WARN|ERROR"`
            // both work.
            .with(
                fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_filter(stderr_env),
            )
            .init();
    }

    // Spawn the background log compressor (gzips files from previous days).
    spawn_log_compressor(log_dir.to_path_buf());

    Ok(LogGuards {
        _access: access_guard,
        _error: error_guard,
    })
}

// --- Log file archival (gzip compression of old logs) -------------------------

/// Spawn a background task that wakes every hour and gzips any log file whose
/// date suffix is before today.
fn spawn_log_compressor(log_dir: PathBuf) {
    tokio::spawn(async move {
        loop {
            if let Err(e) = compress_old_logs(&log_dir) {
                tracing::warn!(
                    error = %e,
                    log_dir = %log_dir.display(),
                    "failed to compress old log files",
                );
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
}

/// Gzip all log files in `log_dir` whose `YYYY-MM-DD` date suffix is before
/// today. Today's file is left uncompressed because it is being actively
/// written to by the `RollingFileAppender`.
fn compress_old_logs(log_dir: &Path) -> io::Result<()> {
    let today = today_date_string();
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
        // Match access.log.YYYY-MM-DD or error.log.YYYY-MM-DD: extract the
        // last dot-separated segment and check if it looks like a date.
        let Some(date_part) = name.rsplit('.').next() else {
            continue;
        };
        // Validate: YYYY-MM-DD is exactly 10 chars with two dashes.
        if date_part.len() != 10 || date_part.matches('-').count() != 2 {
            continue;
        }
        // Skip today's file — it's being actively written to.
        if date_part == today {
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

/// Return today's date as a `YYYY-MM-DD` string. Uses UTC for deterministic
/// behaviour across timezones (the exact midnight boundary does not affect
/// correctness — a file from "yesterday" UTC is simply compressed slightly
/// earlier or later relative to local midnight).
fn today_date_string() -> String {
    let format = time::macros::format_description!("[year]-[month]-[day]");
    time::OffsetDateTime::now_utc()
        .format(format)
        .unwrap_or_default()
}
