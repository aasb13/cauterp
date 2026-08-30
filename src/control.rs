//! Control socket — the daemon's local admin channel.
//!
//! cauterp binds a Unix domain socket at startup and accepts line-oriented
//! commands on it. This is the foundation for a future admin API (status,
//! stats, reload-trigger, graceful drain, etc.) that is reachable only by a
//! local process with filesystem access to the socket path — never over the
//! network, never over TLS.
//!
//! Today the listener accepts connections, reads a single command line, and
//! responds with a fixed "not implemented" reply. The framing and accept loop
//! are in place so subsequent work only needs to add command dispatch.
//!
//! Wire format (preliminary, intentionally minimal):
//!   - One command per connection.
//!   - The command is a single line of UTF-8 text terminated by `\n` (a
//!     trailing `\r` is stripped). Leading/trailing whitespace is trimmed.
//!   - The reply is a single line of UTF-8 text terminated by `\n`, then the
//!     connection is closed by the server.
//!   - An empty command line is a no-op and gets an `OK` reply (useful as a
//!     liveness/ping probe: `echo | socat - UNIX-CONNECT:...`).
//!   - Unknown commands get `ERR unknown command`.

use std::path::Path;

use rama::error::BoxError;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

/// Bind the control socket at `path`.
///
/// A stale socket file left over from a previous run (unclean shutdown) is
/// unlinked before binding. If `path`'s parent directory does not exist it is
/// created (mode 0755) so a default `/run/cauterp/control.sock` works without
/// manual setup. The socket file is created with mode 0600 (owner-only) by
/// `UnixListener::bind` on platforms that honour it.
pub(super) fn bind(path: &Path) -> Result<UnixListener, BoxError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create control socket directory {}: {e}", parent.display()))?;
    }
    // Remove a stale socket from a previous, unclean shutdown. A regular file
    // or symlink here would also block bind, so unlink whatever is at `path`.
    if path.exists() {
        std::fs::remove_file(path)
            .map_err(|e| format!("remove stale control socket {}: {e}", path.display()))?;
    }
    let listener = UnixListener::bind(path)
        .map_err(|e| format!("bind control socket {}: {e}", path.display()))?;
    tracing::info!(control_socket = %path.display(), "control socket listening");
    Ok(listener)
}

/// Run the accept loop. Each accepted connection is handled on the same task
/// (commands are short and infrequent; a per-connection spawn is not warranted
/// yet). Returns only on a fatal accept error.
pub(super) async fn serve(listener: UnixListener) -> Result<(), BoxError> {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(error = %e, "control socket accept failed");
                return Err(e.into());
            }
        };
        // `peer` is a Unix `SocketAddr`; named sockets carry a path, unnamed
        // ones (e.g. a `socketpair` client) do not. Log it for auditability of
        // local clients.
        match peer.as_pathname() {
            Some(path) => tracing::debug!(peer = %path.display(), "control connection"),
            None => tracing::debug!(peer = ?peer, "control connection (unnamed)"),
        }
        if let Err(e) = handle_conn(stream).await {
            tracing::warn!(error = %e, "control connection error");
        }
    }
}

/// Handle a single control connection: read one command line, dispatch it,
/// write one reply line, then close.
async fn handle_conn(stream: UnixStream) -> Result<(), BoxError> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        // EOF before any data — a bare connect/close (e.g. a liveness probe
        // that never writes). Nothing to reply to.
        return Ok(());
    }
    let cmd = line.trim();
    let reply = dispatch(cmd);
    let mut stream = reader.into_inner();
    stream.write_all(reply.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await?;
    Ok(())
}

/// Dispatch a command to its reply. This is the seam future work extends.
///
/// Today every non-empty command yields `ERR unknown command`; an empty
/// command (bare newline / ping) yields `OK`. Keeping the dispatch in one
/// function makes adding real commands a localized change.
fn dispatch(cmd: &str) -> &'static str {
    if cmd.is_empty() {
        "OK"
    } else {
        // Placeholder: the command vocabulary is not defined yet. Log it so
        // an operator poking the socket sees what arrived in the daemon log.
        tracing::debug!(command = cmd, "control command (not implemented)");
        "ERR unknown command"
    }
}
