//! Control socket — the daemon's local admin channel.
//!
//! cauterp binds a Unix domain socket at startup and accepts line-oriented
//! commands on it. This is the foundation for a future admin API (status,
//! stats, reload-trigger, graceful drain, etc.) that is reachable only by a
//! local process with filesystem access to the socket path — never over the
//! network, never over TLS. Every command here is read-only: none of them
//! mutates daemon state, so a probe cannot turn into an outage.
//!
//! Wire format:
//!   - One command per connection.
//!   - The command is a single line of UTF-8 text terminated by `\n` (a
//!     trailing `\r` is stripped). Leading/trailing whitespace is trimmed.
//!   - The reply is a single line of UTF-8 text terminated by `\n`, then the
//!     connection is closed by the server. A reply never contains an interior
//!     newline, so a client reads one line and stops without guessing when the
//!     server is done.
//!   - The first word is `OK` or `ERR`, so a shell probe can tell success from
//!     failure without parsing the rest of the line.
//!
//! Command vocabulary:
//!   - empty command line -> `OK` (liveness/ping probe:
//!     `echo | socat - UNIX-CONNECT:...`)
//!   - `ping` -> `OK pong`
//!   - `version` -> `OK cauterp <version>`, the version this binary was built
//!     from (`CARGO_PKG_VERSION`)
//!   - `help` -> `OK commands: ping, help, version`
//!   - anything else -> `ERR unknown command`

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rama::error::BoxError;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

/// Bind the control socket at `path`.
///
/// A stale socket file left over from a previous run (unclean shutdown) is
/// unlinked before binding. If `path`'s parent directory does not exist it is
/// created (mode 0755) so a default `/run/cauterp/control.sock` works without
/// manual setup.
///
/// The socket is then restricted to its owner (mode 0600). `UnixListener::bind`
/// does not take a mode and falls back to the process umask, which is 022 on a
/// normal system — that leaves the socket world-connectable, so every local
/// account could reach the admin channel the daemon otherwise keeps off the
/// network. Root keeps access either way; a process that needs the socket runs
/// as the service user.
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
    // Bind honours the umask, not a mode argument, so tighten the socket after
    // it exists. The bind-to-chmod gap is one syscall wide and the socket only
    // answers read-only commands, which is why an explicit chmod is preferred
    // over juggling the process-wide umask around a bind.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("restrict control socket {}: {e}", path.display()))?;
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
///
/// Generic over the stream so the request/reply framing can be tested against
/// a `tokio::io::duplex` pair instead of a real socket; `Send` keeps the future
/// spawnable, which is how a test drives the server half.
async fn handle_conn<S: AsyncRead + AsyncWrite + Unpin + Send>(stream: S) -> Result<(), BoxError> {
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
/// Replies are static strings because the vocabulary is closed and fixed: a
/// reply can never echo client-supplied text back, so there is nothing for a
/// local client to inject into another client's session on this socket.
fn dispatch(cmd: &str) -> &'static str {
    match cmd {
        "" => "OK",
        "ping" => "OK pong",
        "version" => concat!("OK cauterp ", env!("CARGO_PKG_VERSION")),
        "help" => "OK commands: ping, help, version",
        _ => {
            // Log what arrived so an operator poking the socket can see the
            // rejected command in the daemon log.
            tracing::debug!(command = cmd, "control command (unknown)");
            "ERR unknown command"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, duplex};

    #[test]
    fn empty_command_is_the_liveness_probe() {
        assert_eq!(dispatch(""), "OK");
    }

    #[test]
    fn ping_answers_pong() {
        assert_eq!(dispatch("ping"), "OK pong");
    }

    #[test]
    fn version_reports_the_build_version() {
        let reply = dispatch("version");
        assert!(
            reply.starts_with("OK cauterp "),
            "unexpected reply: {reply}"
        );
        assert!(
            reply.contains(env!("CARGO_PKG_VERSION")),
            "reply omits the crate version: {reply}"
        );
    }

    #[test]
    fn help_lists_every_command() {
        let reply = dispatch("help");
        for cmd in ["ping", "help", "version"] {
            assert!(reply.contains(cmd), "help omits `{cmd}`: {reply}");
        }
    }

    #[test]
    fn unknown_command_is_an_error() {
        assert_eq!(dispatch("reload"), "ERR unknown command");
    }

    #[tokio::test]
    async fn framing_trims_crlf_and_terminates_one_line() {
        let (mut client, server) = duplex(64);
        client.write_all(b"ping\r\n").await.unwrap();
        let handled = tokio::spawn(handle_conn(server));
        let mut reply = Vec::new();
        // The server drops its half after replying, so this ends at EOF.
        client.read_to_end(&mut reply).await.unwrap();
        handled.await.unwrap().unwrap();
        // Exactly one `\n` and no `\r`: the request's CRLF was trimmed and the
        // reply carries a single terminator.
        assert_eq!(String::from_utf8(reply).unwrap(), "OK pong\n");
    }

    #[tokio::test]
    async fn bind_leaves_the_socket_owner_only() {
        let path = std::env::temp_dir().join(format!(
            "cauterp-control-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = bind(&path).expect("bind control socket");
        let mode = std::fs::metadata(&path)
            .expect("stat the control socket")
            .permissions()
            .mode()
            & 0o777;
        drop(listener);
        std::fs::remove_file(&path).ok();
        // `bind` applies the umask, so without the explicit chmod this is 0755
        // on a normal system and any local account can connect.
        assert_eq!(mode, 0o600, "control socket is not owner-only");
    }

    #[tokio::test]
    async fn eof_before_any_byte_gets_no_reply() {
        let (client, server) = duplex(64);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        // Close the write side without sending anything: the server sees the
        // bare connect/close of a probe that writes nothing.
        client_write.shutdown().await.unwrap();
        handle_conn(server).await.unwrap();
        let mut reply = Vec::new();
        client_read.read_to_end(&mut reply).await.unwrap();
        assert!(reply.is_empty(), "unexpected reply bytes: {reply:?}");
    }
}
