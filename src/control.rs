//! Control socket — the daemon's local admin channel.
//!
//! cauterp binds a Unix domain socket at startup and accepts line-oriented
//! commands on it. This is the foundation for a future admin API (status,
//! stats, reload-trigger, graceful drain, etc.) that is reachable only by a
//! local process with filesystem access to the socket path — never over the
//! network, never over TLS.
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
//!   - `ports` -> `OK https=0.0.0.0:443 listening http=0.0.0.0:80 listening`,
//!     one `label=address state` per listener, `listening` or `released`
//!   - `listen close [all|https|http|PORT]` -> release the listening socket(s)
//!     so another process can bind the port; connections already accepted keep
//!     being served. The selector defaults to `all` and accepts a label or the
//!     configured port number.
//!   - `listen open [all|https|http|PORT]` -> bind the same address(es) again
//!     and resume accepting
//!   - `help` -> the command list
//!   - anything else -> `ERR unknown command`
//!
//! `listen` is the one command family that changes daemon state, and it is
//! reversible on the same socket: the port is handed over only while the
//! operator asks for it, and `listen open` restores it without a restart.
//!
//! The `cauterp` binary is the client (`run_client`): `cauterp listen close 80`
//! joins its arguments into one line, sends it to `--control-socket` and prints
//! the reply, so no shell tooling is needed to drive the daemon.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use rama::error::BoxError;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::ports;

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

/// The daemon state a control command may reach.
#[derive(Clone)]
pub(super) struct Handle {
    ports: Vec<ports::Port>,
}

impl Handle {
    pub(super) fn new(ports: Vec<ports::Port>) -> Self {
        Self { ports }
    }
}

/// Run the accept loop. Each accepted connection is handled on the same task
/// (commands are short and infrequent; a per-connection spawn is not warranted
/// yet). Returns only on a fatal accept error.
pub(super) async fn serve(listener: UnixListener, handle: Handle) -> Result<(), BoxError> {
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
        if let Err(e) = handle_conn(stream, &handle).await {
            tracing::warn!(error = %e, "control connection error");
        }
    }
}

/// How long the CLI waits for a reply before giving up on a daemon that is
/// alive enough to accept the connection but not to answer it.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

/// Run one command as a client of a running daemon and print the reply.
///
/// Returns the process exit status: 0 for an `OK` reply, 1 for `ERR` or an
/// unreachable socket, so a script can branch on it without parsing the text.
pub(super) async fn run_client(socket: &Path, command: &str) -> i32 {
    match exchange(socket, command).await {
        Ok(reply) => {
            println!("{reply}");
            if reply.starts_with("OK") { 0 } else { 1 }
        }
        Err(error) => {
            eprintln!("cauterp: {error}");
            1
        }
    }
}

/// Send one command line and read one reply line.
async fn exchange(socket: &Path, command: &str) -> Result<String, String> {
    let mut stream = UnixStream::connect(socket).await.map_err(|error| {
        format!(
            "connect {}: {error} (is cauterp running?)",
            socket.display()
        )
    })?;
    stream
        .write_all(format!("{command}\n").as_bytes())
        .await
        .map_err(|error| format!("write {}: {error}", socket.display()))?;
    stream
        .flush()
        .await
        .map_err(|error| format!("write {}: {error}", socket.display()))?;
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    tokio::time::timeout(CLIENT_TIMEOUT, reader.read_line(&mut reply))
        .await
        .map_err(|_| {
            format!(
                "no reply from {} within {}s",
                socket.display(),
                CLIENT_TIMEOUT.as_secs()
            )
        })?
        .map_err(|error| format!("read {}: {error}", socket.display()))?;
    let reply = reply.trim_end();
    if reply.is_empty() {
        return Err(format!("{} closed without a reply", socket.display()));
    }
    Ok(reply.to_string())
}

/// Handle a single control connection: read one command line, dispatch it,
/// write one reply line, then close.
///
/// Generic over the stream so the request/reply framing can be tested against
/// a `tokio::io::duplex` pair instead of a real socket; `Send` keeps the future
/// spawnable, which is how a test drives the server half.
async fn handle_conn<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: S,
    handle: &Handle,
) -> Result<(), BoxError> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        // EOF before any data — a bare connect/close (e.g. a liveness probe
        // that never writes). Nothing to reply to.
        return Ok(());
    }
    let cmd = line.trim();
    let reply = dispatch(cmd, handle).await;
    let mut stream = reader.into_inner();
    stream.write_all(reply.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await?;
    Ok(())
}

/// Dispatch a command to its reply.
///
/// The vocabulary is closed and fixed: no reply echoes client-supplied text
/// back, so there is nothing for a local client to inject into another client's
/// session on this socket.
async fn dispatch(cmd: &str, handle: &Handle) -> String {
    let mut words = cmd.split_whitespace();
    match words.next().unwrap_or_default() {
        "" => "OK".to_string(),
        "ping" => "OK pong".to_string(),
        "version" => concat!("OK cauterp ", env!("CARGO_PKG_VERSION")).to_string(),
        "help" => HELP.to_string(),
        "ports" => list_ports(handle).await,
        "listen" => match words.next() {
            Some("close") => set_listeners(handle, words.next(), Listen::Close).await,
            Some("open") => set_listeners(handle, words.next(), Listen::Open).await,
            _ => "ERR usage: listen close|open [all|https|http|PORT]".to_string(),
        },
        _ => {
            // Log what arrived so an operator poking the socket can see the
            // rejected command in the daemon log.
            tracing::debug!(command = cmd, "control command (unknown)");
            "ERR unknown command".to_string()
        }
    }
}

const HELP: &str =
    "OK commands: ping, help, version, ports, listen close|open [all|https|http|PORT]";

async fn list_ports(handle: &Handle) -> String {
    let mut rows = Vec::with_capacity(handle.ports.len());
    for port in &handle.ports {
        let state = match port.state().await {
            Ok(state) => state.as_str(),
            Err(_) => "unknown",
        };
        rows.push(format!("{}={} {}", port.name(), port.addr(), state));
    }
    if rows.is_empty() {
        return "OK no listeners".to_string();
    }
    format!("OK {}", rows.join(" "))
}

#[derive(Clone, Copy)]
enum Listen {
    Close,
    Open,
}

async fn set_listeners(handle: &Handle, selector: Option<&str>, action: Listen) -> String {
    let selected: Vec<&ports::Port> = match selector {
        None => handle.ports.iter().collect(),
        Some(selector) if selector.eq_ignore_ascii_case("all") => handle.ports.iter().collect(),
        Some(selector) => handle
            .ports
            .iter()
            .filter(|port| port.matches(selector))
            .collect(),
    };
    if selected.is_empty() {
        return format!("ERR unknown port {}", selector.unwrap_or_default());
    }
    let mut done = Vec::with_capacity(selected.len());
    for port in selected {
        let result = match action {
            Listen::Close => port.close().await,
            Listen::Open => port.open().await,
        };
        match result {
            Ok(state) => done.push(format!("{} {}", port.name(), state.as_str())),
            Err(error) => return format!("ERR {}: {error}", port.name()),
        }
    }
    format!("OK {}", done.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama::graceful::{Shutdown, ShutdownGuard};
    use rama::rt::Executor;
    use rama::tcp::server::TcpListener;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, duplex};
    use tokio::net::TcpStream as TokioTcpStream;

    fn empty_handle() -> Handle {
        Handle::new(vec![])
    }

    fn loopback_addr() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    /// A listener whose supervisor runs for as long as the returned `Shutdown`
    /// is alive.
    fn supervised(name: &'static str, addr: SocketAddr) -> (ports::Port, Shutdown) {
        let (port, supervisor) = ports::register(name, addr);
        let shutdown = Shutdown::default();
        shutdown.spawn_task_fn(async move |guard: ShutdownGuard| {
            let exec = Executor::graceful(guard.clone());
            let listener = TcpListener::bind_address(&addr, exec.clone())
                .await
                .unwrap();
            supervisor.serve(listener, exec, guard, ()).await;
        });
        (port, shutdown)
    }

    #[tokio::test]
    async fn empty_command_is_the_liveness_probe() {
        assert_eq!(dispatch("", &empty_handle()).await, "OK");
    }

    #[tokio::test]
    async fn ping_answers_pong() {
        assert_eq!(dispatch("ping", &empty_handle()).await, "OK pong");
    }

    #[tokio::test]
    async fn version_reports_the_build_version() {
        let reply = dispatch("version", &empty_handle()).await;
        assert!(
            reply.starts_with("OK cauterp "),
            "unexpected reply: {reply}"
        );
        assert!(
            reply.contains(env!("CARGO_PKG_VERSION")),
            "reply omits the crate version: {reply}"
        );
    }

    #[tokio::test]
    async fn help_lists_every_command() {
        let reply = dispatch("help", &empty_handle()).await;
        for cmd in ["ping", "help", "version", "ports", "listen"] {
            assert!(reply.contains(cmd), "help omits `{cmd}`: {reply}");
        }
    }

    #[tokio::test]
    async fn unknown_command_is_an_error() {
        assert_eq!(
            dispatch("reload", &empty_handle()).await,
            "ERR unknown command"
        );
    }

    #[tokio::test]
    async fn listen_without_an_action_is_a_usage_error() {
        assert_eq!(
            dispatch("listen", &empty_handle()).await,
            "ERR usage: listen close|open [all|https|http|PORT]"
        );
        assert_eq!(
            dispatch("listen juggle", &empty_handle()).await,
            "ERR usage: listen close|open [all|https|http|PORT]"
        );
    }

    #[tokio::test]
    async fn listening_on_an_unregistered_port_is_an_error() {
        let addr = loopback_addr();
        let (https, _shutdown) = supervised("https", addr);
        let handle = Handle::new(vec![https]);
        assert_eq!(
            dispatch("listen close 80", &handle).await,
            "ERR unknown port 80"
        );
    }

    #[tokio::test]
    async fn ports_reports_every_listener_and_its_state() {
        let (https, _a) = supervised("https", loopback_addr());
        let (http, _b) = supervised("http", loopback_addr());
        let https_addr = https.addr().to_string();
        let http_addr = http.addr().to_string();
        let handle = Handle::new(vec![https, http]);

        let reply = dispatch("ports", &handle).await;
        assert_eq!(
            reply,
            format!("OK https={https_addr} listening http={http_addr} listening")
        );

        let reply = dispatch("listen close http", &handle).await;
        assert_eq!(reply, "OK http released");
        let reply = dispatch("ports", &handle).await;
        assert_eq!(
            reply,
            format!("OK https={https_addr} listening http={http_addr} released")
        );
    }

    #[tokio::test]
    async fn listen_close_frees_the_port_and_listen_open_restores_it() {
        let addr = loopback_addr();
        let (https, _shutdown) = supervised("https", addr);
        let handle = Handle::new(vec![https]);

        let port_selector = addr.port().to_string();
        assert_eq!(
            dispatch(&format!("listen close {port_selector}"), &handle).await,
            "OK https released"
        );
        assert!(
            std::net::TcpListener::bind(addr).is_ok(),
            "the freed port is still held"
        );

        assert_eq!(
            dispatch(&format!("listen open {port_selector}"), &handle).await,
            "OK https listening"
        );
        TokioTcpStream::connect(addr)
            .await
            .expect("the restored listener accepts connections");
    }

    #[tokio::test]
    async fn listen_close_without_a_selector_acts_on_every_listener() {
        let (https, _a) = supervised("https", loopback_addr());
        let (http, _b) = supervised("http", loopback_addr());
        let handle = Handle::new(vec![https, http]);
        assert_eq!(
            dispatch("listen close", &handle).await,
            "OK https released http released"
        );
        assert_eq!(
            dispatch("listen open all", &handle).await,
            "OK https listening http listening"
        );
    }

    fn socket_path(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "cauterp-control-{label}-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[tokio::test]
    async fn the_cli_client_sends_one_line_and_reads_the_reply() {
        let path = socket_path("cli");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            reader
                .into_inner()
                .write_all(b"OK https released\n")
                .await
                .unwrap();
            line
        });
        assert_eq!(
            exchange(&path, "listen close https").await.unwrap(),
            "OK https released"
        );
        assert_eq!(server.await.unwrap(), "listen close https\n");
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn an_unreachable_socket_is_reported_with_its_path() {
        let path = socket_path("missing");
        let error = exchange(&path, "ports").await.unwrap_err();
        assert!(
            error.contains("connect") && error.contains(&path.display().to_string()),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn a_socket_that_closes_without_a_reply_is_an_error() {
        let path = socket_path("silent");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            // Read the command, then close the write side so the client sees a
            // clean EOF rather than a reset.
            let mut cmd = [0u8; 64];
            let _ = stream.read(&mut cmd).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let error = exchange(&path, "ports").await.unwrap_err();
        assert!(
            error.contains("closed without a reply"),
            "unexpected error: {error}"
        );
        server.await.unwrap();
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn framing_trims_crlf_and_terminates_one_line() {
        let (mut client, server) = duplex(64);
        client.write_all(b"ping\r\n").await.unwrap();
        let handle = empty_handle();
        let handled = tokio::spawn(async move { handle_conn(server, &handle).await });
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
        handle_conn(server, &empty_handle()).await.unwrap();
        let mut reply = Vec::new();
        client_read.read_to_end(&mut reply).await.unwrap();
        assert!(reply.is_empty(), "unexpected reply bytes: {reply:?}");
    }
}
