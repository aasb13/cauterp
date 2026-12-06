//! Runtime control of the listening TCP ports.
//!
//! `TcpListener::serve` keeps the bound socket inside the future it returns, so
//! the port is open exactly as long as that future is polled. Dropping it
//! closes the socket while the daemon, its configuration and its already
//! accepted connections keep running; binding a fresh listener to the same
//! address takes the port back. That is what lets an operator hand :443 or :80
//! to another process — a certificate client that wants a standalone challenge,
//! a one-off service — and restore it without a restart.
//!
//! One supervisor task owns one listener. It decides between serving, being
//! released, and rebinding on command from the control socket; the same task
//! also observes the shutdown guard, so a released port cannot keep the
//! process alive.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use rama::Service;
use rama::graceful::ShutdownGuard;
use rama::rt::Executor;
use rama::tcp::TcpStream;
use rama::tcp::server::TcpListener;
use tokio::sync::{mpsc, oneshot};

type ServeFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Whether a registered port is currently accepting connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Listening,
    Released,
}

impl State {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            State::Listening => "listening",
            State::Released => "released",
        }
    }
}

enum Command {
    /// Close the listening socket and stop accepting; in-flight connections
    /// keep running.
    Close(oneshot::Sender<Result<State, String>>),
    /// Bind the configured address again and resume accepting.
    Open(oneshot::Sender<Result<State, String>>),
    State(oneshot::Sender<State>),
}

/// The control-side handle of one supervised listener.
#[derive(Clone, Debug)]
pub(crate) struct Port {
    name: &'static str,
    addr: SocketAddr,
    tx: mpsc::Sender<Command>,
}

/// The listener-side half of a registered port. It is moved into the listener's
/// task, which spawns nothing new and stays on the daemon's graceful executor.
pub(crate) struct Supervisor {
    name: &'static str,
    addr: SocketAddr,
    rx: mpsc::Receiver<Command>,
    /// A sender kept here so `recv` never observes the channel closed: only the
    /// shutdown guard, never the disappearance of control handles, may end a
    /// listener. Without it a daemon started with `--control-socket ""` would
    /// drop its last sender at startup and release both ports.
    _keepalive: mpsc::Sender<Command>,
}

/// Register a listener before its task starts. `name` is the control-socket
/// label (`https`, `http`), `addr` the address the task will bind.
pub(crate) fn register(name: &'static str, addr: SocketAddr) -> (Port, Supervisor) {
    let (tx, rx) = mpsc::channel(8);
    let port = Port {
        name,
        addr,
        tx: tx.clone(),
    };
    let supervisor = Supervisor {
        name,
        addr,
        rx,
        _keepalive: tx,
    };
    (port, supervisor)
}

impl Port {
    pub(crate) fn name(&self) -> &'static str {
        self.name
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Matches the control socket's port selector: the label (`https`, `http`)
    /// or the configured port number (`443`, `80`).
    pub(crate) fn matches(&self, selector: &str) -> bool {
        self.name.eq_ignore_ascii_case(selector) || self.addr.port().to_string() == selector
    }

    pub(crate) async fn close(&self) -> Result<State, String> {
        self.request(Command::Close).await
    }

    pub(crate) async fn open(&self) -> Result<State, String> {
        self.request(Command::Open).await
    }

    pub(crate) async fn state(&self) -> Result<State, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(Command::State(reply_tx))
            .await
            .map_err(|_| UNREACHABLE.to_string())?;
        reply_rx.await.map_err(|_| UNREACHABLE.to_string())
    }

    async fn request(
        &self,
        command: fn(oneshot::Sender<Result<State, String>>) -> Command,
    ) -> Result<State, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(command(reply_tx))
            .await
            .map_err(|_| UNREACHABLE.to_string())?;
        reply_rx.await.map_err(|_| UNREACHABLE.to_string())?
    }
}

const UNREACHABLE: &str = "listener supervisor is not running";

impl Supervisor {
    /// Serve the initial listener and keep its port controllable until shutdown.
    /// The caller binds the first listener itself, so a startup bind failure is
    /// reported and handled exactly where it was before this module existed.
    pub(crate) async fn serve<S>(
        mut self,
        initial: TcpListener,
        exec: Executor,
        guard: ShutdownGuard,
        service: S,
    ) where
        S: Service<TcpStream> + Clone + Send + 'static,
    {
        let mut serving: Option<ServeFuture> = Some(Box::pin(initial.serve(service.clone())));
        loop {
            // The serve future borrows `serving` for the whole `select!`, so the
            // event is produced first and the state is touched after the borrow
            // ends. Closing is then just `serving.take()`: dropping the future
            // drops the listener.
            let event = match serving.as_mut() {
                Some(future) => tokio::select! {
                    () = guard.cancelled() => Event::Shutdown,
                    () = future.as_mut() => Event::Lost,
                    command = self.rx.recv() => Event::Command(command),
                },
                None => tokio::select! {
                    () = guard.cancelled() => Event::Shutdown,
                    command = self.rx.recv() => Event::Command(command),
                },
            };
            match event {
                Event::Shutdown => return,
                // `serve` only returns when its own guard cancels, which is
                // also this task's shutdown, so this is the end of the line.
                Event::Lost => return,
                // Unreachable while the supervisor holds its keepalive sender;
                // if that ever changed, the listener must still serve on.
                Event::Command(None) => {
                    guard.cancelled().await;
                    return;
                }
                Event::Command(Some(Command::State(reply))) => {
                    let state = if serving.is_some() {
                        State::Listening
                    } else {
                        State::Released
                    };
                    let _ = reply.send(state);
                }
                Event::Command(Some(Command::Close(reply))) => {
                    let was_listening = serving.take().is_some();
                    if was_listening {
                        tracing::info!(
                            port = self.name,
                            addr = %self.addr,
                            "listener released; the port is free for another process",
                        );
                    }
                    let _ = reply.send(Ok(State::Released));
                }
                Event::Command(Some(Command::Open(reply))) => {
                    if serving.is_some() {
                        let _ = reply.send(Ok(State::Listening));
                        continue;
                    }
                    match TcpListener::bind_address(&self.addr, exec.clone()).await {
                        Ok(listener) => {
                            serving = Some(Box::pin(listener.serve(service.clone())));
                            tracing::info!(
                                port = self.name,
                                addr = %self.addr,
                                "listener reacquired; accepting connections again",
                            );
                            let _ = reply.send(Ok(State::Listening));
                        }
                        Err(error) => {
                            tracing::error!(
                                port = self.name,
                                addr = %self.addr,
                                error = %error,
                                "cannot rebind released listener; the port stays free",
                            );
                            let _ = reply.send(Err(format!("bind {}: {error}", self.addr)));
                        }
                    }
                }
            }
        }
    }
}

enum Event {
    Shutdown,
    Lost,
    Command(Option<Command>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use tokio::net::TcpStream as TokioTcpStream;

    fn loopback_addr() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    /// Start a supervisor on an ephemeral loopback address with a service that
    /// accepts and immediately closes. The `Shutdown` is returned so the guard
    /// it owns stays alive for the whole test.
    fn spawn(addr: SocketAddr) -> (Port, rama::graceful::Shutdown, tokio::task::JoinHandle<()>) {
        let (port, supervisor) = register("https", addr);
        let shutdown = rama::graceful::Shutdown::default();
        let task = shutdown.spawn_task_fn(async move |guard| {
            let exec = Executor::graceful(guard.clone());
            let listener = TcpListener::bind_address(&addr, exec.clone())
                .await
                .unwrap();
            supervisor.serve(listener, exec, guard, ()).await;
        });
        (port, shutdown, task)
    }

    fn bindable(addr: SocketAddr) -> bool {
        match std::net::TcpListener::bind(addr) {
            Ok(listener) => {
                drop(listener);
                true
            }
            Err(error) => error.kind() != ErrorKind::AddrInUse,
        }
    }

    #[tokio::test]
    async fn close_releases_the_socket_and_open_takes_it_back() {
        let addr = loopback_addr();
        let (port, _shutdown, _task) = spawn(addr);

        assert_eq!(port.state().await.unwrap(), State::Listening);
        assert!(!bindable(addr), "the supervisor is not listening");

        assert_eq!(port.close().await.unwrap(), State::Released);
        assert_eq!(port.state().await.unwrap(), State::Released);
        assert!(bindable(addr), "the released port is still held by cauterp");

        assert_eq!(port.open().await.unwrap(), State::Listening);
        assert_eq!(port.state().await.unwrap(), State::Listening);
        TokioTcpStream::connect(addr)
            .await
            .expect("a reacquired listener accepts connections");
        assert!(!bindable(addr), "the port was not taken back");
    }

    #[tokio::test]
    async fn close_and_open_are_idempotent() {
        let addr = loopback_addr();
        let (port, _shutdown, _task) = spawn(addr);
        assert_eq!(port.close().await.unwrap(), State::Released);
        assert_eq!(port.close().await.unwrap(), State::Released);
        assert_eq!(port.open().await.unwrap(), State::Listening);
        assert_eq!(port.open().await.unwrap(), State::Listening);
    }

    #[tokio::test]
    async fn a_failed_reopen_reports_the_holder_and_stays_released() {
        let addr = loopback_addr();
        let (port, _shutdown, _task) = spawn(addr);
        port.close().await.unwrap();

        let squatter = std::net::TcpListener::bind(addr).unwrap();
        let error = port.open().await.unwrap_err();
        assert!(error.contains("bind"), "unexpected error: {error}");
        assert_eq!(port.state().await.unwrap(), State::Released);

        drop(squatter);
        assert_eq!(port.open().await.unwrap(), State::Listening);
    }

    #[tokio::test]
    async fn a_port_matches_its_label_and_its_port_number() {
        let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let (port, _supervisor) = register("https", addr);
        assert!(port.matches("https"));
        assert!(port.matches("HTTPS"));
        assert!(port.matches("8443"));
        assert!(!port.matches("http"));
        assert!(!port.matches("443"));
        assert!(!port.matches(""));
    }

    #[test]
    fn state_names_are_the_control_socket_words() {
        assert_eq!(State::Listening.as_str(), "listening");
        assert_eq!(State::Released.as_str(), "released");
    }
}
