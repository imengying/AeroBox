use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};

use crate::net::control::runtime::ControlRuntime;
use crate::net::session::Command;

/// Use the session channel's capacity for its deferred work as well. Read-only
/// requests can still be answered when every deferred mutation slot is occupied.
pub(super) struct DeferredCommands {
    queue: VecDeque<Command>,
    capacity: usize,
}

impl DeferredCommands {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            capacity,
        }
    }

    pub(super) fn pop(&mut self) -> Option<Command> {
        while let Some(command) = self.queue.pop_front() {
            if !cancelled(&command) {
                return Some(command);
            }
        }
        None
    }

    fn push(&mut self, command: Command) {
        self.discard_cancelled();
        if cancelled(&command) {
            return;
        }
        if self.queue.len() < self.capacity {
            self.queue.push_back(command);
        } else {
            let busy = || {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "network session operation queue is full; retry after the current operation",
                )
            };
            match command {
                Command::Reload(_, reply)
                | Command::Select(_, _, reply)
                | Command::Close(_, reply)
                | Command::CloseAll(reply)
                | Command::Shutdown(reply) => {
                    let _ = reply.send(Err(busy()));
                }
                #[cfg(unix)]
                Command::RuleCacheState(reply) => {
                    let _ = reply.send(Err(busy()));
                }
                Command::Stats(reply) => {
                    let _ = reply.send(Err(busy()));
                }
                Command::Connections(reply) => {
                    let _ = reply.send(Err(busy()));
                }
                Command::UrlTest { reply, .. } => {
                    let _ = reply.send(Err(busy()));
                }
            }
        }
    }

    fn discard_cancelled(&mut self) {
        self.queue.retain(|command| !cancelled(command));
    }
}

pub(super) fn cancelled(command: &Command) -> bool {
    match command {
        Command::Reload(_, reply)
        | Command::Select(_, _, reply)
        | Command::Close(_, reply)
        | Command::CloseAll(reply) => reply.is_closed(),
        #[cfg(unix)]
        Command::RuleCacheState(reply) => reply.is_closed(),
        Command::Stats(reply) => reply.is_closed(),
        Command::Connections(reply) => reply.is_closed(),
        Command::UrlTest { reply, .. } => reply.is_closed(),
        // Shutdown ends the owner even when its caller has stopped waiting.
        Command::Shutdown(_) => false,
    }
}

/// These commands only access the live flow registry. They do not borrow a
/// candidate, a network lifetime, or the set of files protected from cache GC.
pub(super) fn query(command: Command, runtime: Option<&Arc<ControlRuntime>>) -> Option<Command> {
    if cancelled(&command) {
        return None;
    }
    let flows = || {
        runtime
            .map(|runtime| &runtime.flows)
            .ok_or_else(|| io::Error::other("session flow registry missing"))
    };
    match command {
        Command::Stats(reply) => {
            let _ = reply.send(flows().map(|flows| flows.stats()));
        }
        Command::Connections(reply) => {
            let result = flows().map(|flows| {
                let mut snapshot = flows.snapshot(0);
                snapshot.connections.truncate(500);
                snapshot
            });
            let _ = reply.send(result);
        }
        Command::CloseAll(reply) => {
            if let Some(runtime) = runtime {
                runtime.flows.cancel_all();
            }
            let _ = reply.send(Ok(()));
        }
        Command::Close(id, reply) => {
            if let Some(runtime) = runtime {
                runtime.flows.cancel(&id);
            }
            let _ = reply.send(Ok(()));
        }
        command => return Some(command),
    }
    None
}

/// Poll one transaction without transferring its resources to another task.
/// The enclosing session cancellation drops this future and then shuts down its
/// owner. Every mutation remains ordered; probes and GC wait for the transaction
/// to finish so they cannot capture a retiring lifetime or incomplete file set.
pub(super) async fn drive<F: Future>(
    operation: F,
    runtime: Option<Arc<ControlRuntime>>,
    commands: &mut mpsc::Receiver<Command>,
    deferred: &mut DeferredCommands,
    shutdown_reply: &mut Option<oneshot::Sender<io::Result<()>>>,
) -> Option<F::Output> {
    tokio::pin!(operation);
    loop {
        deferred.discard_cancelled();
        tokio::select! {
            biased;
            result = &mut operation => return Some(result),
            command = commands.recv() => {
                let command = command?;
                if let Command::Shutdown(reply) = command {
                    *shutdown_reply = Some(reply);
                    return None;
                }
                if let Some(command) = query(command, runtime.as_ref()) {
                    deferred.push(command);
                }
            }
        }
    }
}
