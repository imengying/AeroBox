//! Bounded request dispatch. Only these two dedicated threads perform blocking
//! IPC; async network tasks wait on replies without occupying executor threads.
use super::{Request, Response, channel};
use std::{
    io,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    os::unix::net::UnixStream,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};

type Reply = io::Result<(Vec<u8>, Option<OwnedFd>)>;
struct Job {
    operation: Request,
    descriptor: Option<OwnedFd>,
    reply: oneshot::Sender<Reply>,
}
enum Message {
    Request(Job),
    Shutdown,
}

pub(super) struct Lane {
    sender: Mutex<Option<mpsc::Sender<Message>>>,
    socket: UnixStream,
    alive: Arc<AtomicBool>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "network permission channel closed",
    )
}

impl Lane {
    pub fn new(mut socket: UnixStream, name: &str) -> io::Result<Self> {
        socket.set_read_timeout(Some(Duration::from_secs(20)))?;
        socket.set_write_timeout(Some(Duration::from_secs(20)))?;
        let control = socket.try_clone()?;
        let (sender, mut receiver) = mpsc::channel::<Message>(64);
        let alive = Arc::new(AtomicBool::new(true));
        let active = alive.clone();
        let worker = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                while let Some(Message::Request(job)) = receiver.blocking_recv() {
                    if !active.load(Ordering::Acquire) {
                        break;
                    }
                    // Requests already transmitted must be consumed even if their
                    // caller was cancelled, preserving framing and FD ownership.
                    if job.reply.is_closed() {
                        continue;
                    }
                    let exchange = channel::send(
                        &mut socket,
                        &job.operation,
                        job.descriptor.as_ref().map(AsFd::as_fd),
                    )
                    .and_then(|()| channel::receive::<Response>(&mut socket));
                    match exchange {
                        Ok((response, fd)) => {
                            let result = if let Some((code, message)) = response.error {
                                Err(code.map_or_else(
                                    || io::Error::other(message),
                                    io::Error::from_raw_os_error,
                                ))
                            } else {
                                Ok((response.data, fd))
                            };
                            let _ = job.reply.send(result);
                        }
                        Err(error) => {
                            let _ = job.reply.send(Err(error));
                            break;
                        }
                    }
                }
                active.store(false, Ordering::Release);
            })?;
        Ok(Self {
            sender: Mutex::new(Some(sender)),
            socket: control,
            alive,
            worker: Mutex::new(Some(worker)),
        })
    }

    pub fn available(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub async fn call_async(
        &self,
        operation: Request,
        descriptor: Option<BorrowedFd<'_>>,
    ) -> Reply {
        if !self.available() {
            return Err(unavailable());
        }
        let descriptor = descriptor.map(|fd| fd.try_clone_to_owned()).transpose()?;
        let sender = self
            .sender
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(unavailable)?;
        let (reply, response) = oneshot::channel();
        sender
            .send(Message::Request(Job {
                operation,
                descriptor,
                reply,
            }))
            .await
            .map_err(|_| unavailable())?;
        response.await.map_err(|_| unavailable())?
    }

    pub fn call(&self, operation: Request, descriptor: Option<BorrowedFd<'_>>) -> Reply {
        let exchange = || futures::executor::block_on(self.call_async(operation, descriptor));
        // QUIC's synchronous socket factory cannot return a future. Hand its
        // worker back to Tokio while it waits on the short socket-only lane.
        if tokio::runtime::Handle::try_current().is_ok_and(|runtime| {
            runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        }) {
            tokio::task::block_in_place(exchange)
        } else {
            exchange()
        }
    }

    pub fn close(&self) {
        self.alive.store(false, Ordering::Release);
        if let Some(sender) = self.sender.lock().unwrap().take() {
            // Wake an idle worker even if a cancelled caller still owns a
            // sender clone. A full queue already wakes it to observe `alive`.
            let _ = sender.try_send(Message::Shutdown);
        }
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
        if let Some(worker) = self.worker.lock().unwrap().take() {
            let _ = worker.join();
        }
    }
}
impl Drop for Lane {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(flavor = "current_thread")]
    async fn slow_management_does_not_stall_executor_or_socket_lane() {
        let (management, mut management_peer) = UnixStream::pair().unwrap();
        let (socket, mut socket_peer) = UnixStream::pair().unwrap();
        let management = Lane::new(management, "test-management").unwrap();
        let socket = Lane::new(socket, "test-sockets").unwrap();
        let (entered, entering) = oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let slow = std::thread::spawn(move || {
            channel::receive::<Request>(&mut management_peer).unwrap();
            entered.send(()).unwrap();
            released.recv_timeout(Duration::from_secs(3)).unwrap();
            channel::send(
                &mut management_peer,
                &Response {
                    data: vec![1],
                    error: None,
                },
                None,
            )
            .unwrap();
        });
        let fast = std::thread::spawn(move || {
            channel::receive::<Request>(&mut socket_peer).unwrap();
            channel::send(
                &mut socket_peer,
                &Response {
                    data: vec![2],
                    error: None,
                },
                None,
            )
            .unwrap();
        });
        let (a, ()) = tokio::join!(management.call_async(Request::Ping, None), async {
            entering.await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), async {
                tokio::time::sleep(Duration::from_millis(5)).await;
                assert_eq!(socket.call_async(Request::Ping, None).await.unwrap().0, [2]);
            })
            .await
            .unwrap();
            release.send(()).unwrap();
        });
        assert_eq!(a.unwrap().0, [1]);
        slow.join().unwrap();
        fast.join().unwrap();
    }
}
