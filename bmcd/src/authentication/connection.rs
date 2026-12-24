// Copyright 2026 excavador
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Whether the client is still there.
//!
//! actix keeps a handler running when the client closes its side of the
//! connection: the client may only have finished sending. That is right for a
//! power cycle or a flash, which must not stop half way because a browser tab
//! was closed. It is wrong for a password check that waits in line, which would
//! keep its place for nobody. So the connection is asked here, and only while
//! a check waits.

use nix::libc;
use std::os::fd::{AsRawFd, RawFd};
use std::time::Duration;

const ASK_EVERY: Duration = Duration::from_millis(500);

/// The socket of a request, put into its connection data when it connects.
#[derive(Clone, Copy)]
pub struct Connection(RawFd);

impl Connection {
    pub fn of(socket: &impl AsRawFd) -> Self {
        Self(socket.as_raw_fd())
    }

    /// The client has closed the connection, or its side of it.
    fn is_closed(self) -> bool {
        let mut asked = libc::pollfd {
            fd: self.0,
            events: libc::POLLRDHUP,
            revents: 0,
        };
        // SAFETY: one entry, valid for the call, and no waiting. A request
        // holds its connection open for as long as its handler runs, and only
        // a handler asks, so the number is still this socket.
        let answered = unsafe { libc::poll(&mut asked, 1, 0) };
        answered > 0 && asked.revents != 0
    }

    /// Return when the client has gone.
    pub async fn closed(self) {
        loop {
            tokio::time::sleep(ASK_EVERY).await;
            if self.is_closed() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{Shutdown, TcpListener, TcpStream};

    #[test]
    fn a_client_is_gone_when_it_closes_and_not_before() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        for leave in [
            (|client: TcpStream| drop(client)) as fn(TcpStream),
            |client| client.shutdown(Shutdown::Both).unwrap(),
        ] {
            let mut client = TcpStream::connect(address).unwrap();
            let (server, _) = listener.accept().unwrap();
            let connection = Connection::of(&server);
            assert!(!connection.is_closed());
            client.write_all(b"not read yet").unwrap();
            assert!(!connection.is_closed(), "data is not the end");
            leave(client);
            let gone = (0..200).any(|_| {
                std::thread::sleep(Duration::from_millis(5));
                connection.is_closed()
            });
            assert!(gone);
        }
    }
}
