//! Transfer an authenticated rustls connection to Tokio without losing any
//! plaintext already buffered during the synchronous aTrust handshake.
use super::*;
use tokio::net::TcpStream as Socket;
use tokio::time::timeout;

struct Ready<'a>(&'a Socket);
impl Read for Ready<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.0.try_read(b)
    }
}
impl Write for Ready<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.try_write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) struct Session {
    socket: Socket,
    tls: ClientConnection,
    frames: Frames,
    timeout: Duration,
}
impl Session {
    pub fn new(stream: TlsStream, wire: Wire) -> AtrResult<Self> {
        let timeout = stream
            .sock
            .write_timeout()?
            .unwrap_or(Duration::from_secs(20));
        stream.sock.set_nonblocking(true)?;
        Ok(Self {
            socket: Socket::from_std(stream.sock)?,
            tls: stream.conn,
            frames: Frames::new(wire, timeout),
            timeout,
        })
    }

    async fn flush(&mut self) -> AtrResult<()> {
        while self.tls.wants_write() {
            self.socket.writable().await?;
            match self.tls.write_tls(&mut Ready(&self.socket)) {
                Ok(0) => return Err(std::io::Error::from(ErrorKind::WriteZero).into()),
                Ok(_) => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    pub async fn send(&mut self, mut bytes: &[u8]) -> AtrResult<()> {
        timeout(self.timeout, async {
            while !bytes.is_empty() {
                let n = self.tls.writer().write(bytes)?;
                if n == 0 && !self.tls.wants_write() {
                    return Err(AtrError::NetworkFailed("TLS write stalled".into()));
                }
                bytes = &bytes[n..];
                self.flush().await?;
            }
            self.flush().await
        })
        .await
        .map_err(|_| AtrError::NetworkFailed("tunnel write timed out".into()))?
    }

    // Cancel-safe at every await: the frame accumulator and rustls state
    // live on Session. A ready command may interrupt a pending socket read.
    pub async fn next<T>(&mut self, decode: impl FnOnce(&[u8]) -> AtrResult<T>) -> AtrResult<T> {
        loop {
            if let Some(frame) = self.frames.next(&mut self.tls.reader())? {
                return decode(frame);
            }
            if self.tls.wants_write() {
                self.send(&[]).await?;
            }
            if let Some(left) = self.frames.remaining()? {
                timeout(left, self.socket.readable()).await.map_err(|_| {
                    AtrError::NetworkFailed("incomplete tunnel frame timed out".into())
                })??;
            } else {
                self.socket.readable().await?;
            }
            match self.tls.read_tls(&mut Ready(&self.socket)) {
                Ok(0) => {
                    return Err(AtrError::NetworkFailed(
                        "connection closed by server".into(),
                    ));
                }
                Ok(_) => {
                    self.tls
                        .process_new_packets()
                        .map_err(|e| AtrError::NetworkFailed(e.to_string()))?;
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}
