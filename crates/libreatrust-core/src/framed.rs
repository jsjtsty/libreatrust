//! Incremental input for the TCP and L3 workers. Only the owning I/O thread
//! touches the TLS stream. Reads never wait on a missing frame suffix.
use crate::error::{AtrError, AtrResult};
use rustls::{ClientConnection, StreamOwned};
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

pub(super) type TlsStream = StreamOwned<ClientConnection, TcpStream>;

#[derive(Clone, Copy)]
pub(super) enum Wire {
    Tcp,
    L3,
}

fn length(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?) as usize)
}

impl Wire {
    // Include headers in the size. Token-mode L3 carries up to 255 packets,
    // each prefixed by a u16 length. Walk lengths without allocating packets.
    fn size(self, b: &[u8]) -> Option<usize> {
        let header = b.get(..2)?;
        Some(match (self, header) {
            (Self::Tcp, [1, 0] | [0x53, 0]) => 4 + length(b, 2)?,
            (Self::Tcp, [1, 1]) => 4,
            (Self::Tcp, [5, 0x81]) if b.get(2..4)? == [0x53, 0] => 6 + length(b, 4)?,
            (Self::Tcp, [5, 0x81]) => 4,
            (Self::Tcp, [5, _]) => 10,
            (Self::L3, [5, 0x93 | 0x96]) => 5 + length(b, 3)?,
            (Self::L3, [5, 0x94]) => {
                let n = length(b, 2)?;
                if (1..=4096).contains(&n) {
                    return Some(4 + n);
                }
                let mut offset = 7 + b[2] as usize;
                let count = *b.get(offset - 1)?;
                for _ in 0..count {
                    offset += 2 + length(b, offset)?;
                }
                offset
            }
            (Self::L3, [5, _] | [0x53, 0]) => 4 + length(b, 2)?,
            _ => 2,
        })
    }
}

pub(super) struct Frames {
    wire: Wire,
    bytes: Vec<u8>,
    start: usize,
    partial: Option<Instant>,
    timeout: Duration,
}

impl Frames {
    pub fn new(wire: Wire, timeout: Duration) -> Self {
        Self {
            wire,
            bytes: Vec::new(),
            start: 0,
            partial: None,
            timeout,
        }
    }

    pub fn remaining(&self) -> AtrResult<Option<Duration>> {
        self.partial
            .map(|since| {
                self.timeout.checked_sub(since.elapsed()).ok_or_else(|| {
                    AtrError::NetworkFailed("incomplete tunnel frame timed out".into())
                })
            })
            .transpose()
    }

    fn next(&mut self, reader: &mut impl Read) -> AtrResult<Option<&[u8]>> {
        loop {
            self.remaining()?;
            let available = &self.bytes[self.start..];
            if let Some(n) = self.wire.size(available).filter(|n| *n <= available.len()) {
                let start = self.start;
                self.start += n;
                self.partial = None;
                return Ok(Some(&self.bytes[start..self.start]));
            }
            if self.start != 0 {
                self.bytes.drain(..self.start);
                self.start = 0;
            }
            if !self.bytes.is_empty() {
                self.partial.get_or_insert_with(Instant::now);
            }
            let mut chunk = [0; 16384];
            match reader.read(&mut chunk) {
                Ok(0) => {
                    return Err(AtrError::NetworkFailed(
                        "connection closed by server".into(),
                    ));
                }
                Ok(n) => self.bytes.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(None),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    // A full batch must be revisited without waiting for another edge: rustls
    // can already hold decrypted frames when the kernel socket is empty.
    pub fn drain(
        &mut self,
        stream: &mut TlsStream,
        limit: usize,
        mut consume: impl FnMut(&[u8]) -> AtrResult<bool>,
    ) -> AtrResult<bool> {
        stream.sock.set_nonblocking(true)?;
        let result = (|| {
            for _ in 0..limit {
                let Some(frame) = self.next(stream)? else {
                    return Ok(false);
                };
                if !consume(frame)? {
                    break;
                }
            }
            Ok(true)
        })();
        stream.sock.set_nonblocking(false)?;
        if stream.conn.wants_write() {
            stream.flush()?;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fragment<'a>(&'a [u8]);
    impl Read for Fragment<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(ErrorKind::WouldBlock.into());
            }
            self.0.read(buf)
        }
    }

    #[test]
    fn split_at_every_byte() {
        for (wire, b) in [
            (Wire::Tcp, &[1, 0, 0, 3, 1, 2, 3][..]),
            (Wire::Tcp, &[5, 0x81, 0x53, 0, 0, 1, 1]),
            (Wire::L3, &[5, 0x93, 0, 0, 1, 7]),
            (Wire::L3, &[5, 0x94, 0, 1, 7]),
            (Wire::L3, &[5, 0x94, 0, 0, 0, 0, 2, 0, 1, 42, 0, 2, 11, 22]),
        ] {
            for i in 1..b.len() {
                let mut f = Frames::new(wire, Duration::from_secs(1));
                assert!(f.next(&mut Fragment(&b[..i])).unwrap().is_none());
                assert!(f.remaining().unwrap().is_some());
                assert_eq!(f.next(&mut Fragment(&b[i..])).unwrap(), Some(b));
                assert!(f.remaining().unwrap().is_none());
            }
        }
    }

    #[test]
    fn deadline_only_applies_to_partial_frames() {
        let mut f = Frames::new(Wire::Tcp, Duration::from_secs(1));
        assert!(f.next(&mut Fragment(&[])).unwrap().is_none());
        assert!(f.remaining().unwrap().is_none());
        assert!(f.next(&mut Fragment(&[1])).unwrap().is_none());
        f.partial = Some(Instant::now() - Duration::from_secs(2));
        assert!(f.remaining().is_err());
    }
}
