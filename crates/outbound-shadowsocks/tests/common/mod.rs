//! Shared by the interop tests against the reference server.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Relays a reference server session to its target until both sides end.
///
/// `tokio::io::copy_bidirectional` must not be used here. While a write is
/// pending it reads more into the same buffer and retries with a longer
/// slice, but the reference stream has already encrypted the shorter one and
/// then reports the longer length as written. The added bytes are never sent,
/// so the peer waits for them forever. `write_all` retries with the same
/// slice.
pub async fn relay<S>(session: S, upstream: TcpStream) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (session_reader, session_writer) = tokio::io::split(session);
    let (upstream_reader, upstream_writer) = upstream.into_split();
    tokio::try_join!(
        pump(session_reader, upstream_writer),
        pump(upstream_reader, session_writer),
    )?;
    Ok(())
}

async fn pump<R, W>(mut reader: R, mut writer: W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 8 * 1024];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return writer.shutdown().await;
        }
        writer.write_all(&buf[..n]).await?;
        writer.flush().await?;
    }
}
