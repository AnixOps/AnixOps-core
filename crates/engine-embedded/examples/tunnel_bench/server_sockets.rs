//! Server-side sockets of `tunnel_bench server`: the data connection behind
//! every protocol inbound, and the optional fixed receive buffer.
//!
//! `server --rcvbuf-kib N`: with N > 0 every listener of the server process
//! gets SO_RCVBUF = N KiB before any connection arrives (accepted sockets
//! inherit it), and the process fails to start if the kernel grants less.
//! The 170 ms single-flow gate (`.github/scripts/tunnel-window.py`) sets it:
//! on a netem loopback path each RTT's window arrives as one burst, and since
//! Linux 6.16 (ea33537d, unread bytes are subtracted in
//! `tcp_rcv_space_adjust`) receive autotuning can stall at 70-230 KB
//! depending on read timing. The far-end server is not under test, so it
//! must not be the limit. 0 or absent keeps the kernel defaults, as the scale
//! and bench jobs run.

use std::io;
use std::os::fd::RawFd;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const CHUNK: usize = 64 * 1024;

/// Sets SO_RCVBUF on a listening socket (accepted sockets inherit it) and
/// fails if the kernel granted less than asked, so a gate never runs with
/// a silently capped buffer (`net.core.rmem_max`). Linux reports double.
/// 0 leaves the kernel default.
pub fn set_rcvbuf(fd: RawFd, kib: u64) -> io::Result<()> {
    if kib == 0 {
        return Ok(());
    }
    let want = (kib * 1024).min(i32::MAX as u64 / 2) as libc::c_int;
    let size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let set = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&want as *const libc::c_int).cast(),
            size,
        )
    };
    if set < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut got: libc::c_int = 0;
    let mut len = size;
    let read = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&mut got as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if read < 0 {
        return Err(io::Error::last_os_error());
    }
    if got < want {
        return Err(io::Error::other(format!(
            "SO_RCVBUF capped at {got} bytes, wanted {want} (raise net.core.rmem_max)"
        )));
    }
    Ok(())
}

/// One command byte, then: `D` streams data until the peer leaves, `U`
/// counts what arrives and answers the total, `E` echoes, anything else
/// holds the connection open.
pub async fn data_connection(mut stream: tokio::net::TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let mut command = [0u8; 1];
    stream.read_exact(&mut command).await?;
    let mut buf = vec![0x5a; CHUNK];
    match command[0] {
        b'D' => loop {
            stream.write_all(&buf).await?;
        },
        b'U' => {
            let mut total = 0u64;
            loop {
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                total += n as u64;
            }
            stream.write_all(&total.to_be_bytes()).await?;
        }
        b'E' => loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await?;
        },
        _ => while stream.read(&mut buf).await? > 0 {},
    }
    Ok(())
}
