//! Test-only host of the packet tunnel for the native mesh end-to-end lab
//! (`.github/scripts/mesh-e2e/native_embedded.py`); never shipped.
//!
//! It does what a client's tunnel provider does: creates the runtime from a
//! config file, carries IP packets between the runtime and a TUN device it
//! creates, and passes control requests on. The lab moves the TUN device into
//! the namespace of the "apps", so that the engine's own sockets stay in this
//! process's namespace, outside the tunnel.
//!
//! ```text
//! mesh_native_host --config FILE --tun NAME
//! ```
//!
//! Standard output carries one line `{"ready": true}` once the tunnel runs,
//! then the answer of one control request per line of standard input. The end
//! of standard input stops the runtime.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = linux::main() {
        eprintln!("mesh_native_host: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("mesh_native_host needs Linux (a TUN device)");
}

#[cfg(target_os = "linux")]
mod linux {
    use std::error::Error;
    use std::io::{self, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    use engine_embedded::EmbeddedRuntime;

    pub fn main() -> Result<(), Box<dyn Error>> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let [config_flag, config, tun_flag, tun] = args.as_slice() else {
            return Err("usage: --config FILE --tun NAME".into());
        };
        if config_flag != "--config" || tun_flag != "--tun" {
            return Err("usage: --config FILE --tun NAME".into());
        }
        let device = open_tun(tun)?;
        let raw = device.as_raw_fd();
        let mut runtime = EmbeddedRuntime::from_json(&std::fs::read(config)?)?;
        // A packet the device refuses (before the lab brings it up) is lost.
        runtime.start(move |packet: &[u8]| {
            // SAFETY: the descriptor outlives the runtime, which is stopped
            // before it is closed; the buffer is the slice's.
            let _ = unsafe { libc::write(raw, packet.as_ptr().cast(), packet.len()) };
        })?;
        answer(br#"{"ready":true}"#)?;
        let served = serve(&runtime, raw);
        runtime.stop();
        served
    }

    fn answer(line: &[u8]) -> io::Result<()> {
        let mut output = io::stdout().lock();
        output.write_all(line)?;
        output.write_all(b"\n")?;
        output.flush()
    }

    /// One thread for both directions of the host: packets of the device and
    /// request lines.
    fn serve(runtime: &EmbeddedRuntime, device: RawFd) -> Result<(), Box<dyn Error>> {
        let mut packet = vec![0_u8; 65536];
        let mut requests = Vec::new();
        let mut chunk = vec![0_u8; 65536];
        loop {
            let mut ready = [device, libc::STDIN_FILENO].map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            // SAFETY: an array of two entries that outlives the call.
            if unsafe { libc::poll(ready.as_mut_ptr(), 2, -1) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error.into());
            }
            if ready[0].revents != 0 {
                let length = read(device, &mut packet)?;
                if length > 0 {
                    runtime.input_packet(&packet[..length]);
                }
            }
            if ready[1].revents != 0 {
                let length = read(libc::STDIN_FILENO, &mut chunk)?;
                if length == 0 {
                    return Ok(());
                }
                requests.extend_from_slice(&chunk[..length]);
                while let Some(end) = requests.iter().position(|&byte| byte == b'\n') {
                    let request: Vec<u8> = requests.drain(..=end).collect();
                    match runtime.control_json(&request[..end]) {
                        Ok(reply) => answer(&reply)?,
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        }
    }

    fn read(fd: RawFd, buffer: &mut [u8]) -> io::Result<usize> {
        // SAFETY: the buffer is writable for its length.
        let length = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
        usize::try_from(length).map_err(|_| io::Error::last_os_error())
    }

    /// Creates the TUN device `name`, without packet information.
    fn open_tun(name: &str) -> io::Result<OwnedFd> {
        const TUNSETIFF: u64 = 0x4004_54ca;
        #[repr(C)]
        #[allow(dead_code)] // read by the kernel, not by Rust
        struct IfReq {
            name: [libc::c_char; libc::IFNAMSIZ],
            flags: libc::c_short,
            pad: [u8; 22],
        }
        if name.is_empty() || name.len() >= libc::IFNAMSIZ {
            return Err(io::Error::other("bad TUN name"));
        }
        let mut request = IfReq {
            name: [0; libc::IFNAMSIZ],
            flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
            pad: [0; 22],
        };
        for (slot, byte) in request.name.iter_mut().zip(name.bytes()) {
            *slot = byte as libc::c_char;
        }
        // SAFETY: a NUL-terminated path; the request outlives the call.
        unsafe {
            let fd = libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let device = OwnedFd::from_raw_fd(fd);
            if libc::ioctl(fd, TUNSETIFF as _, &mut request as *mut IfReq) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(device)
        }
    }
}
