//! Interop: the engine's Shadowsocks-2022 client against the shadowsocks-rust server.

#![cfg(unix)]

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use engine_outbound::{TargetAddr, TcpDialer, TcpOutbound};
use outbound_shadowsocks::{Method, Ss2022Outbound};
use shadowsocks::config::{ServerConfig, ServerType, ServerUser, ServerUserManager};
use shadowsocks::context::Context;
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::socks5::Address;
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use shadowsocks::{ProxyListener, ProxySocket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TIMEOUT: Duration = Duration::from_secs(10);

fn kind_for(method: Method) -> CipherKind {
    match method {
        Method::Aes128Gcm => CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
        Method::Aes256Gcm => CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
        Method::ChaCha20Poly1305 => CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
    }
}

fn test_key(method: Method) -> String {
    let key: Vec<u8> = (0..method.key_len())
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
        .collect();
    base64::engine::general_purpose::STANDARD.encode(key)
}

fn other_key(method: Method) -> String {
    let key: Vec<u8> = (0..method.key_len())
        .map(|i| (i as u8).wrapping_mul(53).wrapping_add(7))
        .collect();
    base64::engine::general_purpose::STANDARD.encode(key)
}

/// Starts a reference server that relays every session to its requested target.
async fn start_reference_server(method: Method, password: &str) -> SocketAddr {
    start_reference_server_with_user(method, password, None).await
}

/// With `user_key`, `password` is the server's identity key and sessions must
/// carry an identity header naming that user.
async fn start_reference_server_with_user(
    method: Method,
    password: &str,
    user_key: Option<&str>,
) -> SocketAddr {
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut config =
        ServerConfig::new(bind, password.to_string(), kind_for(method)).expect("server config");
    if let Some(user_key) = user_key {
        let mut users = ServerUserManager::new();
        users.add_user(ServerUser::with_encoded_key("user", user_key).expect("user key"));
        config.set_user_manager(users);
    }
    let context = Context::new_shared(ServerType::Server);
    let listener = ProxyListener::bind(context, &config)
        .await
        .expect("bind reference server");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut session, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let target = match session.handshake().await {
                    Ok(Address::SocketAddress(addr)) => addr,
                    _ => return,
                };
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut session, &mut upstream).await;
            });
        }
    });
    addr
}

/// A reference UDP server that answers each packet with its own payload, as
/// if the target had echoed it.
async fn start_reference_udp_echo(
    method: Method,
    password: &str,
    user_key: Option<&str>,
) -> SocketAddr {
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut config =
        ServerConfig::new(bind, password.to_string(), kind_for(method)).expect("server config");
    if let Some(user_key) = user_key {
        let mut users = ServerUserManager::new();
        users.add_user(ServerUser::with_encoded_key("user", user_key).expect("user key"));
        config.set_user_manager(users);
    }
    let socket = ProxySocket::bind(Context::new_shared(ServerType::Server), &config)
        .await
        .expect("bind reference udp server");
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        let mut reply = UdpSocketControlData::default();
        loop {
            reply.server_session_id = 0x5e4e_0000_0000_0001;
            let Ok((n, peer, target, _, control)) = socket.recv_from_with_ctrl(&mut buf).await
            else {
                continue;
            };
            if let Some(control) = control {
                reply.client_session_id = control.client_session_id;
                reply.user = control.user;
            }
            reply.packet_id += 1;
            let payload = buf[..n].to_vec();
            let _ = socket
                .send_to_with_ctrl(peer, &target, &reply, &payload)
                .await;
        }
    });
    addr
}

/// Echo server; with `banner` it speaks first.
async fn start_echo_server(banner: Option<&'static [u8]>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                if let Some(banner) = banner {
                    if stream.write_all(banner).await.is_err() {
                        return;
                    }
                }
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    addr
}

fn outbound(method: Method, server: SocketAddr, password: &str) -> Ss2022Outbound {
    Ss2022Outbound::new(
        server.ip().to_string(),
        server.port(),
        method,
        password,
        Arc::new(TcpDialer),
    )
    .expect("valid outbound")
}

/// Sends `payload_len` bytes through a fresh session and expects them echoed
/// back, writing `write_step` and reading `read_step` bytes at a time. A
/// stall reports how far each direction got and where the client stream
/// stands, so a hang in CI shows which side stopped.
async fn echo_once(
    client: &Ss2022Outbound,
    echo: SocketAddr,
    payload_len: usize,
    write_step: usize,
    read_step: usize,
) -> io::Result<()> {
    let mut stream = client.connect_stream(&TargetAddr::Ip(echo)).await?;
    let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
    let written_bytes = AtomicUsize::new(0);
    let read_bytes = AtomicUsize::new(0);
    let outcome = {
        let (mut reader, mut writer) = tokio::io::split(&mut stream);
        let expected = &payload;
        let written_bytes = &written_bytes;
        let read_bytes = &read_bytes;
        let write = async move {
            for piece in expected.chunks(write_step) {
                writer.write_all(piece).await?;
                written_bytes.fetch_add(piece.len(), Ordering::Relaxed);
            }
            writer.flush().await?;
            Ok::<_, io::Error>(())
        };
        let read = async move {
            let mut received = vec![0u8; expected.len()];
            for piece in received.chunks_mut(read_step) {
                reader.read_exact(piece).await?;
                read_bytes.fetch_add(piece.len(), Ordering::Relaxed);
            }
            Ok::<_, io::Error>(received == *expected)
        };
        tokio::time::timeout(TIMEOUT, async { tokio::join!(write, read) }).await
    };
    let Ok((written, matched)) = outcome else {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "echo timed out: client wrote {} and read {} of {payload_len} bytes \
                 (write step {write_step}, read step {read_step}); stream {stream:?}",
                written_bytes.load(Ordering::Relaxed),
                read_bytes.load(Ordering::Relaxed),
            ),
        ));
    };
    written?;
    if !matched? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "echoed bytes differ",
        ));
    }
    Ok(())
}

async fn echo_round_trip(method: Method, payload_len: usize) -> io::Result<()> {
    let password = test_key(method);
    let server = start_reference_server(method, &password).await;
    let echo = start_echo_server(None).await;
    let client = outbound(method, server, &password);
    echo_once(&client, echo, payload_len, payload_len, payload_len).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aes_128_gcm_round_trips_small_payload() {
    echo_round_trip(Method::Aes128Gcm, 64).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aes_256_gcm_round_trips_multi_chunk_payload() {
    echo_round_trip(Method::Aes256Gcm, 300 * 1024)
        .await
        .unwrap();
}

/// The same echo, many times over with uneven write and read sizes. A rare
/// stall in the session shows up here within one run instead of once in a
/// few hundred CI runs; each session still has to echo every byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_multi_chunk_echoes_do_not_stall() {
    const ROUNDS: usize = 30;
    for method in [
        Method::Aes128Gcm,
        Method::Aes256Gcm,
        Method::ChaCha20Poly1305,
    ] {
        let password = test_key(method);
        let server = start_reference_server(method, &password).await;
        let echo = start_echo_server(None).await;
        let client = outbound(method, server, &password);
        for round in 0..ROUNDS {
            let payload_len = 64 * 1024 + (round * 7919) % 250_000;
            let write_step = [payload_len, 8 * 1024, 1000, 65_536 + 1][round % 4];
            let read_step = [payload_len, 4 * 1024 + 3, 8 * 1024, 100][(round / 4) % 4];
            echo_once(&client, echo, payload_len, write_step, read_step)
                .await
                .unwrap_or_else(|err| panic!("{} round {round}: {err}", method.name()));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chacha20_poly1305_round_trips_multi_chunk_payload() {
    echo_round_trip(Method::ChaCha20Poly1305, 100 * 1024 + 7)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_speaks_first_without_client_payload() {
    let method = Method::Aes128Gcm;
    let password = test_key(method);
    let server = start_reference_server(method, &password).await;
    let echo = start_echo_server(Some(b"220 ready\r\n")).await;
    let client = outbound(method, server, &password);

    let mut stream = client.connect(&TargetAddr::Ip(echo)).await.unwrap();
    let mut banner = [0u8; 11];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut banner))
        .await
        .expect("banner timed out")
        .unwrap();
    assert_eq!(&banner, b"220 ready\r\n");

    stream.write_all(b"QUIT\r\n").await.unwrap();
    stream.flush().await.unwrap();
    let mut echoed = [0u8; 6];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut echoed))
        .await
        .expect("echo timed out")
        .unwrap();
    assert_eq!(&echoed, b"QUIT\r\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_key_fails_without_leaking_it() {
    let method = Method::Aes256Gcm;
    let password = test_key(method);
    let server = start_reference_server(method, &password).await;
    let echo = start_echo_server(None).await;
    let wrong = base64::engine::general_purpose::STANDARD.encode([0x5au8; 32]);
    let client = outbound(method, server, &wrong);

    let mut stream = client.connect(&TargetAddr::Ip(echo)).await.unwrap();
    stream.write_all(b"hello").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0u8; 5];
    let result = tokio::time::timeout(TIMEOUT, stream.read_exact(&mut buf))
        .await
        .expect("server should close a session it cannot decrypt");
    let err = result.expect_err("a wrong key must not produce data");
    assert!(!err.to_string().contains(&wrong));
    assert!(!err.to_string().contains(&password));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identity_header_reaches_multi_user_server() {
    for method in [Method::Aes128Gcm, Method::Aes256Gcm] {
        let identity_key = test_key(method);
        let user_key = other_key(method);
        let server = start_reference_server_with_user(method, &identity_key, Some(&user_key)).await;
        let echo = start_echo_server(None).await;
        let client = outbound(method, server, &format!("{identity_key}:{user_key}"));

        let mut stream = client.connect(&TargetAddr::Ip(echo)).await.unwrap();
        stream.write_all(b"multi-user").await.unwrap();
        stream.flush().await.unwrap();
        let mut echoed = [0u8; 10];
        tokio::time::timeout(TIMEOUT, stream.read_exact(&mut echoed))
            .await
            .expect("echo timed out")
            .unwrap();
        assert_eq!(&echoed, b"multi-user", "{}", method.name());
    }
}

/// Sends two datagrams through a fresh flow and expects each echoed back.
async fn udp_round_trip(outbound: &dyn TcpOutbound, target: TargetAddr) {
    let mut flow = outbound.open_udp(&target).await.expect("udp flow opens");
    for payload in [b"hello".to_vec(), vec![5u8; 1200]] {
        flow.send.send(&payload).await.unwrap();
        let reply = tokio::time::timeout(TIMEOUT, flow.recv.recv())
            .await
            .expect("udp reply timed out")
            .unwrap();
        assert_eq!(reply, payload);
    }
}

fn udp_targets() -> [TargetAddr; 2] {
    [
        TargetAddr::Ip("127.0.0.1:9".parse().unwrap()),
        TargetAddr::Domain("echo.test".into(), 53),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_method_relays_udp() {
    for method in [
        Method::Aes128Gcm,
        Method::Aes256Gcm,
        Method::ChaCha20Poly1305,
    ] {
        let password = test_key(method);
        let server = start_reference_udp_echo(method, &password, None).await;
        for target in udp_targets() {
            udp_round_trip(&outbound(method, server, &password), target).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_identity_header_reaches_multi_user_server() {
    for method in [Method::Aes128Gcm, Method::Aes256Gcm] {
        let identity = test_key(method);
        let user = other_key(method);
        let server = start_reference_udp_echo(method, &identity, Some(&user)).await;
        let client = outbound(method, server, &format!("{identity}:{user}"));
        udp_round_trip(&client, udp_targets()[0].clone()).await;
    }
}
