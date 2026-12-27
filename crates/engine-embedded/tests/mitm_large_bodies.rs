//! Bodies a rule reads but the relay does not hold (past `MAX_BODY_BYTES`, or
//! no room in the body budget): the head is still planned, the body goes on
//! unchanged and the connection stays decrypted, over HTTP/1.1 and HTTP/2.
#![cfg(feature = "mitm")]

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use engine_embedded::config::MitmConfig;
use engine_embedded::mitm::{MitmEngine, MAX_BODY_BYTES};
use engine_embedded::tunnel::{FlowInterceptor, InterceptedFlow};
use engine_outbound::{BoxFuture, BoxStream, TargetAddr, TcpOutbound};
use http::{Request, Response, StatusCode};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const H1_HOST: &str = "plain.example.test";
const H2_HOST: &str = "api.example.test";
/// A guard against hangs, never waited out by a passing test.
const GUARD: Duration = Duration::from_secs(30);

struct Root {
    certificate: CertificateDer<'static>,
    key: KeyPair,
    params: CertificateParams,
}

fn root(name: &str) -> Root {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = params.self_signed(&key).unwrap().der().clone();
    Root {
        certificate,
        key,
        params,
    }
}

/// URL, header and body rules for every message of `base` (a URL pattern
/// ending in `/`).
fn config(device_root: &Root, base: &str) -> MitmConfig {
    let base64 = base64::engine::general_purpose::STANDARD;
    let plugin = format!(
        "#!name = Large\n\
[Rewrite]\n\
{base}blocked reject\n\
{base} header-add X-Added rule\n\
{base} response-header-add X-Answered rule\n\
\n\
[Body Rewrite]\n\
http-request {base} secret masked\n\
http-response {base} origin edited\n\
\n\
[MITM]\n\
hostname = {H2_HOST}\n"
    );
    MitmConfig {
        policy: String::new(),
        plugins: vec![plugin],
        ca_certificate: base64.encode(&device_root.certificate),
        ca_private_key: base64.encode(device_root.key.serialize_der()),
        script_assets: Default::default(),
        resource_assets: Default::default(),
        script_store_path: None,
    }
}

/// Twice what a rule may hold, naming `word` at both ends.
fn large(word: &str) -> Vec<u8> {
    let mut body = format!("{word} ").into_bytes();
    body.resize(MAX_BODY_BYTES * 2, b'a');
    body.extend_from_slice(format!(" {word}").as_bytes());
    body
}

/// `data` in chunks, with a trailer.
fn chunked(data: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    for chunk in data.chunks(60 * 1024) {
        wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        wire.extend_from_slice(chunk);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"0\r\nX-Trailer: end\r\n\r\n");
    wire
}

/// Where the chunked body at the start of `buf` ends, once it is all there.
fn chunked_end(buf: &[u8]) -> Option<usize> {
    let mut at = 0;
    loop {
        let line = at + buf.get(at..)?.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&buf[at..line]).ok()?, 16).ok()?;
        if size == 0 {
            let end = buf[line..].windows(4).position(|w| w == b"\r\n\r\n")?;
            return Some(line + end + 4);
        }
        at = line + 2 + size + 2;
    }
}

/// HTTP/1.1 messages read off a stream, bodies as framed on the wire.
struct Wire<R> {
    io: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> Wire<R> {
    fn new(io: R) -> Self {
        Self {
            io,
            buf: Vec::new(),
        }
    }

    async fn more(&mut self) -> Option<()> {
        let mut chunk = [0u8; 16 * 1024];
        let n = self.io.read(&mut chunk).await.ok().filter(|n| *n > 0)?;
        self.buf.extend_from_slice(&chunk[..n]);
        Some(())
    }

    /// The next head, lower case.
    async fn head(&mut self) -> Option<String> {
        loop {
            if let Some(end) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&self.buf[..end + 2]).to_ascii_lowercase();
                self.buf.drain(..end + 4);
                return Some(head);
            }
            self.more().await?;
        }
    }

    async fn body(&mut self, head: &str) -> Option<Vec<u8>> {
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .map(|value| value.trim().parse::<usize>().unwrap());
        loop {
            let end = if head.contains("transfer-encoding: chunked") {
                chunked_end(&self.buf)
            } else {
                Some(length.unwrap_or(0)).filter(|length| self.buf.len() >= *length)
            };
            if let Some(end) = end {
                return Some(self.buf.drain(..end).collect());
            }
            self.more().await?;
        }
    }
}

#[derive(Debug)]
enum Seen {
    Head(String),
    Body(Vec<u8>),
}

/// A plain HTTP origin: `/big` and `/big-chunked` answer large bodies, any
/// other path a short text. It asks for the body of a request that expects
/// `100 Continue`. `/refuse-close` and `/refuse-open` answer `413` without
/// reading the body, then close or keep the connection unread; `/early-ok`
/// sends the head of its `200` before it reads the body.
struct H1Origin {
    seen: mpsc::UnboundedSender<Seen>,
}

impl TcpOutbound for H1Origin {
    fn protocol(&self) -> &'static str {
        "test-h1-origin"
    }

    fn connect<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            let (near, far) = tokio::io::duplex(64 * 1024);
            let seen = self.seen.clone();
            tokio::spawn(async move {
                let (read, mut write) = tokio::io::split(far);
                let mut wire = Wire::new(read);
                while let Some(head) = wire.head().await {
                    let _ = seen.send(Seen::Head(head.clone()));
                    if head.contains(" /refuse-") {
                        let answer = "HTTP/1.1 413 Payload Too Large\r\n\
Content-Type: text/plain\r\nContent-Length: 12\r\n\r\nhello origin";
                        let _ = write.write_all(answer.as_bytes()).await;
                        if head.contains(" /refuse-open ") {
                            std::future::pending::<()>().await;
                        }
                        return;
                    }
                    if head.contains(" /early-ok ") {
                        let early = "HTTP/1.1 200 OK\r\n\
Content-Type: text/plain\r\nContent-Length: 12\r\n\r\n";
                        if write.write_all(early.as_bytes()).await.is_err() {
                            return;
                        }
                        let Some(body) = wire.body(&head).await else {
                            return;
                        };
                        let _ = seen.send(Seen::Body(body));
                        if write.write_all(b"hello origin").await.is_err() {
                            return;
                        }
                        continue;
                    }
                    if head.contains("expect: 100-continue")
                        && write
                            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                            .await
                            .is_err()
                    {
                        return;
                    }
                    let Some(body) = wire.body(&head).await else {
                        return;
                    };
                    let _ = seen.send(Seen::Body(body));
                    let (framing, body) = if head.contains(" /big-chunked ") {
                        (
                            "Transfer-Encoding: chunked".to_string(),
                            chunked(&large("origin")),
                        )
                    } else {
                        let body = if head.contains(" /big ") {
                            large("origin")
                        } else {
                            b"hello origin".to_vec()
                        };
                        (format!("Content-Length: {}", body.len()), body)
                    };
                    let head =
                        format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{framing}\r\n\r\n");
                    if write.write_all(head.as_bytes()).await.is_err()
                        || write.write_all(&body).await.is_err()
                    {
                        return;
                    }
                }
            });
            Ok(Box::new(near) as BoxStream)
        })
    }
}

struct H1Flow {
    app: tokio::io::DuplexStream,
    server: JoinHandle<()>,
    seen: mpsc::UnboundedReceiver<Seen>,
}

/// A plain HTTP flow whose first bytes are `first`, through the engine.
fn h1_flow(first: &str) -> H1Flow {
    let device_root = root("NetworkCore Test Device Root");
    let base = "^http://plain\\.example\\.test/";
    let engine = Arc::new(MitmEngine::new(&config(&device_root, base)).unwrap());
    let (seen_tx, seen) = mpsc::unbounded_channel();
    let origin = H1Origin { seen: seen_tx };
    let target: SocketAddr = "192.0.2.40:80".parse().unwrap();
    let first = first.as_bytes().to_vec();
    let host = engine.claim(&first, target).expect("plain HTTP is claimed");
    assert_eq!(host, H1_HOST);
    let (app, tunnel_side) = tokio::io::duplex(64 * 1024);
    let flow = InterceptedFlow {
        inbound: Box::new(tunnel_side),
        first,
        host,
        target,
    };
    let server = tokio::spawn(async move {
        let _ = engine
            .serve_flow(
                flow,
                &origin,
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .await;
    });
    H1Flow { app, server, seen }
}

fn post(path: &str, framing: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: {H1_HOST}\r\nContent-Type: text/plain\r\n{framing}\r\n\r\n"
    )
}

/// Sends `request` while reading the answer, which may come before the
/// request is all sent.
async fn exchange<R, W>(write: &mut W, wire: &mut Wire<R>, request: &[u8]) -> (String, Vec<u8>)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let send = async {
        // A closed connection is judged by the answer.
        let _ = write.write_all(request).await;
    };
    let answer = async {
        let head = wire.head().await.expect("a response head");
        let body = wire.body(&head).await.expect("a response body");
        (head, body)
    };
    tokio::time::timeout(GUARD, async { tokio::join!(send, answer).1 })
        .await
        .expect("answered in time")
}

#[tokio::test]
async fn http1_url_rules_apply_to_requests_too_large_to_hold() {
    let body = large("secret");
    for (framing, wire_body) in [
        (format!("Content-Length: {}", body.len()), body.clone()),
        ("Transfer-Encoding: chunked".to_string(), chunked(&body)),
    ] {
        let head = post("/blocked", &framing);
        let H1Flow {
            app,
            server,
            mut seen,
        } = h1_flow(&head);
        let (read, mut write) = tokio::io::split(app);
        let mut wire = Wire::new(read);
        let (answer, _) = exchange(&mut write, &mut wire, &wire_body).await;
        assert!(answer.starts_with("http/1.1 4"), "rejected: {answer}");
        tokio::time::timeout(GUARD, server)
            .await
            .expect("closed in time")
            .unwrap();
        let reached = tokio::time::timeout(GUARD, seen.recv())
            .await
            .expect("the origin connection closed");
        assert!(reached.is_none(), "the origin was asked: {framing}");
    }
}

/// The request head and body the origin got next.
async fn next_seen(seen: &mut mpsc::UnboundedReceiver<Seen>) -> (String, Vec<u8>) {
    let head = tokio::time::timeout(GUARD, seen.recv()).await.unwrap();
    let body = tokio::time::timeout(GUARD, seen.recv()).await.unwrap();
    match (head, body) {
        (Some(Seen::Head(head)), Some(Seen::Body(body))) => (head, body),
        other => panic!("a whole request: {other:?}"),
    }
}

#[tokio::test]
async fn http1_large_bodies_keep_head_rules_and_the_connection() {
    let body = large("secret");
    let uploads = [
        (format!("Content-Length: {}", body.len()), body.clone()),
        ("Transfer-Encoding: chunked".to_string(), chunked(&body)),
    ];
    let first = post("/upload", &uploads[0].0);
    let H1Flow {
        app,
        server,
        mut seen,
    } = h1_flow(&first);
    let (read, mut write) = tokio::io::split(app);
    let mut wire = Wire::new(read);

    // Over-limit requests: the header rules run, the body is untouched and
    // the short answer is still rewritten.
    for (index, (framing, wire_body)) in uploads.iter().enumerate() {
        let mut request = Vec::new();
        if index > 0 {
            request.extend_from_slice(post("/upload", framing).as_bytes());
        }
        request.extend_from_slice(wire_body);
        let (answer, answered) = exchange(&mut write, &mut wire, &request).await;
        assert!(answer.contains("x-answered: rule"), "{answer}");
        assert_eq!(answered, b"hello edited");
        let (head, got) = next_seen(&mut seen).await;
        assert!(head.contains("x-added: rule"), "{head}");
        assert!(head.contains(&framing.to_ascii_lowercase()), "{head}");
        assert!(head.contains("accept-encoding: identity"), "{head}");
        assert!(got == *wire_body, "the body changed: {framing}");
    }

    // Over-limit answers: the header rule runs, the body is untouched.
    for (path, expected) in [
        ("/big", large("origin")),
        ("/big-chunked", chunked(&large("origin"))),
    ] {
        let request = format!("GET {path} HTTP/1.1\r\nHost: {H1_HOST}\r\n\r\n");
        let (answer, answered) = exchange(&mut write, &mut wire, request.as_bytes()).await;
        assert!(answer.contains("x-answered: rule"), "{answer}");
        assert!(answered == expected, "the body changed: {path}");
        next_seen(&mut seen).await;
    }

    // The same connection is still rewritten, both ways.
    let request = post("/small", "Content-Length: 8") + "a secret";
    let (answer, answered) = exchange(&mut write, &mut wire, request.as_bytes()).await;
    assert!(answer.contains("x-answered: rule"), "{answer}");
    assert_eq!(answered, b"hello edited");
    let (head, got) = next_seen(&mut seen).await;
    assert!(head.contains("x-added: rule"), "{head}");
    assert_eq!(got, b"a masked");
    server.abort();
}

#[tokio::test]
async fn http1_early_answers_reach_the_app_and_close_the_connection() {
    let body = large("secret");
    for path in ["/refuse-close", "/refuse-open"] {
        for (framing, wire_body) in [
            (format!("Content-Length: {}", body.len()), body.clone()),
            ("Transfer-Encoding: chunked".to_string(), chunked(&body)),
        ] {
            let head = post(path, &framing);
            let H1Flow {
                app,
                server,
                seen: _seen,
            } = h1_flow(&head);
            let (read, mut write) = tokio::io::split(app);
            let mut wire = Wire::new(read);
            let (answer, answered) = exchange(&mut write, &mut wire, &wire_body).await;
            assert!(answer.starts_with("http/1.1 413"), "{path}: {answer}");
            assert!(answer.contains("connection: close"), "{answer}");
            // The response rules apply to it.
            assert!(answer.contains("x-answered: rule"), "{answer}");
            assert_eq!(answered, b"hello edited");
            tokio::time::timeout(GUARD, server)
                .await
                .expect("closed in time")
                .unwrap();
        }
    }
}

/// An origin that answers `200` while it reads still gets the whole body, and
/// the connection goes on.
#[tokio::test]
async fn http1_an_early_success_does_not_cut_the_upload_short() {
    let body = large("secret");
    let request = post("/early-ok", &format!("Content-Length: {}", body.len()));
    let H1Flow {
        app,
        server,
        mut seen,
    } = h1_flow(&request);
    let (read, mut write) = tokio::io::split(app);
    let mut wire = Wire::new(read);
    let mut rest = body.clone();
    for _ in 0..2 {
        let (answer, answered) = exchange(&mut write, &mut wire, &rest).await;
        assert!(answer.starts_with("http/1.1 200"), "{answer}");
        assert!(!answer.contains("connection: close"), "{answer}");
        assert_eq!(answered, b"hello edited");
        let (_, got) = next_seen(&mut seen).await;
        assert!(got == body, "the body changed");
        rest = [request.as_bytes(), body.as_slice()].concat();
    }
    server.abort();
}

/// The app sends each body only once it is told to.
#[tokio::test]
async fn http1_uploads_that_expect_100_continue_complete() {
    let large = large("secret");
    let expect = "\r\nExpect: 100-continue";
    // Each with whether the origin is the one to say `100 Continue`: the
    // relay says it itself for a body it reads before asking the origin.
    let uploads = [
        (
            format!("Content-Length: {}{expect}", large.len()),
            large.clone(),
            true,
        ),
        (
            format!("Transfer-Encoding: chunked{expect}"),
            chunked(&large),
            false,
        ),
        (
            format!("Content-Length: 8{expect}"),
            b"a secret".to_vec(),
            false,
        ),
    ];
    let H1Flow {
        app,
        server,
        mut seen,
    } = h1_flow(&post("/upload", &uploads[0].0));
    let (read, mut write) = tokio::io::split(app);
    let mut wire = Wire::new(read);
    for (index, (framing, wire_body, from_origin)) in uploads.iter().enumerate() {
        if index > 0 {
            let head = post("/upload", framing);
            write.write_all(head.as_bytes()).await.unwrap();
        }
        let interim = tokio::time::timeout(GUARD, wire.head())
            .await
            .expect("told to go on in time")
            .expect("an interim response");
        assert!(interim.starts_with("http/1.1 100"), "{framing}: {interim}");
        let (answer, answered) = exchange(&mut write, &mut wire, wire_body).await;
        assert!(answer.starts_with("http/1.1 200"), "{framing}: {answer}");
        assert!(!answer.contains("connection: close"), "{answer}");
        assert_eq!(answered, b"hello edited");
        let (head, got) = next_seen(&mut seen).await;
        assert_eq!(head.contains("expect:"), *from_origin, "{framing}: {head}");
        if wire_body.len() > MAX_BODY_BYTES {
            assert!(got == *wire_body, "the body changed: {framing}");
        } else {
            assert_eq!(got, b"a masked");
        }
    }
    server.abort();
}

/// A request as the HTTP/2 origin got it.
struct H2Seen {
    path: String,
    added: bool,
    content_length: Option<String>,
    body: Vec<u8>,
}

/// An HTTP/2 origin: `/big` answers a large body, any other path a short
/// text. With a barrier, `/up/` requests are answered once all arrived.
struct H2Origin {
    acceptor: tokio_rustls::TlsAcceptor,
    seen: mpsc::UnboundedSender<H2Seen>,
    barrier: Option<Arc<tokio::sync::Barrier>>,
}

impl TcpOutbound for H2Origin {
    fn protocol(&self) -> &'static str {
        "test-h2-origin"
    }

    fn connect<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            let (near, far) = tokio::io::duplex(256 * 1024);
            let acceptor = self.acceptor.clone();
            let seen = self.seen.clone();
            let barrier = self.barrier.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(far).await else {
                    return;
                };
                let Ok(mut connection) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let seen = seen.clone();
                    let barrier = barrier.clone();
                    tokio::spawn(async move {
                        let (parts, mut body) = request.into_parts();
                        let header = |name: &str| {
                            parts
                                .headers
                                .get(name)
                                .and_then(|value| value.to_str().ok())
                                .map(str::to_string)
                        };
                        let path = parts.uri.path().to_string();
                        let request = H2Seen {
                            path: path.clone(),
                            added: header("x-added").as_deref() == Some("rule"),
                            content_length: header("content-length"),
                            body: read_body(&mut body).await,
                        };
                        let _ = seen.send(request);
                        if let Some(barrier) = barrier.filter(|_| path.starts_with("/up/")) {
                            barrier.wait().await;
                        }
                        let text = if path == "/big" {
                            large("origin")
                        } else {
                            b"hello origin".to_vec()
                        };
                        let response = Response::builder()
                            .status(200)
                            .header("content-type", "text/plain")
                            .header("content-length", text.len())
                            .body(())
                            .unwrap();
                        let mut send = respond.send_response(response, false).unwrap();
                        send.send_data(Bytes::from(text), true).unwrap();
                    });
                }
            });
            Ok(Box::new(near) as BoxStream)
        })
    }
}

async fn read_body(body: &mut h2::RecvStream) -> Vec<u8> {
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
    }
    data
}

fn trusting(root: &CertificateDer<'static>, alpn: &[&[u8]]) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|value| value.to_vec()).collect();
    config
}

fn h2_acceptor(origin_root: &Root) -> tokio_rustls::TlsAcceptor {
    let key = KeyPair::generate().unwrap();
    let issuer = rcgen::Issuer::from_params(&origin_root.params, &origin_root.key);
    let certificate = CertificateParams::new(vec![H2_HOST.to_string()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

struct H2Flow {
    client: h2::client::SendRequest<Bytes>,
    server: JoinHandle<()>,
    seen: mpsc::UnboundedReceiver<H2Seen>,
}

/// An app's `h2` connection to the origin through the engine.
async fn h2_flow(barrier: Option<Arc<tokio::sync::Barrier>>) -> H2Flow {
    let device_root = root("NetworkCore Test Device Root");
    let origin_root = root("NetworkCore Test Origin Root");
    let base = "^https://api\\.example\\.test/";
    let engine = Arc::new(
        MitmEngine::new(&config(&device_root, base))
            .unwrap()
            .with_upstream_config(trusting(&origin_root.certificate, &[b"http/1.1"])),
    );
    let (seen_tx, seen) = mpsc::unbounded_channel();
    let origin = H2Origin {
        acceptor: h2_acceptor(&origin_root),
        seen: seen_tx,
        barrier,
    };
    let target: SocketAddr = "192.0.2.41:443".parse().unwrap();
    let (app, mut tunnel_side) = tokio::io::duplex(256 * 1024);
    let config = trusting(&device_root.certificate, &[b"h2", b"http/1.1"]);
    let connecting = tokio::spawn(async move {
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tls = connector
            .connect(ServerName::try_from(H2_HOST).unwrap(), app)
            .await
            .expect("the client trusts the device root");
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let (client, connection) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        client
    });
    let mut first = vec![0u8; 4096];
    let n = tunnel_side.read(&mut first).await.unwrap();
    first.truncate(n);
    let host = engine.claim(&first, target).expect("intercepted");
    let flow = InterceptedFlow {
        inbound: Box::new(tunnel_side),
        first,
        host,
        target,
    };
    let server = tokio::spawn(async move {
        let _ = engine
            .serve_flow(
                flow,
                &origin,
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .await;
    });
    let client = tokio::time::timeout(GUARD, connecting)
        .await
        .expect("connected in time")
        .unwrap();
    H2Flow {
        client,
        server,
        seen,
    }
}

/// Sends `body` with its length; the response head and the body to come.
async fn start(
    client: &h2::client::SendRequest<Bytes>,
    path: &str,
    body: Vec<u8>,
) -> Response<h2::RecvStream> {
    let mut client = client.clone().ready().await.unwrap();
    let request = Request::builder()
        .method("POST")
        .uri(format!("https://{H2_HOST}{path}"))
        .header("content-type", "text/plain")
        .header("content-length", body.len())
        .body(())
        .unwrap();
    let (response, mut stream) = client.send_request(request, false).unwrap();
    stream.send_data(Bytes::from(body), true).unwrap();
    tokio::time::timeout(GUARD, response)
        .await
        .expect("answered in time")
        .unwrap()
}

/// The `content-length` and body of a `200` the rules added their header to.
async fn answered(response: Response<h2::RecvStream>) -> (String, Vec<u8>) {
    let (parts, mut body) = response.into_parts();
    assert_eq!(parts.status, StatusCode::OK);
    assert_eq!(parts.headers.get("x-answered").unwrap(), "rule");
    let length = parts.headers.get("content-length").unwrap();
    let length = length.to_str().unwrap().to_string();
    let body = tokio::time::timeout(GUARD, read_body(&mut body))
        .await
        .expect("relayed in time");
    (length, body)
}

async fn h2_seen(seen: &mut mpsc::UnboundedReceiver<H2Seen>) -> H2Seen {
    tokio::time::timeout(GUARD, seen.recv())
        .await
        .expect("the origin was asked")
        .expect("the origin is up")
}

#[tokio::test]
async fn http2_url_rules_apply_to_requests_too_large_to_hold() {
    let H2Flow {
        client,
        server,
        mut seen,
    } = h2_flow(None).await;
    let response = start(&client, "/blocked", large("secret")).await;
    assert!(response.status().is_client_error(), "{}", response.status());
    drop(response);
    drop(client);
    tokio::time::timeout(GUARD, server)
        .await
        .expect("closed in time")
        .unwrap();
    let reached = tokio::time::timeout(GUARD, seen.recv())
        .await
        .expect("the origin connection closed");
    assert!(reached.is_none(), "the origin was asked");
}

#[tokio::test]
async fn http2_large_bodies_keep_head_rules_and_go_on_unchanged() {
    let H2Flow {
        client,
        server,
        mut seen,
    } = h2_flow(None).await;

    // An over-limit request.
    let body = large("secret");
    let response = start(&client, "/upload", body.clone()).await;
    assert_eq!(answered(response).await.1, b"hello edited");
    let request = h2_seen(&mut seen).await;
    assert!(request.added);
    assert_eq!(request.content_length, Some(body.len().to_string()));
    assert!(request.body == body, "the request body changed");

    // An over-limit response.
    let expected = large("origin");
    let response = start(&client, "/big", b"x".to_vec()).await;
    let (length, got) = answered(response).await;
    assert_eq!(length, expected.len().to_string());
    assert!(got == expected, "the response body changed");
    h2_seen(&mut seen).await;

    // Rules that read bodies still run on the next stream.
    let response = start(&client, "/small", b"a secret".to_vec()).await;
    assert_eq!(answered(response).await.1, b"hello edited");
    assert_eq!(h2_seen(&mut seen).await.body, b"a masked");
    server.abort();
}

/// Each upload is under the limit; two fit the connection's budget for held
/// bodies and the third does not (`busy`).
#[tokio::test]
async fn http2_header_rules_apply_when_the_body_budget_is_full() {
    let H2Flow {
        client,
        server,
        mut seen,
    } = h2_flow(Some(Arc::new(tokio::sync::Barrier::new(3)))).await;
    let mut upload = b"token=secret&pad=".to_vec();
    upload.resize(MAX_BODY_BYTES * 7 / 10, b'a');

    let mut answers = Vec::new();
    for (path, held) in [("/up/a", true), ("/up/b", true), ("/up/c", false)] {
        let client = client.clone();
        let body = upload.clone();
        answers.push(tokio::spawn(async move {
            answered(start(&client, path, body).await).await.1
        }));
        let request = h2_seen(&mut seen).await;
        assert_eq!(request.path, path);
        assert!(request.added, "{path}");
        let masked = request.body.windows(6).any(|w| w == b"masked");
        assert_eq!(masked, held, "{path}");
        if !held {
            assert!(request.body == upload, "the busy body changed");
        }
    }
    for answer in answers {
        assert_eq!(answer.await.unwrap(), b"hello edited");
    }
    server.abort();
}
