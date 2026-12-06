//! Our server inbounds against the reference clients: Xray-core, sing-box,
//! the official Hysteria client and mihomo each connect through a node built
//! from anixcore inbound configs and relay TCP and SOCKS5 UDP to echo
//! targets (UDP in each protocol's own form, or XUDP where the client uses
//! it).
//!
//! [`CASES`] is the compatibility matrix and its only source: every case
//! names what the clients must speak and links the upstream example or
//! reference it follows. To add a case from an upstream example, add a
//! [`Case`] with the example's link as `source`, teach [`inbound`] and each
//! client's config generator the settings it needs, and say in
//! [`Client::supports`] which clients take it. Upstream example files are
//! only linked, never copied: their licences are not ours, and the configs
//! here are written from each client's documented options.
//!
//! The tests are `#[ignore]`d; the interop CI job runs them with
//! `--ignored` after `.github/scripts/reality-interop.sh start` has written
//! the environment, and once every client has run the protocol × transport
//! × security × client results go to `GITHUB_STEP_SUMMARY`:
//!
//! - `NC_INTEROP_BIN`: directory with `xray`, `sing-box`, `hysteria` and
//!   `mihomo` (a missing binary skips that client), and `libcronet.so` of
//!   the sing-box release, which its naive outbound loads from beside the
//!   binary (the naive case is skipped without it)
//! - `NC_SERVER_CERT`, `NC_SERVER_KEY`, `NC_SERVER_NAME`: a self-signed
//!   certificate with that name, which the clients trust, and
//!   `NC_SERVER_CERT_SHA256`, its fingerprint for mihomo to pin
//! - `NC_REALITY_PRIVATE_KEY`, `NC_REALITY_PUBLIC_KEY`, `NC_REALITY_SHORT_ID`,
//!   `NC_REALITY_SERVER_NAME`, `NC_REALITY_DEST`: REALITY settings and the
//!   camouflage target, which is the ShadowTLS handshake site as well
//! - `NC_VLESS_UUID`, `NC_TCP_ECHO`, `NC_UDP_ECHO`

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use node_runtime::{default_registry, InboundConfig, Node};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TIMEOUT: Duration = Duration::from_secs(15);
const SS_METHOD: &str = "2022-blake3-aes-128-gcm";
const SS_SERVER_KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEA==";
const SS_USER_KEY: &str = "EA8ODQwLCgkIBwYFBAMCAQ==";
const SS_AEAD_METHOD: &str = "aes-256-gcm";
const PASSWORD: &str = "interop-password";
const OBFS_PASSWORD: &str = "interop-obfs";
const SHADOW_TLS_PASSWORD: &str = "interop-shadow-tls";
const WS_PATH: &str = "/ws";
const HTTPUPGRADE_PATH: &str = "/up";
const GRPC_SERVICE: &str = "interop";
const XHTTP_PATH: &str = "/xh";

struct Env {
    bin: PathBuf,
    cert: String,
    cert_sha256: String,
    key: String,
    server_name: String,
    reality_private_key: String,
    reality_public_key: String,
    reality_short_id: String,
    reality_server_name: String,
    reality_dest: SocketAddr,
    uuid: String,
    echo: SocketAddr,
    udp_echo: SocketAddr,
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

impl Env {
    fn load() -> Self {
        Self {
            bin: PathBuf::from(var("NC_INTEROP_BIN")),
            cert: var("NC_SERVER_CERT"),
            cert_sha256: var("NC_SERVER_CERT_SHA256"),
            key: var("NC_SERVER_KEY"),
            server_name: var("NC_SERVER_NAME"),
            reality_private_key: var("NC_REALITY_PRIVATE_KEY"),
            reality_public_key: var("NC_REALITY_PUBLIC_KEY"),
            reality_short_id: var("NC_REALITY_SHORT_ID"),
            reality_server_name: var("NC_REALITY_SERVER_NAME"),
            reality_dest: var("NC_REALITY_DEST").parse().expect("NC_REALITY_DEST"),
            uuid: var("NC_VLESS_UUID"),
            echo: var("NC_TCP_ECHO").parse().expect("NC_TCP_ECHO"),
            udp_echo: var("NC_UDP_ECHO").parse().expect("NC_UDP_ECHO"),
        }
    }

    fn tls(&self, alpn: &[&str]) -> Value {
        json!({"certificate_path": self.cert, "key_path": self.key, "alpn": alpn})
    }
}

/// What a client must speak to one of our inbounds.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Proto {
    VlessReality {
        vision: bool,
    },
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    /// Shadowsocks AEAD (SIP004) with per-user passwords.
    ShadowsocksAead,
    Hysteria2 {
        obfs: bool,
    },
    Tuic,
    AnyTls,
    /// NaiveProxy: HTTP/2 `CONNECT` in TLS, TCP only.
    Naive,
    /// Snell version 4 without users, as mihomo sends no client id.
    Snell,
    /// Shadowsocks 2022 behind ShadowTLS v3: a ShadowTLS password in front
    /// of the Shadowsocks users, or with `users` a single-key Shadowsocks
    /// inbound whose users are the ShadowTLS users.
    ShadowTls {
        users: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Net {
    Tcp,
    Ws,
    HttpUpgrade,
    Grpc,
    /// XHTTP in `mode`. `alpn` is the one ALPN protocol the client offers,
    /// which picks its HTTP version: `http/1.1`, or `h3` for HTTP/3 over
    /// QUIC (our inbound then lists `h3` too); `None` is HTTP/2 under TLS.
    Xhttp {
        mode: &'static str,
        alpn: Option<&'static str>,
    },
    /// simple-obfs in `mode` (`http` or `tls`) in front of Shadowsocks.
    Obfs {
        mode: &'static str,
    },
}

struct Case {
    tag: &'static str,
    proto: Proto,
    net: Net,
    tls: bool,
    /// The sing-mux protocol the client multiplexes its streams with:
    /// `default` sets none, which makes it h2mux, and ` + padding` behind
    /// the name asks for padding.
    mux: Option<&'static str>,
    /// The upstream example or reference the case follows; a link only.
    source: &'static str,
}

macro_rules! xray_example {
    ($directory:literal) => {
        concat!(
            "https://github.com/XTLS/Xray-examples/tree/main/",
            $directory
        )
    };
}

macro_rules! sing_box_reference {
    ($page:literal) => {
        concat!("https://sing-box.sagernet.org/configuration/", $page, "/")
    };
}

const XHTTP_EXAMPLE: &str = xray_example!("VLESS-TLS-SplitHTTP-CaddyNginx");
/// "XHTTP: Beyond REALITY", which describes XHTTP over HTTP/3.
const XHTTP_REFERENCE: &str = "https://github.com/XTLS/Xray-core/discussions/4113";
const TRANSPORT_REFERENCE: &str = sing_box_reference!("shared/v2ray-transport");
const MULTIPLEX_REFERENCE: &str = sing_box_reference!("shared/multiplex");
const HYSTERIA_REFERENCE: &str = "https://v2.hysteria.network/docs/advanced/Full-Client-Config/";
const SIMPLE_OBFS: &str = "https://github.com/shadowsocks/simple-obfs";
const V2RAY_PLUGIN: &str = "https://github.com/shadowsocks/v2ray-plugin";

const CASES: &[Case] = &[
    Case {
        tag: "vless-reality-vision",
        proto: Proto::VlessReality { vision: true },
        net: Net::Tcp,
        tls: false,
        mux: None,
        source: xray_example!("VLESS-TCP-XTLS-Vision-REALITY"),
    },
    Case {
        tag: "vless-reality",
        proto: Proto::VlessReality { vision: false },
        net: Net::Tcp,
        tls: false,
        mux: None,
        source: xray_example!("VLESS-TCP-REALITY%20%28without%20being%20stolen%29"),
    },
    Case {
        tag: "vless-reality-grpc",
        proto: Proto::VlessReality { vision: false },
        net: Net::Grpc,
        tls: false,
        mux: None,
        source: xray_example!("VLESS-gRPC-REALITY"),
    },
    Case {
        tag: "vless-reality-xhttp",
        proto: Proto::VlessReality { vision: false },
        net: Net::Xhttp {
            mode: "auto",
            alpn: None,
        },
        tls: false,
        mux: None,
        source: xray_example!("VLESS-XHTTP-Reality"),
    },
    Case {
        tag: "vless-reality-xhttp-stream-up",
        proto: Proto::VlessReality { vision: false },
        net: Net::Xhttp {
            mode: "stream-up",
            alpn: None,
        },
        tls: false,
        mux: None,
        source: xray_example!("VLESS-XHTTP-Reality"),
    },
    Case {
        tag: "vless-reality-xhttp-packet-up",
        proto: Proto::VlessReality { vision: false },
        net: Net::Xhttp {
            mode: "packet-up",
            alpn: None,
        },
        tls: false,
        mux: None,
        source: xray_example!("VLESS-XHTTP-Reality"),
    },
    Case {
        tag: "vless-tls-ws",
        proto: Proto::Vless,
        net: Net::Ws,
        tls: true,
        mux: None,
        source: xray_example!("VLESS-TCP-TLS-WS"),
    },
    Case {
        tag: "vless-tls-grpc",
        proto: Proto::Vless,
        net: Net::Grpc,
        tls: true,
        mux: None,
        source: xray_example!("VLESS-GRPC"),
    },
    Case {
        tag: "vless-xhttp",
        proto: Proto::Vless,
        net: Net::Xhttp {
            mode: "auto",
            alpn: None,
        },
        tls: false,
        mux: None,
        source: XHTTP_EXAMPLE,
    },
    Case {
        tag: "vless-tls-xhttp",
        proto: Proto::Vless,
        net: Net::Xhttp {
            mode: "auto",
            alpn: None,
        },
        tls: true,
        mux: None,
        source: XHTTP_EXAMPLE,
    },
    Case {
        tag: "vless-tls-xhttp-h1",
        proto: Proto::Vless,
        net: Net::Xhttp {
            mode: "packet-up",
            alpn: Some("http/1.1"),
        },
        tls: true,
        mux: None,
        source: XHTTP_EXAMPLE,
    },
    Case {
        tag: "vless-tls-xhttp-stream-up",
        proto: Proto::Vless,
        net: Net::Xhttp {
            mode: "stream-up",
            alpn: None,
        },
        tls: true,
        mux: None,
        source: XHTTP_EXAMPLE,
    },
    Case {
        tag: "vless-tls-xhttp-stream-one",
        proto: Proto::Vless,
        net: Net::Xhttp {
            mode: "stream-one",
            alpn: None,
        },
        tls: true,
        mux: None,
        source: XHTTP_EXAMPLE,
    },
    Case {
        tag: "vless-tls-xhttp-h3",
        proto: Proto::Vless,
        net: Net::Xhttp {
            mode: "auto",
            alpn: Some("h3"),
        },
        tls: true,
        mux: None,
        source: XHTTP_REFERENCE,
    },
    Case {
        tag: "vless-tls-xhttp-h3-stream-up",
        proto: Proto::Vless,
        net: Net::Xhttp {
            mode: "stream-up",
            alpn: Some("h3"),
        },
        tls: true,
        mux: None,
        source: XHTTP_REFERENCE,
    },
    Case {
        tag: "vless-tls-xhttp-h3-stream-one",
        proto: Proto::Vless,
        net: Net::Xhttp {
            mode: "stream-one",
            alpn: Some("h3"),
        },
        tls: true,
        mux: None,
        source: XHTTP_REFERENCE,
    },
    Case {
        tag: "vmess-tcp",
        proto: Proto::Vmess,
        net: Net::Tcp,
        tls: false,
        mux: None,
        source: xray_example!("VMess-TCP"),
    },
    Case {
        tag: "vmess-ws",
        proto: Proto::Vmess,
        net: Net::Ws,
        tls: false,
        mux: None,
        source: xray_example!("VMess-Websocket"),
    },
    Case {
        tag: "vmess-tls-grpc",
        proto: Proto::Vmess,
        net: Net::Grpc,
        tls: true,
        mux: None,
        source: TRANSPORT_REFERENCE,
    },
    Case {
        tag: "vmess-tls-xhttp",
        proto: Proto::Vmess,
        net: Net::Xhttp {
            mode: "auto",
            alpn: None,
        },
        tls: true,
        mux: None,
        source: XHTTP_EXAMPLE,
    },
    Case {
        tag: "trojan-tls-xhttp",
        proto: Proto::Trojan,
        net: Net::Xhttp {
            mode: "stream-up",
            alpn: None,
        },
        tls: true,
        mux: None,
        source: XHTTP_EXAMPLE,
    },
    Case {
        tag: "trojan-tls",
        proto: Proto::Trojan,
        net: Net::Tcp,
        tls: true,
        mux: None,
        source: xray_example!("Trojan-TCP-TLS%20%28minimal%29"),
    },
    Case {
        tag: "trojan-tls-ws",
        proto: Proto::Trojan,
        net: Net::Ws,
        tls: true,
        mux: None,
        source: sing_box_reference!("outbound/trojan"),
    },
    Case {
        tag: "trojan-tls-grpc",
        proto: Proto::Trojan,
        net: Net::Grpc,
        tls: true,
        mux: None,
        source: sing_box_reference!("outbound/trojan"),
    },
    Case {
        tag: "ss2022-multi-user",
        proto: Proto::Shadowsocks,
        net: Net::Tcp,
        tls: false,
        mux: None,
        source: xray_example!("Shadowsocks-2022"),
    },
    Case {
        tag: "vless-httpupgrade",
        proto: Proto::Vless,
        net: Net::HttpUpgrade,
        tls: false,
        mux: None,
        source: TRANSPORT_REFERENCE,
    },
    Case {
        tag: "trojan-tls-httpupgrade",
        proto: Proto::Trojan,
        net: Net::HttpUpgrade,
        tls: true,
        mux: None,
        source: TRANSPORT_REFERENCE,
    },
    Case {
        tag: "ss-aead-multi-user",
        proto: Proto::ShadowsocksAead,
        net: Net::Tcp,
        tls: false,
        mux: None,
        source: xray_example!("Shadowsocks-AEAD"),
    },
    Case {
        tag: "vless-reality-smux",
        proto: Proto::VlessReality { vision: false },
        net: Net::Tcp,
        tls: false,
        mux: Some("smux"),
        source: MULTIPLEX_REFERENCE,
    },
    Case {
        tag: "vless-reality-yamux",
        proto: Proto::VlessReality { vision: false },
        net: Net::Tcp,
        tls: false,
        mux: Some("yamux"),
        source: MULTIPLEX_REFERENCE,
    },
    Case {
        tag: "trojan-tls-smux",
        proto: Proto::Trojan,
        net: Net::Tcp,
        tls: true,
        mux: Some("smux"),
        source: MULTIPLEX_REFERENCE,
    },
    Case {
        tag: "trojan-tls-yamux",
        proto: Proto::Trojan,
        net: Net::Tcp,
        tls: true,
        mux: Some("yamux"),
        source: MULTIPLEX_REFERENCE,
    },
    Case {
        tag: "ss2022-smux",
        proto: Proto::Shadowsocks,
        net: Net::Tcp,
        tls: false,
        mux: Some("smux"),
        source: MULTIPLEX_REFERENCE,
    },
    Case {
        tag: "ss2022-yamux",
        proto: Proto::Shadowsocks,
        net: Net::Tcp,
        tls: false,
        mux: Some("yamux"),
        source: MULTIPLEX_REFERENCE,
    },
    Case {
        tag: "vless-reality-h2mux",
        proto: Proto::VlessReality { vision: false },
        net: Net::Tcp,
        tls: false,
        mux: Some("h2mux"),
        source: MULTIPLEX_REFERENCE,
    },
    Case {
        tag: "trojan-tls-h2mux",
        proto: Proto::Trojan,
        net: Net::Tcp,
        tls: true,
        mux: Some("h2mux"),
        source: MULTIPLEX_REFERENCE,
    },
    Case {
        tag: "ss2022-h2mux",
        proto: Proto::Shadowsocks,
        net: Net::Tcp,
        tls: false,
        mux: Some("h2mux"),
        source: MULTIPLEX_REFERENCE,
    },
    Case {
        tag: "trojan-tls-mux-default",
        proto: Proto::Trojan,
        net: Net::Tcp,
        tls: true,
        mux: Some("default"),
        source: MULTIPLEX_REFERENCE,
    },
    Case {
        tag: "vless-reality-h2mux-padding",
        proto: Proto::VlessReality { vision: false },
        net: Net::Tcp,
        tls: false,
        mux: Some("h2mux + padding"),
        source: MULTIPLEX_REFERENCE,
    },
    Case {
        tag: "ss2022-smux-padding",
        proto: Proto::Shadowsocks,
        net: Net::Tcp,
        tls: false,
        mux: Some("smux + padding"),
        source: MULTIPLEX_REFERENCE,
    },
    Case {
        tag: "ss-aead-obfs-http",
        proto: Proto::ShadowsocksAead,
        net: Net::Obfs { mode: "http" },
        tls: false,
        mux: None,
        source: SIMPLE_OBFS,
    },
    Case {
        tag: "ss2022-obfs-tls",
        proto: Proto::Shadowsocks,
        net: Net::Obfs { mode: "tls" },
        tls: false,
        mux: None,
        source: SIMPLE_OBFS,
    },
    Case {
        tag: "ss-aead-v2ray-plugin",
        proto: Proto::ShadowsocksAead,
        net: Net::Ws,
        tls: false,
        mux: None,
        source: V2RAY_PLUGIN,
    },
    Case {
        tag: "ss2022-v2ray-plugin-tls",
        proto: Proto::Shadowsocks,
        net: Net::Ws,
        tls: true,
        mux: None,
        source: V2RAY_PLUGIN,
    },
    Case {
        tag: "anytls",
        proto: Proto::AnyTls,
        net: Net::Tcp,
        tls: true,
        mux: None,
        source: sing_box_reference!("outbound/anytls"),
    },
    Case {
        tag: "naive",
        proto: Proto::Naive,
        net: Net::Tcp,
        tls: true,
        mux: None,
        source: sing_box_reference!("outbound/naive"),
    },
    Case {
        tag: "hysteria2",
        proto: Proto::Hysteria2 { obfs: false },
        net: Net::Tcp,
        tls: true,
        mux: None,
        source: HYSTERIA_REFERENCE,
    },
    Case {
        tag: "hysteria2-salamander",
        proto: Proto::Hysteria2 { obfs: true },
        net: Net::Tcp,
        tls: true,
        mux: None,
        source: HYSTERIA_REFERENCE,
    },
    Case {
        tag: "tuic",
        proto: Proto::Tuic,
        net: Net::Tcp,
        tls: true,
        mux: None,
        source: sing_box_reference!("outbound/tuic"),
    },
    Case {
        tag: "snell-v4",
        proto: Proto::Snell,
        net: Net::Tcp,
        tls: false,
        mux: None,
        source: "https://wiki.metacubex.one/config/proxies/snell/",
    },
    Case {
        tag: "ss2022-shadowtls",
        proto: Proto::ShadowTls { users: false },
        net: Net::Tcp,
        tls: false,
        mux: None,
        source: "https://wiki.metacubex.one/config/proxies/ss/",
    },
    Case {
        tag: "ss2022-shadowtls-smux",
        proto: Proto::ShadowTls { users: true },
        net: Net::Tcp,
        tls: false,
        mux: Some("smux"),
        source: sing_box_reference!("outbound/shadowtls"),
    },
];

impl Case {
    /// Whether sing-box and mihomo reach the Shadowsocks inbound through a
    /// SIP003 plugin: simple-obfs, or v2ray-plugin for `ws`. Xray has no
    /// plugins and runs Shadowsocks on its own `ws` transport, which is
    /// what v2ray-plugin sends without its multiplexing.
    fn plugin(&self) -> bool {
        matches!(self.proto, Proto::Shadowsocks | Proto::ShadowsocksAead) && self.net != Net::Tcp
    }

    fn protocol(&self) -> &'static str {
        match self.proto {
            Proto::VlessReality { .. } | Proto::Vless => "vless",
            Proto::Vmess => "vmess",
            Proto::Trojan => "trojan",
            Proto::Shadowsocks | Proto::ShadowTls { .. } => "shadowsocks-2022",
            Proto::ShadowsocksAead => "shadowsocks",
            Proto::Hysteria2 { .. } => "hysteria2",
            Proto::Tuic => "tuic",
            Proto::AnyTls => "anytls",
            Proto::Naive => "naive",
            Proto::Snell => "snell",
        }
    }

    fn transport(&self) -> String {
        let net = match (self.proto, self.net) {
            (Proto::Hysteria2 { .. } | Proto::Tuic, _) => "quic".to_owned(),
            (Proto::Naive, _) => "h2".to_owned(),
            (_, Net::Tcp) => "tcp".to_owned(),
            (_, Net::Ws) => "ws".to_owned(),
            (_, Net::HttpUpgrade) => "httpupgrade".to_owned(),
            (_, Net::Grpc) => "grpc".to_owned(),
            (_, Net::Xhttp { mode, alpn: None }) => format!("xhttp {mode}"),
            (
                _,
                Net::Xhttp {
                    mode,
                    alpn: Some(alpn),
                },
            ) => format!("xhttp {mode}, {alpn}"),
            (_, Net::Obfs { mode }) => format!("simple-obfs {mode}"),
        };
        match self.mux {
            Some("default") => format!("{net} + mux, protocol unset"),
            Some(mux) => format!("{net} + {mux}"),
            None => net,
        }
    }

    fn security(&self) -> &'static str {
        match self.proto {
            Proto::VlessReality { vision: true } => "reality + vision",
            Proto::VlessReality { vision: false } => "reality",
            Proto::Hysteria2 { obfs: true } => "tls + salamander",
            Proto::ShadowTls { .. } => "shadow-tls v3",
            _ if self.tls => "tls",
            _ => "none",
        }
    }

    /// What a Shadowsocks 2022 client has for a password: the server key
    /// and alice's, or the server key alone for a single-key inbound.
    fn ss_password(&self) -> String {
        match self.proto {
            Proto::ShadowTls { users: true } => SS_SERVER_KEY.to_owned(),
            _ => format!("{SS_SERVER_KEY}:{SS_USER_KEY}"),
        }
    }

    /// Whether the inbound relays UDP; NaiveProxy carries TCP only.
    fn udp(&self) -> bool {
        self.proto != Proto::Naive
    }

    /// A file beside the client binaries that `client` needs for the case:
    /// sing-box's naive outbound loads Chromium's network stack from it.
    fn library(&self, client: Client) -> Option<&'static str> {
        (client == Client::SingBox && self.proto == Proto::Naive).then_some("libcronet.so")
    }
}

/// The anixcore inbound config for `case`, on a free loopback port.
fn inbound(env: &Env, case: &Case) -> Value {
    let mut inbound = json!({"tag": case.tag, "listen": "127.0.0.1", "listen_port": 0});
    let object = inbound.as_object_mut().unwrap();
    let user = |extra: Value| {
        let mut user = json!({"name": "alice"});
        user.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        json!([user])
    };
    match case.proto {
        Proto::VlessReality { vision } => {
            object.insert("type".into(), "vless".into());
            let flow = if vision { "xtls-rprx-vision" } else { "" };
            object.insert(
                "users".into(),
                user(json!({"uuid": env.uuid, "flow": flow})),
            );
            object.insert(
                "reality".into(),
                json!({
                    "private_key": env.reality_private_key,
                    "short_ids": [env.reality_short_id],
                    "server_names": [env.reality_server_name],
                    "handshake": {
                        "server": env.reality_dest.ip().to_string(),
                        "server_port": env.reality_dest.port(),
                    },
                }),
            );
        }
        Proto::Vless => {
            object.insert("type".into(), "vless".into());
            object.insert("users".into(), user(json!({"uuid": env.uuid})));
        }
        Proto::Vmess => {
            object.insert("type".into(), "vmess".into());
            object.insert("users".into(), user(json!({"uuid": env.uuid})));
        }
        Proto::Trojan => {
            object.insert("type".into(), "trojan".into());
            object.insert("users".into(), user(json!({"password": PASSWORD})));
        }
        Proto::Shadowsocks => {
            object.insert("type".into(), "shadowsocks".into());
            object.insert("method".into(), SS_METHOD.into());
            object.insert("password".into(), SS_SERVER_KEY.into());
            object.insert("users".into(), user(json!({"password": SS_USER_KEY})));
        }
        Proto::ShadowsocksAead => {
            object.insert("type".into(), "shadowsocks".into());
            object.insert("method".into(), SS_AEAD_METHOD.into());
            object.insert("users".into(), user(json!({"password": PASSWORD})));
        }
        Proto::AnyTls => {
            object.insert("type".into(), "anytls".into());
            object.insert("users".into(), user(json!({"password": PASSWORD})));
        }
        Proto::Naive => {
            object.insert("type".into(), "naive".into());
            object.insert("users".into(), user(json!({"password": PASSWORD})));
        }
        Proto::Hysteria2 { obfs } => {
            object.insert("type".into(), "hysteria2".into());
            object.insert("users".into(), user(json!({"password": PASSWORD})));
            if obfs {
                object.insert(
                    "obfs".into(),
                    json!({"type": "salamander", "password": OBFS_PASSWORD}),
                );
            }
        }
        Proto::Tuic => {
            object.insert("type".into(), "tuic".into());
            object.insert(
                "users".into(),
                user(json!({"uuid": env.uuid, "password": PASSWORD})),
            );
            object.insert("congestion_control".into(), "bbr".into());
        }
        Proto::Snell => {
            object.insert("type".into(), "snell".into());
            object.insert("psk".into(), PASSWORD.into());
            object.insert("version".into(), 4.into());
        }
        Proto::ShadowTls { users } => {
            object.insert("type".into(), "shadowsocks".into());
            object.insert("method".into(), SS_METHOD.into());
            object.insert("password".into(), SS_SERVER_KEY.into());
            // The camouflage target answers in TLS 1.3, so strict mode
            // serves too.
            let mut shadow_tls = json!({
                "strict_mode": users,
                "handshake": {
                    "server": env.reality_dest.ip().to_string(),
                    "server_port": env.reality_dest.port(),
                },
            });
            if users {
                shadow_tls["users"] = user(json!({"password": SHADOW_TLS_PASSWORD}));
            } else {
                object.insert("users".into(), user(json!({"password": SS_USER_KEY})));
                shadow_tls["password"] = SHADOW_TLS_PASSWORD.into();
            }
            object.insert("shadow_tls".into(), shadow_tls);
        }
    }
    match case.net {
        Net::Tcp => {}
        Net::Ws => {
            object.insert("transport".into(), json!({"type": "ws", "path": WS_PATH}));
        }
        Net::HttpUpgrade => {
            object.insert(
                "transport".into(),
                json!({"type": "httpupgrade", "path": HTTPUPGRADE_PATH}),
            );
        }
        Net::Grpc => {
            object.insert(
                "transport".into(),
                json!({"type": "grpc", "service_name": GRPC_SERVICE}),
            );
        }
        Net::Xhttp { .. } => {
            object.insert(
                "transport".into(),
                json!({"type": "xhttp", "path": XHTTP_PATH}),
            );
        }
        Net::Obfs { mode } => {
            object.insert(
                "obfs".into(),
                json!({"type": mode, "host": env.server_name}),
            );
        }
    }
    if case.tls {
        let alpn: &[&str] = match (case.proto, case.net) {
            (Proto::Hysteria2 { .. } | Proto::Tuic, _) => &["h3"],
            // `h3` adds the QUIC side on the UDP port of the same number.
            (
                _,
                Net::Xhttp {
                    alpn: Some("h3"), ..
                },
            ) => &["h3"],
            _ => &[],
        };
        object.insert("tls".into(), env.tls(alpn));
    }
    inbound
}

/// A client's sing-mux options for [`Case::mux`]: `multiplex` of a sing-box
/// outbound and `smux` of a mihomo proxy take the same.
fn multiplex(mux: &str) -> Value {
    let (protocol, padding) = match mux.strip_suffix(" + padding") {
        Some(protocol) => (protocol, true),
        None => (mux, false),
    };
    let mut options = json!({"enabled": true});
    if protocol != "default" {
        options["protocol"] = protocol.into();
    }
    if padding {
        options["padding"] = true.into();
    }
    options
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Client {
    Xray,
    SingBox,
    Hysteria,
    Mihomo,
}

const CLIENTS: [Client; 4] = [
    Client::Xray,
    Client::SingBox,
    Client::Hysteria,
    Client::Mihomo,
];

impl Client {
    fn binary(self) -> &'static str {
        match self {
            Client::Xray => "xray",
            Client::SingBox => "sing-box",
            Client::Hysteria => "hysteria",
            Client::Mihomo => "mihomo",
        }
    }

    fn config_extension(self) -> &'static str {
        match self {
            Client::Xray | Client::SingBox => "json",
            // mihomo reads YAML, which the JSON written for it is.
            Client::Hysteria | Client::Mihomo => "yaml",
        }
    }

    fn supports(self, case: &Case) -> bool {
        match self {
            // Xray has no sing-mux, no ShadowTLS and no simple-obfs.
            Client::Xray => {
                case.mux.is_none()
                    && !matches!(case.net, Net::Obfs { .. })
                    && !matches!(
                        case.proto,
                        Proto::Hysteria2 { .. }
                            | Proto::Tuic
                            | Proto::AnyTls
                            | Proto::Naive
                            | Proto::Snell
                            | Proto::ShadowTls { .. }
                    )
            }
            // sing-box has no XHTTP and no Snell, and its ShadowTLS outbound
            // dials TCP only: UDP gets through it as a stream of a
            // multiplexed connection.
            Client::SingBox => {
                !matches!(case.net, Net::Xhttp { .. })
                    && case.proto != Proto::Snell
                    && (case.mux.is_some() || !matches!(case.proto, Proto::ShadowTls { .. }))
            }
            Client::Hysteria => matches!(case.proto, Proto::Hysteria2 { .. }),
            // mihomo's XHTTP and HTTPUpgrade are left to Xray and sing-box,
            // and it has no naive outbound.
            Client::Mihomo => {
                !matches!(case.net, Net::Xhttp { .. } | Net::HttpUpgrade)
                    && case.proto != Proto::Naive
            }
        }
    }

    /// Config file contents and the arguments that run it.
    fn config(
        self,
        env: &Env,
        case: &Case,
        server: SocketAddr,
        socks: u16,
        ready: u16,
    ) -> (String, Vec<&'static str>) {
        match self {
            Client::Xray => (
                xray_config(env, case, server, socks).to_string(),
                vec!["run", "-c"],
            ),
            Client::SingBox => (
                sing_box_config(env, case, server, socks).to_string(),
                vec!["run", "-c"],
            ),
            Client::Hysteria => (
                hysteria_config(env, case, server, socks),
                vec!["client", "-c"],
            ),
            Client::Mihomo => (
                serde_json::to_string_pretty(&mihomo_config(env, case, server, socks, ready))
                    .unwrap(),
                vec!["-f"],
            ),
        }
    }
}

fn xray_config(env: &Env, case: &Case, server: SocketAddr, socks: u16) -> Value {
    let address = server.ip().to_string();
    let port = server.port();
    let (protocol, settings) = match case.proto {
        Proto::VlessReality { vision } => (
            "vless",
            json!({"vnext": [{"address": address, "port": port, "users": [{
                "id": env.uuid, "encryption": "none",
                "flow": if vision { "xtls-rprx-vision" } else { "" },
            }]}]}),
        ),
        Proto::Vless => (
            "vless",
            json!({"vnext": [{"address": address, "port": port,
                "users": [{"id": env.uuid, "encryption": "none"}]}]}),
        ),
        Proto::Vmess => (
            "vmess",
            json!({"vnext": [{"address": address, "port": port,
                "users": [{"id": env.uuid, "security": "aes-128-gcm"}]}]}),
        ),
        Proto::Trojan => (
            "trojan",
            json!({"servers": [{"address": address, "port": port, "password": PASSWORD}]}),
        ),
        Proto::Shadowsocks => (
            "shadowsocks",
            json!({"servers": [{"address": address, "port": port, "method": SS_METHOD,
                "password": format!("{SS_SERVER_KEY}:{SS_USER_KEY}")}]}),
        ),
        Proto::ShadowsocksAead => (
            "shadowsocks",
            json!({"servers": [{"address": address, "port": port, "method": SS_AEAD_METHOD,
                "password": PASSWORD}]}),
        ),
        Proto::Hysteria2 { .. }
        | Proto::Tuic
        | Proto::AnyTls
        | Proto::Naive
        | Proto::Snell
        | Proto::ShadowTls { .. } => {
            unreachable!("not an Xray client case")
        }
    };
    let mut stream = json!({"network": match case.net {
        Net::Tcp => "tcp",
        Net::Ws => "ws",
        Net::HttpUpgrade => "httpupgrade",
        Net::Grpc => "grpc",
        Net::Xhttp { .. } => "xhttp",
        Net::Obfs { .. } => unreachable!("not an Xray client case"),
    }});
    let stream_object = stream.as_object_mut().unwrap();
    match case.net {
        Net::Tcp => {}
        // `?ed=` sends the first bytes in the upgrade request (early data).
        Net::Ws => {
            stream_object.insert(
                "wsSettings".into(),
                json!({"path": format!("{WS_PATH}?ed=2048"), "host": env.server_name}),
            );
        }
        Net::HttpUpgrade => {
            stream_object.insert(
                "httpupgradeSettings".into(),
                json!({"path": format!("{HTTPUPGRADE_PATH}?ed=2048"), "host": env.server_name}),
            );
        }
        Net::Grpc => {
            stream_object.insert("grpcSettings".into(), json!({"serviceName": GRPC_SERVICE}));
        }
        Net::Xhttp { mode, .. } => {
            stream_object.insert(
                "xhttpSettings".into(),
                json!({"path": XHTTP_PATH, "mode": mode}),
            );
        }
        Net::Obfs { .. } => unreachable!("not an Xray client case"),
    }
    if let Proto::VlessReality { .. } = case.proto {
        stream_object.insert("security".into(), "reality".into());
        stream_object.insert(
            "realitySettings".into(),
            json!({
                "serverName": env.reality_server_name,
                "fingerprint": "chrome",
                "publicKey": env.reality_public_key,
                "shortId": env.reality_short_id,
            }),
        );
    } else if case.tls {
        stream_object.insert("security".into(), "tls".into());
        let mut tls = json!({
            "serverName": env.server_name,
            "certificates": [{"usage": "verify", "certificateFile": env.cert}],
        });
        // Xray's XHTTP runs HTTP/1.1 when ALPN is exactly `http/1.1`, and
        // HTTP/3 over QUIC when it is exactly `h3`.
        if let Net::Xhttp {
            alpn: Some(alpn), ..
        } = case.net
        {
            tls["alpn"] = json!([alpn]);
        }
        stream_object.insert("tlsSettings".into(), tls);
    }
    json!({
        "log": {"loglevel": "debug"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": true, "ip": "127.0.0.1"}}],
        "outbounds": [{"protocol": protocol, "settings": settings, "streamSettings": stream}],
    })
}

fn sing_box_config(env: &Env, case: &Case, server: SocketAddr, socks: u16) -> Value {
    let mut outbound = json!({
        "tag": "proxy",
        "server": server.ip().to_string(),
        "server_port": server.port(),
    });
    let object = outbound.as_object_mut().unwrap();
    let tls = |alpn: &[&str]| {
        let mut tls = json!({
            "enabled": true,
            "server_name": env.server_name,
            "certificate_path": env.cert,
        });
        if !alpn.is_empty() {
            tls["alpn"] = json!(alpn);
        }
        tls
    };
    match case.proto {
        Proto::VlessReality { vision } => {
            object.insert("type".into(), "vless".into());
            object.insert("uuid".into(), env.uuid.clone().into());
            object.insert(
                "flow".into(),
                Value::from(if vision { "xtls-rprx-vision" } else { "" }),
            );
            object.insert(
                "tls".into(),
                json!({
                    "enabled": true,
                    "server_name": env.reality_server_name,
                    "utls": {"enabled": true, "fingerprint": "chrome"},
                    "reality": {"enabled": true, "public_key": env.reality_public_key,
                        "short_id": env.reality_short_id},
                }),
            );
        }
        Proto::Vless => {
            object.insert("type".into(), "vless".into());
            object.insert("uuid".into(), env.uuid.clone().into());
        }
        Proto::Vmess => {
            object.insert("type".into(), "vmess".into());
            object.insert("uuid".into(), env.uuid.clone().into());
            object.insert("security".into(), "aes-128-gcm".into());
            object.insert("alter_id".into(), 0.into());
        }
        Proto::Trojan => {
            object.insert("type".into(), "trojan".into());
            object.insert("password".into(), PASSWORD.into());
        }
        Proto::Shadowsocks | Proto::ShadowTls { .. } => {
            object.insert("type".into(), "shadowsocks".into());
            object.insert("method".into(), SS_METHOD.into());
            object.insert("password".into(), case.ss_password().into());
        }
        Proto::ShadowsocksAead => {
            object.insert("type".into(), "shadowsocks".into());
            object.insert("method".into(), SS_AEAD_METHOD.into());
            object.insert("password".into(), PASSWORD.into());
        }
        Proto::AnyTls => {
            object.insert("type".into(), "anytls".into());
            object.insert("password".into(), PASSWORD.into());
        }
        // The user's name is the login name.
        Proto::Naive => {
            object.insert("type".into(), "naive".into());
            object.insert("username".into(), "alice".into());
            object.insert("password".into(), PASSWORD.into());
        }
        Proto::Hysteria2 { obfs } => {
            object.insert("type".into(), "hysteria2".into());
            object.insert("password".into(), PASSWORD.into());
            if obfs {
                object.insert(
                    "obfs".into(),
                    json!({"type": "salamander", "password": OBFS_PASSWORD}),
                );
            }
        }
        Proto::Tuic => {
            object.insert("type".into(), "tuic".into());
            object.insert("uuid".into(), env.uuid.clone().into());
            object.insert("password".into(), PASSWORD.into());
            object.insert("congestion_control".into(), "bbr".into());
        }
        Proto::Snell => unreachable!("not a sing-box client case"),
    }
    let mut outbounds = Vec::new();
    if let Proto::ShadowTls { .. } = case.proto {
        // The Shadowsocks outbound dials through a ShadowTLS outbound. Its
        // TLS handshake is with the camouflage target, whose certificate
        // names nothing a client could verify; what the client checks of
        // our server is the ShadowTLS tag on the handshake.
        object.insert("detour".into(), "shadow-tls".into());
        outbounds.push(json!({
            "type": "shadowtls",
            "tag": "shadow-tls",
            "server": server.ip().to_string(),
            "server_port": server.port(),
            "version": 3,
            "password": SHADOW_TLS_PASSWORD,
            "tls": {
                "enabled": true,
                "server_name": env.reality_server_name,
                "insecure": true,
                "utls": {"enabled": true, "fingerprint": "chrome"},
            },
        }));
    }
    match case.net {
        Net::Tcp => {}
        // sing-box runs the plugins itself. Its v2ray-plugin multiplexes
        // unless told not to, and takes the certificate to trust as `cert`.
        Net::Ws if case.plugin() => {
            let mut opts = format!(
                "mode=websocket;host={};path={WS_PATH};mux=0",
                env.server_name
            );
            if case.tls {
                write!(opts, ";tls;cert={}", env.cert).unwrap();
            }
            object.insert("plugin".into(), "v2ray-plugin".into());
            object.insert("plugin_opts".into(), opts.into());
        }
        Net::Obfs { mode } => {
            object.insert("plugin".into(), "obfs-local".into());
            object.insert(
                "plugin_opts".into(),
                format!("obfs={mode};obfs-host={}", env.server_name).into(),
            );
        }
        Net::Ws => {
            object.insert(
                "transport".into(),
                json!({"type": "ws", "path": WS_PATH, "max_early_data": 2048,
                    "early_data_header_name": "Sec-WebSocket-Protocol",
                    "headers": {"Host": env.server_name}}),
            );
        }
        Net::HttpUpgrade => {
            object.insert(
                "transport".into(),
                json!({"type": "httpupgrade", "path": HTTPUPGRADE_PATH, "host": env.server_name}),
            );
        }
        Net::Grpc => {
            object.insert(
                "transport".into(),
                json!({"type": "grpc", "service_name": GRPC_SERVICE}),
            );
        }
        Net::Xhttp { .. } => unreachable!("not a sing-box client case"),
    }
    if case.tls && !case.plugin() {
        let alpn: &[&str] = match (case.proto, case.net) {
            (Proto::Hysteria2 { .. } | Proto::Tuic, _) => &["h3"],
            (_, Net::Grpc) => &["h2"],
            _ => &[],
        };
        object.insert("tls".into(), tls(alpn));
    }
    if let Some(mux) = case.mux {
        object.insert("multiplex".into(), multiplex(mux));
    }
    // The first outbound takes everything from the SOCKS5 port.
    outbounds.insert(0, outbound);
    json!({
        "log": {"level": "debug"},
        "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": socks}],
        "outbounds": outbounds,
    })
}

fn hysteria_config(env: &Env, case: &Case, server: SocketAddr, socks: u16) -> String {
    let mut config = format!(
        "server: {server}\nauth: {PASSWORD}\ntls:\n  sni: {}\n  ca: {}\nsocks5:\n  listen: 127.0.0.1:{socks}\n",
        env.server_name, env.cert
    );
    if let Proto::Hysteria2 { obfs: true } = case.proto {
        write!(
            config,
            "obfs:\n  type: salamander\n  salamander:\n    password: {OBFS_PASSWORD}\n"
        )
        .unwrap();
    }
    config
}

/// mihomo: one proxy that takes everything from the SOCKS5 port. The server
/// certificate is pinned by its fingerprint.
fn mihomo_config(env: &Env, case: &Case, server: SocketAddr, socks: u16, ready: u16) -> Value {
    let mut proxy = json!({
        "name": "proxy",
        "server": server.ip().to_string(),
        "port": server.port(),
        "udp": true,
    });
    let object = proxy.as_object_mut().unwrap();
    // VLESS and VMess name the server with `servername`, the others `sni`.
    let mut name_key = "sni";
    match case.proto {
        Proto::VlessReality { .. } | Proto::Vless => {
            name_key = "servername";
            object.insert("type".into(), "vless".into());
            object.insert("uuid".into(), env.uuid.clone().into());
            object.insert("packet-encoding".into(), "xudp".into());
        }
        Proto::Vmess => {
            name_key = "servername";
            object.insert("type".into(), "vmess".into());
            object.insert("uuid".into(), env.uuid.clone().into());
            object.insert("alterId".into(), 0.into());
            object.insert("cipher".into(), "aes-128-gcm".into());
        }
        Proto::Trojan => {
            object.insert("type".into(), "trojan".into());
            object.insert("password".into(), PASSWORD.into());
        }
        Proto::Shadowsocks | Proto::ShadowTls { .. } => {
            object.insert("type".into(), "ss".into());
            object.insert("cipher".into(), SS_METHOD.into());
            object.insert("password".into(), case.ss_password().into());
            if let Proto::ShadowTls { .. } = case.proto {
                // The plugin's TLS handshake is with the camouflage target,
                // whose certificate is not ours to pin.
                object.insert("plugin".into(), "shadow-tls".into());
                object.insert("client-fingerprint".into(), "chrome".into());
                object.insert(
                    "plugin-opts".into(),
                    json!({
                        "host": env.reality_server_name,
                        "password": SHADOW_TLS_PASSWORD,
                        "version": 3,
                        "skip-cert-verify": true,
                    }),
                );
            }
        }
        Proto::ShadowsocksAead => {
            object.insert("type".into(), "ss".into());
            object.insert("cipher".into(), SS_AEAD_METHOD.into());
            object.insert("password".into(), PASSWORD.into());
        }
        Proto::AnyTls => {
            object.insert("type".into(), "anytls".into());
            object.insert("password".into(), PASSWORD.into());
        }
        Proto::Hysteria2 { obfs } => {
            object.insert("type".into(), "hysteria2".into());
            object.insert("password".into(), PASSWORD.into());
            object.insert("alpn".into(), json!(["h3"]));
            if obfs {
                object.insert("obfs".into(), "salamander".into());
                object.insert("obfs-password".into(), OBFS_PASSWORD.into());
            }
        }
        Proto::Tuic => {
            object.insert("type".into(), "tuic".into());
            object.insert("uuid".into(), env.uuid.clone().into());
            object.insert("password".into(), PASSWORD.into());
            object.insert("alpn".into(), json!(["h3"]));
            object.insert("congestion-controller".into(), "bbr".into());
            object.insert("udp-relay-mode".into(), "native".into());
        }
        Proto::Snell => {
            object.insert("type".into(), "snell".into());
            object.insert("psk".into(), PASSWORD.into());
            object.insert("version".into(), 4.into());
        }
        Proto::Naive => unreachable!("not a mihomo client case"),
    }
    match case.net {
        Net::Tcp => {}
        // mihomo's v2ray-plugin multiplexes unless `mux` is false, and pins
        // the certificate in the plugin options.
        Net::Ws if case.plugin() => {
            let mut opts = json!({"mode": "websocket", "host": env.server_name,
                "path": WS_PATH, "mux": false});
            if case.tls {
                opts["tls"] = true.into();
                opts["fingerprint"] = env.cert_sha256.clone().into();
            }
            object.insert("plugin".into(), "v2ray-plugin".into());
            object.insert("plugin-opts".into(), opts);
        }
        Net::Obfs { mode } => {
            object.insert("plugin".into(), "obfs".into());
            object.insert(
                "plugin-opts".into(),
                json!({"mode": mode, "host": env.server_name}),
            );
        }
        Net::Ws => {
            object.insert("network".into(), "ws".into());
            object.insert(
                "ws-opts".into(),
                json!({"path": WS_PATH, "headers": {"Host": env.server_name},
                    "max-early-data": 2048,
                    "early-data-header-name": "Sec-WebSocket-Protocol"}),
            );
        }
        Net::Grpc => {
            object.insert("network".into(), "grpc".into());
            object.insert(
                "grpc-opts".into(),
                json!({"grpc-service-name": GRPC_SERVICE}),
            );
        }
        Net::HttpUpgrade | Net::Xhttp { .. } => unreachable!("not a mihomo client case"),
    }
    if let Proto::VlessReality { vision } = case.proto {
        if vision {
            object.insert("flow".into(), "xtls-rprx-vision".into());
        }
        object.insert("tls".into(), true.into());
        object.insert(name_key.into(), env.reality_server_name.clone().into());
        object.insert("client-fingerprint".into(), "chrome".into());
        object.insert(
            "reality-opts".into(),
            json!({"public-key": env.reality_public_key, "short-id": env.reality_short_id}),
        );
    } else if case.tls && !case.plugin() {
        object.insert("tls".into(), true.into());
        object.insert(name_key.into(), env.server_name.clone().into());
        object.insert("fingerprint".into(), env.cert_sha256.clone().into());
    }
    if let Some(mux) = case.mux {
        object.insert("smux".into(), multiplex(mux));
    }
    json!({
        "socks-port": socks,
        "allow-lan": false,
        "mode": "rule",
        "log-level": "debug",
        "ipv6": false,
        "proxies": [proxy],
        // The readiness probe's port goes direct, so the probe never reaches
        // the inbound under test (see `wait_for_relay`).
        "rules": [format!("DST-PORT,{ready},DIRECT"), "MATCH,proxy".to_owned()],
    })
}

/// A client process, killed when dropped.
struct Running {
    child: Child,
    log: PathBuf,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Running {
    fn log_tail(&self) -> String {
        let log = std::fs::read_to_string(&self.log).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }
}

/// A port free on `127.0.0.1` for both TCP and UDP: the SOCKS listener a client
/// binds there (some clients also serve SOCKS UDP on the same port).
///
/// The port is handed out before the code under test binds it, so nothing may
/// be able to take it in between. Asking the OS for port 0 and dropping the
/// socket does not give that: the OS hands out ports from its dynamic range,
/// and the other tests in this binary run concurrently and draw from the same
/// range with every outbound connection and `port: 0` bind, so one of them
/// can land on the port just released (Windows: `os error 10048`). So
/// candidates come from 20000..=32767, below every platform's default dynamic
/// range (Linux 32768-60999, Windows and macOS 49152-65535), where no
/// ephemeral bind or connect lands with default settings. On Linux the first
/// call reads `/proc/sys/net/ipv4/ip_local_port_range` and panics if a runner
/// has widened it to overlap that range (unreadable: no check; other OSes:
/// none). A process-wide counter walks that
/// range, so no two tests in this process get the same port, and its start is
/// offset by the process id so parallel CI jobs on one host mostly differ.
/// Each candidate must bind on both TCP and UDP; one that fails (in use, or in
/// a Windows excluded range, 10013) just moves on to the next.
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    const FIRST: u16 = 20000;
    const LAST: u16 = 32767;
    const SPAN: u16 = LAST - FIRST + 1;
    // The scheme assumes 20000..=32767 is outside the OS dynamic range. On
    // Linux that range is a sysctl a runner may have widened: check it once
    // per process and fail loudly instead of colliding at random later.
    #[cfg(target_os = "linux")]
    {
        static CHECKED: std::sync::Once = std::sync::Once::new();
        CHECKED.call_once(|| {
            const FILE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
            let Ok(text) = std::fs::read_to_string(FILE) else {
                return;
            };
            let mut numbers = text.split_whitespace().map(str::parse::<u32>);
            if let (Some(Ok(low)), Some(Ok(high))) = (numbers.next(), numbers.next()) {
                if low <= LAST as u32 && high >= FIRST as u32 {
                    panic!(
                        "{FILE} is {low} {high}, which overlaps the test port range \
                         {FIRST}..={LAST}: the test ports would collide with ephemeral \
                         ports. Fix the runner's sysctl (net.ipv4.ip_local_port_range) \
                         or move the test port range"
                    );
                }
            }
        });
    }
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let start = (std::process::id() % 6000) as u16 * 2;
    for _ in 0..SPAN {
        let step = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = FIRST + ((start as u32 + step as u32) % SPAN as u32) as u16;
        let tcp = StdTcpListener::bind(("127.0.0.1", port));
        let udp = std::net::UdpSocket::bind(("127.0.0.1", port));
        if tcp.is_ok() && udp.is_ok() {
            return port;
        }
    }
    panic!("no free port in {FIRST}..={LAST}");
}

fn spawn(binary: &Path, args: &[&str], config: &Path, log: PathBuf) -> std::io::Result<Running> {
    let output = std::fs::File::create(&log)?;
    let child = Command::new(binary)
        .args(args)
        .arg(config)
        .stdin(Stdio::null())
        .stdout(output.try_clone()?)
        .stderr(output)
        .spawn()?;
    Ok(Running { child, log })
}

async fn wait_for_port(port: u16) -> bool {
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// Waits until the client relays connections, not only accepts them.
///
/// mihomo opens its SOCKS listener before its tunnel runs: until then it
/// answers the SOCKS handshake and closes the connection (core merge queue run
/// 47641308275: `read: early eof` on the first mihomo case, whose log ends
/// right after "SOCKS proxy listening"). The probe goes DIRECT to a local echo
/// listener, so it checks the client only and never exercises the inbound
/// under test; a failure of the inbound still fails the case.
async fn wait_for_relay(socks: u16, ready: SocketAddr) -> bool {
    for _ in 0..100 {
        let probe = async {
            let mut stream = socks_connect(socks, ready).await.ok()?;
            stream.write_all(&[1]).await.ok()?;
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await.ok()?;
            (byte == [1]).then_some(())
        };
        if let Ok(Some(())) = tokio::time::timeout(Duration::from_secs(1), probe).await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// A local echo listener for [`wait_for_relay`], stopped when dropped.
struct ReadyEcho {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl ReadyEcho {
    async fn start() -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
        Ok(Self { addr, task })
    }
}

impl Drop for ReadyEcho {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// SOCKS5 CONNECT to `target` through the client on `socks`.
async fn socks_connect(socks: u16, target: SocketAddr) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", socks)).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    if reply != [5, 0] {
        return Err(std::io::Error::other(format!(
            "socks greeting reply {reply:?}"
        )));
    }
    let SocketAddr::V4(target) = target else {
        return Err(std::io::Error::other("the echo target must be IPv4"));
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[1] != 0 {
        return Err(std::io::Error::other(format!(
            "socks connect reply {}",
            head[1]
        )));
    }
    let rest = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            usize::from(len[0]) + 2
        }
        other => return Err(std::io::Error::other(format!("socks address type {other}"))),
    };
    let mut bound = vec![0u8; rest];
    stream.read_exact(&mut bound).await?;
    Ok(stream)
}

/// Sends `payload` through the client and checks the echo.
async fn echo(socks: u16, target: SocketAddr, payload: &[u8]) -> Result<(), String> {
    let stream = tokio::time::timeout(TIMEOUT, socks_connect(socks, target))
        .await
        .map_err(|_| "socks connect timed out".to_owned())?
        .map_err(|error| format!("socks connect: {error}"))?;
    let (mut reader, mut writer) = stream.into_split();
    let write = async {
        writer.write_all(payload).await?;
        writer.flush().await
    };
    let mut received = vec![0u8; payload.len()];
    let read = reader.read_exact(&mut received);
    let (written, read) = tokio::time::timeout(TIMEOUT, async { tokio::join!(write, read) })
        .await
        .map_err(|_| "echo timed out".to_owned())?;
    written.map_err(|error| format!("write: {error}"))?;
    read.map_err(|error| format!("read: {error}"))?;
    if received != payload {
        return Err("echo differs from what was sent".to_owned());
    }
    Ok(())
}

/// SOCKS5 UDP ASSOCIATE through the client on `socks`, then datagrams to
/// the UDP echo `target`. Returns the payload bytes echoed.
async fn udp_echo(socks: u16, target: SocketAddr) -> Result<u64, String> {
    let SocketAddr::V4(target) = target else {
        return Err("the udp echo target must be IPv4".to_owned());
    };
    let associate = async {
        let mut control = TcpStream::connect(("127.0.0.1", socks)).await?;
        control.write_all(&[5, 1, 0]).await?;
        let mut reply = [0u8; 2];
        control.read_exact(&mut reply).await?;
        if reply != [5, 0] {
            return Err(std::io::Error::other(format!(
                "socks greeting reply {reply:?}"
            )));
        }
        control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let mut head = [0u8; 4];
        control.read_exact(&mut head).await?;
        if head[1] != 0 {
            return Err(std::io::Error::other(format!(
                "socks udp associate reply {}",
                head[1]
            )));
        }
        if head[3] != 1 {
            return Err(std::io::Error::other(format!(
                "socks relay address type {}",
                head[3]
            )));
        }
        let mut bound = [0u8; 6];
        control.read_exact(&mut bound).await?;
        let mut ip = std::net::Ipv4Addr::new(bound[0], bound[1], bound[2], bound[3]);
        if ip.is_unspecified() {
            ip = std::net::Ipv4Addr::LOCALHOST;
        }
        let relay = SocketAddr::from((ip, u16::from_be_bytes([bound[4], bound[5]])));
        Ok((control, relay))
    };
    let (_control, relay) = tokio::time::timeout(TIMEOUT, associate)
        .await
        .map_err(|_| "socks udp associate timed out".to_owned())?
        .map_err(|error| format!("socks udp associate: {error}"))?;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|error| format!("udp bind: {error}"))?;
    let mut header = vec![0, 0, 0, 1];
    header.extend_from_slice(&target.ip().octets());
    header.extend_from_slice(&target.port().to_be_bytes());
    let mut echoed = 0u64;
    for (index, size) in [64usize, 1200, 8].into_iter().enumerate() {
        let payload: Vec<u8> = (0..size).map(|i| (i * 7 + index) as u8).collect();
        let mut datagram = header.clone();
        datagram.extend_from_slice(&payload);
        let mut answered = false;
        // The first datagram can race the relay's session setup; resend.
        for _ in 0..5 {
            socket
                .send_to(&datagram, relay)
                .await
                .map_err(|error| format!("udp send: {error}"))?;
            let mut buf = vec![0u8; 65536];
            let Ok(received) =
                tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await
            else {
                continue;
            };
            let (len, _) = received.map_err(|error| format!("udp recv: {error}"))?;
            let reply = &buf[..len];
            // RSV RSV FRAG ATYP, then the source address in any form.
            let header_len = match reply.get(3) {
                Some(1) => 4 + 4 + 2,
                Some(4) => 4 + 16 + 2,
                Some(3) => 4 + 1 + usize::from(reply.get(4).copied().unwrap_or(0)) + 2,
                _ => usize::MAX,
            };
            if reply.len() < header_len || reply[..3] != [0, 0, 0] {
                return Err(format!(
                    "udp reply has a bad SOCKS5 header: {:?}",
                    &reply[..len.min(10)]
                ));
            }
            if reply[header_len..] != payload[..] {
                return Err(format!(
                    "udp echo of {size} bytes differs from what was sent"
                ));
            }
            answered = true;
            break;
        }
        if !answered {
            return Err(format!("no udp echo for a {size} byte datagram"));
        }
        echoed += size as u64;
    }
    Ok(echoed)
}

async fn run_client(
    env: &Env,
    node: &Node,
    client: Client,
    case: &Case,
    server: SocketAddr,
    dir: &Path,
) -> Result<(), String> {
    let binary = env.bin.join(client.binary());
    let socks = free_port();
    let ready = ReadyEcho::start()
        .await
        .map_err(|error| format!("readiness listener: {error}"))?;
    let (config, args) = client.config(env, case, server, socks, ready.addr.port());
    let name = format!("{}-{}", client.binary(), case.tag);
    // The clients pick the config format from the extension.
    let path = dir.join(format!("{name}.{}", client.config_extension()));
    std::fs::write(&path, config).map_err(|error| format!("write config: {error}"))?;
    let running = spawn(&binary, &args, &path, dir.join(format!("{name}.log")))
        .map_err(|error| format!("start {}: {error}", binary.display()))?;
    let before = traffic(node, case.tag);
    let payload: Vec<u8> = (0..256 * 1024).map(|i| (i * 31 % 251) as u8).collect();
    let result = async {
        if !wait_for_port(socks).await {
            return Err("client socks port did not open".to_owned());
        }
        if client == Client::Mihomo && !wait_for_relay(socks, ready.addr).await {
            return Err("client accepted SOCKS but did not start relaying".to_owned());
        }
        echo(socks, env.echo, &payload).await?;
        echo(socks, env.echo, b"second connection").await?;
        // Xray sends VLESS and VMess UDP as XUDP (Mux.Cool), as does
        // sing-box for VLESS; the others use each protocol's UDP form, and
        // a multiplexing client a stream of its connection.
        let udp = if case.udp() {
            udp_echo(socks, env.udp_echo).await?
        } else {
            0
        };
        // Relayed bytes are charged to the user once the relay sees them.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (up, down) = traffic(node, case.tag);
        let expected = (payload.len() + "second connection".len()) as u64 + udp;
        // The Snell inbound has no users to charge.
        let charged = case.proto != Proto::Snell;
        if charged && (up - before.0 < expected || down - before.1 < expected) {
            return Err(format!(
                "user traffic up {} down {}, expected at least {expected} each way",
                up - before.0,
                down - before.1
            ));
        }
        Ok(())
    }
    .await;
    result.map_err(|error| format!("{error}\n--- {name}.log ---\n{}", running.log_tail()))
}

fn traffic(node: &Node, tag: &str) -> (u64, u64) {
    node.users(tag)
        .unwrap()
        .traffic(false)
        .iter()
        .filter(|entry| entry.name == "alice")
        .fold((0, 0), |(up, down), entry| {
            (up + entry.up, down + entry.down)
        })
}

/// One client's results: an outcome per case, in the order of [`CASES`].
type Column = (Client, Vec<&'static str>);

/// The clients that have run so far.
static RESULTS: Mutex<Vec<Column>> = Mutex::new(Vec::new());

/// Records one client's results and, once every client has run, appends the
/// matrix to the job summary.
fn summarize(client: Client, outcomes: Vec<&'static str>) {
    let mut results = RESULTS.lock().unwrap();
    results.push((client, outcomes));
    let Ok(summary) = std::env::var("GITHUB_STEP_SUMMARY") else {
        return;
    };
    if results.len() < CLIENTS.len() {
        return;
    }
    let mut table =
        String::from("### Client interop matrix\n\n| Case | Protocol | Transport | Security |");
    for client in CLIENTS {
        write!(table, " {} |", client.binary()).unwrap();
    }
    table.push_str(" Example |\n|");
    table.push_str(&" --- |".repeat(CLIENTS.len() + 5));
    table.push('\n');
    for (index, case) in CASES.iter().enumerate() {
        write!(
            table,
            "| `{}` | {} | {} | {} |",
            case.tag,
            case.protocol(),
            case.transport(),
            case.security()
        )
        .unwrap();
        for client in CLIENTS {
            let outcome = results
                .iter()
                .find(|(ran, _)| *ran == client)
                .map_or("", |(_, outcomes)| outcomes[index]);
            write!(table, " {outcome} |").unwrap();
        }
        writeln!(table, " [link]({}) |", case.source).unwrap();
    }
    table.push_str(
        "\n`skip`: the client binary, or a library the case needs beside it, is missing. \
         `n/a`: the client does not speak the case.\n",
    );
    let written = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(summary)
        .and_then(|mut file| file.write_all(table.as_bytes()));
    if let Err(error) = written {
        eprintln!("the interop matrix was not written: {error}");
    }
}

async fn interop(client: Client) {
    let env = Env::load();
    let binary = env.bin.join(client.binary());
    let present = binary.exists();
    if !present {
        eprintln!(
            "skipping {}: {} is missing",
            client.binary(),
            binary.display()
        );
    }
    let dir = std::env::temp_dir().join(format!("nc-client-interop-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let node = Arc::new(Node::new(default_registry(), true));
    let mut failures = Vec::new();
    let mut outcomes = Vec::new();
    for case in CASES {
        if !client.supports(case) {
            outcomes.push("n/a");
            continue;
        }
        if !present {
            outcomes.push("skip");
            continue;
        }
        let library = case.library(client);
        if let Some(missing) = library.filter(|library| !env.bin.join(library).exists()) {
            eprintln!("skipping {}: {missing} is missing", case.tag);
            outcomes.push("skip");
            continue;
        }
        let config: InboundConfig = serde_json::from_value(inbound(&env, case)).unwrap();
        let server = match node.add_inbound(config).await {
            Ok(server) => server,
            Err(error) => {
                failures.push(format!("{}: inbound: {error}", case.tag));
                outcomes.push("fail");
                continue;
            }
        };
        match run_client(&env, &node, client, case, server, &dir).await {
            Ok(()) => {
                eprintln!("ok   {} -> {}", client.binary(), case.tag);
                outcomes.push("pass");
            }
            Err(error) => {
                eprintln!("FAIL {} -> {}", client.binary(), case.tag);
                failures.push(format!("{}: {error}", case.tag));
                outcomes.push("fail");
            }
        }
        let _ = node.remove_inbound(case.tag);
    }
    let passed = outcomes
        .iter()
        .filter(|outcome| **outcome == "pass")
        .count();
    summarize(client, outcomes);
    assert!(
        failures.is_empty(),
        "{} -> our inbounds: {passed} passed, {} failed\n\n{}",
        client.binary(),
        failures.len(),
        failures.join("\n\n")
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the interop environment (.github/scripts/reality-interop.sh)"]
async fn xray_clients() {
    interop(Client::Xray).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the interop environment (.github/scripts/reality-interop.sh)"]
async fn sing_box_clients() {
    interop(Client::SingBox).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the interop environment (.github/scripts/reality-interop.sh)"]
async fn hysteria_clients() {
    interop(Client::Hysteria).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the interop environment (.github/scripts/reality-interop.sh)"]
async fn mihomo_clients() {
    interop(Client::Mihomo).await;
}
