use std::net::SocketAddr;

use async_ssl::Roots;
use async_ssl::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use async_unix::{Config, Handle, Runtime, listen};
use async_websocket::{
    ClientConfig, Close, Code, Error, Handshake, Masks, Message, Reader, ServerConfig, Side,
    Transport, Url, Writer, connect, wrap_server,
};
use time_ns::Span;

const T: Span = Span::seconds(5);

struct Tls {
    server: async_ssl::ServerConfig,
    roots: Roots,
}

fn tls() -> Tls {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert");
    let der: CertificateDer<'static> = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    Tls {
        server: async_ssl::ServerConfig::new(vec![der.clone()], key, &[b"http/1.1"])
            .expect("server"),
        roots: Roots::Certs(vec![der]),
    }
}

fn run<T: 'static>(f: impl AsyncFnOnce(Handle) -> T + 'static) -> T {
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    rt.block_on(async move { f(h).await }).expect("runs")
}

fn any() -> SocketAddr {
    "127.0.0.1:0".parse().expect("addr")
}

fn serve(
    h: &Handle,
    cfg: ServerConfig,
    tls: Option<async_ssl::ServerConfig>,
    session: impl AsyncFnOnce(Reader, Writer) + 'static,
) -> SocketAddr {
    let mut lst = listen(h, any(), 16).expect("listen");
    let addr = lst.local_addr().expect("addr");
    let h2 = h.clone();
    drop(h.spawn(async move {
        let (r, w, _) = lst.accept().await.expect("accept");
        let t = match tls {
            Some(c) => {
                let (r, w, _) = async_ssl::wrap_server(&h2, r, w, &c, T).await.expect("tls");
                Transport::Tls(r, w)
            }
            None => Transport::Tcp(r, w),
        };
        let (r, w, _) = wrap_server(&h2, t, &cfg).await.expect("upgrade");
        session(r, w).await;
    }));
    addr
}

async fn echo(mut r: Reader, w: Writer) {
    loop {
        match r.read().await {
            Ok(Some(Message::Text(t))) => w.text(t).expect("echo"),
            Ok(Some(Message::Binary(b))) => w.binary(b).expect("echo"),
            Ok(Some(Message::Pong(_))) => {}
            Ok(None) | Err(_) => return,
        }
    }
}

async fn client(
    h: &Handle,
    addr: SocketAddr,
    roots: Option<Roots>,
    f: impl FnOnce(&mut ClientConfig),
) -> Result<(Reader, Writer), Error> {
    let scheme = if roots.is_some() { "wss" } else { "ws" };
    let url = Url::parse(&format!("{scheme}://localhost:{}/", addr.port())).expect("url");
    let mut cfg = ClientConfig::new(&roots.unwrap_or(Roots::Bundled)).expect("cfg");
    f(&mut cfg);
    connect(h, addr, &url, &cfg).await.map(|(r, w, _)| (r, w))
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).expect("fits")
    }
}

fn echo_sizes(secure: bool) {
    let t = secure.then(tls);
    let (srv, roots) = t.map_or((None, None), |t| (Some(t.server), Some(t.roots)));
    let n = run(async move |h| {
        let addr = serve(&h, ServerConfig::default(), srv, echo);
        let (mut r, w) = client(&h, addr, roots, |_| {}).await.expect("connect");
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut sizes = vec![0, 1, 125, 126, 127, 65535, 65536, 65537];
        sizes.extend((0..40).map(|_| rng.below(300_000)));
        for (i, &len) in sizes.iter().enumerate() {
            let payload: Vec<u8> = (0..len).map(|_| rng.next().to_le_bytes()[0]).collect();
            if i % 2 == 0 {
                w.binary(&payload).expect("send");
                assert_eq!(
                    r.read().await.expect("read"),
                    Some(Message::Binary(&payload))
                );
            } else {
                let s: String = payload.iter().map(|b| char::from(b'a' + b % 26)).collect();
                w.text(&s).expect("send");
                assert_eq!(r.read().await.expect("read"), Some(Message::Text(&s)));
            }
        }
        w.close(Code::NORMAL, "").await.expect("close");
        assert_eq!(r.read().await.expect("closing"), None);
        sizes.len()
    });
    assert_eq!(n, 48);
}

#[test]
fn echo_every_length_class_ws() {
    echo_sizes(false);
}

#[test]
fn echo_every_length_class_wss() {
    echo_sizes(true);
}

#[test]
fn large_message() {
    let got = run(async move |h| {
        let addr = serve(&h, ServerConfig::default(), None, echo);
        let (mut r, w) = client(&h, addr, None, |_| {}).await.expect("connect");
        let payload: Vec<u8> = (0..4u32 << 20).map(|i| i.to_le_bytes()[0]).collect();
        w.binary(&payload).expect("send");
        let Some(Message::Binary(b)) = r.read().await.expect("read") else {
            panic!("binary");
        };
        b == payload
    });
    assert!(got);
}

#[test]
fn close_handshake_from_client() {
    let (client_side, server_side) = run(async move |h| {
        let tx = async_kernel::Ivar::new();
        let rx = tx.clone();
        let addr = serve(&h, ServerConfig::default(), None, async move |mut r, _w| {
            assert_eq!(r.read().await.expect("read"), None);
            let _ = tx.fill(r.close_reason().cloned());
        });
        let (mut r, w) = client(&h, addr, None, |_| {}).await.expect("connect");
        w.close(Code::GOING_AWAY, "done").await.expect("close");
        assert_eq!(
            w.text("late"),
            Err(Error::Closed(Close {
                code: Code::GOING_AWAY,
                reason: "done".into(),
                by: Side::Local
            }))
        );
        assert_eq!(r.read().await.expect("read"), None);
        (r.close_reason().cloned(), rx.read().await)
    });
    let want = |by| {
        Some(Close {
            code: Code::GOING_AWAY,
            reason: "done".into(),
            by,
        })
    };
    assert_eq!(client_side, want(Side::Local));
    assert_eq!(server_side, want(Side::Peer));
}

#[test]
fn ping_is_answered_by_the_peer() {
    let got = run(async move |h| {
        let addr = serve(&h, ServerConfig::default(), None, echo);
        let (mut r, w) = client(&h, addr, None, |_| {}).await.expect("connect");
        w.ping(b"hb-1").expect("ping");
        r.read().await.expect("read").map(|m| format!("{m:?}"))
    });
    assert_eq!(got.as_deref(), Some("Pong([104, 98, 45, 49])"));
}

#[test]
fn message_over_max_is_refused_with_1009() {
    let (client_side, server_err) = run(async move |h| {
        let tx = async_kernel::Ivar::new();
        let rx = tx.clone();
        let cfg = ServerConfig {
            max_message: 1 << 20,
            ..ServerConfig::default()
        };
        let addr = serve(&h, cfg, None, async move |mut r, _w| {
            let _ = tx.fill(r.read().await.map(|_| ()));
        });
        let (mut r, w) = client(&h, addr, None, |_| {}).await.expect("connect");
        w.binary(&vec![0; 2 << 20]).expect("send");
        assert_eq!(r.read().await.expect("read"), None);
        (r.close_reason().cloned(), rx.read().await)
    });
    assert_eq!(
        server_err,
        Err(Error::Protocol {
            code: Code::TOO_BIG,
            reason: "message over max_message"
        })
    );
    assert_eq!(
        client_side.map(|c| (c.code, c.by)),
        Some((Code::TOO_BIG, Side::Peer))
    );
}

#[test]
fn bad_arguments_send_nothing() {
    let got = run(async move |h| {
        let addr = serve(&h, ServerConfig::default(), None, echo);
        let (_r, w) = client(&h, addr, None, |_| {}).await.expect("connect");
        (
            w.ping(&[0; 126]),
            w.close(Code::NO_STATUS, "").await,
            w.close(Code::NORMAL, &"x".repeat(124)).await,
            w.text("still open"),
        )
    });
    assert!(matches!(got.0, Err(Error::Config(_))));
    assert!(matches!(got.1, Err(Error::Config(_))));
    assert!(matches!(got.2, Err(Error::Config(_))));
    assert_eq!(got.3, Ok(()));
}

#[test]
fn protocol_negotiation() {
    let got = run(async move |h| {
        let mut lst = listen(&h, any(), 4).expect("listen");
        let addr = lst.local_addr().expect("addr");
        let h2 = h.clone();
        let server = h.spawn(async move {
            let (r, w, _) = lst.accept().await.expect("accept");
            let cfg = ServerConfig {
                protocols: vec!["json.v2".into()],
                ..ServerConfig::default()
            };
            let (_r, _w, req) = wrap_server(&h2, Transport::Tcp(r, w), &cfg)
                .await
                .expect("upgrade");
            req.protocol
        });
        let url = Url::parse(&format!("ws://localhost:{}/", addr.port())).expect("url");
        let mut cfg = ClientConfig::new(&Roots::Bundled).expect("cfg");
        cfg.protocols = vec!["json.v1".into(), "json.v2".into()];
        let (_r, _w, resp) = connect(&h, addr, &url, &cfg).await.expect("connect");
        (resp.protocol, server.await)
    });
    assert_eq!(got.0.as_deref(), Some("json.v2"));
    assert_eq!(got.1.as_deref(), Some("json.v2"));
}

#[test]
fn handshake_timeout() {
    let got = run(async move |h| {
        let mut lst = listen(&h, any(), 4).expect("listen");
        let addr = lst.local_addr().expect("addr");
        drop(h.spawn(async move {
            let held = lst.accept().await.expect("accept");
            std::future::pending::<()>().await;
            drop(held);
        }));
        client(&h, addr, None, |c| c.timeout = Span::milliseconds(200))
            .await
            .map(|_| ())
    });
    assert_eq!(got, Err(Error::Timeout));
}

#[test]
fn server_answers_wrong_version_with_426() {
    let got = run(async move |h| {
        let mut lst = listen(&h, any(), 4).expect("listen");
        let addr = lst.local_addr().expect("addr");
        let h2 = h.clone();
        let server = h.spawn(async move {
            let (r, w, _) = lst.accept().await.expect("accept");
            wrap_server(&h2, Transport::Tcp(r, w), &ServerConfig::default())
                .await
                .map(|_| ())
        });
        let (mut r, w) = async_unix::connect(&h, addr, T).await.expect("connect");
        w.write(b"GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n").expect("write");
        let line = r
            .read_until(b'\n')
            .await
            .expect("read")
            .expect("line")
            .to_vec();
        (String::from_utf8(line).expect("utf8"), server.await)
    });
    assert_eq!(got.0, "HTTP/1.1 426 Upgrade Required\r");
    assert_eq!(got.1, Err(Error::Handshake(Handshake::BadVersion)));
}

fn wire(seed: u64) -> Vec<u8> {
    run(async move |h| {
        let mut lst = listen(&h, any(), 4).expect("listen");
        let addr = lst.local_addr().expect("addr");
        let server = h.spawn(async move {
            let (mut r, w, _) = lst.accept().await.expect("accept");
            let mut key = String::new();
            while let Some(l) = r.read_until(b'\n').await.expect("head") {
                let l = String::from_utf8_lossy(l).trim().to_owned();
                if l.is_empty() {
                    break;
                }
                if let Some(k) = l.strip_prefix("Sec-WebSocket-Key: ") {
                    k.clone_into(&mut key);
                }
            }
            let accept = async_websocket::sec_websocket_accept(&key);
            w.write(format!("HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes()).expect("write");
            let mut got = key.into_bytes();
            while r.fill().await.expect("fill") > 0 {
                got.extend_from_slice(r.data());
                let n = r.data().len();
                r.consume(n);
            }
            got
        });
        let (r, w) = client(&h, addr, None, |c| c.masks = Masks::Seeded(seed))
            .await
            .expect("connect");
        w.text("{\"method\":\"public/get_time\"}").expect("send");
        w.close(Code::NORMAL, "").await.expect("close");
        drop((r, w));
        server.await
    })
}

#[test]
fn seeded_masks_give_identical_wire_bytes() {
    let a = wire(42);
    assert_eq!(a, wire(42));
    assert_ne!(a, wire(43));
}
