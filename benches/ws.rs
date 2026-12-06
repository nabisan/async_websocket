use std::net::SocketAddr;
use std::time::Instant;

use async_ssl::Roots;
use async_ssl::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use async_unix::{Config, Handle, Runtime, listen};
use async_websocket::{
    ClientConfig, Code, Message, Reader, ServerConfig, Transport, Url, Writer, connect, wrap_server,
};
use time_ns::Span;

const T: Span = Span::seconds(5);
const ROUND_TRIPS: u64 = 100_000;
const BYTES: usize = 256 << 20;
const CHUNK: usize = 64 << 10;
const CONNECTS: u64 = 500;

fn report(name: &str, calls: u64, start: Instant) {
    let tenths = start.elapsed().as_nanos() * 10 / u128::from(calls);
    println!("{name:<40} {:>9}.{} ns/op", tenths / 10, tenths % 10);
}

fn report_rate(name: &str, bytes: usize, start: Instant) {
    let mib = f64::from(u32::try_from(bytes >> 20).expect("fits"));
    println!(
        "{name:<40} {:>11.1} MiB/s",
        mib / start.elapsed().as_secs_f64()
    );
}

fn tls() -> (async_ssl::ServerConfig, Roots) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert");
    let der = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    (
        async_ssl::ServerConfig::new(vec![der.clone()], key, &[b"http/1.1"]).expect("server"),
        Roots::Certs(vec![der]),
    )
}

async fn accept_ws(
    h: &Handle,
    lst: &mut async_unix::Listener,
    tls: Option<&async_ssl::ServerConfig>,
) -> (Reader, Writer) {
    let (r, w, _) = lst.accept().await.expect("accept");
    let t = match tls {
        Some(c) => {
            let (r, w, _) = async_ssl::wrap_server(h, r, w, c, T).await.expect("tls");
            Transport::Tls(r, w)
        }
        None => Transport::Tcp(r, w),
    };
    let (r, w, _) = wrap_server(h, t, &ServerConfig::default())
        .await
        .expect("upgrade");
    (r, w)
}

fn setup(secure: bool) -> (Option<async_ssl::ServerConfig>, ClientConfig, &'static str) {
    let (srv, roots) = if secure {
        let (s, r) = tls();
        (Some(s), r)
    } else {
        (None, Roots::Bundled)
    };
    let cfg = ClientConfig::new(&roots).expect("cfg");
    (srv, cfg, if secure { "wss" } else { "ws" })
}

fn ping_pong(secure: bool, size: usize) {
    let (srv, cfg, scheme) = setup(secure);
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    let start = rt
        .block_on(async move {
            let mut lst = listen(&h, "127.0.0.1:0".parse().expect("addr"), 64).expect("listen");
            let at: SocketAddr = lst.local_addr().expect("addr");
            let h2 = h.clone();
            drop(h.spawn(async move {
                let (mut r, w) = accept_ws(&h2, &mut lst, srv.as_ref()).await;
                while let Ok(Some(Message::Binary(b))) = r.read().await {
                    w.binary(b).expect("echo");
                }
            }));
            let url = Url::parse(&format!("{scheme}://localhost:{}/", at.port())).expect("url");
            let (mut r, w, _) = connect(&h, at, &url, &cfg).await.expect("connect");
            let msg = vec![7u8; size];
            let start = Instant::now();
            for _ in 0..ROUND_TRIPS {
                w.binary(&msg).expect("send");
                r.read().await.expect("read").expect("message");
            }
            start
        })
        .expect("runs");
    report(
        &format!("{scheme} ping-pong round trip, {size} B"),
        ROUND_TRIPS,
        start,
    );
}

fn stream(secure: bool) {
    let (srv, cfg, scheme) = setup(secure);
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    let (n, start) = rt
        .block_on(async move {
            let mut lst = listen(&h, "127.0.0.1:0".parse().expect("addr"), 64).expect("listen");
            let at: SocketAddr = lst.local_addr().expect("addr");
            let h2 = h.clone();
            drop(h.spawn(async move {
                let (mut r, w) = accept_ws(&h2, &mut lst, srv.as_ref()).await;
                let chunk = vec![1u8; CHUNK];
                for _ in 0..BYTES / CHUNK {
                    w.binary(&chunk).expect("send");
                    w.flushed().await.expect("flushed");
                }
                w.close(Code::NORMAL, "").await.expect("close");
                while r.read().await.is_ok_and(|m| m.is_some()) {}
            }));
            let url = Url::parse(&format!("{scheme}://localhost:{}/", at.port())).expect("url");
            let (mut r, _w, _) = connect(&h, at, &url, &cfg).await.expect("connect");
            let start = Instant::now();
            let mut n = 0;
            while let Some(Message::Binary(b)) = r.read().await.expect("read") {
                n += b.len();
            }
            (n, start)
        })
        .expect("runs");
    assert_eq!(n, BYTES);
    report_rate(&format!("{scheme} stream, 64 KiB messages"), BYTES, start);
}

fn connects(secure: bool) {
    let (srv, cfg, scheme) = setup(secure);
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    let start = rt
        .block_on(async move {
            let mut lst = listen(&h, "127.0.0.1:0".parse().expect("addr"), 64).expect("listen");
            let at: SocketAddr = lst.local_addr().expect("addr");
            let h2 = h.clone();
            drop(h.spawn(async move {
                loop {
                    let (mut r, _w) = accept_ws(&h2, &mut lst, srv.as_ref()).await;
                    while r.read().await.is_ok_and(|m| m.is_some()) {}
                }
            }));
            let url = Url::parse(&format!("{scheme}://localhost:{}/", at.port())).expect("url");
            let start = Instant::now();
            for _ in 0..CONNECTS {
                let (mut r, w, _) = connect(&h, at, &url, &cfg).await.expect("connect");
                w.close(Code::NORMAL, "").await.expect("close");
                while r.read().await.is_ok_and(|m| m.is_some()) {}
            }
            start
        })
        .expect("runs");
    report(
        &format!("{scheme} connect + upgrade + close"),
        CONNECTS,
        start,
    );
}

fn main() {
    for secure in [false, true] {
        ping_pong(secure, 64);
        stream(secure);
        connects(secure);
    }
}
