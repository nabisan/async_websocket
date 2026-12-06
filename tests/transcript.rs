use std::cell::RefCell;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::rc::Rc;

use async_ssl::Roots;
use async_unix::{Config, Handle, Runtime, listen};
use async_websocket::{
    ClientConfig, Error, Message, Reader, ServerConfig, Transport, Url, connect,
    sec_websocket_accept, wrap_server,
};
use expect_test::expect;
use time_ns::Span;

const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

fn run<T: 'static>(f: impl AsyncFnOnce(Handle) -> T + 'static) -> T {
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    rt.block_on(async move { f(h).await }).expect("runs")
}

fn frame(fin: bool, op: u8, mask: bool, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![u8::from(fin) << 7 | op];
    let m = if mask { 0x80 } else { 0 };
    match u16::try_from(payload.len()) {
        Ok(n) if n < 126 => f.push(m | u8::try_from(n).expect("small")),
        Ok(n) => {
            f.push(m | 0x7e);
            f.extend_from_slice(&n.to_be_bytes());
        }
        Err(_) => {
            f.push(m | 0x7f);
            f.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
    }
    if mask {
        f.extend_from_slice(&[0, 0, 0, 0]);
    }
    f.extend_from_slice(payload);
    f
}

fn text(fin: bool, s: &str) -> Vec<u8> {
    frame(fin, 1, false, s.as_bytes())
}

fn cont(fin: bool, s: &str) -> Vec<u8> {
    frame(fin, 0, false, s.as_bytes())
}

fn close(code: u16, reason: &str) -> Vec<u8> {
    let mut p = code.to_be_bytes().to_vec();
    p.extend_from_slice(reason.as_bytes());
    frame(true, 8, false, &p)
}

fn decode(mut b: &[u8], client: bool) -> String {
    let mut out = String::new();
    while b.len() >= 2 {
        let op = b[0] & 0x0f;
        let masked = b[1] & 0x80 != 0;
        let (len, mut at) = match b[1] & 0x7f {
            126 => (usize::from(u16::from_be_bytes([b[2], b[3]])), 4),
            127 => (
                usize::try_from(u64::from_be_bytes(b[2..10].try_into().expect("8"))).expect("len"),
                10,
            ),
            n => (usize::from(n), 2),
        };
        let key = if masked {
            [b[at], b[at + 1], b[at + 2], b[at + 3]]
        } else {
            [0; 4]
        };
        at += if masked { 4 } else { 0 };
        let p: Vec<u8> = b[at..at + len]
            .iter()
            .zip(key.iter().cycle())
            .map(|(x, k)| x ^ k)
            .collect();
        let _ = match op {
            8 if p.len() >= 2 => writeln!(
                out,
                "  sent Close {} {:?}",
                u16::from_be_bytes([p[0], p[1]]),
                String::from_utf8_lossy(&p[2..])
            ),
            8 => writeln!(out, "  sent Close (empty)"),
            10 => writeln!(out, "  sent Pong {:?}", String::from_utf8_lossy(&p)),
            op => writeln!(out, "  sent op {op} {:?}", String::from_utf8_lossy(&p)),
        };
        assert_eq!(masked, client, "only client frames are masked");
        b = &b[at + len..];
    }
    out
}

async fn drain(r: &mut Reader) -> String {
    let mut out = String::new();
    loop {
        let line = match r.read().await {
            Ok(Some(Message::Text(t))) => format!("Text {t:?}"),
            Ok(Some(Message::Binary(b))) => format!("Binary {b:?}"),
            Ok(Some(Message::Pong(p))) => format!("Pong {:?}", String::from_utf8_lossy(p)),
            Ok(None) => {
                let c = r.close_reason().expect("closed");
                let _ = writeln!(out, "  {c}");
                return out;
            }
            Err(e) => {
                let _ = writeln!(out, "  error: {e}");
                return out;
            }
        };
        let _ = writeln!(out, "  {line}");
    }
}

fn client_against(bytes: &[u8]) -> String {
    let bytes = bytes.to_vec();
    run(async move |h| {
        let mut lst =
            listen(&h, "127.0.0.1:0".parse::<SocketAddr>().expect("addr"), 4).expect("listen");
        let at = lst.local_addr().expect("addr");
        let sent = Rc::new(RefCell::new(String::new()));
        let sink = sent.clone();
        let server = h.spawn(async move {
            let (mut r, w, _) = lst.accept().await.expect("accept");
            let mut key = String::new();
            while let Some(line) = r.read_until(b'\n').await.expect("head") {
                let line = String::from_utf8_lossy(line).trim().to_owned();
                if line.is_empty() {
                    break;
                }
                if let Some(k) = line.strip_prefix("Sec-WebSocket-Key: ") {
                    k.clone_into(&mut key);
                }
            }
            let head = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                sec_websocket_accept(&key)
            );
            w.write(head.as_bytes()).expect("write");
            w.write(&bytes).expect("write");
            w.close().await.expect("close");
            let mut got = Vec::new();
            while r.fill().await.expect("fill") > 0 {
                got.extend_from_slice(r.data());
                let n = r.data().len();
                r.consume(n);
            }
            *sink.borrow_mut() = decode(&got, true);
        });
        let url = Url::parse(&format!("ws://{at}/")).expect("url");
        let cfg = ClientConfig::new(&Roots::Bundled).expect("cfg");
        let (mut r, w, _) = connect(&h, at, &url, &cfg).await.expect("connect");
        let mut out = drain(&mut r).await;
        drop((r, w));
        server.await;
        out.push_str(&sent.borrow());
        out
    })
}

fn show(name: &str, bytes: &[u8]) {
    println!("{name}");
    print!("{}", client_against(bytes));
}

fn every_cut() {
    let full = [text(true, "hello"), close(1000, "bye")].concat();
    for len in 0..=full.len() {
        let out = client_against(&full[..len]);
        let lines: Vec<&str> = out.lines().map(str::trim).collect();
        println!("{len:>2}: {}", lines.join(" | "));
    }
    expect!(
        r#"
         0: error: connection ended without a close frame
         1: error: connection ended without a close frame
         2: error: connection ended without a close frame
         3: error: connection ended without a close frame
         4: error: connection ended without a close frame
         5: error: connection ended without a close frame
         6: error: connection ended without a close frame
         7: Text "hello" | error: connection ended without a close frame
         8: Text "hello" | error: connection ended without a close frame
         9: Text "hello" | error: connection ended without a close frame
        10: Text "hello" | error: connection ended without a close frame
        11: Text "hello" | error: connection ended without a close frame
        12: Text "hello" | error: connection ended without a close frame
        13: Text "hello" | error: connection ended without a close frame
        14: Text "hello" | closed by peer: 1000 "bye" | sent Close 1000 "bye"
        "#
    );
}

fn fragments() {
    show(
        "text in two fragments",
        &[text(false, "hel"), cont(true, "lo"), close(1000, "")].concat(),
    );
    show(
        "ping between fragments",
        &[
            text(false, "hel"),
            frame(true, 9, false, b"p"),
            cont(true, "lo"),
            close(1000, ""),
        ]
        .concat(),
    );
    show(
        "text inside a fragmented message",
        &[text(false, "hello"), text(true, "bye")].concat(),
    );
    show("continuation without a start", &cont(true, "hello"));
    show(
        "UTF-8 split across fragments",
        &[
            frame(false, 1, false, &[0xe2, 0x82]),
            frame(true, 0, false, &[0xac]),
            close(1000, ""),
        ]
        .concat(),
    );
    expect!(
        r#"
        text in two fragments
          Text "hello"
          closed by peer: 1000 ""
          sent Close 1000 ""
        ping between fragments
          Text "hello"
          closed by peer: 1000 ""
          sent Pong "p"
          sent Close 1000 ""
        text inside a fragmented message
          error: protocol: 1002 data frame inside a fragmented message
          sent Close 1002 "data frame inside a fragmented message"
        continuation without a start
          error: protocol: 1002 continuation without a start
          sent Close 1002 "continuation without a start"
        UTF-8 split across fragments
          Text "€"
          closed by peer: 1000 ""
          sent Close 1000 ""
        "#
    );
}

fn violations() {
    show("reserved bits", &[0xc1, 0x00]);
    show("reserved opcode", &frame(true, 3, false, b""));
    show("masked frame from server", &frame(true, 1, true, b"x"));
    show("fragmented ping", &frame(false, 9, false, b""));
    show("ping over 125", &frame(true, 9, false, &[0; 126]));
    show("invalid UTF-8", &frame(true, 1, false, &[0xff]));
    show("close code 2", &close(2, "reason"));
    show("close payload of 1 byte", &frame(true, 8, false, &[3]));
    show(
        "close reason not UTF-8",
        &frame(true, 8, false, &[0x03, 0xe8, 0xff]),
    );
    expect!(
        r#"
        reserved bits
          error: protocol: 1002 reserved bits set
          sent Close 1002 "reserved bits set"
        reserved opcode
          error: protocol: 1002 reserved opcode
          sent Close 1002 "reserved opcode"
        masked frame from server
          error: protocol: 1002 masked frame from server
          sent Close 1002 "masked frame from server"
        fragmented ping
          error: protocol: 1002 fragmented control frame
          sent Close 1002 "fragmented control frame"
        ping over 125
          error: protocol: 1002 control frame over 125 bytes
          sent Close 1002 "control frame over 125 bytes"
        invalid UTF-8
          error: protocol: 1007 invalid UTF-8
          sent Close 1007 "invalid UTF-8"
        close code 2
          error: protocol: 1002 close code not allowed
          sent Close 1002 "close code not allowed"
        close payload of 1 byte
          error: protocol: 1002 close payload of 1 byte
          sent Close 1002 "close payload of 1 byte"
        close reason not UTF-8
          error: protocol: 1007 invalid UTF-8 in close reason
          sent Close 1007 "invalid UTF-8 in close reason"
        "#
    );
}

fn closes() {
    show("empty close", &frame(true, 8, false, b""));
    show("close 4000 with reason", &close(4000, "venue going away"));
    show(
        "pong surfaced",
        &[frame(true, 10, false, b"hb"), close(1001, "")].concat(),
    );
    expect!(
        r#"
        empty close
          closed by peer: 1005 ""
          sent Close (empty)
        close 4000 with reason
          closed by peer: 4000 "venue going away"
          sent Close 4000 "venue going away"
        pong surfaced
          Pong "hb"
          closed by peer: 1001 ""
          sent Close 1001 ""
        "#
    );
}

fn server_role() {
    let req = format!(
        "GET /feed HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    for (name, frames) in [
        (
            "masked text then close",
            [
                frame(true, 1, true, b"hi"),
                frame(true, 8, true, &[0x03, 0xe8]),
            ]
            .concat(),
        ),
        ("unmasked frame from client", frame(true, 1, false, b"hi")),
    ] {
        let wire = [req.as_bytes(), &frames].concat();
        let out = run(async move |h| {
            let mut lst =
                listen(&h, "127.0.0.1:0".parse::<SocketAddr>().expect("addr"), 4).expect("listen");
            let at = lst.local_addr().expect("addr");
            let client = h.spawn({
                let h = h.clone();
                async move {
                    let (mut r, w) = async_unix::connect(&h, at, Span::seconds(5))
                        .await
                        .expect("connect");
                    w.write(&wire).expect("write");
                    let mut got = Vec::new();
                    while r.fill().await.expect("fill") > 0 {
                        got.extend_from_slice(r.data());
                        let n = r.data().len();
                        r.consume(n);
                    }
                    got
                }
            });
            let (r, w, _) = lst.accept().await.expect("accept");
            let (mut r, w, req) = wrap_server(&h, Transport::Tcp(r, w), &ServerConfig::default())
                .await
                .expect("upgrade");
            let mut out = format!("  path {}\n", req.path);
            out += &drain(&mut r).await;
            drop((r, w));
            let raw = client.await;
            let at = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("101") + 4;
            let body = &raw[at..];
            out += &decode(body, false);
            out
        });
        println!("{name}");
        print!("{out}");
    }
    expect!(
        r#"
        masked text then close
          path /feed
          Text "hi"
          closed by peer: 1000 ""
          sent Close 1000 ""
        unmasked frame from client
          path /feed
          error: protocol: 1002 unmasked frame from client
          sent Close 1002 "unmasked frame from client"
        "#
    );
}

fn handshake_errors() {
    let reply = |head: &'static str| {
        run(async move |h| {
            let mut lst =
                listen(&h, "127.0.0.1:0".parse::<SocketAddr>().expect("addr"), 4).expect("listen");
            let at = lst.local_addr().expect("addr");
            drop(h.spawn(async move {
                let (mut r, w, _) = lst.accept().await.expect("accept");
                while let Some(l) = r.read_until(b'\n').await.expect("head") {
                    if l == b"\r" {
                        break;
                    }
                }
                w.write(head.as_bytes()).expect("write");
                w.close().await.expect("close");
            }));
            let url = Url::parse(&format!("ws://{at}/")).expect("url");
            let cfg = ClientConfig::new(&Roots::Bundled).expect("cfg");
            match connect(&h, at, &url, &cfg).await {
                Ok(_) => "connected".to_owned(),
                Err(Error::Handshake(e)) => format!("handshake: {e}"),
                Err(e) => format!("{e}"),
            }
        })
    };
    println!(
        "{}",
        reply("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    );
    println!(
        "{}",
        reply("HTTP/1.1 301 Moved\r\nLocation: wss://other/ws\r\n\r\n")
    );
    println!(
        "{}",
        reply(
            "HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: AAAA\r\n\r\n"
        )
    );
    println!("{}", reply("HTTP/1.1 101 x\r\nUpgrade: websocket\r\n"));
    expect!(
        r"
        handshake: status 404
        handshake: status 301, location wss://other/ws
        handshake: wrong Sec-WebSocket-Accept
        connection ended without a close frame
        "
    );
}

expect_test::main!(
    every_cut,
    fragments,
    violations,
    closes,
    server_role,
    handshake_errors
);
