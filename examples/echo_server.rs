use std::net::SocketAddr;
use std::num::NonZero;
use std::rc::Rc;

use async_unix::{Config, Runtime, listen};
use async_websocket::{Message, ServerConfig, Transport, wrap_server};
use log_syntax::{Level, display, info, warn};
use thread_log::{Log, Text};
use time_ns::WallClock;

fn stderr_log() -> Log {
    let capacity = NonZero::new(1024).expect("nonzero");
    Log::new(
        WallClock,
        Level::Info,
        capacity,
        vec![Box::new(Text::stderr())],
        |_| {},
    )
    .expect("log")
}

fn main() {
    let log = Rc::new(stderr_log());
    let addr: SocketAddr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "0.0.0.0:9002".into())
        .parse()
        .expect("HOST:PORT");
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    rt.block_on(async move {
        let mut lst = listen(&h, addr, 64).expect("listen");
        info!(*log, "listening", addr = display(addr));
        let cfg = Rc::new(ServerConfig {
            max_message: 64 << 20,
            ..ServerConfig::default()
        });
        loop {
            let (r, w, peer) = lst.accept().await.expect("accept");
            let (h2, cfg, log) = (h.clone(), cfg.clone(), log.clone());
            drop(h.spawn(async move {
                let (mut r, w, req) = match wrap_server(&h2, Transport::Tcp(r, w), &cfg).await {
                    Ok(c) => c,
                    Err(e) => {
                        warn!(
                            *log,
                            "upgrade failed",
                            peer = display(peer),
                            error = display(e)
                        );
                        return;
                    }
                };
                info!(
                    *log,
                    "session",
                    peer = display(peer),
                    path = display(&req.path)
                );
                loop {
                    let sent = match r.read().await {
                        Ok(Some(Message::Text(t))) => w.text(t),
                        Ok(Some(Message::Binary(b))) => w.binary(b),
                        Ok(Some(Message::Pong(_))) => Ok(()),
                        Ok(None) | Err(_) => return,
                    };
                    if sent.is_err() {
                        return;
                    }
                }
            }));
        }
    })
    .expect("runs");
}
