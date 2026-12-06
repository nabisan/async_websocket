use std::net::SocketAddr;
use std::num::NonZero;
use std::rc::Rc;

use async_ssl::Roots;
use async_unix::{Config, Handle, Runtime};
use async_websocket::{ClientConfig, Code, Error, Message, Url, connect};
use log_syntax::{Level, display, error, info};
use thread_log::{Log, Text};
use time_ns::{Span, WallClock};

const AGENT: &str = "async_websocket";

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

async fn open(
    h: &Handle,
    addr: SocketAddr,
    path: &str,
    cfg: &ClientConfig,
) -> Result<(async_websocket::Reader, async_websocket::Writer), Error> {
    let url = Url::parse(&format!("ws://{addr}{path}"))?;
    connect(h, addr, &url, cfg).await.map(|(r, w, _)| (r, w))
}

async fn echo(h: &Handle, addr: SocketAddr, case: u32, cfg: &ClientConfig) -> Result<(), Error> {
    let (mut r, w) = open(h, addr, &format!("/runCase?case={case}&agent={AGENT}"), cfg).await?;
    loop {
        match r.read().await {
            Ok(Some(Message::Text(t))) => w.text(t)?,
            Ok(Some(Message::Binary(b))) => w.binary(b)?,
            Ok(Some(Message::Pong(_))) => {}
            Ok(None) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

async fn session(h: Handle, addr: SocketAddr, log: Rc<Log>) -> Result<(), Error> {
    let mut cfg = ClientConfig::new(&Roots::Bundled)?;
    cfg.max_message = 64 << 20;
    cfg.timeout = Span::seconds(60);
    let (mut r, _w) = open(&h, addr, "/getCaseCount", &cfg).await?;
    let n: u32 = match r.read().await? {
        Some(Message::Text(t)) => t.parse().map_err(|_| Error::Config(t.to_owned()))?,
        m => return Err(Error::Config(format!("case count: {m:?}"))),
    };
    info!(*log, "cases", n);
    for case in 1..=n {
        if let Err(e) = echo(&h, addr, case, &cfg).await {
            info!(*log, "case ended with error", case, error = display(e));
        }
    }
    let (mut r, w) = open(&h, addr, &format!("/updateReports?agent={AGENT}"), &cfg).await?;
    w.close(Code::NORMAL, "").await?;
    while r.read().await?.is_some() {}
    info!(*log, "reports updated");
    Ok(())
}

fn main() {
    let log = Rc::new(stderr_log());
    let addr: SocketAddr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:9001".into())
        .parse()
        .expect("HOST:PORT");
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    let l = log.clone();
    if let Err(e) = rt.block_on(session(h, addr, l)).expect("runs") {
        error!(*log, "autobahn client failed", error = display(e));
        log.flush();
        std::process::exit(1);
    }
}
