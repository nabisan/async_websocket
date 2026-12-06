use std::net::ToSocketAddrs;
use std::num::NonZero;
use std::rc::Rc;

use async_ssl::Roots;
use async_unix::{Config, Runtime};
use async_websocket::{ClientConfig, Code, Error, Message, Url, connect};
use log_syntax::{Level, debug, display, error, info};
use thread_log::{Log, Text};
use time_ns::WallClock;

fn stderr_log() -> Log {
    let capacity = NonZero::new(256).expect("nonzero");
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
    let url = Url::parse(
        &std::env::args()
            .nth(1)
            .unwrap_or_else(|| "wss://test.deribit.com/ws/api/v2".into()),
    )
    .expect("url");
    let addr = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .expect("resolve")
        .next()
        .expect("address");
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let handle = rt.handle();
    let task_log = log.clone();
    let out = rt
        .block_on(async move {
            let cfg = ClientConfig::new(&Roots::Bundled)?;
            let (mut r, w, resp) = connect(&handle, addr, &url, &cfg).await?;
            info!(
                *task_log,
                "upgraded",
                addr = display(addr),
                status = resp.status
            );
            w.text(r#"{"jsonrpc":"2.0","id":1,"method":"public/get_time"}"#)?;
            w.ping(b"hb")?;
            let mut lines = Vec::new();
            while lines.len() < 2 {
                match r.read().await? {
                    Some(Message::Text(t)) => lines.push(t.to_owned()),
                    Some(Message::Pong(p)) => {
                        lines.push(format!("pong {}", String::from_utf8_lossy(p)));
                    }
                    Some(Message::Binary(b)) => lines.push(format!("binary {} bytes", b.len())),
                    None => break,
                }
            }
            w.close(Code::NORMAL, "").await?;
            while r.read().await?.is_some() {}
            info!(*task_log, "closed", reason = debug(r.close_reason()));
            Ok::<_, Error>(lines)
        })
        .expect("runs");
    match out {
        Ok(lines) => lines.iter().for_each(|l| println!("{l}")),
        Err(e) => {
            error!(*log, "deribit smoke failed", error = display(e));
            log.flush();
            std::process::exit(1);
        }
    }
}
