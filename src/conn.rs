use std::cell::RefCell;
use std::fmt;
use std::net::SocketAddr;
use std::rc::Rc;

use async_unix::Handle;
use time_ns::Span;

use crate::close::{Close, Code, Side};
use crate::config::{ClientConfig, ServerConfig};
use crate::error::Error;
use crate::frame::{self, MAX_CONTROL, MAX_HEADER, Op, Parse};
use crate::handshake::{self, Request, Response};
use crate::masks::Source;
use crate::transport::{In, Out, Transport};
use crate::url::Url;

const MAX_REASON: usize = MAX_CONTROL - 2;

struct Shared {
    out: Rc<Out>,
    masks: Option<Source>,
    scratch: Vec<u8>,
    sent_close: Option<Close>,
    failed: Option<Error>,
}

impl Shared {
    fn check(&self) -> Result<(), Error> {
        self.failed.clone().map_or(Ok(()), Err)
    }

    fn fail(&mut self, e: Error) -> Error {
        self.failed.get_or_insert(e).clone()
    }

    fn send(&mut self, op: Op, payload: &[u8]) -> Result<(), Error> {
        let mask = match &mut self.masks {
            Some(m) => {
                let mut k = [0u8; 4];
                m.fill(&mut k)?;
                Some(k)
            }
            None => None,
        };
        let mut h = [0u8; MAX_HEADER];
        let n = frame::header(&mut h, true, op, mask, payload.len());
        let r = self
            .out
            .write_with(&mut self.scratch, n + payload.len(), |b| {
                b[..n].copy_from_slice(&h[..n]);
                b[n..].copy_from_slice(payload);
                if let Some(k) = mask {
                    frame::unmask(&mut b[n..], k);
                }
            });
        r.map_err(|e| self.fail(e))
    }

    fn send_close(&mut self, code: Code, reason: &str) -> Result<(), Error> {
        let mut p = [0u8; MAX_CONTROL];
        let n = if code == Code::NO_STATUS {
            0
        } else {
            p[..2].copy_from_slice(&code.0.to_be_bytes());
            p[2..2 + reason.len()].copy_from_slice(reason.as_bytes());
            2 + reason.len()
        };
        self.sent_close = Some(Close {
            code,
            reason: reason.to_owned(),
            by: Side::Local,
        });
        self.send(Op::Close, &p[..n])
    }
}

async fn shut(s: &Rc<RefCell<Shared>>) {
    let out = s.borrow().out.clone();
    let _ = out.close().await;
}

async fn violate(s: &Rc<RefCell<Shared>>, code: Code, reason: &'static str) -> Error {
    let e = {
        let mut s = s.borrow_mut();
        if s.sent_close.is_none() {
            let _ = s.send_close(code, reason);
        }
        s.fail(Error::Protocol { code, reason })
    };
    shut(s).await;
    e
}

enum Ready {
    Input(usize, usize, bool),
    Msg(bool),
    Pong(usize),
}

pub struct Reader {
    s: Rc<RefCell<Shared>>,
    inp: In,
    server: bool,
    max_message: usize,
    msg: Vec<u8>,
    partial: Option<bool>,
    utf8: usize,
    ctl: [u8; MAX_CONTROL],
    pending: usize,
    clear: bool,
    closed: Option<Close>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message<'a> {
    Text(&'a str),
    Binary(&'a [u8]),
    Pong(&'a [u8]),
}

impl Reader {
    pub fn close_reason(&self) -> Option<&Close> {
        self.closed.as_ref()
    }

    fn settle(&mut self) {
        let n = std::mem::take(&mut self.pending);
        if n > 0 {
            self.inp.consume(n);
        }
        if std::mem::take(&mut self.clear) {
            self.msg.clear();
            self.utf8 = 0;
        }
    }

    async fn violate(&self, code: Code, reason: &'static str) -> Error {
        violate(&self.s, code, reason).await
    }

    async fn more(&mut self) -> Result<(), Error> {
        let e = match self.inp.fill().await {
            Ok(0) => self.s.borrow_mut().fail(Error::Truncated),
            Ok(_) => return Ok(()),
            Err(e) => self.s.borrow_mut().fail(e),
        };
        shut(&self.s).await;
        Err(e)
    }

    fn control(&mut self, h: frame::Header) -> usize {
        let src = &self.inp.data()[h.size..h.size + h.len];
        self.ctl[..h.len].copy_from_slice(src);
        if let Some(k) = h.mask {
            frame::unmask(&mut self.ctl[..h.len], k);
        }
        self.inp.consume(h.size + h.len);
        h.len
    }

    fn append(&mut self, h: frame::Header, text: bool) -> Result<(), (Code, &'static str)> {
        let at = self.msg.len();
        self.msg
            .extend_from_slice(&self.inp.data()[h.size..h.size + h.len]);
        if let Some(k) = h.mask {
            frame::unmask(&mut self.msg[at..], k);
        }
        self.inp.consume(h.size + h.len);
        if text {
            match std::str::from_utf8(&self.msg[self.utf8..]) {
                Ok(_) => self.utf8 = self.msg.len(),
                Err(e) if e.error_len().is_none() && !h.fin => self.utf8 += e.valid_up_to(),
                Err(_) => return Err((Code::BAD_DATA, "invalid UTF-8")),
            }
        }
        Ok(())
    }

    async fn on_close(&mut self, n: usize) -> Result<Option<Message<'_>>, Error> {
        let (code, reason) = match n {
            0 => (Code::NO_STATUS, String::new()),
            1 => {
                return Err(self
                    .violate(Code::PROTOCOL, "close payload of 1 byte")
                    .await);
            }
            _ => {
                let code = Code(u16::from_be_bytes([self.ctl[0], self.ctl[1]]));
                if !code.sendable() {
                    return Err(self.violate(Code::PROTOCOL, "close code not allowed").await);
                }
                let Ok(reason) = std::str::from_utf8(&self.ctl[2..n]) else {
                    return Err(self
                        .violate(Code::BAD_DATA, "invalid UTF-8 in close reason")
                        .await);
                };
                (code, reason.to_owned())
            }
        };
        let close = {
            let mut s = self.s.borrow_mut();
            if let Some(c) = &s.sent_close {
                c.clone()
            } else {
                let _ = s.send_close(code, &reason);
                Close {
                    code,
                    reason,
                    by: Side::Peer,
                }
            }
        };
        shut(&self.s).await;
        self.closed = Some(close);
        Ok(None)
    }

    pub async fn read(&mut self) -> Result<Option<Message<'_>>, Error> {
        self.settle();
        if self.closed.is_some() {
            return Ok(None);
        }
        self.s.borrow().check()?;
        let ready = loop {
            let h = match frame::parse(self.inp.data(), self.server, self.max_message) {
                Parse::Need => {
                    self.more().await?;
                    continue;
                }
                Parse::Bad(code, why) => return Err(self.violate(code, why).await),
                Parse::Header(h) => h,
            };
            if self.inp.data().len() < h.size + h.len {
                self.more().await?;
                continue;
            }
            let text = match (h.op, self.partial) {
                (Op::Ping, _) => {
                    let n = self.control(h);
                    let r = self.s.borrow_mut().send(Op::Pong, &self.ctl[..n]);
                    r?;
                    continue;
                }
                (Op::Pong, _) => break Ready::Pong(self.control(h)),
                (Op::Close, _) => {
                    let n = self.control(h);
                    return self.on_close(n).await;
                }
                (Op::Text | Op::Binary, Some(_)) => {
                    return Err(self
                        .violate(Code::PROTOCOL, "data frame inside a fragmented message")
                        .await);
                }
                (Op::Continuation, None) => {
                    return Err(self
                        .violate(Code::PROTOCOL, "continuation without a start")
                        .await);
                }
                (Op::Text | Op::Binary, None) if h.fin && h.mask.is_none() => {
                    self.pending = h.size + h.len;
                    break Ready::Input(h.size, h.len, h.op == Op::Text);
                }
                (Op::Text | Op::Binary, None) => h.op == Op::Text,
                (Op::Continuation, Some(text)) => {
                    if self.msg.len() + h.len > self.max_message {
                        return Err(self
                            .violate(Code::TOO_BIG, "message over max_message")
                            .await);
                    }
                    text
                }
            };
            if let Err((code, why)) = self.append(h, text) {
                return Err(self.violate(code, why).await);
            }
            if h.fin {
                self.partial = None;
                self.clear = true;
                break Ready::Msg(text);
            }
            self.partial = Some(text);
        };
        let s = self.s.clone();
        let (bytes, text) = match ready {
            Ready::Pong(n) => return Ok(Some(Message::Pong(&self.ctl[..n]))),
            Ready::Input(at, len, text) => (&self.inp.data()[at..at + len], text),
            Ready::Msg(text) => (&self.msg[..], text),
        };
        if !text {
            return Ok(Some(Message::Binary(bytes)));
        }
        if let Ok(s) = std::str::from_utf8(bytes) {
            return Ok(Some(Message::Text(s)));
        }
        Err(violate(&s, Code::BAD_DATA, "invalid UTF-8").await)
    }
}

pub struct Writer {
    s: Rc<RefCell<Shared>>,
}

impl Writer {
    fn data(&self, op: Op, b: &[u8]) -> Result<(), Error> {
        let mut s = self.s.borrow_mut();
        s.check()?;
        if let Some(c) = &s.sent_close {
            return Err(Error::Closed(c.clone()));
        }
        s.send(op, b)
    }

    pub fn text(&self, t: &str) -> Result<(), Error> {
        self.data(Op::Text, t.as_bytes())
    }

    pub fn binary(&self, b: &[u8]) -> Result<(), Error> {
        self.data(Op::Binary, b)
    }

    pub fn ping(&self, b: &[u8]) -> Result<(), Error> {
        if b.len() > MAX_CONTROL {
            return Err(Error::Config(format!(
                "ping payload {} > {MAX_CONTROL}",
                b.len()
            )));
        }
        self.data(Op::Ping, b)
    }

    pub async fn close(&self, code: Code, reason: &str) -> Result<(), Error> {
        if !code.sendable() {
            return Err(Error::Config(format!("close code {code} is not sendable")));
        }
        if reason.len() > MAX_REASON {
            return Err(Error::Config(format!(
                "close reason {} > {MAX_REASON}",
                reason.len()
            )));
        }
        {
            let mut s = self.s.borrow_mut();
            s.check()?;
            if let Some(c) = &s.sent_close {
                return Err(Error::Closed(c.clone()));
            }
            s.send_close(code, reason)?;
        }
        self.flushed().await
    }

    pub async fn flushed(&self) -> Result<(), Error> {
        let out = {
            let s = self.s.borrow();
            s.check()?;
            s.out.clone()
        };
        out.flushed().await
    }
}

fn pair(inp: In, out: Out, masks: Option<Source>, max_message: usize) -> (Reader, Writer) {
    let server = masks.is_none();
    let s = Rc::new(RefCell::new(Shared {
        out: Rc::new(out),
        masks,
        scratch: Vec::new(),
        sent_close: None,
        failed: None,
    }));
    let r = Reader {
        s: s.clone(),
        inp,
        server,
        max_message,
        msg: Vec::new(),
        partial: None,
        utf8: 0,
        ctl: [0; MAX_CONTROL],
        pending: 0,
        clear: false,
        closed: None,
    };
    (r, Writer { s })
}

async fn timed<T>(
    h: &Handle,
    t: Span,
    f: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    h.time_source()
        .with_timeout(t, f)
        .await
        .map_err(|_| Error::Timeout)?
}

async fn upgrade_client(
    t: Transport,
    url: &Url,
    cfg: &ClientConfig,
) -> Result<(Reader, Writer, Response), Error> {
    let (mut inp, out) = t.split();
    let mut masks = Source::new(cfg.masks)?;
    let resp = handshake::client(&mut inp, &out, url, cfg, &mut masks).await?;
    let (r, w) = pair(inp, out, Some(masks), cfg.max_message);
    Ok((r, w, resp))
}

pub async fn wrap_client(
    h: &Handle,
    t: Transport,
    url: &Url,
    cfg: &ClientConfig,
) -> Result<(Reader, Writer, Response), Error> {
    timed(h, cfg.timeout, upgrade_client(t, url, cfg)).await
}

pub async fn connect(
    h: &Handle,
    addr: SocketAddr,
    url: &Url,
    cfg: &ClientConfig,
) -> Result<(Reader, Writer, Response), Error> {
    timed(h, cfg.timeout, async {
        let (r, w) = async_unix::connect(h, addr, cfg.timeout).await?;
        let t = if url.tls {
            let (r, w, _) =
                async_ssl::wrap_client(h, r, w, url.server_name(), &cfg.tls, cfg.timeout).await?;
            Transport::Tls(r, w)
        } else {
            Transport::Tcp(r, w)
        };
        upgrade_client(t, url, cfg).await
    })
    .await
}

pub async fn wrap_server(
    h: &Handle,
    t: Transport,
    cfg: &ServerConfig,
) -> Result<(Reader, Writer, Request), Error> {
    timed(h, cfg.timeout, async {
        let (mut inp, out) = t.split();
        let req = handshake::server(&mut inp, &out, cfg).await?;
        let (r, w) = pair(inp, out, None, cfg.max_message);
        Ok((r, w, req))
    })
    .await
}

impl fmt::Debug for Reader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reader")
            .field("server", &self.server)
            .field("partial", &self.msg.len())
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Writer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.s.borrow();
        f.debug_struct("Writer")
            .field("sent_close", &s.sent_close)
            .field("failed", &s.failed)
            .finish_non_exhaustive()
    }
}
