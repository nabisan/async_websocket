use std::fmt;
use std::io;

use async_unix::Stop;

use crate::close::{Close, Code};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Handshake {
    Status(u16, Option<String>),
    NotUpgrade,
    BadAccept,
    BadVersion,
    BadKey,
    Extension(String),
    Protocol(String),
    HeaderTooLarge,
    Malformed(&'static str),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Error {
    Io(io::ErrorKind),
    Tls(async_ssl::Error),
    Timeout,
    Truncated,
    Handshake(Handshake),
    Protocol { code: Code, reason: &'static str },
    Closed(Close),
    Config(String),
}

impl fmt::Display for Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Handshake::Status(c, None) => write!(f, "status {c}"),
            Handshake::Status(c, Some(l)) => write!(f, "status {c}, location {l}"),
            Handshake::NotUpgrade => f.write_str("no websocket upgrade"),
            Handshake::BadAccept => f.write_str("wrong Sec-WebSocket-Accept"),
            Handshake::BadVersion => f.write_str("Sec-WebSocket-Version is not 13"),
            Handshake::BadKey => f.write_str("bad Sec-WebSocket-Key"),
            Handshake::Extension(e) => write!(f, "extension not offered: {e}"),
            Handshake::Protocol(p) => write!(f, "protocol not offered: {p}"),
            Handshake::HeaderTooLarge => f.write_str("header over max_header"),
            Handshake::Malformed(why) => write!(f, "malformed: {why}"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(k) => write!(f, "io: {k}"),
            Error::Tls(e) => write!(f, "tls: {e}"),
            Error::Timeout => f.write_str("timed out"),
            Error::Truncated => f.write_str("connection ended without a close frame"),
            Error::Handshake(h) => write!(f, "handshake: {h}"),
            Error::Protocol { code, reason } => write!(f, "protocol: {code} {reason}"),
            Error::Closed(c) => write!(f, "{c}"),
            Error::Config(s) => write!(f, "config: {s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        match e.kind() {
            io::ErrorKind::TimedOut => Error::Timeout,
            k => Error::Io(k),
        }
    }
}

impl From<Stop> for Error {
    fn from(s: Stop) -> Error {
        match s {
            Stop::Error(k) => Error::Io(k),
            Stop::ConsumerLeft | Stop::Closed => Error::Io(io::ErrorKind::BrokenPipe),
        }
    }
}

impl From<async_ssl::Error> for Error {
    fn from(e: async_ssl::Error) -> Error {
        match e {
            async_ssl::Error::Io(k) => Error::Io(k),
            async_ssl::Error::Timeout => Error::Timeout,
            async_ssl::Error::Truncated => Error::Truncated,
            e => Error::Tls(e),
        }
    }
}

impl From<Handshake> for Error {
    fn from(h: Handshake) -> Error {
        Error::Handshake(h)
    }
}
