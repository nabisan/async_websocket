use crate::config::{ClientConfig, ServerConfig};
use crate::error::{Error, Handshake};
use crate::masks::Source;
use crate::sha1::{accept, base64, base64_len};
use crate::transport::{In, Out};
use crate::url::Url;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub protocol: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub protocol: Option<String>,
}

fn get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn tokens<'a>(headers: &'a [(String, String)], name: &'a str) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
        .flat_map(|(_, v)| v.split(','))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

fn has_token(headers: &[(String, String)], name: &str, token: &str) -> bool {
    tokens(headers, name).any(|t| t.eq_ignore_ascii_case(token))
}

async fn read_head(inp: &mut In, max: usize) -> Result<usize, Error> {
    let mut from = 0;
    loop {
        let d = inp.data();
        if let Some(i) = d[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok(from + i + 4);
        }
        if d.len() > max {
            return Err(Handshake::HeaderTooLarge.into());
        }
        from = d.len().saturating_sub(3);
        if inp.fill().await? == 0 {
            return Err(Error::Truncated);
        }
    }
}

type Headers = Vec<(String, String)>;

fn split_head(head: &[u8]) -> Result<(&str, Headers), Handshake> {
    let head = std::str::from_utf8(head).map_err(|_| Handshake::Malformed("not UTF-8"))?;
    let mut lines = head.trim_end_matches("\r\n").split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut headers = Vec::new();
    for l in lines {
        let (n, v) = l
            .split_once(':')
            .ok_or(Handshake::Malformed("header without colon"))?;
        headers.push((n.trim().to_owned(), v.trim().to_owned()));
    }
    Ok((first, headers))
}

pub(crate) fn request(url: &Url, cfg: &ClientConfig, key: &str) -> String {
    let mut r = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n",
        url.path,
        url.host_header()
    );
    if !cfg.protocols.is_empty() {
        r.push_str("Sec-WebSocket-Protocol: ");
        r.push_str(&cfg.protocols.join(", "));
        r.push_str("\r\n");
    }
    for (n, v) in &cfg.headers {
        for part in [n.as_str(), ": ", v.as_str(), "\r\n"] {
            r.push_str(part);
        }
    }
    r + "\r\n"
}

pub(crate) fn check_response(
    head: &[u8],
    key: &str,
    offered: &[String],
) -> Result<Response, Handshake> {
    let (first, headers) = split_head(head)?;
    let mut parts = first.split(' ');
    let version = parts.next().unwrap_or_default();
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|_| version.starts_with("HTTP/1."))
        .ok_or(Handshake::Malformed("status line"))?;
    if status != 101 {
        let location = get(&headers, "location").map(str::to_owned);
        return Err(Handshake::Status(status, location));
    }
    if !has_token(&headers, "upgrade", "websocket") || !has_token(&headers, "connection", "upgrade")
    {
        return Err(Handshake::NotUpgrade);
    }
    if get(&headers, "sec-websocket-accept") != Some(accept(key).as_str()) {
        return Err(Handshake::BadAccept);
    }
    if let Some(e) = get(&headers, "sec-websocket-extensions") {
        return Err(Handshake::Extension(e.to_owned()));
    }
    let protocol = get(&headers, "sec-websocket-protocol").map(str::to_owned);
    if let Some(p) = &protocol
        && !offered.contains(p)
    {
        return Err(Handshake::Protocol(p.clone()));
    }
    Ok(Response {
        status,
        headers,
        protocol,
    })
}

pub(crate) async fn client(
    inp: &mut In,
    out: &Out,
    url: &Url,
    cfg: &ClientConfig,
    masks: &mut Source,
) -> Result<Response, Error> {
    let mut nonce = [0u8; 16];
    masks.fill(&mut nonce)?;
    let key = base64(&nonce);
    out.write(request(url, cfg, &key).as_bytes())?;
    let n = read_head(inp, cfg.max_header).await?;
    let resp = check_response(&inp.data()[..n], &key, &cfg.protocols)?;
    inp.consume(n);
    Ok(resp)
}

pub(crate) fn check_request(
    head: &[u8],
    supported: &[String],
) -> Result<(Request, String), Handshake> {
    let (first, headers) = split_head(head)?;
    let mut parts = first.split(' ');
    let (Some("GET"), Some(path), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(Handshake::Malformed("request line"));
    };
    if !version.starts_with("HTTP/1.") {
        return Err(Handshake::Malformed("request line"));
    }
    if !has_token(&headers, "upgrade", "websocket") || !has_token(&headers, "connection", "upgrade")
    {
        return Err(Handshake::NotUpgrade);
    }
    if get(&headers, "sec-websocket-version") != Some("13") {
        return Err(Handshake::BadVersion);
    }
    let key = get(&headers, "sec-websocket-key")
        .filter(|k| base64_len(k) == Some(16))
        .ok_or(Handshake::BadKey)?;
    let protocol = tokens(&headers, "sec-websocket-protocol")
        .find(|p| supported.iter().any(|s| s == p))
        .map(str::to_owned);
    let mut resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n",
        accept(key)
    );
    if let Some(p) = &protocol {
        resp.push_str("Sec-WebSocket-Protocol: ");
        resp.push_str(p);
        resp.push_str("\r\n");
    }
    resp += "\r\n";
    let req = Request {
        path: path.to_owned(),
        headers,
        protocol,
    };
    Ok((req, resp))
}

pub(crate) async fn server(inp: &mut In, out: &Out, cfg: &ServerConfig) -> Result<Request, Error> {
    let n = read_head(inp, cfg.max_header).await?;
    match check_request(&inp.data()[..n], &cfg.protocols) {
        Ok((req, resp)) => {
            inp.consume(n);
            out.write(resp.as_bytes())?;
            Ok(req)
        }
        Err(h) => {
            let reply = match h {
                Handshake::BadVersion => {
                    "HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\n"
                }
                _ => "HTTP/1.1 400 Bad Request\r\n",
            };
            out.write(reply.as_bytes())?;
            out.write(b"Connection: close\r\nContent-Length: 0\r\n\r\n")?;
            out.close().await?;
            Err(h.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_ssl::Roots;

    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

    #[test]
    fn request_and_response_agree() {
        let url = Url::parse("ws://h:9001/chat?x=1").expect("url");
        let mut cfg = ClientConfig::new(&Roots::Bundled).expect("cfg");
        cfg.protocols = vec!["a".into(), "b".into()];
        let req = request(&url, &cfg, KEY);
        assert!(req.starts_with("GET /chat?x=1 HTTP/1.1\r\nHost: h:9001\r\n"));
        let (r, resp) = check_request(req.as_bytes(), &["b".into()]).expect("request");
        assert_eq!(
            (r.path.as_str(), r.protocol.as_deref()),
            ("/chat?x=1", Some("b"))
        );
        let got = check_response(resp.as_bytes(), KEY, &cfg.protocols).expect("response");
        assert_eq!((got.status, got.protocol.as_deref()), (101, Some("b")));
    }

    #[test]
    fn response_failures() {
        let ok = format!(
            "HTTP/1.1 101 x\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\n\
             Sec-WebSocket-Accept: {}\r\n\r\n",
            accept(KEY)
        );
        assert!(check_response(ok.as_bytes(), KEY, &[]).is_ok());
        let cases = [
            (
                "HTTP/1.1 302 Found\r\nLocation: wss://x/\r\n\r\n",
                Handshake::Status(302, Some("wss://x/".into())),
            ),
            (
                "HTTP/1.1 101 x\r\nConnection: Upgrade\r\n\r\n",
                Handshake::NotUpgrade,
            ),
            (
                "HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n",
                Handshake::BadAccept,
            ),
            ("garbage\r\n\r\n", Handshake::Malformed("status line")),
        ];
        for (head, want) in cases {
            assert_eq!(check_response(head.as_bytes(), KEY, &[]), Err(want));
        }
        let ext = ok.replace(
            "\r\n\r\n",
            "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
        );
        assert_eq!(
            check_response(ext.as_bytes(), KEY, &[]),
            Err(Handshake::Extension("permessage-deflate".into()))
        );
        let proto = ok.replace("\r\n\r\n", "\r\nSec-WebSocket-Protocol: z\r\n\r\n");
        assert_eq!(
            check_response(proto.as_bytes(), KEY, &[]),
            Err(Handshake::Protocol("z".into()))
        );
    }

    #[test]
    fn request_failures() {
        let base = format!(
            "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        assert!(check_request(base.as_bytes(), &[]).is_ok());
        let fail = |from: &str, to: &str| {
            check_request(base.replace(from, to).as_bytes(), &[]).map(|_| ())
        };
        assert_eq!(
            fail("Version: 13", "Version: 8"),
            Err(Handshake::BadVersion)
        );
        assert_eq!(fail(KEY, "c2hvcnQ="), Err(Handshake::BadKey));
        assert_eq!(
            fail("Upgrade: websocket", "Upgrade: h2c"),
            Err(Handshake::NotUpgrade)
        );
        assert_eq!(
            fail("GET /", "POST /"),
            Err(Handshake::Malformed("request line"))
        );
    }
}
