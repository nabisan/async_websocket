use crate::error::Error;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Url {
    pub fn parse(s: &str) -> Result<Url, Error> {
        let bad = |why: &str| Error::Config(format!("{s}: {why}"));
        let (tls, rest) = if let Some(r) = s.strip_prefix("wss://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("ws://") {
            (false, r)
        } else {
            return Err(bad("scheme is not ws:// or wss://"));
        };
        let (auth, path) = rest
            .find(['/', '?'])
            .map_or((rest, "/"), |i| rest.split_at(i));
        if auth.contains('@') {
            return Err(bad("user info is not supported"));
        }
        let (host, port) = if let Some(v6) = auth.strip_prefix('[') {
            let end = v6.find(']').ok_or_else(|| bad("unclosed ["))?;
            (&auth[..end + 2], &v6[end + 1..])
        } else {
            auth.find(':').map_or((auth, ""), |i| auth.split_at(i))
        };
        if host.is_empty() {
            return Err(bad("empty host"));
        }
        let port = match port {
            "" => {
                if tls {
                    443
                } else {
                    80
                }
            }
            p => p
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .ok_or_else(|| bad("bad port"))?,
        };
        let path = if path.starts_with('?') {
            format!("/{path}")
        } else {
            path.to_owned()
        };
        Ok(Url {
            tls,
            host: host.to_owned(),
            port,
            path,
        })
    }

    pub(crate) fn host_header(&self) -> String {
        if self.port == if self.tls { 443 } else { 80 } {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub(crate) fn server_name(&self) -> &str {
        self.host.trim_start_matches('[').trim_end_matches(']')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses() {
        let u = Url::parse("wss://test.deribit.com/ws/api/v2").expect("url");
        assert_eq!(
            (u.tls, u.host.as_str(), u.port, u.path.as_str()),
            (true, "test.deribit.com", 443, "/ws/api/v2")
        );
        assert_eq!(u.host_header(), "test.deribit.com");
        let u = Url::parse("ws://127.0.0.1:9001?agent=x").expect("url");
        assert_eq!((u.port, u.path.as_str()), (9001, "/?agent=x"));
        assert_eq!(u.host_header(), "127.0.0.1:9001");
        let u = Url::parse("ws://[::1]:8080/a").expect("url");
        assert_eq!(
            (u.host.as_str(), u.port, u.server_name()),
            ("[::1]", 8080, "::1")
        );
        for bad in [
            "http://x",
            "ws://",
            "ws://u@h",
            "ws://h:x",
            "ws://h:99999",
            "ws://[::1",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad}");
        }
    }
}
