use async_ssl::Roots;
use time_ns::Span;

use crate::error::Error;
use crate::masks::Masks;

const MAX_MESSAGE: usize = 16 << 20;
const MAX_HEADER: usize = 16 << 10;
const TIMEOUT: Span = Span::seconds(10);

#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub tls: async_ssl::ClientConfig,
    pub headers: Vec<(String, String)>,
    pub protocols: Vec<String>,
    pub max_message: usize,
    pub max_header: usize,
    pub timeout: Span,
    pub masks: Masks,
}

impl ClientConfig {
    pub fn new(roots: &Roots) -> Result<ClientConfig, Error> {
        Ok(ClientConfig {
            tls: async_ssl::ClientConfig::new(roots, &[b"http/1.1"])?,
            headers: Vec::new(),
            protocols: Vec::new(),
            max_message: MAX_MESSAGE,
            max_header: MAX_HEADER,
            timeout: TIMEOUT,
            masks: Masks::Os,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub protocols: Vec<String>,
    pub max_message: usize,
    pub max_header: usize,
    pub timeout: Span,
}

impl Default for ServerConfig {
    fn default() -> ServerConfig {
        ServerConfig {
            protocols: Vec::new(),
            max_message: MAX_MESSAGE,
            max_header: MAX_HEADER,
            timeout: TIMEOUT,
        }
    }
}
