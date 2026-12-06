use crate::error::Error;

#[derive(Debug)]
pub enum Transport {
    Tcp(async_unix::Reader, async_unix::Writer),
    Tls(async_ssl::Reader, async_ssl::Writer),
}

#[derive(Debug)]
pub(crate) enum In {
    Tcp(async_unix::Reader),
    Tls(async_ssl::Reader),
}

#[derive(Debug)]
pub(crate) enum Out {
    Tcp(async_unix::Writer),
    Tls(async_ssl::Writer),
}

impl Transport {
    pub(crate) fn split(self) -> (In, Out) {
        match self {
            Transport::Tcp(r, w) => (In::Tcp(r), Out::Tcp(w)),
            Transport::Tls(r, w) => (In::Tls(r), Out::Tls(w)),
        }
    }
}

impl In {
    pub(crate) fn data(&self) -> &[u8] {
        match self {
            In::Tcp(r) => r.data(),
            In::Tls(r) => r.data(),
        }
    }

    pub(crate) fn consume(&mut self, n: usize) {
        match self {
            In::Tcp(r) => r.consume(n),
            In::Tls(r) => r.consume(n),
        }
    }

    pub(crate) async fn fill(&mut self) -> Result<usize, Error> {
        match self {
            In::Tcp(r) => Ok(r.fill().await?),
            In::Tls(r) => Ok(r.fill().await?),
        }
    }
}

impl Out {
    pub(crate) fn write(&self, b: &[u8]) -> Result<(), Error> {
        match self {
            Out::Tcp(w) => Ok(w.write(b)?),
            Out::Tls(w) => Ok(w.write(b)?),
        }
    }

    pub(crate) fn write_with(
        &self,
        scratch: &mut Vec<u8>,
        len: usize,
        f: impl FnOnce(&mut [u8]),
    ) -> Result<(), Error> {
        match self {
            Out::Tcp(w) => Ok(w.write_with(len, f)?),
            Out::Tls(w) => {
                scratch.clear();
                scratch.resize(len, 0);
                f(scratch);
                Ok(w.write(scratch)?)
            }
        }
    }

    pub(crate) async fn flushed(&self) -> Result<(), Error> {
        match self {
            Out::Tcp(w) => Ok(w.flushed().await?),
            Out::Tls(w) => Ok(w.flushed().await?),
        }
    }

    pub(crate) async fn close(&self) -> Result<(), Error> {
        match self {
            Out::Tcp(w) => Ok(w.close().await?),
            Out::Tls(w) => Ok(w.close().await?),
        }
    }
}
