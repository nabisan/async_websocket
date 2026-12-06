use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Code(pub u16);

impl Code {
    pub const NORMAL: Code = Code(1000);
    pub const GOING_AWAY: Code = Code(1001);
    pub const PROTOCOL: Code = Code(1002);
    pub const UNSUPPORTED: Code = Code(1003);
    pub const NO_STATUS: Code = Code(1005);
    pub const ABNORMAL: Code = Code(1006);
    pub const BAD_DATA: Code = Code(1007);
    pub const POLICY: Code = Code(1008);
    pub const TOO_BIG: Code = Code(1009);
    pub const EXTENSION: Code = Code(1010);
    pub const INTERNAL: Code = Code(1011);

    pub fn sendable(self) -> bool {
        matches!(self.0, 1000..=1003 | 1007..=1014 | 3000..=4999)
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Local,
    Peer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Close {
    pub code: Code,
    pub reason: String,
    pub by: Side,
}

impl fmt::Display for Close {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let by = match self.by {
            Side::Local => "local",
            Side::Peer => "peer",
        };
        write!(f, "closed by {by}: {} {:?}", self.code, self.reason)
    }
}
