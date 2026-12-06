use crate::close::Code;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl Op {
    fn bits(self) -> u8 {
        match self {
            Op::Continuation => 0x0,
            Op::Text => 0x1,
            Op::Binary => 0x2,
            Op::Close => 0x8,
            Op::Ping => 0x9,
            Op::Pong => 0xa,
        }
    }

    fn of_bits(b: u8) -> Option<Op> {
        Some(match b {
            0x0 => Op::Continuation,
            0x1 => Op::Text,
            0x2 => Op::Binary,
            0x8 => Op::Close,
            0x9 => Op::Ping,
            0xa => Op::Pong,
            _ => return None,
        })
    }

    pub(crate) fn is_control(self) -> bool {
        matches!(self, Op::Close | Op::Ping | Op::Pong)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) fin: bool,
    pub(crate) op: Op,
    pub(crate) mask: Option<[u8; 4]>,
    pub(crate) len: usize,
    pub(crate) size: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Parse {
    Need,
    Header(Header),
    Bad(Code, &'static str),
}

pub(crate) const MAX_HEADER: usize = 14;
pub(crate) const MAX_CONTROL: usize = 125;

pub(crate) fn parse(b: &[u8], masked: bool, max: usize) -> Parse {
    if b.len() < 2 {
        return Parse::Need;
    }
    if b[0] & 0x70 != 0 {
        return Parse::Bad(Code::PROTOCOL, "reserved bits set");
    }
    let Some(op) = Op::of_bits(b[0] & 0x0f) else {
        return Parse::Bad(Code::PROTOCOL, "reserved opcode");
    };
    let fin = b[0] & 0x80 != 0;
    match (b[1] & 0x80 != 0, masked) {
        (false, true) => return Parse::Bad(Code::PROTOCOL, "unmasked frame from client"),
        (true, false) => return Parse::Bad(Code::PROTOCOL, "masked frame from server"),
        _ => {}
    }
    let (len, at) = match b[1] & 0x7f {
        126 if b.len() < 4 => return Parse::Need,
        126 => (u64::from(u16::from_be_bytes([b[2], b[3]])), 4),
        127 if b.len() < 10 => return Parse::Need,
        127 => {
            let n = u64::from_be_bytes([b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9]]);
            if n >> 63 != 0 {
                return Parse::Bad(Code::PROTOCOL, "length top bit set");
            }
            (n, 10)
        }
        n => (u64::from(n), 2),
    };
    if op.is_control() {
        if !fin {
            return Parse::Bad(Code::PROTOCOL, "fragmented control frame");
        }
        if len > MAX_CONTROL as u64 {
            return Parse::Bad(Code::PROTOCOL, "control frame over 125 bytes");
        }
    }
    let Some(len) = usize::try_from(len).ok().filter(|&n| n <= max) else {
        return Parse::Bad(Code::TOO_BIG, "message over max_message");
    };
    let size = at + if masked { 4 } else { 0 };
    if b.len() < size {
        return Parse::Need;
    }
    let mask = masked.then(|| [b[at], b[at + 1], b[at + 2], b[at + 3]]);
    Parse::Header(Header {
        fin,
        op,
        mask,
        len,
        size,
    })
}

pub(crate) fn header(
    out: &mut [u8; MAX_HEADER],
    fin: bool,
    op: Op,
    mask: Option<[u8; 4]>,
    len: usize,
) -> usize {
    out[0] = u8::from(fin) << 7 | op.bits();
    let m = if mask.is_some() { 0x80 } else { 0 };
    let mut at = match u16::try_from(len) {
        Ok(n) if n < 126 => {
            out[1] = m | u8::try_from(n).expect("below 126");
            2
        }
        Ok(n) => {
            out[1] = m | 0x7e;
            out[2..4].copy_from_slice(&n.to_be_bytes());
            4
        }
        Err(_) => {
            out[1] = m | 0x7f;
            out[2..10].copy_from_slice(&(len as u64).to_be_bytes());
            10
        }
    };
    if let Some(k) = mask {
        out[at..at + 4].copy_from_slice(&k);
        at += 4;
    }
    at
}

pub(crate) fn unmask(buf: &mut [u8], key: [u8; 4]) {
    let k = u32::from_ne_bytes(key);
    let (words, rest) = buf.as_chunks_mut::<4>();
    for w in words {
        *w = (u32::from_ne_bytes(*w) ^ k).to_ne_bytes();
    }
    for (b, m) in rest.iter_mut().zip(key) {
        *b ^= m;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(op: Op, fin: bool, mask: Option<[u8; 4]>, len: usize) {
        let mut h = [0u8; MAX_HEADER];
        let n = header(&mut h, fin, op, mask, len);
        for cut in 0..n {
            assert_eq!(
                parse(&h[..cut], mask.is_some(), usize::MAX),
                Parse::Need,
                "{len} {cut}"
            );
        }
        assert_eq!(
            parse(&h[..n], mask.is_some(), usize::MAX),
            Parse::Header(Header {
                fin,
                op,
                mask,
                len,
                size: n
            })
        );
    }

    #[test]
    fn lengths_at_every_boundary() {
        for len in [0, 1, 125, 126, 127, 65535, 65536, 1 << 40] {
            for mask in [None, Some([1, 2, 3, 4])] {
                round_trip(Op::Binary, true, mask, len);
                round_trip(Op::Continuation, false, mask, len);
            }
        }
        round_trip(Op::Ping, true, None, 125);
    }

    #[test]
    fn violations() {
        let bad = |b: &[u8], masked| match parse(b, masked, 1000) {
            Parse::Bad(c, why) => (c.0, why),
            p => panic!("{p:?}"),
        };
        assert_eq!(bad(&[0xc1, 0], false).1, "reserved bits set");
        assert_eq!(bad(&[0x83, 0], false).1, "reserved opcode");
        assert_eq!(bad(&[0x8b, 0], false).1, "reserved opcode");
        assert_eq!(bad(&[0x81, 0], true).1, "unmasked frame from client");
        assert_eq!(bad(&[0x81, 0x80], false).1, "masked frame from server");
        assert_eq!(bad(&[0x09, 0], false).1, "fragmented control frame");
        assert_eq!(
            bad(&[0x89, 126, 0, 126], false).1,
            "control frame over 125 bytes"
        );
        assert_eq!(
            bad(&[0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0], false).1,
            "length top bit set"
        );
        assert_eq!(
            bad(&[0x82, 126, 0x03, 0xe9], false),
            (1009, "message over max_message")
        );
    }

    #[test]
    fn unmask_is_its_own_inverse() {
        let src: Vec<u8> = (0..=255).collect();
        for len in 0..12 {
            let mut b = src[..len].to_vec();
            unmask(&mut b, [9, 8, 7, 6]);
            let want: Vec<u8> = src[..len]
                .iter()
                .zip([9u8, 8, 7, 6].iter().cycle())
                .map(|(a, k)| a ^ k)
                .collect();
            assert_eq!(b, want);
            unmask(&mut b, [9, 8, 7, 6]);
            assert_eq!(b, &src[..len]);
        }
    }
}
