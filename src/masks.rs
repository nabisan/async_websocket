use std::fs::File;
use std::io::{self, Read};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Masks {
    #[default]
    Os,
    Seeded(u64),
}

const POOL: usize = 4096;

pub(crate) enum Source {
    Os {
        file: File,
        pool: Box<[u8; POOL]>,
        at: usize,
    },
    Seeded(u64),
}

impl Source {
    pub(crate) fn new(m: Masks) -> io::Result<Source> {
        Ok(match m {
            Masks::Os => Source::Os {
                file: File::open("/dev/urandom")?,
                pool: Box::new([0; POOL]),
                at: POOL,
            },
            Masks::Seeded(s) => Source::Seeded(s),
        })
    }

    pub(crate) fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
        match self {
            Source::Os { file, pool, at } => {
                for b in out {
                    if *at == POOL {
                        file.read_exact(&mut pool[..])?;
                        *at = 0;
                    }
                    *b = pool[*at];
                    *at += 1;
                }
            }
            Source::Seeded(state) => {
                for chunk in out.chunks_mut(8) {
                    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                    let mut z = *state;
                    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                    z ^= z >> 31;
                    chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
                }
            }
        }
        Ok(())
    }
}
