use rand_core::{TryCryptoRng, TryRng};
use std::convert::Infallible;

const POOL: usize = 1024;

/// Operating-system randomness drawn up front, so the exchange never has to
/// handle a failure in the middle of a step.
pub struct SystemRng {
    pool: [u8; POOL],
    used: usize,
}

impl SystemRng {
    pub fn new() -> super::Result<Self> {
        let mut pool = [0; POOL];
        getrandom::fill(&mut pool).map_err(|_| super::Failed)?;
        Ok(Self { pool, used: 0 })
    }
}

impl Drop for SystemRng {
    fn drop(&mut self) {
        self.pool.fill(0);
    }
}

impl TryRng for SystemRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for byte in dst {
            if self.used == POOL {
                // A step needs well under one pool; refill only on rejection sampling.
                getrandom::fill(&mut self.pool).expect("operating system randomness");
                self.used = 0;
            }
            *byte = self.pool[self.used];
            self.pool[self.used] = 0;
            self.used += 1;
        }
        Ok(())
    }
}
impl TryCryptoRng for SystemRng {}
