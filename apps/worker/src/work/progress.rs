//! Accumulate attempted work and report the best result and hash rate.

use super::Work;
#[cfg(feature = "opencl")]
use mainnet::diamond;
use sys::ToHex;

#[derive(Default, Clone)]
pub struct Progress {
    pub count: u128,
    best: Option<[u8; 32]>,
    digits: Option<([u8; 16], usize)>,
}

impl Progress {
    pub(super) fn block(&mut self, hash: [u8; 32]) {
        self.best = Some(self.best.unwrap_or(hash).min(hash));
    }
    pub(super) fn diamond(&mut self, digits: [u8; 16]) {
        let score = digits.iter().take_while(|&&c| c == b'0').count();
        if self.digits.is_none_or(|(_, old)| score > old) {
            self.digits = Some((digits, score))
        }
    }
    #[cfg(feature = "opencl")]
    pub fn record_batch(&mut self, work: &Work, best: [u8; 32], count: usize) {
        self.count += count as u128;
        match work {
            Work::Block { .. } => self.block(best),
            Work::Diamond { .. } => self.diamond(diamond::diamond_hash(&best)),
        }
    }
    pub fn add(&mut self, other: &Self) {
        self.count += other.count;
        if let Some(h) = other.best {
            self.best = Some(h.min(self.best.unwrap_or(h)))
        }
        if let Some((d, n)) = other.digits {
            if self.digits.is_none_or(|(_, old)| old < n) {
                self.digits = Some((d, n))
            }
        }
    }
    pub fn report(&self, line: &mut sys::display::Message, work: &Work, elapsed: f64, limit: u128) {
        use sys::display::write;
        let rate = self.count as f64 / elapsed;
        write!(
            line,
            "{} {}/{} {rate:.1} H/s",
            work.label(),
            self.count,
            limit
        );
        if let (Some(h), Work::Block { header, target, .. }) = (self.best, work) {
            let p = target
                .as_ref()
                .iter()
                .rev()
                .fold(1., |p, &b| (p + b as f64) / 256.);
            if let Ok(reward) = mainnet::params::block_reward_number(header.height) {
                write!(line, " ~{:.8} HAC/day", rate * 86400. * p * reward as f64);
            }
            write!(line, " best {}", h.to_hex());
        }
        if let Some((digits, n)) = self.digits {
            write!(
                line,
                " best {} ({n} zeros)",
                String::from_utf8_lossy(&digits)
            );
        }
    }
}
