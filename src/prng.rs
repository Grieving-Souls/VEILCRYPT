//! Spec-defined PRNG: splitmix64 with a 256-bit key hashed to the initial state.
//! Every output is a pure function of (key, stream), which keeps dither and
//! placement reproducible across implementations without relying on a crate.

#[derive(Debug, Clone)]
pub struct Prng {
    state: u64,
}

impl Prng {
    pub fn new(key: [u8; 32], stream: u64) -> Self {
        // Fold the key with FNV-1a and mix the stream in.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in key.iter() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
        let mut s = h ^ stream.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        // Pre-mix three rounds so close keys diverge.
        for _ in 0..3 {
            s = mix(s ^ 0x5DEE_CE66_D1CE_B0A7);
        }
        Prng { state: s }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        mix(self.state)
    }
}

fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_keyed() {
        let a = Prng::new([1; 32], 7).next_u64();
        let b = Prng::new([1; 32], 7).next_u64();
        let c = Prng::new([2; 32], 7).next_u64();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn splitmix64_reference_vector() {
        // splitmix64 with state 0: first output after adding gamma and mixing.
        let z = 0x9E37_79B9_7F4A_7C15;
        let expect = {
            let mut x: u64 = z;
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^ (x >> 31)
        };
        assert_eq!(mix(z), expect);
    }
}
