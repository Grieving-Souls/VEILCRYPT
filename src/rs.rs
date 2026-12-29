//! Systematic Reed–Solomon over GF(256), generator polynomial roots α^0..α^(n-k-1),
//! primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
//!
//! Decoding is errors-and-erasures (Berlekamp–Massey + Chien search + Forney).
//! A codeword of length `n` with `k` data bytes corrects any pattern with
//! `2*e + s <= n - k`, where `e` is unknown errors and `s` known erasures.
//!
//! Polynomials are stored highest-degree-first.

#[derive(Debug, Clone)]
pub struct Rs {
    pub n: usize,
    pub k: usize,
    exp: [u8; 512],
    log: [u8; 256],
    gen: Vec<u8>,
}

fn make_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u32 = 1;
    for i in 0..255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11D;
        }
    }
    for i in 255..512 {
        exp[i] = exp[i - 255];
    }
    (exp, log)
}

impl Rs {
    pub fn new(n: usize, k: usize) -> Self {
        assert!((1..=255).contains(&n) && k >= 1 && k < n && n - k <= 254);
        let (exp, log) = make_tables();
        let rs = Rs { n, k, exp, log, gen: Vec::new() };
        let mut g = vec![1u8];
        for i in 0..(n - k) {
            g = rs.poly_mul(&g, &[1, rs.pow2(i)]);
        }
        Rs { gen: g, ..rs }
    }

    pub fn parity_len(&self) -> usize {
        self.n - self.k
    }

    #[inline]
    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            self.exp[self.log[a as usize] as usize + self.log[b as usize] as usize]
        }
    }

    #[inline]
    fn inv(&self, a: u8) -> u8 {
        debug_assert!(a != 0);
        self.exp[255 - self.log[a as usize] as usize]
    }

    #[inline]
    fn div(&self, a: u8, b: u8) -> u8 {
        if a == 0 {
            0
        } else {
            debug_assert!(b != 0);
            self.exp[(self.log[a as usize] as i32 + 255 - self.log[b as usize] as i32) as usize]
        }
    }

    #[inline]
    fn pow2(&self, p: usize) -> u8 {
        self.exp[p % 255]
    }

    fn poly_scale(&self, p: &[u8], s: u8) -> Vec<u8> {
        p.iter().map(|&c| self.mul(c, s)).collect()
    }

    fn poly_add(&self, a: &[u8], b: &[u8]) -> Vec<u8> {
        let (long, short) = if a.len() >= b.len() { (a, b) } else { (b, a) };
        let mut out = long.to_vec();
        let off = long.len() - short.len();
        for (i, &s) in short.iter().enumerate() {
            out[off + i] ^= s;
        }
        out
    }

    fn poly_mul(&self, a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; a.len() + b.len() - 1];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                out[i + j] ^= self.mul(x, y);
            }
        }
        out
    }

    fn poly_eval(&self, p: &[u8], x: u8) -> u8 {
        let mut y = p[0];
        for &c in &p[1..] {
            y = self.mul(y, x) ^ c;
        }
        y
    }

    fn poly_div(&self, a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut out = a.to_vec();
        let lead = b[0];
        for i in 0..(a.len() - b.len() + 1) {
            let coef = out[i];
            if coef != 0 {
                for j in 1..b.len() {
                    out[i + j] ^= self.mul(b[j], coef);
                }
            }
            let _ = lead;
        }
        out[a.len() - b.len() + 1..].to_vec()
    }

    /// Systematic encode: returns data || parity.
    pub fn encode(&self, data: &[u8]) -> Vec<u8> {
        assert_eq!(data.len(), self.k);
        let mut msg = data.to_vec();
        msg.extend(std::iter::repeat(0).take(self.parity_len()));
        let rem = self.poly_div(&msg, &self.gen);
        let off = self.parity_len() - rem.len();
        msg[self.k + off..].copy_from_slice(&rem);
        msg
    }

    fn syndromes(&self, cw: &[u8]) -> Vec<u8> {
        // index 0 is a padding zero; syndromes S_i = cw(α^i), i in 0..parity
        let mut s = vec![0u8; self.parity_len() + 1];
        for i in 0..self.parity_len() {
            s[i + 1] = self.poly_eval(cw, self.pow2(i));
        }
        s
    }

    /// Number of nonzero syndromes (0 for a clean codeword).
    pub fn syndrome_weight(&self, cw: &[u8]) -> usize {
        self.syndromes(cw).iter().filter(|&&s| s != 0).count()
    }

    fn errata_locator(&self, coef_pos: &[usize]) -> Vec<u8> {
        let mut loc = vec![1u8];
        for &p in coef_pos {
            loc = self.poly_mul(&loc, &[self.pow2(p), 1]);
        }
        loc
    }

    /// Berlekamp–Massey on a syndrome vector `[0, S_0, ..]`; returns the error
    /// locator (highest degree first, constant term 1) or None if too many errors.
    fn berlekamp_massey(&self, synd: &[u8], nsym: usize) -> Option<Vec<u8>> {
        let mut err_loc = vec![1u8];
        let mut old_loc = vec![1u8];
        let synd_shift = synd.len() - nsym; // = 1
        for i in 0..nsym {
            let kk = i + synd_shift;
            let mut delta = synd[kk];
            for j in 1..err_loc.len() {
                delta ^= self.mul(err_loc[err_loc.len() - 1 - j], synd[kk - j]);
            }
            old_loc.push(0);
            if delta != 0 {
                if old_loc.len() > err_loc.len() {
                    let new_loc = self.poly_scale(&old_loc, delta);
                    old_loc = self.poly_scale(&err_loc, self.inv(delta));
                    err_loc = new_loc;
                }
                err_loc = self.poly_add(&err_loc, &self.poly_scale(&old_loc, delta));
            }
        }
        while err_loc.len() > 1 && err_loc[0] == 0 {
            err_loc.remove(0);
        }
        let errs = err_loc.len() - 1;
        if errs * 2 > nsym {
            return None;
        }
        Some(err_loc)
    }

    /// Error locator for unknown errors, combined with the known erasure locator.
    fn find_error_locator(&self, synd: &[u8], erase_loc: Option<&[u8]>) -> Option<Vec<u8>> {
        let nsym = self.parity_len();
        match erase_loc {
            None => self.berlekamp_massey(synd, nsym),
            Some(g) => {
                let s = g.len() - 1;
                // Forney syndromes T_i = sum_j G_j S_{i+s-j}, i in 0..nsym-s
                let mut t = vec![0u8; nsym - s + 1];
                for i in 0..(nsym - s) {
                    let mut acc = 0u8;
                    for j in 0..=s {
                        let gj = g[s - j];
                        acc ^= self.mul(gj, synd[1 + i + s - j]);
                    }
                    t[i + 1] = acc;
                }
                let le = self.berlekamp_massey(&t, nsym - s)?;
                Some(self.poly_mul(g, &le))
            }
        }
    }

    fn find_errors(&self, err_loc: &[u8], nmess: usize) -> Option<Vec<usize>> {
        let errs = err_loc.len() - 1;
        let mut pos = Vec::with_capacity(errs);
        for i in 0..nmess {
            if self.poly_eval(err_loc, self.pow2(i)) == 0 {
                pos.push(nmess - 1 - i);
            }
        }
        if pos.len() != errs {
            None
        } else {
            Some(pos)
        }
    }

    fn correct_errata(&self, cw: &[u8], synd: &[u8], err_pos: &[usize]) -> Vec<u8> {
        // err_pos are wikiversity-style positions: 0 == last byte.
        let nmess = cw.len();
        let coef_pos: Vec<usize> = err_pos.iter().map(|&p| nmess - 1 - p).collect();
        let err_loc = self.errata_locator(&coef_pos);
        let synd_rev: Vec<u8> = synd.iter().rev().copied().collect();
        let prod = self.poly_mul(&synd_rev, &err_loc);
        let divisor = {
            let mut d = vec![1u8];
            d.extend(std::iter::repeat(0).take(err_loc.len()));
            d
        };
        let err_eval = self.poly_div(&prod, &divisor);
        let x: Vec<u8> = coef_pos.iter().map(|&l| self.pow2(l)).collect();
        let mut e = vec![0u8; nmess];
        for i in 0..x.len() {
            let xi = x[i];
            let xi_inv = self.inv(xi);
            let mut prime = 1u8;
            for j in 0..x.len() {
                if j != i {
                    prime = self.mul(prime, 1 ^ self.mul(xi_inv, x[j]));
                }
            }
            let mut y = self.poly_eval(&err_eval, xi_inv);
            y = self.mul(xi, y);
            e[err_pos[i]] = self.div(y, prime);
        }
        let mut out = cw.to_vec();
        for (o, ev) in out.iter_mut().zip(e) {
            *o ^= ev;
        }
        out
    }

    /// Decode a codeword. `erasures` are 0-based byte indices known to be unreliable.
    /// Returns the corrected codeword (first `k` bytes are data) or None if uncorrectable.
    pub fn decode(&self, cw: &[u8], erasures: &[usize]) -> Option<Vec<u8>> {
        if cw.len() != self.n {
            return None;
        }
        let synd = self.syndromes(cw);
        if synd.iter().all(|&s| s == 0) && erasures.is_empty() {
            return Some(cw.to_vec());
        }
        if erasures.len() > self.parity_len() {
            return None;
        }
        let erase_coef: Vec<usize> = erasures.iter().map(|&i| cw.len() - 1 - i).collect();
        let erase_loc = if erasures.is_empty() { None } else { Some(self.errata_locator(&erase_coef)) };
        let err_loc = self.find_error_locator(&synd, erase_loc.as_deref())?;
        let err_loc_rev: Vec<u8> = err_loc.iter().rev().copied().collect();
        // Both erasures and Chien results are 0-based byte indices from the start.
        let mut positions: Vec<usize> = erasures.to_vec();
        if let Some(mut e) = self.find_errors(&err_loc_rev, cw.len()) {
            positions.append(&mut e);
        }
        positions.sort_unstable();
        positions.dedup();
        if positions.len() > self.parity_len() {
            return None;
        }
        let fixed = self.correct_errata(cw, &synd, &positions);
        if self.syndromes(&fixed).iter().all(|&s| s == 0) {
            Some(fixed)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flip(cw: &mut [u8], idx: usize) {
        cw[idx] ^= 0x5A;
    }

    #[test]
    fn roundtrip_clean() {
        let rs = Rs::new(255, 191);
        let data: Vec<u8> = (0..191u32).map(|i| i as u8).collect();
        let cw = rs.encode(&data);
        assert_eq!(rs.decode(&cw, &[]).unwrap(), cw);
    }

    #[test]
    fn corrects_up_to_t_random_errors() {
        let rs = Rs::new(255, 191);
        let mut seed = 0x12345678u32;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for _ in 0..50 {
            let data: Vec<u8> = (0..191).map(|_| rnd() as u8).collect();
            let mut cw = rs.encode(&data);
            let mut idxs: Vec<usize> = (0..255).collect();
            for i in (1..idxs.len()).rev() {
                idxs.swap(i, (rnd() as usize) % (i + 1));
            }
            for &i in &idxs[..32] {
                flip(&mut cw, i);
            }
            let out = rs.decode(&cw, &[]).expect("must correct 32 errors");
            assert_eq!(&out[..191], &data[..]);
        }
    }

    #[test]
    fn corrects_errors_and_erasures() {
        let rs = Rs::new(255, 191);
        let data: Vec<u8> = (0..191u32).map(|i| (i * 7) as u8).collect();
        let mut cw = rs.encode(&data);
        for &i in &[3, 50, 120, 200, 250] {
            flip(&mut cw, i);
        }
        for &i in &[10, 11, 60, 61, 130, 131, 254] {
            flip(&mut cw, i);
        }
        let erasures = vec![10usize, 60, 130, 254, 7, 8, 9];
        let out = rs.decode(&cw, &erasures).unwrap();
        assert_eq!(&out[..191], &data[..]);
    }

    #[test]
    fn corrects_only_erasures() {
        let rs = Rs::new(255, 191);
        let data = vec![7u8; 191];
        let mut cw = rs.encode(&data);
        let erasures: Vec<usize> = (0..64).map(|i| i * 3).collect();
        for &i in &erasures {
            flip(&mut cw, i);
        }
        let out = rs.decode(&cw, &erasures).unwrap();
        assert_eq!(&out[..191], &data[..]);
    }

    #[test]
    fn fails_beyond_capacity() {
        let rs = Rs::new(255, 191);
        let data = vec![9u8; 191];
        let mut cw = rs.encode(&data);
        for i in 0..40 {
            flip(&mut cw, i * 6);
        }
        assert!(rs.decode(&cw, &[]).is_none());
    }

    #[test]
    fn bootstrap_code_has_large_margin() {
        let rs = Rs::new(255, 48);
        let data: Vec<u8> = (0..48u32).map(|i| i as u8).collect();
        let mut cw = rs.encode(&data);
        for i in 0..100 {
            flip(&mut cw, i * 2 + 1);
        }
        let out = rs.decode(&cw, &[]).unwrap();
        assert_eq!(&out[..48], &data[..]);
    }
}
