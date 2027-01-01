//! VeilCrypt library: embed/extract/inspect built from the envelope, framing, and
//! image signal layers. The CLI is a thin wrapper over this module.

pub mod envelope;
pub mod error;
pub mod frame;
pub mod jpeg_signal;
pub mod keys;
pub mod prng;
pub mod rs;
pub mod tui;
pub mod util;

use crate::error::{Error, ErrorKind, Result};
use crate::frame::{decode_bootstrap, decode_frame, encode_bootstrap, Bootstrap, Profile, CODE_KS, FRAME_HEADER_LEN, RS_N};
use crate::jpeg_signal::{decode_source, slot_deltas, Carrier, Grid, SLOTS_PER_BLOCK};
use envelope::Recipient;
use zeroize::Zeroizing;

pub const MIN_PASSPHRASE_LEN: usize = 8;
pub const MAX_PASSPHRASE_LEN: usize = 1024;
/// Embed-time verification of an ungated (strong) carrier: a freshly written
/// carrier must decode with at most this fraction of the RS budget used.
pub const VERIFY_MAX_LOAD: f64 = 0.25;
/// Gated carriers skip positions by design, so their budget is mostly spent on
/// erasures before any transform; the read-back must leave this much spare.
pub const VERIFY_GATED_MAX_LOAD: f64 = 0.9;
/// Fraction of the erasure budget the embedder may plan to use. The rest is
/// left for positions the reader gates differently after a transform.
pub const PLAN_BUDGET: f64 = 0.8;
/// Coverage hypotheses (percent of most textured blocks) for reading the
/// bootstrap before its own coverage byte is known.
pub const BOOT_COVERAGES: [u8; 4] = [100, 50, 30, 15];
/// Coverage hypotheses used by the header scan.
pub const SCAN_COVERAGES: [u8; 2] = [100, 40];
/// Uniform gain hypotheses for reading the bootstrap before per-slot gains
/// exist: attenuated (resize, blur) and amplified (sharpening) carriers.
pub const BOOT_GAINS: [f32; 5] = [1.0, 0.8, 0.65, 1.5, 2.2];
/// Maximum payload repetition per profile (the minimum is `Profile::repeats`).
pub const MAX_REPEATS: usize = frame::MAX_REPEATS;

/// Output container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Jpeg,
    Png,
}

impl OutputFormat {
    pub fn from_name(name: &str) -> Result<OutputFormat> {
        match name {
            "jpg" | "jpeg" => Ok(OutputFormat::Jpeg),
            "png" => Ok(OutputFormat::Png),
            _ => Err(Error::new(ErrorKind::InvalidParameters, "format must be jpg or png")),
        }
    }

    pub fn is_jpeg(name: &str) -> bool {
        matches!(name.to_ascii_lowercase().as_str(), "jpg" | "jpeg")
    }
}

#[derive(Debug, Clone)]
pub struct InspectReport {
    pub width: u32,
    pub height: u32,
    pub blocks: usize,
    pub payload_positions: usize,
    /// Fraction of blocks that pass the perceptual gate.
    pub usable_fraction: f32,
    /// Maximum compressed-message bytes per profile.
    pub capacity_invisible: usize,
    pub capacity_strong: usize,
    pub capacity_whatsapp: usize,
    pub bootstrap: Option<Bootstrap>,
}

/// Where the canonical grid was found in the received image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    /// Block offset of the canonical grid inside the received grid (crop/pad).
    pub dx: isize,
    pub dy: isize,
    /// Dihedral orientation applied to the received image before reading.
    pub orientation: u8,
}

/// Result of locating the bootstrap: everything needed to read the frame.
pub struct Located {
    pub bootstrap: Bootstrap,
    pub profile: Profile,
    pub grid: Grid,
    pub geom: Geometry,
    /// Per-slot attenuation estimated from the bootstrap pilot.
    pub gains: [f32; SLOTS_PER_BLOCK],
    pub reliable: [bool; SLOTS_PER_BLOCK],
}

/// Slots are usable when their bootstrap lattice fit is at least this.
pub const SLOT_MIN_FIT: f32 = jpeg_signal::SLOT_MIN_FIT;

fn check_dimensions(car: &Carrier) -> Result<()> {
    if car.bw < jpeg_signal::MIN_BLOCKS || car.bh < jpeg_signal::MIN_BLOCKS || car.total_positions() <= frame::BOOTSTRAP_CHIPS {
        return Err(Error::new(ErrorKind::Capacity, format!("image must be at least {}x{} pixels", jpeg_signal::MIN_BLOCKS * 8, jpeg_signal::MIN_BLOCKS * 8)));
    }
    Ok(())
}

/// Bootstrap copies that can actually carry chips, per coded byte, under
/// the perceptual gate. Returns (bytes with no copy, mean copies).
fn bootstrap_gate(car: &Carrier, usable: &[bool]) -> (usize, f32) {
    let mut copies = vec![0usize; RS_N];
    for &(b, _s, i) in car.bootstrap_positions().iter() {
        if usable[b] {
            copies[i / 8] += 1;
        }
    }
    let missing = copies.iter().filter(|&&c| c == 0).count();
    let mean = copies.iter().sum::<usize>() as f32 / copies.len().max(1) as f32;
    (missing, mean)
}

/// Code rate and repetition candidates for a frame, in preference order:
/// smallest repetition first (fewest chips), then the highest code rate whose
/// erasure budget covers the blocks the gate skips with a safety margin.
fn coding_candidates(frame_len: usize, usable: &[bool], pattern: &[bool], min_repeats: usize) -> Vec<(usize, usize, usize)> {
    let total = pattern.iter().filter(|&&p| !p).count();
    let usable_count = usable.iter().zip(pattern.iter()).filter(|(&u, &p)| u && !p).count();
    let u = usable_count as f64 / total.max(1) as f64;
    let mut out = Vec::new();
    for repeats in min_repeats..=MAX_REPEATS {
        for &k in CODE_KS.iter() {
            let walk = Profile::codewords(frame_len, k) * RS_N * repeats;
            if walk > total {
                continue;
            }
            let budget = (RS_N - k) as f64 / RS_N as f64;
            if (1.0 - u).powi(repeats as i32) <= PLAN_BUDGET * budget {
                out.push((k, repeats, walk));
            }
        }
    }
    out
}

/// Preferred (code, repetition) for a frame, or None when no candidate fits.
fn plan_coding(frame_len: usize, usable: &[bool], pattern: &[bool], min_repeats: usize) -> Option<(usize, usize, usize)> {
    coding_candidates(frame_len, usable, pattern, min_repeats).into_iter().next()
}

/// Largest per-codeword erasure load (fraction of the RS budget) the reader
/// will see for a placement, given the blocks that stay readable.
fn frame_load(bootstrap: &Bootstrap, walk: &[usize], readable: &[bool]) -> f64 {
    let repeats = bootstrap.repeats as usize;
    let ncw = Profile::codewords(bootstrap.frame_len as usize, bootstrap.k());
    let mut worst = 0.0f64;
    for c in 0..ncw {
        let mut erased = 0usize;
        for j in 0..RS_N {
            let lin = j * ncw + c;
            let mut present = false;
            for r in 0..repeats {
                if readable[walk[lin * repeats + r]] {
                    present = true;
                }
            }
            if !present {
                erased += 1;
            }
        }
        worst = worst.max(erased as f64 / (RS_N - bootstrap.k()) as f64);
    }
    worst
}

/// Capacity in compressed-message bytes for a usable-block map.
fn capacity_bytes(usable: &[bool], pattern: &[bool], min_repeats: usize) -> usize {
    // Probe with a one-byte message: the frame overhead is fixed, so the
    // capacity is found by doubling until planning fails.
    let mut lo = 1usize;
    let mut hi = 1usize << 20;
    while lo < hi {
        let mid = (lo + hi + 1) / 2;
        let frame_len = FRAME_HEADER_LEN + envelope::ENVELOPE_OVERHEAD + mid;
        if plan_coding(frame_len, usable, pattern, min_repeats).is_some() {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// Build the grid for one geometry candidate.
fn candidate_grid(car: &Carrier, o: u8, bw_c: usize, bh_c: usize, sx: f32, sy: f32, phase: (f32, f32)) -> Grid {
    let (plane, pw, ph) = jpeg_signal::orient(&car.y, car.w, car.h, o);
    if sx == 1.0 && sy == 1.0 && phase == (0.0, 0.0) && bw_c * 8 <= pw && bh_c * 8 <= ph {
        return Grid::from_luma(&plane, pw, bw_c, bh_c);
    }
    let (y, present) = jpeg_signal::resample(&plane, pw, ph, bw_c, bh_c, sx, sy, phase);
    Grid::with_present(&y, bw_c, bh_c, present)
}

/// Gate thresholds the reader tries, in order, for gated carriers. The
/// embedder used 1.0; a transformed image shifts magnitudes, so slightly
/// lower thresholds are tried before giving up on the gate.
fn frame_chips(grid: &Grid, bootstrap: &Bootstrap, _profile: Profile, deltas: &[f32; SLOTS_PER_BLOCK], dx: isize, dy: isize, gains: &[f32; SLOTS_PER_BLOCK], _reliable: &[bool; SLOTS_PER_BLOCK], gate: Option<&[bool]>) -> Result<(Vec<Option<frame::SoftChip>>, usize, usize)> {
    let frame_len = bootstrap.frame_len as usize;
    let repeats = bootstrap.repeats as usize;
    let k = bootstrap.k();
    if repeats == 0 || repeats > 16 {
        return Err(Error::new(ErrorKind::UncorrectableSignal, "bootstrap repetition out of bounds"));
    }
    let needed = Profile::chips_for(frame_len, repeats, k);
    let available = (grid.bw * grid.bh - jpeg_signal::pattern_block_count(grid.bw, grid.bh)) * 8;
    if frame_len < FRAME_HEADER_LEN + envelope::ENVELOPE_OVERHEAD || needed > available {
        return Err(Error::new(ErrorKind::UncorrectableSignal, "bootstrap frame length out of bounds"));
    }
    let ncw = Profile::codewords(frame_len, k);
    let canon = (bootstrap.blocks_w as usize, bootstrap.blocks_h as usize);
    // The payload keeps every slot: marginal slots are handled far better by the
    // decoder's confidence cascade (erasures only where a codeword needs them)
    // than by discarding whole slots up front.
    let chips = grid.payload_chips(&bootstrap.prng_key(), needed, repeats, deltas, canon, dx, dy, gains, gate);
    Ok((chips, ncw, repeats))
}

/// Read the frame at a located geometry. Unity gains are tried first (every
/// intact or merely recompressed carrier); the pilot-estimated gains are the
/// fallback for attenuated or amplified carriers. The frame CRC decides, so a
/// wrong hypothesis can never turn a readable carrier into an unreadable one.
fn decode_at(grid: &Grid, bootstrap: &Bootstrap, profile: Profile, gains: &[f32; SLOTS_PER_BLOCK], _reliable: &[bool; SLOTS_PER_BLOCK], dx: isize, dy: isize) -> Result<Vec<u8>> {
    let deltas = slot_deltas(profile.delta);
    let unity = [1.0f32; SLOTS_PER_BLOCK];
    let mut last_err = None;
    // The gate is a rank (the bootstrap's coverage), which transforms preserve;
    // reading everything is the last resort.
    let mask = grid.rank_mask(bootstrap.coverage);
    for gate in [Some(&mask[..]), None] {
        for g in [&unity, gains] {
            let (chips, ncw, repeats) = frame_chips(grid, bootstrap, profile, &deltas, dx, dy, g, &[true; SLOTS_PER_BLOCK], gate)?;
            match decode_frame(&chips, ncw, repeats, bootstrap.k()) {
                Ok((frame, _)) => return Ok(frame),
                Err(e) => last_err = Some(e),
            }
        }
    }
    Err(last_err.unwrap_or_else(|| Error::new(ErrorKind::UncorrectableSignal, "frame not decoded")))
}

/// Absolute block offsets consistent with a sub-tile-relative offset.
fn absolute_shifts(ox: usize, oy: usize, canon: (usize, usize), grid: (usize, usize)) -> Vec<(isize, isize)> {
    let mut xs = Vec::new();
    let mut ys = Vec::new();
    let t = frame::SUB_TILE as isize;
    for k in -(canon.0 as isize / t + 2)..=(grid.0 as isize / t + 2) {
        let dx = ox as isize + k * t;
        if dx > -(canon.0 as isize) && dx < grid.0 as isize {
            xs.push(dx);
        }
        let dy = oy as isize + k * t;
        if dy > -(canon.1 as isize) && dy < grid.1 as isize {
            ys.push(dy);
        }
    }
    let mut v: Vec<(isize, isize)> = xs.into_iter().flat_map(|dx| ys.iter().map(move |&dy| (dx, dy))).collect();
    v.sort_by_key(|(dx, dy)| dx.abs() + dy.abs());
    v.truncate(48);
    v
}

/// Best sub-pixel phase for an integer shift, found separably (x then y) from
/// the blocks that hold the known header chips.
fn refine_phase(plane: &[f32], pw: usize, ph: usize, bw_c: usize, bh_c: usize, sx: f32, sy: f32, shift: (isize, isize), deltas: &[f32; SLOTS_PER_BLOCK], centre: (f32, f32)) -> (f32, f32, u32) {
    let mut best_x = (0u32, 0f32);
    for k in -5..=5isize {
        let px = k as f32 * 0.25;
        let sc = SCAN_COVERAGES.iter().map(|&c| jpeg_signal::known_score(plane, pw, ph, bw_c, bh_c, sx, sy, (centre.0 + px, centre.1), shift, deltas, c)).fold(0u32, u32::max);
        if sc > best_x.0 {
            best_x = (sc, px);
        }
    }
    let mut best_y = (best_x.0, 0f32);
    for k in -5..=5isize {
        let py = k as f32 * 0.25;
        let sc = SCAN_COVERAGES.iter().map(|&c| jpeg_signal::known_score(plane, pw, ph, bw_c, bh_c, sx, sy, (centre.0 + best_x.1, centre.1 + py), shift, deltas, c)).fold(0u32, u32::max);
        if sc > best_y.0 {
            best_y = (sc, py);
        }
    }
    (best_x.1, best_y.1, best_y.0)
}

/// Offset candidates of one grid: the best header-chip scores (clean and
/// merely recompressed carriers) united with the best cheap lattice fits
/// (amplified or attenuated carriers, whose header chips look random at unity gain).
fn scan_offsets(grid: &Grid, deltas: &[f32; SLOTS_PER_BLOCK], keep: usize, masks: &[Vec<bool>]) -> Vec<(usize, usize)> {
    let header_at = |ox: usize, oy: usize| masks.iter().map(|m| frame::known_score(&grid.known_chips(ox, oy, deltas, Some(m)))).fold(0u32, u32::max);
    let mut by_header: Vec<(u32, usize, usize)> = Vec::new();
    for oy in 0..frame::SUB_TILE {
        for ox in 0..frame::SUB_TILE {
            // Both gate hypotheses: gated carriers keep only textured copies,
            // strong carriers keep all of them.
            let header = header_at(ox, oy);
            if header >= frame::KNOWN_CHIPS as u32 * 5 / 8 {
                by_header.push((header, ox, oy));
            }
        }
    }
    by_header.sort_by(|a, b| b.0.cmp(&a.0));
    by_header.truncate(keep);
    // A clean header is conclusive; only otherwise pay for the fit scan.
    let conclusive = by_header.first().map_or(false, |h| h.0 >= frame::KNOWN_CHIPS as u32 * 11 / 12);
    let out: Vec<(usize, usize)> = by_header.into_iter().map(|(_, ox, oy)| (ox, oy)).collect();
    if conclusive {
        return out;
    }
    let mut by_fit: Vec<(f32, usize, usize)> = (0..frame::SUB_TILE)
        .flat_map(|oy| (0..frame::SUB_TILE).map(move |ox| (masks.iter().map(|m| grid.quick_fit(ox, oy, deltas, Some(m))).fold(0f32, f32::max), ox, oy)))
        .collect();
    by_fit.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    by_fit.truncate(keep);
    let mut out = out;
    for (_, ox, oy) in by_fit {
        if !out.contains(&(ox, oy)) {
            out.push((ox, oy));
        }
    }
    out
}

/// Try one geometry candidate: scan sub-tile offsets (and sub-pixel phase),
/// decode the bootstrap, then resolve the absolute offset with the frame CRC.
fn try_geometry(car: &Carrier, o: u8, bw_c: usize, bh_c: usize, sx: f32, sy: f32, phase: (f32, f32)) -> Result<Located> {
    let debug = std::env::var_os("VC_DEBUG").is_some();
    let grid0 = candidate_grid(car, o, bw_c, bh_c, sx, sy, phase);
    if grid0.bw < jpeg_signal::MIN_BLOCKS || grid0.bh < jpeg_signal::MIN_BLOCKS {
        return Err(Error::new(ErrorKind::BootstrapMissing, "grid too small"));
    }
    for profile in Profile::ALL {
        let deltas = slot_deltas(profile.delta);
        // Stage 1: header-chip scan over all sub-tile offsets.
        let masks: Vec<Vec<bool>> = SCAN_COVERAGES.iter().map(|&c| grid0.rank_mask(c)).collect();
        let shortlist = scan_offsets(&grid0, &deltas, 16, &masks);
        // Stage 2: rank by the gain-aware lattice fit of all bootstrap chips.
        let mut ranked: Vec<(f32, usize, usize)> = shortlist
            .iter()
            .map(|&(ox, oy)| {
                let cheap = masks.iter().map(|m| grid0.unity_fit(ox, oy, &deltas, Some(m))).fold(0f32, f32::max);
                (cheap, ox, oy)
            })
            .collect();
        ranked.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        ranked.truncate(8);
        let mut ranked: Vec<(f32, usize, usize)> = ranked
            .into_iter()
            .map(|(cheap, ox, oy)| (masks.iter().map(|m| grid0.pilot_fit(ox, oy, &deltas, Some(m))).fold(0f32, f32::max).max(cheap - 0.05), ox, oy))
            .collect();
        ranked.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        ranked.truncate(3);
        let candidates: Vec<(usize, usize)> = ranked.iter().map(|&(_, ox, oy)| (ox, oy)).collect();
        if debug && !candidates.is_empty() {
            eprintln!("candidates o={o} {bw_c}x{bh_c} s=({sx:.3},{sy:.3}): fit {:?}", ranked.iter().take(3).map(|r| format!("{:.3}", r.0)).collect::<Vec<_>>());
        }
        let mut grid = grid0.clone();
        for (ox, oy) in candidates {
            let shift = (ox as isize, oy as isize);
            let mut used_phase = phase;
            // A candidate whose header is not clean may sit on a sub-pixel offset
            // (crop by a fraction of a block): separable phase search over a
            // small window at 0.25 px resolution.
            let header = masks.iter().map(|m| frame::known_score(&grid.known_chips(ox, oy, &deltas, Some(m)))).fold(0u32, u32::max);
            if header < frame::KNOWN_CHIPS as u32 - 2 {
                let (plane, pw, ph) = jpeg_signal::orient(&car.y, car.w, car.h, o);
                let (px, py, refined) = refine_phase(&plane, pw, ph, bw_c, bh_c, sx, sy, shift, &deltas, phase);
                if refined >= header + 6 && refined >= frame::KNOWN_CHIPS as u32 * 5 / 6 {
                    used_phase = (phase.0 + px, phase.1 + py);
                    grid = candidate_grid(car, o, bw_c, bh_c, sx, sy, used_phase);
                }
            }
            if debug {
                eprintln!("try o={o} {bw_c}x{bh_c} s=({sx:.4},{sy:.4}) phase={used_phase:?} {}: offset ({ox},{oy}) header {header}/{}", profile.name, frame::KNOWN_CHIPS);
            }
            // The bootstrap is read under (coverage, uniform gain) hypotheses:
            // its own coverage byte is not known yet, and a transform may have
            // attenuated or amplified the lattice. Its CRC picks the right one.
            let mut found: Option<Bootstrap> = None;
            'outer: for &cov in BOOT_COVERAGES.iter() {
                let mask = grid.rank_mask(cov);
                for g in BOOT_GAINS {
                    let chips = grid.bootstrap_chips_at_gain(shift.0 as usize, shift.1 as usize, &deltas, g, Some(&mask));
                    if let Ok((bs, _)) = decode_bootstrap(&chips) {
                        found = Some(bs);
                        break 'outer;
                    }
                }
            }
            let bs = match found {
                Some(v) => v,
                None => {
                    if debug {
                        eprintln!("bootstrap decode failed at ({},{}) {}", shift.0, shift.1, profile.name);
                    }
                    continue;
                }
            };
            let (gains, fit) = grid.estimate_slots(shift.0 as usize, shift.1 as usize, &deltas, None);
            // The bootstrap names the profile. An amplified invisible carrier can
            // look like a strong one under the search, so re-estimate the gains
            // for the profile it declares before reading the frame.
            let profile = Profile::from_id(bs.profile)?;
            let reliable: [bool; SLOTS_PER_BLOCK] = std::array::from_fn(|s| fit[s] >= SLOT_MIN_FIT);
            let (cbw, cbh) = (bs.blocks_w as usize, bs.blocks_h as usize);
            // The canonical grid must be consistent with the candidate: identical
            // when resampled, and overlapping the received grid when not.
            let consistent = if sx == 1.0 && sy == 1.0 {
                cbw + frame::SUB_TILE >= grid.bw && cbh + frame::SUB_TILE >= grid.bh && cbw <= grid.bw + frame::SUB_TILE && cbh <= grid.bh + frame::SUB_TILE
            } else {
                cbw == bw_c && cbh == bh_c
            };
            if !consistent || bs.gated() != profile.gated {
                continue;
            }
            for (dx, dy) in absolute_shifts(shift.0 as usize, shift.1 as usize, (cbw, cbh), (grid.bw, grid.bh)) {
                match decode_at(&grid, &bs, profile, &gains, &reliable, dx, dy) {
                    Err(e) if debug => eprintln!("  frame at ({dx},{dy}): {e}"),
                    r => {
                        if r.is_ok() {
                            if debug {
                                eprintln!("found o={o} shift=({dx},{dy}) s=({sx:.3},{sy:.3}) phase={used_phase:?} {}: fit {:.2?}", profile.name, fit);
                            }
                            return Ok(Located { bootstrap: bs, profile, grid, gains, reliable, geom: Geometry { dx, dy, orientation: o } });
                        }
                    }
                }
            }
        }
    }
    Err(Error::new(ErrorKind::BootstrapMissing, "no VeilCrypt bootstrap at this geometry"))
}

/// Wall-clock budget for the geometric search of a carrier that is not found
/// at the image's own grid.
pub const SEARCH_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

/// Locate the canonical grid in a received image: identity first, then the
/// other orientations, then a sweep over canonical sizes (resize) per orientation.
pub fn locate(car: &Carrier) -> Result<Located> {
    let started = std::time::Instant::now();
    for o in 0..8u8 {
        if started.elapsed() > SEARCH_BUDGET {
            break;
        }
        let (_, pw, ph) = jpeg_signal::orient(&car.y, car.w, car.h, o);
        let (bw, bh) = (pw / 8, ph / 8);
        if bw < jpeg_signal::MIN_BLOCKS || bh < jpeg_signal::MIN_BLOCKS {
            continue;
        }
        if let Ok(l) = try_geometry(car, o, bw, bh, 1.0, 1.0, (0.0, 0.0)) {
            return Ok(l);
        }
    }
    // Header chips of a resized carrier still score well above the random ~24.
    let threshold = frame::KNOWN_CHIPS as u32 * 7 / 12;
    for o in 0..8u8 {
        // Soft budget: a carrier that cannot be found in this time is reported
        // missing rather than keeping the user waiting indefinitely.
        if started.elapsed() > SEARCH_BUDGET {
            break;
        }
        let (plane, pw, ph) = jpeg_signal::orient(&car.y, car.w, car.h, o);
        let mut scored: Vec<(u32, usize, usize, f32, f32)> = Vec::new();
        // Scale range [0.5, 3]: canonical width from w/3 to 2w, in blocks.
        let lo = (pw / 24).max(jpeg_signal::MIN_BLOCKS);
        let hi = pw / 4;
        for bw_c in lo..=hi {
            let w_c = bw_c * 8;
            let h_ideal = w_c as f32 * ph as f32 / pw as f32;
            let bh_c = (h_ideal / 8.0).round() as usize;
            if bh_c < jpeg_signal::MIN_BLOCKS || (h_ideal - (bh_c * 8) as f32).abs() > 4.0 {
                continue;
            }
            let (sx, sy) = (pw as f32 / w_c as f32, ph as f32 / (bh_c * 8) as f32);
            let mut best = 0u32;
            for profile in Profile::ALL {
                let deltas = slot_deltas(profile.delta);
                let sc = SCAN_COVERAGES.iter().map(|&c| jpeg_signal::known_score(&plane, pw, ph, bw_c, bh_c, sx, sy, (0.0, 0.0), (0, 0), &deltas, c)).fold(0u32, u32::max);
                best = best.max(sc);
            }
            if best >= threshold {
                scored.push((best, bw_c, bh_c, sx, sy));
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0));
        scored.truncate(6);
        if std::env::var_os("VC_DEBUG").is_some() {
            eprintln!("orientation {o}: {} candidates above threshold; top: {:?}", scored.len(), &scored[..scored.len().min(6)]);
        }
        for (_score, bw_c, bh_c, sx, sy) in scored {
            if started.elapsed() > SEARCH_BUDGET {
                break;
            }
            if let Ok(l) = try_geometry(car, o, bw_c, bh_c, sx, sy, (0.0, 0.0)) {
                return Ok(l);
            }
        }
    }
    Err(Error::new(ErrorKind::BootstrapMissing, "no VeilCrypt bootstrap in image (it may be damaged, cropped heavily or processed in an unsupported way)"))
}

pub fn inspect(image: &[u8]) -> Result<InspectReport> {
    let car = decode_source(image)?;
    let bootstrap = if car.bw >= jpeg_signal::MIN_BLOCKS && car.bh >= jpeg_signal::MIN_BLOCKS {
        let grid = Grid::from_luma(&car.y, car.w, car.bw, car.bh);
        Profile::ALL.iter().find_map(|p| {
            let deltas = slot_deltas(p.delta);
            BOOT_COVERAGES.iter().find_map(|&cov| {
                let mask = grid.rank_mask(cov);
                let chips = grid.bootstrap_chips(0, 0, &deltas, Some(&mask));
                decode_bootstrap(&chips).ok().map(|(b, _)| b).filter(|b: &Bootstrap| b.profile == p.id && b.blocks_w as usize == car.bw && b.blocks_h as usize == car.bh)
            })
        })
    } else {
        None
    };
    let pattern = jpeg_signal::pattern_blocks(car.bw, car.bh);
    let usable = car.usable_blocks(jpeg_signal::gate_energy());
    let usable_count = usable.iter().zip(pattern.iter()).filter(|(&u, &p)| u && !p).count();
    let (missing_copies, _) = bootstrap_gate(&car, &usable);
    let invisible = if missing_copies <= 120 { capacity_bytes(&usable, &pattern, Profile::INVISIBLE.repeats) } else { 0 };
    let all_usable = vec![true; usable.len()];
    let strong = capacity_bytes(&all_usable, &pattern, Profile::STRONG.repeats);
    let whatsapp = if missing_copies <= 120 { capacity_bytes(&usable, &pattern, Profile::WHATSAPP.repeats) } else { 0 };
    Ok(InspectReport {
        width: car.w as u32,
        height: car.h as u32,
        blocks: car.blocks(),
        payload_positions: pattern.iter().filter(|&&p| !p).count(),
        usable_fraction: usable_count as f32 / pattern.iter().filter(|&&p| !p).count().max(1) as f32,
        capacity_invisible: invisible,
        capacity_strong: strong,
        capacity_whatsapp: whatsapp,
        bootstrap,
    })
}

/// Decode the frame from a decoded carrier through both consumer paths
/// (native luma and the RGB path every viewer applies).
fn verify_carrier(out: &[u8], bootstrap: &Bootstrap, profile: Profile) -> Result<(f64, f64)> {
    let car = decode_source(out)?;
    let grid = Grid::from_luma(&car.y, car.w, car.bw, car.bh);
    let y_rgb = jpeg_signal::y_rgb(&car);
    let grid_rgb = Grid::from_luma(&y_rgb, car.w, car.bw, car.bh);
    let deltas = slot_deltas(profile.delta);
    let gains = [1.0; SLOTS_PER_BLOCK];
    let reliable = [true; SLOTS_PER_BLOCK];
    let mask = grid.rank_mask(bootstrap.coverage);
    let gate = if bootstrap.gated() { Some(&mask[..]) } else { None };
    let loads: [Result<f64>; 2] = [&grid, &grid_rgb].map(|g| {
        let (chips, ncw, repeats) = frame_chips(g, bootstrap, profile, &deltas, 0, 0, &gains, &reliable, gate)?;
        let _ = chips.len();
        let missing = chips.iter().filter(|c| c.is_none()).count();
        let r = decode_frame(&chips, ncw, repeats, bootstrap.k());
        if std::env::var_os("VC_DEBUG").is_some() {
            eprintln!("verify: {}/{} chips absent, decode {}", missing, chips.len(), if r.is_ok() { "ok" } else { "FAILED" });
        }
        Ok(r?.1.worst_load)
    });
    let [a, b] = loads;
    if std::env::var_os("VC_DEBUG").is_some() {
        eprintln!("verify: luma load {a:?} rgb load {b:?}");
    }
    Ok((a?, b?))
}

fn clone_carrier(c: &Carrier) -> Carrier {
    Carrier { w: c.w, h: c.h, bw: c.bw, bh: c.bh, y: c.y.clone(), cb: c.cb.clone(), cr: c.cr.clone() }
}

/// Group payload and bootstrap chips per block with their dithers. In gated
/// mode a block only receives chips when the perceptual gate accepts it.
fn placement(car: &Carrier, bootstrap: &Bootstrap, coded: &[u8], deltas: &[f32; SLOTS_PER_BLOCK], usable: &[bool], gated: bool) -> Placement {
    let key = bootstrap.prng_key();
    let repeats = bootstrap.repeats as usize;
    let bit_perm = frame::payload_bit_permutation(&key);
    let bytes = coded.len() * repeats;
    let walk = car.payload_blocks(&key, bytes);
    let mut per_block: Vec<Vec<(u8, bool, f32)>> = vec![Vec::new(); car.blocks()];
    for (n, &b) in walk.iter().enumerate() {
        if gated && !usable[b] {
            continue;
        }
        let (byte_i, r) = (n / repeats, n % repeats);
        for bit_i in 0..8 {
            let bit = coded[byte_i] & (1 << (7 - bit_i)) != 0;
            let slot = bit_perm[bit_i];
            let d = frame::payload_dither(&key, byte_i * 8 * repeats + bit_i * repeats + r, deltas[slot]);
            per_block[b].push((slot as u8, bit, d));
        }
    }
    let boot_coded = encode_bootstrap(bootstrap);
    for &(b, s, i) in car.bootstrap_positions().iter() {
        if gated && !usable[b] {
            continue;
        }
        let byte = boot_coded[i / 8];
        let bit = byte & (1 << (7 - i % 8)) != 0;
        let d = frame::bootstrap_dither(i, deltas[s as usize]);
        per_block[b].push((s, bit, d));
    }
    Placement { per_block }
}

struct Placement {
    per_block: Vec<Vec<(u8, bool, f32)>>,
}

/// Embed `message` into `source` and return the encoded image. The result
/// is verified by running the reader on the encoded output; a carrier that
/// cannot be read back is refused instead of being written.
pub fn embed(source: &[u8], message: &[u8], passphrase: &[u8], sender_sk: &[u8], receiver_pk: &[u8], profile: Profile, format: OutputFormat) -> Result<Vec<u8>> {
    if message.is_empty() || message.len() > envelope::MAX_MSG_LEN as usize {
        return Err(Error::new(ErrorKind::InvalidParameters, "message must be between 1 byte and 1 MiB"));
    }
    if passphrase.len() < MIN_PASSPHRASE_LEN || passphrase.len() > MAX_PASSPHRASE_LEN {
        return Err(Error::new(ErrorKind::InvalidParameters, format!("passphrase must be {MIN_PASSPHRASE_LEN}-{MAX_PASSPHRASE_LEN} bytes")));
    }
    let original = decode_source(source)?;
    check_dimensions(&original)?;
    // Capacity check before any expensive KDF/KEM work or output writing.
    let compressed = envelope::compress(message)?;
    let frame_len = FRAME_HEADER_LEN + envelope::ENVELOPE_OVERHEAD + compressed.len();
    let deltas = slot_deltas(profile.delta);
    let gate = jpeg_signal::gate_energy();
    let pattern = jpeg_signal::pattern_blocks(original.bw, original.bh);
    let available = pattern.iter().filter(|&&p| !p).count();
    let usable = if profile.gated { original.usable_blocks(gate) } else { vec![true; original.blocks()] };
    let usable_count = usable.iter().zip(pattern.iter()).filter(|(&u, &p)| u && !p).count();
    let candidates = coding_candidates(frame_len, &usable, &pattern, profile.repeats);
    if candidates.is_empty() {
        return Err(Error::new(
            ErrorKind::Capacity,
            format!(
                "frame is {frame_len} bytes but this image carries at most {} compressed message bytes at profile {} ({} of {} blocks pass the perceptual gate); reduce the message, use --profile strong or a larger/more textured image",
                capacity_bytes(&usable, &pattern, profile.repeats),
                profile.name,
                usable_count,
                available
            ),
        ));
    }
    let (missing_copies, _) = bootstrap_gate(&original, &usable);
    if profile.gated && missing_copies > 120 {
        return Err(Error::new(ErrorKind::Capacity, format!("only {} of 255 bootstrap bytes can be placed invisibly in this image; use --profile strong or a more textured image", RS_N - missing_copies)));
    }
    let seed = jpeg_signal::make_seed();
    // Coverage: share of all blocks the gate accepted (the bootstrap carries
    // it so the reader can rank blocks the same way after any transform).
    let coverage = if profile.gated { ((usable.iter().filter(|&&u| u).count() * 100).div_ceil(original.blocks()) as u8).clamp(1, 100) } else { 100 };
    let mut last = String::from("unknown");
    // Candidates in order of preference (fewest chips first): a candidate is
    // used when its exact erasure load on the real placement fits with margin
    // and the written carrier reads back; otherwise the next one is tried.
    for (k, repeats, _needed) in candidates {
        let bootstrap = Bootstrap { profile: profile.id, coverage, repeats: repeats as u8, mode: profile.mode_id() | 0x80, code: k as u8, blocks_w: original.bw as u16, blocks_h: original.bh as u16, frame_len: frame_len as u32, seed };
        let mut frame = vec![0u8; frame_len];
        frame[..4].copy_from_slice(&(frame_len as u32).to_le_bytes());
        let (coded, _ncw) = frame::code_frame(&frame, k);
        let walk = original.payload_blocks(&bootstrap.prng_key(), coded.len() * repeats);
        let load = frame_load(&bootstrap, &walk, &usable);
        if load > PLAN_BUDGET {
            last = format!("RS(255,{k}) x{repeats} would need {:.0}% of the correction budget", 100.0 * load);
            continue;
        }
        let plain = bootstrap.plain();
        let sealed = envelope::seal(message, passphrase, sender_sk, receiver_pk, &plain)?;
        frame[4..4 + sealed.bytes.len()].copy_from_slice(&sealed.bytes);
        let crc = frame::crc32(&sealed.bytes).to_le_bytes();
        frame[frame_len - 4..].copy_from_slice(&crc);
        let (coded, _ncw) = frame::code_frame(&frame, k);
        let placement = placement(&original, &bootstrap, &coded, &deltas, &usable, profile.gated);
        // Up to three passes: desaturate chroma more aggressively each time a
        // pass fails verification (saturated colours clip in the RGB path).
        for chroma_scale in [1.0f32, 0.6, 0.3] {
            let mut work = clone_carrier(&original);
            work.embed_chips(&placement.per_block, &deltas, chroma_scale, profile.gated);
            let out = match format {
                OutputFormat::Jpeg => jpeg_signal::encode_jpeg(&work, jpeg_signal::ENCODE_QUALITY)?,
                OutputFormat::Png => jpeg_signal::encode_png(&work)?,
            };
            match verify_carrier(&out, &bootstrap, profile) {
                Ok((raw, rgb)) if raw <= VERIFY_MAX_LOAD && rgb <= VERIFY_MAX_LOAD * 2.0 => return Ok(out),
                Ok((raw, rgb)) if profile.gated && raw <= VERIFY_GATED_MAX_LOAD && rgb <= VERIFY_GATED_MAX_LOAD => return Ok(out),
                Ok((raw, _rgb)) => last = format!("RS(255,{k}) x{repeats} reads back with {raw:.0}% of the correction budget used"),
                Err(e) => last = format!("RS(255,{k}) x{repeats} cannot be read back: {e}"),
            }
        }
    }
    let _ = usable_count;
    Err(Error::new(ErrorKind::Capacity, format!("this image cannot carry the signal reliably at profile {} ({last}); try the other profile or another image", profile.name)))
}

/// Extract the message using one recipient's private key and the shared passphrase.
pub fn extract(image: &[u8], passphrase: &[u8], private_key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    extract_with_geometry(image, passphrase, private_key).map(|(m, _)| m)
}

/// Extract and also report where the payload was found in the image.
pub fn extract_with_geometry(image: &[u8], passphrase: &[u8], private_key: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Geometry)> {
    let car = decode_source(image)?;
    check_dimensions(&car)?;
    let located = locate(&car)?;
    let frame = decode_at(&located.grid, &located.bootstrap, located.profile, &located.gains, &located.reliable, located.geom.dx, located.geom.dy)?;
    let plain = located.bootstrap.plain();
    // One Argon2id pass serves both recipient slots.
    let prepared = envelope::prepare(&frame, passphrase)?;
    for recipient in [Recipient::Sender, Recipient::Receiver] {
        match envelope::open_prepared(&frame, &prepared, recipient, private_key, &plain) {
            Ok(opened) => return Ok((Zeroizing::new(opened.message), located.geom)),
            Err(e) if e.kind == ErrorKind::Authentication || e.kind == ErrorKind::BadKey => continue,
            Err(e) => return Err(e),
        }
    }
    Err(Error::new(ErrorKind::Authentication, "wrong private key or passphrase, or the payload is damaged"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic synthetic photo-like image: gradient, a random
    /// mid-frequency pattern per 8x8 block (texture that masks chips) and
    /// fine noise.
    pub fn sample_jpeg(w: u16, h: u16) -> Vec<u8> {
        let (w, h) = (w as usize, h as usize);
        let mut luma = vec![0f32; w * h];
        let mut state = 0x9E3779B97F4A7C15u64;
        let mut next = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            state
        };
        for by in 0..h / 8 {
            for bx in 0..w / 8 {
                // Random low/mid-frequency DCT pattern for this block.
                let mut coef = [[0f32; 8]; 8];
                for (u, v) in [(0usize, 2usize), (2, 0), (0, 3), (3, 0), (1, 1), (1, 2), (2, 1), (2, 2), (1, 3), (3, 1), (0, 1), (1, 0)] {
                    let r = next();
                    let sign = if r >> 63 & 1 == 1 { -1.0 } else { 1.0 };
                    coef[u][v] = sign * ((r >> 40) % 60) as f32;
                }
                let p = jpeg_signal::idct(&coef);
                for yy in 0..8 {
                    for xx in 0..8 {
                        let (x, y) = (bx * 8 + xx, by * 8 + yy);
                        let g = 110 + 70 * ((x + y) as i32 % 160) / 160;
                        let n = ((next() >> 33) % 13) as i32 - 6;
                        luma[y * w + x] = (g as f32 + 4.0 * p[yy][xx] + n as f32).clamp(0.0, 255.0);
                    }
                }
            }
        }
        let mut rgb = Vec::with_capacity(w * h * 3);
        for y in 0..h {
            for x in 0..w {
                let l = luma[y * w + x];
                rgb.push((l + 20.0 * ((x as i32 - y as i32) as f32 / w as f32)).clamp(0.0, 255.0) as u8);
                rgb.push(l as u8);
                rgb.push((l - 20.0 * ((x as i32 - y as i32) as f32 / w as f32)).clamp(0.0, 255.0) as u8);
            }
        }
        let mut out = Vec::new();
        let enc = jpeg_encoder::Encoder::new(&mut out, 92);
        enc.encode(&rgb, w as u16, h as u16, jpeg_encoder::ColorType::Rgb).unwrap();
        out
    }

    /// White page with black text blocks: the v1 "dead carrier" case.
    pub fn document_jpeg(w: u16, h: u16) -> Vec<u8> {
        let mut rgb = vec![255u8; (w as usize) * (h as usize) * 3];
        for by in 0..h as usize / 8 {
            for bx in 0..w as usize / 8 {
                if (bx * 7 + by * 3) % 5 == 0 {
                    for y in by * 8 + 2..by * 8 + 6 {
                        for x in bx * 8 + 1..bx * 8 + 7 {
                            let i = (y * w as usize + x) * 3;
                            rgb[i] = 0;
                            rgb[i + 1] = 0;
                            rgb[i + 2] = 0;
                        }
                    }
                }
            }
        }
        let mut out = Vec::new();
        let enc = jpeg_encoder::Encoder::new(&mut out, 90);
        enc.encode(&rgb, w, h, jpeg_encoder::ColorType::Rgb).unwrap();
        out
    }

    #[test]
    fn end_to_end_roundtrip_and_recompression() {
        let src = sample_jpeg(1024, 1024);
        let sender = keys::generate().unwrap();
        let receiver = keys::generate().unwrap();
        let msg = "Top secret 👨‍👩‍👧‍👦 — ünïcode\nline two ✓".as_bytes();
        for (profile, format) in [(Profile::INVISIBLE, OutputFormat::Jpeg), (Profile::INVISIBLE, OutputFormat::Png), (Profile::STRONG, OutputFormat::Jpeg), (Profile::STRONG, OutputFormat::Png)] {
            let embedded = embed(&src, msg, b"pass phrase 1", &sender.private, &receiver.public, profile, format).unwrap_or_else(|e| panic!("{} {:?}: {e}", profile.name, format));
            assert_ne!(embedded, src);
            assert_eq!(format == OutputFormat::Png, embedded.starts_with(b"\x89PNG"));
            for key in [&sender.private, &receiver.private] {
                let out = extract(&embedded, b"pass phrase 1", key).unwrap();
                assert_eq!(out.as_slice(), msg);
            }
            assert!(extract(&embedded, b"wrong passphr", &sender.private).is_err());
            assert!(extract(&src, b"pass phrase 1", &sender.private).is_err());
            // The invisible profile is rated for recompression down to quality 50;
            // the strong profile keeps the 0.2.0 rating.
            let qualities: &[u8] = if profile.gated { &[95, 85, 75, 50] } else { &[95, 85, 75, 50, 40] };
            for &q in qualities {
                let re = jpeg_signal::recompress(&embedded, q).unwrap();
                let out = extract(&re, b"pass phrase 1", &receiver.private);
                assert!(out.is_ok(), "{} {:?} recovery failed at quality {q}: {:?}", profile.name, format, out.err());
                assert_eq!(out.unwrap().as_slice(), msg);
            }
        }
    }

    #[test]
    fn gated_carrier_leaves_flat_regions_untouched() {
        // Half flat white, half textured: the gated profile must not move a
        // single pixel of the flat half (0.2.0 shifted it to grey paper).
        let sender = keys::generate().unwrap();
        let receiver = keys::generate().unwrap();
        let src = half_document_jpeg(1024, 1024);
        let embedded = embed(&src, b"meet at 18:30", b"pass phrase 1", &sender.private, &receiver.public, Profile::INVISIBLE, OutputFormat::Png).expect("half-flat image must carry a note");
        let a = decode_source(&src).unwrap();
        let b = decode_source(&embedded).unwrap();
        // Compare what every viewer sees (the RGB path) on both sides, so that
        // YCbCr -> RGB rounding of near-white pixels is not counted as change.
        let a_rgb = jpeg_signal::y_rgb(&a);
        let b_rgb = jpeg_signal::y_rgb(&b);
        let mut moved = 0usize;
        for y in a.h / 2..a.h {
            for x in 0..a.w {
                if (a_rgb[y * a.w + x] - b_rgb[y * b.w + x]).abs() > 1.0 {
                    moved += 1;
                }
            }
        }
        assert_eq!(moved, 0, "flat half was modified");
        let out = extract(&embedded, b"pass phrase 1", &receiver.private).unwrap();
        assert_eq!(out.as_slice(), b"meet at 18:30");
    }

    #[test]
    fn document_needs_the_strong_profile() {
        let sender = keys::generate().unwrap();
        let receiver = keys::generate().unwrap();
        let src = document_jpeg(1024, 1024);
        // A pure black-on-white page has almost no masking texture: the
        // invisible profile refuses instead of becoming visible.
        let err = embed(&src, b"meet at 18:30", b"pass phrase 1", &sender.private, &receiver.public, Profile::INVISIBLE, OutputFormat::Jpeg).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Capacity, "{err}");
        let embedded = embed(&src, b"meet at 18:30", b"pass phrase 1", &sender.private, &receiver.public, Profile::STRONG, OutputFormat::Jpeg).unwrap();
        let out = extract(&embedded, b"pass phrase 1", &receiver.private).expect("document carrier must decode");
        assert_eq!(out.as_slice(), b"meet at 18:30");
        for q in [75u8, 40, 30] {
            let re = jpeg_signal::recompress(&embedded, q).unwrap();
            let out = extract(&re, b"pass phrase 1", &receiver.private);
            assert!(out.is_ok(), "document recovery failed at quality {q}: {:?}", out.err());
        }
    }

    #[test]
    fn capacity_is_refused_before_output() {
        let src = sample_jpeg(256, 256);
        let sender = keys::generate().unwrap();
        let receiver = keys::generate().unwrap();
        let big = vec![b'a'; 20_000];
        let err = embed(&src, &big, b"pass phrase 1", &sender.private, &receiver.public, Profile::STRONG, OutputFormat::Jpeg).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Capacity);
    }

    /// Top half pure white, bottom half the textured sample.
    pub fn half_document_jpeg(w: u16, h: u16) -> Vec<u8> {
        let mut rgb = vec![255u8; (w as usize) * (h as usize) * 3];
        let sample = decode_source(&sample_jpeg(w, h / 2)).unwrap();
        for y in 0..h as usize / 2 {
            for x in 0..w as usize {
                let i = (y * w as usize + x) * 3;
                let (r, g, b) = (sample.y[y * w as usize + x], sample.cb[y * w as usize + x], sample.cr[y * w as usize + x]);
                rgb[i] = (r + 1.402 * (b - 128.0)).clamp(0.0, 255.0) as u8;
                rgb[i + 1] = (r - 0.344136 * (g - 128.0) - 0.714136 * (b - 128.0)).clamp(0.0, 255.0) as u8;
                rgb[i + 2] = (r + 1.772 * (g - 128.0)).clamp(0.0, 255.0) as u8;
            }
        }
        let mut out = Vec::new();
        let enc = jpeg_encoder::Encoder::new(&mut out, 92);
        enc.encode(&rgb, w, h, jpeg_encoder::ColorType::Rgb).unwrap();
        out
    }
}
#[cfg(test)]
mod layout_tests {
    use super::*;

    #[test]
    fn placement_matches_reader() {
        let src = crate::tests::sample_jpeg(1024, 1024);
        let car = decode_source(&src).unwrap();
        let profile = Profile::STRONG;
        let deltas = slot_deltas(profile.delta);
        let seed = [3u8; 26];
        let bootstrap = Bootstrap { profile: profile.id, coverage: 100, repeats: 3, mode: 0x81, code: 160, blocks_w: car.bw as u16, blocks_h: car.bh as u16, frame_len: 1355, seed };
        let payload: Vec<u8> = (0..1347u32).map(|i| (i * 7 % 251) as u8).collect();
        let mut frame = Vec::new();
        frame.extend_from_slice(&1355u32.to_le_bytes());
        frame.extend_from_slice(&payload);
        frame.extend_from_slice(&frame::crc32(&payload).to_le_bytes());
        assert_eq!(frame.len(), 1355);
        let (coded, ncw) = frame::code_frame(&frame, 160);
        let usable = vec![true; car.blocks()];
        let pl = placement(&car, &bootstrap, &coded, &deltas, &usable, false);
        let mut work = clone_carrier(&car);
        work.embed_chips(&pl.per_block, &deltas, 1.0, false);
        let grid = Grid::from_luma(&work.y, work.w, work.bw, work.bh);
        let needed = Profile::chips_for(1355, 3, 160);
        let chips = grid.payload_chips(&bootstrap.prng_key(), needed, 3, &deltas, (car.bw, car.bh), 0, 0, &[1.0; SLOTS_PER_BLOCK], None);
        let mut wrong = 0usize;
        for (n, c) in chips.iter().enumerate() {
            let byte_i = n / 24;
            let bit_i = (n % 24) / 3;
            let want = coded[byte_i] & (1 << (7 - bit_i)) != 0;
            if c.map(|c| c.bit) != Some(want) {
                wrong += 1;
            }
        }
        let mut bytes = Vec::new();
        for bc in chips.chunks_exact(24) {
            let mut b = 0u8;
            for bit_i in 0..8 {
                if bc[bit_i * 3].unwrap().bit {
                    b |= 1 << (7 - bit_i);
                }
            }
            bytes.push(b);
        }
        let diff: Vec<usize> = bytes.iter().zip(coded.iter()).enumerate().filter(|(_, (a, b))| a != b).map(|(i, _)| i).collect();
        assert!(diff.is_empty(), "{} bytes differ, first at {} (len {} vs {})", diff.len(), diff.first().unwrap_or(&0), bytes.len(), coded.len());
        let (out, _) = decode_frame(&chips, ncw, 3, 160).unwrap();
        assert_eq!(out, payload);
    }
}
