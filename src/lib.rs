//! Cryptwell library: embed/extract/inspect built from the envelope, framing, and
//! JPEG signal layers. The CLI is a thin wrapper over this module.

pub mod envelope;
pub mod error;
pub mod frame;
pub mod jpeg_signal;
pub mod keys;
pub mod prng;
pub mod rs;
pub mod util;

use crate::error::{Error, ErrorKind, Result};
use crate::frame::{decode_bootstrap, decode_frame, encode_bootstrap, Bootstrap, Profile, FRAME_HEADER_LEN, RS_N};
use crate::jpeg_signal::{decode_source, slot_deltas, Carrier, Grid, SLOTS_PER_BLOCK};
use envelope::Recipient;
use zeroize::Zeroizing;

pub const MIN_PASSPHRASE_LEN: usize = 8;
pub const MAX_PASSPHRASE_LEN: usize = 1024;
/// Embed-time verification: a freshly written carrier must decode with at most
/// this fraction of the Reed-Solomon budget used (0.25 = a 4x safety margin).
pub const VERIFY_MAX_LOAD: f64 = 0.25;

#[derive(Debug, Clone)]
pub struct InspectReport {
    pub width: u32,
    pub height: u32,
    pub blocks: usize,
    pub payload_positions: usize,
    /// Maximum compressed-message bytes per profile.
    pub capacity_balanced: usize,
    pub capacity_robust: usize,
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

fn capacity_bytes(car: &Carrier, profile: Profile) -> usize {
    let positions = car.total_positions().saturating_sub(car.bootstrap_positions().len());
    profile.frame_capacity_bytes(positions).saturating_sub(FRAME_HEADER_LEN + envelope::ENVELOPE_OVERHEAD)
}

fn check_dimensions(car: &Carrier) -> Result<()> {
    if car.bw < jpeg_signal::MIN_BLOCKS || car.bh < jpeg_signal::MIN_BLOCKS || car.total_positions() <= frame::BOOTSTRAP_CHIPS {
        return Err(Error::new(ErrorKind::Capacity, format!("image must be at least {}x{} pixels", jpeg_signal::MIN_BLOCKS * 8, jpeg_signal::MIN_BLOCKS * 8)));
    }
    Ok(())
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

fn frame_chips(grid: &Grid, bootstrap: &Bootstrap, profile: Profile, deltas: &[f32; SLOTS_PER_BLOCK], dx: isize, dy: isize, gains: &[f32; SLOTS_PER_BLOCK], _reliable: &[bool; SLOTS_PER_BLOCK]) -> Result<(Vec<Option<frame::SoftChip>>, usize, usize)> {
    let frame_len = bootstrap.frame_len as usize;
    let repeats = bootstrap.repeats as usize;
    if repeats == 0 || repeats > 16 {
        return Err(Error::new(ErrorKind::UncorrectableSignal, "bootstrap repetition out of bounds"));
    }
    let needed = profile.payload_chips_for(frame_len, repeats);
    let available = grid.bw * grid.bh * SLOTS_PER_BLOCK - frame::BOOTSTRAP_CHIPS;
    if frame_len < FRAME_HEADER_LEN + envelope::ENVELOPE_OVERHEAD || needed > available {
        return Err(Error::new(ErrorKind::UncorrectableSignal, "bootstrap frame length out of bounds"));
    }
    let ncw = needed / (RS_N * 8 * repeats);
    let canon = (bootstrap.blocks_w as usize, bootstrap.blocks_h as usize);
    // The payload keeps every slot: marginal slots are handled far better by the
    // decoder's confidence cascade (erasures only where a codeword needs them)
    // than by discarding whole slots up front.
    let all_reliable = [true; SLOTS_PER_BLOCK];
    let chips = grid.payload_chips(&bootstrap.prng_key(), needed, deltas, canon, dx, dy, gains, &all_reliable);
    Ok((chips, ncw, repeats))
}

/// Read the frame at a located geometry. Unity gains are tried first (every
/// intact or merely recompressed carrier); the pilot-estimated gains are the
/// fallback for attenuated carriers. The frame CRC decides, so a wrong gain
/// estimate can never turn a readable carrier into an unreadable one.
fn decode_at(grid: &Grid, bootstrap: &Bootstrap, profile: Profile, gains: &[f32; SLOTS_PER_BLOCK], reliable: &[bool; SLOTS_PER_BLOCK], dx: isize, dy: isize) -> Result<Vec<u8>> {
    let deltas = slot_deltas(profile.delta);
    let unity = [1.0f32; SLOTS_PER_BLOCK];
    let mut last_err = None;
    for g in [&unity, gains] {
        let (chips, ncw, repeats) = frame_chips(grid, bootstrap, profile, &deltas, dx, dy, g, reliable)?;
        match decode_frame(&chips, ncw, repeats) {
            Ok((frame, _)) => return Ok(frame),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| Error::new(ErrorKind::UncorrectableSignal, "frame not decoded")))
}

/// Absolute block offsets consistent with a tile-relative offset.
fn absolute_shifts(ox: usize, oy: usize, canon: (usize, usize), grid: (usize, usize)) -> Vec<(isize, isize)> {
    let mut xs = Vec::new();
    let mut ys = Vec::new();
    for k in -(canon.0 as isize / 64 + 2)..=(grid.0 as isize / 64 + 2) {
        let dx = ox as isize + k * 64;
        if dx > -(canon.0 as isize) && dx < grid.0 as isize {
            xs.push(dx);
        }
        let dy = oy as isize + k * 64;
        if dy > -(canon.1 as isize) && dy < grid.1 as isize {
            ys.push(dy);
        }
    }
    let mut v: Vec<(isize, isize)> = xs.into_iter().flat_map(|dx| ys.iter().map(move |&dy| (dx, dy))).collect();
    v.sort_by_key(|(dx, dy)| dx.abs() + dy.abs());
    v.truncate(32);
    v
}

/// Best sub-pixel phase for an integer shift, found separably (x then y) from
/// the blocks that hold the known header chips.
/// Returns the refined `(px, py)` and the header score it achieves; the caller
/// accepts it only if that score beats the unrefined one by a clear margin.
fn refine_phase(plane: &[f32], pw: usize, ph: usize, bw_c: usize, bh_c: usize, sx: f32, sy: f32, shift: (isize, isize), deltas: &[f32; SLOTS_PER_BLOCK], centre: (f32, f32)) -> (f32, f32, u32) {
    let mut best_x = (0u32, 0f32);
    for k in -5..=5isize {
        let px = k as f32 * 0.25;
        let sc = jpeg_signal::known_score(plane, pw, ph, bw_c, bh_c, sx, sy, (centre.0 + px, centre.1), shift, deltas);
        if sc > best_x.0 {
            best_x = (sc, px);
        }
    }
    let mut best_y = (best_x.0, 0f32);
    for k in -5..=5isize {
        let py = k as f32 * 0.25;
        let sc = jpeg_signal::known_score(plane, pw, ph, bw_c, bh_c, sx, sy, (centre.0 + best_x.1, centre.1 + py), shift, deltas);
        if sc > best_y.0 {
            best_y = (sc, py);
        }
    }
    (best_x.1, best_y.1, best_y.0)
}

/// Offset candidates of one grid: the best header-chip scores (clean and
/// merely recompressed carriers) united with the best cheap lattice fits
/// (amplified or attenuated carriers, whose header chips look random at unity gain).
fn scan_offsets(grid: &Grid, deltas: &[f32; SLOTS_PER_BLOCK], keep: usize) -> Vec<(usize, usize)> {
    let mut by_header: Vec<(u32, usize, usize)> = Vec::new();
    for oy in 0..frame::TILE_BLOCKS {
        for ox in 0..frame::TILE_BLOCKS {
            let header = frame::known_score(&grid.known_chips(ox, oy, deltas));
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
    let mut by_fit: Vec<(f32, usize, usize)> = (0..frame::TILE_BLOCKS)
        .flat_map(|oy| (0..frame::TILE_BLOCKS).map(move |ox| (grid.quick_fit(ox, oy, deltas), ox, oy)))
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

/// Try one geometry candidate: scan tile offsets (and sub-pixel phase), decode
/// the bootstrap, then resolve the absolute offset with the frame CRC.
fn try_geometry(car: &Carrier, o: u8, bw_c: usize, bh_c: usize, sx: f32, sy: f32, phase: (f32, f32)) -> Result<Located> {
    let debug = std::env::var_os("CW_DEBUG").is_some();
    let grid0 = candidate_grid(car, o, bw_c, bh_c, sx, sy, phase);
    if grid0.bw < jpeg_signal::MIN_BLOCKS || grid0.bh < jpeg_signal::MIN_BLOCKS {
        return Err(Error::new(ErrorKind::BootstrapMissing, "grid too small"));
    }
    for profile in [Profile::BALANCED, Profile::ROBUST] {
        let deltas = slot_deltas(profile.delta);
        // Stage 1: header-chip scan over all tile offsets.
        let shortlist = scan_offsets(&grid0, &deltas, 24);
        // Stage 2: rank by the gain-aware lattice fit of all bootstrap chips.
        let mut ranked: Vec<(f32, usize, usize)> = shortlist
            .iter()
            .map(|&(ox, oy)| {
                let cheap = grid0.unity_fit(ox, oy, &deltas);
                (cheap, ox, oy)
            })
            .collect();
        ranked.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        ranked.truncate(12);
        let mut ranked: Vec<(f32, usize, usize)> = ranked
            .into_iter()
            .map(|(cheap, ox, oy)| (grid0.pilot_fit(ox, oy, &deltas).max(cheap - 0.05), ox, oy))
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
            let header = frame::known_score(&grid.known_chips(ox, oy, &deltas));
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
            let (gains, fit) = grid.estimate_slots(shift.0 as usize, shift.1 as usize, &deltas);
            let chips = grid.bootstrap_chips_compensated(shift.0 as usize, shift.1 as usize, &deltas, &gains, SLOT_MIN_FIT, &fit);
            let (bs, _) = match decode_bootstrap(&chips) {
                Ok(v) => v,
                Err(e) => {
                    if debug {
                        eprintln!("bootstrap decode failed at ({},{}) {}: {e}; fit {:.2?}", shift.0, shift.1, profile.name, fit);
                    }
                    continue;
                }
            };
            // The bootstrap names the profile. An amplified balanced carrier can
            // look like a robust one under the search, so re-estimate the gains
            // for the profile it declares before reading the frame.
            let profile = Profile::from_id(bs.profile)?;
            let deltas = slot_deltas(profile.delta);
            let (gains, fit) = grid.estimate_slots(shift.0 as usize, shift.1 as usize, &deltas);
            let reliable: [bool; SLOTS_PER_BLOCK] = std::array::from_fn(|s| fit[s] >= SLOT_MIN_FIT);
            let (cbw, cbh) = (bs.blocks_w as usize, bs.blocks_h as usize);
            // The canonical grid must be consistent with the candidate: identical
            // when resampled, and overlapping the received grid when not.
            let consistent = if sx == 1.0 && sy == 1.0 {
                cbw + frame::TILE_BLOCKS >= grid.bw && cbh + frame::TILE_BLOCKS >= grid.bh && cbw <= grid.bw + frame::TILE_BLOCKS && cbh <= grid.bh + frame::TILE_BLOCKS
            } else {
                cbw == bw_c && cbh == bh_c
            };
            if bs.slots as usize != SLOTS_PER_BLOCK || !consistent {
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
    Err(Error::new(ErrorKind::BootstrapMissing, "no Cryptwell bootstrap at this geometry"))
}

/// Wall-clock budget for the geometric search of a carrier that is not found
/// at the image's own grid.
pub const SEARCH_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

/// Locate the canonical grid in a received image: identity first, then the
/// other orientations, then a sweep over canonical sizes (resize) per orientation.
pub fn locate(car: &Carrier) -> Result<Located> {
    let started = std::time::Instant::now();
    for o in 0..8u8 {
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
            for profile in [Profile::BALANCED, Profile::ROBUST] {
                let deltas = slot_deltas(profile.delta);
                let sc = jpeg_signal::known_score(&plane, pw, ph, bw_c, bh_c, sx, sy, (0.0, 0.0), (0, 0), &deltas);
                best = best.max(sc);
            }
            if best >= threshold {
                scored.push((best, bw_c, bh_c, sx, sy));
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0));
        scored.truncate(6);
        if std::env::var_os("CW_DEBUG").is_some() {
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
    Err(Error::new(ErrorKind::BootstrapMissing, "no Cryptwell bootstrap in image (it may be damaged, cropped heavily or processed in an unsupported way)"))
}

pub fn inspect(jpeg: &[u8]) -> Result<InspectReport> {
    let car = decode_source(jpeg)?;
    let bootstrap = if car.bw >= jpeg_signal::MIN_BLOCKS && car.bh >= jpeg_signal::MIN_BLOCKS {
        let grid = Grid::from_luma(&car.y, car.w, car.bw, car.bh);
        [Profile::BALANCED, Profile::ROBUST].iter().find_map(|p| {
            let chips = grid.bootstrap_chips(0, 0, &slot_deltas(p.delta));
            decode_bootstrap(&chips).ok().map(|(b, _)| b).filter(|b: &Bootstrap| b.profile == p.id && b.blocks_w as usize == car.bw && b.blocks_h as usize == car.bh)
        })
    } else {
        None
    };
    Ok(InspectReport {
        width: car.w as u32,
        height: car.h as u32,
        blocks: car.blocks(),
        payload_positions: car.total_positions().saturating_sub(frame::BOOTSTRAP_CHIPS),
        capacity_balanced: capacity_bytes(&car, Profile::BALANCED),
        capacity_robust: capacity_bytes(&car, Profile::ROBUST),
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
    let loads: [Result<f64>; 2] = [&grid, &grid_rgb].map(|g| {
        let (chips, ncw, repeats) = frame_chips(g, bootstrap, profile, &deltas, 0, 0, &gains, &reliable)?;
        Ok(decode_frame(&chips, ncw, repeats)?.1.worst_load)
    });
    let [a, b] = loads;
    Ok((a?, b?))
}

/// Maximum payload repetition per profile (the minimum is `Profile::repeats`).
pub const MAX_REPEATS: usize = 8;

struct Placement {
    per_block: Vec<Vec<(u8, bool, f32)>>,
}

/// Group payload and bootstrap chips per block with their dithers.
fn placement(car: &Carrier, bootstrap: &Bootstrap, coded: &[u8], deltas: &[f32; SLOTS_PER_BLOCK]) -> Placement {
    let key = bootstrap.prng_key();
    let repeats = bootstrap.repeats as usize;
    let mut chips = Vec::with_capacity(coded.len() * 8 * repeats);
    for &b in coded {
        for bit_i in 0..8 {
            let bit = b & (1 << (7 - bit_i)) != 0;
            for _ in 0..repeats {
                chips.push(bit);
            }
        }
    }
    let positions = car.payload_positions(&key, chips.len());
    let mut per_block: Vec<Vec<(u8, bool, f32)>> = vec![Vec::new(); car.blocks()];
    for (i, &(b, s)) in positions.iter().enumerate() {
        let d = frame::payload_dither(&key, i, deltas[s as usize]);
        per_block[b].push((s, chips[i], d));
    }
    let boot_coded = encode_bootstrap(bootstrap);
    for &(b, s, i) in car.bootstrap_positions().iter() {
        let byte = boot_coded[i / 8];
        let bit = byte & (1 << (7 - i % 8)) != 0;
        let d = frame::bootstrap_dither(i, deltas[s as usize]);
        per_block[b].push((s, bit, d));
    }
    Placement { per_block }
}

/// Embed `message` into `source` and return the new JPEG bytes. The result
/// is verified by running the reader on the encoded output; a carrier that
/// cannot be read back is refused instead of being written.
pub fn embed(source: &[u8], message: &[u8], passphrase: &[u8], sender_pk: &[u8], receiver_pk: &[u8], profile: Profile) -> Result<Vec<u8>> {
    if passphrase.len() < MIN_PASSPHRASE_LEN || passphrase.len() > MAX_PASSPHRASE_LEN {
        return Err(Error::new(ErrorKind::InvalidParameters, format!("passphrase must be {MIN_PASSPHRASE_LEN}-{MAX_PASSPHRASE_LEN} bytes")));
    }
    let original = decode_source(source)?;
    check_dimensions(&original)?;
    // Capacity check before any expensive KDF/KEM work or output writing.
    let compressed = envelope::compress(message)?;
    let frame_len = FRAME_HEADER_LEN + envelope::ENVELOPE_OVERHEAD + compressed.len();
    let available = original.total_positions() - original.bootstrap_positions().len();
    if profile.payload_chips_for(frame_len, profile.repeats) > available {
        return Err(Error::new(
            ErrorKind::Capacity,
            format!(
                "frame is {frame_len} bytes but this image carries at most {} frame bytes at profile {} ({} compressed message bytes); reduce the message or use a larger image",
                profile.frame_capacity_bytes(available),
                profile.name,
                profile.frame_capacity_bytes(available).saturating_sub(FRAME_HEADER_LEN + envelope::ENVELOPE_OVERHEAD)
            ),
        ));
    }
    let repeats = profile.repeats_for(frame_len, available, MAX_REPEATS) as u8;
    let seed = jpeg_signal::make_seed();
    let bootstrap = Bootstrap { profile: profile.id, slots: SLOTS_PER_BLOCK as u8, repeats, blocks_w: original.bw as u16, blocks_h: original.bh as u16, frame_len: frame_len as u32, seed };
    let plain = bootstrap.plain();
    let sealed = envelope::seal(message, passphrase, sender_pk, receiver_pk, &plain)?;

    let mut frame = Vec::with_capacity(frame_len);
    frame.extend_from_slice(&(frame_len as u32).to_le_bytes());
    frame.extend_from_slice(&sealed.bytes);
    let crc = frame::crc32(&sealed.bytes);
    frame.extend_from_slice(&crc.to_le_bytes());
    debug_assert_eq!(frame.len(), frame_len);

    let (coded, _ncw) = frame::code_frame(&frame);
    let deltas = slot_deltas(profile.delta);
    let placement = placement(&original, &bootstrap, &coded, &deltas);

    // Up to three passes: desaturate chroma more aggressively each time a pass
    // fails verification (saturated colours clip in the RGB path).
    let mut last = String::from("unknown");
    for chroma_scale in [1.0f32, 0.6, 0.3] {
        let mut work = clone_carrier(&original);
        work.embed_chips(&placement.per_block, &deltas, chroma_scale);
        let out = jpeg_signal::encode_jpeg(&work, jpeg_signal::ENCODE_QUALITY)?;
        match verify_carrier(&out, &bootstrap, profile) {
            Ok((raw, rgb)) if raw <= VERIFY_MAX_LOAD && rgb <= VERIFY_MAX_LOAD * 2.0 => return Ok(out),
            Ok((raw, rgb)) => last = format!("signal load too high after encoding (luma {raw:.2}, RGB path {rgb:.2})"),
            Err(e) => last = format!("cannot be read back: {e}"),
        }
    }
    Err(Error::new(ErrorKind::Capacity, format!("this image cannot carry the signal reliably at profile {} ({last}); try the other profile or another image", profile.name)))
}

fn clone_carrier(c: &Carrier) -> Carrier {
    Carrier { w: c.w, h: c.h, bw: c.bw, bh: c.bh, y: c.y.clone(), cb: c.cb.clone(), cr: c.cr.clone() }
}

/// Extract the message using one recipient's private key and the shared passphrase.
pub fn extract(jpeg: &[u8], passphrase: &[u8], private_key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    extract_with_geometry(jpeg, passphrase, private_key).map(|(m, _)| m)
}

/// Extract and also report where the payload was found in the image.
pub fn extract_with_geometry(jpeg: &[u8], passphrase: &[u8], private_key: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Geometry)> {
    let car = decode_source(jpeg)?;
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

    /// Deterministic synthetic test image (gradient + xorshift noise).
    pub fn sample_jpeg(w: u16, h: u16) -> Vec<u8> {
        let mut rgb = Vec::with_capacity((w as usize) * (h as usize) * 3);
        let mut state = 0x9E3779B97F4A7C15u64;
        for y in 0..h {
            for x in 0..w {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let n = ((state >> 33) % 17) as i32 - 8;
                let g = 128 + 60 * ((x as i32 * 3 + y as i32) % 120) / 120;
                rgb.push((g + n).clamp(0, 255) as u8);
                rgb.push((100 + n).clamp(0, 255) as u8);
                rgb.push(((x * 255 / w) as i32 + n).clamp(0, 255) as u8);
            }
        }
        let mut out = Vec::new();
        let enc = jpeg_encoder::Encoder::new(&mut out, 90);
        enc.encode(&rgb, w, h, jpeg_encoder::ColorType::Rgb).unwrap();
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
        let src = sample_jpeg(640, 640);
        let sender = keys::generate().unwrap();
        let receiver = keys::generate().unwrap();
        let msg = "Top secret 👨‍👩‍👧‍👦 — ünïcode\nline two ✓".as_bytes();
        let embedded = embed(&src, msg, b"pass phrase 1", &sender.public, &receiver.public, Profile::BALANCED).unwrap();
        assert_ne!(embedded, src);
        for key in [&sender.private, &receiver.private] {
            let out = extract(&embedded, b"pass phrase 1", key).unwrap();
            assert_eq!(out.as_slice(), msg);
        }
        assert!(extract(&embedded, b"wrong passphr", &sender.private).is_err());
        assert!(extract(&src, b"pass phrase 1", &sender.private).is_err());
        for q in [95u8, 85, 75, 50, 40, 30] {
            let re = jpeg_signal::recompress(&embedded, q).unwrap();
            let out = extract(&re, b"pass phrase 1", &receiver.private);
            assert!(out.is_ok(), "recovery failed at quality {q}: {:?}", out.err());
            assert_eq!(out.unwrap().as_slice(), msg);
        }
    }

    #[test]
    fn document_carrier_is_readable() {
        let sender = keys::generate().unwrap();
        let receiver = keys::generate().unwrap();
        for (profile, size) in [(Profile::BALANCED, 640u16), (Profile::ROBUST, 1024)] {
            let src = document_jpeg(size, size);
            let embedded = embed(&src, b"meet at 18:30", b"pass phrase 1", &sender.public, &receiver.public, profile).unwrap();
            let out = extract(&embedded, b"pass phrase 1", &receiver.private).expect("document carrier must decode");
            assert_eq!(out.as_slice(), b"meet at 18:30");
            for q in [75u8, 40, 30] {
                let re = jpeg_signal::recompress(&embedded, q).unwrap();
                let out = extract(&re, b"pass phrase 1", &receiver.private);
                assert!(out.is_ok(), "document recovery failed at quality {q}: {:?}", out.err());
            }
        }
    }

    #[test]
    fn capacity_is_refused_before_output() {
        let src = sample_jpeg(256, 256);
        let sender = keys::generate().unwrap();
        let receiver = keys::generate().unwrap();
        let big = vec![b'a'; 20_000];
        let err = embed(&src, &big, b"pass phrase 1", &sender.public, &receiver.public, Profile::BALANCED).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Capacity);
    }
}
