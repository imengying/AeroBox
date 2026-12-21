//! Pure-Rust RFC 9106 Argon2id key derivation over `blake2::Blake2b512`.
//!
//! Tsubasa derives a 32-byte PSK from a human password via Argon2id with
//! `t = 3`, `m = 65536` KiB (64 MiB), `p = 4` lanes, and salt
//! `b"tsubasa-psk-v1\x00\x00"`.

use blake2::{
    Blake2b, Blake2b512, Digest,
    digest::consts::{U4, U8, U16, U20, U24, U28, U32, U48},
};
use zeroize::Zeroize;

const ARGON2_VERSION: u32 = 0x13;
const ARGON2_TYPE_ID: u32 = 2;
const SYNC_POINTS: usize = 4;
const BLOCK_QWORDS: usize = 128; // 1024 bytes = 128 * u64

/// Tsubasa PSK derivation parameters (RFC 9106 Section 4 second option).
pub const PSK_TIME: u32 = 3;
pub const PSK_MEMORY_KIB: u32 = 64 * 1024;
pub const PSK_LANES: u32 = 4;
pub const PSK_SALT: &[u8; 16] = b"tsubasa-psk-v1\x00\x00";
pub const PSK_LEN: usize = 32;

/// Derives Tsubasa's 32-byte pre-shared key from a password.
pub fn derive_psk(password: &[u8]) -> [u8; PSK_LEN] {
    let out = argon2id(
        password,
        PSK_SALT,
        PSK_TIME,
        PSK_MEMORY_KIB,
        PSK_LANES,
        PSK_LEN,
    );
    let mut key = [0u8; PSK_LEN];
    key.copy_from_slice(&out);
    key
}

/// Computes RFC 9106 Argon2id with optional secret and associated data omitted.
pub fn argon2id(
    password: &[u8],
    salt: &[u8],
    time_cost: u32,
    memory_kib: u32,
    lanes: u32,
    tag_len: usize,
) -> Vec<u8> {
    argon2id_full(
        password,
        salt,
        &[],
        &[],
        time_cost,
        memory_kib,
        lanes,
        tag_len,
    )
}

/// Computes RFC 9106 Argon2id with all inputs (used for RFC test vectors).
#[allow(clippy::too_many_arguments)]
pub fn argon2id_full(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    associated_data: &[u8],
    time_cost: u32,
    memory_kib: u32,
    lanes: u32,
    tag_len: usize,
) -> Vec<u8> {
    assert!(lanes >= 1, "argon2id: lanes must be >= 1");
    assert!(time_cost >= 1, "argon2id: time_cost must be >= 1");
    assert!(tag_len >= 4, "argon2id: tag_len must be >= 4");

    let p = lanes as usize;
    let m_min = 8 * p;
    let m_req = (memory_kib as usize).max(m_min);
    let segment_len = m_req / (p * SYNC_POINTS);
    let lane_len = segment_len * SYNC_POINTS;
    let m_prime = lane_len * p;

    // Step 1: H_0 (64 bytes)
    let mut h0_hasher = Blake2b512::new();
    h0_hasher.update(lanes.to_le_bytes());
    h0_hasher.update((tag_len as u32).to_le_bytes());
    h0_hasher.update(memory_kib.to_le_bytes());
    h0_hasher.update(time_cost.to_le_bytes());
    h0_hasher.update(ARGON2_VERSION.to_le_bytes());
    h0_hasher.update(ARGON2_TYPE_ID.to_le_bytes());
    h0_hasher.update((password.len() as u32).to_le_bytes());
    h0_hasher.update(password);
    h0_hasher.update((salt.len() as u32).to_le_bytes());
    h0_hasher.update(salt);
    h0_hasher.update((secret.len() as u32).to_le_bytes());
    h0_hasher.update(secret);
    h0_hasher.update((associated_data.len() as u32).to_le_bytes());
    h0_hasher.update(associated_data);
    let mut h0 = [0u8; 64];
    h0.copy_from_slice(&h0_hasher.finalize());

    // Step 2: Allocate memory matrix B[lane][col] as flat Vec<[u64; 128]>.
    let mut mem = vec![[0u64; BLOCK_QWORDS]; m_prime];

    // Initialize first two blocks of every lane.
    let mut seed_input = [0u8; 72];
    seed_input[..64].copy_from_slice(&h0);
    let mut block_bytes = [0u8; 1024];
    for lane in 0..p {
        let base = lane * lane_len;
        seed_input[64..68].copy_from_slice(&0u32.to_le_bytes());
        seed_input[68..72].copy_from_slice(&(lane as u32).to_le_bytes());
        blake2b_long(&seed_input, &mut block_bytes);
        bytes_to_block(&block_bytes, &mut mem[base]);

        seed_input[64..68].copy_from_slice(&1u32.to_le_bytes());
        blake2b_long(&seed_input, &mut block_bytes);
        bytes_to_block(&block_bytes, &mut mem[base + 1]);
    }
    seed_input.zeroize();
    block_bytes.zeroize();
    h0.zeroize();

    // Step 3: Fill slices across passes.
    let mut addr_block = [0u64; BLOCK_QWORDS];
    let mut input_block = [0u64; BLOCK_QWORDS];
    let mut zero_block = [0u64; BLOCK_QWORDS];
    let mut tmp_block = [0u64; BLOCK_QWORDS];

    for pass in 0..time_cost {
        for slice in 0..SYNC_POINTS {
            let data_independent = pass == 0 && slice < 2;
            for lane in 0..p {
                let mut addr_counter = 0u64;
                if data_independent {
                    input_block.fill(0);
                    input_block[0] = pass as u64;
                    input_block[1] = lane as u64;
                    input_block[2] = slice as u64;
                    input_block[3] = m_prime as u64;
                    input_block[4] = time_cost as u64;
                    input_block[5] = ARGON2_TYPE_ID as u64;
                }

                let start_idx = if pass == 0 && slice == 0 { 2 } else { 0 };
                let lane_base = lane * lane_len;

                for idx in start_idx..segment_len {
                    let cur_col = slice * segment_len + idx;
                    let prev_col = if cur_col == 0 {
                        lane_len - 1
                    } else {
                        cur_col - 1
                    };

                    let (j1, j2) = if data_independent {
                        if idx % BLOCK_QWORDS == 0 || (pass == 0 && slice == 0 && idx == 2) {
                            addr_counter += 1;
                            input_block[6] = addr_counter;
                            compress(&zero_block, &input_block, &mut tmp_block);
                            compress(&zero_block, &tmp_block, &mut addr_block);
                        }
                        let val = addr_block[idx % BLOCK_QWORDS];
                        (val as u32, (val >> 32) as u32)
                    } else {
                        let val = mem[lane_base + prev_col][0];
                        (val as u32, (val >> 32) as u32)
                    };

                    let ref_lane = if pass == 0 && slice == 0 {
                        lane
                    } else {
                        (j2 as usize) % p
                    };

                    let ref_col = index_alpha(
                        pass,
                        slice,
                        idx,
                        lane_len,
                        segment_len,
                        ref_lane == lane,
                        j1,
                    );

                    let prev_blk = mem[lane_base + prev_col];
                    let ref_blk = mem[ref_lane * lane_len + ref_col];
                    compress(&prev_blk, &ref_blk, &mut tmp_block);

                    let dst = &mut mem[lane_base + cur_col];
                    if pass == 0 {
                        *dst = tmp_block;
                    } else {
                        for k in 0..BLOCK_QWORDS {
                            dst[k] ^= tmp_block[k];
                        }
                    }
                }
            }
        }
    }

    // Step 4: Final block C = XOR of last block of every lane.
    let mut final_block = mem[lane_len - 1];
    for lane in 1..p {
        let last = &mem[lane * lane_len + lane_len - 1];
        for k in 0..BLOCK_QWORDS {
            final_block[k] ^= last[k];
        }
    }

    let mut final_bytes = [0u8; 1024];
    block_to_bytes(&final_block, &mut final_bytes);
    let mut out = vec![0u8; tag_len];
    blake2b_long(&final_bytes, &mut out);

    // Zeroize sensitive working memory.
    for blk in &mut mem {
        blk.zeroize();
    }
    addr_block.zeroize();
    input_block.zeroize();
    zero_block.zeroize();
    tmp_block.zeroize();
    final_block.zeroize();
    final_bytes.zeroize();

    out
}

fn index_alpha(
    pass: u32,
    slice: usize,
    index: usize,
    lane_len: usize,
    segment_len: usize,
    same_lane: bool,
    pseudo_rand: u32,
) -> usize {
    let ref_area_size = if pass == 0 {
        if slice == 0 {
            index - 1
        } else if same_lane {
            slice * segment_len + index - 1
        } else {
            slice * segment_len - usize::from(index == 0)
        }
    } else if same_lane {
        lane_len - segment_len + index - 1
    } else {
        lane_len - segment_len - usize::from(index == 0)
    };

    let mut rel_pos = pseudo_rand as u64;
    rel_pos = (rel_pos * rel_pos) >> 32;
    rel_pos = (ref_area_size as u64) - 1 - (((ref_area_size as u64) * rel_pos) >> 32);

    let start_pos = if pass != 0 && slice != SYNC_POINTS - 1 {
        (slice + 1) * segment_len
    } else {
        0
    };

    (start_pos + rel_pos as usize) % lane_len
}

fn blake2b_long(input: &[u8], out: &mut [u8]) {
    let out_len = out.len();
    let len_le = (out_len as u32).to_le_bytes();
    if out_len <= 64 {
        blake2b_var(&[&len_le, input], out);
        return;
    }

    let mut v = [0u8; 64];
    let mut h = Blake2b512::new();
    h.update(len_le);
    h.update(input);
    v.copy_from_slice(&h.finalize());

    out[..32].copy_from_slice(&v[..32]);
    let mut pos = 32;
    let mut remaining = out_len - 32;

    while remaining > 64 {
        let mut h = Blake2b512::new();
        h.update(v);
        v.copy_from_slice(&h.finalize());
        out[pos..pos + 32].copy_from_slice(&v[..32]);
        pos += 32;
        remaining -= 32;
    }

    blake2b_var(&[&v], &mut out[pos..pos + remaining]);
}

/// Computes BLAKE2b with arbitrary digest length `1..=64` using standard
/// parameter block (`out.len()`), handling common lengths directly and arbitrary
/// lengths cleanly.
fn blake2b_var(chunks: &[&[u8]], out: &mut [u8]) {
    match out.len() {
        64 => {
            let mut h = Blake2b512::new();
            for c in chunks {
                h.update(c);
            }
            out.copy_from_slice(&h.finalize());
        }
        32 => {
            let mut h = Blake2b::<U32>::new();
            for c in chunks {
                h.update(c);
            }
            out.copy_from_slice(&h.finalize());
        }
        16 => {
            let mut h = Blake2b::<U16>::new();
            for c in chunks {
                h.update(c);
            }
            out.copy_from_slice(&h.finalize());
        }
        8 => {
            let mut h = Blake2b::<U8>::new();
            for c in chunks {
                h.update(c);
            }
            out.copy_from_slice(&h.finalize());
        }
        4 => {
            let mut h = Blake2b::<U4>::new();
            for c in chunks {
                h.update(c);
            }
            out.copy_from_slice(&h.finalize());
        }
        48 => {
            let mut h = Blake2b::<U48>::new();
            for c in chunks {
                h.update(c);
            }
            out.copy_from_slice(&h.finalize());
        }
        28 => {
            let mut h = Blake2b::<U28>::new();
            for c in chunks {
                h.update(c);
            }
            out.copy_from_slice(&h.finalize());
        }
        24 => {
            let mut h = Blake2b::<U24>::new();
            for c in chunks {
                h.update(c);
            }
            out.copy_from_slice(&h.finalize());
        }
        20 => {
            let mut h = Blake2b::<U20>::new();
            for c in chunks {
                h.update(c);
            }
            out.copy_from_slice(&h.finalize());
        }
        n => panic!("unsupported blake2b output length {n}"),
    }
}

fn bytes_to_block(src: &[u8; 1024], dst: &mut [u64; BLOCK_QWORDS]) {
    for (i, chunk) in src.as_chunks::<8>().0.iter().enumerate() {
        dst[i] = u64::from_le_bytes(*chunk);
    }
}

fn block_to_bytes(src: &[u64; BLOCK_QWORDS], dst: &mut [u8; 1024]) {
    for (i, &w) in src.iter().enumerate() {
        dst[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
}

#[inline(always)]
fn f_blamka(x: u64, y: u64) -> u64 {
    let lo_x = x & 0xFFFF_FFFF;
    let lo_y = y & 0xFFFF_FFFF;
    x.wrapping_add(y)
        .wrapping_add(2u64.wrapping_mul(lo_x.wrapping_mul(lo_y)))
}

#[inline(always)]
fn gb(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64) {
    *a = f_blamka(*a, *b);
    *d = (*d ^ *a).rotate_right(32);
    *c = f_blamka(*c, *d);
    *b = (*b ^ *c).rotate_right(24);
    *a = f_blamka(*a, *b);
    *d = (*d ^ *a).rotate_right(16);
    *c = f_blamka(*c, *d);
    *b = (*b ^ *c).rotate_right(63);
}

#[inline(always)]
fn blamka_round(v: &mut [u64; 16]) {
    let [
        v0,
        v1,
        v2,
        v3,
        v4,
        v5,
        v6,
        v7,
        v8,
        v9,
        v10,
        v11,
        v12,
        v13,
        v14,
        v15,
    ] = v;
    gb(v0, v4, v8, v12);
    gb(v1, v5, v9, v13);
    gb(v2, v6, v10, v14);
    gb(v3, v7, v11, v15);
    gb(v0, v5, v10, v15);
    gb(v1, v6, v11, v12);
    gb(v2, v7, v8, v13);
    gb(v3, v4, v9, v14);
}

fn compress(x: &[u64; BLOCK_QWORDS], y: &[u64; BLOCK_QWORDS], out: &mut [u64; BLOCK_QWORDS]) {
    let mut r = [0u64; BLOCK_QWORDS];
    for i in 0..BLOCK_QWORDS {
        r[i] = x[i] ^ y[i];
    }
    let mut z = r;

    // Apply P row-wise (8 rows of 16 u64s).
    for row in 0..8 {
        let base = row * 16;
        let mut v = [0u64; 16];
        v.copy_from_slice(&z[base..base + 16]);
        blamka_round(&mut v);
        z[base..base + 16].copy_from_slice(&v);
    }

    // Apply P column-wise (8 columns of 8 pairs of u64s).
    for col in 0..8 {
        let mut v = [0u64; 16];
        for r_idx in 0..8 {
            v[2 * r_idx] = z[r_idx * 16 + 2 * col];
            v[2 * r_idx + 1] = z[r_idx * 16 + 2 * col + 1];
        }
        blamka_round(&mut v);
        for r_idx in 0..8 {
            z[r_idx * 16 + 2 * col] = v[2 * r_idx];
            z[r_idx * 16 + 2 * col + 1] = v[2 * r_idx + 1];
        }
    }

    for i in 0..BLOCK_QWORDS {
        out[i] = z[i] ^ r[i];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9106_argon2id_test_vector() {
        // RFC 9106 Appendix A.3: Argon2id test vector
        // t=3, m=32 KiB, p=4, tagLen=32
        // P = 0x01*32, S = 0x02*16, K = 0x03*8, X = 0x04*12
        let p = [0x01u8; 32];
        let s = [0x02u8; 16];
        let k = [0x03u8; 8];
        let x = [0x04u8; 12];
        let got = argon2id_full(&p, &s, &k, &x, 3, 32, 4, 32);
        let expected: [u8; 32] = [
            0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b,
            0x53, 0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9,
            0x6b, 0x01, 0xe6, 0x59,
        ];
        assert_eq!(got.as_slice(), &expected);
    }
}
