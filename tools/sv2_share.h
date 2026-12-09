/*
 *
 * libsv2
 * Stratum V2 in C: the Noise handshake, certificates and key files,
 * framing, encoding and the mining messages
 *
 * https://github.com/vincenzopalazzo/libsv2
 *
 * ---
 *
 * Copyright (c) 2026 Vincenzo Palazzo <vincenzopalazzodev@gmail.com> (https://github.com/vincenzopalazzo)
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
 * LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
 * OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 */

#ifndef _SV2_SHARE_H_
#define _SV2_SHARE_H_

#include "sv2_types.h"

// Proof-of-work arithmetic shared by the simulators.  Byte orders follow
// the wire: prev_hash, merkle path entries and the merkle root are the raw
// SHA256d outputs exactly as they sit in the 80 byte block header; targets
// and hashes compare as little endian 256 bit integers.

// Merkle root for a coinbase assembled from the extended job parts:
//   coinbase = prefix || extranonce_prefix || extranonce || suffix
int sv2_share_merkle_root(T_SV2_BYTES prefix, T_SV2_BYTES extranonce_prefix, T_SV2_BYTES extranonce, T_SV2_BYTES suffix, const unsigned char *merkle_path, uint8_t merkle_path_count, unsigned char root[32]);

// Serialise the header and return its SHA256d
void sv2_share_header_hash(uint32_t version, const unsigned char prev_hash[32], const unsigned char merkle_root[32], uint32_t ntime, uint32_t nbits, uint32_t nonce, unsigned char hash[32]);

// hash <= target, both little endian
bool sv2_share_meets_target(const unsigned char hash[32], const unsigned char target[32]);

// Target with the top `shift` bits clear: 2^(256-shift) - 1.  shift 32 is
// close to difficulty 1; shift 12 needs about 4096 hashes per share.
void sv2_share_target_from_shift(unsigned int shift, unsigned char target[32]);

void sv2_share_hex(const unsigned char *in, size_t len, char *out);
// The other way: exactly 2 * n hex digits into out, false for anything else
bool sv2_share_unhex(const char *hex, unsigned char *out, size_t n);

// Scan nonce_count nonces from nonce_start for a header hash at or below
// target, keeping the midstate of the constant first 64 bytes.  Returns 1
// with *found_nonce and hash filled in, 0 when the range is exhausted or
// *stop became non-zero.
int sv2_share_scan(uint32_t version, const unsigned char prev_hash[32], const unsigned char merkle_root[32], uint32_t ntime, uint32_t nbits, uint32_t nonce_start, uint32_t nonce_count, const unsigned char target[32], uint32_t *found_nonce, unsigned char hash[32], volatile int *stop);

// Cross-check sv2_share_scan() against the reference hash on a few inputs;
// returns true when they agree.
bool sv2_share_scan_selftest(void);

#endif
