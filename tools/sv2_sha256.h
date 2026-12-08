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

#ifndef _SV2_SHA256_H_
#define _SV2_SHA256_H_

#include <stddef.h>
#include <stdint.h>

// SHA-256 compression with a midstate interface, for the simulators' nonce
// loop.  A block header is 80 bytes: the first 64 are constant while the
// nonce rolls, so hashing one candidate costs two compressions instead of
// three when the midstate is kept.  Uses the SHA extensions on x86-64 and
// the SHA-2 instructions on ARMv8 when the CPU has them, a portable
// implementation otherwise.

void sv2_sha256_init(uint32_t state[8]);
void sv2_sha256_transform(uint32_t state[8], const unsigned char block[64]);
void sv2_sha256_state_to_bytes(const uint32_t state[8], unsigned char out[32]);

// Which implementation sv2_sha256_transform() resolved to
const char *sv2_sha256_backend(void);

#endif
