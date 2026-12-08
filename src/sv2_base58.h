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

#ifndef _SV2_BASE58_H_
#define _SV2_BASE58_H_

#include <stddef.h>

#include "sv2_types.h"

// Base58check, the text form SRI gives its keys and certificates: the data,
// then the first 4 bytes of its double SHA-256, in base58.  Backend-neutral:
// it uses only sv2_crypto_sha256(), which both backends provide.

// Longest data this encodes (a 74 byte certificate needs the most)
#define SV2_BASE58CHECK_MAX_DATA 96
// Buffer size that holds the text of SV2_BASE58CHECK_MAX_DATA bytes and its NUL
#define SV2_BASE58CHECK_MAX_TEXT 140

// Writes the NUL-terminated text and returns its length, or a negative
// SV2_ERR_*: SV2_ERR_OVERFLOW when out_sz is too small, SV2_ERR_INVALID
// when len exceeds SV2_BASE58CHECK_MAX_DATA.
int sv2_base58check_encode(const unsigned char *data, size_t len, char *out, size_t out_sz);

// Decodes exactly len bytes into out.  SV2_ERR_INVALID for a character
// outside the alphabet, a wrong checksum or a different length.
int sv2_base58check_decode(const char *in, unsigned char *out, size_t len);

#endif
