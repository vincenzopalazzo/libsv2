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

#ifndef _SV2_KEYFILE_H_
#define _SV2_KEYFILE_H_

#include <stdbool.h>
#include <stddef.h>

#include "sv2_noise.h"

// The static key and certificate a Stratum V2 server presents, in the form
// SRI's sv2-apps use (sv2-certificate writes it, Pool and JDC read it):
//
//   static_private_key    base58check of the 32 byte secret key
//   certificate           base58check of the 74 byte SIGNATURE_NOISE_MESSAGE
//   authority_public_key  the authority key as miners enter it
//                         (sv2_noise_authority_pk_to_base58()), optional
//
// either as three values or as the file an `active_static_key` setting
// points at: TOML, one `name = "value"` per line, `#` comments, and no
// other names (sv2-apps' StaticKeyFile refuses unknown fields too).
// Backend-neutral, and nothing here allocates.

#define SV2_KEYFILE_MAX_SIZE 4096

typedef struct {
	unsigned char static_sk[32];
	unsigned char cert[SV2_NOISE_CERT_SIZE];
	bool has_authority_pk;
	unsigned char authority_pk[32];
} T_SV2_KEYFILE;

// Decode the three values; authority_public_key may be NULL or empty.  On
// error returns SV2_ERR_INVALID and points *why at a sentence naming the
// value at fault.
int sv2_keyfile_decode(T_SV2_KEYFILE *kf, const char *static_private_key, const char *certificate, const char *authority_public_key, const char **why);

// Parse the text of a key file, or read and parse the file at path, which
// only its owner may access.
int sv2_keyfile_parse(T_SV2_KEYFILE *kf, const char *text, const char **why);
int sv2_keyfile_read(T_SV2_KEYFILE *kf, const char *path, const char **why);

// The three lines of a key file, as sv2-certificate writes them.  Returns
// the length or SV2_ERR_OVERFLOW.
int sv2_keyfile_format(const T_SV2_KEYFILE *kf, char *out, size_t out_sz);

void sv2_keyfile_clear(T_SV2_KEYFILE *kf);

#endif
