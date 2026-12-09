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

#ifndef _SV2_TOOL_NET_H_
#define _SV2_TOOL_NET_H_

#include "sv2_noise.h"

// Blocking TCP plumbing for the simulators.  A DATUM integration uses the
// gateway's own epoll thread pool instead; nothing here is meant for that.

#define SV2_TOOL_MAX_FRAME (6 + 200000)

typedef struct {
	int fd;
	T_SV2_NOISE noise;
	unsigned char rx[SV2_TOOL_MAX_FRAME + 4096];
	uint32_t rx_len;
	unsigned char tx[SV2_TOOL_MAX_FRAME + 4096];
	unsigned char frame[SV2_TOOL_MAX_FRAME];
	// frames queued by sv2_tool_cork(), written together by sv2_tool_uncork()
	unsigned char batch[65536];
	uint32_t batch_len;
	bool corked;
} T_SV2_TOOL_CONN;

int sv2_tool_listen(const char *addr, uint16_t port);
int sv2_tool_accept(int listen_fd);
int sv2_tool_connect(const char *host, uint16_t port);
// When set, sv2_tool_connect() asks for this receive buffer size before
// connecting, so the peer's sends back up once the tool stops reading.
extern int sv2_tool_connect_rcvbuf;

// Run the handshake over conn->fd.  The noise struct must already be
// initialised for the right role.
int sv2_tool_handshake_responder(T_SV2_TOOL_CONN *c, uint32_t now);
int sv2_tool_handshake_initiator(T_SV2_TOOL_CONN *c, uint32_t now);

// Encrypt and send one plaintext frame
int sv2_tool_send_frame(T_SV2_TOOL_CONN *c, const unsigned char *frame, uint32_t len);
// Encoders write into the upper half of the tx buffer; the lower half is
// the encrypted output.  Keeps every message off the stack.
#define ENC_BUF(c) ((c)->tx + sizeof((c)->tx) / 2)
#define ENC_CAP(c) ((uint32_t)(sizeof((c)->tx) / 2))
// Send the message an encoder left in ENC_BUF(c).  len is what the encoder
// returned: a negative one is logged under the message's name and
// returned, and so is a send that fails.
int sv2_tool_send_msg(T_SV2_TOOL_CONN *c, int len, const char *what);
// Between these, sv2_tool_send_frame() queues frames and sv2_tool_uncork()
// writes them in one write(): what a proxy's burst of channel opens looks
// like to the server, one read with all of them in it.  A frame that does
// not fit the queue flushes it first.
void sv2_tool_cork(T_SV2_TOOL_CONN *c);
int sv2_tool_uncork(T_SV2_TOOL_CONN *c);

// Block until one plaintext frame is available in c->frame; returns its
// length or a negative error (SV2_ERR_TRUNCATED on EOF).
int sv2_tool_recv_frame(T_SV2_TOOL_CONN *c);

// The next frame if one is already buffered, without reading the socket:
// its length, SV2_NEED_MORE if none is complete, or a negative error.  A
// caller that polls the socket must drain these first, since poll() does
// not see bytes that were read with an earlier frame.
int sv2_tool_buffered_frame(T_SV2_TOOL_CONN *c);

// A randomized libsecp256k1 context for the process; NULL, logged, if
// there is none to be had
secp256k1_context *sv2_tool_secp_context(void);

uint32_t sv2_tool_now(void);
void sv2_tool_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif
