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

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "sv2_crypto.h"
#include "sv2_tool_net.h"

uint32_t sv2_tool_now(void) {
	return (uint32_t)time(NULL);
}

void sv2_tool_log(const char *fmt, ...) {
	va_list ap;
	struct timespec ts;
	struct tm tm;
	char stamp[32];
	clock_gettime(CLOCK_REALTIME, &ts);
	gmtime_r(&ts.tv_sec, &tm);
	strftime(stamp, sizeof(stamp), "%H:%M:%S", &tm);
	fprintf(stdout, "%s.%03ld ", stamp, ts.tv_nsec / 1000000L);
	va_start(ap, fmt);
	vfprintf(stdout, fmt, ap);
	va_end(ap);
	fputc('\n', stdout);
	fflush(stdout);
}

secp256k1_context *sv2_tool_secp_context(void) {
	secp256k1_context *secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	unsigned char seed[32];
	sv2_crypto_random(seed, sizeof(seed));
	if (!secp256k1_context_randomize(secp, seed)) {
		sv2_tool_log("context randomize failed");
		secp256k1_context_destroy(secp);
		return NULL;
	}
	return secp;
}

int sv2_tool_listen(const char *addr, uint16_t port) {
	struct sockaddr_in sa;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	int one = 1;
	if (fd < 0) return -1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1) {
		close(fd);
		return -1;
	}
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(fd, 16) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

int sv2_tool_accept(int listen_fd) {
	int fd = accept(listen_fd, NULL, NULL);
	int one = 1;
	if (fd >= 0) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	return fd;
}

int sv2_tool_connect_rcvbuf = 0;

int sv2_tool_connect(const char *host, uint16_t port) {
	struct addrinfo hints, *res, *p;
	char portstr[8];
	int fd = -1;
	int one = 1;
	
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	snprintf(portstr, sizeof(portstr), "%u", (unsigned)port);
	if (getaddrinfo(host, portstr, &hints, &res) != 0) return -1;
	for (p = res; p; p = p->ai_next) {
		fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
		if (fd < 0) continue;
		// before connect, so the window the peer is told is this small too
		if (sv2_tool_connect_rcvbuf > 0) setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sv2_tool_connect_rcvbuf, sizeof(sv2_tool_connect_rcvbuf));
		if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);
	if (fd >= 0) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	return fd;
}

static int sv2_tool_read_exact(int fd, unsigned char *buf, size_t len) {
	size_t got = 0;
	while (got < len) {
		ssize_t n = read(fd, buf + got, len - got);
		if (n == 0) return SV2_ERR_TRUNCATED;
		if (n < 0) {
			if (errno == EINTR) continue;
			return SV2_ERR_TRUNCATED;
		}
		got += (size_t)n;
	}
	return SV2_OK;
}

static int sv2_tool_write_all(int fd, const unsigned char *buf, size_t len) {
	size_t sent = 0;
	while (sent < len) {
		ssize_t n = write(fd, buf + sent, len - sent);
		if (n < 0) {
			if (errno == EINTR) continue;
			return SV2_ERR_TRUNCATED;
		}
		sent += (size_t)n;
	}
	return SV2_OK;
}

int sv2_tool_handshake_responder(T_SV2_TOOL_CONN *c, uint32_t now) {
	unsigned char act1[SV2_NOISE_ACT1_SIZE], act2[SV2_NOISE_ACT2_SIZE];
	int r = sv2_tool_read_exact(c->fd, act1, sizeof(act1));
	if (r != SV2_OK) return r;
	r = sv2_noise_responder_act2(&c->noise, act1, act2, now);
	if (r != SV2_OK) return r;
	c->rx_len = 0;
	return sv2_tool_write_all(c->fd, act2, sizeof(act2));
}

int sv2_tool_handshake_initiator(T_SV2_TOOL_CONN *c, uint32_t now) {
	unsigned char act1[SV2_NOISE_ACT1_SIZE], act2[SV2_NOISE_ACT2_SIZE];
	int r = sv2_noise_initiator_act1(&c->noise, act1);
	if (r != SV2_OK) return r;
	r = sv2_tool_write_all(c->fd, act1, sizeof(act1));
	if (r != SV2_OK) return r;
	r = sv2_tool_read_exact(c->fd, act2, sizeof(act2));
	if (r != SV2_OK) return r;
	c->rx_len = 0;
	return sv2_noise_initiator_act2(&c->noise, act2, now);
}

int sv2_tool_send_frame(T_SV2_TOOL_CONN *c, const unsigned char *frame, uint32_t len) {
	int n = sv2_noise_encrypt_frame(&c->noise, frame, len, c->tx, sizeof(c->tx));
	if (n < 0) return n;
	if (c->corked) {
		if (c->batch_len + (uint32_t)n > sizeof(c->batch)) {
			int r = sv2_tool_uncork(c);
			if (r != SV2_OK) return r;
			c->corked = true;
		}
		if ((uint32_t)n <= sizeof(c->batch)) {
			memcpy(c->batch + c->batch_len, c->tx, (size_t)n);
			c->batch_len += (uint32_t)n;
			return SV2_OK;
		}
	}
	return sv2_tool_write_all(c->fd, c->tx, (size_t)n);
}

int sv2_tool_send_msg(T_SV2_TOOL_CONN *c, int len, const char *what) {
	int r;
	if (len < 0) {
		sv2_tool_log("encode %s failed: %d", what, len);
		return len;
	}
	r = sv2_tool_send_frame(c, ENC_BUF(c), (uint32_t)len);
	if (r != SV2_OK) sv2_tool_log("send %s failed: %d", what, r);
	return r;
}

void sv2_tool_cork(T_SV2_TOOL_CONN *c) {
	c->corked = true;
}

int sv2_tool_uncork(T_SV2_TOOL_CONN *c) {
	int r = SV2_OK;
	c->corked = false;
	if (c->batch_len) r = sv2_tool_write_all(c->fd, c->batch, c->batch_len);
	c->batch_len = 0;
	return r;
}

int sv2_tool_buffered_frame(T_SV2_TOOL_CONN *c) {
	uint32_t out_len, consumed;
	int r = sv2_noise_read_frame(&c->noise, c->rx, c->rx_len, c->frame, sizeof(c->frame), &out_len, &consumed);
	if (consumed) {
		memmove(c->rx, c->rx + consumed, c->rx_len - consumed);
		c->rx_len -= consumed;
	}
	return r == SV2_OK ? (int)out_len : r;
}

int sv2_tool_recv_frame(T_SV2_TOOL_CONN *c) {
	for (;;) {
		ssize_t n;
		// a frame is at least its header, so its length is never SV2_NEED_MORE
		int r = sv2_tool_buffered_frame(c);
		if (r != SV2_NEED_MORE) return r;
		if (c->rx_len >= sizeof(c->rx)) return SV2_ERR_OVERFLOW;
		n = read(c->fd, c->rx + c->rx_len, sizeof(c->rx) - c->rx_len);
		if (n == 0) return SV2_ERR_TRUNCATED;
		if (n < 0) {
			if (errno == EINTR) continue;
			return SV2_ERR_TRUNCATED;
		}
		c->rx_len += (uint32_t)n;
	}
}
