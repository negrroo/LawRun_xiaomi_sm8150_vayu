/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/*
 * Shim over the kernel's 4.14.336 blake2s library (identical zinc-derived
 * API and struct layout); adds only the hmac helper wireguard needs.
 */

#ifndef _ZINC_BLAKE2S_H
#define _ZINC_BLAKE2S_H

#include <crypto/blake2s.h>

void blake2s_hmac(u8 *out, const u8 *in, const u8 *key, const size_t outlen,
		  const size_t inlen, const size_t keylen);

#endif /* _ZINC_BLAKE2S_H */
