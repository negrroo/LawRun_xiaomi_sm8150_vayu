// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * 4.14.336 ships the zinc-derived blake2s library in lib/crypto, so the
 * generic implementation lives there now. This file only provides
 * blake2s_hmac (which the kernel library does not have and is not remapped by compat.h on 4.14) and the module
 * init hook wireguard's main.c expects; the kernel library runs its own
 * selftest at init.
 */

#include <crypto/blake2s.h>
#include <linux/string.h>
#include <linux/init.h>

void blake2s_hmac(u8 *out, const u8 *in, const u8 *key,
		       const size_t outlen, const size_t inlen,
		       const size_t keylen)
{
	struct blake2s_state state;
	u8 x_key[BLAKE2S_BLOCK_SIZE] __aligned(__alignof__(u32)) = { 0 };
	u8 i_hash[BLAKE2S_HASH_SIZE] __aligned(__alignof__(u32));
	int i;

	if (keylen > BLAKE2S_BLOCK_SIZE) {
		blake2s_init(&state, BLAKE2S_HASH_SIZE);
		blake2s_update(&state, key, keylen);
		blake2s_final(&state, x_key);
	} else
		memcpy(x_key, key, keylen);

	for (i = 0; i < BLAKE2S_BLOCK_SIZE; ++i)
		x_key[i] ^= 0x36;

	blake2s_init(&state, BLAKE2S_HASH_SIZE);
	blake2s_update(&state, x_key, BLAKE2S_BLOCK_SIZE);
	blake2s_update(&state, in, inlen);
	blake2s_final(&state, i_hash);

	for (i = 0; i < BLAKE2S_BLOCK_SIZE; ++i)
		x_key[i] ^= 0x5c ^ 0x36;

	blake2s_init(&state, BLAKE2S_HASH_SIZE);
	blake2s_update(&state, x_key, BLAKE2S_BLOCK_SIZE);
	blake2s_update(&state, i_hash, BLAKE2S_HASH_SIZE);
	blake2s_final(&state, i_hash);

	memcpy(out, i_hash, outlen);
	memzero_explicit(x_key, BLAKE2S_BLOCK_SIZE);
	memzero_explicit(i_hash, BLAKE2S_HASH_SIZE);
}

int __init blake2s_mod_init(void)
{
	return 0;
}
