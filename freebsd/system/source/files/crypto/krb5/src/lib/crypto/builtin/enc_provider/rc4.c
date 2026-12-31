/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Almanack LLC */

/*
 * RC4 for krb5's arcfour-hmac, in place of the file of this name in krb5,
 * whose notice names an owner but grants nothing. Written from the
 * algorithm's published description to krb5's interface (crypto_int.h).
 */

#include "crypto_int.h"

#ifdef K5_BUILTIN_RC4

#define KEY_LENGTH 16

struct rc4 {
	unsigned char s[256];
	unsigned char i, j;
	unsigned char keyed;
};

static void
rc4_key(struct rc4 *c, const unsigned char *key, size_t length)
{
	unsigned int n, j = 0;
	unsigned char t;

	for (n = 0; n < 256; n++)
		c->s[n] = n;
	for (n = 0; n < 256; n++) {
		t = c->s[n];
		j = (j + t + key[n % length]) & 255;
		c->s[n] = c->s[j];
		c->s[j] = t;
	}
	c->i = c->j = 0;
	c->keyed = 1;
}

static void
rc4_crypt(struct rc4 *c, unsigned char *p, size_t length)
{
	unsigned char a, b;

	for (; length > 0; length--) {
		a = c->s[++c->i];
		c->j += a;
		b = c->s[c->j];
		c->s[c->i] = b;
		c->s[c->j] = a;
		*p++ ^= c->s[(unsigned char)(a + b)];
	}
}

/*
 * Encrypt or decrypt in place. A caller's state goes on from one call to the
 * next, and has the key of the first.
 */
static krb5_error_code
crypt_iov(krb5_key key, const krb5_data *state, krb5_crypto_iov *data,
    size_t num_data)
{
	struct rc4 own, *c = &own;
	size_t n;

	if (key->keyblock.length != KEY_LENGTH)
		return (KRB5_BAD_KEYSIZE);
	if (state != NULL && state->length != sizeof(*c))
		return (KRB5_BAD_MSIZE);
	if (state != NULL)
		c = (void *)state->data;
	if (state == NULL || !c->keyed)
		rc4_key(c, key->keyblock.contents, key->keyblock.length);
	for (n = 0; n < num_data; n++)
		if (ENCRYPT_IOV(&data[n]))
			rc4_crypt(c, (unsigned char *)data[n].data.data,
			    data[n].data.length);
	zap(&own, sizeof(own));
	return (0);
}

static krb5_error_code
init_state(const krb5_keyblock *key, krb5_keyusage usage, krb5_data *state)
{
	struct rc4 *c;

	(void)key;
	(void)usage;
	c = calloc(1, sizeof(*c));
	if (c == NULL)
		return (ENOMEM);
	*state = make_data(c, sizeof(*c));
	return (0);
}

static void
free_state(krb5_data *state)
{
	zapfree(state->data, state->length);
	*state = empty_data();
}

const struct krb5_enc_provider krb5int_enc_arcfour = {
	.block_size = 1,
	.keybytes = KEY_LENGTH,
	.keylength = KEY_LENGTH,
	.encrypt = crypt_iov,
	.decrypt = crypt_iov,
	.init_state = init_state,
	.free_state = free_state,
};

#endif /* K5_BUILTIN_RC4 */
