#include "eid.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <uECC.h>
#include <bn.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h> 
#include <psa/crypto.h>

#define K 4
#define CURVE_LEN  21
#define BN_HEX (BN_ARRAY_SIZE * WORD_SIZE * 2)

static psa_key_id_t epoch_key = PSA_KEY_ID_NULL;
static psa_key_id_t root_key = PSA_KEY_ID_NULL;
static const char SECP160R1_N[] = "0100000000000000000001F4C8F927AED3CA752257";


/* Algorithm adapted from: https://github.com/leonboe1/GoogleFindMyTools/blob/main/FMDNCrypto/eid_generator.py */
static int calculate_r(uint32_t timestamp, uint8_t r_out[CURVE_LEN]) {
    uint8_t ts_bytes[4];
    uint8_t data[32];
    uint8_t r_prime[32];
    char r_hex[65];
    char n_hex[65];
    char c_hex[BN_HEX + 1];
    size_t nlen;
    struct bn a, b, c;

    timestamp &= ~((1U << K) - 1U);
    sys_put_be32(timestamp, ts_bytes);

    memset(&data[0], 0xFF, 11);
    data[11] = K;
    memcpy(&data[12], ts_bytes, 4);
    memset(&data[16], 0x00, 11);
    data[27] = K;
    memcpy(&data[28], ts_bytes, 4);
    size_t olen;

	if (psa_cipher_encrypt(epoch_key, PSA_ALG_ECB_NO_PADDING, data, 32, r_prime, 32, &olen)!= 0) {
        return -1;
    }

    bin2hex(r_prime, sizeof(r_prime), r_hex, sizeof(r_hex));

    memset(n_hex, '0', 64);
    n_hex[64] = '\0';
    nlen = strlen(SECP160R1_N);
    memcpy(n_hex + (64 - nlen), SECP160R1_N, nlen);

    bignum_from_string(&a, r_hex, 64);
    bignum_from_string(&b, n_hex, 64);
    bignum_mod(&a, &b, &c);
    bignum_to_string(&c, c_hex, BN_HEX);

    hex2bin(c_hex + (BN_HEX - 2 * CURVE_LEN), 2 * CURVE_LEN, r_out, CURVE_LEN);
    return 0;
}

/* Algorithm adapted from: https://github.com/leonboe1/GoogleFindMyTools/blob/main/FMDNCrypto/eid_generator.py */
int generate_eid(uint32_t timestamp, uint8_t eid[20]) {
    uint8_t r[CURVE_LEN];
    uint8_t pk[40];

    if (calculate_r(timestamp, r)!= 0) {
        return -1;
    }
    
    if (!uECC_compute_public_key(r, pk, uECC_secp160r1())) {
      return -1;
    }

    memcpy(eid, pk, 20);
    return 0;
}

static int set_key(const uint8_t key[32], psa_key_id_t* new_key) {
    int err;

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;

    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECB_NO_PADDING);

    err = psa_import_key(&attr, key, 32, new_key);
    psa_reset_key_attributes(&attr);
    if (err != 0) {
        return err;
    }
    return 0;
}


int set_eik(const uint8_t eik[32]) {
    psa_key_id_t new_key = PSA_KEY_ID_NULL;
    int err = set_key(eik, &new_key);
    if (err != 0) {
        return err;
    }
    root_key = new_key;
	return 0;
}

int set_fixed_epoch_key(const uint8_t eik[32]) {
    psa_key_id_t new_key = PSA_KEY_ID_NULL;
    int err = set_key(eik, &new_key);
    if (err != 0) {
        return err;
    }
    epoch_key = new_key;
	return 0;
}

int rotate_epoch_key(uint32_t counter, uint8_t* k_epoch) {
    size_t olen;
    uint8_t aes_in[32] = {0};

    sys_put_be32(counter, &aes_in[0]);
    aes_in[15] = 0;
    sys_put_be32(counter, &aes_in[16]);
    aes_in[31] = 1;

    if (psa_cipher_encrypt(root_key, PSA_ALG_ECB_NO_PADDING, aes_in, 32, k_epoch, 32, &olen)!= 0) {
        return -1;
    }

    psa_key_id_t new_key = PSA_KEY_ID_NULL;
    int err = set_key(k_epoch, &new_key);

    if (err != 0) {
        return err;
    }

    psa_destroy_key(epoch_key);
	epoch_key = new_key;
	return 0;
}