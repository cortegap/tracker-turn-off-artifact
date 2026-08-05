#include "eid.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <uECC.h>
#include <aes.h>
#include <bn.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h> 

#define K 4
#define CURVE_LEN  21
#define BN_HEX (BN_ARRAY_SIZE * WORD_SIZE * 2)

static const char SECP160R1_N[] = "0100000000000000000001F4C8F927AED3CA752257";

/* Algorithm adapted from: https://github.com/leonboe1/GoogleFindMyTools/blob/main/FMDNCrypto/eid_generator.py */
static void calculate_r(const uint8_t eik[32], uint32_t timestamp, uint8_t r_out[CURVE_LEN]) {
    uint8_t ts_bytes[4];
    uint8_t data[32];
    uint8_t r_prime[32];
    char r_hex[65];
    char n_hex[65];
    char c_hex[BN_HEX + 1];
    size_t nlen;
    struct AES_ctx ctx;
    struct bn a, b, c;

    timestamp &= ~((1U << K) - 1U);
    sys_put_be32(timestamp, ts_bytes);

    memset(&data[0], 0xFF, 11);
    data[11] = K;
    memcpy(&data[12], ts_bytes, 4);
    memset(&data[16], 0x00, 11);
    data[27] = K;
    memcpy(&data[28], ts_bytes, 4);

    memcpy(r_prime, data, sizeof(r_prime));
    AES_init_ctx(&ctx, eik);
    AES_ECB_encrypt(&ctx, r_prime);        /* bytes 0..15  */
    AES_ECB_encrypt(&ctx, r_prime + 16);   /* bytes 16..31 */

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
}

/* Algorithm adapted from: https://github.com/leonboe1/GoogleFindMyTools/blob/main/FMDNCrypto/eid_generator.py */
int generate_eid(const uint8_t eik[32], uint32_t timestamp, uint8_t eid[20]) {
    uint8_t r[CURVE_LEN];
    uint8_t pk[40];

    calculate_r(eik, timestamp, r);
    

    if (!uECC_compute_public_key(r, pk, uECC_secp160r1())) {
      return -1;
    }

    memcpy(eid, pk, 20);
    return 0;
}