#include <zephyr/kernel.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/types.h>
#include <zephyr/random/random.h>
#include <psa/crypto.h>

#include "eid.h"
#include "monocypher-ed25519.h"

#define SAMPLES 100
#define EID_LEN 20
#define EIK_LEN 32
#define PROOF_HASH_LEN 20
#define ROTATION_COUNTER_MAX 96
#define ROTATION_PERIOD_SECONDS 16
#define SHA_OUT 32

static const char *fake_key = "C767DFE5FD7A562F01B16A0892A516A79D3988432D7140ABD2ABC02C96268C90";
static uint8_t msg[SHA_OUT];

static void hex_string_to_bytes(const char *hex, uint8_t *bytes, size_t len) {
  for (size_t i = 0; i < len; i++) {
    sscanf(hex + 2 * i, "%2hhx", &bytes[i]);
  }
}

int main(void) {
    int err;
    uint64_t start_time, end_time, total_k_time;

    printk("Starting epoch rotation measurements\n");
    uint8_t mask;
    uint8_t k_epoch[32];
    uint8_t epoch_key[32];

    uint8_t eik[32];
    hex_string_to_bytes(fake_key, eik, 32);
    err = set_eik(eik);
    if (err) { 
        printk("EIK import failed (err %d)", err); 
        return 0; 
    }

    for (int i = 0; i < SAMPLES; i++){

        start_time = k_uptime_ticks();
        err = rotate_epoch_key(i, k_epoch);
        sys_rand_get(&mask, sizeof(mask));
        memcpy(epoch_key, k_epoch, EIK_LEN);
        end_time =  k_uptime_ticks();

        if (err) {
            printk("rotation failed at %d: %d\n", i, err); 
            break;
        }
        total_k_time = k_ticks_to_us_near64(end_time - start_time);
        printk("%" PRId64 "\n", total_k_time);
    }
    printk("Epoch rotation measurements done\n");
    printk("--------------------------------------\n");
    printk("Starting signature verification measurements\n");
    uint8_t sk[64];
    uint8_t vk[32];
    uint8_t seed[32];
    uint8_t signature[64];
    size_t msg_len = SHA_OUT;
;
    sys_rand_get(seed, sizeof(seed));
    crypto_ed25519_key_pair(sk, vk, seed);
    memset(msg, 0xCC, msg_len);
    crypto_ed25519_sign(signature, sk, msg, msg_len);

    for (int i = 0; i < SAMPLES; i++){
        start_time = k_uptime_ticks();
        err = crypto_ed25519_check(signature, vk, msg, msg_len);
        end_time =  k_uptime_ticks();

        if (err != 0) {
            printk("Signature verification failed");
            break;
        }
        total_k_time = k_ticks_to_us_near64(end_time - start_time);
        printk("%" PRId64 "\n", total_k_time);
    }

    printk("Signature verification measurements done\n");
}
