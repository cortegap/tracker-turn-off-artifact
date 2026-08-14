#include <zephyr/ztest.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/types.h>

#include "eid.h"
#include "sha256.h"
#include "monocypher-ed25519.h"

#define SAMPLES 100
#define EID_LEN 20
#define PROOF_HASH_LEN 20
#define ROTATION_COUNTER_MAX 96
#define ROTATION_PERIOD_SECONDS 16


static int test_err;
static uint8_t seed[32];
static uint8_t sk[64];
static uint8_t vk[32];
static uint8_t fake_key_bytes[32];
static uint8_t sha_out[32];
static uint8_t eid[ROTATION_COUNTER_MAX][EID_LEN];
static uint8_t msg[ROTATION_COUNTER_MAX * EID_LEN];

static uint8_t signature_1[64];
static uint8_t signature_8[64];
static uint8_t signature_16[64];
static uint8_t signature_24[64];
static uint8_t signature_32[64];
static uint8_t signature_40[64];
static uint8_t signature_48[64];
static uint8_t signature_56[64];
static uint8_t signature_64[64];
static uint8_t signature_72[64];
static uint8_t signature_80[64];
static uint8_t signature_88[64];
static uint8_t signature_96[64];

static uint8_t hash_1[32];
static uint8_t hash_8[32];
static uint8_t hash_16[32];
static uint8_t hash_24[32];
static uint8_t hash_32[32];
static uint8_t hash_40[32];
static uint8_t hash_48[32];
static uint8_t hash_56[32];
static uint8_t hash_64[32];
static uint8_t hash_72[32];
static uint8_t hash_80[32];
static uint8_t hash_88[32];
static uint8_t hash_96[32];

static uint8_t ind_vector_1[12];
static uint8_t ind_vector_8[12];
static uint8_t ind_vector_16[12];
static uint8_t ind_vector_24[12];
static uint8_t ind_vector_32[12];
static uint8_t ind_vector_40[12];
static uint8_t ind_vector_48[12];
static uint8_t ind_vector_56[12];
static uint8_t ind_vector_64[12];
static uint8_t ind_vector_72[12];
static uint8_t ind_vector_80[12];
static uint8_t ind_vector_88[12];
static uint8_t ind_vector_96[12];

static size_t msg_len = 0;
static uint8_t mask = 135;
static uint8_t start_idx = 210;
static const char *fake_key = "C767DFE5FD7A562F01B16A0892A516A79D3988432D7140ABD2ABC02C96268C90";
static const char *seed_str = "73865bdd0e6c7092eef21341e6602cdd53152d242fa7bb0c9eb6e001f504a09d";

volatile uint32_t bench_sink_turnoff;

static void hex_string_to_bytes(const char *hex, uint8_t *bytes, size_t len) {
  for (size_t i = 0; i < len; i++) {
    sscanf(hex + 2 * i, "%2hhx", &bytes[i]);
  }
}

static void reconstruct_message(uint8_t ind_vector[12]) {
    msg_len = 0;
    uint8_t shift = (start_idx - mask + 256) % 256;

    for (uint8_t i = 0; i < ROTATION_COUNTER_MAX; i++) {
        if (ind_vector[i / 8] & (1 << (7 - (i % 8)))) {
            uint8_t j = (i + shift) % ROTATION_COUNTER_MAX;
            memcpy(msg + msg_len, eid[j], EID_LEN);
            msg_len += EID_LEN;
        }
    }
}

static void set_first_n(uint8_t vec[12], int n) {
    int count = n;
    memset(vec, 0, 12);
    for (int i = 0; i < 12; i++) {
        if (count >= 8) {
            vec[i] = 0xFF;
            count -= 8;
        } else {
            vec[i] = (uint8_t)(0xFFU << (8 - count));
            break;
        }
    }
}

static void suite_setup() {
    hex_string_to_bytes(fake_key, fake_key_bytes, 32);

    hex_string_to_bytes(seed_str, seed, 32);
    crypto_ed25519_key_pair(sk, vk, seed);

    for (int i = 0; i < ROTATION_COUNTER_MAX; i++) {
        test_err = generate_eid(fake_key_bytes, i * ROTATION_PERIOD_SECONDS, eid[i]);
        zassert_equal(test_err, 0, "suite_setup failed: %d", test_err);
    }

    SHA256_CTX ctx;

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 1 * EID_LEN);
    sha256_final(&ctx, hash_1);

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 8 * EID_LEN);
    sha256_final(&ctx, hash_8);

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 16 * EID_LEN);
    sha256_final(&ctx, hash_16);

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 24 * EID_LEN);
    sha256_final(&ctx, hash_24);

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 32 * EID_LEN);
    sha256_final(&ctx, hash_32);

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 40 * EID_LEN);
    sha256_final(&ctx, hash_40);

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 48 * EID_LEN);
    sha256_final(&ctx, hash_48);

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 56 * EID_LEN);
    sha256_final(&ctx, hash_56);

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 64 * EID_LEN);
    sha256_final(&ctx, hash_64);

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 72 * EID_LEN);
    sha256_final(&ctx, hash_72);

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 80 * EID_LEN);
    sha256_final(&ctx, hash_80);

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 88 * EID_LEN);
    sha256_final(&ctx, hash_88);

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 96 * EID_LEN);
    sha256_final(&ctx, hash_96);

    crypto_ed25519_sign(signature_1, sk, (const uint8_t *)eid, EID_LEN);
    crypto_ed25519_sign(signature_8, sk, (const uint8_t *)eid, 8 * EID_LEN);
    crypto_ed25519_sign(signature_16, sk, (const uint8_t *)eid, 16 * EID_LEN);
    crypto_ed25519_sign(signature_24, sk, (const uint8_t *)eid, 24 * EID_LEN);
    crypto_ed25519_sign(signature_32, sk, (const uint8_t *)eid, 32 * EID_LEN);
    crypto_ed25519_sign(signature_40, sk, (const uint8_t *)eid, 40 * EID_LEN);
    crypto_ed25519_sign(signature_48, sk, (const uint8_t *)eid, 48 * EID_LEN);
    crypto_ed25519_sign(signature_56, sk, (const uint8_t *)eid, 56 * EID_LEN);
    crypto_ed25519_sign(signature_64, sk, (const uint8_t *)eid, 64 * EID_LEN);
    crypto_ed25519_sign(signature_72, sk, (const uint8_t *)eid, 72 * EID_LEN);
    crypto_ed25519_sign(signature_80, sk, (const uint8_t *)eid, 80 * EID_LEN);
    crypto_ed25519_sign(signature_88, sk, (const uint8_t *)eid, 88 * EID_LEN);
    crypto_ed25519_sign(signature_96, sk, (const uint8_t *)eid, 96 * EID_LEN);

    set_first_n(ind_vector_1, 1);
    set_first_n(ind_vector_8, 8);
    set_first_n(ind_vector_16, 16);
    set_first_n(ind_vector_24, 24);
    set_first_n(ind_vector_32, 32);
    set_first_n(ind_vector_40, 40);
    set_first_n(ind_vector_48, 48);
    set_first_n(ind_vector_56, 56);
    set_first_n(ind_vector_64, 64);
    set_first_n(ind_vector_72, 72);
    set_first_n(ind_vector_80, 80);
    set_first_n(ind_vector_88, 88);
    set_first_n(ind_vector_96, 96);
}

static void teardown_error_check(void){
	zassert_equal(test_err, 0, "teardown_error_check failed: %d", test_err);
}

static void dummy_teardown() {
    bench_sink_turnoff ^= msg[0] ^ msg[msg_len - 1];
}

ZTEST_BENCHMARK_SUITE(oftt_turnoff_benchmarks, suite_setup, NULL);

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_sig_1, SAMPLES, NULL, teardown_error_check) {
    test_err = crypto_ed25519_check(signature_1, vk, (const uint8_t *)eid, EID_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_sig_8, SAMPLES, NULL, teardown_error_check) {
    test_err = crypto_ed25519_check(signature_8, vk, (const uint8_t *)eid, 8 * EID_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_sig_16, SAMPLES, NULL, teardown_error_check) {
    test_err = crypto_ed25519_check(signature_16, vk, (const uint8_t *)eid, 16 * EID_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_sig_24, SAMPLES, NULL, teardown_error_check) {
    test_err = crypto_ed25519_check(signature_24, vk, (const uint8_t *)eid, 24 * EID_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_sig_32, SAMPLES, NULL, teardown_error_check) {
    test_err = crypto_ed25519_check(signature_32, vk, (const uint8_t *)eid, 32 * EID_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_sig_40, SAMPLES, NULL, teardown_error_check) {
    test_err = crypto_ed25519_check(signature_40, vk, (const uint8_t *)eid, 40 * EID_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_sig_48, SAMPLES, NULL, teardown_error_check) {
    test_err = crypto_ed25519_check(signature_48, vk, (const uint8_t *)eid, 48 * EID_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_sig_56, SAMPLES, NULL, teardown_error_check) {
    test_err = crypto_ed25519_check(signature_56, vk, (const uint8_t *)eid, 56 * EID_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_sig_64, SAMPLES, NULL, teardown_error_check) {
    test_err = crypto_ed25519_check(signature_64, vk, (const uint8_t *)eid, 64 * EID_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_sig_72, SAMPLES, NULL, teardown_error_check) {
    test_err = crypto_ed25519_check(signature_72, vk, (const uint8_t *)eid, 72 * EID_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_sig_80, SAMPLES, NULL, teardown_error_check) {
    test_err = crypto_ed25519_check(signature_80, vk, (const uint8_t *)eid, 80 * EID_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_sig_88, SAMPLES, NULL, teardown_error_check) {
    test_err = crypto_ed25519_check(signature_88, vk, (const uint8_t *)eid, 88 * EID_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_sig_96, SAMPLES, NULL, teardown_error_check) {
    test_err = crypto_ed25519_check(signature_96, vk, (const uint8_t *)eid, 96 * EID_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_hash_1, SAMPLES, NULL, teardown_error_check) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, EID_LEN);
    sha256_final(&ctx, sha_out);
    test_err = memcmp(sha_out, hash_1, PROOF_HASH_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_hash_8, SAMPLES, NULL, teardown_error_check) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 8 * EID_LEN);
    sha256_final(&ctx, sha_out);
    test_err = memcmp(sha_out, hash_8, PROOF_HASH_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_hash_16, SAMPLES, NULL, teardown_error_check) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 16 * EID_LEN);
    sha256_final(&ctx, sha_out);
    test_err = memcmp(sha_out, hash_16, PROOF_HASH_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_hash_24, SAMPLES, NULL, teardown_error_check) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 24 * EID_LEN);
    sha256_final(&ctx, sha_out);
    test_err = memcmp(sha_out, hash_24, PROOF_HASH_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_hash_32, SAMPLES, NULL, teardown_error_check) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 32 * EID_LEN);
    sha256_final(&ctx, sha_out);
    test_err = memcmp(sha_out, hash_32, PROOF_HASH_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_hash_40, SAMPLES, NULL, teardown_error_check) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 40 * EID_LEN);
    sha256_final(&ctx, sha_out);
    test_err = memcmp(sha_out, hash_40, PROOF_HASH_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_hash_48, SAMPLES, NULL, teardown_error_check) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 48 * EID_LEN);
    sha256_final(&ctx, sha_out);
    test_err = memcmp(sha_out, hash_48, PROOF_HASH_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_hash_56, SAMPLES, NULL, teardown_error_check) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 56 * EID_LEN);
    sha256_final(&ctx, sha_out);
    test_err = memcmp(sha_out, hash_56, PROOF_HASH_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_hash_64, SAMPLES, NULL, teardown_error_check) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 64 * EID_LEN);
    sha256_final(&ctx, sha_out);
    test_err = memcmp(sha_out, hash_64, PROOF_HASH_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_hash_72, SAMPLES, NULL, teardown_error_check) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 72 * EID_LEN);
    sha256_final(&ctx, sha_out);
    test_err = memcmp(sha_out, hash_72, PROOF_HASH_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_hash_80, SAMPLES, NULL, teardown_error_check) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 80 * EID_LEN);
    sha256_final(&ctx, sha_out);
    test_err = memcmp(sha_out, hash_80, PROOF_HASH_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_hash_88, SAMPLES, NULL, teardown_error_check) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 88 * EID_LEN);
    sha256_final(&ctx, sha_out);
    test_err = memcmp(sha_out, hash_88, PROOF_HASH_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, verify_hash_96, SAMPLES, NULL, teardown_error_check) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)eid, 96 * EID_LEN);
    sha256_final(&ctx, sha_out);
    test_err = memcmp(sha_out, hash_96, PROOF_HASH_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, reconstruct_msg_1, SAMPLES, NULL, dummy_teardown) {
    reconstruct_message(ind_vector_1);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, reconstruct_msg_8, SAMPLES, NULL, dummy_teardown) {
    reconstruct_message(ind_vector_8);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, reconstruct_msg_16, SAMPLES, NULL, dummy_teardown) {
    reconstruct_message(ind_vector_16);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, reconstruct_msg_24, SAMPLES, NULL, dummy_teardown) {
    reconstruct_message(ind_vector_24);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, reconstruct_msg_32, SAMPLES, NULL, dummy_teardown) {
    reconstruct_message(ind_vector_32);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, reconstruct_msg_40, SAMPLES, NULL, dummy_teardown) {
    reconstruct_message(ind_vector_40);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, reconstruct_msg_48, SAMPLES, NULL, dummy_teardown) {
    reconstruct_message(ind_vector_48);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, reconstruct_msg_56, SAMPLES, NULL, dummy_teardown) {
    reconstruct_message(ind_vector_56);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, reconstruct_msg_64, SAMPLES, NULL, dummy_teardown) {
    reconstruct_message(ind_vector_64);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, reconstruct_msg_72, SAMPLES, NULL, dummy_teardown) {
    reconstruct_message(ind_vector_72);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, reconstruct_msg_80, SAMPLES, NULL, dummy_teardown) {
    reconstruct_message(ind_vector_80);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, reconstruct_msg_88, SAMPLES, NULL, dummy_teardown) {
    reconstruct_message(ind_vector_88);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_turnoff_benchmarks, reconstruct_msg_96, SAMPLES, NULL, dummy_teardown) {
    reconstruct_message(ind_vector_96);
}