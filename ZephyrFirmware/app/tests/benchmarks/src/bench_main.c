/*
 * Benchamrking functions inside the main loop of the tag across different variations
 * Does NOT include benchmarks for any connection & related callbacks
 * For benchmarks of turnoff functionality see TODO
 */

#include <zephyr/ztest.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/types.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/random/random.h>

#include "eid.h"
#include "sha256.h"

#define SAMPLES 100

#define ROTATION_COUNTER_MAX 96
#define ROTATION_PERIOD_SECONDS 16
#define EIK_LEN 32
#define EID_LEN 20

struct bt_le_adv_param adv_param = {
    .options = BT_LE_ADV_OPT_USE_IDENTITY | BT_LE_ADV_OPT_CONN,
    /* Advertising interval in 0.625ms steps: 3200*0.625ms=2s */
    .interval_min = 3200,
    .interval_max = 3200,
};

struct eik_epoch {
  bt_addr_le_t mac;
  uint8_t mask;
  uint8_t eik[EIK_LEN];
  uint8_t eid[ROTATION_COUNTER_MAX][EID_LEN];
};

typedef struct __attribute__((packed)) {
  uint8_t flags_data;
} fmdn_flags_data_t;

/* Adv Frame, see https://developers.google.com/nearby/fast-pair/specifications/extensions/fmdn#advertised-frames */
typedef struct __attribute__((packed)) {
  uint16_t service_uuid;
  uint8_t frame_type;
  uint8_t eid[20];
  uint8_t hashed_flags;
} fmdn_service_data_bln_t;

typedef struct __attribute__((packed)) {
  uint16_t service_uuid;
  uint8_t frame_type;
  uint8_t eid[20];
  uint8_t hashed_flags;
  uint8_t extra_counter;
} fmdn_service_data_exb_t;

static struct eik_epoch epochs[2];
static uint8_t fake_key_bytes[32];
static uint8_t key_rotation_buffer[32];
static int test_err;
static bt_addr_le_t addr;

static int current_epoch = 0;
static const char *fake_key = "C767DFE5FD7A562F01B16A0892A516A79D3988432D7140ABD2ABC02C96268C90";
static uint8_t fake_counter = 37;

static fmdn_flags_data_t fmdn_flags_data = {.flags_data = 0x06};
static fmdn_service_data_bln_t fmdn_service_data_bln = {.service_uuid = 0xFEAA, .frame_type = 0x41, .hashed_flags = 0x01};
static fmdn_service_data_exb_t fmdn_service_data_exb = {.service_uuid = 0xFEAA, .frame_type = 0x41, .hashed_flags = 0x01};

static const struct bt_data adv_data_bln[] = {
    BT_DATA(BT_DATA_FLAGS, (unsigned char *)&fmdn_flags_data, sizeof(fmdn_flags_data)),
    BT_DATA(BT_DATA_SVC_DATA16, (unsigned char *)&fmdn_service_data_bln, sizeof(fmdn_service_data_bln)),
};

static const struct bt_data adv_data_exb[] = {
    BT_DATA(BT_DATA_FLAGS, (unsigned char *)&fmdn_flags_data, sizeof(fmdn_flags_data)),
    BT_DATA(BT_DATA_SVC_DATA16, (unsigned char *)&fmdn_service_data_exb, sizeof(fmdn_service_data_exb)),
};

void hex_string_to_bytes(const char *hex, uint8_t *bytes, size_t len) {
  for (size_t i = 0; i < len; i++) {
    sscanf(hex + 2 * i, "%2hhx", &bytes[i]);
  }
}

static void rotate_ad_bls(uint8_t *eik, uint8_t counter) {
  test_err = generate_eid(eik, counter * ROTATION_PERIOD_SECONDS, fmdn_service_data_bln.eid);
}

static void rotate_ad_exb(uint8_t counter) {
  fmdn_service_data_exb.extra_counter = (counter + epochs[current_epoch].mask) % 256;
  memcpy(fmdn_service_data_exb.eid, epochs[current_epoch].eid[counter], EID_LEN);
}

static void gen_all_eids(void) {
  for (int i = 0; i < ROTATION_COUNTER_MAX; i++) {
    test_err = generate_eid(epochs[current_epoch].eik, i * ROTATION_PERIOD_SECONDS, epochs[current_epoch].eid[i]);
  }
}

static void rotate_key(uint8_t *eik) {
  SHA256_CTX ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, eik, 32);
  sha256_final(&ctx, eik);
}

volatile uint32_t bench_sink;   /* To prevent getting deleted at compilation */


static void suite_setup(void) {
	hex_string_to_bytes(fake_key, fake_key_bytes, 32);
	hex_string_to_bytes(fake_key, epochs[current_epoch].eik, EIK_LEN);
	hex_string_to_bytes(fake_key, key_rotation_buffer, 32);

	epochs[current_epoch].mask = 215;
	gen_all_eids();

	test_err = bt_enable(NULL);
	zassert_equal(test_err, 0, "bt_enable failed: %d", test_err);

	size_t count = 1;
}

static void teardown_error_check(void){
	zassert_equal(test_err, 0, "teardown_error_check failed: %d", test_err);
}

static void dummy_teardown_rotate_ad(void) {
	bench_sink ^= fmdn_service_data_exb.eid[0] ^ fmdn_service_data_exb.eid[EID_LEN-1];
}

static void dummy_teardown_addr_copy(void) {
    bench_sink ^= epochs[current_epoch].mac.a.val[0];
}

/* 
 *
 * BENCHMARKS
 *
 */
ZTEST_BENCHMARK_SUITE(oftt_main_benchmarks, suite_setup, NULL);

ZTEST_BENCHMARK(oftt_main_benchmarks, test_empty, SAMPLES) { }

ZTEST_BENCHMARK(oftt_main_benchmarks, test_hex_string_to_bytes, SAMPLES) {
    hex_string_to_bytes(fake_key, fake_key_bytes, 32);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_main_benchmarks, test_rotate_ad_bsl, SAMPLES, NULL, teardown_error_check) {
	rotate_ad_bls(fake_key_bytes, fake_counter);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_main_benchmarks, test_rotate_ad_exb, SAMPLES, NULL, dummy_teardown_rotate_ad) {
    rotate_ad_exb(fake_counter);
}


ZTEST_BENCHMARK(oftt_main_benchmarks, test_memcpy, SAMPLES) {
    memcpy(epochs[current_epoch].eik, fake_key_bytes, EIK_LEN);
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_main_benchmarks, test_gen_all_eids, SAMPLES, NULL, teardown_error_check) {
    gen_all_eids();
}

ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_main_benchmarks, test_sys_rand_get, SAMPLES, NULL, NULL) {
    sys_rand_get(&epochs[current_epoch].mask, sizeof(epochs[current_epoch].mask));
}

ZTEST_BENCHMARK(oftt_main_benchmarks, test_rotate_key, SAMPLES) {
	rotate_key(key_rotation_buffer);
}


ZTEST_BENCHMARK_SETUP_TEARDOWN(oftt_main_benchmarks, test_bt_addr_le_copy, SAMPLES, NULL, dummy_teardown_addr_copy) {
    bt_addr_le_copy(&epochs[current_epoch].mac, &addr);
}