#include <stddef.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/sys/poweroff.h>
#include <zephyr/types.h>
#include <zephyr/logging/log.h>
#include <zephyr/logging/log_ctrl.h>
#include <zephyr/random/random.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/bluetooth/addr.h>

#include <zephyr/sys/reboot.h>

#include <psa/crypto.h>

#include "dult_bt_anos_hash.h"
#include "eid.h"
#include "monocypher-ed25519.h"

LOG_MODULE_REGISTER(main, CONFIG_APP_LOG_LEVEL);

#ifdef TEST_MAIN_LOOP
  #define ROTATION_PERIOD_SECONDS 2 
#else
  #define ROTATION_PERIOD_SECONDS 16 
#endif

#ifdef TEST_TURNOFF
  static const bt_addr_le_t epoch_macs[2] = {
    { .type = BT_ADDR_LE_RANDOM, .a = { .val = { 0x00, 0x11, 0x22, 0x33, 0x44, 0xF0 } } },
    { .type = BT_ADDR_LE_RANDOM, .a = { .val = { 0x01, 0x11, 0x22, 0x33, 0x44, 0xF0 } } },
  };
#endif

// This is the advertisement key / EID. Change it to your own EID.
// const char *eid_string = "INSERT_YOUR_ADVERTISEMENT_KEY_HERE";
const char *eik_string = "ca2f70c8fbbe8dbe68388dfeb36c953110d25203b83f1c8cdc259780cd1ca803";
const char *tag_id = "S3R1AL_NUMBR";

/* --- MAC rotation modification --- */
#define ROTATION_COUNTER_MAX 96
#define ROTATION_PERIOD_MINUTES 1

#define PROOF_MAC_LEN 6
#define PROOF_VEC_LEN 12
#define PROOF_HASH_LEN 20
#define PROOF_IDX_LEN 1

#define TAG_ID_LEN 12
#define EIK_LEN 32
#define EID_LEN 20
#define TURNOFF_RESP_LEN (TAG_ID_LEN + EIK_LEN)

struct eik_epoch {
  bt_addr_le_t mac;
  uint8_t mask;
  uint8_t eik[EIK_LEN];
};

static struct eik_epoch epochs[2];
static int current_epoch = 0;

static uint8_t rotation_counter = 0;
static bool finder_connected;

void hex_string_to_bytes(const char *hex, uint8_t *bytes, size_t len) {
  for (size_t i = 0; i < len; i++) {
    sscanf(hex + 2 * i, "%2hhx", &bytes[i]);
  }
}

struct bt_le_adv_param adv_param = {
    .options = BT_LE_ADV_OPT_USE_IDENTITY | BT_LE_ADV_OPT_CONN,
    /* Advertising interval in 0.625ms steps: 3200*0.625ms=2s */
    .interval_min = 3200,
    .interval_max = 3200,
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
  uint8_t extra_counter;
} fmdn_service_data_t;

fmdn_flags_data_t fmdn_flags_data = {.flags_data = 0x06};
fmdn_service_data_t fmdn_service_data = {.service_uuid = 0xFEAA, .frame_type = 0x41, .hashed_flags = 0x01};

static const struct bt_data adv_data[] = {
    BT_DATA(BT_DATA_FLAGS, (unsigned char *)&fmdn_flags_data, sizeof(fmdn_flags_data)),
    BT_DATA(BT_DATA_SVC_DATA16, (unsigned char *)&fmdn_service_data, sizeof(fmdn_service_data)),
};

static void rotate_ad(uint8_t counter) {
  int err;
  // uint32_t timestamp = counter * ROTATION_PERIOD_SECONDS;
  err = generate_eid(counter * ROTATION_PERIOD_SECONDS, fmdn_service_data.eid);
  if (err) {
    LOG_ERR("EID generation failed (err %d)\n", err);
    return;
  }
  fmdn_service_data.extra_counter = (counter + epochs[current_epoch].mask) % 256;

  // For debugging
  // uint32_t timestamp = counter * ROTATION_PERIOD_SECONDS;
  // char eid_hex[41];
  // bin2hex(fmdn_service_data.eid, 20, eid_hex, sizeof(eid_hex));
  // LOG_INF("timestamp: %u, key: %s", timestamp, eid_hex);
}

static int rotate_key(uint8_t *eik) {
  int err;
  static const uint8_t aes_in[32] = { [31] = 1 };

  err = aes_encrypt32(aes_in, eik);

  if (err) {
      return err;
  }

  return 0;
}

static void on_connected(struct bt_conn *conn, uint8_t err) {
  if (err) {
    LOG_ERR("connection failed (err %u)", err);
    return;
  }
  LOG_INF("finder connected");
  finder_connected = true;
}

static void	on_disconnected(struct bt_conn *conn, uint8_t reason) {
  LOG_INF("finder disconnected: %u", reason);
  finder_connected = false;
}

/* 
 * Function needed to reconnect after the disconnect callback. 
 * See issue & solution: https://github.com/zephyrproject-rtos/zephyr/issues/90111#issuecomment-3699366904 
 */
static void recycled_cb(void) {
	LOG_INF("channel recycled");
	int err = bt_le_adv_start(&adv_param, adv_data, ARRAY_SIZE(adv_data), NULL, 0);
  if (err) {
    LOG_ERR("adv restart failed (err %d)", err);
  }
}

BT_CONN_CB_DEFINE(conn_callbacks) = {
  .connected = on_connected,
  .disconnected = on_disconnected,
  .recycled = recycled_cb,
};

static void sound_start(void)
{
    LOG_INF("Sound starting");
    dult_bt_anos_sound_state_change_notify(true);
}

static void sound_stop(void)
{
    LOG_INF("Sound stopping");
    dult_bt_anos_sound_state_change_notify(false);
}

static void verify_hash(const uint8_t *proof, size_t len){
  int err;
  uint8_t eid[20];
  const uint8_t *mac = proof;
  const uint8_t *ind_vector = proof + PROOF_MAC_LEN;
  const uint8_t *start_idx = proof + PROOF_MAC_LEN + PROOF_VEC_LEN;
  const uint8_t *hash = proof + PROOF_MAC_LEN + PROOF_VEC_LEN + PROOF_IDX_LEN;

  int epoch_id = -1;
  if (memcmp(epochs[current_epoch].mac.a.val, mac, 6) == 0) {
    epoch_id = current_epoch;
  } else if (memcmp(epochs[1 - current_epoch].mac.a.val, mac, 6) == 0) {
    epoch_id = 1 - current_epoch;
    err = eid_set_key(epochs[epoch_id].eik);
    if (err) { 
      LOG_ERR("Key swap failed (err %d)\n", err);
      dult_bt_anos_turnoff_proof_output(false, NULL, 0);
      return; 
    }
  } else {
    LOG_ERR("Wrong mac\n");
    IF_ENABLED(CONFIG_LOG, (log_panic();));
    dult_bt_anos_turnoff_proof_output(false, NULL, 0);
    return;
  }

  psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
  psa_hash_setup(&op, PSA_ALG_SHA_256);
  uint8_t shift = (*start_idx - epochs[epoch_id].mask + 256) % 256;
  int fail = 0;

  for (uint8_t i = 0; i < ROTATION_COUNTER_MAX; i++) {
    if (ind_vector[i / 8] & (1 << (7 - (i % 8)))) {
      uint8_t j = (i + shift) % ROTATION_COUNTER_MAX;
      err = generate_eid(j * ROTATION_PERIOD_SECONDS, eid);
      if (err) {
        LOG_ERR("EID generation failed (err %d)\n", err);
        psa_hash_abort(&op);
        fail = 1;
        break;
      }
      psa_hash_update(&op, eid, EID_LEN);
    }
  }

  if (epoch_id != current_epoch) {
    err = eid_set_key(epochs[current_epoch].eik); 
    if (err) { 
      LOG_ERR("Key reset failed (err %d)\n", err);
      dult_bt_anos_turnoff_proof_output(false, NULL, 0);
      return; 
    }
  }

  if (fail == 1) {
    IF_ENABLED(CONFIG_LOG, (log_panic();));
    dult_bt_anos_turnoff_proof_output(false, NULL, 0);
    return;
  }
  
  uint8_t sha_out[32];
  size_t hash_length;
  psa_hash_finish(&op, sha_out, sizeof(sha_out), &hash_length);

  // LOG_HEXDUMP_INF(ind_vector, PROOF_VEC_LEN, "index vector");
  // LOG_HEXDUMP_INF(start_idx, PROOF_IDX_LEN, "index start");
  // LOG_HEXDUMP_INF(hash, 20, "hash in");
  // LOG_HEXDUMP_INF(sha_out, 32, "hash out");

  if (memcmp(sha_out, hash, PROOF_HASH_LEN) != 0) {
    LOG_ERR("Hash verification failed");
    IF_ENABLED(CONFIG_LOG, (log_panic();));
    dult_bt_anos_turnoff_proof_output(false, NULL, 0);
    return;
  }

  uint8_t secret[TURNOFF_RESP_LEN];
  memcpy(secret, tag_id, TAG_ID_LEN);
  memcpy(secret + TAG_ID_LEN, epochs[epoch_id].eik, EIK_LEN);
  dult_bt_anos_turnoff_proof_output(true, secret, TURNOFF_RESP_LEN);
}

static void power_off(){
  #ifndef TEST_TURNOFF
    bt_le_adv_stop();
    LOG_INF("Will turnoff now");
    IF_ENABLED(CONFIG_LOG, (log_panic();));
    sys_poweroff();
  #endif
}

static const struct dult_bt_anos_sound_cb sound_cb = {
    .sound_start = sound_start,
    .sound_stop  = sound_stop,
};

static const struct dult_bt_anos_turnoff_cb turnoff_cb = {
    .verify_hash = verify_hash,
	  .power_off = power_off,
};

int anos_init(void)
{
	dult_bt_anos_sound_cb_register(&sound_cb);
	dult_bt_anos_turnoff_cb_register(&turnoff_cb);
	return dult_bt_anos_enable();
}

int main(void) {

  #ifdef TEST_MAIN_LOOP
    timing_t start_time, end_time;
    uint64_t total_cycles;
    timing_init();
    timing_start();
    start_time = timing_counter_get();
  #endif

  int err;
  uint8_t eik[32];

  hex_string_to_bytes(eik_string, eik, 32);
  memcpy(epochs[current_epoch].eik, eik, EIK_LEN);
  err = eid_set_key(eik);
  if (err) {
    LOG_ERR("PSA key import failed (err %d)\n", err);
    return 0;
  }

  sys_rand_get(&epochs[current_epoch].mask, sizeof(epochs[current_epoch].mask));
  rotate_ad(rotation_counter);

  err = bt_enable(NULL);
  if (err) {
    LOG_ERR("Bluetooth init failed (err %d)\n", err);
    return 0;
  }

  LOG_INF("Bluetooth initialized\n");

  err = anos_init();
  if (err) {
    LOG_ERR("ANOS init failed (err %d)\n", err);
    return 0;
  }

  bt_addr_le_t addr;
  size_t count = 1;
  bt_id_get(&addr, &count);
  // char mac_addr[BT_ADDR_LE_STR_LEN];
  // bt_addr_le_to_str(&addr, mac_addr, sizeof(mac_addr));
  // LOG_INF("MAC address: %s", mac_addr);
  bt_addr_le_copy(&epochs[current_epoch].mac, &addr);
  #ifdef TEST_TURNOFF
    bt_addr_le_copy(&epochs[current_epoch].mac, &epoch_macs[current_epoch]);
  #endif

  err = bt_le_adv_start(&adv_param, adv_data, ARRAY_SIZE(adv_data), NULL, 0);
  if (err) {
    LOG_ERR("Advertising failed to start (err %d)", err);
    return 0;
  }

  #ifdef TEST_MAIN_LOOP
    end_time = timing_counter_get();
    total_cycles = timing_cycles_get(&start_time, &end_time);
    printk("Setup cycles: %" PRIu64 "\n", total_cycles);
  #endif

  while(1) {
    k_sleep(K_SECONDS(ROTATION_PERIOD_SECONDS));

    #ifdef TEST_MAIN_LOOP
      start_time = timing_counter_get();
    #endif

    rotation_counter = (rotation_counter + 1) % ROTATION_COUNTER_MAX;
    
    if (rotation_counter == 0) {
      err = rotate_key(eik);
      if (err) {
        LOG_ERR("key rotation failed (err %d)\n", err);
        return 0;
      }
      
      err = eid_set_key(eik);
      if (err) {
        LOG_ERR("PSA key import failed (err %d)\n", err);
        return 0;
      }

      current_epoch = (current_epoch == 1)? 0: 1;
      sys_rand_get(&epochs[current_epoch].mask, sizeof(epochs[current_epoch].mask));
      bt_id_get(&addr, &count);
      bt_addr_le_copy(&epochs[current_epoch].mac, &addr);

      #ifdef TEST_TURNOFF
        bt_addr_le_copy(&epochs[current_epoch].mac, &epoch_macs[current_epoch]);
      #endif

      memcpy(epochs[current_epoch].eik, eik, EIK_LEN);
    }

    rotate_ad(rotation_counter);
    if (finder_connected) {
      continue; 
    } 
    err = bt_le_adv_update_data(adv_data, ARRAY_SIZE(adv_data), NULL, 0);
    if (err) { 
      LOG_ERR("advance_extra_byte failed (err %d)", err); 
    }

    #ifdef TEST_MAIN_LOOP
      end_time = timing_counter_get();
      total_cycles = timing_cycles_get(&start_time, &end_time);
      printk("Loop run %u: %" PRIu64 "\n", rotation_counter, total_cycles);
      if (rotation_counter == 0) {
        k_sleep(K_SECONDS(ROTATION_PERIOD_SECONDS));
        sys_reboot(SYS_REBOOT_COLD);
      }
    #endif
  }
}