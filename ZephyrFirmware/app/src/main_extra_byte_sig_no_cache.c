#include <stddef.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/types.h>
#include <zephyr/logging/log.h>
#include <zephyr/logging/log_ctrl.h>
#include <zephyr/random/random.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/bluetooth/addr.h>

#include <psa/crypto.h>

#include "dult_bt_anos_sig.h"
#include "monocypher-ed25519.h"
#include "eid.h"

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

LOG_MODULE_REGISTER(main, CONFIG_APP_LOG_LEVEL);

// This is the advertisement key / EID. Change it to your own EID.
// const char *eid_string = "INSERT_YOUR_ADVERTISEMENT_KEY_HERE";
const char *eik_string = "ca2f70c8fbbe8dbe68388dfeb36c953110d25203b83f1c8cdc259780cd1ca803";
const char *server_vk = "4e6e5bd884721777d9f06e20af6db02a8ab5cddaf83afc0e5ff9ac7e83f26f38";
const char *tag_id = "S3R1AL_NUMBR";
bool disabled = false;

/* --- MAC rotation modification --- */
#define ROTATION_COUNTER_MAX 96
#define ROTATION_PERIOD_MINUTES 1

#define PROOF_MAC_LEN 6
// #define PROOF_VEC_LEN 12
#define PROOF_SIG_LEN 64
#define PREFIX_LEN 4
#define THRESHOLD 8
#define THETA_MAX 54
#define PROOF_LEN (PREFIX_LEN * THRESHOLD)
#define MAX_CANDIDATES 2

#define TAG_ID_LEN 12
#define EIK_LEN 32
#define EID_LEN 20
#define TURNOFF_RESP_LEN (TAG_ID_LEN + EIK_LEN + EIK_LEN)

struct oftt_epoch {
  bt_addr_le_t mac;
  uint8_t k_epoch[EIK_LEN];
};

static struct oftt_epoch epochs[2];
static int current_epoch = 0;
static uint8_t vk[32];
static uint32_t epoch_ctr = 0;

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

  // For debugging
  // char eid_hex[41];
  // bin2hex(fmdn_service_data.eid, 20, eid_hex, sizeof(eid_hex));
  // LOG_INF("timestamp: %u, key: %s", timestamp, eid_hex);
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

static void verify_signature(const uint8_t *proof, size_t len){
  int err;

  uint8_t theta = (len - PROOF_MAC_LEN - PROOF_SIG_LEN) / PREFIX_LEN;
  if (theta < THRESHOLD || theta > THETA_MAX ||
      len != PROOF_MAC_LEN + theta * PREFIX_LEN + PROOF_SIG_LEN) {
      LOG_ERR("Invalid threshold length\n");
      dult_bt_anos_turnoff_proof_output(false, NULL, 0);
      return; 
  }

  const uint8_t *mac = proof;
  const uint8_t *proof_prefixes = proof + PROOF_MAC_LEN;
  // const uint8_t *ind_vector = proof + PROOF_MAC_LEN;
  // const uint8_t *start_idx = proof + PROOF_MAC_LEN + PROOF_VEC_LEN;
  const uint8_t *signature = proof + PROOF_MAC_LEN + theta * PREFIX_LEN;
  uint8_t tmp_key[32];

  // LOG_HEXDUMP_INF(mac, 6, "mac");
  // LOG_HEXDUMP_INF(vk, 32, "vk");
  // LOG_HEXDUMP_INF(proof_prefixes, 32, "prefixes");
  // LOG_HEXDUMP_INF(signature, 64, "sig");


  int epoch_id = -1;
  if (memcmp(epochs[current_epoch].mac.a.val, mac, 6) == 0) {
    epoch_id = current_epoch;
  } else if (memcmp(epochs[1 - current_epoch].mac.a.val, mac, 6) == 0) {
    epoch_id = 1 - current_epoch;
    err = rotate_epoch_key(epoch_ctr - 1, tmp_key);
    if (err) {
      LOG_ERR("EID generation failed (err %d)\n", err);
      dult_bt_anos_turnoff_proof_output(false, NULL, 0);
      return;
    }
  } 
  else {
    LOG_ERR("Wrong mac\n");
    dult_bt_anos_turnoff_proof_output(false, NULL, 0);
    return;
  }

  int fail = 0;
  int match = 0;

  static uint8_t keys[ROTATION_COUNTER_MAX][EID_LEN];
  for (uint8_t i = 0; i < ROTATION_COUNTER_MAX; i++) {
    err = generate_eid(i * ROTATION_PERIOD_SECONDS, keys[i]);
      if (err) {
        LOG_ERR("EID generation failed (err %d)\n", err);
        fail = 1;
        break;
      }
  }

  uint8_t prefix_matches[theta][MAX_CANDIDATES];
  uint8_t n_matches[theta];

  uint8_t match_vec[THETA_MAX] = {0};
  if (!fail) {
    for (int t = 0; t < theta; t++) {
      n_matches[t] = 0;
      for (int i = 0; i < ROTATION_COUNTER_MAX; i++) {
          if (memcmp(proof_prefixes + t * PREFIX_LEN, keys[i], PREFIX_LEN) == 0 &&
              n_matches[t] < MAX_CANDIDATES) {
              prefix_matches[t][n_matches[t]++] = i;
          }
      }
      if (n_matches[t] == 0) {
          LOG_ERR("prefix %d matched no EID", t);
          fail = 1;
      }
    }
  }
 
  uint8_t sha_out[32];
  size_t hash_length;
  while (!match && !fail) {
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    if (psa_hash_setup(&op, PSA_ALG_SHA_256) != PSA_SUCCESS) {
      fail = 1;
      break;
    }

    for (int t = 0; t < theta; t++) {
      psa_hash_update(&op, keys[prefix_matches[t][match_vec[t]]], EID_LEN);
    }

    if (psa_hash_finish(&op, sha_out, sizeof(sha_out), &hash_length) == PSA_SUCCESS &&
        crypto_ed25519_check(signature, vk, sha_out, 32) == 0) {
        match = 1;
        break;
    }

    int t = theta - 1;
    while (t >= 0) {
      if (n_matches[t] > match_vec[t] + 1)  {
        match_vec[t] += 1;
        break;
      }
      match_vec[t] = 0;
      t -=1;
    }

    if (t < 0) { 
      fail = 1;
      break;
    }
  }

  if (epoch_id != current_epoch) {
    err = rotate_epoch_key(epoch_ctr, tmp_key);
    if (err) { 
      LOG_ERR("Key reset failed (err %d)\n", err);
      fail = 1;
    }
  }

  if (fail == 1) {
    dult_bt_anos_turnoff_proof_output(false, NULL, 0);
    return;
  }

  uint8_t secret[TURNOFF_RESP_LEN];
  memcpy(secret, tag_id, TAG_ID_LEN);
  memcpy(secret + TAG_ID_LEN, epochs[epoch_id].k_epoch, EIK_LEN);
  memcpy(secret + TAG_ID_LEN + EIK_LEN, epochs[1 - epoch_id].k_epoch, EIK_LEN);
  dult_bt_anos_turnoff_proof_output(true, secret, TURNOFF_RESP_LEN);
}

static void turnoff(){
  #ifndef TEST_TURNOFF
    fmdn_service_data.frame_type = 0x42;
    memset(fmdn_service_data.eid, 0, EID_LEN);
    disabled = true;
    LOG_INF("Turnoff succeeded");
  #endif
}

static const struct dult_bt_anos_sound_cb sound_cb = {
    .sound_start = sound_start,
    .sound_stop  = sound_stop,
};

static const struct dult_bt_anos_turnoff_cb turnoff_cb = {
    .verify_signature = verify_signature,
	  .turnoff = turnoff,
};

int anos_init(void)
{
	dult_bt_anos_sound_cb_register(&sound_cb);
	dult_bt_anos_turnoff_cb_register(&turnoff_cb);
	return dult_bt_anos_enable();
}

int main(void) {

  #ifdef TEST_MAIN_LOOP
    uint64_t start_time, end_time, total_cycles;
    start_time = k_uptime_ticks();
  #endif

  int err;
  uint8_t eik[32];
  uint8_t epoch_key[32];

  hex_string_to_bytes(eik_string, eik, 32);
  hex_string_to_bytes(server_vk, vk, 32);

  err = set_eik(eik);
  if (err) { 
    LOG_ERR("EIK import failed (err %d)", err); 
    return 0; 
  }

  err = rotate_epoch_key(epoch_ctr, epoch_key);
  if (err) {
    LOG_ERR("epoch key rotation failed (err %d)\n", err);
    return 0;
  }

  memcpy(epochs[current_epoch].k_epoch, epoch_key, EIK_LEN);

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
    end_time = k_uptime_ticks();
    total_cycles = k_ticks_to_us_near64(end_time - start_time);
    printk("Setup cycles: %" PRId64 "\n", total_cycles);
  #endif
  
  while(1) {
    k_sleep(K_SECONDS(ROTATION_PERIOD_SECONDS));

    #ifdef TEST_MAIN_LOOP
      start_time = k_uptime_ticks();
    #endif

    rotation_counter = (rotation_counter + 1) % ROTATION_COUNTER_MAX;
    
    if (rotation_counter == 0) {
      epoch_ctr = epoch_ctr + 1;
      err = rotate_epoch_key(epoch_ctr, epoch_key);
      if (err) {
        LOG_ERR("key rotation failed (err %d)\n", err);
        return 0;
      }

      current_epoch = (current_epoch == 1)? 0: 1;
      bt_id_get(&addr, &count);
      bt_addr_le_copy(&epochs[current_epoch].mac, &addr);
      
      #ifdef TEST_TURNOFF
        bt_addr_le_copy(&epochs[current_epoch].mac, &epoch_macs[current_epoch]);
      #endif

      memcpy(epochs[current_epoch].k_epoch, epoch_key, EIK_LEN);
    }

    if (!disabled) {
      rotate_ad(rotation_counter);
    }
    if (finder_connected) {
      continue; 
    } 
    err = bt_le_adv_update_data(adv_data, ARRAY_SIZE(adv_data), NULL, 0);
    if (err) { 
      LOG_ERR("advance_extra_byte failed (err %d)", err); 
    }

    #ifdef TEST_MAIN_LOOP
      end_time = k_uptime_ticks();
      total_cycles = k_ticks_to_us_near64(end_time - start_time);
      printk("Loop run %u: %" PRId64 "\n", rotation_counter, total_cycles);
    #endif
  }
}