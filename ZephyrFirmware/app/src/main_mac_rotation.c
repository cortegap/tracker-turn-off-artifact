#include <stddef.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/poweroff.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>
#include <zephyr/types.h>
#include <zephyr/logging/log.h>
#include <zephyr/logging/log_ctrl.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/bluetooth/addr.h>

#include "dult_bt_anos_off.h"
#include "eid.h"
#include "sha256.h"

LOG_MODULE_REGISTER(main, CONFIG_APP_LOG_LEVEL);

// This is the advertisement key / EID. Change it to your own EID.
// const char *eid_string = "INSERT_YOUR_ADVERTISEMENT_KEY_HERE";
const char *eik_string = "ca2f70c8fbbe8dbe68388dfeb36c953110d25203b83f1c8cdc259780cd1ca803";
const char *server_vk = "4e6e5bd884721777d9f06e20af6db02a8ab5cddaf83afc0e5ff9ac7e83f26f38";
const char *tag_id = "S3R1AL_NUMBR";

/* --- MAC rotation modification --- */
#define ROTATION_COUNTER_MAX 96
#define ROTATION_PERIOD_MINUTES 1
#define ROTATION_PERIOD_SECONDS 16

#define PROOF_MAC_LEN 6
#define PROOF_VEC_LEN 12
#define PROOF_SIG_LEN 64
#define PROOF_HASH_LEN 64

#define TAG_ID_LEN 12
#define EIK_LEN 32
#define TURNOFF_RESP_LEN (TAG_ID_LEN + EIK_LEN)

static bt_addr_le_t base_addr;
static uint8_t rotation_counter = 0;
static uint8_t adv_id;
static bool finder_connected;
static bool in_rotation; 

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

static void rotate_ad(uint8_t *eik, uint8_t counter) {
  int err;

  uint32_t timestamp = counter * ROTATION_PERIOD_SECONDS;
  err = generate_eid(eik, timestamp, fmdn_service_data.eid);
  if (err) {
    LOG_ERR("EID generation failed (err %d)\n", err);
    return;
  }

  // For debugging
  char eid_hex[41];
  bin2hex(fmdn_service_data.eid, 20, eid_hex, sizeof(eid_hex));
  LOG_INF("timestamp: %u, key: %s", timestamp, eid_hex);
}

static void rotate_key(uint8_t *eik) {
  SHA256_CTX ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, eik, 32);
  sha256_final(&ctx, eik);
}


static void advance_counter(uint8_t counter) {
  int err;
  bt_addr_le_t addr;
  char mac_addr[BT_ADDR_LE_STR_LEN];

  memcpy(&addr, &base_addr, sizeof(addr));
  addr.a.val[0] = base_addr.a.val[0] + counter;

  in_rotation = true;
  err = bt_le_adv_stop();
  if (err) { 
    LOG_ERR("adv stop (err %d)", err); 
    in_rotation = false;
    return; 
  }

  err = bt_id_reset(adv_id, &addr, NULL);
  if (err < 0) { 
    LOG_ERR("id reset (err %d)", err); 
    in_rotation = false;
    return; 
  }

  err = bt_le_adv_start(&adv_param, adv_data, ARRAY_SIZE(adv_data), NULL, 0);
  if (err) { 
    LOG_ERR("adv start (err %d)", err); 
    in_rotation = false;
    return;
  }
  in_rotation = false;

  bt_addr_le_to_str(&addr, mac_addr, sizeof(mac_addr));
  LOG_INF("counter=%u , MAC address=%s", counter, mac_addr);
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
  int err;
  bt_addr_le_t addr;

  if (in_rotation) return;
	LOG_INF("channel recycled");

  memcpy(&addr, &base_addr, sizeof(addr));
  addr.a.val[0] = base_addr.a.val[0] + rotation_counter;

  err = bt_id_reset(adv_id, &addr, NULL);
  if (err < 0) { 
    LOG_ERR("id reset (recycle) (err %d)", err);
    return;
  }

	err = bt_le_adv_start(&adv_param, adv_data, ARRAY_SIZE(adv_data), NULL, 0);
  if (err) {
    LOG_ERR("adv restart failed (err %u)", err);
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
  const uint8_t *mac = proof;                              /* first 64 */
  const uint8_t *ind_vector = proof + PROOF_MAC_LEN;              /* next 12  */
  const uint8_t *signature = proof + PROOF_MAC_LEN + PROOF_VEC_LEN;

  if (len == 82) {LOG_INF("YAY");}

  LOG_HEXDUMP_INF(proof, PROOF_MAC_LEN, "verifying proof - MAC");
  LOG_HEXDUMP_INF(ind_vector, PROOF_VEC_LEN, "verifying proof - vec");
  LOG_HEXDUMP_INF(signature, PROOF_SIG_LEN, "verifying proof - sig");


  uint8_t secret[TURNOFF_RESP_LEN];
  memcpy(secret, tag_id, TAG_ID_LEN);
  memcpy(secret + TAG_ID_LEN, eik_string, EIK_LEN); // NOTE -- not the rotating key, need to fix later
  dult_bt_anos_turnoff_proof_output(true, secret, TURNOFF_RESP_LEN);
}

static void power_off(){
  bt_le_adv_stop();
  LOG_INF("Will turnoff now");
  log_panic();
  sys_poweroff();
}

static const struct dult_bt_anos_sound_cb sound_cb = {
    .sound_start = sound_start,
    .sound_stop  = sound_stop,
};

static const struct dult_bt_anos_turnoff_cb turnoff_cb = {
    .verify_signature = verify_signature,
	  .power_off = power_off,
};

int anos_init(void)
{
	dult_bt_anos_sound_cb_register(&sound_cb);
	dult_bt_anos_turnoff_cb_register(&turnoff_cb);
	return dult_bt_anos_enable();
}

int main(void) {
  int err;
  uint8_t eik[32];

  hex_string_to_bytes(eik_string, eik, 32);
  rotate_ad(eik, rotation_counter);

  err = bt_enable(NULL);
  if (err) {
    LOG_ERR("Bluetooth init failed (err %d)\n", err);
    return 0;
  }

  printk("Bluetooth initialized\n");

  err = anos_init();
  if (err) {
    LOG_ERR("ANOS init failed (err %d)\n", err);
    return 0;
  }

  bt_addr_le_copy(&base_addr, BT_ADDR_LE_ANY);
  int id = bt_id_create(&base_addr, NULL); 
  if (id < 0) { LOG_ERR("id create (err %d)", id); return 0; }
  adv_id = (uint8_t)id;
  adv_param.id = adv_id;

  char mac_addr[BT_ADDR_LE_STR_LEN];
  bt_addr_le_to_str(&base_addr, mac_addr, sizeof(mac_addr));
  LOG_INF("MAC address: %s, id: %u", mac_addr, adv_id);

  err = bt_le_adv_start(&adv_param, adv_data, ARRAY_SIZE(adv_data), NULL, 0);
  if (err) {
    LOG_ERR("Advertising failed to start (err %d)", err);
    return 0;
  }

  while(1) {
    k_sleep(K_SECONDS(ROTATION_PERIOD_SECONDS));
    rotation_counter = (rotation_counter + 1) % ROTATION_COUNTER_MAX;
    if (rotation_counter == 0) {
      rotate_key(eik);
    }
    rotate_ad(eik, rotation_counter);
    if (finder_connected) {
      LOG_INF("Finder still connected");
      continue; 
    } 
    advance_counter(rotation_counter);
  }
}