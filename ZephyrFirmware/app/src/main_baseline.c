#include <stddef.h>
#include <string.h>
#include <uECC.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>
#include <zephyr/types.h>
#include <zephyr/logging/log.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/bluetooth/conn.h>

#include <zephyr/timing/timing.h>
#include <zephyr/sys/reboot.h>

#include "dult_bt_anos.h"
// #include "aes.h"
#include "eid.h"

// #define ROTATION_PERIOD_SECONDS 1024 
#define ROTATION_COUNTER_MAX 96

#ifdef TEST_MAIN_LOOP
  #define ROTATION_PERIOD_SECONDS 2 
#else
  #define ROTATION_PERIOD_SECONDS 16 
#endif

LOG_MODULE_REGISTER(main, CONFIG_APP_LOG_LEVEL);

// This is the advertisement key / EID. Change it to your own EID.
// const char *eid_string = "INSERT_YOUR_ADVERTISEMENT_KEY_HERE";
const char *eik_string = "ca2f70c8fbbe8dbe68388dfeb36c953110d25203b83f1c8cdc259780cd1ca803";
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

int main(void) {

  #ifdef TEST_MAIN_LOOP
    timing_t start_time, end_time;
    uint64_t total_cycles;
    timing_init();
    timing_start();
    start_time = timing_counter_get();
  #endif

  #ifdef TEST_SOUND
    timing_init();
    timing_start();
  #endif

  int err;
  uint8_t eik[32];

  hex_string_to_bytes(eik_string, eik, 32);
  err = eid_set_key(eik);
  if (err) {
    LOG_ERR("PSA key import failed (err %d)\n", err);
    return 0;
  }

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

    rotation_counter += 1;
    rotate_ad(rotation_counter);
    if (finder_connected) {
      LOG_INF("Finder still connected");
      continue; 
    } 
    err = bt_le_adv_update_data(adv_data, ARRAY_SIZE(adv_data), NULL, 0);
    if (err) { 
      LOG_ERR("ad update failed (err %d)", err); 
    }

    #ifdef TEST_MAIN_LOOP
      end_time = timing_counter_get();
      total_cycles = timing_cycles_get(&start_time, &end_time);
      printk("Loop run %u: %" PRIu64 "\n", rotation_counter, total_cycles);
      if (rotation_counter % ROTATION_COUNTER_MAX == 0) {
        k_sleep(K_SECONDS(ROTATION_PERIOD_SECONDS));
        sys_reboot(SYS_REBOOT_COLD);
      }
    #endif

  }
}
