/*
 * Copyright (c) 2024 Nordic Semiconductor ASA
 * Modified in 2026 by anonymous author
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#include <zephyr/net_buf.h>
#include <zephyr/sys/byteorder.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/l2cap.h>
#include <zephyr/bluetooth/gatt.h>

#include "dult_bt_anos_off.h"

#include <zephyr/logging/log.h>
LOG_MODULE_REGISTER(dult_bt_anos, CONFIG_APP_LOG_LEVEL);

/* Accessory non-owner GATT service UUIDs defined by the DULT specification. */
#define BT_UUID_ACCESSORY_NON_OWNER_SERVICE \
	BT_UUID_DECLARE_128(BT_UUID_128_ENCODE(0x15190001, 0x12F4, 0xC226, 0x88ED, 0x2AC5579F2A85))
#define BT_UUID_ACCESSORY_NON_OWNER_CHARACTERISTIC \
	BT_UUID_DECLARE_128(BT_UUID_128_ENCODE(0x8E0C0001, 0x1D68, 0xFB92, 0xBF61, 0x48377421680E))

/* DULT opcodes for Non-owner control writes. */
enum anos_chrc_non_owner_control_write_opcode {
	ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_SOUND_START		= 0x300,
	ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_SOUND_STOP			= 0x301,
	ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_TURNOFF_PROOF		= 0x500,
	ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_TURNOFF_SRV_ACK 	= 0x501,
};

/* DULT opcodes for Non-owner control indications. */
enum anos_chrc_non_owner_control_indication_opcode {
	ANOS_CHRC_NON_OWNER_CONTROL_INDICATION_OPCODE_COMMAND_RESPONSE		= 0x302,
	ANOS_CHRC_NON_OWNER_CONTROL_INDICATION_OPCODE_SOUND_COMPLETED		= 0x303,
	ANOS_CHRC_NON_OWNER_CONTROL_INDICATION_OPCODE_TURNOFF_SECRET 		= 0x502,
	ANOS_CHRC_NON_OWNER_CONTROL_INDICATION_OPCODE_TURNOFF_COMPLETE		= 0x503,
};

/* DULT command response status. */
enum anos_chrc_cmd_response_status {
	ANOS_CHRC_CMD_RESPONSE_STATUS_SUCCESS			= 0x0000,
	ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_STATE		= 0x0001,
	ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_CONFIGURATION	= 0x0002,
	ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_LENGTH		= 0x0003,
	ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_PARAM		= 0x0004,
	ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_COMMAND		= 0xFFFF,
};

/* DULT ANOS sound states. */
enum anos_sound_state {
	ANOS_SOUND_STATE_IDLE,
	ANOS_SOUND_STATE_START_REQUEST,
	ANOS_SOUND_STATE_START_ACK,
	ANOS_SOUND_STATE_STOP_REQUEST,
};

enum anos_turnoff_state {
	ANOS_TURNOFF_STATE_IDLE,
	ANOS_TURNOFF_STATE_PROOF_REQUEST,
	ANOS_TURNOFF_STATE_PROOF_ACK,
	ANOS_TURNOFF_STATE_SRV_REQUEST,
	ANOS_TURNOFF_STATE_OFF,
};

#define ANOS_CHRC_OPCODE_LEN	sizeof(uint16_t)
#define TURNOFF_PROOF_LEN 82 
#define TURNOFF_RESP_LEN 44 // 12B of tagID + 32B of EIK
#define TURNOFF_SECRET_LEN 32
#define ANOS_CHRC_OPERAND_LEN_MAX MAX(ANOS_CHRC_OPCODE_LEN + sizeof(uint16_t), TURNOFF_RESP_LEN)
#define ANOS_CHRC_DATA_LEN_MAX	(ANOS_CHRC_OPCODE_LEN + ANOS_CHRC_OPERAND_LEN_MAX)
#define ANOS_CHRC_INDICATION_LEN(_operand_len)	(ANOS_CHRC_OPCODE_LEN + (_operand_len))

#define SLAB_ALIGN	4
#define SLAB_BLOCK_SIZE	ROUND_UP(sizeof(struct bt_gatt_indicate_params), SLAB_ALIGN)

K_MEM_SLAB_DEFINE_STATIC(indicate_params_slab, SLAB_BLOCK_SIZE, 6, SLAB_ALIGN);

static const struct bt_gatt_attr *anos_chrc_indicate_attr;

static enum anos_sound_state anos_sound_state;
static enum anos_turnoff_state anos_turnoff_state;

static struct bt_conn *sound_conn;
static const struct dult_bt_anos_sound_cb *anos_sound_cb;

static struct bt_conn *turnoff_conn;
static const struct dult_bt_anos_turnoff_cb *anos_turnoff_cb;

static bool is_mtu_sufficient(struct bt_conn *conn, uint16_t data_len)
{
	static const size_t att_header_len = 3;
	uint16_t mtu;

	BUILD_ASSERT((ANOS_CHRC_DATA_LEN_MAX + att_header_len) <=
		     MIN(BT_L2CAP_TX_MTU, BT_L2CAP_RX_MTU));

	mtu = bt_gatt_get_mtu(conn);

	return (data_len + att_header_len) <= mtu;
}

static void indicate_params_destroy_cb(struct bt_gatt_indicate_params *params)
{
	k_mem_slab_free(&indicate_params_slab, params);
	LOG_DBG("Indicate params destroy callback");
}

static int gatt_indicate(struct bt_conn *conn,
			 const struct bt_gatt_attr *attr,
			 const void *data,
			 uint16_t data_len, 
			 bt_gatt_indicate_func_t func)
{
	int err;
	struct bt_gatt_indicate_params *indicate_params;

	if (!is_mtu_sufficient(conn, data_len)) {
		LOG_WRN("Too small MTU to send GATT indication");
		return -EINVAL;
	}

	err = k_mem_slab_alloc(&indicate_params_slab, (void **)&indicate_params, K_NO_WAIT);
	if (err) {
		LOG_ERR("Failed to allocate memory slab: err=%d", err);
		return -ENOMEM;
	}

	*indicate_params = (struct bt_gatt_indicate_params) {
		.uuid = NULL,
		.attr = attr,
		.func = func,
		.destroy = indicate_params_destroy_cb,
		.data = data,
		.len = data_len,
	};

	err = bt_gatt_indicate(conn, indicate_params);
	if (err) {
		k_mem_slab_free(&indicate_params_slab, indicate_params);
		LOG_ERR("Failed to send GATT indication: err=%d", err);
		return err;
	}

	return 0;
}

static int command_response_send(struct bt_conn *conn, const struct bt_gatt_attr *attr,
				 uint16_t opcode_write, enum anos_chrc_cmd_response_status status)
{
	uint16_t response_status = status;
	static const size_t cmd_response_operand_len = ANOS_CHRC_OPCODE_LEN +
						       sizeof(response_status);
	NET_BUF_SIMPLE_DEFINE(buf, ANOS_CHRC_INDICATION_LEN(cmd_response_operand_len));

	net_buf_simple_add_le16(&buf,
				ANOS_CHRC_NON_OWNER_CONTROL_INDICATION_OPCODE_COMMAND_RESPONSE);
	net_buf_simple_add_le16(&buf, opcode_write);
	net_buf_simple_add_le16(&buf, response_status);

	return gatt_indicate(conn, attr, buf.data, buf.len, NULL);
}

static int sound_command_response_send(struct bt_conn *conn,
				       const struct bt_gatt_attr *attr,
				       bool sound_start,
				       enum anos_chrc_cmd_response_status response_status)
{
	int err;
	enum anos_chrc_non_owner_control_write_opcode sound_opcode;

	if (sound_start) {
		sound_opcode = ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_SOUND_START;
	} else {
		sound_opcode = ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_SOUND_STOP;

		__ASSERT_NO_MSG(response_status != ANOS_CHRC_CMD_RESPONSE_STATUS_SUCCESS);
	}

	err = command_response_send(conn, attr, sound_opcode, response_status);
	if (err) {
		LOG_ERR("DULT ANOS: sound %s request: failed to send response: %d "
			"with status: 0x%04X", sound_start ? "start" : "stop",
			err, response_status);
		return err;
	}

	return 0;
}

static int handle_sound_start(struct bt_conn *conn,
			      const struct bt_gatt_attr *attr)
{
	enum anos_chrc_cmd_response_status response_status;

	if (anos_sound_state != ANOS_SOUND_STATE_IDLE) {
		response_status = ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_STATE;
	} else {
		response_status = ANOS_CHRC_CMD_RESPONSE_STATUS_SUCCESS;
	}

	if (response_status != ANOS_CHRC_CMD_RESPONSE_STATUS_SUCCESS) {
		return sound_command_response_send(conn, attr, true, response_status);
	}

	anos_sound_state = ANOS_SOUND_STATE_START_REQUEST;
	sound_conn = conn;

	__ASSERT(anos_sound_cb && anos_sound_cb->sound_start,
		 "DULT ANOS: sound start callback is not populated");

	anos_sound_cb->sound_start();

	return 0;
}

static int handle_sound_stop(struct bt_conn *conn,
			     const struct bt_gatt_attr *attr)
{
	enum anos_chrc_cmd_response_status response_status;

	if ((anos_sound_state != ANOS_SOUND_STATE_START_ACK) || (sound_conn != conn)) {
		response_status = ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_STATE;
	} else {
		response_status = ANOS_CHRC_CMD_RESPONSE_STATUS_SUCCESS;
	}

	if (response_status != ANOS_CHRC_CMD_RESPONSE_STATUS_SUCCESS) {
		return sound_command_response_send(conn, attr, false, response_status);
	}

	anos_sound_state = ANOS_SOUND_STATE_STOP_REQUEST;

	__ASSERT(anos_sound_cb && anos_sound_cb->sound_stop,
		 "DULT ANOS: sound stop callback is not populated");

	anos_sound_cb->sound_stop();

	return 0;
}

static int handle_turnoff_proof(struct bt_conn *conn, const struct bt_gatt_attr *attr, 
			const uint8_t *proof, uint16_t proof_len) {

	if (proof_len != TURNOFF_PROOF_LEN)
    return command_response_send(conn, attr, ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_TURNOFF_PROOF, ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_LENGTH);

	enum anos_chrc_cmd_response_status response_status;

	if (anos_turnoff_state != ANOS_TURNOFF_STATE_IDLE) {
		response_status = ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_STATE;
	} else {
		response_status = ANOS_CHRC_CMD_RESPONSE_STATUS_SUCCESS;
	}

	if (response_status != ANOS_CHRC_CMD_RESPONSE_STATUS_SUCCESS) {
		return command_response_send(conn, attr, ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_TURNOFF_PROOF, response_status);
	}

	anos_turnoff_state = ANOS_TURNOFF_STATE_PROOF_REQUEST;
	turnoff_conn = conn;

	__ASSERT(anos_turnoff_cb && anos_turnoff_cb->verify_signature,
		 "DULT ANOS: turnoff proof verification callback is not populated");

	anos_turnoff_cb->verify_signature(proof, proof_len);

	return 0;
}

static int handle_turnoff_secret(struct bt_conn *conn, const struct bt_gatt_attr *attr,
			const uint8_t *secret, uint16_t secret_len) {

	if (secret_len != TURNOFF_SECRET_LEN)
    return command_response_send(conn, attr, ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_TURNOFF_SRV_ACK, ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_LENGTH);

	enum anos_chrc_cmd_response_status response_status;

	if ((anos_turnoff_state != ANOS_TURNOFF_STATE_PROOF_ACK) || (turnoff_conn != conn)) {
		response_status = ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_STATE;
	} else {
		response_status = ANOS_CHRC_CMD_RESPONSE_STATUS_SUCCESS;
	}

	if (response_status != ANOS_CHRC_CMD_RESPONSE_STATUS_SUCCESS) {
		return command_response_send(conn, attr, ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_TURNOFF_SRV_ACK, response_status);
	}

	anos_turnoff_state = ANOS_TURNOFF_STATE_SRV_REQUEST;

	__ASSERT(anos_turnoff_cb && anos_turnoff_cb->verify_turnoff_ack,
		 "DULT ANOS: turnoff secret check callback is not populated");

	anos_turnoff_cb->verify_turnoff_ack(secret, secret_len);

	return 0;
}

static inline void write_accessory_non_owner_exit_log(ssize_t res, struct bt_conn *conn)
{
	LOG_DBG("Accessory non-owner write: res=%d conn=%p", res, (void *)conn);
}

static ssize_t write_accessory_non_owner_err_to_att_err_map(int err)
{
	__ASSERT_NO_MSG(err);

	if (err == -ENOMEM) {
		return BT_GATT_ERR(BT_ATT_ERR_INSUFFICIENT_RESOURCES);
	} else {
		return BT_GATT_ERR(BT_ATT_ERR_UNLIKELY);
	}
}

static ssize_t write_accessory_non_owner_err_handle(struct bt_conn *conn,
						    const struct bt_gatt_attr *attr,
						    uint16_t opcode_write,
						    uint16_t write_len,
						    int err)
{
	ssize_t res = write_len;

	if (err) {
		LOG_WRN("Handling command failed: err=%d (Accessory non-owner write)", err);
		if (err == -ENOMEM) {
			LOG_WRN("No more indication buffers available "
				"(Accessory non-owner write)");
			/* Not sending Command Response to not overload indication buffer. */
		} else if (err == -ENOTSUP) {
			LOG_INF("Opcode not supported on accessory side: opcode=%#05X "
				"(Accessory non-owner write)", opcode_write);
			err = command_response_send(conn, attr, opcode_write,
						    ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_COMMAND);
		}
	}

	if (err) {
		res = write_accessory_non_owner_err_to_att_err_map(err);
	}

	write_accessory_non_owner_exit_log(res, conn);
	return res;
}

static ssize_t write_accessory_non_owner(struct bt_conn *conn,
					 const struct bt_gatt_attr *attr,
					 const void *buf,
					 uint16_t len,
					 uint16_t offset,
					 uint8_t flags)
{
	int err = 0;
	ssize_t res = len;
	uint16_t opcode_write;
	const uint8_t *turnoff_payload;
	uint16_t turnoff_payload_len;

	/* The Accessory Non-owner characteristic should be used to handle the GATT Write
	 * operations and to send GATT indications.
	 */
	__ASSERT_NO_MSG(attr == anos_chrc_indicate_attr);

	if (offset != 0) {
		LOG_WRN("Invalid offset: off=%" PRIu16 " (Accessory non-owner write)", offset);
		res = BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET);
		write_accessory_non_owner_exit_log(res, conn);
		return res;
	}

	if (len < ANOS_CHRC_OPCODE_LEN) {
		LOG_WRN("Invalid length: len=%" PRIu16 " (Accessory non-owner write)", len);
		res = BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
		write_accessory_non_owner_exit_log(res, conn);
		return res;
	}

	opcode_write = sys_get_le16(buf);
	LOG_DBG("Received following opcode: %#05X (Accessory non-owner write)", opcode_write);

	turnoff_payload = (const uint8_t *)buf + ANOS_CHRC_OPCODE_LEN;
	turnoff_payload_len = len - ANOS_CHRC_OPCODE_LEN;

	switch (opcode_write) {
        
	case ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_SOUND_START:
		if (turnoff_payload_len != 0) { 
			err = -ENOTSUP; 
			break;
		}
		err = handle_sound_start(conn, attr);
		break;

	case ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_SOUND_STOP:
		if (turnoff_payload_len != 0) { 
			err = -ENOTSUP; 
			break;
		}
		err = handle_sound_stop(conn, attr);
		break;

	case ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_TURNOFF_PROOF:
		err = handle_turnoff_proof(conn, attr, turnoff_payload, turnoff_payload_len);
		break;
	
	case ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_TURNOFF_SRV_ACK:
		err = handle_turnoff_secret(conn, attr, turnoff_payload, turnoff_payload_len);
		break;

	default:
		err = -ENOTSUP;
		break;
	}

	return write_accessory_non_owner_err_handle(conn, attr, opcode_write, len, err);
}

BT_GATT_SERVICE_DEFINE(dult_accessory_non_owner_svc,
	BT_GATT_PRIMARY_SERVICE(BT_UUID_ACCESSORY_NON_OWNER_SERVICE),
	BT_GATT_CHARACTERISTIC(BT_UUID_ACCESSORY_NON_OWNER_CHARACTERISTIC,
		BT_GATT_CHRC_WRITE | BT_GATT_CHRC_INDICATE,
		BT_GATT_PERM_WRITE,
		NULL, write_accessory_non_owner, NULL),
	BT_GATT_CCC(NULL, BT_GATT_PERM_READ | BT_GATT_PERM_WRITE),
);

static void sound_state_reset(void)
{
	sound_conn = NULL;
	anos_sound_state = ANOS_SOUND_STATE_IDLE;
}

static void turnoff_state_reset(void)
{
	turnoff_conn = NULL;
	anos_turnoff_state = ANOS_TURNOFF_STATE_IDLE;
}


static void disconnected(struct bt_conn *conn, uint8_t reason)
{
	if (conn == sound_conn) {
		sound_state_reset();
	} 

	if (conn == turnoff_conn) {
		turnoff_state_reset();
	} 
}

BT_CONN_CB_DEFINE(beacon_actions_conn_callbacks) = {
	.disconnected = disconnected,
};

static void sound_start_notify(void)
{
	struct bt_conn *conn = sound_conn;

	if (anos_sound_state == ANOS_SOUND_STATE_IDLE) {
		/* The GATT layer does not own this sound action: nothing to do. */
		return;
	}

	/* Single sound source (the finder over GATT): the only state we can be in
	 * here is START_REQUEST, set by handle_sound_start(). */
	__ASSERT(anos_sound_state == ANOS_SOUND_STATE_START_REQUEST,
		 "DULT ANOS: unexpected state on sound start notify");

	anos_sound_state = ANOS_SOUND_STATE_START_ACK;

	/* Connection object cannot be NULL if we are not in the IDLE state. */
	__ASSERT_NO_MSG(conn);

	(void) sound_command_response_send(conn, anos_chrc_indicate_attr, true,
					   ANOS_CHRC_CMD_RESPONSE_STATUS_SUCCESS);
}

static void sound_completed_indicate(struct bt_conn *conn, const struct bt_gatt_attr *attr)
{
	int err;
	static const uint16_t indication_opcode =
		ANOS_CHRC_NON_OWNER_CONTROL_INDICATION_OPCODE_SOUND_COMPLETED;
	NET_BUF_SIMPLE_DEFINE(buf, ANOS_CHRC_INDICATION_LEN(0));

	net_buf_simple_add_le16(&buf, indication_opcode);

	err = gatt_indicate(conn, attr, buf.data, buf.len, NULL);
	if (err) {
		LOG_ERR("DULT ANOS: sound completed indicate: failed to send response: %d",
			err);
	}
}

static void sound_stop_notify(void)
{
	if (anos_sound_state == ANOS_SOUND_STATE_IDLE) {
		/* The DULT GATT layer does not own this sound action:
		 * No need to perform further actions.
		 */
		return;
	}

	__ASSERT(anos_sound_state != ANOS_SOUND_STATE_START_REQUEST,
		 "DULT ANOS: invalid state: sound start transition skipped");

	/* Connection object cannot be NULL if we are not in the IDLE state at the
	 * beginning of this function.
	 */
	__ASSERT_NO_MSG(sound_conn);

	sound_completed_indicate(sound_conn, anos_chrc_indicate_attr);

	sound_state_reset();
}

void dult_bt_anos_sound_state_change_notify(bool active)
{
	if (active) {
		sound_start_notify();
	} else {
		sound_stop_notify();
	}
}

static void turnoff_done(struct bt_conn *conn, struct bt_gatt_indicate_params *params, uint8_t err)
{
    if (anos_turnoff_cb->power_off)
        anos_turnoff_cb->power_off();
}

static void turnoff_proof_indicate(struct bt_conn *conn, const struct bt_gatt_attr *attr, const uint8_t *secret, size_t len) {

	int err;
	static const uint16_t indication_opcode = ANOS_CHRC_NON_OWNER_CONTROL_INDICATION_OPCODE_TURNOFF_SECRET;
	NET_BUF_SIMPLE_DEFINE(buf, ANOS_CHRC_INDICATION_LEN(TURNOFF_RESP_LEN));

	net_buf_simple_add_le16(&buf, indication_opcode);
	net_buf_simple_add_mem(&buf, secret, len);

	err = gatt_indicate(conn, attr, buf.data, buf.len, NULL);
	if (err) {
		LOG_ERR("DULT ANOS: Verification success indicate: failed to send response: %d",
			err);
	}
}

static void turnoff_success_indicate(struct bt_conn *conn,
				const struct bt_gatt_attr *attr) {

	int err;
	static const uint16_t indication_opcode = ANOS_CHRC_NON_OWNER_CONTROL_INDICATION_OPCODE_TURNOFF_COMPLETE;
	NET_BUF_SIMPLE_DEFINE(buf, ANOS_CHRC_INDICATION_LEN(0));

	net_buf_simple_add_le16(&buf, indication_opcode);

	err = gatt_indicate(conn, attr, buf.data, buf.len, turnoff_done);
	if (err) {
		LOG_ERR("DULT ANOS: Verification success notification: failed to send response: %d",
			err);
	}
}

void dult_bt_anos_turnoff_proof_output(bool success, const uint8_t *secret, size_t len)
{
	if (anos_turnoff_state != ANOS_TURNOFF_STATE_PROOF_REQUEST) return;
	if (success) {
        anos_turnoff_state = ANOS_TURNOFF_STATE_PROOF_ACK;
		turnoff_proof_indicate(turnoff_conn, anos_chrc_indicate_attr, secret, len);
	} else {
		command_response_send(turnoff_conn, anos_chrc_indicate_attr, ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_TURNOFF_PROOF, ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_PARAM);
		turnoff_state_reset();
	}
}

void dult_bt_anos_turnoff_srv_secret_output(bool success)
{
	if (anos_turnoff_state != ANOS_TURNOFF_STATE_SRV_REQUEST) return;
	if (success) {
        anos_turnoff_state = ANOS_TURNOFF_STATE_OFF;
		turnoff_success_indicate(turnoff_conn, anos_chrc_indicate_attr);
	} else {
		command_response_send(turnoff_conn, anos_chrc_indicate_attr, ANOS_CHRC_NON_OWNER_CONTROL_WRITE_OPCODE_TURNOFF_SRV_ACK, ANOS_CHRC_CMD_RESPONSE_STATUS_INVALID_PARAM);
		turnoff_state_reset();
	}
}

void dult_bt_anos_sound_cb_register(const struct dult_bt_anos_sound_cb *cb)
{
	__ASSERT(!anos_sound_cb,
		 "DULT ANOS: sound callback already registered");
	__ASSERT(cb && cb->sound_start && cb->sound_stop,
		 "DULT ANOS: input callback structure with invalid parameters");

	anos_sound_cb = cb;
}

void dult_bt_anos_turnoff_cb_register(const struct dult_bt_anos_turnoff_cb *cb)
{
	__ASSERT(!anos_turnoff_cb,
		 "DULT ANOS: turnoff callback already registered");
	__ASSERT(cb && cb->verify_signature && cb->verify_turnoff_ack,
		 "DULT ANOS: input callback structure with invalid parameters");

	anos_turnoff_cb = cb;
}

int dult_bt_anos_enable(void)
{
	if (!anos_chrc_indicate_attr) {
		const struct bt_uuid *anos_chrc_uuid =
			BT_UUID_ACCESSORY_NON_OWNER_CHARACTERISTIC;

		anos_chrc_indicate_attr = bt_gatt_find_by_uuid(NULL, 0, anos_chrc_uuid);
		if (!anos_chrc_indicate_attr) {
			LOG_ERR("DULT ANOS: cannot find the ANOS characteristic handle");
			return -ENOENT;
		}
	}

	return 0;
}