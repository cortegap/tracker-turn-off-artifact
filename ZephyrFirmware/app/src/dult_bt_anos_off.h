/*
 * Copyright (c) 2024 Nordic Semiconductor ASA
 * Modified in 2026 by anonymous author
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#ifndef _DULT_BT_ANOS_OFF_H_
#define _DULT_BT_ANOS_OFF_H_

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/**
 * @defgroup dult_bt_anos Detecting Unwanted Location Trackers Bluetooth ANOS
 * @brief Private API for DULT specification implementation of the Bluetooth ANOS module
 * @{
 */

#ifdef __cplusplus
extern "C" {
#endif

/** @brief DULT Bluetooth ANOS sound callback structure. */
struct dult_bt_anos_sound_cb {
	/** @brief Start sound action.
	 *
	 *  This callback is called to notify the upper layer that the connected
	 *  peer requested start sound action over the Bluetooth GATT transport.
	 */
	void (*sound_start)(void);

	/** @brief Stop sound action.
	 *
	 *  This callback is called to notify the upper layer that the connected
	 *  peer requested stop sound action over the Bluetooth GATT transport.
	 */
	void (*sound_stop)(void);
};

/** @brief DULT Bluetooth ANOS turnoff callback structure. */
struct dult_bt_anos_turnoff_cb {
	/** Start signature verification. */
	void (*verify_signature)(const uint8_t *proof, size_t len);

	/** Check server secret. */
	void (*verify_turnoff_ack)(const uint8_t *secret, size_t len);
	
	/** Turn off tracker. */
	void (*power_off)(void);
};

/** @brief Register DULT Bluetooth ANOS sound callback structure.
 *
 *  @param cb Sound callback structure.
 */
void dult_bt_anos_sound_cb_register(const struct dult_bt_anos_sound_cb *cb);

/** @brief Notify the DULT Bluetooth ANOS module about the sound state change.
 *
 *  @param active True when the play sound action is in progress.
 *                False: otherwise.
 */
void dult_bt_anos_sound_state_change_notify(bool active);

/** @brief Register turnoff callback structure.
 *
 *  @param cb turnoff callback structure.
 */
void dult_bt_anos_turnoff_cb_register(const struct dult_bt_anos_turnoff_cb *cb);

/** @brief Notify the Bluetooth ANOS module about the signature verification.
 *
 *  @param success True when the signature verification succeeded.
 *                False: otherwise.
 *	@param secret Secret returned if the verification succeeded. 
 *	        	  Contains the key and identity of the tag.
 *  @param len	  Length of secret	
 */
void dult_bt_anos_turnoff_proof_output(bool success, const uint8_t *secret, size_t len);

/** @brief Notify the Bluetooth ANOS module about the secret verification.
 *
 *  @param success True when the secret verification succeeded.
 *                False: otherwise.
 */
void dult_bt_anos_turnoff_srv_secret_output(bool success);

/** @brief Enable DULT Bluetooth ANOS.
 *
 *  @return 0 if the operation was successful. Otherwise, a (negative) error code is returned.
 */
int dult_bt_anos_enable(void);

/** @brief Reset DULT Bluetooth ANOS.
 *
 *  @return 0 if the operation was successful. Otherwise, a (negative) error code is returned.
 */
int dult_bt_anos_reset(void);

/** @brief ANOS init -- register the sound callbacks.
 *
 *  @return 0 if the operation was successful. Otherwise, a (negative) error code is returned.
 */
int anos_init(void);

#ifdef __cplusplus
}
#endif

/**
 * @}
 */

#endif /* _DULT_BT_ANOS_OFF_H_ */