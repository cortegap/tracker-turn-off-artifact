#ifndef EID_H
#define EID_H

#include <stdint.h>
#include <psa/crypto.h>

/*
* Function to derive the ephemeral IDs
* TODO: add description
*
*/
int set_eik(const uint8_t eik[32]); 

int set_fixed_epoch_key(const uint8_t eik[32]); 

int rotate_epoch_key(uint32_t counter, uint8_t* k_epoch); 

int generate_eid(uint32_t timestamp, uint8_t eid[20]);

#endif