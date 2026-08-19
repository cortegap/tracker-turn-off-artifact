#ifndef EID_H
#define EID_H

#include <stdint.h>
#include <psa/crypto.h>

/*
* Function to derive the ephemeral IDs
* TODO: add description
*
*/
int eid_set_key(const uint8_t eik[32]); 

int generate_eid(uint32_t timestamp, uint8_t eid[20]);

int aes_encrypt32(const uint8_t* aes_in, uint8_t* aes_out);

#endif