#ifndef EID_H
#define EID_H

#include <stdint.h>

/*
* Function to derive the ephemeral IDs
* TODO: add description
*
*/
int generate_eid(const uint8_t eik[32], uint32_t timestamp, uint8_t eid[20]);

#endif