import argparse
import asyncio
import bleak
from hashlib import sha256
from global_variables import GOOGLE_UUID, DULT_SERVICE, NON_OWNER_CHARACTERISTIC_UUID, TURNOFF_PROOF, MAC_EPOCH_0, MAC_EPOCH_1, all_keys_0, all_keys_1

i_count = 0

connected_set = set()

stop = asyncio.Event()

def prepare_proof(mask: int, pk: str):
    print("pk:", pk)
    key_rotation = False
    base_mask = -1
    for k, v in all_keys_0.items():
        if v == pk:
            base_mask = int((mask - (k/16)) % 256)
            break

    if base_mask == -1:
        for k, v in all_keys_1.items():
            if v == pk:
                base_mask = int((mask - (k/16)) % 256)
                key_rotation = True
                print("key rotation!")
                break

    if base_mask == -1:
        return None

    idx_string = '1' * THRESHOLD + '0' * (96 - THRESHOLD)
    idx_vec = int(idx_string, 2).to_bytes(12, 'big')

    keys = []
    if key_rotation:
        for i in range(0, 16 * THRESHOLD, 16):
            keys.append(all_keys_1[i])
    else:
        for i in range(0, 16 * THRESHOLD, 16):
            keys.append(all_keys_0[i])  

    keys_bytes = b"".join(bytes.fromhex(key) for key in keys)
    h = sha256()
    h.update(keys_bytes)
    proof_hash = h.digest()[:20]

    proof = (base_mask, idx_vec, proof_hash, key_rotation)
    return proof

def extract_mask_and_key(ble_ad: str):
    assert(len(ble_ad) == 46)
    mask = int(ble_ad[-2:],16)
    k = ble_ad[2:-4]
    return mask, k

def notification_callback(sender: bleak.BleakGATTCharacteristic, data: bytearray):
    print(f"{sender}: {data.hex()}")


async def ble_connect_turn_off(device: bleak.BLEDevice, proof: list):
    try:
        async with bleak.BleakClient(device) as client:
            print(f'Client connection = {client.is_connected}')

            global i_count
            print("Iteration: ", i_count)
            i_count += 1

            if client.services.get_service(DULT_SERVICE) is None:
                return
            await client.start_notify(NON_OWNER_CHARACTERISTIC_UUID, notification_callback)
            if proof[3]:
                mac = bytearray.fromhex(MAC_EPOCH_1)
            else:
                mac = bytearray.fromhex(MAC_EPOCH_0)
            first_idx_val = bytes([proof[0]])
            msg = TURNOFF_PROOF + mac + proof[1] + first_idx_val + proof[2]
            await client.write_gatt_char(NON_OWNER_CHARACTERISTIC_UUID, msg, True)
    except Exception as e:
        print(f'connect failed for {device.address}: {e}')
    finally:
        if (i_count >= TOTAL_ITERATIONS):
            print("DONE")
            stop.set()
            return
        connected_set.remove(device.address)

def detection_callback(device: bleak.BLEDevice, advertisement_data: bleak.AdvertisementData):
    # Filtering by Google product to handle the extra bit
    if GOOGLE_UUID not in advertisement_data.service_data:
        return
    if device.address in connected_set:
        return
    if len(advertisement_data.service_data[GOOGLE_UUID]) != 23 or advertisement_data.service_data[GOOGLE_UUID][0] != 0x41:
        return
    mask, k = extract_mask_and_key(advertisement_data.service_data[GOOGLE_UUID].hex())
    connected_set.add(device.address)
    proof = prepare_proof(mask, k)
    if proof == None:
        connected_set.remove(device.address)
        return
    asyncio.create_task(ble_connect_turn_off(device, proof))

async def main():
    async with bleak.BleakScanner(detection_callback):
        await asyncio.Event().wait()

parser = argparse.ArgumentParser()
parser.add_argument("-t", "--threshold", dest = "th", type=int, default = 96, help="Threshold")
parser.add_argument("-n", "--iterations", dest = "iter", type=int, default = 100, help="Number of iterations")
args = parser.parse_args()

THRESHOLD = args.th
TOTAL_ITERATIONS =  args.iter

asyncio.run(main())