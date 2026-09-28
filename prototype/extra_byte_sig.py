import asyncio
import bleak 
from collections import defaultdict
from hashlib import sha256
from global_variables import THRESH, GOOGLE_UUID, DULT_SERVICE, NON_OWNER_CHARACTERISTIC_UUID, SOUND_START, SOUND_STOP, TURNOFF_PROOF, SERVER_SK, HARDCODED_MAC, LOST_MODE, DISABLED_MODE

connected_set = set()
unknown_devices = defaultdict(set)
# first_idx = defaultdict(None)
# mac_to_idx_vector = {}

def prepare_proof(mac_addr: str):
    sorted_keys = sorted(unknown_devices[mac_addr])[:THRESH]
    keys = b"".join(bytes.fromhex(pk) for pk in sorted_keys)
    keys_prefixes = b"".join(bytes.fromhex(pk[:8]) for pk in sorted_keys)
    h = sha256()
    h.update(keys)
    proof_hash = h.digest()
    signature = SERVER_SK.sign(proof_hash)
    # idx_string = "".join(mac_to_idx_vector[mac_addr])
    # print(mac_to_idx_vector)
    # print("msg:", keys.hex())  
    # print("vk :", SERVER_SK.get_verifying_key().to_string().hex()) 
    # print("sig:", signature.hex())
    # idx_vec = int(idx_string, 2).to_bytes(12, 'big')
    proof = (keys_prefixes, signature) #(idx_vec, signature)
    # print("KEYS: ", sorted_keys)
    # print("signature: ", signature)
    return proof

def process_ad(mac_addr: str, ble_ad: str):
    assert(len(ble_ad) == 44)
    # if mac_addr not in first_idx or first_idx[mac_addr] == None:
    #     first_idx[mac_addr] = int(ble_ad[-2:],16)
    # idx = (int(ble_ad[-2:],16) - first_idx[mac_addr]) % 256
    k = ble_ad[2:-2]
    # if mac_addr not in mac_to_idx_vector:
    #     mac_to_idx_vector[mac_addr] = ['0'] * 96
    # mac_to_idx_vector[mac_addr][idx] = '1'
    return k

def notification_callback(sender: bleak.BleakGATTCharacteristic, data: bytearray):
    print(f"{sender}: {data.hex()}")

async def ble_connect_play_sound(device: bleak.BLEDevice):
    try:
        async with bleak.BleakClient(device) as client:
            print(f'Client connection = {client.is_connected}')
            if client.services.get_service(DULT_SERVICE) is None:
                return
            await client.start_notify(NON_OWNER_CHARACTERISTIC_UUID, notification_callback)
            await client.write_gatt_char(NON_OWNER_CHARACTERISTIC_UUID, SOUND_START, True)
            await asyncio.sleep(10)
            await client.write_gatt_char(NON_OWNER_CHARACTERISTIC_UUID, SOUND_START, True)
            await asyncio.sleep(10)
            await client.write_gatt_char(NON_OWNER_CHARACTERISTIC_UUID, SOUND_STOP, True)
    except Exception as e:
        print(f'connect failed for {device.address}: {e}')
    finally:
        unknown_devices[device.address]=set()
        # mac_to_idx_vector[device.address] = ['0'] * 96
        connected_set.remove(device.address)
        # first_idx[device.address] = None

async def ble_connect_turn_off(device: bleak.BLEDevice, proof: list):
    try:
        async with bleak.BleakClient(device) as client:
            print(f'Client connection = {client.is_connected}')
            if client.services.get_service(DULT_SERVICE) is None:
                return
            await client.start_notify(NON_OWNER_CHARACTERISTIC_UUID, notification_callback)
            mac = bytearray.fromhex(HARDCODED_MAC)
            # first_idx_val = bytes([first_idx[device.address]])
            msg = TURNOFF_PROOF + mac + proof[0] + proof[1]
            await client.write_gatt_char(NON_OWNER_CHARACTERISTIC_UUID, msg, True)
    except Exception as e:
        print(f'connect failed for {device.address}: {e}')
    finally:
        unknown_devices[device.address]=set()
        # mac_to_idx_vector[device.address] = ['0'] * 96
        connected_set.remove(device.address)
        # first_idx[device.address] = None

def detection_callback(device: bleak.BLEDevice, advertisement_data: bleak.AdvertisementData):
    # Filtering by Google product to handle the extra bit
    if GOOGLE_UUID not in advertisement_data.service_data:
        return
    if device.address in connected_set:
        return
    if len(advertisement_data.service_data[GOOGLE_UUID]) != 22 \
            or (advertisement_data.service_data[GOOGLE_UUID][0] != LOST_MODE\
            and advertisement_data.service_data[GOOGLE_UUID][0] != DISABLED_MODE):
            return
    tag_state = advertisement_data.service_data[GOOGLE_UUID][0]
    k = process_ad(device.address, advertisement_data.service_data[GOOGLE_UUID].hex())
    unknown_devices[device.address].add(k)
    if len(unknown_devices[device.address]) < THRESH and tag_state != DISABLED_MODE:
        return
    elif len(unknown_devices[device.address]) >= THRESH:
        v = input(f"An unknown device {device.address} has been detected near you\n\
                If you would like to make it ring, type 1\n\
                If you would like to turn it off, type 2\n\
                If you recognize the device, type any other value:  ")
        if v == "1":
            connected_set.add(device.address)
            asyncio.create_task(ble_connect_play_sound(device))
        elif v == "2":
            connected_set.add(device.address)
            proof = prepare_proof(device.address)
            asyncio.create_task(ble_connect_turn_off(device, proof))
        else:
            unknown_devices[device.address] = set()
            # mac_to_idx_vector[device.address] = ['0'] * 96
            # first_idx[device.address] = None
            return 
    else:
        v = input(f"An unknown disabled device {device.address} has been detected near you\n\
                If you would like to make it ring, type 1\n\
                Else type any other value:  ")
        if v == "1":
            connected_set.add(device.address)
            asyncio.create_task(ble_connect_play_sound(device))

async def main():
    async with bleak.BleakScanner(detection_callback):
        await asyncio.Event().wait()

asyncio.run(main())