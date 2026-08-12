import asyncio
import bleak 
import ecdsa
from collections import defaultdict

THRESH = 2

GOOGLE_UUID = "0000feaa-0000-1000-8000-00805f9b34fb"
DULT_SERVICE = "15190001-12F4-C226-88ED-2AC5579F2A85"
NON_OWNER_CHARACTERISTIC_UUID = "8e0c0001-1d68-fb92-bf61-48377421680e"
SOUND_START = (0x0300).to_bytes(2, "little")
SOUND_STOP = (0x0301).to_bytes(2, "little")

TURNOFF_PROOF = (0x0500).to_bytes(2, "little")

SERVER_SK_STR = "73865bdd0e6c7092eef21341e6602cdd53152d242fa7bb0c9eb6e001f504a09d"
SERVER_SK = ecdsa.keys.SigningKey.from_string(bytes.fromhex(SERVER_SK_STR),ecdsa.curves.Ed25519)
# SERVER_VK_STR = "4e6e5bd884721777d9f06e20af6db02a8ab5cddaf83afc0e5ff9ac7e83f26f38"

connected_set = set()
unknown_devices = defaultdict(set)
mac_to_idx_vector = {}

HARDCODED_MAC = ""

# def tt_encode_keys(keys: list):
    # keys_str = "".join(keys)
    # return keys_str.encode()

def prepare_proof(mac_addr: str):
    # keys_list = [pk for _, pk in sorted(unknown_devices[mac_addr], key=lambda i: i[0])]
    # keys_str = tt_encode_keys(keys_list)
    # ones_count = len([x for x in mac_to_idx_vector[mac_addr] if x != '0'])
    # assert len(keys_list) == ones_count     

    keys = b"".join(bytes.fromhex(pk)
                for _, pk in sorted(unknown_devices[mac_addr], key=lambda i: i[0])
            )
    signature = SERVER_SK.sign(keys)
    idx_string = "".join(mac_to_idx_vector[mac_addr])
    print("msg:", keys.hex())  
    print("vk :", SERVER_SK.get_verifying_key().to_string().hex()) 
    print("sig:", signature.hex())
    idx_vec = int(idx_string, 2).to_bytes(12, 'big')
    proof = (idx_vec, signature)
    return proof

def process_ad(mac_addr: str, ble_ad: str):
    assert(len(ble_ad) == 46)
    idx = int(ble_ad[-2:],16)
    k = ble_ad[2:-4]
    if mac_addr not in mac_to_idx_vector:
        mac_to_idx_vector[mac_addr] = ['0'] * 96
    mac_to_idx_vector[mac_addr][idx] = '1'
    return idx, k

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
            await asyncio.sleep(30)
            await client.write_gatt_char(NON_OWNER_CHARACTERISTIC_UUID, SOUND_START, True)
            await asyncio.sleep(30)
            await client.write_gatt_char(NON_OWNER_CHARACTERISTIC_UUID, SOUND_STOP, True)
    except Exception as e:
        print(f'connect failed for {device.address}: {e}')
    finally:
        unknown_devices[device.address]=set()
        connected_set.remove(device.address)

async def ble_connect_turn_off(device: bleak.BLEDevice, proof: list):
    try:
        async with bleak.BleakClient(device) as client:
            print(f'Client connection = {client.is_connected}')
            if client.services.get_service(DULT_SERVICE) is None:
                return
            await client.start_notify(NON_OWNER_CHARACTERISTIC_UUID, notification_callback)
            mac = bytearray.fromhex(HARDCODED_MAC)
            msg = TURNOFF_PROOF + mac + proof[0] + proof[1]
            await client.write_gatt_char(NON_OWNER_CHARACTERISTIC_UUID, msg, True)
    except Exception as e:
        print(f'connect failed for {device.address}: {e}')
    finally:
        unknown_devices[device.address]=set()
        connected_set.remove(device.address)

def detection_callback(device: bleak.BLEDevice, advertisement_data: bleak.AdvertisementData):
    # Filtering by Google product to handle the extra bit
    if GOOGLE_UUID not in advertisement_data.service_data:
        return
    if device.address in connected_set:
        return
    idx, k = process_ad(device.address, advertisement_data.service_data[GOOGLE_UUID].hex())
    unknown_devices[device.address].add((idx, k))
    if len(unknown_devices[device.address]) < THRESH:
        return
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
        mac_to_idx_vector[device.address] = ['0'] * 96
        return 

async def main():
    async with bleak.BleakScanner(detection_callback):
        await asyncio.Event().wait()

asyncio.run(main())