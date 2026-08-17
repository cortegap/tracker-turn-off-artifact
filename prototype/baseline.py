import asyncio
import bleak 
from collections import defaultdict

from global_variables import DULT_SERVICE, NON_OWNER_CHARACTERISTIC_UUID, SOUND_START, SOUND_STOP, THRESH, GOOGLE_UUID

connected_set = set()
unknown_devices = defaultdict(set)

def notification_callback(sender: bleak.BleakGATTCharacteristic, data: bytearray):
    print(f"{sender}: {data.hex()}")

async def ble_connect(device: bleak.BLEDevice):
    try:
        async with bleak.BleakClient(device) as client:
            print(f'Client connection = {client.is_connected}')
            if client.services.get_service(DULT_SERVICE) is None:
                return
            await client.start_notify(NON_OWNER_CHARACTERISTIC_UUID, notification_callback)
            await client.write_gatt_char(NON_OWNER_CHARACTERISTIC_UUID, SOUND_START, True)
            await asyncio.sleep(10)
            # await client.write_gatt_char(NON_OWNER_CHARACTERISTIC_UUID, SOUND_START, True)
            # await asyncio.sleep(30)
            await client.write_gatt_char(NON_OWNER_CHARACTERISTIC_UUID, SOUND_STOP, True)
    except Exception as e:
        print(f'connect failed for {device.address}: {e}')
    finally:
        unknown_devices[device.address]=set()
        connected_set.remove(device.address)
        
def detection_callback(device: bleak.BLEDevice, advertisement_data: bleak.AdvertisementData):
    # Filtering by Google product for debugging/efficiency
    if GOOGLE_UUID not in advertisement_data.service_data:
        return
    unknown_devices[device.address].add(advertisement_data.service_data[GOOGLE_UUID].hex())
    if device.address in connected_set or len(unknown_devices[device.address]) < THRESH:
        return
    v = input(f"An unknown device {device.address} has been detected near you\n\
              If you would like to make it ring, type 1\n\
              If you recognize the device, type any other value:  ")
    if v != "1":
        unknown_devices[device.address]=set()
        return 
    else:
        connected_set.add(device.address)
        asyncio.create_task(ble_connect(device))

async def main():
    async with bleak.BleakScanner(detection_callback):
        await asyncio.Event().wait()

asyncio.run(main())