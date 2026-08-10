# Find My Device Zephyr Firmware

**Note:** The code in this directory takes as a starting point the repository from the paper
[Okay Google, Where’s My Tracker? Security, Privacy, and
Performance Evaluation of Google’s Find My Device Network](https://www.petsymposium.org/popets/2025/popets-2025-0147.pdf), 
available at: https://github.com/leonboe1/GoogleFindMyTools

Their code has a GNU General Public License v3.0, and the license is also included in this directory.
We also detail the changes in CHANGELOG, also available in this directory.

This code enables you to use a Zephyr-supported BLE device as a custom Google Find My Device tracker.
It should support any board/chip with a BLE radio that is supported in Zephyr, for example:
(TODO-- nordic license comment)

 - Nordic nRF5x

Nevertheless, for our experiments, we used a Nordic nRF52832 and a MacBook Pro with an Apple M5 chip, running Tahoe 26.5.2.
(TODO -- keep statements above?)

## Installation

Clone the repository and change to the ZephyrFirmware directory:

```
git clone git@github.com:TODO/tracker-turn-off-artifact.git
TODO -- instructions for anonymous submission
cd ZephyrFirmware
```

Follow the [official instructions](https://docs.zephyrproject.org/latest/develop/getting_started/index.html#install-dependencies) to install Zephyr's dependencies.

Create a virtual environment in this directory and install `west`:

```
python3 -m venv .venv
source .venv/bin/activate
pip install west
```

Initialize the Zephyr workspace:

```
west init -l app
west update --narrow
```

Finalize the setup of `west`:

```
west packages pip --install
west zephyr-export
```

Install the Zephyr SDK following the [official instructions](https://docs.zephyrproject.org/latest/develop/getting_started/index.html#install-the-zephyr-sdk)

## Some more dependencies...
- navigate to `ZephyrFirmware/app` and run 

```
git clone https://github.com/kmackay/micro-ecc.git
git clone https://github.com/kokke/tiny-AES-c.git
git clone https://github.com/kokke/tiny-bignum-c.git
git clone https://github.com/B-Con/crypto-algorithms.git
rm -rf micro-ecc/.git tiny-AES-c/.git tiny-bignum-c/.git crypto-algorithms/.git
``` 

TODO 
- micro-ecc commit 541b3a7
- tiny-AES commit 2385675
- tiny-bignum commit 2ffac69

## Building

We include 3 variants of the nrf52832dk app, for more context see our paper TODO:
* `baseline` - 
* `mac_rotation` -
* `extra_byte` -

Additionally, we include `bw` = backwards compatible versions, which are compatible with real finder devices. In these variants, both the MAC and the EID are static and only implement the advertisements modifications; they do not implement the turn-off functionality. 
* `baseline_bw` - same as https://github.com/leonboe1/GoogleFindMyTools/blob/d46e9528578015b51d3b84dd91bf8f16e9ab850f/ZephyrFirmware/app/src/main.c
* `mac_rotation_bw` - 
* `extra_byte_bw` -

To build the app for the nrf52832dk:

```
west build -p -b nrf52dk/nrf52832 app -- -DVARIANT=<VARIANT_NAME>
```

To build with UART logging:

```
west build -p -b nrf52dk/nrf52832 app -- -DVARIANT=<VARIANT_NAME> -DEXTRA_CONF_FILE=logging.conf
```

## Flashing

Use west to flash the resulting binary

```
west flash -r jlink
```

## Checking the log

If you compiled the code with `-DEXTRA_CONF_FILE=logging.conf`, you can find a port by running:
```
ls /dev/tty.usbmodem* 
```

and then see the log:
```
screen /dev/tty.usbmodem<PORT_NAME> 115200 
```   
To exit the log, press (on Mac) `ctrl+A-K` and then `y`.

Note that the log doesn't show previous messages, only prints the entries after running `screen ...`,
hence to see the log from the start, you can press the reset button on the nRF52832 board.

# Protocol adjustments

## Adjusting parameters

In Google's Find Hub protocol, the timestamp used for the EID derivation is masked, its lower 10 bits are set to 0, ensuring that keys rotate every `2^10 = 1024` seconds. 

In order to test our functionality more efficiently, we set the number of masked bits `K = 4` and rotate keys every 16 seconds. To adjust the frequency, you need to change `K` in `eid.c` and `ROTATION_PERIOD_SECONDS` in the respective `main_*.c` file.

## Known Issues

### For the backwards compatibility experiments: TODO come fix this in the end
- You need to run [`main.py`](../main.py) every 4 days to keep receiving location reports from the server. This is because the advertisements have to be "announced" to Google. 
- Might not work with 'fresh' Google accounts: "Your encryption data is locked on your device" is shown if you have never paired a Find My Device tracker with an Android device. Solution: See [README of the parent folder](../README.md).
- You cannot view locations for the ESP32 in the Google Find My Device app. You will need to use the Python script to do so.
- No privacy features such as rotating MAC addresses are implemented
- The firmware was built to receive as many network reports as possible. Therefore, it might consume more power than necessary. To fix this, you can tweak the parameters (TX Power and advertising interval) in [`main.c`](main/main.c)
