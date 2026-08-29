# Find My Device Zephyr Firmware

**Note:** As a starting point, we used code from Leon Böttger's [`GoogleFindMyTools/ZephyrFirmware`](https://github.com/leonboe1/GoogleFindMyTools/tree/d46e9528578015b51d3b84dd91bf8f16e9ab850f/ZephyrFirmware), which is licensed under the GNU General Public License v3.0 (see [`LICENSE`](../LICENSE)). We also used a [DULT](https://www.ietf.org/archive/id/draft-ietf-dult-accessory-protocol-00.html) implementation by Nordic Semiconductor
[`sdk-nrf/subsys/dult`](https://github.com/nrfconnect/sdk-nrf/tree/0e0ed65f0379107ea2902963d786445b0dd0b66b/subsys/dult) and include its license in 
[`LICENSE-nordic`](../LICENSE-nordic). Importantly, the license establishes that their code, hence this code, can only be used in Nordic products (such as nRF52).

## Installation

First, download the repository and `cd` into `ZephyrFirmware`.
<!-- ```
git clone git@github.com:TODO/tracker-turn-off-artifact.git
TODO -- instructions for anonymous submission
cd ZephyrFirmware
``` -->

Then, follow the [official instructions](https://docs.zephyrproject.org/latest/develop/getting_started/index.html#install-dependencies) to install Zephyr's dependencies.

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

## Some more dependencies
We also rely on some external libraries for our experimentation. 
Navigate to [`ZephyrFirmware/app`](ZephyrFirmware/app) and run 

```
git clone https://github.com/kmackay/micro-ecc.git 
git clone https://github.com/kokke/tiny-bignum-c.git
rm -rf micro-ecc/.git tiny-bignum-c/.git 
``` 
<!-- - micro-ecc commit 541b3a7 -->
<!-- - tiny-bignum commit 2ffac69 -->

We also use [Monocypher 4.0.2](https://monocypher.org/download/), however we included the relevant files to this repository already for simplicity.

**Note:** In [`micro-ecc/uECC.h`](app/micro-ecc/uECC.h) lines 56-70, we disabled all curves except for `secp160r1` (the one we use). 

## Building

We include the full instructions in the main README file ( `../README.md`). We include the compilation here too for completion.

We include 5 variants of the nrf52832dk app:
* `baseline` 
* `extra_byte_hash_no_cache`
* `extra_byte_hash_cache`
* `extra_byte_sig_no_cache`
* `extra_byte_sig_cache`
<!-- 
Additionally, we include `bw` = backwards compatible versions, which are compatible with real finder devices. In these variants, both the MAC and the EID are static and only implement the advertisements modifications; they do not implement the turn-off functionality. 
* `baseline_bw` - same as https://github.com/leonboe1/GoogleFindMyTools/blob/d46e9528578015b51d3b84dd91bf8f16e9ab850f/ZephyrFirmware/app/src/main.c
* `mac_rotation_bw` - 
* `extra_byte_bw` - -->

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

## Protocol adjustments

### Adjusting parameters

In Google's Find Hub protocol, the timestamp used for the EID derivation is masked, its lower 10 bits are set to 0, ensuring that keys rotate every `2^10 = 1024` seconds. 

In order to test our functionality more efficiently, we set the number of masked bits `K = 4` and rotate keys every 16 seconds. To adjust the frequency, you need to change `K` in `eid.c` and `ROTATION_PERIOD_SECONDS` in the respective `main_*.c` file.

<!-- ## Known Issues -->
<!-- - No privacy features such as rotating MAC addresses are implemented -->
<!-- - The firmware was built to receive as many network reports as possible. Therefore, it might consume more power than necessary. To fix this, you can tweak the parameters (TX Power and advertising interval) in [`main.c`](main/main.c) -->
