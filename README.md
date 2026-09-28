# tracker-turn-off-artifact

This is the artifact from the paper "Stalking Prevention via Offline Finding with Cryptographic Tag Turnoff'', under submission for USENIX 2027.


## Artifact summary
In this prototype, we implement several variations of our tag turnoff protocol.
The prototype has 2 components. The core component, the tag code, is inside [`ZephyrFirmware`](ZephyrFirmware) and was tested on an nRF52832-QFAA. The second component, are the Python scripts to interact with the tag, which are split between [`prototype`](prototype) (for a demo, different scripts compatible with all the variations) and [`test`](test) (for the performance measurements, only supports the hash variations). We ran these on a MacBook Pro with an M5 chip, 16GB of RAM, running macOS 26.5.2, we describe the Python requirements below.

As a starting point, we used code from Leon Böttger's [`GoogleFindMyTools/ZephyrFirmware`](https://github.com/leonboe1/GoogleFindMyTools/tree/d46e9528578015b51d3b84dd91bf8f16e9ab850f/ZephyrFirmware), which is licensed under the GNU General Public License v3.0 (see [`LICENSE`](LICENSE)). We also used a [DULT](https://www.ietf.org/archive/id/draft-ietf-dult-accessory-protocol-00.html) implementation by Nordic Semiconductor
[`sdk-nrf/subsys/dult`](https://github.com/nrfconnect/sdk-nrf/tree/0e0ed65f0379107ea2902963d786445b0dd0b66b/subsys/dult) and include its license in 
[`LICENSE-nordic`](LICENSE-nordic). Importantly, the license establishes that their code, hence this code, can only be used in Nordic products (such as nRF52).

## Requirements and setup

### Python scripts
We tested our scripts on a MacOS. We recommend first setting up a virtual environment.
```
python3 -m venv venv
source venv/bin/activate
```

Then, to install the requirements, run:
```
pip install -r requirements.txt
```

### Tag implementation
The tag code runs on an nRF52832-QFAA running Zephyr. The instructions to install and set up the tag are available in [`ZephyrFirmware/README`](ZephyrFirmware/README.md).

## Demo
We have five different tag implementations included in `ZephyrFirmware/app/src`:
* `main_baseline.c`
* `main_extra_byte_hash_cache.c`
* `main_extra_byte_hash_no_cache.c`
* `main_extra_byte_sig_cache.c`
* `main_extra_byte_sig_no_cache.c`

To compile one of the files, `cd` into `ZephyrFirmware` and run:
```
west build -p -b nrf52dk/nrf52832 app -- -DVARIANT=<name_of_variant>
```
where `name_of_variant` is the suffix after `main_`. For example,  `extra_byte_hash_cache`. The compilation should take less than a minute.
To compile the code with log, run:
```
west build -p -b nrf52dk/nrf52832 app -- -DVARIANT=<name_of_variant> -DEXTRA_CONF_FILE=logging.conf
```

After compiling the file, flash it into the nRF52832 by running
```
west flash -r jlink
```

To interact with the tag, `cd` into the root directory of this repository and run
```
python3 prototype/<script_variant>
```
where the script variant depends on the code compiled previously:
* `baseline.py` for `main_baseline.c`
* `extra_byte_hash.py` for `main_extra_byte_hash_cache.c` or `main_extra_byte_hash_no_cache.c`
* `extra_byte_hash.py` for `main_extra_byte_sig_cache.c` or `main_extra_byte_sig_no_cache.c`

The prototype demos are interactive, hence the python terminal will ask you to type an input :)

**Note:** We ran the Python script on a MacOS, which does not reveal the MAC address of the tag to Python. 
Therefore, we hardcoded the MAC address into [`prototype/global_variables.py`](prototype/global_variables.py). 

You can get your MAC address by uncommenting lines 156-158 on `main_baseline.c` and compiling the file with the log on (see below).
This would print the MAC address of your nRF52. Then, you can copy the address into [`prototype/global_variables.py`](prototype/global_variables.py), line 19.
You will need to change the endianness, so `A1:B2:C3:D4:E5:F6` becomes a Python string `F6E5D4C3B2A1`.

Alternative, you can hardcode a fake fixed MAC address in the tag's cache. We do that for the end-to-end measurements (see below) with hash verification.
You can see an example of how to define a MAC in [`main_extra_byte_hash_no_cache.c`](ZephyrFirmware/app/src/main_extra_byte_hash_no_cache.c) lines 28-31, and later how to set that value as the MAC in line 319.

### Viewing the log
If you compiled the code with the log, you can find a port by running:
```
ls /dev/tty.usbmodem* 
```

and then see the log:
```
screen /dev/tty.usbmodem<PORT_NAME> 115200 
```   
To exit the log, press (on Mac) `ctrl+A-K` and then `y`.

Note that the log doesn't show previous messages, only prints the entries after running the `screen` command, hence to see the log from the start, you can press the reset button on the nRF52832 board.
Moreover, to save the log into a file, use the `-L` flag:
```
screen -L /dev/tty.usbmodem<PORT_NAME> 115200 
```  

## Evaluation
In our evaluation, we measure the performance and the space of the compiled file. We now explain how to reproduce our measurements.

### Memory
To measure the memory, we used the values displayed when compiling each of the files. Importantly, the settings we include in the configuration file ([`ZephyrFirmware/app/prj.conf`](ZephyrFirmware/app/prj.conf)) are default values that work for all the files. However, not all the implementations need all the options included in the file. Hence, for our measurements, we modified the configuration file to include only what each implementation needed: 

* For both *signature* variants, leave the config file as is. In case you modify it first to try the other variants, the original values are:
```
CONFIG_BT_L2CAP_TX_MTU=107
CONFIG_BT_BUF_ACL_TX_SIZE=111
CONFIG_BT_BUF_ACL_RX_SIZE=111
```
* For the hash variants, change the following values:
```
CONFIG_BT_L2CAP_TX_MTU=81
CONFIG_BT_BUF_ACL_TX_SIZE=85
CONFIG_BT_BUF_ACL_RX_SIZE=85
```
* Additionally, for [`main_extra_byte_hash_cache.c`](ZephyrFirmware/app/src/main_extra_byte_hash_cache.c), comment out `CONFIG_BT_RX_STACK_SIZE`.
* For the baseline, comment out `CONFIG_BT_L2CAP_TX_MTU`, `CONFIG_BT_BUF_ACL_TX_SIZE`, `CONFIG_BT_BUF_ACL_RX_SIZE`, `CONFIG_BT_RX_STACK_SIZE`, and `CONFIG_PSA_WANT_ALG_SHA_256`.

Importantly, for the measurements, compile the code *without* activating the log (i.e., without the `DEXTRA_CONF_FILE` flag).
You can test the code still works with the modified configurations by following the steps from the Demo section above.

### Performance
For the performance, we have script [`ZephyrFirmware/app/tests/benchmarks/src/bench_final.c`](ZephyrFirmware/app/tests/benchmarks/src/bench_final.c) to evaluate our epoch rotation modification as well as the signature modification. You do not need the Python scripts for this measurement.
To compile this script, `cd` into `ZephyrFirmware` and run:
```
west build -p -b nrf52dk/nrf52832 app/tests/benchmarks
west flash -r jlink
```
The measurement should take a couple of seconds and the time for each iteration will be printed in the log, so make sure to run `screen` as explained above.

We additionally have performance measurements for the turnoff callback while running the hash verification prototypes end-to-end.
To compile these measurements, set up the configuration file following the instructions from the memory experiments, and add at the bottom of the file

```
CONFIG_LOG=n
CONFIG_CONSOLE=y
CONFIG_UART_CONSOLE=y
CONFIG_SERIAL=y
```

Then, `cd` into `ZephyrFirmware` compile the code with the tests running:
```
west build -p -b nrf52dk/nrf52832 app -- -DVARIANT=extra_byte_hash_<cache/no_cache>  -DTEST_MODE=turnoff
```
selecting the cache or no cache version accordingly.

Next, go back to the root directory of this repository and run:
```
python test/hash_test.py
```
The script supports flags `-t` to set the threshold of our protocol and `-n` to set the number of iterations. 

For 100 iterations, for different thresholds the test took around 30 minutes.
Here again, the time for each iteration will be printed in the log, so make sure to run `screen` as explained above.
