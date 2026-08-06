# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(google_fmdn)

# pick the firmware variant: 
# -DVARIANT=baseline (default) | extra_byte | mac_rotation | baseline_bw | extra_byte_bw | mac_rotation_bw
set(VARIANT "baseline" CACHE STRING "firmware variant to build")
target_sources(app PRIVATE src/main_${VARIANT}.c src/eid.c src/dult_bt_anos_off.c)

target_sources(app PRIVATE micro-ecc/uECC.c)  
target_include_directories(app PRIVATE micro-ecc)

target_sources(app PRIVATE tiny-AES-c/aes.c)
target_include_directories(app PRIVATE tiny-AES-c)
target_compile_definitions(app PRIVATE AES256=1)

target_sources(app PRIVATE tiny-bignum-c/bn.c)
target_include_directories(app PRIVATE tiny-bignum-c)