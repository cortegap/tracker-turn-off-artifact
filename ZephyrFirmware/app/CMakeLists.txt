# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(google_fmdn)

# pick the firmware variant: 
# -DVARIANT=baseline (default) | extra_byte | mac_rotation | baseline_bw | extra_byte_bw | mac_rotation_bw
set(VARIANT "baseline" CACHE STRING "firmware variant to build")

if(VARIANT STREQUAL "baseline" OR VARIANT STREQUAL "baseline_bw")
    set(anos_src src/dult_bt_anos.c)
else()
    set(anos_src src/dult_bt_anos_off.c)
endif()

target_sources(app PRIVATE src/main_${VARIANT}.c src/eid.c ${anos_src})

target_sources(app PRIVATE micro-ecc/uECC.c)  
target_include_directories(app PRIVATE micro-ecc)

target_sources(app PRIVATE tiny-AES-c/aes.c)
target_include_directories(app PRIVATE tiny-AES-c)
target_compile_definitions(app PRIVATE AES256=1)

target_sources(app PRIVATE tiny-bignum-c/bn.c)
target_include_directories(app PRIVATE tiny-bignum-c)

target_sources(app PRIVATE crypto-algorithms/sha256.c)
target_include_directories(app PRIVATE crypto-algorithms)

target_sources(app PRIVATE monocypher/monocypher.c monocypher/monocypher-ed25519.c)
target_include_directories(app PRIVATE monocypher)