

cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(benchmarks)

target_sources(app PRIVATE src/bench_main.c src/bench_turnoff.c)

set(APP ${CMAKE_CURRENT_SOURCE_DIR}/../..)

target_sources(app PRIVATE ${APP}/src/eid.c)
target_include_directories(app PRIVATE ${APP}/include) 

target_sources(app PRIVATE ${APP}/micro-ecc/uECC.c)
target_include_directories(app PRIVATE ${APP}/micro-ecc)

target_sources(app PRIVATE ${APP}/tiny-AES-c/aes.c)
target_include_directories(app PRIVATE ${APP}/tiny-AES-c)
target_compile_definitions(app PRIVATE AES256=1)

target_sources(app PRIVATE ${APP}/tiny-bignum-c/bn.c)
target_include_directories(app PRIVATE ${APP}/tiny-bignum-c)

target_sources(app PRIVATE ${APP}/crypto-algorithms/sha256.c)
target_include_directories(app PRIVATE ${APP}/crypto-algorithms)

target_sources(app PRIVATE ${APP}/monocypher/monocypher.c ${APP}/monocypher/monocypher-ed25519.c)
target_include_directories(app PRIVATE ${APP}/monocypher)