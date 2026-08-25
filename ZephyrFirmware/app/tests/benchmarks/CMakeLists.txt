

cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(benchmarks)

target_sources(app PRIVATE src/bench_final.c)

set(APP ${CMAKE_CURRENT_SOURCE_DIR}/../..)

target_sources(app PRIVATE ${APP}/src/eid.c)
target_include_directories(app PRIVATE ${APP}/include) 
target_include_directories(app PRIVATE ${APP})

target_sources(app PRIVATE ${APP}/micro-ecc/uECC.c)
target_include_directories(app PRIVATE ${APP}/micro-ecc)

target_sources(app PRIVATE ${APP}/tiny-bignum-c/bn.c)
target_include_directories(app PRIVATE ${APP}/tiny-bignum-c)

target_sources(app PRIVATE ${APP}/monocypher/monocypher.c ${APP}/monocypher/monocypher-ed25519.c)
target_include_directories(app PRIVATE ${APP}/monocypher)