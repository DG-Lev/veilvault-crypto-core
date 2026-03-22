cmake_minimum_required(VERSION 3.22.1)

# Single-purpose native module: Argon2id KDF only
project(veilargon2 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_POSITION_INDEPENDENT_CODE ON)

add_library(veilargon2 SHARED
        argon2_jni.cpp
)

# Vendored official Argon2 source (tag 20190702)
target_sources(veilargon2 PRIVATE
        argon2/argon2.c
        argon2/core.c
        argon2/encoding.c
        argon2/ref.c
        argon2/thread.c
        argon2/blake2/blake2b.c
)

target_include_directories(veilargon2 PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/argon2
        ${CMAKE_CURRENT_SOURCE_DIR}/argon2/blake2
)

find_library(log-lib log)

target_link_libraries(veilargon2
        ${log-lib}
)

target_compile_options(veilargon2 PRIVATE
        -Wall
        -Wextra
        -Wpedantic
)

# ---- Android 15+ 16KB page size compatibility (Play requirement for targetSdk 35+)
# Fixes: "LOAD segments not aligned at 16 KB boundaries"
target_link_options(veilargon2 PRIVATE
        -Wl,-z,max-page-size=16384
        -Wl,-z,common-page-size=16384
)
