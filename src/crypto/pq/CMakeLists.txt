# Copyright (c) 2026 The Bitcoin Knots developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# Post-quantum signature code for the OP_CHECKSIGPQVERIFY regtest prototype.
# falcon512/ and slhdsa/ are unmodified vendored copies (see README.md).
# Only verification is used by consensus code; signing is built separately
# for tests, bench and the regtest helper.

enable_language(C)

set(BITCOIN_PQ_PREFIX_HEADER ${CMAKE_CURRENT_SOURCE_DIR}/prefix.h)
if(MSVC)
  set(BITCOIN_PQ_FORCE_INCLUDE /FI${BITCOIN_PQ_PREFIX_HEADER})
else()
  set(BITCOIN_PQ_FORCE_INCLUDE -include ${BITCOIN_PQ_PREFIX_HEADER})
endif()

function(bitcoin_pq_vendored_c target)
  get_target_property(sources ${target} SOURCES)
  foreach(source IN LISTS sources)
    if(source MATCHES "\\.c$")
      set_property(SOURCE ${source} TARGET_DIRECTORY ${target} APPEND PROPERTY COMPILE_OPTIONS ${BITCOIN_PQ_FORCE_INCLUDE})
    endif()
  endforeach()
  target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  set_target_properties(${target} PROPERTIES
    C_STANDARD 99
    C_STANDARD_REQUIRED ON
    POSITION_INDEPENDENT_CODE ON
  )
endfunction()

# C++ glue (Bitcoin's KeccakF and memory_cleanse), kept apart so the C
# sources below do not pick up the C++ warning flags.
add_library(bitcoin_pq_shake STATIC EXCLUDE_FROM_ALL
  shake256.cpp
)
target_link_libraries(bitcoin_pq_shake
  PRIVATE
    core_interface
    bitcoin_crypto
)

add_library(bitcoin_pq_verify STATIC EXCLUDE_FROM_ALL
  falcon512_verify.c
  falcon512/codec.c
  falcon512/common.c
  falcon512/vrfy.c
  slhdsa_verify.c
  slhdsa/sha2_256.c
  slhdsa/sha2_512.c
  slhdsa/slh_dsa.c
  slhdsa/slh_sha2.c
)
bitcoin_pq_vendored_c(bitcoin_pq_verify)
target_link_libraries(bitcoin_pq_verify
  PUBLIC
    bitcoin_pq_shake
)

# Not consensus code. Linked into test_bitcoin, bench_bitcoin and
# bitcoin-pqsign only.
add_library(bitcoin_pq_sign STATIC EXCLUDE_FROM_ALL
  falcon512_sign.c
  falcon512/fft.c
  falcon512/fpr.c
  falcon512/keygen.c
  falcon512/pqclean.c
  falcon512/rng.c
  falcon512/sign.c
  slhdsa_sign.c
)
bitcoin_pq_vendored_c(bitcoin_pq_sign)
target_link_libraries(bitcoin_pq_sign
  PUBLIC
    bitcoin_pq_verify
)
