// Copyright (c) 2026 The Bitcoin Knots developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <crypto/pq/fips202.h>

#include <crypto/sha3.h>
#include <support/cleanse.h>

#include <cstring>

namespace {
constexpr unsigned int SHAKE256_RATE{136};

void XorByte(uint64_t (&st)[25], unsigned int pos, uint8_t b)
{
    st[pos / 8] ^= uint64_t{b} << (8 * (pos % 8));
}

uint8_t GetByte(const uint64_t (&st)[25], unsigned int pos)
{
    return uint8_t(st[pos / 8] >> (8 * (pos % 8)));
}
} // namespace

extern "C" {

void bitcoin_pq_shake256_inc_init(bitcoin_pq_shake256incctx* state)
{
    std::memset(state, 0, sizeof(*state));
}

void bitcoin_pq_shake256_inc_absorb(bitcoin_pq_shake256incctx* state, const uint8_t* input, size_t inlen)
{
    for (size_t i = 0; i < inlen; ++i) {
        XorByte(state->st, state->pos, input[i]);
        if (++state->pos == SHAKE256_RATE) {
            KeccakF(state->st);
            state->pos = 0;
        }
    }
}

void bitcoin_pq_shake256_inc_finalize(bitcoin_pq_shake256incctx* state)
{
    XorByte(state->st, state->pos, 0x1F);
    XorByte(state->st, SHAKE256_RATE - 1, 0x80);
    KeccakF(state->st);
    state->pos = 0;
    state->squeezing = 1;
}

void bitcoin_pq_shake256_inc_squeeze(uint8_t* output, size_t outlen, bitcoin_pq_shake256incctx* state)
{
    for (size_t i = 0; i < outlen; ++i) {
        if (state->pos == SHAKE256_RATE) {
            KeccakF(state->st);
            state->pos = 0;
        }
        output[i] = GetByte(state->st, state->pos++);
    }
}

void bitcoin_pq_shake256_inc_ctx_release(bitcoin_pq_shake256incctx* state)
{
    memory_cleanse(state, sizeof(*state));
}

} // extern "C"
