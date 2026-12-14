// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow.h>

#include <limits>

#include <arith_uint256.h>
#include <chain.h>
#include <primitives/block.h>
#include <uint256.h>
#include <util/check.h>

/** One-off target shift applied to the first block under a new PoW algorithm.
 *
 * Shared by GetNextWorkRequired and PermittedDifficultyTransition so the value
 * that gets produced and the value that gets accepted cannot drift apart.
 */
static unsigned int ApplyBlake2bTargetShift(unsigned int nBits, const Consensus::Params& params)
{
    arith_uint256 bnNew;
    bnNew.SetCompact(nBits);
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    const unsigned int shift{params.Blake2bTargetShift};
    if (bnNew > (bnPowLimit >> shift)) {
        bnNew = bnPowLimit;
    } else {
        bnNew <<= shift;
    }
    return bnNew.GetCompact();
}


/**
 * Calculate an ASERT aserti3-2d target from a fixed anchor.
 *
 * The caller is responsible for selecting the consensus anchor and deriving
 * time_diff and height_diff from the candidate chain. This helper deliberately
 * does not activate ASERT for any network by itself.
 */
arith_uint256 CalculateASERTTarget(const arith_uint256& refTarget,
                                   const int64_t nPowTargetSpacing,
                                   const int64_t nTimeDiff,
                                   const int64_t nHeightDiff,
                                   const arith_uint256& powLimit,
                                   const int64_t nHalfLife)
{
    assert(refTarget > 0 && refTarget <= powLimit);
    assert(nPowTargetSpacing > 0);
    assert(nHalfLife > 0);
    assert(nHeightDiff >= 0);
    assert(nHeightDiff < std::numeric_limits<int64_t>::max());
    assert((powLimit >> 224) == 0);

    // Keep all signed arithmetic inside the range specified by aserti3-2d.
    assert(nHeightDiff + 1 <= std::numeric_limits<int64_t>::max() / nPowTargetSpacing);
    const int64_t scheduledTime = nPowTargetSpacing * (nHeightDiff + 1);
    assert(nTimeDiff >= std::numeric_limits<int64_t>::min() + scheduledTime);
    const int64_t adjustedTime = nTimeDiff - scheduledTime;
    assert(adjustedTime > -(int64_t{1} << 47) && adjustedTime < (int64_t{1} << 47));

    const int64_t exponent = (adjustedTime * 65536) / nHalfLife;

    // ASERT requires arithmetic right shift for negative exponents.
    static_assert(int64_t(-1) >> 1 == int64_t(-1),
                  "ASERT requires arithmetic right shift");

    int64_t shifts = exponent >> 16;
    const uint16_t frac = uint16_t(exponent);

    const uint32_t factor = 65536 + ((195766423245049ull * frac
        + 971821376ull * frac * frac
        + 5127ull * frac * frac * frac
        + (1ull << 47)) >> 48);

    // refTarget is below 2^224, so this multiplication fits in 256 bits.
    arith_uint256 nextTarget = refTarget * factor;
    shifts -= 16;

    if (shifts <= 0) {
        if (shifts <= -256) {
            nextTarget = 0;
        } else {
            nextTarget >>= -shifts;
        }
    } else {
        if (shifts >= 256) {
            nextTarget = powLimit;
        } else {
            const arith_uint256 shifted = nextTarget << shifts;
            nextTarget = ((shifted >> shifts) != nextTarget) ? powLimit : shifted;
        }
    }

    if (nextTarget == 0) return arith_uint256{1};
    if (nextTarget > powLimit) return powLimit;
    return nextTarget;
}

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    unsigned int nBits;

    // Only change once per difficulty adjustment interval
    if ((pindexLast->nHeight+1) % params.DifficultyAdjustmentInterval() != 0)
    {
        if (params.fPowAllowMinDifficultyBlocks)
        {
            // Special difficulty rule for testnet:
            // If the new block's timestamp is more than 2* 10 minutes
            // then allow mining of a min-difficulty block.
            if (pblock->GetBlockTime() > pindexLast->GetBlockTime() + params.nPowTargetSpacing*2)
                return nProofOfWorkLimit;
            else
            {
                // Look back to the last non-special-min-difficulty-rules-block
                const CBlockIndex* pindex = pindexLast;
                while (pindex->pprev && pindex->nHeight % params.DifficultyAdjustmentInterval() != 0 && pindex->nBits == nProofOfWorkLimit)
                    pindex = pindex->pprev;
                nBits = pindex->nBits;
            }
        } else {
            nBits = pindexLast->nBits;
        }
    } else {
        // Go back by what we want to be 14 days worth of blocks
        int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
        assert(nHeightFirst >= 0);
        const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
        assert(pindexFirst);

        nBits = CalculateNextWorkRequired(pindexLast, pindexFirst->GetBlockTime(), params);
    }

    if (pindexLast->nHeight + 1 == params.DeploymentHeight(Consensus::DEPLOYMENT_BLAKE2B)) {
        // Adjust the target for the first block mined under a new PoW algorithm.
        nBits = ApplyBlake2bTargetShift(nBits, params);
    }

    return nBits;
}

unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params& params)
{
    if (params.fPowNoRetargeting)
        return pindexLast->nBits;

    // Limit adjustment step
    int64_t nActualTimespan = pindexLast->GetBlockTime() - nFirstBlockTime;
    if (nActualTimespan < params.nPowTargetTimespan/4)
        nActualTimespan = params.nPowTargetTimespan/4;
    if (nActualTimespan > params.nPowTargetTimespan*4)
        nActualTimespan = params.nPowTargetTimespan*4;

    // Retarget
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    arith_uint256 bnNew;

    // Special difficulty rule for Testnet4
    if (params.enforce_BIP94) {
        // Here we use the first block of the difficulty period. This way
        // the real difficulty is always preserved in the first block as
        // it is not allowed to use the min-difficulty exception.
        int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
        const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
        bnNew.SetCompact(pindexFirst->nBits);
    } else {
        bnNew.SetCompact(pindexLast->nBits);
    }

    bnNew *= nActualTimespan;
    bnNew /= params.nPowTargetTimespan;

    if (bnNew > bnPowLimit)
        bnNew = bnPowLimit;

    return bnNew.GetCompact();
}

// Check that on difficulty adjustments, the new difficulty does not increase
// or decrease beyond the permitted limits.
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits)
{
    if (params.fPowAllowMinDifficultyBlocks) return true;

    // Across a PoW-algorithm change, GetNextWorkRequired shifts the target once
    // before returning it. Rebase the comparison onto the shifted target so the
    // usual limits below apply to the change on top of it, rather than
    // rejecting the shift itself.
    if (height == params.DeploymentHeight(Consensus::DEPLOYMENT_BLAKE2B)) {
        old_nbits = ApplyBlake2bTargetShift(old_nbits, params);
    }

    if (height % params.DifficultyAdjustmentInterval() == 0) {
        int64_t smallest_timespan = params.nPowTargetTimespan/4;
        int64_t largest_timespan = params.nPowTargetTimespan*4;

        const arith_uint256 pow_limit = UintToArith256(params.powLimit);
        arith_uint256 observed_new_target;
        observed_new_target.SetCompact(new_nbits);

        // Calculate the largest difficulty value possible:
        arith_uint256 largest_difficulty_target;
        largest_difficulty_target.SetCompact(old_nbits);
        largest_difficulty_target *= largest_timespan;
        largest_difficulty_target /= params.nPowTargetTimespan;

        if (largest_difficulty_target > pow_limit) {
            largest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 maximum_new_target;
        maximum_new_target.SetCompact(largest_difficulty_target.GetCompact());
        if (maximum_new_target < observed_new_target) return false;

        // Calculate the smallest difficulty value possible:
        arith_uint256 smallest_difficulty_target;
        smallest_difficulty_target.SetCompact(old_nbits);
        smallest_difficulty_target *= smallest_timespan;
        smallest_difficulty_target /= params.nPowTargetTimespan;

        if (smallest_difficulty_target > pow_limit) {
            smallest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 minimum_new_target;
        minimum_new_target.SetCompact(smallest_difficulty_target.GetCompact());
        if (minimum_new_target > observed_new_target) return false;
    } else if (old_nbits != new_nbits) {
        return false;
    }
    return true;
}

// Bypasses the actual proof of work check during fuzz testing with a simplified validation checking whether
// the most significant bit of the last byte of the hash is set.
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    if constexpr (G_FUZZING) return (hash.data()[31] & 0x80) == 0;
    return CheckProofOfWorkImpl(hash, nBits, params);
}

std::optional<arith_uint256> DeriveTarget(unsigned int nBits, const uint256 pow_limit)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(pow_limit))
        return {};

    return bnTarget;
}

bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    auto bnTarget{DeriveTarget(nBits, params.powLimit)};
    if (!bnTarget) return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}
