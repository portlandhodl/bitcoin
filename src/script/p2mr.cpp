// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/p2mr.h>

#include <crypto/sha256.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <uint256.h>

#include <cassert>
#include <string_view>
#include <vector>

const std::array<unsigned char, 66> P2MR_TRIPWIRE_NUMS_KEY{
    0x00, 0x00, 0xbf, 0xe8, 0x6a, 0x12, 0xf1, 0x43, 0xdb, 0x52, 0x20,
    0xfa, 0x5b, 0xd8, 0x68, 0x35, 0x01, 0x4a, 0x0e, 0x76, 0xe7, 0xcf,
    0xa7, 0x55, 0xfe, 0xbe, 0x50, 0x60, 0x5e, 0xcd, 0x89, 0xc1, 0xb2,
    0x5c, 0xec, 0x53, 0xc7, 0x1b, 0x43, 0x6f, 0xe8, 0x69, 0xb5, 0xf2,
    0x3e, 0xf3, 0x80, 0xe0, 0xb8, 0x57, 0x91, 0xfd, 0xe7, 0x8f, 0xf1,
    0x90, 0xf7, 0x6f, 0x93, 0x41, 0xa0, 0x54, 0x14, 0x47, 0x4a, 0xd8,
};

CScript GetP2MRTripwireScript(std::span<const unsigned char> p521_pubkey)
{
    assert(p521_pubkey.size() == P2MR_ECC_KEY_SIZE);
    const CScript leaf_script{CScript{} << std::vector<unsigned char>{p521_pubkey.begin(), p521_pubkey.end()} << OP_CHECKSIG};
    const uint256 leaf_hash{ComputeTapleafHash(P2MR_LEAF_ECC, leaf_script)};
    const uint256 merkle_root{ComputeTapbranchHash(leaf_hash, leaf_hash)};
    return CScript{} << OP_2 << std::vector<unsigned char>{merkle_root.begin(), merkle_root.end()};
}

const COutPoint& GetP2MRTripwireMarker()
{
    static const COutPoint marker{[] {
        static constexpr std::string_view TAG{"P2MR/Tripwire/tripped"};
        uint256 hash;
        CSHA256().Write(reinterpret_cast<const unsigned char*>(TAG.data()), TAG.size()).Finalize(hash.begin());
        return COutPoint{Txid::FromUint256(hash), 0};
    }()};
    return marker;
}

bool MaySpendP2MREccLeaf(const CTransaction& tx)
{
    for (const CTxIn& txin : tx.vin) {
        std::span stack{txin.scriptWitness.stack};
        if (stack.size() >= 3 && !stack.back().empty() && stack.back()[0] == ANNEX_TAG) {
            stack = stack.first(stack.size() - 1);
        }
        if (stack.size() < 2) continue;
        const auto& control{stack.back()};
        if (control.size() % TAPROOT_CONTROL_NODE_SIZE != P2MR_CONTROL_BASE_SIZE) continue;
        if ((control[0] & TAPROOT_LEAF_MASK) == P2MR_LEAF_ECC) return true;
    }
    return false;
}
