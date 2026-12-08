// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_P2MR_H
#define BITCOIN_SCRIPT_P2MR_H

#include <script/script.h>

#include <array>
#include <span>

class COutPoint;
class CTransaction;

/**
 * The P2MR Tripwire.
 *
 * The ECC leaf version of P2MR relies on the discrete logarithm problem of the
 * curve P-521. The Tripwire is an output that only someone who can solve that
 * problem can spend. Once a block spends it, every later block is invalid if
 * it spends through the ECC leaf version: see doc/p2mr-pqc.md.
 *
 * It is not a security mechanism, as it takes a cooperative party to trip it.
 * It makes the consensus rules state that the ECC leaf version is expected to
 * be disabled once P-521 is broken, so that every output is expected to have a
 * leaf of the PQC leaf version as well.
 */

/**
 * The x-only P-521 public key of the Tripwire, a point whose discrete logarithm
 * nobody knows: the first of the numbers SHA512("P2MR/Tripwire/P-521" || i),
 * for the byte i = 0, 1, ..., that is the X coordinate of a point on the curve.
 */
extern const std::array<unsigned char, 66> P2MR_TRIPWIRE_NUMS_KEY;

/**
 * The scriptPubKey of the Tripwire for an x-only P-521 public key: the P2MR
 * output with two leaves, both of the ECC leaf version with the script
 * "<key> OP_CHECKSIG". There are two leaves because anyone can spend a P2MR
 * output with a single leaf.
 */
CScript GetP2MRTripwireScript(std::span<const unsigned char> p521_pubkey);

/**
 * The outpoint of the coin that records that the Tripwire was tripped. No
 * transaction creates or spends it: the block that spends a Tripwire output
 * adds it to the UTXO set, with the height of that block and a script that
 * cannot be satisfied.
 */
const COutPoint& GetP2MRTripwireMarker();

/**
 * Whether a transaction may spend through the ECC leaf version of P2MR, going
 * by its witnesses alone: there may be false positives, there are no false
 * negatives.
 */
bool MaySpendP2MREccLeaf(const CTransaction& tx);

#endif // BITCOIN_SCRIPT_P2MR_H
