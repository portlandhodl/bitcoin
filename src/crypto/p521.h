// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_P521_H
#define BITCOIN_CRYPTO_P521_H

#include <cstddef>
#include <span>

/**
 * Verification of Schnorr signatures over the NIST curve P-521 (secp521r1).
 *
 * The scheme is BIP 340 carried over to P-521, see doc/p2mr-pqc.md:
 *  - public keys are the 66-byte big-endian X coordinate of a point with even Y;
 *  - signatures are the 66-byte X coordinate of R followed by the 66-byte s;
 *  - the challenge is SHA-512 based: e = int(H(bytes(r) || bytes(P) || m)), where
 *    H is the tagged hash SHA512(SHA512(tag) || SHA512(tag) || x) with the tag
 *    "P521Schnorr/challenge". The order of the curve is larger than 2^512, so e
 *    needs no reduction.
 *
 * Only verification is implemented. It handles public data only and is not
 * constant time.
 */
namespace p521 {

/** Size of a field element, coordinate or scalar: ceil(521 / 8). */
inline constexpr size_t ELEMENT_SIZE{66};
/** Size of an x-only public key. */
inline constexpr size_t PUBKEY_SIZE{ELEMENT_SIZE};
/** Size of a signature. */
inline constexpr size_t SIGNATURE_SIZE{2 * ELEMENT_SIZE};

/** Whether pubkey is the X coordinate of a point on the curve. */
bool IsValidPubKey(std::span<const unsigned char> pubkey);

/**
 * Verify a Schnorr signature.
 *
 * @return true if and only if sig is a valid signature of message under pubkey.
 *         Malformed input of any size is rejected, never an error.
 */
bool VerifySchnorr(std::span<const unsigned char> message,
                   std::span<const unsigned char> sig,
                   std::span<const unsigned char> pubkey);

} // namespace p521

#endif // BITCOIN_CRYPTO_P521_H
