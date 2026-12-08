// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_SHRINCS_H
#define BITCOIN_CRYPTO_SHRINCS_H

#include <cstddef>
#include <span>

/**
 * Verification of SHRINCS signatures.
 *
 * SHRINCS is a hash-based signature scheme with a compact stateful signing
 * path (FXMSS over WOTS+C) and a stateless fallback (an SLH-DSA variant),
 * both committed to by one 48-byte public key. This implements the draft at
 * https://github.com/SHRINCS/shrincs-bip, commit f6ec72bce4835a4b881a759c464c34c1aeb6d7a8.
 *
 * Only verification is implemented: nothing here handles secret data.
 */
namespace shrincs {

/** Size of a public key: pk_seed || sl_root || sf_root. */
inline constexpr size_t PUBKEY_SIZE{48};
/** Smallest and largest stateful signature. */
inline constexpr size_t STATEFUL_SIGNATURE_SIZE_MIN{548};
inline constexpr size_t STATEFUL_SIGNATURE_SIZE_MAX{4619};
/** Size of every stateless signature. */
inline constexpr size_t STATELESS_SIGNATURE_SIZE{5777};
/** Largest signature of either kind. */
inline constexpr size_t SIGNATURE_SIZE_MAX{STATELESS_SIGNATURE_SIZE};
/** Largest context string. */
inline constexpr size_t CONTEXT_SIZE_MAX{255};

/**
 * Verify a SHRINCS signature (shrincs_verify in the specification).
 *
 * @param[in] message  The signed message.
 * @param[in] sig      The signature, stateful or stateless.
 * @param[in] ctx      The context string, at most CONTEXT_SIZE_MAX bytes.
 * @param[in] pubkey   The public key.
 * @return true if and only if the signature is valid. Malformed input of any
 *         size is rejected, never an error.
 */
bool Verify(std::span<const unsigned char> message,
            std::span<const unsigned char> sig,
            std::span<const unsigned char> ctx,
            std::span<const unsigned char> pubkey);

} // namespace shrincs

#endif // BITCOIN_CRYPTO_SHRINCS_H
