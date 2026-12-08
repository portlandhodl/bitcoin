// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/p521.h>

#include <crypto/sha512.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <optional>
#include <string_view>


namespace p521 {
namespace {

using Bytes = std::span<const unsigned char>;
using Element = std::array<unsigned char, ELEMENT_SIZE>;

#ifdef __SIZEOF_INT128__
__extension__ typedef unsigned __int128 uint128_t;
#else
/**
 * The few operations the field arithmetic needs from a 128-bit unsigned
 * integer, for compilers that have none (32-bit targets and MSVC).
 */
class uint128_t
{
    uint64_t m_lo{0};
    uint64_t m_hi{0};

    constexpr uint128_t(uint64_t lo, uint64_t hi) : m_lo{lo}, m_hi{hi} {}

public:
    constexpr uint128_t() = default;
    constexpr explicit uint128_t(uint64_t lo) : m_lo{lo} {}

    constexpr explicit operator uint64_t() const { return m_lo; }

    /** The full product of two 64-bit integers. The high half of a must be zero. */
    friend constexpr uint128_t operator*(const uint128_t& a, uint64_t b)
    {
        const uint64_t a0{a.m_lo & 0xffffffff}, a1{a.m_lo >> 32};
        const uint64_t b0{b & 0xffffffff}, b1{b >> 32};
        const uint64_t p00{a0 * b0}, p01{a0 * b1}, p10{a1 * b0}, p11{a1 * b1};
        // Below 3 * 2^32, so it does not overflow.
        const uint64_t mid{(p00 >> 32) + (p01 & 0xffffffff) + (p10 & 0xffffffff)};
        return {(mid << 32) | (p00 & 0xffffffff), p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32)};
    }

    friend constexpr uint128_t operator+(const uint128_t& a, const uint128_t& b)
    {
        const uint64_t lo{a.m_lo + b.m_lo};
        return {lo, a.m_hi + b.m_hi + (lo < a.m_lo ? 1 : 0)};
    }

    constexpr uint128_t& operator+=(const uint128_t& b) { return *this = *this + b; }

    /** Shift right by 0 < n < 64 bits. */
    friend constexpr uint128_t operator>>(const uint128_t& a, unsigned n)
    {
        return {(a.m_lo >> n) | (a.m_hi << (64 - n)), a.m_hi >> n};
    }
};
#endif

constexpr unsigned BITS{521};
constexpr unsigned LIMBS{9};
constexpr unsigned LIMB_BITS{58};
constexpr uint64_t LIMB_MASK{(uint64_t{1} << LIMB_BITS) - 1};
//! The top limb holds 521 - 8 * 58 = 57 bits.
constexpr unsigned TOP_BITS{BITS - (LIMBS - 1) * LIMB_BITS};
constexpr uint64_t TOP_MASK{(uint64_t{1} << TOP_BITS) - 1};

constexpr Element ParseHex(std::string_view hex)
{
    Element out{};
    // Hexadecimal strings in this file have exactly 2 * ELEMENT_SIZE digits.
    if (hex.size() != 2 * ELEMENT_SIZE) throw "bad constant";
    auto digit = [](char c) -> unsigned char {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        throw "bad constant";
    };
    for (size_t i = 0; i < ELEMENT_SIZE; ++i) {
        out[i] = (digit(hex[2 * i]) << 4) | digit(hex[2 * i + 1]);
    }
    return out;
}

// Curve parameters of secp521r1, from SEC 2 section 2.6.1. The curve is
// y^2 = x^3 - 3x + b over the field of p = 2^521 - 1 elements, with a group
// of prime order n and cofactor 1.
constexpr Element CURVE_B{ParseHex(
    "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef1"
    "09e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b50"
    "3f00")};
constexpr Element CURVE_GX{ParseHex(
    "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d"
    "3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5"
    "bd66")};
constexpr Element CURVE_GY{ParseHex(
    "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e"
    "662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd1"
    "6650")};
constexpr Element CURVE_N{ParseHex(
    "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "fffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138"
    "6409")};

/** Bit i (least significant first) of a big-endian number. */
bool GetBit(Bytes be, unsigned i)
{
    const size_t byte{i / 8};
    if (byte >= be.size()) return false;
    return (be[be.size() - 1 - byte] >> (i % 8)) & 1;
}

/**
 * An element of the field of 2^521 - 1 elements, as nine 58-bit limbs, least
 * significant first.
 *
 * Limbs are allowed to exceed their width: every function accepts limbs below
 * 2^59 and returns limbs below 2^59. A value has many representations, so
 * comparisons and serialization go through Normalize().
 */
struct Fe {
    uint64_t v[LIMBS];
};

constexpr Fe FE_ZERO{};
constexpr Fe FE_ONE{{1}};

/** Propagate carries once. The output limbs are below 2^58 + 2^8. */
void Carry(Fe& a)
{
    uint64_t carry{0};
    for (unsigned i = 0; i < LIMBS - 1; ++i) {
        a.v[i] += carry;
        carry = a.v[i] >> LIMB_BITS;
        a.v[i] &= LIMB_MASK;
    }
    a.v[LIMBS - 1] += carry;
    // 2^521 = 1 (mod p)
    carry = a.v[LIMBS - 1] >> TOP_BITS;
    a.v[LIMBS - 1] &= TOP_MASK;
    a.v[0] += carry;
}

/** Bring a to its unique representation, with a value below p. */
void Normalize(Fe& a)
{
    // The first pass leaves a value below 2^521 + 2^8, the second one below
    // 2^521 with every limb within its width.
    Carry(a);
    Carry(a);
    bool is_p{a.v[LIMBS - 1] == TOP_MASK};
    for (unsigned i = 0; i < LIMBS - 1; ++i) is_p &= a.v[i] == LIMB_MASK;
    if (is_p) a = FE_ZERO;
}

Fe Add(const Fe& a, const Fe& b)
{
    Fe r;
    for (unsigned i = 0; i < LIMBS; ++i) r.v[i] = a.v[i] + b.v[i];
    Carry(r);
    return r;
}

Fe Sub(const Fe& a, const Fe& b)
{
    // Add 4p, limb by limb, so that no limb underflows: b's limbs are below 2^59.
    Fe r;
    for (unsigned i = 0; i < LIMBS - 1; ++i) r.v[i] = a.v[i] + 4 * LIMB_MASK - b.v[i];
    r.v[LIMBS - 1] = a.v[LIMBS - 1] + 4 * TOP_MASK - b.v[LIMBS - 1];
    Carry(r);
    return r;
}

/** Carry nine columns of a product, each below 2^125, into an element. */
Fe Reduce(uint128_t c0, uint128_t c1, uint128_t c2, uint128_t c3, uint128_t c4, uint128_t c5, uint128_t c6, uint128_t c7, uint128_t c8)
{
    Fe r;
    c1 += c0 >> LIMB_BITS;
    r.v[0] = static_cast<uint64_t>(c0) & LIMB_MASK;
    c2 += c1 >> LIMB_BITS;
    r.v[1] = static_cast<uint64_t>(c1) & LIMB_MASK;
    c3 += c2 >> LIMB_BITS;
    r.v[2] = static_cast<uint64_t>(c2) & LIMB_MASK;
    c4 += c3 >> LIMB_BITS;
    r.v[3] = static_cast<uint64_t>(c3) & LIMB_MASK;
    c5 += c4 >> LIMB_BITS;
    r.v[4] = static_cast<uint64_t>(c4) & LIMB_MASK;
    c6 += c5 >> LIMB_BITS;
    r.v[5] = static_cast<uint64_t>(c5) & LIMB_MASK;
    c7 += c6 >> LIMB_BITS;
    r.v[6] = static_cast<uint64_t>(c6) & LIMB_MASK;
    c8 += c7 >> LIMB_BITS;
    r.v[7] = static_cast<uint64_t>(c7) & LIMB_MASK;
    r.v[8] = static_cast<uint64_t>(c8) & LIMB_MASK;
    // The carry out of the top limb is below 2^68. It wraps around with a factor 2.
    const uint128_t top{c8 >> LIMB_BITS};
    const uint128_t carry{top + top + uint128_t{r.v[0]}};
    r.v[0] = static_cast<uint64_t>(carry) & LIMB_MASK;
    r.v[1] += static_cast<uint64_t>(carry >> LIMB_BITS);
    return r;
}

Fe Mul(const Fe& a, const Fe& b)
{
    // Column k of the product is the sum of a[i] * b[j] over i + j = k, plus twice that
    // over i + j = k + 9, as 2^(58 * 9) = 2^522 = 2 (mod p). With limbs below 2^60 a
    // column is below 17 * 2^120. Each column is written out, so that the compiler
    // keeps it in registers and the processor runs the multiplications in parallel.
    const uint64_t* x{a.v};
    const uint64_t* y{b.v};
    uint64_t y2[LIMBS];
    for (unsigned i = 0; i < LIMBS; ++i) y2[i] = 2 * y[i];
    const uint128_t c0{uint128_t{x[0]} * y[0] + uint128_t{x[1]} * y2[8] + uint128_t{x[2]} * y2[7] + uint128_t{x[3]} * y2[6] + uint128_t{x[4]} * y2[5] + uint128_t{x[5]} * y2[4] + uint128_t{x[6]} * y2[3] + uint128_t{x[7]} * y2[2] + uint128_t{x[8]} * y2[1]};
    const uint128_t c1{uint128_t{x[0]} * y[1] + uint128_t{x[1]} * y[0] + uint128_t{x[2]} * y2[8] + uint128_t{x[3]} * y2[7] + uint128_t{x[4]} * y2[6] + uint128_t{x[5]} * y2[5] + uint128_t{x[6]} * y2[4] + uint128_t{x[7]} * y2[3] + uint128_t{x[8]} * y2[2]};
    const uint128_t c2{uint128_t{x[0]} * y[2] + uint128_t{x[1]} * y[1] + uint128_t{x[2]} * y[0] + uint128_t{x[3]} * y2[8] + uint128_t{x[4]} * y2[7] + uint128_t{x[5]} * y2[6] + uint128_t{x[6]} * y2[5] + uint128_t{x[7]} * y2[4] + uint128_t{x[8]} * y2[3]};
    const uint128_t c3{uint128_t{x[0]} * y[3] + uint128_t{x[1]} * y[2] + uint128_t{x[2]} * y[1] + uint128_t{x[3]} * y[0] + uint128_t{x[4]} * y2[8] + uint128_t{x[5]} * y2[7] + uint128_t{x[6]} * y2[6] + uint128_t{x[7]} * y2[5] + uint128_t{x[8]} * y2[4]};
    const uint128_t c4{uint128_t{x[0]} * y[4] + uint128_t{x[1]} * y[3] + uint128_t{x[2]} * y[2] + uint128_t{x[3]} * y[1] + uint128_t{x[4]} * y[0] + uint128_t{x[5]} * y2[8] + uint128_t{x[6]} * y2[7] + uint128_t{x[7]} * y2[6] + uint128_t{x[8]} * y2[5]};
    const uint128_t c5{uint128_t{x[0]} * y[5] + uint128_t{x[1]} * y[4] + uint128_t{x[2]} * y[3] + uint128_t{x[3]} * y[2] + uint128_t{x[4]} * y[1] + uint128_t{x[5]} * y[0] + uint128_t{x[6]} * y2[8] + uint128_t{x[7]} * y2[7] + uint128_t{x[8]} * y2[6]};
    const uint128_t c6{uint128_t{x[0]} * y[6] + uint128_t{x[1]} * y[5] + uint128_t{x[2]} * y[4] + uint128_t{x[3]} * y[3] + uint128_t{x[4]} * y[2] + uint128_t{x[5]} * y[1] + uint128_t{x[6]} * y[0] + uint128_t{x[7]} * y2[8] + uint128_t{x[8]} * y2[7]};
    const uint128_t c7{uint128_t{x[0]} * y[7] + uint128_t{x[1]} * y[6] + uint128_t{x[2]} * y[5] + uint128_t{x[3]} * y[4] + uint128_t{x[4]} * y[3] + uint128_t{x[5]} * y[2] + uint128_t{x[6]} * y[1] + uint128_t{x[7]} * y[0] + uint128_t{x[8]} * y2[8]};
    const uint128_t c8{uint128_t{x[0]} * y[8] + uint128_t{x[1]} * y[7] + uint128_t{x[2]} * y[6] + uint128_t{x[3]} * y[5] + uint128_t{x[4]} * y[4] + uint128_t{x[5]} * y[3] + uint128_t{x[6]} * y[2] + uint128_t{x[7]} * y[1] + uint128_t{x[8]} * y[0]};
    return Reduce(c0, c1, c2, c3, c4, c5, c6, c7, c8);
}

Fe Sqr(const Fe& a)
{
    // As Mul, with each product of two different limbs computed once and doubled.
    const uint64_t* x{a.v};
    uint64_t x2[LIMBS], x4[LIMBS];
    for (unsigned i = 0; i < LIMBS; ++i) {
        x2[i] = 2 * x[i];
        x4[i] = 4 * x[i];
    }
    const uint128_t c0{uint128_t{x[0]} * x[0] + uint128_t{x[1]} * x4[8] + uint128_t{x[2]} * x4[7] + uint128_t{x[3]} * x4[6] + uint128_t{x[4]} * x4[5]};
    const uint128_t c1{uint128_t{x[0]} * x2[1] + uint128_t{x[2]} * x4[8] + uint128_t{x[3]} * x4[7] + uint128_t{x[4]} * x4[6] + uint128_t{x[5]} * x2[5]};
    const uint128_t c2{uint128_t{x[0]} * x2[2] + uint128_t{x[1]} * x[1] + uint128_t{x[3]} * x4[8] + uint128_t{x[4]} * x4[7] + uint128_t{x[5]} * x4[6]};
    const uint128_t c3{uint128_t{x[0]} * x2[3] + uint128_t{x[1]} * x2[2] + uint128_t{x[4]} * x4[8] + uint128_t{x[5]} * x4[7] + uint128_t{x[6]} * x2[6]};
    const uint128_t c4{uint128_t{x[0]} * x2[4] + uint128_t{x[1]} * x2[3] + uint128_t{x[2]} * x[2] + uint128_t{x[5]} * x4[8] + uint128_t{x[6]} * x4[7]};
    const uint128_t c5{uint128_t{x[0]} * x2[5] + uint128_t{x[1]} * x2[4] + uint128_t{x[2]} * x2[3] + uint128_t{x[6]} * x4[8] + uint128_t{x[7]} * x2[7]};
    const uint128_t c6{uint128_t{x[0]} * x2[6] + uint128_t{x[1]} * x2[5] + uint128_t{x[2]} * x2[4] + uint128_t{x[3]} * x[3] + uint128_t{x[7]} * x4[8]};
    const uint128_t c7{uint128_t{x[0]} * x2[7] + uint128_t{x[1]} * x2[6] + uint128_t{x[2]} * x2[5] + uint128_t{x[3]} * x2[4] + uint128_t{x[8]} * x2[8]};
    const uint128_t c8{uint128_t{x[0]} * x2[8] + uint128_t{x[1]} * x2[7] + uint128_t{x[2]} * x2[6] + uint128_t{x[3]} * x2[5] + uint128_t{x[4]} * x[4]};
    return Reduce(c0, c1, c2, c3, c4, c5, c6, c7, c8);
}

/** a * 2^k for a small k. */
Fe MulPow2(Fe a, unsigned k)
{
    while (k--) a = Add(a, a);
    return a;
}

bool IsZero(Fe a)
{
    Normalize(a);
    uint64_t acc{0};
    for (const uint64_t limb : a.v) acc |= limb;
    return acc == 0;
}

bool IsOdd(Fe a)
{
    Normalize(a);
    return a.v[0] & 1;
}

Fe Negate(const Fe& a) { return Sub(FE_ZERO, a); }

/** a^(2^n) */
Fe SqrN(Fe a, unsigned n)
{
    while (n--) a = Sqr(a);
    return a;
}

/** a^(2^519 - 1) */
Fe Pow2_519m1(const Fe& a)
{
    // x_k denotes a^(2^k - 1); x_(j+k) = (x_j)^(2^k) * x_k.
    const Fe x1{a};
    const Fe x2{Mul(SqrN(x1, 1), x1)};
    const Fe x3{Mul(SqrN(x2, 1), x1)};
    const Fe x4{Mul(SqrN(x2, 2), x2)};
    const Fe x7{Mul(SqrN(x4, 3), x3)};
    const Fe x8{Mul(SqrN(x4, 4), x4)};
    const Fe x16{Mul(SqrN(x8, 8), x8)};
    const Fe x32{Mul(SqrN(x16, 16), x16)};
    const Fe x64{Mul(SqrN(x32, 32), x32)};
    const Fe x128{Mul(SqrN(x64, 64), x64)};
    const Fe x256{Mul(SqrN(x128, 128), x128)};
    const Fe x512{Mul(SqrN(x256, 256), x256)};
    return Mul(SqrN(x512, 7), x7);
}

/** The inverse of a, or zero if a is zero: a^(p - 2) with p - 2 = 4 * (2^519 - 1) + 1. */
Fe Inverse(const Fe& a)
{
    return Mul(SqrN(Pow2_519m1(a), 2), a);
}

/** A square root of a, if one exists: a^((p + 1) / 4) = a^(2^519), as p = 3 (mod 4). */
std::optional<Fe> Sqrt(const Fe& a)
{
    const Fe root{SqrN(a, 519)};
    if (!IsZero(Sub(Sqr(root), a))) return std::nullopt;
    return root;
}

/** Parse a 66-byte big-endian field element. Fails if the value is not below p. */
std::optional<Fe> FeFromBytes(Bytes be)
{
    assert(be.size() == ELEMENT_SIZE);
    if (be[0] > 1) return std::nullopt;
    Fe r{};
    bool all_ones{true};
    for (unsigned i = 0; i < BITS; ++i) {
        const bool bit{GetBit(be, i)};
        all_ones &= bit;
        r.v[i / LIMB_BITS] |= uint64_t{bit} << (i % LIMB_BITS);
    }
    if (all_ones) return std::nullopt;
    return r;
}

Fe FeFromConstant(const Element& be)
{
    const auto fe{FeFromBytes(be)};
    assert(fe);
    return *fe;
}

Element FeToBytes(Fe a)
{
    Normalize(a);
    Element out{};
    for (unsigned i = 0; i < BITS; ++i) {
        if ((a.v[i / LIMB_BITS] >> (i % LIMB_BITS)) & 1) {
            out[ELEMENT_SIZE - 1 - i / 8] |= 1 << (i % 8);
        }
    }
    return out;
}

/** A point other than the point at infinity, in affine coordinates. */
struct Affine {
    Fe x;
    Fe y;
};

/** A point in Jacobian coordinates: (X / Z^2, Y / Z^3), or the point at infinity. */
struct Jacobian {
    Fe x;
    Fe y;
    Fe z;
    bool infinity{true};
};

Jacobian FromAffine(const Affine& a) { return {a.x, a.y, FE_ONE, false}; }

Jacobian Double(const Jacobian& a)
{
    // There are no points of order 2: the group has odd order.
    if (a.infinity) return a;
    // dbl-2001-b, for curves with a = -3.
    const Fe delta{Sqr(a.z)};
    const Fe gamma{Sqr(a.y)};
    const Fe beta{Mul(a.x, gamma)};
    const Fe t{Mul(Sub(a.x, delta), Add(a.x, delta))};
    const Fe alpha{Add(MulPow2(t, 1), t)};
    Jacobian r;
    r.infinity = false;
    r.x = Sub(Sqr(alpha), MulPow2(beta, 3));
    r.z = Sub(Sub(Sqr(Add(a.y, a.z)), gamma), delta);
    r.y = Sub(Mul(alpha, Sub(MulPow2(beta, 2), r.x)), MulPow2(Sqr(gamma), 3));
    return r;
}

Jacobian AddAffine(const Jacobian& a, const Affine& b)
{
    if (a.infinity) return FromAffine(b);
    const Fe z1z1{Sqr(a.z)};
    const Fe u2{Mul(b.x, z1z1)};
    const Fe s2{Mul(b.y, Mul(a.z, z1z1))};
    const Fe h{Sub(u2, a.x)};
    const Fe r{Sub(s2, a.y)};
    if (IsZero(h)) {
        // Same X coordinate: the points are equal or opposite.
        if (IsZero(r)) return Double(a);
        return {};
    }
    const Fe hh{Sqr(h)};
    const Fe hhh{Mul(h, hh)};
    const Fe v{Mul(a.x, hh)};
    Jacobian out;
    out.infinity = false;
    out.x = Sub(Sub(Sqr(r), hhh), MulPow2(v, 1));
    out.y = Sub(Mul(r, Sub(v, out.x)), Mul(a.y, hhh));
    out.z = Mul(a.z, h);
    return out;
}

std::optional<Affine> ToAffine(const Jacobian& a)
{
    if (a.infinity) return std::nullopt;
    const Fe zinv{Inverse(a.z)};
    const Fe zinv2{Sqr(zinv)};
    return Affine{Mul(a.x, zinv2), Mul(a.y, Mul(zinv, zinv2))};
}

/** The point with X coordinate x and even Y coordinate, if x is on the curve. */
std::optional<Affine> LiftX(Bytes x_bytes)
{
    const auto x{FeFromBytes(x_bytes)};
    if (!x) return std::nullopt;
    static const Fe B{FeFromConstant(CURVE_B)};
    // y^2 = x^3 - 3x + b
    const Fe rhs{Add(Mul(Sub(Sqr(*x), Add(FE_ONE, Add(FE_ONE, FE_ONE))), *x), B)};
    auto y{Sqrt(rhs)};
    if (!y) return std::nullopt;
    if (IsOdd(*y)) y = Negate(*y);
    return Affine{*x, *y};
}

Element TaggedChallenge(Bytes r, Bytes pubkey, Bytes message)
{
    static constexpr std::string_view TAG{"P521Schnorr/challenge"};
    unsigned char tag_hash[CSHA512::OUTPUT_SIZE];
    CSHA512().Write(reinterpret_cast<const unsigned char*>(TAG.data()), TAG.size()).Finalize(tag_hash);
    unsigned char hash[CSHA512::OUTPUT_SIZE];
    CSHA512()
        .Write(tag_hash, sizeof(tag_hash))
        .Write(tag_hash, sizeof(tag_hash))
        .Write(r.data(), r.size())
        .Write(pubkey.data(), pubkey.size())
        .Write(message.data(), message.size())
        .Finalize(hash);
    // A 512-bit number is below the order of the curve.
    Element e{};
    std::copy(hash, hash + sizeof(hash), e.begin() + (ELEMENT_SIZE - sizeof(hash)));
    return e;
}

} // namespace

bool IsValidPubKey(Bytes pubkey)
{
    return pubkey.size() == PUBKEY_SIZE && LiftX(pubkey).has_value();
}

bool VerifySchnorr(Bytes message, Bytes sig, Bytes pubkey)
{
    if (pubkey.size() != PUBKEY_SIZE || sig.size() != SIGNATURE_SIZE) return false;
    const auto P{LiftX(pubkey)};
    if (!P) return false;
    const Bytes r_bytes{sig.first(ELEMENT_SIZE)};
    const Bytes s_bytes{sig.subspan(ELEMENT_SIZE)};
    // Fail if r >= p or s >= n.
    if (!FeFromBytes(r_bytes)) return false;
    if (!std::ranges::lexicographical_compare(s_bytes, CURVE_N)) return false;
    const Element e{TaggedChallenge(r_bytes, pubkey, message)};

    // R = s*G - e*P, with both scalars processed together.
    static const Affine G{FeFromConstant(CURVE_GX), FeFromConstant(CURVE_GY)};
    const Affine neg_p{P->x, Negate(P->y)};
    const auto g_minus_p{ToAffine(AddAffine(FromAffine(G), neg_p))};
    Jacobian acc;
    for (unsigned i = BITS; i-- > 0;) {
        acc = Double(acc);
        const bool s_bit{GetBit(s_bytes, i)};
        const bool e_bit{GetBit(e, i)};
        if (s_bit && e_bit) {
            // G - P is the point at infinity when P is G.
            if (g_minus_p) acc = AddAffine(acc, *g_minus_p);
        } else if (s_bit) {
            acc = AddAffine(acc, G);
        } else if (e_bit) {
            acc = AddAffine(acc, neg_p);
        }
    }

    const auto R{ToAffine(acc)};
    if (!R) return false;
    if (IsOdd(R->y)) return false;
    return std::ranges::equal(FeToBytes(R->x), r_bytes);
}

} // namespace p521
