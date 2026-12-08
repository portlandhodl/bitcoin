# Pay-to-Merkle-Root with SHRINCS and P-521

This branch implements, as a soft fork that no network activates by default, the
design of [Design for a Bitcoin cryptography upgrade][design] (Delving Bitcoin,
7 December 2026):

- a new output type, Pay-to-Merkle-Root (P2MR, [BIP 360][bip360]): a Merkle tree of
  scripts with no key path;
- a **PQC leaf version** whose signatures are [SHRINCS][shrincs], or a hybrid of
  SHRINCS and P-521;
- an **ECC leaf version** whose signatures are Schnorr signatures over the NIST
  curve P-521 (secp521r1);
- a **Tripwire** that disables the ECC leaf version.

There is no secp256k1 in the new output type.

The design post is a sketch, not a specification. Where it leaves a choice open,
this document says what the code does: those choices are this branch's own, and
are listed under [Choices this branch makes](#choices-this-branch-makes). It is a
prototype for test networks. Nobody has reviewed it.

## Output and address

A P2MR output is a witness program of version 2 and 32 bytes, the Merkle root of
the script tree:

    OP_2 <32-byte Merkle root>

Its address is the bech32m encoding of that program: `bc1z...` on mainnet,
`tb1z...` on signet and testnet, `bcrt1z...` on regtest. The RPCs call the output
type `witness_v2_p2mr`.

Leaf and branch hashes are those of BIP 341 (`TapLeaf` and `TapBranch` tagged
hashes). There is no internal key and no tweak.

## Spending

The witness is that of a Taproot script path spend:

    <stack element> ... <script> <control block> [annex]

- There must be at least two elements. If there are three or more and the last
  one starts with `0x50`, it is the annex.
- The control block is `1 + 32m` bytes, for `0 <= m <= 128`: one byte, then the
  Merkle branch. The lowest bit of the first byte must be 1. The other seven bits
  are the leaf version.
- The root computed from the script, the leaf version and the branch must equal
  the witness program.
- If `m = 0` (a tree of a single leaf), the spend is valid without running the
  script: **anyone can spend a tree of a single leaf**. BIP 360 reserves these for
  later soft forks. Always build trees of two leaves or more.
- Otherwise the script runs under the rules of its leaf version:

| Leaf version | Control byte | Rules |
|---|---|---|
| `0xc2` | `0xc3` | PQC leaf version |
| `0xc4` | `0xc5` | ECC leaf version |
| any other | | valid without running the script; non-standard |

Leaf version `0xc0`, BIP 342 tapscript with secp256k1 keys, is among the
undefined ones here, unlike in BIP 360.

Both leaf versions are BIP 342 tapscript with different public keys: the same
opcodes, `OP_SUCCESSx`, `OP_CHECKSIGADD`, no `OP_CHECKMULTISIG`, minimal
`OP_IF`, and the same validation weight budget of 50 units per signature check
with a non-empty signature. The signature message is that of BIP 342 (`ext_flag`
1, with the tapleaf hash, which commits to the leaf version).

### The PQC leaf version (0xc2)

The first byte of a public key is its type:

| Type | Public key | Size |
|---|---|---|
| `0x01` | type, 48-byte SHRINCS key | 49 |
| `0x03` | type, 48-byte SHRINCS key, 66-byte P-521 key | 115 |

- A key of type `0x01` or `0x03` with any other size fails the script, with or
  without a signature.
- Every other type is an unknown public key type, as in BIP 342: a check with a
  non-empty signature succeeds. This is how later soft forks add schemes. It is
  non-standard. Note that a bare 66-byte P-521 key starts with `0x00` or `0x01`:
  in this leaf version it is an unknown key or an invalid SHRINCS key, never a
  P-521 key.
- An empty key fails the script. An empty signature makes the check false, as in
  BIP 342.

A signature ends in a **hash type byte, which is not optional** and not `0x00`:
SHRINCS signatures vary in size, so the size cannot tell whether the byte is
there. The values are those of BIP 341 (`0x01`-`0x03`, `0x81`-`0x83`).

The signature message is that of BIP 342 with **`key_version` set to the key
type** (`0x01` or `0x03`), so a signature for one type is not valid for the
other. Call its hash `m`.

- **SHRINCS key (`0x01`):** the signature is a SHRINCS signature of the 32 bytes
  `m`, with an empty context, then the hash type. A SHRINCS signature is 548 to
  4619 bytes when stateful and 5777 bytes when stateless.
- **Hybrid key (`0x03`):** the signature is a 132-byte P-521 Schnorr signature
  `e` of `m`, then a SHRINCS signature of the 164 bytes `m || e` with an empty
  context, then the hash type. Both must verify. This is the "sequential
  combiner" of [Separate leaf types for ECC and PQC scripts][leaves]: forging
  takes breaking both schemes, and replacing the P-521 part of a transaction's
  signature takes the SHRINCS key.

Stack elements and pushes can be **6000 bytes** in this leaf version (520 in
tapscript). The largest signature, a hybrid one with a stateless SHRINCS
signature, is 5910 bytes.

### The ECC leaf version (0xc4)

BIP 342 with P-521 in place of secp256k1:

- A public key of 66 bytes is an x-only P-521 key. Any other non-zero size is an
  unknown public key type.
- A signature is 132 bytes (hash type `SIGHASH_DEFAULT`), or 133 bytes with a
  hash type that is not `0x00`.
- `key_version` is 0. Stack elements are at most 520 bytes.

This leaf version has no post-quantum key, and the PQC leaf version has no key
that P-521 alone signs for. A script is therefore in one world or the other, and
disabling the ECC leaf version disables every ECC-only spending path at once.
**Every output is expected to have a PQC leaf as well.**

### Schnorr signatures over P-521

BIP 340 with these changes. `p` is the field size `2^521 - 1`, `n` the order of
the curve, `G` its generator, and numbers are 66 bytes, big-endian.

- A public key is the X coordinate of a point with an even Y coordinate.
- Tagged hashes use SHA-512: `hash_tag(x) = SHA512(SHA512(tag) || SHA512(tag) || x)`.
- To verify a signature `(r, s)` of `m` under the key `P`: fail if `r >= p`,
  `s >= n` or `P` is not on the curve. Let
  `e = int(hash_"P521Schnorr/challenge"(bytes(r) || bytes(P) || m))`. No
  reduction is needed, as `n > 2^512`. Let `R = s*G - e*P`. Fail if `R` is the
  point at infinity, has an odd Y coordinate, or `x(R) != r`.

Signing is not part of the consensus rules. The reference signer,
`test/functional/test_framework/crypto/p521.py`, derives the nonce from 1024 bits
of hash output so that its bias modulo the 521-bit order is negligible.

## The Tripwire

The Tripwire output is the P2MR output with two leaves, both `<K> OP_CHECKSIG` of
the ECC leaf version, where `K` is an x-only P-521 key with no known secret key:
the first of `SHA512("P2MR/Tripwire/P-521" || i)`, for the byte `i = 0, 1, ...`,
that is the X coordinate of a point on the curve (`i = 0`):

    0000bfe86a12f143db5220fa5bd86835014a0e76e7cfa755febe50605ecd89c1b2
    5cec53c71b436fe869b5f23ef380e0b85791fde78ff190f76f9341a05414474ad8

`getp2mrtripwireinfo` returns its script and address. Anyone can pay to it.

Once P2MR is active, **a block that spends an output with the Tripwire script
trips the Tripwire. Every later block is invalid if any of its transactions
spends through the ECC leaf version**, whatever the script. The block that trips
it may still have such spends.

The Tripwire is not a security mechanism: only someone who can break P-521 and
cooperates can trip it. It writes into the consensus rules that ECC-only spending
ends when P-521 breaks, so that a later soft fork that disables the ECC leaf
version takes nothing from anyone who followed the rule above.

The node records the tripping in the UTXO set, as a coin at an outpoint that no
transaction has, with the height of the tripping block and a script that cannot be
satisfied. A reorganization of that block removes it. When the Tripwire trips,
the mempool drops the transactions that may spend through the ECC leaf version,
and refuses new ones.

## Standardness

On a network where P2MR is active, these are valid in a block but not relayed:
unknown leaf versions, trees of a single leaf, unknown public key types,
`OP_SUCCESSx`, an annex, and stack elements of more than 133 bytes in a spend of
the ECC leaf version. Paying to a P2MR address is standard everywhere.

On a network where P2MR is not active, a witness v2 output is what it was:
anyone can spend it in a block, and spending it is non-standard.

## Running a signet with it

P2MR is a buried deployment named `p2mr`, at no height on any network. Set the
height on every node of the network:

    # bitcoin.conf
    signet=1
    [signet]
    signetchallenge=<your challenge script, hex>
    # Optional: a block every 150 seconds instead of every ten minutes.
    signetblocktime=150
    testactivationheight=p2mr@1

All nodes of the network must use the same height, and a node without this branch
(or without the option) does not enforce the rules: it follows the chain as long
as the miners enforce them, which is what makes this a soft fork. Mine with
`contrib/signet/miner` as on any custom signet (see `contrib/signet/README.md`).

`getdeploymentinfo` shows the deployment and the `P2MR` script flag, and
`P2MR_ECC_DISABLED` is added to the flags of the mempool and of new blocks once
the Tripwire is tripped.

To see the Tripwire work on a test network, give every node a key you have the
secret key of:

    testp2mrtripwirekey=<66-byte x-only P-521 public key, hex>

This changes the consensus rules of the network: do it on all nodes or none.

`contrib/p2mr/demo.py` pays a P2MR output from the node's wallet and spends it
through a SHRINCS leaf, a hybrid leaf and a P-521 leaf, with the test-only signers
of the functional test framework:

    contrib/p2mr/demo.py --cli="build/bin/bitcoin-cli -datadir=<dir>"

## Choices this branch makes

The design post does not settle these. The code picks one answer for each.

| Question | Here |
|---|---|
| P-521 signature scheme | Schnorr, BIP 340 carried over, with SHA-512 tagged hashes |
| Leaf version numbers | `0xc2` for PQC, `0xc4` for ECC |
| How a PQC key says what it is | first byte: `0x01` SHRINCS, `0x03` hybrid |
| Hybrid signature | sequential combiner: SHRINCS signs the message and the P-521 signature |
| Hash type in the PQC leaf version | a byte that is always there |
| SHRINCS context | empty |
| `key_version` | the key type in the PQC leaf version, 0 in the ECC one |
| Element size limit in the PQC leaf version | 6000 bytes |
| Validation weight | 50 per signature check, as in BIP 342, for every scheme |
| Trees of a single leaf | anyone can spend, as in BIP 360 0.12 |
| Tripwire trigger | a block spends an output with the Tripwire script |
| When the ECC leaf version stops | from the block after the tripping one |
| Tripwire key | hash to an X coordinate with SHA-512, see above |
| SHRINCS | the draft at commit `f6ec72bce483`, which the post links |

The PQC leaf version follows the conventions of the [CHECKSIGMUX draft][mux]
(type byte, hash type that is always there, `key_version`, 6000-byte elements),
with the type `0x01` that implementations of that draft use for SHRINCS. It does
not define type `0x02`, which that draft's companion document gives to BIP 340
over secp256k1.

## Limits

- **Not reviewed.** The SHRINCS and P-521 verifiers are new code, checked against
  the reference implementation of the SHRINCS draft and against an independent
  Python implementation of P-521. SHRINCS itself is a draft with no finished
  security proof.
- **No signing in the node.** The wallet, descriptors, PSBT and `signrawtransaction`
  know nothing of P2MR. The wallet can pay to a P2MR address and nothing else.
  The only signers are the test-only ones in `test/functional/test_framework`.
- **P-521 verification is slow:** about 0.9 ms per signature on one core of the
  machine this was written on, some 30 times a secp256k1 Schnorr signature. By
  that figure, a block full of them (about 20,000) would take 15 to 20 seconds
  of CPU to check, spread over the script threads; this was not measured. SHRINCS takes about 0.1 ms (stateful) to 0.6 ms
  (stateless) with the portable SHA-256, less with SHA-NI. The validation weight
  rule does not account for the difference.
- Without `unsigned __int128` (32-bit targets, MSVC) the P-521 code falls back
  to a portable 128-bit type and is slower still.
- Once the Tripwire is tripped, `gettxoutsetinfo` counts its marker coin, and the
  coinstats index, which does not, disagrees with it by that one coin.
- The fuzz targets and benchmarks do not cover the new code.

[design]: https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338
[leaves]: https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288
[bip360]: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
[shrincs]: https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md
[mux]: https://github.com/pqc-workgroup/CHECKSIGMUX
