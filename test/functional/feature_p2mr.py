#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Pay-to-Merkle-Root outputs, their PQC and ECC leaf versions and the Tripwire.

Nodes 0 and 1 activate P2MR at a height, with a Tripwire key that the test has
the secret key of. Node 2 never activates it: it must follow the same chain.

Every spend is checked twice: against the mempool of node 0, which applies the
standardness rules, and in a block, which applies the consensus rules alone.

With TEST_DUMP_DIR set, the spends are also written to
$TEST_DUMP_DIR/p2mr_script_vectors.json, the input of the p2mr_tests unit test.
"""
from collections import namedtuple
import json
import os
import sys

from test_framework.crypto import p521
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.p2mr import (
    KEY_TYPE_HYBRID,
    KEY_TYPE_SHRINCS,
    LEAF_VERSION_ECC,
    LEAF_VERSION_PQC,
    MAX_PQC_SCRIPT_ELEMENT_SIZE,
    ShrincsKey,
    p2mr_construct,
    p2mr_control_block,
    p2mr_sighash,
    p2mr_tripwire_script,
    pqc_hybrid_pubkey,
    pqc_shrincs_pubkey,
    sign_ecc,
    sign_pqc_hybrid,
    sign_pqc_shrincs,
)
from test_framework.script import (
    CScript,
    OP_0,
    OP_1,
    OP_2,
    OP_CHECKMULTISIG,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_NOT,
    OP_NUMEQUAL,
    OP_TRUE,
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_NONE,
    SIGHASH_SINGLE,
)
from test_framework.test_framework import (
    BitcoinTestFramework,
    SkipTest,
)
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

ACTIVATION_HEIGHT = 120
AMOUNT = 100_000
FEE = 20_000
# A descriptor that anyone can spend, for the coinbase of blocks made with generateblock.
ANYONE = "raw(51)"

ERR_SHRINCS = "Invalid SHRINCS signature"
ERR_P521 = "Invalid P-521 Schnorr signature"
ERR_SIG_SIZE = "Invalid signature size for the type of the public key"
ERR_HASHTYPE = "Invalid Schnorr signature hash type"
ERR_PUBKEY_SIZE = "Public key of a known type has the wrong size"
ERR_EMPTY_PUBKEY = "Empty public key in tapscript"
ERR_PUSH_SIZE = "Push value size limit exceeded"
ERR_CONTROL_BIT = "The lowest bit of the first byte of a P2MR control block must be set"
ERR_CONTROL_SIZE = "Invalid Taproot control block size"
ERR_MISMATCH = "Witness program hash mismatch"
ERR_WITNESS_EMPTY = "Witness program was passed an empty witness"
ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
ERR_CHECKMULTISIG = "OP_CHECKMULTISIG(VERIFY) is not available in tapscript"
ERR_ECC_DISABLED = "The ECC leaf version of P2MR is disabled"
ERR_NULLFAIL = "Signature must be zero for failed CHECK(MULTI)SIG operation"

NONSTD_PUBKEY = "Public key version reserved for soft-fork upgrades"
NONSTD_LEAF_VERSION = "Taproot version reserved for soft-fork upgrades"
NONSTD_OP_SUCCESS = "OP_SUCCESSx reserved for soft-fork upgrades"
NONSTD_DEPTH_ZERO = "P2MR script trees of a single leaf are reserved for soft-fork upgrades"
NONSTD_WITNESS = "bad-witness-nonstandard"
NONSTD_WITNESS_VERSION = "Witness version reserved for soft-fork upgrades"

# A spend to test.
# - name: what it is
# - leaf: the name of the leaf it spends through
# - stack: a function from a Signer to the witness stack below the script
# - error: the script error that makes it invalid, or None if it is valid
# - nonstandard: why the mempool refuses it, if that is not the error, or None
# - control: a function that changes the control block, or None
# - script: a function that changes the revealed script, or None
# - annex: an annex, or None
# - ecc: whether the Tripwire disables it
Case = namedtuple("Case", "name,leaf,stack,error,nonstandard,control,script,annex,ecc", defaults=(None, None, None, None, None, False))


class Signer:
    """What a Case needs to sign one input."""

    def __init__(self, tx, spent, leaf, annex):
        self.tx = tx
        self.spent = spent
        self.leaf = leaf
        self.annex = annex

    def sighash(self, hash_type=SIGHASH_ALL, key_version=0):
        return p2mr_sighash(self.tx, [self.spent], hash_type, 0, self.leaf, key_version=key_version, annex=self.annex)


def flip(data, pos=0):
    data = bytearray(data)
    data[pos] ^= 1
    return bytes(data)


class P2MRTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.tripwire_seckey, self.tripwire_pubkey = p521.generate_key(b"tripwire")
        p2mr_args = [
            f"-testactivationheight=p2mr@{ACTIVATION_HEIGHT}",
            f"-testp2mrtripwirekey={self.tripwire_pubkey.hex()}",
            "-acceptnonstdtxn=0",
        ]
        self.extra_args = [p2mr_args, p2mr_args, ["-acceptnonstdtxn=0"]]
        # Stateless SHRINCS signing is slow in Python.
        self.rpc_timeout = 240

    def fund(self, scripts):
        """Pay AMOUNT to each script in one transaction. Returns (outpoint, output) pairs."""
        tx = self.wallet.create_self_transfer(fee_rate=0)["tx"]
        tx.vout[0].nValue -= AMOUNT * len(scripts) + FEE
        for script in scripts:
            tx.vout.append(CTxOut(AMOUNT, script))
        self.wallet.sendrawtransaction(from_node=self.nodes[0], tx_hex=tx.serialize().hex())
        return [(COutPoint(tx.txid_int, 1 + i), tx.vout[1 + i]) for i in range(len(scripts))]

    def spend(self, outpoint, spent, leaf, case):
        """Build the transaction of a Case."""
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(outpoint, nSequence=0xfffffffd)]
        tx.vout = [CTxOut(AMOUNT - FEE, self.wallet.get_output_script())]
        stack = case.stack(Signer(tx, spent, leaf, case.annex))
        script = bytes(leaf.script)
        if case.script is not None:
            script = case.script(script)
        control = p2mr_control_block(leaf)
        if case.control is not None:
            control = case.control(control)
        stack = stack + [script, control]
        if case.annex is not None:
            stack.append(case.annex)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        return tx

    def mine(self, txs=()):
        """Mine a block with these transactions alone, on every node."""
        self.generateblock(self.nodes[0], ANYONE, [tx.serialize().hex() for tx in txs], sync_fun=self.sync_blocks)

    def confirm(self):
        """Mine the mempool of node 0."""
        self.generate(self.nodes[0], 1, sync_fun=self.sync_blocks)

    def check_invalid(self, tx, error, mempool_error=None):
        node = self.nodes[0]
        assert_raises_rpc_error(-26, mempool_error or error, node.sendrawtransaction, tx.serialize().hex())
        assert_raises_rpc_error(-25, error, node.generateblock, ANYONE, [tx.serialize().hex()], called_by_framework=True)

    def make_keys(self):
        self.log.info("Generate SHRINCS and P-521 keys")
        self.shrincs1 = ShrincsKey(b"one", depth=60)
        self.shrincs2 = ShrincsKey(b"two", balanced=True, depth=5)
        self.p521_seckey1, self.p521_pubkey1 = p521.generate_key(b"one")
        self.p521_seckey2, self.p521_pubkey2 = p521.generate_key(b"two")

    def make_tree(self):
        k_shrincs1 = pqc_shrincs_pubkey(self.shrincs1)
        k_shrincs2 = pqc_shrincs_pubkey(self.shrincs2)
        k_hybrid = pqc_hybrid_pubkey(self.shrincs2, self.p521_pubkey1)
        pqc, ecc = LEAF_VERSION_PQC, LEAF_VERSION_ECC
        self.tree = p2mr_construct([
            ("pqc_shrincs", CScript([k_shrincs1, OP_CHECKSIG]), pqc),
            ("pqc_shrincs2", CScript([k_shrincs2, OP_CHECKSIG]), pqc),
            ("pqc_hybrid", CScript([k_hybrid, OP_CHECKSIG]), pqc),
            ("pqc_2of3", CScript([k_shrincs1, OP_CHECKSIG, k_hybrid, OP_CHECKSIGADD, k_shrincs2, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL]), pqc),
            ("pqc_not", CScript([k_shrincs1, OP_CHECKSIG, OP_NOT]), pqc),
            ("pqc_unknown_key", CScript([b"\x02" + bytes(32), OP_CHECKSIG]), pqc),
            ("pqc_p521_key", CScript([self.p521_pubkey1, OP_CHECKSIG]), pqc),
            ("pqc_short_shrincs_key", CScript([k_shrincs1[:-1], OP_CHECKSIG, OP_NOT]), pqc),
            ("pqc_long_hybrid_key", CScript([k_hybrid + b"\x00", OP_CHECKSIG, OP_NOT]), pqc),
            ("pqc_empty_key", CScript([b"", OP_CHECKSIG, OP_NOT]), pqc),
            ("pqc_drop", CScript([OP_DROP, OP_TRUE]), pqc),
            ("pqc_push", CScript([bytes(MAX_PQC_SCRIPT_ELEMENT_SIZE), OP_DROP, OP_TRUE]), pqc),
            ("pqc_long_push", CScript([bytes(MAX_PQC_SCRIPT_ELEMENT_SIZE + 1), OP_DROP, OP_TRUE]), pqc),
            ("pqc_checkmultisig", CScript([OP_0, OP_0, OP_0, OP_CHECKMULTISIG, OP_DROP, OP_TRUE]), pqc),
            ("pqc_op_success", CScript(b"\x50"), pqc),
            ("ecc_p521", CScript([self.p521_pubkey1, OP_CHECKSIG]), ecc),
            ("ecc_2of2", CScript([self.p521_pubkey1, OP_CHECKSIGVERIFY, self.p521_pubkey2, OP_CHECKSIG]), ecc),
            ("ecc_not", CScript([self.p521_pubkey1, OP_CHECKSIG, OP_NOT]), ecc),
            ("ecc_unknown_key", CScript([bytes(32), OP_CHECKSIG]), ecc),
            ("ecc_shrincs_key", CScript([k_shrincs1, OP_CHECKSIG]), ecc),
            ("ecc_empty_key", CScript([b"", OP_CHECKSIG, OP_NOT]), ecc),
            ("ecc_drop", CScript([OP_DROP, OP_TRUE]), ecc),
            ("ecc_true", CScript([OP_TRUE]), ecc),
            ("tapscript", CScript([OP_0]), 0xc0),
            ("unknown_leaf_version", CScript([OP_0]), 0xc6),
        ])
        # A tree of depth zero: anyone can spend it.
        self.single = p2mr_construct([("only", CScript([k_shrincs1, OP_CHECKSIG]), pqc)])

    def make_cases(self):
        s1, s2 = self.shrincs1, self.shrincs2
        e1, e2 = self.p521_seckey1, self.p521_seckey2
        SH, HY = KEY_TYPE_SHRINCS, KEY_TYPE_HYBRID
        ALL = SIGHASH_ALL

        def shrincs(key=s1, hash_type=ALL, key_version=SH, **kwargs):
            return lambda s: [sign_pqc_shrincs(key, s.sighash(hash_type, key_version), hash_type, **kwargs)]

        def hybrid(hash_type=ALL, key_version=HY, **kwargs):
            return lambda s: [sign_pqc_hybrid(s2, e1, s.sighash(hash_type, key_version), hash_type, **kwargs)]

        def ecc(key=e1, hash_type=0):
            return lambda s: [sign_ecc(key, s.sighash(hash_type), hash_type)]

        def changed(stack, change):
            return lambda s: [change(stack(s)[0])]

        def hybrid_parts(s):
            sig = hybrid()(s)[0]
            return sig[:p521.SIGNATURE_SIZE], sig[p521.SIGNATURE_SIZE:-1]

        cases = [
            # The PQC leaf version, SHRINCS keys.
            Case("SHRINCS, stateful", "pqc_shrincs", shrincs()),
            Case("SHRINCS, stateful, balanced tree", "pqc_shrincs2", shrincs(s2)),
            Case("SHRINCS, stateless", "pqc_shrincs", shrincs(stateless=True)),
            Case("SHRINCS, SIGHASH_NONE", "pqc_shrincs", shrincs(hash_type=SIGHASH_NONE)),
            Case("SHRINCS, SIGHASH_SINGLE|ANYONECANPAY", "pqc_shrincs", shrincs(hash_type=SIGHASH_SINGLE | SIGHASH_ANYONECANPAY)),
            Case("SHRINCS, with an annex", "pqc_shrincs", shrincs(), nonstandard=NONSTD_WITNESS, annex=b"\x50annex"),
            Case("SHRINCS, signature of another message", "pqc_shrincs", lambda s: [sign_pqc_shrincs(s1, flip(s.sighash(ALL, SH)), ALL)], ERR_SHRINCS),
            Case("SHRINCS, signature changed", "pqc_shrincs", changed(shrincs(), lambda sig: flip(sig, 40)), ERR_SHRINCS),
            Case("SHRINCS, signature of another key", "pqc_shrincs", shrincs(s2), ERR_SHRINCS),
            Case("SHRINCS, signed as for a hybrid key", "pqc_shrincs", shrincs(key_version=HY), ERR_SHRINCS),
            Case("SHRINCS, signed as for BIP 342", "pqc_shrincs", shrincs(key_version=0), ERR_SHRINCS),
            Case("SHRINCS, other hash type than signed", "pqc_shrincs", changed(shrincs(), lambda sig: sig[:-1] + bytes([SIGHASH_NONE])), ERR_SHRINCS),
            # Without a hash type, the last byte of the signature is taken for one.
            Case("SHRINCS, no hash type", "pqc_shrincs", changed(shrincs(), lambda sig: sig[:-2] + b"\xff"), ERR_HASHTYPE),
            Case("SHRINCS, no hash type, of a size that no signature has", "pqc_shrincs", changed(shrincs(stateless=True), lambda sig: sig[:-2] + b"\x01"), ERR_SIG_SIZE),
            Case("SHRINCS, hash type 0", "pqc_shrincs", changed(shrincs(), lambda sig: sig[:-1] + b"\x00"), ERR_HASHTYPE),
            Case("SHRINCS, undefined hash type", "pqc_shrincs", changed(shrincs(), lambda sig: sig[:-1] + b"\x04"), ERR_HASHTYPE),
            Case("SHRINCS, signature too short", "pqc_shrincs", lambda s: [bytes(547) + b"\x01"], ERR_SIG_SIZE),
            Case("SHRINCS, signature of a size between stateful and stateless", "pqc_shrincs", lambda s: [bytes(5000) + b"\x01"], ERR_SIG_SIZE),
            Case("SHRINCS, signature of one byte", "pqc_shrincs", lambda s: [b"\x01"], ERR_SIG_SIZE),
            Case("SHRINCS, empty signature", "pqc_shrincs", lambda s: [b""], ERR_EVAL_FALSE),
            Case("SHRINCS, empty signature, negated", "pqc_not", lambda s: [b""]),
            Case("SHRINCS, valid signature, negated", "pqc_not", shrincs(), ERR_EVAL_FALSE),
            Case("SHRINCS, invalid signature, negated", "pqc_not", changed(shrincs(), lambda sig: flip(sig, 40)), ERR_SHRINCS),
            # The PQC leaf version, hybrid keys.
            Case("hybrid, stateful", "pqc_hybrid", hybrid()),
            Case("hybrid, stateless: the largest signature", "pqc_hybrid", hybrid(stateless=True)),
            Case("hybrid, P-521 signature changed", "pqc_hybrid", changed(hybrid(), lambda sig: flip(sig, 100)), ERR_P521),
            Case("hybrid, SHRINCS signature changed", "pqc_hybrid", changed(hybrid(), lambda sig: flip(sig, 200)), ERR_SHRINCS),
            Case("hybrid, SHRINCS signature does not cover the P-521 one", "pqc_hybrid", lambda s: [p521.sign_schnorr(e1, s.sighash(ALL, HY)) + s2.sign(s.sighash(ALL, HY)) + b"\x01"], ERR_SHRINCS),
            Case("hybrid, another valid P-521 signature in place", "pqc_hybrid", lambda s: [p521.sign_schnorr(e1, s.sighash(ALL, HY), aux=bytes([1]) * 32) + hybrid_parts(s)[1] + b"\x01"], ERR_SHRINCS),
            Case("hybrid, signatures in the other order", "pqc_hybrid", lambda s: [hybrid_parts(s)[1] + hybrid_parts(s)[0] + b"\x01"], ERR_P521),
            Case("hybrid, SHRINCS signature alone", "pqc_hybrid", shrincs(s2, key_version=HY), ERR_SIG_SIZE),
            Case("hybrid, SHRINCS signature alone, long enough", "pqc_hybrid", shrincs(s2, key_version=HY, stateless=True), ERR_SIG_SIZE),
            Case("hybrid, P-521 signature alone", "pqc_hybrid", lambda s: [p521.sign_schnorr(e1, s.sighash(ALL, HY)) + b"\x01"], ERR_SIG_SIZE),
            Case("hybrid, signed as for a SHRINCS key", "pqc_hybrid", hybrid(key_version=SH), ERR_P521),
            Case("hybrid, no hash type", "pqc_hybrid", changed(hybrid(), lambda sig: sig[:-2] + b"\xff"), ERR_HASHTYPE),
            Case("hybrid, hash type 0", "pqc_hybrid", changed(hybrid(), lambda sig: sig[:-1] + b"\x00"), ERR_HASHTYPE),
            # The PQC leaf version, several keys.
            Case("2 of 3, SHRINCS and hybrid", "pqc_2of3", lambda s: [b""] + hybrid()(s) + shrincs()(s)),
            Case("2 of 3, two SHRINCS", "pqc_2of3", lambda s: shrincs(s2)(s) + [b""] + shrincs()(s)),
            Case("2 of 3, one signature", "pqc_2of3", lambda s: [b"", b""] + shrincs()(s), ERR_EVAL_FALSE),
            Case("2 of 3, three signatures", "pqc_2of3", lambda s: shrincs(s2)(s) + hybrid()(s) + shrincs()(s), ERR_EVAL_FALSE),
            Case("2 of 3, signatures for the wrong keys", "pqc_2of3", lambda s: shrincs()(s) + [b""] + shrincs(s2)(s), ERR_SHRINCS),
            # The PQC leaf version, other public keys.
            Case("unknown key type", "pqc_unknown_key", lambda s: [b"\x01"], nonstandard=NONSTD_PUBKEY),
            Case("unknown key type, empty signature", "pqc_unknown_key", lambda s: [b""], ERR_EVAL_FALSE, nonstandard=NONSTD_PUBKEY),
            # The first byte of a P-521 key is 0 or 1. In the PQC leaf version that is its type:
            # an unknown one, or a SHRINCS key of the wrong size.
            Case("P-521 key in the PQC leaf version", "pqc_p521_key", lambda s: [b"\x01"], nonstandard=NONSTD_PUBKEY) if self.p521_pubkey1[0] == 0 else
            Case("P-521 key in the PQC leaf version", "pqc_p521_key", lambda s: [b"\x01"], ERR_PUBKEY_SIZE),
            Case("SHRINCS key that is too short, empty signature", "pqc_short_shrincs_key", lambda s: [b""], ERR_PUBKEY_SIZE),
            Case("SHRINCS key that is too short, signature", "pqc_short_shrincs_key", lambda s: [bytes(549)], ERR_PUBKEY_SIZE),
            Case("hybrid key that is too long, empty signature", "pqc_long_hybrid_key", lambda s: [b""], ERR_PUBKEY_SIZE),
            Case("empty key, empty signature", "pqc_empty_key", lambda s: [b""], ERR_EMPTY_PUBKEY),
            # The PQC leaf version, limits and opcodes.
            Case("stack element of 6000 bytes", "pqc_drop", lambda s: [bytes(MAX_PQC_SCRIPT_ELEMENT_SIZE)]),
            Case("stack element of 6001 bytes", "pqc_drop", lambda s: [bytes(MAX_PQC_SCRIPT_ELEMENT_SIZE + 1)], ERR_PUSH_SIZE),
            Case("push of 6000 bytes", "pqc_push", lambda s: []),
            Case("push of 6001 bytes", "pqc_long_push", lambda s: [], ERR_PUSH_SIZE),
            Case("OP_CHECKMULTISIG", "pqc_checkmultisig", lambda s: [], ERR_CHECKMULTISIG),
            Case("OP_SUCCESS", "pqc_op_success", lambda s: [], nonstandard=NONSTD_OP_SUCCESS),
            # The ECC leaf version.
            Case("P-521", "ecc_p521", ecc(), ecc=True),
            Case("P-521, SIGHASH_ALL", "ecc_p521", ecc(hash_type=ALL), ecc=True),
            Case("P-521, SIGHASH_NONE|ANYONECANPAY", "ecc_p521", ecc(hash_type=SIGHASH_NONE | SIGHASH_ANYONECANPAY), ecc=True),
            Case("P-521, 2 of 2", "ecc_2of2", lambda s: ecc(e2)(s) + ecc()(s), ecc=True),
            Case("P-521, 2 of 2, signatures swapped", "ecc_2of2", lambda s: ecc()(s) + ecc(e2)(s), ERR_P521, ecc=True),
            Case("P-521, signature changed", "ecc_p521", changed(ecc(), lambda sig: flip(sig, 70)), ERR_P521, ecc=True),
            Case("P-521, signature of another key", "ecc_p521", ecc(e2), ERR_P521, ecc=True),
            Case("P-521, signed as for the PQC leaf version", "ecc_p521", lambda s: [sign_ecc(e1, s.sighash(ALL, HY), ALL)], ERR_P521, ecc=True),
            Case("P-521, hash type 0", "ecc_p521", changed(ecc(), lambda sig: sig + b"\x00"), ERR_HASHTYPE, ecc=True),
            Case("P-521, signature of 131 bytes", "ecc_p521", changed(ecc(), lambda sig: sig[:-1]), ERR_SIG_SIZE, ecc=True),
            Case("P-521, signature of 134 bytes", "ecc_p521", changed(ecc(hash_type=ALL), lambda sig: sig + b"\x01"), ERR_SIG_SIZE, nonstandard=NONSTD_WITNESS, ecc=True),
            Case("P-521, empty signature", "ecc_p521", lambda s: [b""], ERR_EVAL_FALSE, ecc=True),
            Case("P-521, empty signature, negated", "ecc_not", lambda s: [b""], ecc=True),
            Case("P-521, SHRINCS signature", "ecc_p521", lambda s: [sign_pqc_shrincs(s1, s.sighash(ALL), ALL)], ERR_PUSH_SIZE, nonstandard=NONSTD_WITNESS, ecc=True),
            Case("unknown key size in the ECC leaf version", "ecc_unknown_key", lambda s: [b"\x01"], nonstandard=NONSTD_PUBKEY, ecc=True),
            Case("SHRINCS key in the ECC leaf version is an unknown key type", "ecc_shrincs_key", lambda s: [b"\x01"], nonstandard=NONSTD_PUBKEY, ecc=True),
            Case("empty key in the ECC leaf version", "ecc_empty_key", lambda s: [b""], ERR_EMPTY_PUBKEY, ecc=True),
            Case("stack element of 133 bytes in the ECC leaf version", "ecc_drop", lambda s: [bytes(133)], ecc=True),
            Case("stack element of 134 bytes in the ECC leaf version", "ecc_drop", lambda s: [bytes(134)], nonstandard=NONSTD_WITNESS, ecc=True),
            Case("stack element of 520 bytes in the ECC leaf version", "ecc_drop", lambda s: [bytes(520)], nonstandard=NONSTD_WITNESS, ecc=True),
            Case("stack element of 521 bytes in the ECC leaf version", "ecc_drop", lambda s: [bytes(521)], ERR_PUSH_SIZE, nonstandard=NONSTD_WITNESS, ecc=True),
            Case("no signature in the ECC leaf version", "ecc_true", lambda s: [], ecc=True),
            # Other leaf versions.
            Case("leaf version 0xc0 is undefined", "tapscript", lambda s: [], nonstandard=NONSTD_LEAF_VERSION),
            Case("leaf version 0xc6 is undefined", "unknown_leaf_version", lambda s: [], nonstandard=NONSTD_LEAF_VERSION),
            # The Merkle tree and the control block.
            Case("lowest bit of the control block not set", "pqc_shrincs", shrincs(), ERR_CONTROL_BIT, control=lambda c: bytes([c[0] & 0xfe]) + c[1:]),
            Case("other leaf version than committed to", "pqc_shrincs", shrincs(), ERR_MISMATCH, nonstandard=NONSTD_WITNESS, control=lambda c: bytes([LEAF_VERSION_ECC | 1]) + c[1:]),
            Case("Merkle branch changed", "pqc_shrincs", shrincs(), ERR_MISMATCH, control=lambda c: flip(c, 5)),
            Case("Merkle branch too short", "pqc_shrincs", shrincs(), ERR_MISMATCH, control=lambda c: c[:-32]),
            Case("Merkle branch too long", "pqc_shrincs", shrincs(), ERR_MISMATCH, control=lambda c: c + bytes(32)),
            Case("Merkle branch of 129 hashes", "pqc_shrincs", shrincs(), ERR_CONTROL_SIZE, control=lambda c: c[:1] + bytes(32 * 129)),
            Case("control block with a Taproot internal key", "pqc_shrincs", shrincs(), ERR_MISMATCH, control=lambda c: c[:1] + bytes(32) + c[1:]),
            Case("control block of a size that is not 1 + 32n", "pqc_shrincs", shrincs(), ERR_CONTROL_SIZE, control=lambda c: c + b"\x00"),
            Case("empty control block", "pqc_shrincs", shrincs(), ERR_CONTROL_SIZE, nonstandard=NONSTD_WITNESS, control=lambda c: b""),
            Case("other script than committed to", "pqc_shrincs", shrincs(), ERR_MISMATCH, script=lambda script: script + bytes([OP_1])),
        ]
        return cases

    def test_before_activation(self):
        node = self.nodes[0]
        self.log.info("Before activation, anyone can spend a witness v2 output, in a block only")
        assert_equal(node.getdeploymentinfo()["deployments"]["p2mr"], {"type": "buried", "active": False, "height": ACTIVATION_HEIGHT})
        assert "p2mr" not in self.nodes[2].getdeploymentinfo()["deployments"]
        assert_equal(node.getp2mrtripwireinfo()["active"], False)
        (outpoint, spent), = self.fund([self.tree.scriptPubKey])
        assert_equal(node.decodescript(self.tree.scriptPubKey.hex())["type"], "witness_v2_p2mr")
        assert node.decodescript(self.tree.scriptPubKey.hex())["address"].startswith("bcrt1z")
        self.confirm()
        leaf = self.tree.leaves["pqc_shrincs"]
        tx = self.spend(outpoint, spent, leaf, Case("garbage", "pqc_shrincs", lambda s: [bytes(600)]))
        assert_raises_rpc_error(-26, NONSTD_WITNESS_VERSION, node.sendrawtransaction, tx.serialize().hex())
        self.mine([tx])
        assert_equal(node.getrawmempool(), [])

    def test_cases(self):
        node = self.nodes[0]
        cases = self.make_cases()
        self.log.info(f"Check {len(cases)} spends against the mempool and in blocks")
        funded = self.fund([self.tree.scriptPubKey] * len(cases))
        self.confirm()
        vectors = []
        valid = []
        for case, (outpoint, spent) in zip(cases, funded):
            leaf = self.tree.leaves[case.leaf]
            tx = self.spend(outpoint, spent, leaf, case)
            tx_hex = tx.serialize().hex()
            self.log.debug(f"{case.name}: {len(tx_hex) // 2} bytes")
            vectors.append({
                "comment": case.name,
                "tx": tx_hex,
                "prevout": spent.serialize().hex(),
                "error": case.error,
                "standard_error": case.error if case.nonstandard in (None, NONSTD_WITNESS) else case.nonstandard,
                "ecc": case.ecc,
            })
            if case.error is not None:
                self.check_invalid(tx, case.error, case.nonstandard)
                continue
            if case.nonstandard is not None:
                assert_raises_rpc_error(-26, case.nonstandard, node.sendrawtransaction, tx_hex)
            else:
                assert_equal(node.testmempoolaccept([tx_hex])[0]["allowed"], True)
            valid.append(tx)
        assert_equal(node.getrawmempool(), [])
        self.log.info(f"Mine the {len(valid)} valid spends, {sum(tx.get_weight() for tx in valid)} weight units")
        self.mine(valid)
        for tx in valid:
            assert_equal(node.gettxout(tx.vin[0].prevout.hash.to_bytes(32, "big").hex(), tx.vin[0].prevout.n), None)

        dump_dir = os.environ.get("TEST_DUMP_DIR")
        if dump_dir:
            with open(os.path.join(dump_dir, "p2mr_script_vectors.json"), "w") as f:
                json.dump(vectors, f, indent=0)

    def test_depth_zero(self):
        node = self.nodes[0]
        self.log.info("Anyone can spend a tree of a single leaf, in a block only")
        funded = self.fund([self.single.scriptPubKey] * 2)
        self.confirm()
        leaf = self.single.leaves["only"]
        assert_equal(p2mr_control_block(leaf), bytes([LEAF_VERSION_PQC | 1]))
        signed = self.spend(*funded[0], leaf, Case("signed", "only", lambda s: [sign_pqc_shrincs(self.shrincs1, s.sighash(SIGHASH_ALL, KEY_TYPE_SHRINCS), SIGHASH_ALL)]))
        unsigned = self.spend(*funded[1], leaf, Case("unsigned", "only", lambda s: []))
        for tx in (signed, unsigned):
            assert_raises_rpc_error(-26, NONSTD_DEPTH_ZERO, node.sendrawtransaction, tx.serialize().hex())
        self.mine([signed, unsigned])
        self.log.info("A witness of fewer than two elements is invalid")
        (outpoint, spent), = self.fund([self.tree.scriptPubKey])
        self.confirm()
        for stack, error in (([], ERR_WITNESS_EMPTY), ([bytes([LEAF_VERSION_PQC | 1])], ERR_MISMATCH), ([b"", b"\x50"], ERR_MISMATCH)):
            tx = self.spend(outpoint, spent, self.tree.leaves["pqc_drop"], Case("short", "pqc_drop", lambda s: []))
            tx.wit.vtxinwit[0].scriptWitness.stack = stack
            self.check_invalid(tx, error)

    def test_tripwire(self):
        node = self.nodes[0]
        self.log.info("The Tripwire")
        script, leaf = p2mr_tripwire_script(self.tripwire_pubkey)
        info = node.getp2mrtripwireinfo()
        assert_equal(info, {"active": True, "scriptPubKey": script.hex(), "address": info["address"], "tripped": False})
        assert_equal(node.validateaddress(info["address"])["scriptPubKey"], script.hex())
        # Node 2 uses the key that nobody has a secret key for.
        assert self.nodes[2].getp2mrtripwireinfo()["scriptPubKey"] != script.hex()
        assert_equal(self.nodes[2].getp2mrtripwireinfo()["active"], False)

        ecc_case = Case("P-521", "ecc_p521", lambda s: [sign_ecc(self.p521_seckey1, s.sighash(0))])
        pqc_case = Case("SHRINCS", "pqc_shrincs", lambda s: [sign_pqc_shrincs(self.shrincs1, s.sighash(SIGHASH_ALL, KEY_TYPE_SHRINCS), SIGHASH_ALL)])
        tripwire_case = Case("Tripwire", None, lambda s: [sign_ecc(self.tripwire_seckey, s.sighash(0))])
        funded = self.fund([script, script] + [self.tree.scriptPubKey] * 8)
        self.confirm()
        tripwires, coins = funded[:2], funded[2:]
        ecc_leaf, pqc_leaf = self.tree.leaves["ecc_p521"], self.tree.leaves["pqc_shrincs"]

        self.log.info("A Tripwire output cannot be spent without its key")
        bad = self.spend(*tripwires[0], leaf, Case("bad", None, lambda s: [sign_ecc(self.p521_seckey1, s.sighash(0))]))
        self.check_invalid(bad, ERR_P521)

        self.log.info("The block that trips the Tripwire can have spends through the ECC leaf version")
        in_mempool = self.spend(*coins[0], ecc_leaf, ecc_case)
        in_block = self.spend(*coins[1], ecc_leaf, ecc_case)
        in_mempool_pqc = self.spend(*coins[2], pqc_leaf, pqc_case)
        later = self.spend(*coins[3], ecc_leaf, ecc_case)
        node.sendrawtransaction(in_mempool.serialize().hex())
        node.sendrawtransaction(in_mempool_pqc.serialize().hex())
        trip = self.spend(*tripwires[0], leaf, tripwire_case)
        utxos_before = node.gettxoutsetinfo()["txouts"]
        self.mine([in_block, trip])
        trip_height = node.getblockcount()
        trip_hash = node.getbestblockhash()
        for n in self.nodes[:2]:
            assert_equal(n.getp2mrtripwireinfo()["tripped"], True)
            assert_equal(n.getp2mrtripwireinfo()["height"], trip_height)
        assert_equal(self.nodes[2].getp2mrtripwireinfo()["tripped"], False)
        # Two inputs are spent, two outputs and the block's coinbase are made, and the marker is added.
        assert_equal(node.gettxoutsetinfo()["txouts"], utxos_before + 1 + 1)

        self.log.info("Spends through the ECC leaf version leave the mempool, others stay")
        assert_equal(node.getrawmempool(), [in_mempool_pqc.txid_hex])
        assert_raises_rpc_error(-26, ERR_ECC_DISABLED, node.sendrawtransaction, in_mempool.serialize().hex())
        self.log.info("Later blocks cannot have them, whatever the script")
        for tx in (in_mempool, later):
            assert_raises_rpc_error(-25, ERR_ECC_DISABLED, node.generateblock, ANYONE, [tx.serialize().hex()], called_by_framework=True)
        for case, outpoint, spent in self.ecc_spends_left:
            tx = self.spend(outpoint, spent, self.tree.leaves[case.leaf], case)
            self.check_invalid(tx, ERR_ECC_DISABLED, NONSTD_WITNESS if case.nonstandard == NONSTD_WITNESS else None)
        self.log.info("A second Tripwire output cannot be spent anymore")
        self.check_invalid(self.spend(*tripwires[1], leaf, tripwire_case), ERR_ECC_DISABLED)
        self.log.info("The PQC leaf version is unaffected")
        self.mine([in_mempool_pqc, self.spend(*coins[4], pqc_leaf, pqc_case)])
        assert_equal(node.getrawmempool(), [])

        self.log.info("The Tripwire state survives a restart")
        self.restart_node(0)
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)
        assert_equal(node.getp2mrtripwireinfo()["height"], trip_height)
        assert_raises_rpc_error(-26, ERR_ECC_DISABLED, node.sendrawtransaction, later.serialize().hex())

        self.log.info("A reorganization of the tripping block undoes it")
        tip = node.getbestblockhash()
        node.invalidateblock(trip_hash)
        assert_equal(node.getblockcount(), trip_height - 1)
        assert_equal(node.getp2mrtripwireinfo()["tripped"], False)
        assert_equal(node.gettxoutsetinfo()["txouts"], utxos_before)
        assert_equal(node.testmempoolaccept([later.serialize().hex()])[0]["allowed"], True)
        node.reconsiderblock(trip_hash)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getp2mrtripwireinfo()["height"], trip_height)
        assert_raises_rpc_error(-26, ERR_ECC_DISABLED, node.sendrawtransaction, later.serialize().hex())

        self.log.info("A node that does not enforce P2MR follows the chain")
        self.sync_blocks()
        assert_equal(self.nodes[2].getbestblockhash(), node.getbestblockhash())

    def fund_ecc_spends_for_tripwire(self):
        """Fund again the valid spends through the ECC leaf version: they are invalid once the Tripwire is tripped."""
        cases = [case for case in self.make_cases() if case.ecc and case.error is None]
        funded = self.fund([self.tree.scriptPubKey] * len(cases))
        self.confirm()
        self.ecc_spends_left = [(case, outpoint, spent) for case, (outpoint, spent) in zip(cases, funded)]

    def skip_test_if_missing_module(self):
        # The SHRINCS reference implementation relies on int.to_bytes() defaults
        # that Python 3.11 introduced.
        if sys.version_info < (3, 11):
            raise SkipTest("the SHRINCS signer needs Python 3.11 or later")

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.make_keys()
        self.make_tree()
        self.generate(self.wallet, 10, sync_fun=self.sync_blocks)
        self.generate(node, 100, sync_fun=self.sync_blocks)

        self.test_before_activation()

        self.log.info("Activate P2MR")
        self.generate(node, ACTIVATION_HEIGHT - 1 - node.getblockcount(), sync_fun=self.sync_blocks)
        assert_equal(node.getdeploymentinfo()["deployments"]["p2mr"]["active"], True)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        assert "P2MR" in node.getdeploymentinfo()["script_flags"]

        self.test_cases()
        self.test_depth_zero()
        self.fund_ecc_spends_for_tripwire()
        self.test_tripwire()


if __name__ == '__main__':
    P2MRTest(__file__).main()
