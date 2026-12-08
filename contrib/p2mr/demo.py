#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Receive to a Pay-to-Merkle-Root output and spend it through each kind of leaf.

This drives a node of a network where P2MR is active (see doc/p2mr-pqc.md), with
a loaded wallet that has coins, through bitcoin-cli:

    contrib/p2mr/demo.py --cli="build/bin/bitcoin-cli -datadir=<dir>" [--mine-cmd=<command>]

It pays three P2MR outputs of one script tree from the wallet, then spends them
with a SHRINCS signature, a hybrid SHRINCS + P-521 signature and a P-521
signature, back to the wallet. Between the steps it waits for a block, or runs
--mine-cmd to make one.

WARNING: the keys come from fixed strings and the signers are the test-only ones
of the functional test framework. Do not use this on a network of value.
"""
import argparse
import json
import os
import shlex
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "test", "functional"))

from test_framework.crypto import p521  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402
from test_framework.p2mr import (  # noqa: E402
    KEY_TYPE_HYBRID,
    KEY_TYPE_SHRINCS,
    LEAF_VERSION_ECC,
    LEAF_VERSION_PQC,
    ShrincsKey,
    p2mr_construct,
    p2mr_control_block,
    p2mr_sighash,
    pqc_hybrid_pubkey,
    pqc_shrincs_pubkey,
    sign_ecc,
    sign_pqc_hybrid,
    sign_pqc_shrincs,
)
from test_framework.script import CScript, OP_CHECKSIG, SIGHASH_ALL  # noqa: E402

AMOUNT = 100_000
FEE = 10_000


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cli", required=True, help="the bitcoin-cli command, with its options")
    parser.add_argument("--mine-cmd", help="a command that makes a block; without it, wait for one")
    args = parser.parse_args()

    def cli(*params):
        out = subprocess.run(shlex.split(args.cli) + [str(p) for p in params], capture_output=True, text=True)
        if out.returncode != 0:
            sys.exit(f"bitcoin-cli {params[0]} failed: {out.stderr.strip()}")
        try:
            return json.loads(out.stdout)
        except json.JSONDecodeError:
            return out.stdout.strip()

    def next_block():
        height = cli("getblockcount")
        if args.mine_cmd:
            subprocess.run(args.mine_cmd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while cli("getblockcount") == height:
            time.sleep(1)

    tripwire = cli("getp2mrtripwireinfo")
    if not tripwire["active"]:
        sys.exit("P2MR is not active on this network: see doc/p2mr-pqc.md")

    print("Generating keys")
    shrincs_key = ShrincsKey(b"demo shrincs", depth=16)
    hybrid_shrincs_key = ShrincsKey(b"demo hybrid", depth=16)
    p521_seckey, p521_pubkey = p521.generate_key(b"demo p521")
    tree = p2mr_construct([
        ("shrincs", CScript([pqc_shrincs_pubkey(shrincs_key), OP_CHECKSIG]), LEAF_VERSION_PQC),
        ("hybrid", CScript([pqc_hybrid_pubkey(hybrid_shrincs_key, p521_pubkey), OP_CHECKSIG]), LEAF_VERSION_PQC),
        ("p521", CScript([p521_pubkey, OP_CHECKSIG]), LEAF_VERSION_ECC),
    ])
    address = cli("decodescript", tree.scriptPubKey.hex())["address"]
    print(f"P2MR address: {address}")

    signers = {
        "shrincs": lambda sighash: sign_pqc_shrincs(shrincs_key, sighash(KEY_TYPE_SHRINCS), SIGHASH_ALL),
        "hybrid": lambda sighash: sign_pqc_hybrid(hybrid_shrincs_key, p521_seckey, sighash(KEY_TYPE_HYBRID), SIGHASH_ALL),
        "p521": lambda sighash: sign_ecc(p521_seckey, sighash(0), SIGHASH_ALL),
    }
    if tripwire["tripped"]:
        print(f"The Tripwire was tripped at height {tripwire['height']}: not spending through the P-521 leaf")
        del signers["p521"]

    # One payment per leaf to spend through.
    outpoints = []
    for _ in signers:
        txid = cli("sendtoaddress", address, f"{AMOUNT / 100_000_000:.8f}")
        funding = cli("decoderawtransaction", cli("gettransaction", txid)["hex"])
        n, = [vout["n"] for vout in funding["vout"] if vout["scriptPubKey"]["hex"] == tree.scriptPubKey.hex()]
        outpoints.append(COutPoint(int(txid, 16), n))
        print(f"Paid {AMOUNT} sat to it in {txid}")
    print("Waiting for a block")
    next_block()

    spent = CTxOut(AMOUNT, tree.scriptPubKey)
    back = bytes.fromhex(cli("getaddressinfo", cli("getnewaddress"))["scriptPubKey"])
    txids = []
    for (name, signer), outpoint in zip(signers.items(), outpoints):
        leaf = tree.leaves[name]
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(outpoint, nSequence=0xfffffffd)]
        tx.vout = [CTxOut(AMOUNT - FEE, back)]
        sig = signer(lambda key_version: p2mr_sighash(tx, [spent], SIGHASH_ALL, 0, leaf, key_version=key_version))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, bytes(leaf.script), p2mr_control_block(leaf)]
        txid = cli("sendrawtransaction", tx.serialize().hex())
        txids.append(txid)
        print(f"Spent through the {name} leaf in {txid}: a {len(sig)}-byte signature, {tx.get_vsize()} vbytes")
    print("Waiting for a block")
    next_block()
    for txid in txids:
        confirmations = cli("gettransaction", txid)["confirmations"]
        assert confirmations >= 1, f"{txid} is not in a block"
    print(f"All {len(txids)} spends are in a block")


if __name__ == "__main__":
    main()
