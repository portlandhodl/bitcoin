// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <core_io.h>
#include <crypto/p521.h>
#include <crypto/sha512.h>
#include <key_io.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/p2mr.h>
#include <script/script_error.h>
#include <script/solver.h>
#include <streams.h>
#include <test/data/p2mr_script_vectors.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <optional>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(p2mr_tests, BasicTestingSetup)

namespace {
/** The script error of a spend under some flags, or nothing if it is valid. */
std::optional<std::string> ScriptResult(const CTransaction& tx, const CTxOut& prevout, script_verify_flags flags)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{prevout});
    ScriptError serror;
    const bool ok{VerifyScript(tx.vin[0].scriptSig, prevout.scriptPubKey, &tx.vin[0].scriptWitness, flags, TransactionSignatureChecker{&tx, 0, prevout.nValue, txdata, MissingDataBehavior::ASSERT_FAIL}, &serror)};
    BOOST_CHECK_EQUAL(ok, serror == SCRIPT_ERR_OK);
    if (ok) return std::nullopt;
    return ScriptErrorString(serror);
}

std::optional<std::string> OptionalString(const UniValue& value)
{
    if (value.isNull()) return std::nullopt;
    return value.get_str();
}

const script_verify_flags CONSENSUS_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_NULLDUMMY | SCRIPT_VERIFY_TAPROOT};
} // namespace

// The vectors are the spends of test/functional/feature_p2mr.py, which were checked
// against a node there: run it with TEST_DUMP_DIR set to make them again.
BOOST_AUTO_TEST_CASE(script_vectors)
{
    const UniValue vectors{read_json(json_tests::p2mr_script_vectors)};
    size_t valid{0}, ecc{0};
    for (const UniValue& vec : vectors.getValues()) {
        const std::string comment{vec["comment"].get_str()};
        CMutableTransaction mtx;
        BOOST_REQUIRE_MESSAGE(DecodeHexTx(mtx, vec["tx"].get_str()), comment);
        const CTransaction tx{mtx};
        CTxOut prevout;
        SpanReader{ParseHex(vec["prevout"].get_str())} >> prevout;
        const auto error{OptionalString(vec["error"])};
        const auto standard_error{OptionalString(vec["standard_error"])};
        const bool is_ecc{vec["ecc"].get_bool()};
        valid += !error;
        ecc += is_ecc;

        // Where P2MR is not active, anyone can spend the output, in a block only.
        BOOST_CHECK_MESSAGE(!ScriptResult(tx, prevout, CONSENSUS_FLAGS), comment);
        BOOST_CHECK_MESSAGE(ScriptResult(tx, prevout, STANDARD_SCRIPT_VERIFY_FLAGS) == ScriptErrorString(SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM), comment);
        // P2MR as a consensus rule, and with the standardness rules.
        BOOST_CHECK_MESSAGE(ScriptResult(tx, prevout, CONSENSUS_FLAGS | SCRIPT_VERIFY_P2MR) == error, comment);
        BOOST_CHECK_MESSAGE(ScriptResult(tx, prevout, STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR) == standard_error, comment);
        // Once the Tripwire is tripped, every spend through the ECC leaf version fails, and nothing else changes.
        const auto disabled{ScriptResult(tx, prevout, CONSENSUS_FLAGS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_P2MR_ECC_DISABLED)};
        if (is_ecc) {
            BOOST_CHECK_MESSAGE(disabled == ScriptErrorString(SCRIPT_ERR_P2MR_ECC_DISABLED), comment);
            BOOST_CHECK_MESSAGE(MaySpendP2MREccLeaf(tx), comment);
        } else {
            BOOST_CHECK_MESSAGE(disabled == error, comment);
        }
        // The flag does nothing without the P2MR rules.
        BOOST_CHECK_MESSAGE(!ScriptResult(tx, prevout, CONSENSUS_FLAGS | SCRIPT_VERIFY_P2MR_ECC_DISABLED), comment);

        // The outputs are P2MR outputs, with a bech32m address of witness version 2.
        std::vector<std::vector<unsigned char>> solutions;
        BOOST_CHECK(Solver(prevout.scriptPubKey, solutions) == TxoutType::WITNESS_V2_P2MR);
        CTxDestination dest;
        BOOST_CHECK(ExtractDestination(prevout.scriptPubKey, dest));
        BOOST_CHECK(GetScriptForDestination(dest) == prevout.scriptPubKey);
    }
    BOOST_CHECK_GE(vectors.size(), 80U);
    BOOST_CHECK_GE(valid, 25U);
    BOOST_CHECK_GE(ecc, 20U);
}

BOOST_AUTO_TEST_CASE(address)
{
    // The example address of BIP 360.
    SelectParams(ChainType::MAIN);
    const std::string address{"bc1zzmv50jjgxxhww6ve4g5zpewrkjqhr06fyujpm20tuezdlxmfphcqfc80ve"};
    const CTxDestination dest{DecodeDestination(address)};
    BOOST_REQUIRE(IsValidDestination(dest));
    const CScript script{GetScriptForDestination(dest)};
    BOOST_CHECK_EQUAL(script.size(), 34U);
    BOOST_CHECK_EQUAL(script[0], OP_2);
    std::vector<std::vector<unsigned char>> solutions;
    BOOST_CHECK(Solver(script, solutions) == TxoutType::WITNESS_V2_P2MR);
    BOOST_CHECK_EQUAL(GetTxnOutputType(TxoutType::WITNESS_V2_P2MR), "witness_v2_p2mr");
    CTxDestination extracted;
    BOOST_CHECK(ExtractDestination(script, extracted));
    BOOST_CHECK_EQUAL(EncodeDestination(extracted), address);
    // Other sizes of witness v2 programs are not P2MR.
    BOOST_CHECK(Solver(CScript{} << OP_2 << std::vector<unsigned char>(20), solutions) == TxoutType::WITNESS_UNKNOWN);
    SelectParams(ChainType::REGTEST);
}

BOOST_AUTO_TEST_CASE(tripwire)
{
    // The key is the first of SHA512("P2MR/Tripwire/P-521" || i) that is on the curve.
    std::optional<std::vector<unsigned char>> nums;
    for (unsigned char i = 0; !nums; ++i) {
        const std::string tag{"P2MR/Tripwire/P-521"};
        std::vector<unsigned char> candidate(p521::PUBKEY_SIZE, 0);
        CSHA512().Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size()).Write(&i, 1).Finalize(candidate.data() + 2);
        if (p521::IsValidPubKey(candidate)) nums = candidate;
    }
    BOOST_CHECK(std::ranges::equal(*nums, P2MR_TRIPWIRE_NUMS_KEY));

    // It is the Tripwire of every network, unless the test option replaces it.
    const CScript script{GetP2MRTripwireScript(P2MR_TRIPWIRE_NUMS_KEY)};
    BOOST_CHECK_EQUAL(script.size(), 34U);
    BOOST_CHECK_EQUAL(script[0], OP_2);
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST}) {
        const auto params{CreateChainParams(*m_node.args, chain)};
        BOOST_CHECK(std::ranges::equal(params->GetConsensus().p2mr_tripwire_script, script));
        // P2MR is not active on any network by default.
        BOOST_CHECK_EQUAL(params->GetConsensus().P2MRHeight, std::numeric_limits<int>::max());
    }
    // The script is a tree of two leaves "<key> OP_CHECKSIG" of the ECC leaf version.
    const CScript leaf{CScript{} << std::vector<unsigned char>{P2MR_TRIPWIRE_NUMS_KEY.begin(), P2MR_TRIPWIRE_NUMS_KEY.end()} << OP_CHECKSIG};
    const uint256 leaf_hash{ComputeTapleafHash(P2MR_LEAF_ECC, leaf)};
    std::vector<unsigned char> control{P2MR_LEAF_ECC | 1};
    control.insert(control.end(), leaf_hash.begin(), leaf_hash.end());
    BOOST_CHECK(std::ranges::equal(ComputeP2MRMerkleRoot(control, leaf_hash), std::span{script}.subspan(2)));

    // The marker of a tripped Tripwire is an outpoint of no transaction.
    BOOST_CHECK_EQUAL(GetP2MRTripwireMarker().n, 0U);
    BOOST_CHECK(!GetP2MRTripwireMarker().hash.IsNull());
}

BOOST_AUTO_TEST_CASE(may_spend_ecc_leaf)
{
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    auto& stack{mtx.vin[0].scriptWitness.stack};
    BOOST_CHECK(!MaySpendP2MREccLeaf(CTransaction{mtx}));
    stack = {{}, {P2MR_LEAF_ECC | 1}};
    BOOST_CHECK(MaySpendP2MREccLeaf(CTransaction{mtx}));
    stack = {{}, std::vector<unsigned char>(65, P2MR_LEAF_ECC)};
    BOOST_CHECK(MaySpendP2MREccLeaf(CTransaction{mtx}));
    // With an annex.
    stack.push_back({ANNEX_TAG});
    BOOST_CHECK(MaySpendP2MREccLeaf(CTransaction{mtx}));
    // Another leaf version, a control block of another size, and a single element.
    stack = {{}, {P2MR_LEAF_PQC | 1}};
    BOOST_CHECK(!MaySpendP2MREccLeaf(CTransaction{mtx}));
    stack = {{}, std::vector<unsigned char>(64, P2MR_LEAF_ECC)};
    BOOST_CHECK(!MaySpendP2MREccLeaf(CTransaction{mtx}));
    stack = {{P2MR_LEAF_ECC | 1}};
    BOOST_CHECK(!MaySpendP2MREccLeaf(CTransaction{mtx}));
}

BOOST_AUTO_TEST_SUITE_END()
