//! The classic EEST `blockchain_test` format. A fixture describes a chain, not a single fork.
//!
//! This parser targets the release pinned by CI. It requires `config.network` and
//! `config.chainid` rather than inferring them from older fixture formats.
//!
//! The structs below reject unknown field names, but this is not full schema validation.
//! Serde can also populate structs from positional arrays. Metadata and redundant block
//! views marked with `IgnoredField` are skipped without checking their contents.
//!
//! When updating the pinned release, run `block` over its `blockchain_tests`. An unknown
//! field fails its file; add it to these types.

use super::account_state::AccountsState;
use super::json_utils::{
    IgnoredField, deserialize_bytes_from_str, deserialize_u64_from_str,
    deserialize_u64_from_str_opt, deserialize_u256_from_str, deserialize_u256_from_str_opt,
    strip_0x_prefix,
};
use primitive_types::{H160, H256, U256};
use serde::de::{Error, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;

/// Visit each fixture in file order without collecting the entire file in memory.
///
/// Each visit receives a complete fixture, including all its blocks. Before calling
/// `visit`, the reader checks that the two network fields agree if both are present
/// and that exactly one of `postState` and `postStateHash` is non-null.
///
/// # Errors
/// Returns a JSON or input error, with the fixture name and block index when available.
pub fn read_fixtures(
    reader: impl Read,
    visit: impl FnMut(&str, BlockchainFixture),
) -> serde_json::Result<()> {
    let mut json = serde_json::Deserializer::from_reader(reader);
    json.deserialize_map(FixtureFile(visit))?;
    json.end()
}

/// Read one named fixture at a time. Individual EEST files can exceed 100 MiB.
struct FixtureFile<F>(F);

impl<'de, F: FnMut(&str, BlockchainFixture)> Visitor<'de> for FixtureFile<F> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a map of named EEST blockchain fixtures")
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        while let Some(name) = map.next_key::<String>()? {
            let fixture = map
                .next_value::<BlockchainFixture>()
                .map_err(|err| A::Error::custom(format_args!("{name}: {err}")))?;
            fixture
                .check()
                .map_err(|err| A::Error::custom(format_args!("{name}: {err}")))?;

            self.0(&name, fixture);
        }

        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlockchainFixture {
    /// Deprecated mirror of `config.network` in EEST v20.
    pub network: Option<BlockchainNetwork>,
    pub config: BlockchainConfig,
    pub pre: AccountsState,
    pub genesis_block_header: GenesisHeader,
    #[serde(rename = "genesisRLP", deserialize_with = "deserialize_bytes_from_str")]
    pub genesis_rlp: Vec<u8>,
    #[serde(deserialize_with = "deserialize_blocks")]
    pub blocks: Vec<FixtureBlock>,
    /// The expected final state, supplied instead of `post_state_hash`.
    pub post_state: Option<AccountsState>,
    /// The expected final state root, given instead of the full state.
    pub post_state_hash: Option<H256>,
    #[serde(rename = "lastblockhash")]
    pub last_block_hash: H256,
    #[serde(default)]
    pub seal_engine: IgnoredField,
    #[serde(rename = "_info", default)]
    pub info: IgnoredField,
}

impl BlockchainFixture {
    /// Cross-field rules that the derived field-by-field deserializer cannot express.
    fn check(&self) -> Result<(), &'static str> {
        if self
            .network
            .as_ref()
            .is_some_and(|network| network != &self.config.network)
        {
            return Err("network does not match config.network");
        }
        if self.post_state.is_some() == self.post_state_hash.is_some() {
            return Err("exactly one of postState and postStateHash is required");
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlockchainConfig {
    pub network: BlockchainNetwork,
    #[serde(rename = "chainid", deserialize_with = "deserialize_u64_from_str")]
    pub chain_id: u64,
    #[serde(default)]
    pub blob_schedule: BTreeMap<String, BlobSchedule>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlobSchedule {
    #[serde(deserialize_with = "deserialize_u64_from_str")]
    pub target: u64,
    #[serde(deserialize_with = "deserialize_u64_from_str")]
    pub max: u64,
    #[serde(deserialize_with = "deserialize_u64_from_str")]
    pub base_fee_update_fraction: u64,
}

/// Preserve the exact network name, including transitions and networks the executor cannot run.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct BlockchainNetwork(String);

impl BlockchainNetwork {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Networks handled by the EEST differential in `evm-block-execution`.
    #[must_use]
    pub fn is_supported(&self) -> bool {
        matches!(
            self.as_str(),
            "Cancun"
                | "Prague"
                | "Osaka"
                | "CancunToPragueAtTime15k"
                | "PragueToOsakaAtTime15k"
                | "OsakaToBPO1AtTime15k"
                | "BPO1ToBPO2AtTime15k"
                | "BPO2ToBPO3AtTime15k"
                | "BPO3ToBPO4AtTime15k"
        )
    }
}

/// The expected genesis header, separate from the encoded genesis block.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GenesisHeader {
    pub parent_hash: H256,
    pub uncle_hash: H256,
    pub coinbase: H160,
    pub state_root: H256,
    pub transactions_trie: H256,
    pub receipt_trie: H256,
    #[serde(deserialize_with = "fixed_bytes")]
    pub bloom: [u8; 256],
    #[serde(deserialize_with = "deserialize_u256_from_str")]
    pub difficulty: U256,
    #[serde(deserialize_with = "deserialize_u64_from_str")]
    pub number: u64,
    #[serde(deserialize_with = "deserialize_u64_from_str")]
    pub gas_limit: u64,
    #[serde(deserialize_with = "deserialize_u64_from_str")]
    pub gas_used: u64,
    #[serde(deserialize_with = "deserialize_u64_from_str")]
    pub timestamp: u64,
    #[serde(deserialize_with = "deserialize_bytes_from_str")]
    pub extra_data: Vec<u8>,
    pub mix_hash: H256,
    #[serde(deserialize_with = "fixed_bytes")]
    pub nonce: [u8; 8],
    pub hash: H256,
    #[serde(default, deserialize_with = "deserialize_u256_from_str_opt")]
    pub base_fee_per_gas: Option<U256>,
    pub withdrawals_root: Option<H256>,
    #[serde(default, deserialize_with = "deserialize_u64_from_str_opt")]
    pub blob_gas_used: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_u64_from_str_opt")]
    pub excess_blob_gas: Option<u64>,
    pub parent_beacon_block_root: Option<H256>,
    pub requests_hash: Option<H256>,
    /// EIP-7928, from Amsterdam.
    pub block_access_list_hash: Option<H256>,
    /// EIP-7843, from Amsterdam.
    #[serde(default, deserialize_with = "deserialize_u64_from_str_opt")]
    pub slot_number: Option<u64>,
}

fn fixed_bytes<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
    let encoded = String::deserialize(d)?;
    let mut bytes = [0; N];
    hex::decode_to_slice(strip_0x_prefix(&encoded), &mut bytes).map_err(D::Error::custom)?;
    Ok(bytes)
}

/// The RLP bytes are authoritative, even when deliberately malformed. Skip the redundant
/// JSON views of the block instead of materializing a second copy of its transactions.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FixtureBlock {
    #[serde(deserialize_with = "deserialize_bytes_from_str")]
    pub rlp: Vec<u8>,
    #[serde(default, deserialize_with = "deserialize_exception")]
    pub expect_exception: Option<ExpectedException>,
    #[serde(default, rename = "rlp_decoded")]
    pub rlp_decoded: IgnoredField,
    #[serde(default)]
    pub block_header: IgnoredField,
    #[serde(default, rename = "blocknumber")]
    pub block_number: IgnoredField,
    #[serde(default)]
    pub transactions: IgnoredField,
    #[serde(default)]
    pub uncle_headers: IgnoredField,
    #[serde(default)]
    pub withdrawals: IgnoredField,
    #[serde(default)]
    pub receipts: IgnoredField,
    #[serde(default)]
    pub block_access_list: IgnoredField,
}

/// One or more acceptable rejection reasons for this particular block.
///
/// The parser rejects empty alternatives but does not check the labels against the
/// EELS exception registry or match them to execution errors.
#[derive(Debug)]
pub struct ExpectedException(String);

impl ExpectedException {
    pub fn alternatives(&self) -> impl Iterator<Item = &str> {
        self.0.split('|')
    }
}

/// Only an absent field denotes a valid block. An explicit null is not a rejection reason.
fn deserialize_exception<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<ExpectedException>, D::Error> {
    let exception = ExpectedException(String::deserialize(d)?);

    if exception
        .alternatives()
        .any(|label| label.trim().is_empty())
    {
        return Err(D::Error::custom("empty expectException alternative"));
    }

    Ok(Some(exception))
}

/// Keep the block index in diagnostics without buffering an intermediate JSON tree.
fn deserialize_blocks<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<FixtureBlock>, D::Error> {
    struct Blocks;

    impl<'de> Visitor<'de> for Blocks {
        type Value = Vec<FixtureBlock>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list of blockchain fixture blocks")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut blocks = Vec::new();

            while let Some(block) = seq
                .next_element()
                .map_err(|err| A::Error::custom(format_args!("blocks[{}]: {err}", blocks.len())))?
            {
                blocks.push(block);
            }

            Ok(blocks)
        }
    }

    d.deserialize_seq(Blocks)
}

#[cfg(test)]
mod tests {
    use super::{BlockchainConfig, FixtureBlock};

    #[test]
    fn preserves_opaque_rlp_and_each_rejection_alternative() {
        let block: FixtureBlock = serde_json::from_str(
            r#"{
                "rlp": "0xff00",
                "expectException": "BlockException.INVALID_GASLIMIT|TransactionException.NONCE_MISMATCH_TOO_HIGH"
            }"#,
        )
        .unwrap();
        let exception = block.expect_exception.unwrap();

        assert_eq!(block.rlp, [0xff, 0x00]);
        assert_eq!(
            exception.alternatives().collect::<Vec<_>>(),
            [
                "BlockException.INVALID_GASLIMIT",
                "TransactionException.NONCE_MISMATCH_TOO_HIGH"
            ]
        );
    }

    #[test]
    fn only_a_missing_exception_denotes_a_block_expected_to_be_valid() {
        let block: FixtureBlock = serde_json::from_str(r#"{"rlp":"0x01"}"#).unwrap();

        assert!(block.expect_exception.is_none());

        for invalid in [
            r#"{"rlp":"0x01","expectException":null}"#,
            r#"{"rlp":"0x01","expectException":""}"#,
            r#"{"rlp":"0x01","expectException":"BlockException.INVALID_GASLIMIT|"}"#,
            r#"{"rlp":"0x01","expectedException":"BlockException.INVALID_GASLIMIT"}"#,
        ] {
            let result = serde_json::from_str::<FixtureBlock>(invalid);

            assert!(result.is_err(), "{invalid}");
        }
    }

    #[test]
    fn parses_transition_networks_and_blob_parameters_without_mapping_to_one_fork() {
        let config: BlockchainConfig = serde_json::from_str(
            r#"{
                "network": "BPO2ToBPO3AtTime15k",
                "chainid": "0x0100",
                "blobSchedule": {
                    "BPO3": {"target": "0x0a", "max": "0x10", "baseFeeUpdateFraction": "0x1234"}
                }
            }"#,
        )
        .unwrap();
        let params = &config.blob_schedule["BPO3"];

        assert_eq!(config.network.as_str(), "BPO2ToBPO3AtTime15k");
        assert!(config.network.is_supported());
        assert_eq!(config.chain_id, 256);
        assert_eq!(params.target, 10);
        assert_eq!(params.max, 16);
        assert_eq!(params.base_fee_update_fraction, 0x1234);
    }
}
