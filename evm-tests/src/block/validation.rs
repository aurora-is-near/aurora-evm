//! Validate a single block against the fixture's genesis, without a separate execution engine.

use crate::types::blockchain::BlockchainFixture;
use aurora_evm_block_execution::block::{Block, SenderRecoveryError, UncompressedPublicKey};
use aurora_evm_block_execution::chain_spec::ChainSpec;
use aurora_evm_block_execution::eips::eip1559::BaseFeeParams;
use aurora_evm_block_execution::eips::eip7892::BlobScheduleBlobParams;
use aurora_evm_block_execution::spec::Spec;
use aurora_evm_block_execution::stateless_validation;
use aurora_evm_block_execution::test_utils::witness_of;
use aurora_evm_block_execution::trie::state_root;

/// Select single-block fixtures on a fixed fork that expect success.
/// Skip other scenarios as a whole; never validate just their first block.
pub(super) fn validate(fixture: &BlockchainFixture) -> Option<Result<(), String>> {
    let [block] = fixture.blocks.as_slice() else {
        return None;
    };
    let spec = fixture.config.network.as_str().parse::<Spec>().ok()?;
    if block.expect_exception.is_some()
        || !matches!(spec, Spec::Cancun | Spec::Prague | Spec::Osaka)
    {
        return None;
    }

    let chain = ChainSpec {
        chain_id: fixture.config.chain_id,
        spec,
        hard_forks_timestamps: [(spec, 0)].into(),
        deposit_contract_address: None,
        base_fee_params: BaseFeeParams::ethereum(),
        blob_schedule: BlobScheduleBlobParams::mainnet(),
    };
    Some(validate_block(fixture, &block.rlp, chain))
}

/// EEST supplies signed transactions but no key hints. The validator checks each hint again.
fn recover_public_keys(block: &Block) -> Result<Vec<UncompressedPublicKey>, SenderRecoveryError> {
    block
        .transactions()
        .iter()
        .enumerate()
        .map(|(index, transaction)| transaction.recover_public_key(index))
        .collect()
}

fn validate_block(fixture: &BlockchainFixture, rlp: &[u8], chain: ChainSpec) -> Result<(), String> {
    let genesis =
        Block::decode_exact(&fixture.genesis_rlp).map_err(|e| format!("genesisRLP: {e}"))?;
    if genesis.header.hash_slow() != fixture.genesis_block_header.hash {
        return Err("genesisRLP does not match genesisBlockHeader.hash".into());
    }

    let (root, mut witness) = witness_of(&fixture.pre.to_memory_accounts_state().0);
    if root != genesis.state_root || root != fixture.genesis_block_header.state_root {
        return Err("pre does not match the genesis state root".into());
    }
    witness.headers.push(rlp::encode(&genesis.header).to_vec());

    let block = Block::decode_exact(rlp).map_err(|e| format!("blocks[0].rlp: {e}"))?;
    let keys = recover_public_keys(&block).map_err(|e| format!("blocks[0]: {e}"))?;
    let post_root = block.state_root;
    let output = stateless_validation(block, &keys, witness, chain)
        .map_err(|e| format!("blocks[0]: {e:?}"))?;
    if output.block_hash != fixture.last_block_hash {
        return Err("lastblockhash mismatch".into());
    }

    // Validation already proved that the execution result matches the block's state root.
    // Check that root against the independent expectation supplied by the fixture.
    let expected = match &fixture.post_state {
        Some(state) => state_root(&state.to_memory_accounts_state().0),
        None => fixture.post_state_hash.ok_or("missing postStateHash")?,
    };
    if post_root != expected {
        return Err(format!(
            "post-state root: expected {expected:?}, got {post_root:?}"
        ));
    }
    Ok(())
}
