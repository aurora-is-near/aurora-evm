//! A reported gas candidate must not change the execution it was derived from.

use std::collections::BTreeMap;

use aurora_evm::backend::{MemoryAccount, MemoryBackend, MemoryVicinity};
use aurora_evm::executor::stack::{MemoryStackState, StackExecutor, StackSubstateMetadata};
use aurora_evm::gasometer::{GasCost, Gasometer, call_transaction_cost};
use aurora_evm::{Config, ExitError, ExitReason, Opcode};
use primitive_types::{H160, H256, U256};

const CALLER: H160 = H160([0xca; 20]);
const PARENT: H160 = H160([0xaa; 20]);
const CHILD: H160 = H160([0xbb; 20]);

// MSTORE(0, result); RETURN(0, 32).
const RETURN_WORD: &[u8] = &[0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3];

fn call(opcode: Opcode, value: u8, gas: u16) -> Vec<u8> {
    let mut code = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, value, 0x73];
    code.extend_from_slice(CHILD.as_bytes());
    code.push(0x61);
    code.extend_from_slice(&gas.to_be_bytes());
    code.push(opcode.as_u8());
    code
}

fn parent_code(opcode: Opcode, value: u8, gas: u16) -> Vec<u8> {
    let mut code = call(opcode, value, gas);
    code.extend_from_slice(RETURN_WORD);
    code
}

fn vicinity() -> MemoryVicinity {
    MemoryVicinity {
        gas_price: U256::one(),
        effective_gas_price: U256::one(),
        origin: CALLER,
        chain_id: U256::one(),
        block_hashes: vec![],
        block_number: U256::one(),
        block_coinbase: H160::zero(),
        block_timestamp: U256::one(),
        block_difficulty: U256::zero(),
        block_randomness: None,
        block_gas_limit: U256::from(30_000_000),
        block_base_fee_per_gas: U256::zero(),
        blob_gas_price: None,
        blob_hashes: vec![],
    }
}

struct Outcome {
    reason: ExitReason,
    gas: u64,
    output: Vec<u8>,
}

fn run(config: &Config, parent: &[u8], child: &[u8], limit: u64) -> Outcome {
    let vicinity = vicinity();
    let account = |code: &[u8]| MemoryAccount {
        nonce: U256::one(),
        balance: U256::from(100),
        code: code.to_vec(),
        storage: BTreeMap::new(),
    };
    let accounts = BTreeMap::from([
        (CALLER, account(&[])),
        (PARENT, account(parent)),
        (CHILD, account(child)),
    ]);
    let backend = MemoryBackend::new(&vicinity, accounts);
    let state = MemoryStackState::new(StackSubstateMetadata::new(limit, config), &backend);
    let mut executor = StackExecutor::new_with_precompiles(state, config, &());
    let (reason, output) =
        executor.transact_call(CALLER, PARENT, U256::zero(), vec![], limit, vec![], vec![]);
    Outcome {
        reason,
        gas: executor.used_gas(),
        output,
    }
}

#[test]
fn estimate_preserves_the_child_sstore_sentry_and_the_parents_live_gas() {
    // The two pushes cost six gas. At SSTORE the no-op write needs more than the stipend.
    let child = [0x60, 0, 0x60, 0, Opcode::SSTORE.as_u8()];

    for (forwarded, success) in [(2306, 0), (2307, 1)] {
        let mut parent = call(Opcode::CALL, 0, forwarded);
        // Return both the child's success flag (word 0) and the parent's GAS (word 1).
        parent.extend_from_slice(&[0x60, 0, 0x52, 0x5a, 0x60, 32, 0x52, 0x60, 64, 0x60, 0, 0xf3]);
        let mut config = Config::prague();
        let execution = run(&config, &parent, &child, 100_000);
        config.estimate = true;
        let estimate = run(&config, &parent, &child, 100_000);

        assert!(execution.reason.is_succeed());
        assert_eq!(execution.output.len(), 64);
        assert_eq!(
            U256::from_big_endian(&execution.output[..32]),
            U256::from(success)
        );
        assert_eq!(estimate.reason, execution.reason);
        assert_eq!(estimate.output, execution.output);
    }
}

#[test]
fn value_call_candidate_covers_the_upfront_charge_before_the_stipend_returns() {
    let parent = parent_code(Opcode::CALL, 1, 0);
    let mut config = Config::prague();
    let execution = run(&config, &parent, &[], 100_000);
    config.estimate = true;
    let estimate = run(&config, &parent, &[], 100_000);
    config.estimate = false;
    let replay = run(&config, &parent, &[], estimate.gas);

    // Intrinsic + seven pushes + cold CALL + value transfer. The unused stipend
    // returns only after this amount is paid; it then covers the 15-gas return logic.
    let upfront = 21_000 + 7 * 3 + 2_600 + 9_000;
    let at_threshold = run(&config, &parent, &[], upfront);
    let below_threshold = run(&config, &parent, &[], upfront - 1);

    assert!(execution.reason.is_succeed());
    assert_eq!(U256::from_big_endian(&execution.output), U256::one());
    assert_eq!(execution.gas, 30_336);
    assert_eq!(estimate.reason, execution.reason);
    assert_eq!(estimate.output, execution.output);
    assert_eq!(estimate.gas, 33_154);
    assert_eq!(replay.reason, execution.reason);
    assert_eq!(replay.output, execution.output);
    assert_eq!(at_threshold.reason, execution.reason);
    assert_eq!(at_threshold.output, execution.output);
    assert_eq!(
        below_threshold.reason,
        ExitReason::Error(ExitError::OutOfGas)
    );
}

#[test]
fn a_strict_frontier_call_can_fail_at_the_reported_candidate() {
    let parent = parent_code(Opcode::CALL, 0, 50_000);
    let mut config = Config::frontier();
    let execution = run(&config, &parent, &[], 100_000);
    config.estimate = true;
    let estimate = run(&config, &parent, &[], 100_000);
    config.estimate = false;
    let replay = run(&config, &parent, &[], estimate.gas);

    // The child spends no gas, but Frontier requires the full explicit request up front.
    assert!(execution.reason.is_succeed());
    assert_eq!(U256::from_big_endian(&execution.output), U256::one());
    assert_eq!(estimate.reason, execution.reason);
    assert_eq!(estimate.output, execution.output);
    assert!(estimate.gas < 21_000 + 7 * 3 + 40 + 50_000);
    assert_eq!(replay.reason, ExitReason::Error(ExitError::OutOfGas));
}

#[test]
fn direct_gasometer_charges_the_sstore_sentry_and_tariff_in_both_modes() {
    let noop = GasCost::SStore {
        original: H256::zero(),
        current: H256::zero(),
        new: H256::zero(),
        target_is_cold: false,
    };

    for estimate in [false, true] {
        let mut config = Config::prague();
        config.estimate = estimate;
        let mut at_stipend = Gasometer::new(2_300, &config);
        let mut above_stipend = Gasometer::new(2_301, &config);

        assert_eq!(
            at_stipend.record_dynamic_cost(noop, None),
            Err(ExitError::OutOfGas)
        );
        assert_eq!(at_stipend.gas(), 0);
        assert_eq!(above_stipend.record_dynamic_cost(noop, None), Ok(()));
        assert_eq!(above_stipend.total_used_gas(), 100);
    }
}

#[test]
fn ordinary_billing_applies_the_floor_after_refunds_but_the_candidate_uses_gross_gas() {
    let vicinity = vicinity();
    let backend = MemoryBackend::new(&vicinity, BTreeMap::new());
    // 300 nonzero bytes: 25,800 intrinsic; 33,000 calldata floor.
    let tx = call_transaction_cost(&[1; 300], &[], 0);

    for (extra_cost, candidate) in [(0, 35_860), (10_200, 38_907)] {
        for (estimate, expected) in [(false, 33_000), (true, candidate)] {
            let mut config = Config::prague();
            config.estimate = estimate;
            let mut metadata = StackSubstateMetadata::new(100_000, &config);
            let meter = metadata.gasometer_mut();
            meter.record_transaction(tx).unwrap();
            meter.record_cost(extra_cost).unwrap();
            meter.record_refund(7_000).unwrap();
            let state = MemoryStackState::new(metadata, &backend);
            let executor = StackExecutor::new_with_precompiles(state, &config, &());

            assert_eq!(executor.used_gas(), expected);
            assert_eq!(executor.gas(), 100_000 - 25_800 - extra_cost);
        }
    }
}

#[test]
fn candidate_rounds_down_and_caps_at_the_root_limit_without_overflow() {
    let vicinity = vicinity();
    let backend = MemoryBackend::new(&vicinity, BTreeMap::new());

    for (gross, stipend, limit) in [
        (62, 0, 100),
        (62, 1, 100),
        (63, 1, 64),
        (u64::MAX / 2, 2_300, u64::MAX),
        (u64::MAX - 1, u64::MAX, u64::MAX),
    ] {
        let mut config = Config::prague();
        config.estimate = true;
        config.call_stipend = stipend;
        let mut metadata = StackSubstateMetadata::new(limit, &config);
        metadata.gasometer_mut().record_cost(gross).unwrap();
        let state = MemoryStackState::new(metadata, &backend);
        let executor = StackExecutor::new_with_precompiles(state, &config, &());
        let expected = ((u128::from(gross) + u128::from(stipend)) * 64 / 63).min(limit.into());

        assert_eq!(u128::from(executor.used_gas()), expected);
        assert_eq!(executor.gas(), limit - gross);
    }
}

#[test]
fn execution_caps_a_refund_at_the_configured_share_of_gross_gas() {
    let vicinity = vicinity();
    let backend = MemoryBackend::new(&vicinity, BTreeMap::new());
    let mut custom = Config::prague();
    custom.max_refund_quotient = 3.try_into().unwrap();

    for (config, expected) in [
        (Config::frontier(), 51),
        (custom, 68),
        (Config::prague(), 81),
    ] {
        let mut metadata = StackSubstateMetadata::new(200, &config);
        metadata.gasometer_mut().record_cost(101).unwrap();
        metadata.gasometer_mut().record_refund(101).unwrap();
        let state = MemoryStackState::new(metadata, &backend);
        let executor = StackExecutor::new_with_precompiles(state, &config, &());

        assert_eq!(executor.used_gas(), expected);
    }
}

#[test]
fn a_value_call_must_fund_its_stipend_from_its_own_charge() {
    for opcode in [Opcode::CALL, Opcode::CALLCODE] {
        for estimate in [false, true] {
            // Frontier charges 40 for the call and 9,000 for transferring value.
            let mut config = Config::frontier();
            config.estimate = estimate;
            config.call_stipend = 9_040;
            let parent = parent_code(opcode, 1, 0);
            let funded = run(&config, &parent, &[], 100_000);
            config.call_stipend += 1;
            let unfunded = run(&config, &parent, &[], 100_000);
            let no_transfer = run(&config, &parent_code(opcode, 0, 0), &[], 100_000);

            assert!(funded.reason.is_succeed());
            assert_eq!(U256::from_big_endian(&funded.output), U256::one());
            assert_eq!(unfunded.reason, ExitReason::Error(ExitError::OutOfGas));
            assert_eq!(unfunded.gas, 100_000);
            assert!(no_transfer.reason.is_succeed());
            assert_eq!(U256::from_big_endian(&no_transfer.output), U256::one());
        }
    }
}
