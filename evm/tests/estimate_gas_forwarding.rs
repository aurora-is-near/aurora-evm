//! The transaction-level estimate must not change the gas forwarded by CALL, CREATE or precompiles.

use std::collections::BTreeMap;

use aurora_evm::backend::{MemoryAccount, MemoryBackend, MemoryVicinity};
use aurora_evm::executor::stack::{
    MemoryStackState, PrecompileFailure, PrecompileHandle, PrecompileOutput, PrecompileSet,
    StackExecutor, StackSubstateMetadata,
};
use aurora_evm::{Config, ExitReason, ExitSucceed, Opcode};
use primitive_types::{H160, U256};

const CALLER: H160 = H160([0xca; 20]);
const PROBER: H160 = H160([0xc1; 20]);
const TARGET: H160 = H160([0xc2; 20]);
/// The precompile forwarding its available gas to `TARGET`.
const FORWARDER: H160 = H160([0xf0; 20]);
const INTRINSIC_GAS: u64 = 21_000;
const CALL_PUSH_GAS: u64 = 7 * 3;
const COLD_CALL_GAS: u64 = 2600;
// GAS; PUSH0; MSTORE; PUSH1 32; PUSH0; RETURN. GAS costs two before it is observed.
const RETURN_GAS: [u8; 7] = [0x5a, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3];
// PUSH1 32; PUSH0; RETURN.
const RETURN_WORD: [u8; 4] = [0x60, 32, 0x5f, 0xf3];

fn expected_estimate(gross: u64, limit: u64) -> u64 {
    ((gross + Config::prague().call_stipend) * 64 / 63).min(limit)
}

fn push2(code: &mut Vec<u8>, value: u16) {
    code.push(Opcode::PUSH2.as_u8());
    code.extend_from_slice(&value.to_be_bytes());
}

/// Pushes all CALL operands except the gas, with no value or input.
fn push_call_operands(code: &mut Vec<u8>, output_len: u16) {
    push2(code, output_len);

    for _ in 0..4 {
        push2(code, 0);
    }

    code.push(Opcode::PUSH20.as_u8());
    code.extend_from_slice(TARGET.as_bytes());
}

/// Calls TARGET and returns its output word from memory.
fn call_code(gas: u16) -> Vec<u8> {
    let mut code = Vec::new();
    push_call_operands(&mut code, 32);
    push2(&mut code, gas);
    code.push(Opcode::CALL.as_u8());
    code.extend_from_slice(&RETURN_WORD);
    code
}

/// `PROBER`'s code: `count` calls of `TARGET`, each explicitly offering no gas.
fn zero_gas_calls_code(count: u64) -> Vec<u8> {
    let mut code = Vec::new();

    for _ in 0..count {
        push_call_operands(&mut code, 0);
        push2(&mut code, 0);
        code.extend_from_slice(&[Opcode::CALL.as_u8(), Opcode::POP.as_u8()]);
    }

    code.push(Opcode::STOP.as_u8());
    code
}

/// Deploys the initial GAS reading as runtime code, then returns that word.
fn create_code() -> Vec<u8> {
    let mut code = vec![Opcode::PUSH7.as_u8()];
    code.extend_from_slice(&RETURN_GAS);
    // MSTORE(0, init_code); CREATE(0, 25, 7).
    code.extend_from_slice(&[0x5f, 0x52, 0x60, 7, 0x60, 25, 0x5f, 0xf0]);
    // EXTCODECOPY(created_address, 0, 0, 32).
    code.extend_from_slice(&[0x60, 32, 0x5f, 0x5f, 0x83, 0x3c]);
    code.extend_from_slice(&RETURN_WORD);
    code
}

/// A precompile calling `TARGET` with no explicit gas limit, as a host's precompile forwards
/// its available gas; it returns the outcome of the subcall.
struct Forwarder;

impl PrecompileSet for Forwarder {
    fn execute(
        &self,
        handle: &mut impl PrecompileHandle,
    ) -> Option<Result<PrecompileOutput, PrecompileFailure>> {
        if handle.code_address() != FORWARDER {
            return None;
        }

        let context = handle.context().clone();
        let (reason, output) = handle.call(TARGET, None, Vec::new(), None, false, &context);

        Some(match reason {
            ExitReason::Succeed(_) => Ok(PrecompileOutput {
                exit_status: ExitSucceed::Returned,
                output,
            }),
            ExitReason::Error(exit_status) => Err(PrecompileFailure::Error { exit_status }),
            ExitReason::Revert(exit_status) => Err(PrecompileFailure::Revert {
                exit_status,
                output,
            }),
            ExitReason::Fatal(exit_status) => Err(PrecompileFailure::Fatal { exit_status }),
        })
    }

    fn is_precompile(&self, address: H160) -> bool {
        address == FORWARDER
    }
}

/// Runs a call from `CALLER` to `to` with `gas_limit`, with `prober_code` at `PROBER`,
/// `target_code` at `TARGET` and `precompiles` serving the precompile addresses; returns the
/// exit reason, reported gas and output.
fn execute_with(
    estimate: bool,
    to: H160,
    prober_code: Vec<u8>,
    target_code: Vec<u8>,
    gas_limit: u64,
    precompiles: &impl PrecompileSet,
) -> (ExitReason, u64, Vec<u8>) {
    let mut config = Config::prague();
    config.estimate = estimate;
    let vicinity = MemoryVicinity {
        gas_price: U256::one(),
        effective_gas_price: U256::one(),
        origin: CALLER,
        chain_id: U256::one(),
        block_hashes: Vec::new(),
        block_number: U256::one(),
        block_coinbase: H160::zero(),
        block_timestamp: U256::one(),
        block_difficulty: U256::zero(),
        block_randomness: None,
        block_gas_limit: U256::from(30_000_000),
        block_base_fee_per_gas: U256::zero(),
        blob_gas_price: None,
        blob_hashes: Vec::new(),
    };
    let account = |code: Vec<u8>| MemoryAccount {
        nonce: U256::one(),
        balance: U256::zero(),
        storage: BTreeMap::new(),
        code,
    };
    let accounts = BTreeMap::from([
        (CALLER, account(Vec::new())),
        (PROBER, account(prober_code)),
        (TARGET, account(target_code)),
    ]);
    let backend = MemoryBackend::new(&vicinity, accounts);
    let state = MemoryStackState::new(StackSubstateMetadata::new(gas_limit, &config), &backend);
    let mut executor = StackExecutor::new_with_precompiles(state, &config, precompiles);
    let (reason, output) = executor.transact_call(
        CALLER,
        to,
        U256::zero(),
        Vec::new(),
        gas_limit,
        Vec::new(),
        Vec::new(),
    );

    (reason, executor.used_gas(), output)
}

/// Runs `prober_code` as `PROBER`, called by `CALLER` with `gas_limit`, with `target_code` at
/// `TARGET` and no precompiles.
fn execute(
    estimate: bool,
    prober_code: Vec<u8>,
    target_code: Vec<u8>,
    gas_limit: u64,
) -> (ExitReason, u64, Vec<u8>) {
    execute_with(estimate, PROBER, prober_code, target_code, gas_limit, &())
}

#[test]
fn call_forwards_the_same_capped_request_in_both_modes() {
    // CALL expands memory by one word for the output.
    let base_cost = INTRINSIC_GAS + CALL_PUSH_GAS + COLD_CALL_GAS + 3;

    for (remaining, requested) in [
        (63, u16::MAX),
        (64, u16::MAX),
        (65, u16::MAX),
        (66_000, u16::MAX),
        (66_000, 60_000),
    ] {
        let gas_limit = base_cost + remaining;
        let forwarded = u64::from(requested).min(remaining - remaining / 64);
        let normal = execute(false, call_code(requested), RETURN_GAS.to_vec(), gas_limit);
        let estimate = execute(true, call_code(requested), RETURN_GAS.to_vec(), gas_limit);

        assert!(normal.0.is_succeed(), "{:?}", normal.0);
        assert_eq!(U256::from_big_endian(&normal.2), U256::from(forwarded - 2));
        assert_eq!(estimate.0, normal.0);
        assert_eq!(estimate.2, normal.2);
        assert_eq!(estimate.1, expected_estimate(normal.1, gas_limit));
    }
}

#[test]
fn repeated_zero_gas_calls_receive_one_transaction_allowance() {
    const CALLS: u64 = 65;
    const POP_GAS: u64 = 2;
    const WARM_CALL_GAS: u64 = 100;
    let stop = vec![Opcode::STOP.as_u8()];

    // Only the first CALL finds TARGET cold. None forwards any gas.
    let needed = INTRINSIC_GAS
        + CALLS * (CALL_PUSH_GAS + POP_GAS)
        + COLD_CALL_GAS
        + (CALLS - 1) * WARM_CALL_GAS;

    for gas_limit in [needed, 100_000, 30_000_000] {
        let normal = execute(false, zero_gas_calls_code(CALLS), stop.clone(), gas_limit);
        let estimate = execute(true, zero_gas_calls_code(CALLS), stop.clone(), gas_limit);

        assert!(normal.0.is_succeed(), "{:?}", normal.0);
        assert_eq!(normal.1, needed);
        assert_eq!(estimate.0, normal.0);
        assert_eq!(estimate.1, expected_estimate(needed, gas_limit));
    }

    // One gas less cannot pay for the last POP.
    let (reason, _, _) = execute(false, zero_gas_calls_code(CALLS), stop, needed - 1);

    assert!(reason.is_error(), "{reason:?}");
}

#[test]
fn create_forwards_the_same_gas_to_init_code_in_both_modes() {
    // PUSH7, PUSH0, MSTORE with one new word, PUSH1, PUSH1, PUSH0.
    let setup_gas = 3 + 2 + 6 + 3 + 3 + 2;
    // CREATE plus the EIP-3860 charge for one initcode word.
    let create_gas = 32_000 + 2;
    let remaining = 66_000;
    let gas_limit = INTRINSIC_GAS + setup_gas + create_gas + remaining;
    let forwarded = remaining - remaining / 64;
    let normal = execute(false, create_code(), Vec::new(), gas_limit);
    let estimate = execute(true, create_code(), Vec::new(), gas_limit);

    assert!(normal.0.is_succeed(), "{:?}", normal.0);
    assert_eq!(U256::from_big_endian(&normal.2), U256::from(forwarded - 2));
    assert_eq!(estimate.0, normal.0);
    assert_eq!(estimate.2, normal.2);
    assert_eq!(estimate.1, expected_estimate(normal.1, gas_limit));
}

#[test]
fn precompile_forwards_the_same_gas_to_its_callee_in_both_modes() {
    let gas_limit = 100_000;
    let remaining = gas_limit - INTRINSIC_GAS - COLD_CALL_GAS;
    let forwarded = remaining - remaining / 64;
    let run = |estimate| {
        execute_with(
            estimate,
            FORWARDER,
            Vec::new(),
            RETURN_GAS.to_vec(),
            gas_limit,
            &Forwarder,
        )
    };
    let normal = run(false);
    let estimate = run(true);

    assert!(normal.0.is_succeed(), "{:?}", normal.0);
    assert_eq!(U256::from_big_endian(&normal.2), U256::from(forwarded - 2));
    assert_eq!(estimate.0, normal.0);
    assert_eq!(estimate.2, normal.2);
    assert_eq!(estimate.1, expected_estimate(normal.1, gas_limit));
}
