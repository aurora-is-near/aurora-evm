//! EELS starts protocol calls with empty access sets, unlike ordinary transactions.

use super::*;
use aurora_evm::executor::stack::{PrecompileFn, PrecompileOutput, StackState};
use aurora_evm::{ExitRevert, ExitSucceed, Handler};

const GAS_LIMIT: u64 = 30_000_000;
const SYSTEM_ADDRESS: H160 = {
    let mut address = [0xff; 20];
    address[19] = 0xfe;
    H160(address)
};
const CHILD: H160 = H160([0xdd; 20]);

fn account(code: Vec<u8>) -> MemoryAccount {
    MemoryAccount {
        code,
        nonce: U256::one(),
        ..MemoryAccount::default()
    }
}

/// The address of the first contract that `CONTRACT`, whose nonce is one, creates with `CREATE`.
fn first_created_address(config: &Config) -> H160 {
    let env = vicinity();
    let backend = MemoryBackend::new(&env, BTreeMap::from([(CONTRACT, account(Vec::new()))]));
    let state = MemoryStackState::new(StackSubstateMetadata::new(GAS_LIMIT, config), &backend);
    let executor = StackExecutor::new_with_precompiles(state, config, &());

    executor.create_address(CreateScheme::Legacy { caller: CONTRACT })
}

fn gas(config: &Config, system: bool, code: Vec<u8>, other: Option<(H160, MemoryAccount)>) -> u64 {
    let mut env = vicinity();

    if system {
        env.origin = SYSTEM_ADDRESS;
    }

    let mut accounts = BTreeMap::from([(CONTRACT, account(code))]);
    accounts.extend(other);

    // Identity at 0x04 costs 15 gas for the empty input used here.
    let identity: PrecompileFn = |input, _, _, _| {
        assert_eq!(input, b"");

        let output = PrecompileOutput {
            exit_status: ExitSucceed::Returned,
            output: Vec::new(),
        };
        Ok((output, 15))
    };
    let precompiles = BTreeMap::from([(H160::from_low_u64_be(4), identity)]);
    let backend = MemoryBackend::new(&env, accounts);
    let state = MemoryStackState::new(StackSubstateMetadata::new(GAS_LIMIT, config), &backend);
    let mut executor = StackExecutor::new_with_precompiles(state, config, &precompiles);
    let (reason, _) = if system {
        executor.system_call(SYSTEM_ADDRESS, CONTRACT, Vec::new())
    } else {
        executor.transact_call(
            CALLER,
            CONTRACT,
            U256::zero(),
            Vec::new(),
            GAS_LIMIT,
            Vec::new(),
            Vec::new(),
        )
    };

    assert!(reason.is_succeed(), "{reason:?}");

    executor.used_gas()
}

#[test]
fn only_transactions_prewarm_precompiles_sender_target_and_coinbase() {
    for config in [Config::cancun(), Config::prague(), Config::osaka()] {
        // BALANCE of the same precompile twice, then of CALLER, ADDRESS and COINBASE.
        let code = vec![
            0x60, 4, 0x31, 0x60, 4, 0x31, 0x33, 0x31, 0x30, 0x31, 0x41, 0x31, 0x00,
        ];
        let system = gas(&config, true, code.clone(), None);
        let ordinary = gas(&config, false, code, None);

        // Two PUSH1s and three environment opcodes cost 12 gas in both modes.
        assert_eq!(system, 12 + 4 * 2_600 + 100);
        assert_eq!(ordinary, 21_000 + 12 + 5 * 100);
    }
}

#[test]
fn creation_transactions_prewarm_the_sender_and_the_created_address() {
    let config = Config::osaka();
    let env = vicinity();

    // BALANCE of CALLER, then of ADDRESS.
    let init_code = vec![0x33, 0x31, 0x30, 0x31];

    for create2 in [false, true] {
        let backend = MemoryBackend::new(&env, BTreeMap::new());
        let state = MemoryStackState::new(StackSubstateMetadata::new(GAS_LIMIT, &config), &backend);
        let mut executor = StackExecutor::new_with_precompiles(state, &config, &());
        let (reason, _) = if create2 {
            executor.transact_create2(
                CALLER,
                U256::zero(),
                init_code.clone(),
                H256::zero(),
                GAS_LIMIT,
                Vec::new(),
            )
        } else {
            executor.transact_create(
                CALLER,
                U256::zero(),
                init_code.clone(),
                GAS_LIMIT,
                Vec::new(),
            )
        };

        // Creation costs 53,000, four nonzero initcode bytes 64 and one initcode word 2.
        // Each BALANCE follows an environment opcode that costs 2.
        assert!(reason.is_succeed(), "{reason:?}");
        assert_eq!(executor.used_gas(), 53_000 + 64 + 2 + 2 * (2 + 100));
    }
}

#[test]
fn every_address_access_opcode_finds_a_precompile_cold_only_in_a_system_call() {
    let config = Config::osaka();

    // Each code accesses the identity precompile once. `fixed` is all its gas but the access,
    // `warm` is what the access costs when the address is warm.
    for (code, fixed, warm) in [
        // BALANCE, EXTCODESIZE and EXTCODEHASH: PUSH1 costs 3.
        (vec![0x60, 4, 0x31], 3, 100),
        (vec![0x60, 4, 0x3b], 3, 100),
        (vec![0x60, 4, 0x3f], 3, 100),
        // EXTCODECOPY of zero bytes: three more PUSH0s cost 6.
        (vec![0x5f, 0x5f, 0x5f, 0x60, 4, 0x3c], 9, 100),
        // CALL and CALLCODE with all the gas, no value and no data: five PUSH0s, PUSH1
        // and GAS cost 15, identity costs 15.
        (
            vec![0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x60, 4, 0x5a, 0xf1],
            15 + 15,
            100,
        ),
        (
            vec![0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x60, 4, 0x5a, 0xf2],
            15 + 15,
            100,
        ),
        // DELEGATECALL and STATICCALL take no value: one PUSH0 less.
        (
            vec![0x5f, 0x5f, 0x5f, 0x5f, 0x60, 4, 0x5a, 0xf4],
            13 + 15,
            100,
        ),
        (
            vec![0x5f, 0x5f, 0x5f, 0x5f, 0x60, 4, 0x5a, 0xfa],
            13 + 15,
            100,
        ),
        // SELFDESTRUCT costs 5,000 and adds nothing for a warm beneficiary.
        (vec![0x60, 4, 0xff], 3 + 5_000, 0),
    ] {
        let system = gas(&config, true, code.clone(), None);
        let ordinary = gas(&config, false, code.clone(), None);

        assert_eq!(system, fixed + 2_600, "{code:02x?}");
        assert_eq!(ordinary, 21_000 + fixed + warm, "{code:02x?}");
    }
}

#[test]
fn a_precompile_as_an_eip7702_delegate_is_cold_only_in_a_system_call() {
    let config = Config::osaka();

    // CHILD delegates to the identity precompile. Such a delegation runs no code.
    let mut designator = vec![0xef, 0x01, 0x00];
    designator.extend(H160::from_low_u64_be(4).as_bytes());
    let delegating = (CHILD, account(designator));

    // CALL of CHILD with all the gas, no value and no data.
    let mut code = vec![0x5f; 5];
    code.push(0x73);
    code.extend(CHILD.as_bytes());
    code.extend([0x5a, 0xf1]);
    let system = gas(&config, true, code.clone(), Some(delegating.clone()));
    let ordinary = gas(&config, false, code, Some(delegating));

    // Five PUSH0s, PUSH20 and GAS cost 15. CHILD itself is cold in both modes.
    assert_eq!(system, 15 + 2_600 + 2_600);
    assert_eq!(ordinary, 21_000 + 15 + 2_600 + 100);
}

#[test]
fn create_and_create2_warm_only_the_destination() {
    let config = Config::osaka();

    for (opcode, operands, cost) in [(0xf0, 3, 32_006), (0xf5, 4, 32_008)] {
        // Empty initcode, zero value and (for CREATE2) zero salt. Each PUSH0 costs 2.
        let mut code = vec![0x5f; operands];
        code.push(opcode);

        // Check the two addresses separately: reversing their prices preserves the sum.
        let mut destination = code.clone();
        destination.push(0x31); // BALANCE of the returned address.
        code.extend([0x30, 0x31]); // ADDRESS, BALANCE of the creator.

        assert_eq!(gas(&config, true, destination, None), cost + 100);
        assert_eq!(gas(&config, true, code.clone(), None), cost + 2 + 2_600);
        assert_eq!(gas(&config, false, code, None), 21_000 + cost + 2 + 100);
    }
}

#[test]
fn a_failed_creation_warms_the_destination_unless_the_creator_cannot_fund_it() {
    let config = Config::osaka();
    let destination = first_created_address(&config);

    // A failed CREATE leaves zero on the stack, so BALANCE takes the destination from PUSH20.
    let then_balance = |mut code: Vec<u8>| {
        code.push(0x73);
        code.extend(destination.as_bytes());
        code.push(0x31);
        code
    };

    // The creator has no balance for an endowment of one wei.
    let unfunded = gas(
        &config,
        true,
        then_balance(vec![0x5f, 0x5f, 0x60, 1, 0xf0]),
        None,
    );

    // The destination already has a nonce.
    let collision = gas(
        &config,
        true,
        then_balance(vec![0x5f, 0x5f, 0x5f, 0xf0]),
        Some((destination, account(Vec::new()))),
    );

    // MSTORE puts the initcode `PUSH0 PUSH0 REVERT` at offset 29, CREATE runs it from there.
    let reverted = gas(
        &config,
        true,
        then_balance(vec![
            0x62, 0x5f, 0x5f, 0xfd, 0x5f, 0x52, 0x60, 3, 0x60, 29, 0x5f, 0xf0,
        ]),
        None,
    );

    // A collision consumes the gas forwarded to the creation: all but one 64th.
    let available = GAS_LIMIT - 32_006;
    let forwarded = available - available / 64;

    // The balance check comes before the destination access; the collision check and the
    // initcode come after it. PUSH20 costs 3. The reverting creation costs 19 to set up,
    // 32,002 for CREATE with one initcode word and 4 for the initcode itself.
    assert_eq!(unfunded, 32_007 + 3 + 2_600);
    assert_eq!(collision, 32_006 + forwarded + 3 + 100);
    assert_eq!(reverted, 19 + 32_002 + 4 + 3 + 100);
}

#[test]
fn a_precompile_access_in_a_child_survives_only_a_successful_return() {
    let config = Config::prague();

    for revert in [false, true] {
        let mut child = Vec::new();
        append_test_call(&mut child, H160::from_low_u64_be(4), true, 100);

        if revert {
            child.extend([0x5f, 0x5f, 0xfd]); // REVERT(0, 0).
        }

        let mut parent = Vec::new();
        append_test_call(&mut parent, CHILD, true, 10_000);
        parent.extend([0x60, 4, 0x31]); // BALANCE of the same precompile.
        let used = gas(&config, true, parent, Some((CHILD, account(child))));

        // Each STATICCALL pays for six PUSHes, one memory word and a cold target.
        // Identity costs 15, PUSH1 costs 3, and REVERT needs two extra PUSH0s.
        let common = 2 * (18 + 3 + 2_600) + 15 + 3;

        assert_eq!(used, common + if revert { 4 + 2_600 } else { 100 });
    }
}

#[test]
fn system_call_restores_implicit_precompile_warmth_after_stop_revert_or_error() {
    let config = Config::osaka();
    let mut env = vicinity();
    env.origin = SYSTEM_ADDRESS;
    let probe = H160::from_low_u64_be(1);
    let unused: PrecompileFn = |_, _, _, _| unreachable!("the probe is never called");
    let precompiles = BTreeMap::from([(probe, unused)]);

    for (code, expected) in [
        (vec![0x00], ExitReason::Succeed(ExitSucceed::Stopped)),
        (
            vec![0x5f, 0x5f, 0xfd],
            ExitReason::Revert(ExitRevert::Reverted),
        ),
        (
            vec![0xfe],
            ExitReason::Error(ExitError::InvalidCode(Opcode::INVALID)),
        ),
    ] {
        let backend = MemoryBackend::new(&env, BTreeMap::from([(CONTRACT, account(code))]));
        let state = MemoryStackState::new(StackSubstateMetadata::new(GAS_LIMIT, &config), &backend);
        let mut executor = StackExecutor::new_with_precompiles(state, &config, &precompiles);
        let (reason, _) = executor.system_call(SYSTEM_ADDRESS, CONTRACT, Vec::new());

        // A journaled access would hide a failure to restore the normal precompile rule.
        assert_eq!(reason, expected);
        assert!(executor.state().is_cold(probe));
        assert!(!Handler::is_cold(&mut executor, probe, None));
    }
}

#[test]
fn system_call_restores_implicit_precompile_warmth_when_its_target_is_a_precompile() {
    let config = Config::osaka();
    let mut env = vicinity();
    env.origin = SYSTEM_ADDRESS;
    let target = H160::from_low_u64_be(4);
    let probe = H160::from_low_u64_be(1);
    let stop: PrecompileFn = |_, _, _, _| {
        let output = PrecompileOutput {
            exit_status: ExitSucceed::Stopped,
            output: Vec::new(),
        };
        Ok((output, 15))
    };
    let unused: PrecompileFn = |_, _, _, _| unreachable!("the probe is never called");
    let precompiles = BTreeMap::from([(target, stop), (probe, unused)]);
    let backend = MemoryBackend::new(&env, BTreeMap::new());
    let state = MemoryStackState::new(StackSubstateMetadata::new(GAS_LIMIT, &config), &backend);
    let mut executor = StackExecutor::new_with_precompiles(state, &config, &precompiles);
    let (reason, _) = executor.system_call(SYSTEM_ADDRESS, target, Vec::new());

    // A precompile target exits without running any bytecode, unlike the contracts above.
    assert_eq!(reason, ExitReason::Succeed(ExitSucceed::Stopped));
    assert_eq!(executor.used_gas(), 15);
    assert!(executor.state().is_cold(probe));
    assert!(!Handler::is_cold(&mut executor, probe, None));
}
