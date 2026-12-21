//! Public contracts between the transaction host, the stack executor and precompiles.

use std::collections::BTreeMap;

use aurora_evm::backend::{Backend, MemoryAccount, MemoryBackend, MemoryVicinity};
use aurora_evm::executor::stack::{
    MemoryStackState, PrecompileFailure, PrecompileFn, PrecompileHandle, PrecompileOutput,
    PrecompileResult, PrecompileSet, StackExecutor, StackExitKind, StackState,
    StackSubstateMetadata,
};
use aurora_evm::{
    Config, Context, ExitError, ExitReason, ExitRevert, ExitSucceed, Opcode, Runtime,
};
use primitive_types::{H160, H256, U256};

const CALLER: H160 = H160([0xca; 20]);
const CONTRACT: H160 = H160([0xcc; 20]);
const TARGET: H160 = H160([0xaa; 20]);
const LIMIT: u64 = 100_000;
const WORK_GAS: u64 = 17;

fn vicinity() -> MemoryVicinity {
    MemoryVicinity {
        gas_price: U256::zero(),
        effective_gas_price: U256::zero(),
        origin: CALLER,
        chain_id: U256::one(),
        block_hashes: Vec::new(),
        block_number: U256::one(),
        block_coinbase: H160::zero(),
        block_timestamp: U256::zero(),
        block_difficulty: U256::zero(),
        block_gas_limit: U256::from(1_000_000),
        block_base_fee_per_gas: U256::zero(),
        block_randomness: None,
        blob_gas_price: None,
        blob_hashes: Vec::new(),
    }
}

fn runtime(config: &Config, code: Vec<u8>) -> Runtime {
    let context = Context {
        address: CONTRACT,
        caller: CALLER,
        apparent_value: U256::zero(),
    };
    Runtime::new(
        code.into(),
        Vec::new().into(),
        context,
        config.stack_limit,
        config.memory_limit,
    )
}

/// Inspect the adapter's own result before the executor checks the gasometer.
/// Otherwise the executor would mask an adapter that ignored a failed charge.
struct CheckedMap(BTreeMap<H160, PrecompileFn>);

impl PrecompileSet for CheckedMap {
    fn execute(&self, handle: &mut impl PrecompileHandle) -> Option<PrecompileResult> {
        let result = self.0.execute(handle);

        if handle.gas_limit() == Some(WORK_GAS - 1) {
            assert_eq!(result, Some(Err(ExitError::OutOfGas.into())));
        }

        result
    }

    fn is_precompile(&self, address: H160) -> bool {
        self.0.is_precompile(address)
    }
}

#[test]
fn function_precompile_charges_success_once_and_preserves_revert_data() {
    let env = vicinity();
    let config = Config::berlin();
    let sender = MemoryAccount {
        balance: U256::one(),
        ..MemoryAccount::default()
    };
    let backend = MemoryBackend::new(&env, BTreeMap::from([(CALLER, sender)]));
    let function: PrecompileFn = |input, _, _, _| match input {
        [] => Ok((
            PrecompileOutput {
                exit_status: ExitSucceed::Returned,
                output: vec![1],
            },
            WORK_GAS,
        )),
        [0] => Err(PrecompileFailure::Revert {
            exit_status: ExitRevert::Reverted,
            output: vec![2],
        }),
        _ => Err(ExitError::OutOfOffset.into()),
    };
    let precompiles = CheckedMap(BTreeMap::from([(TARGET, function)]));
    let run = |input, gas| {
        let state = MemoryStackState::new(StackSubstateMetadata::new(gas, &config), &backend);
        let mut executor = StackExecutor::new_with_precompiles(state, &config, &precompiles);
        let (reason, output) = executor.transact_call(
            CALLER,
            TARGET,
            U256::one(),
            input,
            gas,
            Vec::new(),
            Vec::new(),
        );
        let balance = executor.state().basic(TARGET).balance;

        assert_eq!(executor.nonce(CALLER), U256::one());

        (reason, output, executor.used_gas(), balance)
    };

    // Only success commits the value transfer. Revert pays for the zero input
    // byte but no precompile work. An exceptional failure burns all remaining gas.
    assert_eq!(
        run(Vec::new(), 21_017),
        (ExitSucceed::Returned.into(), vec![1], 21_017, U256::one())
    );
    assert_eq!(
        run(Vec::new(), 21_016),
        (ExitError::OutOfGas.into(), Vec::new(), 21_016, U256::zero())
    );
    assert_eq!(
        run(vec![0], 22_000),
        (ExitRevert::Reverted.into(), vec![2], 21_004, U256::zero())
    );
    assert_eq!(
        run(vec![1], 22_000),
        (
            ExitError::OutOfOffset.into(),
            Vec::new(),
            22_000,
            U256::zero()
        )
    );
}

#[test]
fn first_access_is_warm_and_dispatch_uses_the_code_address() {
    let env = vicinity();
    let config = Config::berlin();
    let function: PrecompileFn = |input, gas, context, is_static| {
        assert_eq!(input, b"");
        assert_eq!(gas, Some(4096));

        if is_static {
            assert_eq!(context.address, TARGET);
            assert_eq!(context.caller, CONTRACT);
        } else {
            assert_eq!(context.address, CONTRACT);
            assert_eq!(context.caller, CALLER);
        }

        Ok((
            PrecompileOutput {
                exit_status: ExitSucceed::Returned,
                output: vec![0x42],
            },
            WORK_GAS,
        ))
    };
    let precompiles = BTreeMap::from([(TARGET, function)]);

    assert!(precompiles.is_precompile(TARGET));
    assert!(!precompiles.is_precompile(CONTRACT));

    for opcode in [Opcode::DELEGATECALL, Opcode::STATICCALL] {
        // Request one byte of output, then return it. CONTRACT must fall through
        // to bytecode even though its callee is in the precompile set.
        let mut code = vec![0x60, 1, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
        code.extend_from_slice(TARGET.as_bytes());
        code.extend([0x61, 0x10, 0x00, opcode.as_u8()]);
        code.extend([0x50, 0x60, 1, 0x60, 0, 0xf3]);
        let contract = MemoryAccount {
            code,
            ..MemoryAccount::default()
        };
        let backend = MemoryBackend::new(&env, BTreeMap::from([(CONTRACT, contract)]));
        let state = MemoryStackState::new(StackSubstateMetadata::new(LIMIT, &config), &backend);
        let mut executor = StackExecutor::new_with_precompiles(state, &config, &precompiles);
        let (reason, output) = executor.transact_call(
            CALLER,
            CONTRACT,
            U256::zero(),
            Vec::new(),
            LIMIT,
            Vec::new(),
            Vec::new(),
        );

        // Eight PUSHes, one memory word, warm access (EIP-2929), work and POP.
        assert_eq!(reason, ExitSucceed::Returned.into());
        assert_eq!(output, [0x42]);
        assert_eq!(executor.used_gas(), 21_000 + 8 * 3 + 3 + 100 + WORK_GAS + 2);
    }
}

#[test]
fn the_host_owns_the_root_substate_of_a_borrowed_runtime() {
    let env = vicinity();
    let config = Config::prague();
    let backend = MemoryBackend::new(&env, BTreeMap::new());
    let state = MemoryStackState::new(StackSubstateMetadata::new(LIMIT, &config), &backend);
    let mut executor = StackExecutor::new_with_precompiles(state, &config, &());

    // CALL an empty account, store its success flag in slot zero, then REVERT.
    let mut code = vec![0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x73];
    code.extend_from_slice(TARGET.as_bytes());
    code.extend([0x5a, 0xf1, 0x5f, 0x55, 0x5f, 0x5f, 0xfd]);
    let mut runtime = runtime(&config, code);

    // Reserve the frame gas before entering: exit_substate credits the unused part.
    executor
        .state_mut()
        .metadata_mut()
        .gasometer_mut()
        .record_cost(LIMIT)
        .unwrap();
    executor.enter_substate(LIMIT, false);
    let reason = executor.execute(&mut runtime);

    assert_eq!(reason, ExitReason::Revert(ExitRevert::Reverted));
    assert_eq!(executor.state().metadata().depth(), Some(0));
    assert_eq!(
        executor.state().storage(CONTRACT, H256::zero()),
        H256(U256::one().to_big_endian())
    );

    executor.exit_substate(&StackExitKind::Reverted).unwrap();

    assert_eq!(executor.state().metadata().depth(), None);
    assert_eq!(
        executor.state().storage(CONTRACT, H256::zero()),
        H256::zero()
    );
}

#[test]
fn invalid_transactions_do_not_have_uniform_nonce_or_gas_effects() {
    let env = vicinity();
    let config = Config::prague();
    let backend = MemoryBackend::new(&env, BTreeMap::new());
    let run = |create: bool, value, input, limit| {
        let state = MemoryStackState::new(StackSubstateMetadata::new(limit, &config), &backend);
        let mut executor = StackExecutor::new_with_precompiles(state, &config, &());
        let (reason, _) = if create {
            executor.transact_create(CALLER, value, input, limit, Vec::new())
        } else {
            executor.transact_call(CALLER, TARGET, value, input, limit, Vec::new(), Vec::new())
        };

        (reason, executor.nonce(CALLER), executor.used_gas())
    };

    // An unfunded transfer is detected after nonce increment for CALL but before it for CREATE.
    assert_eq!(
        run(false, U256::one(), Vec::new(), LIMIT),
        (ExitError::OutOfFund.into(), U256::one(), 21_000)
    );
    assert_eq!(
        run(true, U256::one(), Vec::new(), LIMIT),
        (ExitError::OutOfFund.into(), U256::zero(), 53_000)
    );

    // A failed intrinsic charge consumes the meter before the nonce changes.
    for create in [false, true] {
        assert_eq!(
            run(create, U256::zero(), Vec::new(), 20_999),
            (ExitError::OutOfGas.into(), U256::zero(), 20_999)
        );
    }

    // Keep the gas limit above the Prague calldata floor (EIP-7623) in both cases.
    // Only the second input exceeds the EIP-3860 size limit.
    assert_eq!(
        run(true, U256::zero(), vec![0; 49_152], 600_000),
        (
            ExitSucceed::Stopped.into(),
            U256::one(),
            21_000 + 10 * 49_152
        )
    );
    assert_eq!(
        run(true, U256::zero(), vec![0; 49_153], 600_000),
        (ExitError::CreateContractLimit.into(), U256::zero(), 600_000)
    );
}

#[cfg(feature = "tracing")]
#[test]
fn nested_runtime_listeners_observe_only_their_own_instructions() {
    use aurora_evm::runtime::tracing::{using, Event, EventListener};

    #[derive(Default)]
    struct Positions(Vec<usize>);

    impl EventListener for Positions {
        fn event(&mut self, event: Event<'_>) {
            if let Event::Step { position, .. } = event {
                self.0.push(*position.as_ref().unwrap());
            }
        }
    }

    let env = vicinity();
    let config = Config::berlin();
    let backend = MemoryBackend::new(&env, BTreeMap::new());
    let run = |code: Vec<u8>| {
        let state = MemoryStackState::new(StackSubstateMetadata::new(LIMIT, &config), &backend);
        let mut executor = StackExecutor::new_with_precompiles(state, &config, &());
        let mut runtime = runtime(&config, code);
        executor.execute(&mut runtime)
    };
    let mut outer = Positions::default();
    let mut inner = Positions::default();
    using(&mut outer, || {
        // PUSH1 1; STOP in the outer scope. JUMPDEST; STOP in the inner scope.
        run(vec![0x60, 1, 0x00]);
        using(&mut inner, || run(vec![0x5b, 0x00]));
        run(vec![0x00]);
    });
    run(vec![0x00]);

    assert_eq!(outer.0, [0, 2, 0]);
    assert_eq!(inner.0, [0, 1]);
}
