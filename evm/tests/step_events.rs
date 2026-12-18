//! The core announces each fetched opcode. Only a terminal result closes its trace row.
#![cfg(feature = "tracing")]

use std::collections::BTreeMap;
use std::rc::Rc;

use aurora_evm::backend::{MemoryAccount, MemoryBackend, MemoryVicinity};
use aurora_evm::executor::stack::{
    MemoryStackState, PrecompileFailure, PrecompileFn, StackExecutor, StackSubstateMetadata,
};
use aurora_evm::runtime::tracing::{using, Event, EventListener};
use aurora_evm::{
    Capture, Config, Context, ExitError, ExitFatal, ExitReason, ExitSucceed, Opcode, Runtime,
};
use primitive_types::{H160, U256};

#[derive(Default)]
struct Steps {
    // Suspended CALL/CREATE steps remain open while the child executes.
    open: Vec<(Opcode, bool)>,
    completed: Vec<(Opcode, Result<(), ExitReason>)>,
    storage: Vec<Opcode>,
}

impl EventListener for Steps {
    fn event(&mut self, event: Event<'_>) {
        match event {
            Event::Step { opcode, .. } => self.open.push((opcode, false)),
            Event::StepResult {
                result: Err(Capture::Trap(opcode)),
                ..
            } => {
                let step = self.open.last_mut().expect("a handoff needs a step");

                assert_eq!(*step, (*opcode, false));

                step.1 = true;
            }
            Event::StepResult { result, .. } => {
                let (opcode, trapped) = self.open.pop().expect("a result needs a step");

                assert!(!trapped);

                self.completed.push((
                    opcode,
                    result.clone().map_err(|capture| match capture {
                        Capture::Exit(reason) => reason,
                        Capture::Trap(_) => unreachable!(),
                    }),
                ));
            }
            Event::TrapResult { opcode, result } => {
                assert_eq!(self.open.pop(), Some((opcode, true)));

                self.completed.push((opcode, result.map_err(Clone::clone)));
            }
            Event::SLoad { .. } | Event::SStore { .. } => {
                let opcode = if matches!(event, Event::SLoad { .. }) {
                    Opcode::SLOAD
                } else {
                    Opcode::SSTORE
                };

                assert_eq!(self.open.last(), Some(&(opcode, true)));

                self.storage.push(opcode);
            }
        }
    }
}

fn trace(
    config: &Config,
    code: &[u8],
    gas: u64,
    accounts: BTreeMap<H160, MemoryAccount>,
    precompiles: &BTreeMap<H160, PrecompileFn>,
) -> (ExitReason, Steps) {
    let vicinity = MemoryVicinity {
        gas_price: U256::zero(),
        effective_gas_price: U256::zero(),
        origin: H160::zero(),
        chain_id: U256::one(),
        block_hashes: Vec::new(),
        block_number: U256::zero(),
        block_coinbase: H160::zero(),
        block_timestamp: U256::zero(),
        block_difficulty: U256::zero(),
        block_randomness: None,
        block_gas_limit: U256::from(30_000_000),
        block_base_fee_per_gas: U256::zero(),
        blob_gas_price: None,
        blob_hashes: Vec::new(),
    };
    let backend = MemoryBackend::new(&vicinity, accounts);
    let state = MemoryStackState::new(StackSubstateMetadata::new(gas, config), &backend);
    let mut executor = StackExecutor::new_with_precompiles(state, config, precompiles);
    let context = Context {
        address: H160::zero(),
        caller: H160::zero(),
        apparent_value: U256::zero(),
    };
    let mut runtime = Runtime::new(
        Rc::new(code.to_vec()),
        Rc::default(),
        context,
        config.stack_limit,
        config.memory_limit,
    );
    let mut steps = Steps::default();
    let reason = using(&mut steps, || executor.execute(&mut runtime));

    assert!(steps.open.is_empty(), "unclosed steps: {:?}", steps.open);

    (reason, steps)
}

#[test]
fn pricing_errors_close_the_fetched_opcode() {
    for (config, opcode, gas, error) in [
        (Config::prague(), Opcode::JUMPDEST, 0, ExitError::OutOfGas),
        (
            Config::frontier(),
            Opcode::PUSH0,
            100,
            ExitError::InvalidCode(Opcode::PUSH0),
        ),
        (
            Config::prague(),
            Opcode::INVALID,
            100,
            ExitError::DesignatedInvalid,
        ),
    ] {
        let (reason, steps) = trace(
            &config,
            &[opcode.as_u8()],
            gas,
            BTreeMap::new(),
            &BTreeMap::new(),
        );

        assert_eq!(reason, ExitReason::Error(error));
        assert_eq!(steps.completed, [(opcode, Err(reason))]);
    }
}

#[test]
fn end_of_code_has_no_synthetic_step() {
    let config = Config::prague();
    let stopped = ExitReason::Succeed(ExitSucceed::Stopped);

    for (code, expected) in [
        (vec![], vec![]),
        (vec![0x5b], vec![(Opcode::JUMPDEST, Ok(()))]),
        (vec![0x00], vec![(Opcode::STOP, Err(stopped.clone()))]),
    ] {
        let (reason, steps) = trace(&config, &code, 100, BTreeMap::new(), &BTreeMap::new());

        assert_eq!(reason, stopped);
        assert_eq!(steps.completed, expected);
    }
}

#[test]
fn runtime_error_closes_the_trapped_opcode() {
    // ADDRESS succeeds. RETURNDATACOPY then reads one byte from empty return data.
    let code = [0x30, 0x60, 1, 0x5f, 0x5f, 0x3e];
    let (reason, steps) = trace(
        &Config::prague(),
        &code,
        100,
        BTreeMap::new(),
        &BTreeMap::new(),
    );

    assert_eq!(reason, ExitReason::Error(ExitError::OutOfOffset));
    assert_eq!(
        steps.completed,
        [
            (Opcode::ADDRESS, Ok(())),
            (Opcode::PUSH1, Ok(())),
            (Opcode::PUSH0, Ok(())),
            (Opcode::PUSH0, Ok(())),
            (Opcode::RETURNDATACOPY, Err(reason)),
        ]
    );
}

fn call(address: u8) -> Vec<u8> {
    // CALL(gas(), address, 0, 0, 0, 0, 0).
    vec![0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x60, address, 0x5a, 0xf1]
}

#[test]
fn storage_events_belong_to_the_open_runtime_step() {
    // SSTORE(0, 1); SLOAD(0); fall off the end.
    let code = [0x60, 1, 0x5f, 0x55, 0x5f, 0x54];
    let (reason, steps) = trace(
        &Config::prague(),
        &code,
        100_000,
        BTreeMap::new(),
        &BTreeMap::new(),
    );

    assert!(reason.is_succeed());
    assert_eq!(steps.storage, [Opcode::SSTORE, Opcode::SLOAD]);
    assert_eq!(steps.completed.len(), 5);
}

#[test]
fn a_suspended_call_closes_after_the_child_not_at_dispatch() {
    let child = MemoryAccount {
        code: vec![0xfe],
        ..MemoryAccount::default()
    };
    let accounts = BTreeMap::from([(H160::from_low_u64_be(1), child)]);
    let (reason, steps) = trace(
        &Config::prague(),
        &call(1),
        100_000,
        accounts,
        &BTreeMap::new(),
    );

    assert!(reason.is_succeed());
    assert_eq!(steps.completed.last(), Some(&(Opcode::CALL, Ok(()))));
    assert!(matches!(
        steps.completed.iter().rev().nth(1),
        Some((Opcode::INVALID, Err(_)))
    ));
}

#[test]
fn empty_initcode_closes_create_without_a_child_step() {
    let code = [0x5f, 0x5f, 0x5f, 0xf0];
    let (reason, steps) = trace(
        &Config::prague(),
        &code,
        100_000,
        BTreeMap::new(),
        &BTreeMap::new(),
    );

    assert!(reason.is_succeed());
    assert_eq!(
        steps.completed,
        [
            (Opcode::PUSH0, Ok(())),
            (Opcode::PUSH0, Ok(())),
            (Opcode::PUSH0, Ok(())),
            (Opcode::CREATE, Ok(()))
        ]
    );
}

#[test]
fn fatal_closes_each_suspended_ancestor_step() {
    let account = |code| MemoryAccount {
        code,
        ..MemoryAccount::default()
    };
    let accounts = BTreeMap::from([
        (H160::from_low_u64_be(1), account(call(2))),
        (H160::from_low_u64_be(2), account(call(3))),
    ]);
    let fatal: PrecompileFn = |_, _, _, _| {
        Err(PrecompileFailure::Fatal {
            exit_status: ExitFatal::NotSupported,
        })
    };
    let precompiles = BTreeMap::from([(H160::from_low_u64_be(3), fatal)]);
    let (reason, steps) = trace(&Config::prague(), &call(1), 100_000, accounts, &precompiles);
    let terminal_calls: Vec<_> = steps
        .completed
        .into_iter()
        .filter(|(opcode, _)| *opcode == Opcode::CALL)
        .collect();

    assert_eq!(reason, ExitReason::Fatal(ExitFatal::NotSupported));
    assert_eq!(terminal_calls, vec![(Opcode::CALL, Err(reason)); 3]);
}
