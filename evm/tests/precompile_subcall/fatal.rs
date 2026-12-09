use super::{
    Backend, CALLER, Config, Context, DELEGATE, ExitError, ExitReason, ExitSucceed, H160, H256,
    MemoryAccount, MemoryBackend, MemoryStackState, Opcode, PROBER, PrecompileFailure,
    PrecompileHandle, PrecompileOutput, PrecompileResult, PrecompileSet, SUBCALLER, StackExecutor,
    StackState, StackSubstateMetadata, TARGET, U256, push_call, vicinity,
};
use aurora_evm::ExitFatal;
use aurora_evm::backend::Apply;
use std::collections::BTreeMap;

const GAS_LIMIT: u64 = 300_000;

/// DELEGATE fails fatally. SUBCALLER tries to ignore it, directly or through TARGET's bytecode.
struct FatalHost {
    subcall_to: H160,
    ignore_with_success: bool,
}

impl PrecompileSet for FatalHost {
    fn is_precompile(&self, address: H160) -> bool {
        address == DELEGATE || address == SUBCALLER
    }

    fn execute(&self, handle: &mut impl PrecompileHandle) -> Option<PrecompileResult> {
        if handle.code_address() == DELEGATE {
            return Some(Err(PrecompileFailure::Fatal {
                exit_status: ExitFatal::NotSupported,
            }));
        }

        if handle.code_address() != SUBCALLER {
            return None;
        }

        let context = Context {
            address: self.subcall_to,
            caller: SUBCALLER,
            apparent_value: U256::zero(),
        };
        let (reason, _) = handle.call(self.subcall_to, None, vec![], None, false, &context);

        assert_eq!(reason, ExitReason::Fatal(ExitFatal::NotSupported));
        assert_eq!(handle.remaining_gas(), 0);

        let (retry, _) = handle.call(CALLER, None, vec![], None, false, &context);

        assert_eq!(retry, reason);
        assert_eq!(
            handle.log(SUBCALLER, vec![], vec![]),
            Err(ExitError::OutOfGas)
        );
        assert_eq!(handle.record_cost(0), Err(ExitError::OutOfGas));
        assert_eq!(
            handle.record_external_cost(Some(0), None, None),
            Err(ExitError::OutOfGas)
        );

        self.ignore_with_success.then(|| {
            Ok(PrecompileOutput {
                exit_status: ExitSucceed::Stopped,
                output: vec![0x42],
            })
        })
    }
}

/// SSTORE(0, 1); LOG0(0, 0). Both effects must vanish with the frame.
const FRAME_EFFECTS: &[u8] = &[0x60, 1, 0x5f, 0x55, 0x5f, 0x5f, 0xa0];

fn call_code(target: H160) -> Vec<u8> {
    let mut code = FRAME_EFFECTS.to_vec();
    push_call(&mut code, Opcode::CALL, target);
    code
}

fn create_code(init: &[u8]) -> Vec<u8> {
    let mut code = FRAME_EFFECTS.to_vec();
    let len = u8::try_from(init.len()).unwrap();
    let start = u8::try_from(code.len() + 12).unwrap();
    // CODECOPY(0, start, len); CREATE(0, 0, len); STOP; <init>.
    code.extend_from_slice(&[
        0x60, len, 0x60, start, 0x5f, 0x39, 0x60, len, 0x5f, 0x5f, 0xf0, 0,
    ]);
    code.extend_from_slice(init);
    code
}

fn check_unwind(code: Vec<u8>, host: &FatalHost) {
    let vicinity = vicinity();
    let account = |code| MemoryAccount {
        code,
        ..MemoryAccount::default()
    };
    let accounts = BTreeMap::from([
        (CALLER, account(vec![])),
        (PROBER, account(code)),
        (TARGET, account(call_code(DELEGATE))),
    ]);
    let config = Config::prague();
    let backend = MemoryBackend::new(&vicinity, accounts);
    let state = MemoryStackState::new(StackSubstateMetadata::new(GAS_LIMIT, &config), &backend);
    let mut executor = StackExecutor::new_with_precompiles(state, &config, host);
    let (reason, output) = executor.transact_call(
        CALLER,
        PROBER,
        U256::zero(),
        vec![],
        GAS_LIMIT,
        vec![],
        vec![],
    );

    assert_eq!(reason, ExitReason::Fatal(ExitFatal::NotSupported));
    assert_eq!(output, Vec::<u8>::new());
    assert_eq!(executor.used_gas(), GAS_LIMIT);
    assert_eq!(executor.state().metadata().depth(), None);
    assert_eq!(executor.state().storage(PROBER, H256::zero()), H256::zero());
    assert_eq!(executor.state().storage(TARGET, H256::zero()), H256::zero());

    let (changes, logs) = executor.into_state().deconstruct();
    let changes: Vec<_> = changes.into_iter().collect();

    // Only the transaction nonce, which was incremented outside the call frame, survives.
    assert!(
        matches!(&changes[..], [Apply::Modify { address, basic, .. }]
        if *address == CALLER && basic.nonce == U256::one())
    );
    assert_eq!(logs.into_iter().count(), 0);
}

#[test]
fn fatal_unwinds_suspended_calls_and_creations() {
    let host = FatalHost {
        subcall_to: DELEGATE,
        ignore_with_success: true,
    };
    check_unwind(call_code(TARGET), &host);
    check_unwind(create_code(&call_code(DELEGATE)), &host);
}

#[test]
fn a_precompile_cannot_ignore_a_direct_or_interpreted_fatal_subcall() {
    for subcall_to in [DELEGATE, TARGET] {
        for ignore_with_success in [true, false] {
            let host = FatalHost {
                subcall_to,
                ignore_with_success,
            };
            check_unwind(call_code(SUBCALLER), &host);
        }
    }
}

#[test]
fn borrowed_runtime_stays_halted_without_discarding_its_callers_substate() {
    let vicinity = vicinity();
    let target = MemoryAccount {
        code: call_code(DELEGATE),
        ..MemoryAccount::default()
    };
    let backend = MemoryBackend::new(&vicinity, BTreeMap::from([(TARGET, target)]));
    let config = Config::prague();
    let state = MemoryStackState::new(StackSubstateMetadata::new(GAS_LIMIT, &config), &backend);
    let host = FatalHost {
        subcall_to: DELEGATE,
        ignore_with_success: true,
    };
    let mut executor = StackExecutor::new_with_precompiles(state, &config, &host);
    executor.enter_substate(GAS_LIMIT, false);
    let context = Context {
        address: PROBER,
        caller: CALLER,
        apparent_value: U256::zero(),
    };
    let mut runtime = aurora_evm::Runtime::new(
        call_code(TARGET).into(),
        vec![].into(),
        context,
        config.stack_limit,
        config.memory_limit,
    );
    let reason = executor.execute(&mut runtime);

    assert_eq!(reason, ExitReason::Fatal(ExitFatal::NotSupported));
    assert_eq!(runtime.machine().position(), &Err(reason.clone()));
    assert!(runtime.machine().stack().is_empty());
    assert_eq!(executor.state().metadata().depth(), Some(0));
    assert_eq!(
        executor.state().storage(PROBER, H256::zero()),
        H256::from_low_u64_be(1)
    );
    assert_eq!(executor.execute(&mut runtime), reason);
}

#[cfg(feature = "tracing")]
#[test]
fn fatal_closes_each_open_call_or_creation_once() {
    use aurora_evm::tracing::{Event, EventListener, using};

    #[derive(Default)]
    struct Frames(Vec<&'static str>);

    impl EventListener for Frames {
        fn event(&mut self, event: Event<'_>) {
            match event {
                Event::Call { .. } => self.0.push("call"),
                Event::Create { .. } => self.0.push("create"),
                Event::FrameGasSettled {
                    gas_limit,
                    gas_left,
                } => {
                    assert!(gas_limit > 0);
                    assert_eq!(gas_left, 0);

                    self.0.push("settled");
                }
                Event::Exit {
                    reason: ExitReason::Fatal(ExitFatal::NotSupported),
                    ..
                } => {
                    self.0.push("fatal");
                }
                Event::Exit { .. } => self.0.push("nonfatal"),
                _ => (),
            }
        }
    }

    let host = FatalHost {
        subcall_to: TARGET,
        ignore_with_success: true,
    };
    let mut frames = Frames::default();
    using(&mut frames, || {
        check_unwind(create_code(&call_code(SUBCALLER)), &host);
    });

    assert_eq!(
        frames.0,
        [
            "call", "create", "call", "call", "call", "settled", "fatal", "settled", "fatal",
            "settled", "fatal", "settled", "fatal", "settled", "fatal",
        ]
    );
}
