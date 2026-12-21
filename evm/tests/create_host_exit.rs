//! An external host can finish CREATE without trapping to the stack executor.
use aurora_evm::{
    Capture, Context, CreateScheme, ExitError, ExitFatal, ExitReason, ExitRevert, ExitSucceed,
    ExternalOperation, Handler, InterpreterHandler, Machine, Opcode, Resolve, Runtime, Transfer,
};
use primitive_types::{H160, H256, U256};
use std::rc::Rc;

/// Finishes a creation immediately with the given reason and one byte of data, or traps
/// when there is none.
struct Host(Option<ExitReason>);

macro_rules! unused_handler_methods {
    ($(fn $name:ident($($arg:tt)*) -> $out:ty;)*) => {$(
        fn $name($($arg)*) -> $out { unreachable!(stringify!($name)) }
    )*};
}

impl Handler for Host {
    type CallFeedback = ();
    type CallInterrupt = ();
    type CreateFeedback = ();
    type CreateInterrupt = ();

    fn create(
        &mut self,
        _: H160,
        _: CreateScheme,
        _: U256,
        _: Vec<u8>,
        _: Option<u64>,
    ) -> Capture<(ExitReason, Vec<u8>), ()> {
        self.0.clone().map_or(Capture::Trap(()), |reason| {
            Capture::Exit((reason, vec![0x42]))
        })
    }
    unused_handler_methods! {
        fn is_cold(&mut self, _: H160, _: Option<H256>) -> bool;
        fn record_external_operation(&mut self, _: ExternalOperation) -> Result<(), ExitError>;
        fn exists(&self, _: H160) -> bool;
        fn get_authority_target(&mut self, _: H160) -> Option<H160>;
        fn balance(&self, _: H160) -> U256;
        fn code_size(&mut self, _: H160) -> U256;
        fn code_hash(&mut self, _: H160) -> H256;
        fn code(&self, _: H160) -> Vec<u8>;
        fn storage(&self, _: H160, _: H256) -> H256;
        fn original_storage(&self, _: H160, _: H256) -> H256;
        fn gas_left(&self) -> U256;
        fn gas_price(&self) -> U256;
        fn origin(&self) -> H160;
        fn block_hash(&self, _: U256) -> H256;
        fn block_number(&self) -> U256;
        fn block_coinbase(&self) -> H160;
        fn block_timestamp(&self) -> U256;
        fn block_difficulty(&self) -> U256;
        fn block_randomness(&self) -> Option<H256>;
        fn block_gas_limit(&self) -> U256;
        fn block_base_fee_per_gas(&self) -> U256;
        fn chain_id(&self) -> U256;
        fn deleted(&self, _: H160) -> bool;
        fn set_storage(&mut self, _: H160, _: H256, _: H256) -> Result<(), ExitError>;
        fn log(&mut self, _: H160, _: Vec<H256>, _: Vec<u8>) -> Result<(), ExitError>;
        fn mark_delete(&mut self, _: H160, _: H160) -> Result<(), ExitError>;
        fn call(&mut self, _: H160, _: Option<Transfer>, _: Vec<u8>, _: Option<u64>, _: bool, _: Context) -> Capture<(ExitReason, Vec<u8>), ()>;
        fn blob_base_fee(&self) -> Option<u128>;
        fn get_blob_hash(&self, _: usize) -> Option<U256>;
        fn tstore(&mut self, _: H160, _: H256, _: U256) -> Result<(), ExitError>;
        fn tload(&mut self, _: H160, _: H256) -> Result<U256, ExitError>;
        fn warm_target(&mut self, _: (H160, Option<H256>)) -> ();
    }
}
impl InterpreterHandler for Host {
    fn before_bytecode(
        &mut self,
        _: Opcode,
        _: usize,
        _: &Machine,
        _: &H160,
    ) -> Result<(), ExitError> {
        Ok(())
    }

    #[cfg(feature = "tracing")]
    fn after_bytecode(&mut self, _: &Result<(), Capture<ExitReason, Opcode>>, _: &Machine) {}
}

/// A frame that executes the creation opcode followed by RETURNDATASIZE.
fn creating_frame(opcode: Opcode) -> Runtime {
    // Four zero operands also supply the salt for CREATE2.
    let code = vec![0x5f, 0x5f, 0x5f, 0x5f, opcode.as_u8(), 0x3d, 0x00];

    Runtime::new(
        Rc::new(code),
        Rc::default(),
        Context {
            address: H160::zero(),
            caller: H160::zero(),
            apparent_value: U256::zero(),
        },
        1024,
        1024,
    )
}

/// Runs the frame against a host that finishes the creation immediately with `reason` and
/// one byte of data.
fn create_with(opcode: Opcode, reason: ExitReason) -> (ExitReason, Runtime) {
    let mut runtime = creating_frame(opcode);
    let Capture::Exit(actual) = runtime.run(&mut Host(Some(reason))) else {
        panic!("unexpected host interrupt");
    };

    (actual, runtime)
}

#[test]
fn immediate_create_exposes_only_revert_data_and_propagates_fatal() {
    for opcode in [Opcode::CREATE, Opcode::CREATE2] {
        for (reason, length) in [
            (ExitReason::Error(ExitError::OutOfGas), 0),
            (ExitRevert::Reverted.into(), 1),
            (ExitFatal::NotSupported.into(), 0),
        ] {
            let (actual, runtime) = create_with(opcode, reason.clone());

            if reason.is_fatal() {
                assert_eq!(actual, reason);
            } else {
                assert!(actual.is_succeed());
                assert_eq!(runtime.machine().stack().peek(0), Ok(U256::from(length)));
                assert_eq!(runtime.machine().stack().peek(1), Ok(U256::zero()));
            }
        }
    }
}

/// EIP-211: a successful creation leaves the return data buffer empty, whatever data the
/// host passes along with the address.
#[test]
fn create_completed_after_a_trap_pushes_the_address_and_exposes_no_return_data() {
    let created = H160([0xc0; 20]);

    for opcode in [Opcode::CREATE, Opcode::CREATE2] {
        let mut runtime = creating_frame(opcode);
        let mut host = Host(None);

        assert!(matches!(
            runtime.run(&mut host),
            Capture::Trap(Resolve::Create((), _))
        ));

        let resumed =
            runtime.finish_create(ExitSucceed::Returned.into(), Some(created), vec![0x42]);

        assert_eq!(resumed, Ok(()));

        let Capture::Exit(actual) = runtime.run(&mut host) else {
            panic!("unexpected host interrupt");
        };

        assert!(actual.is_succeed());
        assert_eq!(runtime.machine().stack().peek(0), Ok(U256::zero()));
        assert_eq!(
            runtime.machine().stack().peek(1),
            Ok(U256::from_big_endian(created.as_bytes()))
        );
    }
}

/// An immediate exit carries no address, so success has to be reported through a trap.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "a successful creation must be completed through a trap")]
fn immediate_success_violates_the_handler_contract() {
    create_with(Opcode::CREATE, ExitSucceed::Stopped.into());
}
