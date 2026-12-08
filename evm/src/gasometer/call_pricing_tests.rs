use super::{dynamic_opcode_cost, Gasometer};
use crate::prelude::{RefCell, Vec};
use crate::{Capture, Config, Context, CreateScheme, ExitError, ExitReason, ExternalOperation};
use crate::{Handler, Opcode, Stack, Transfer};
use primitive_types::{H160, H256, U256};

const TARGET: H160 = H160([0x42; 20]);

/// Isolate pricing from execution: entering the child would legitimately read its code.
#[derive(Default)]
struct Probe {
    events: RefCell<Vec<&'static str>>,
    existing: bool,
    reject_hook: bool,
}

macro_rules! unused_handler_methods {
    ($(fn $name:ident($($arg:tt)*) -> $out:ty;)*) => {$(
        fn $name($($arg)*) -> $out { unreachable!(stringify!($name)) }
    )*};
}

impl Handler for Probe {
    type CallFeedback = ();
    type CallInterrupt = ();
    type CreateFeedback = ();
    type CreateInterrupt = ();

    fn is_cold(&mut self, _: H160, _: Option<H256>) -> bool {
        false
    }

    fn get_authority_target(&mut self, address: H160) -> Option<H160> {
        assert_eq!(address, TARGET);

        self.events.borrow_mut().push("delegate");
        None
    }

    fn record_external_operation(&mut self, op: ExternalOperation) -> Result<(), ExitError> {
        assert!(matches!(op, ExternalOperation::IsEmpty));

        self.events.borrow_mut().push("IsEmpty");
        if self.reject_hook {
            Err(ExitError::OutOfGas)
        } else {
            Ok(())
        }
    }

    fn exists(&self, address: H160) -> bool {
        assert_eq!(address, TARGET);

        self.events.borrow_mut().push("exists");
        self.existing
    }

    unused_handler_methods! {
        fn balance(&self, _: H160) -> U256;
        fn code_size(&mut self, _: H160) -> U256;
        fn code_hash(&mut self, _: H160) -> H256;
        fn code(&self, _: H160) -> Vec<u8>;
        fn storage(&self, _: H160, _: H256) -> H256;
        fn is_empty_storage(&self, _: H160) -> bool;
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
        fn create(&mut self, _: H160, _: CreateScheme, _: U256, _: Vec<u8>, _: Option<u64>) -> Capture<(ExitReason, Vec<u8>), ()>;
        fn call(&mut self, _: H160, _: Option<Transfer>, _: Vec<u8>, _: Option<u64>, _: bool, _: Context) -> Capture<(ExitReason, Vec<u8>), ()>;
        fn blob_base_fee(&self) -> Option<u128>;
        fn get_blob_hash(&self, _: usize) -> Option<U256>;
        fn tstore(&mut self, _: H160, _: H256, _: U256) -> Result<(), ExitError>;
        fn tload(&mut self, _: H160, _: H256) -> Result<U256, ExitError>;
        fn authority_code(&mut self, _: H160) -> Vec<u8>;
        fn warm_target(&mut self, _: (H160, Option<H256>)) -> ();
    }
}

fn price(
    probe: &mut Probe,
    config: &Config,
    opcode: Opcode,
    value: u64,
    gas: u64,
) -> Result<u64, ExitError> {
    let mut stack = Stack::new(7);

    for _ in 0..4 {
        stack.push(U256::zero())?;
    }

    if matches!(opcode, Opcode::CALL | Opcode::CALLCODE) {
        stack.push(U256::from(value))?;
    }

    stack.push(U256::from_big_endian(TARGET.as_bytes()))?;
    stack.push(U256::zero())?;
    let (cost, _) = dynamic_opcode_cost(
        H160::zero(),
        opcode,
        &stack,
        false,
        config,
        probe,
        |probe, required, _| {
            probe.events.borrow_mut().push("gate");
            if required <= gas {
                Ok(())
            } else {
                Err(ExitError::OutOfGas)
            }
        },
    )?;
    Gasometer::new(gas, config).gas_cost(cost, gas)
}

#[test]
fn existence_is_queried_only_for_calls_subject_to_the_new_account_charge() {
    let frontier = Config::frontier();
    let prague = Config::prague();

    // Warm address: base access 40 on Frontier and 100 on Prague; value adds 9000.
    for (config, opcode, value, base, check) in [
        (&frontier, Opcode::CALL, 0, 40, true),
        (&frontier, Opcode::CALL, 1, 9040, true),
        (&frontier, Opcode::CALLCODE, 0, 40, false),
        (&frontier, Opcode::CALLCODE, 1, 9040, false),
        (&prague, Opcode::CALL, 0, 100, false),
        (&prague, Opcode::CALL, 1, 9100, true),
        (&prague, Opcode::CALLCODE, 0, 100, false),
        (&prague, Opcode::CALLCODE, 1, 9100, false),
        (&prague, Opcode::DELEGATECALL, 0, 100, false),
        (&prague, Opcode::STATICCALL, 0, 100, false),
    ] {
        for existing in [false, true] {
            let mut probe = Probe {
                existing,
                ..Probe::default()
            };
            let actual = price(&mut probe, config, opcode, value, u64::MAX).unwrap();
            let surcharge = if check && !existing { 25_000 } else { 0 };
            let events = if check {
                &["gate", "delegate", "IsEmpty", "exists"][..]
            } else {
                &["gate", "delegate"][..]
            };

            assert_eq!(actual, base + surcharge);
            assert_eq!(probe.events.into_inner(), events);
        }
    }
}

#[test]
fn unaffordable_call_and_rejected_external_operation_do_not_read_existence() {
    let config = Config::prague();
    let mut probe = Probe {
        reject_hook: true,
        ..Probe::default()
    };
    let short = price(&mut probe, &config, Opcode::CALL, 1, 9099);

    assert_eq!(short, Err(ExitError::OutOfGas));
    assert_eq!(*probe.events.borrow(), ["gate"]);

    probe.events.borrow_mut().clear();
    let rejected = price(&mut probe, &config, Opcode::CALL, 1, 9100);

    assert_eq!(rejected, Err(ExitError::OutOfGas));
    assert_eq!(probe.events.into_inner(), ["gate", "delegate", "IsEmpty"]);
}
