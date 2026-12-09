use super::{
    CALL_PUSH_GAS, CALL_STIPEND, Case, INTRINSIC_GAS, SUBCALLER, Subcaller, TARGET_PRECOMPILE_GAS,
    execute_with_precompiles, revert_code, run_opcode, subcall,
};
use aurora_evm::tracing::{Event, EventListener, using};
use aurora_evm::{ExitError, ExitReason, Opcode};

#[derive(Debug, PartialEq, Eq)]
enum Observation {
    Open,
    OutOfFund,
    Gas(u64, u64),
    Close,
}

#[derive(Default)]
struct Listener(Vec<Observation>);

impl EventListener for Listener {
    fn event(&mut self, event: Event<'_>) {
        match event {
            Event::Call { .. } => self.0.push(Observation::Open),
            Event::FrameGasSettled {
                gas_limit,
                gas_left,
            } => {
                self.0.push(Observation::Gas(gas_limit, gas_left));
            }
            Event::Exit {
                reason: ExitReason::Error(ExitError::OutOfFund),
                ..
            } => {
                self.0.push(Observation::OutOfFund);
            }
            Event::Exit { .. } => self.0.push(Observation::Close),
            _ => {}
        }
    }
}

#[test]
fn call_rejected_for_insufficient_balance_settles_without_spending_child_gas() {
    // PROBER holds 1,000; the attempted transfer fails after the CALL assigns gas.
    let case = Case::new("insufficient balance", subcall(1001, 0), 0);
    let mut listener = Listener::default();
    let outcome = using(&mut listener, || run_opcode(&case, 12_000));
    let after_charge = 12_000 - 2600 - 9000;
    let limit = after_charge - after_charge / 64 + CALL_STIPEND;

    assert!(outcome.reason.is_succeed());
    assert_eq!(
        listener.0,
        [
            Observation::Open,
            Observation::Open,
            Observation::Gas(limit, limit),
            Observation::OutOfFund,
            Observation::Gas(12_000 + CALL_PUSH_GAS, outcome.limit - outcome.used),
            Observation::Close,
        ]
    );
}

#[test]
fn nested_call_settles_before_its_own_exit() {
    let available = 12_000;

    for (value, code, spent) in [
        (0, None, 0),
        (0, Some(revert_code()), 6),
        (1, Some(vec![Opcode::STOP.as_u8()]), 0),
        (0, Some(vec![0xfe]), u64::MAX),
    ] {
        let case = Case::new("frame gas", subcall(value, 0), 0).target_code(code);
        let mut listener = Listener::default();
        let outcome = using(&mut listener, || run_opcode(&case, available));
        // The request is 0xffff. The cold CALL pays for access and value before the cap.
        let after_charge = available - 2600 - if value == 0 { 0 } else { 9000 };
        let grant = after_charge - after_charge / 64 + if value == 0 { 0 } else { CALL_STIPEND };
        let remainder = grant.saturating_sub(spent);

        assert!(outcome.reason.is_succeed());
        assert_eq!(
            listener.0,
            [
                Observation::Open,
                Observation::Open,
                Observation::Gas(grant, remainder),
                Observation::Close,
                Observation::Gas(available + CALL_PUSH_GAS, outcome.limit - outcome.used),
                Observation::Close,
            ]
        );
    }
}

#[test]
fn nested_precompiles_settle_separately_without_any_runtime_steps() {
    let case = Case::new("two precompiles", subcall(0, 0), 100);
    let precompiles = Subcaller {
        target_is_precompile: true,
        ..Subcaller::new(case.subcall)
    };
    let mut listener = Listener::default();
    let outer = 60_000;
    let after_access = outer - 100;
    let child = after_access - after_access / 64;
    let used = 100 + TARGET_PRECOMPILE_GAS;
    let outcome = using(&mut listener, || {
        execute_with_precompiles(&case, SUBCALLER, Vec::new(), outer, &precompiles)
    });

    assert_eq!(outcome.used, INTRINSIC_GAS + used);
    assert_eq!(
        listener.0,
        [
            Observation::Open,
            Observation::Open,
            Observation::Gas(child, child - TARGET_PRECOMPILE_GAS),
            Observation::Close,
            Observation::Gas(outer, outer - used),
            Observation::Close,
        ]
    );
}
