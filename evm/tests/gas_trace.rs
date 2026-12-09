//! Gasometer listener semantics, independent of the executor's frame events.
#![cfg(feature = "tracing")]

use aurora_evm::gasometer::tracing::{using, Event, EventListener};
use aurora_evm::gasometer::{call_transaction_cost, GasCost, Gasometer, MemoryCost, Snapshot};
use aurora_evm::{Config, ExitError};

#[derive(Debug, PartialEq, Eq)]
enum Change {
    Charge(u64),
    Refund(i64),
    Credit(u64),
    Dynamic(u64, u64, i64),
    Intrinsic(u64),
}

#[derive(Default)]
struct Listener(Vec<(Change, Option<Snapshot>)>);

impl EventListener for Listener {
    fn event(&mut self, event: Event) {
        let record = match event {
            Event::RecordCost { cost, snapshot } => (Change::Charge(cost), snapshot),
            Event::RecordRefund { refund, snapshot } => (Change::Refund(refund), snapshot),
            Event::RecordStipend { stipend, snapshot } => (Change::Credit(stipend), snapshot),
            Event::RecordDynamicCost {
                gas_cost,
                memory_gas,
                gas_refund,
                snapshot,
            } => (Change::Dynamic(gas_cost, memory_gas, gas_refund), snapshot),
            Event::RecordTransaction { cost, snapshot } => (Change::Intrinsic(cost), snapshot),
        };
        self.0.push(record);
    }
}

#[test]
fn snapshots_precede_the_charge_and_memory_gas_is_cumulative() {
    let config = Config::prague();
    let mut gas = Gasometer::new(30_000, &config);
    let mut listener = Listener::default();
    using(&mut listener, || {
        gas.record_transaction(call_transaction_cost(&[], &[], 0))
            .unwrap();
        gas.record_dynamic_cost(GasCost::VeryLow, Some(MemoryCost { offset: 0, len: 32 }))
            .unwrap();
        gas.record_dynamic_cost(
            GasCost::VeryLow,
            Some(MemoryCost {
                offset: 32,
                len: 32,
            }),
        )
        .unwrap();
        gas.record_refund(10).unwrap();
        gas.record_stipend(2).unwrap();
        gas.record_cost(1).unwrap();
    });
    let observations: Vec<_> = listener
        .0
        .into_iter()
        .map(|(change, snapshot)| {
            let snapshot = snapshot.unwrap();
            (
                change,
                snapshot.gas(),
                snapshot.memory_gas,
                snapshot.refunded_gas,
            )
        })
        .collect();

    assert_eq!(
        observations,
        [
            (Change::Intrinsic(21_000), 30_000, 0, 0),
            (Change::Dynamic(3, 3, 0), 9000, 0, 0),
            (Change::Dynamic(3, 6, 0), 8994, 3, 0),
            (Change::Refund(10), 8988, 6, 0),
            (Change::Credit(2), 8988, 6, 10),
            (Change::Charge(1), 8990, 6, 10),
        ]
    );
    assert_eq!(gas.gas(), 8989);
}

#[test]
fn an_unaffordable_charge_has_a_snapshot_but_a_failed_meter_does_not() {
    let config = Config::prague();
    let mut listener = Listener::default();
    let mut gas = Gasometer::new(2, &config);
    let (charge, refund) = using(&mut listener, || {
        (
            gas.record_dynamic_cost(GasCost::VeryLow, None),
            gas.record_refund(1),
        )
    });
    let observations: Vec<_> = listener
        .0
        .into_iter()
        .map(|(change, snapshot)| (change, snapshot.map(|snapshot| snapshot.gas())))
        .collect();

    assert_eq!(charge, Err(ExitError::OutOfGas));
    assert_eq!(refund, Err(ExitError::OutOfGas));
    assert_eq!(
        observations,
        [
            (Change::Dynamic(3, 0, 0), Some(2)),
            (Change::Refund(1), None)
        ]
    );
}
