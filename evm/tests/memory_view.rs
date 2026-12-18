//! A trace snapshot covers MSIZE without materializing zeroes in the execution buffer.

use std::{borrow::Cow, rc::Rc};

use aurora_evm::{Capture, ExitError, ExitReason, InterpreterHandler, Machine, Memory, Opcode};
use primitive_types::{H160, U256};

struct NoGas;

impl InterpreterHandler for NoGas {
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
    fn after_bytecode(
        &mut self,
        _: &Result<(), Capture<ExitReason, aurora_evm::Trap>>,
        _: &Machine,
    ) {
    }
}

#[test]
fn mstore8_snapshot_matches_msize_without_growing_the_buffer() {
    let mut machine = Machine::new(
        Rc::new(vec![0x60, 0xab, 0x60, 0, 0x53, 0x59, 0x00]),
        Rc::new(Vec::new()),
        1024,
        usize::MAX,
    );
    let mut handler = NoGas;

    assert!(matches!(
        machine.step(&mut handler, &H160::zero()),
        Err(Capture::Exit(ExitReason::Succeed(_)))
    ));
    assert_eq!(machine.stack().data(), &[U256::from(32)]);

    let memory = machine.memory();

    assert_eq!(memory.data(), &[0xab]);

    let capacity = memory.data().capacity();
    let snapshot = memory.effective_data();

    assert!(matches!(snapshot, Cow::Owned(_)));
    assert_eq!(snapshot.len(), 32);
    assert_eq!(snapshot[0], 0xab);
    assert_eq!(&snapshot[1..], &[0; 31]);
    assert_eq!(memory.data().capacity(), capacity);
    assert_eq!(memory.len(), 1);
    assert_eq!(memory.effective_len(), 32);
    assert!(matches!(
        machine.step(&mut handler, &H160::zero()),
        Err(Capture::Exit(ExitReason::Succeed(_)))
    ));
}

#[test]
fn unwritten_effective_memory_is_zero_padded() {
    let mut memory = Memory::new(usize::MAX);
    memory.resize_offset(31, 2).unwrap();

    assert!(memory.is_empty());
    assert_eq!(memory.effective_len(), 64);
    assert_eq!(memory.effective_data().as_ref(), &[0; 64]);
    assert_eq!(memory.get(32, 32), vec![0; 32]);
    assert_eq!(memory.data().capacity(), 0);
}

#[test]
fn materialized_and_empty_snapshots_borrow_storage() {
    let mut memory = Memory::new(usize::MAX);

    assert!(matches!(memory.effective_data(), Cow::Borrowed([])));

    memory.resize_end(32).unwrap();
    memory.set(0, &[0xab; 32], 32).unwrap();
    let snapshot = memory.effective_data();

    assert!(matches!(snapshot, Cow::Borrowed(_)));
    assert_eq!(snapshot.as_ptr(), memory.data().as_ptr());
    assert_eq!(snapshot.as_ref(), &[0xab; 32]);
}

#[test]
fn snapshot_does_not_expose_writes_outside_effective_memory() {
    // Direct host writes do not run the interpreter's expansion step.
    let mut memory = Memory::new(usize::MAX);
    memory.set(0, &[1; 64], 64).unwrap();

    assert!(memory.effective_data().is_empty());

    memory.resize_end(32).unwrap();

    assert_eq!(memory.effective_data().as_ref(), &[1; 32]);
    assert_eq!(memory.len(), 64);
}

#[test]
fn padded_snapshot_is_independent_of_later_writes() {
    let mut memory = Memory::new(usize::MAX);
    memory.resize_end(32).unwrap();
    memory.set(0, &[7], 1).unwrap();
    let snapshot = memory.effective_data().into_owned();
    memory.set(0, &[8], 1).unwrap();

    assert_eq!(snapshot[0], 7);
    assert_eq!(memory.effective_data()[0], 8);
}

// Bypass pricing: the executor's earlier stack checks would mask the interpreter's error.
fn unmetered_exit(opcode: Opcode, operands: &[U256]) -> ExitReason {
    let mut machine = Machine::new(
        Rc::new(vec![opcode.as_u8()]),
        Rc::default(),
        operands.len(),
        usize::MAX,
    );

    for &operand in operands.iter().rev() {
        machine.stack_mut().push(operand).unwrap();
    }

    let Err(Capture::Exit(reason)) = machine.step(&mut NoGas, &H160::zero()) else {
        panic!("expected {opcode:?} to finish the frame");
    };

    assert_eq!(machine.memory().effective_len(), 0);

    reason
}

#[test]
fn unrepresentable_memory_operands_fail_as_out_of_gas_without_pricing() {
    let max = U256::from(usize::MAX);
    let above = max + U256::one();
    let zero = U256::zero();
    let one = U256::one();
    let out_of_gas = ExitReason::Error(ExitError::OutOfGas);

    assert_eq!(unmetered_exit(Opcode::MLOAD, &[above]), out_of_gas);
    assert_eq!(unmetered_exit(Opcode::MSTORE, &[above, zero]), out_of_gas);
    assert_eq!(unmetered_exit(Opcode::MSTORE8, &[above, zero]), out_of_gas);
    // The offset itself fits. It is the end of the range that overflows.
    assert_eq!(
        unmetered_exit(Opcode::MLOAD, &[max]),
        ExitReason::Error(ExitError::InvalidRange)
    );

    for opcode in [Opcode::CODECOPY, Opcode::CALLDATACOPY] {
        assert_eq!(unmetered_exit(opcode, &[above, zero, one]), out_of_gas);
        assert_eq!(unmetered_exit(opcode, &[zero, zero, above]), out_of_gas);
        assert!(unmetered_exit(opcode, &[above, zero, zero]).is_succeed());
    }

    for opcode in [Opcode::RETURN, Opcode::REVERT] {
        assert_eq!(unmetered_exit(opcode, &[above, one]), out_of_gas);
        assert_eq!(unmetered_exit(opcode, &[zero, above]), out_of_gas);
    }
}

#[test]
fn oversized_jump_destinations_are_invalid_only_for_taken_jumps() {
    let above = U256::from(usize::MAX) + U256::one();
    let invalid = ExitReason::Error(ExitError::InvalidJump);

    assert_eq!(unmetered_exit(Opcode::JUMP, &[above]), invalid);
    assert_eq!(
        unmetered_exit(Opcode::JUMPI, &[above, U256::one()]),
        invalid
    );
    assert!(unmetered_exit(Opcode::JUMPI, &[above, U256::zero()]).is_succeed());
}
