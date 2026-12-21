//! Memory snapshots and return values include unwritten zeroes without extending the backing buffer.

use std::{borrow::Cow, rc::Rc};

use aurora_evm::{
    Capture, ExitError, ExitReason, ExitRevert, ExitSucceed, InterpreterHandler, Machine, Memory,
    Opcode,
};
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

const MEMORY_EXITS: [(Opcode, ExitReason); 2] = [
    (Opcode::RETURN, ExitReason::Succeed(ExitSucceed::Returned)),
    (Opcode::REVERT, ExitReason::Revert(ExitRevert::Reverted)),
];

fn machine_for_exit(opcode: Opcode, offset: U256, len: U256) -> Machine {
    let mut machine = Machine::new(Rc::new(vec![opcode.as_u8()]), Rc::default(), 2, usize::MAX);
    machine.stack_mut().push(len).unwrap();
    machine.stack_mut().push(offset).unwrap();
    machine
}

#[test]
fn empty_return_and_revert_ignore_an_unrepresentable_offset() {
    for (opcode, reason) in MEMORY_EXITS {
        let mut machine = machine_for_exit(opcode, U256::MAX, U256::zero());
        let outcome = machine.step(&mut NoGas, &H160::zero());

        assert_eq!(outcome, Err(Capture::Exit(reason)));
        assert_eq!(machine.return_value(), []);
        assert_eq!(machine.memory().effective_len(), 0);
    }
}

#[test]
fn return_and_revert_read_exactly_the_requested_bytes() {
    // The highest word-aligned end fits the host; only the two output bytes are needed.
    let last_end = usize::MAX & !31;
    let cases: &[(usize, usize, &[u8], usize)] = &[
        (29, 2, &[0x10, 0xa1], 32),
        (31, 1, &[0xb2], 32),
        (30, 4, &[0xa1, 0xb2, 0, 0], 64),
        (64, 3, &[0, 0, 0], 96),
        (last_end - 2, 2, &[0, 0], last_end),
    ];

    for &(offset, size, expected, msize) in cases {
        for (opcode, reason) in MEMORY_EXITS {
            let mut machine = machine_for_exit(opcode, U256::from(offset), U256::from(size));
            machine.memory_mut().resize_end(32).unwrap();
            machine
                .memory_mut()
                .set(29, &[0x10, 0xa1, 0xb2], 3)
                .unwrap();

            assert_eq!(machine.return_value(), []);

            let outcome = machine.step(&mut NoGas, &H160::zero());

            assert_eq!(outcome, Err(Capture::Exit(reason)));
            assert_eq!(
                machine.return_value(),
                expected,
                "{opcode:?}, offset={offset}, size={size}"
            );
            assert_eq!(machine.memory().effective_len(), msize);
            assert_eq!(machine.memory().len(), 32);
        }
    }
}

#[test]
fn invalid_nonempty_return_and_revert_ranges_leave_no_output() {
    let max = U256::from(usize::MAX);
    let above_max = max + U256::one();

    for (opcode, _) in MEMORY_EXITS {
        for (offset, len, error) in [
            (above_max, U256::one(), ExitError::UsizeOverflow),
            (U256::zero(), above_max, ExitError::UsizeOverflow),
            (max, U256::one(), ExitError::InvalidRange),
            (max - U256::one(), U256::one(), ExitError::InvalidRange),
        ] {
            let mut machine = machine_for_exit(opcode, offset, len);
            let outcome = machine.step(&mut NoGas, &H160::zero());

            assert_eq!(outcome, Err(Capture::Exit(ExitReason::Error(error))));
            assert_eq!(machine.return_value(), []);
            assert_eq!(machine.memory().effective_len(), 0);
        }
    }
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
