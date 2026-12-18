//! Check the public imports with and without the library's `std` feature.

use aurora_evm::core::prelude::{vec, Cow};
use aurora_evm::prelude::{Box, Rc, Vec};
use aurora_evm::{gasometer, runtime, Machine, Opcode};

#[test]
fn public_preludes_share_the_same_types_with_and_without_std() {
    let code: runtime::prelude::Rc<runtime::prelude::Vec<u8>> = Rc::new(vec![Opcode::STOP.as_u8()]);
    let data: gasometer::prelude::Vec<u8> = Vec::new();
    let machine = Box::new(Machine::new(code, Rc::new(data), 1, 0));
    let snapshot: Cow<'_, [u8]> = machine.memory().effective_data();

    assert_eq!(machine.inspect().map(|(op, _)| op), Some(Opcode::STOP));
    assert!(matches!(snapshot, Cow::Borrowed([])));
}
