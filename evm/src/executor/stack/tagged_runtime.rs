//! A module containing data types for keeping track of the kinds of calls
//! (CALL vs CREATE) in the EVM call stack.

use crate::Runtime;
use crate::maybe_borrowed::MaybeBorrowed;
use primitive_types::H160;

pub struct TaggedRuntime<'borrow> {
    pub kind: RuntimeKind,
    pub inner: MaybeBorrowed<'borrow, Runtime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeKind {
    Create(H160),
    Call(H160),
    /// The caller supplied the root runtime to `StackExecutor::execute`: the
    /// executor drives its children but does not open or close a root substate.
    Execute,
}
