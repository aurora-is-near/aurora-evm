//! Allows to listen to runtime events.
//!
//! The stack executor emits one `Step` per fetched bytecode opcode, before pricing.
//! A `StepResult` of `Ok` or `Exit` completes it. A `Trap` hands the opcode to
//! the runtime: wait for `TrapResult` to complete the same step, even on failure.
//! Storage events and nested calls can occur in between; match steps in stack order.
//! A reverted child can still complete its parent's CALL successfully (with a zero
//! status word). For a suspended CALL or CREATE, the host must finish the interrupt.
//!
//! Falling off the end of code (including empty code) fetches no opcode and emits
//! no synthetic STOP. Frame lifetimes, including calls to precompiles, are reported
//! by the executor's [frame events](crate::tracing::Event), not by opcode events.

use crate::{Capture, ExitReason, Memory, Opcode, Stack, Trap};
use primitive_types::{H160, H256};

environmental::environmental!(listener: dyn EventListener + 'static);

pub trait EventListener {
    fn event(&mut self, event: Event<'_>);
}

#[derive(Debug, Copy, Clone)]
pub enum Event<'a> {
    Step {
        address: H160,
        opcode: Opcode,
        position: &'a Result<usize, ExitReason>,
        stack: &'a Stack,
        memory: &'a Memory,
    },
    StepResult {
        result: &'a Result<(), Capture<ExitReason, Trap>>,
        return_value: &'a [u8],
    },
    /// Final disposition of a runtime-handled opcode, not a second instruction.
    TrapResult {
        opcode: Opcode,
        /// `Ok` continues this frame; `Err` is this frame's exit, successful or otherwise.
        result: Result<(), &'a ExitReason>,
    },
    SLoad {
        address: H160,
        index: H256,
        value: H256,
    },
    SStore {
        address: H160,
        index: H256,
        value: H256,
    },
}

// Expose `listener::with` to allow flexible tracing.
pub fn with<F: FnOnce(&mut (dyn EventListener + 'static))>(f: F) {
    listener::with(f);
}

/// Deliver runtime events to `new` for the duration of `f`.
///
/// The scope is separate from the executor and gasometer listeners; the nesting, re-entrancy
/// and `no_std` rules of [`crate::tracing::using`] apply to it as well.
pub fn using<R, F: FnOnce() -> R>(new: &mut (dyn EventListener + 'static), f: F) -> R {
    listener::using(new, f)
}
