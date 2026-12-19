//! Executor events for transaction attempts, calls and creations.
//!
//! `Transact*` describes the outer transaction, including its intrinsic gas. `Call` and
//! `Create` describe attempts: their `target_gas` is the request, **not** the amount the
//! child receives. [`Event::FrameGasSettled`] reports the frame's actual limit and unused
//! gas before [`Event::Exit`]. The root frame's limit excludes intrinsic gas.
//!
//! A CALL rejected for depth or insufficient balance already has a gas limit: settlement
//! reports it entirely unused. CREATE checks depth, balance and the creator's nonce before
//! assigning gas, so rejection at those checks emits no settlement. A later CREATE collision
//! consumes the assigned gas even though initcode never runs.
//! `PrecompileSubcall` announces a request and does not open an additional child frame.
//! Low-level callers who enter and exit a substate manually see settlement on exit,
//! without the higher-level `Call`/`Create` and `Exit` events.

use crate::runtime::{CreateScheme, ExitReason, Transfer};
use crate::Context;
use primitive_types::{H160, H256, U256};

environmental::environmental!(listener: dyn EventListener + 'static);

pub trait EventListener {
    fn event(&mut self, event: Event<'_>);
}

/// Executor transaction and frame events, independent of bytecode steps.
///
/// A `Transact*` event announces an attempt, not an extra frame:
///
/// - Before `Transact*`, rejection emits no executor events. This includes an exhausted
///   sender nonce in `transact_create` and oversized initcode in `transact_create2`.
/// - After `Transact*` but before the root `Call` or `Create`, rejection emits one
///   [`Exit`](Self::Exit) with the returned error and empty output. No frame gas was assigned.
/// - Once the root attempt starts, its `Exit` also ends the transaction. Each nested
///   `Call` or `Create` has its own `Exit`, in stack order.
#[derive(Debug, Copy, Clone)]
pub enum Event<'a> {
    Call {
        code_address: H160,
        transfer: &'a Option<Transfer>,
        input: &'a [u8],
        target_gas: Option<u64>,
        is_static: bool,
        context: &'a Context,
    },
    Create {
        caller: H160,
        address: H160,
        scheme: CreateScheme,
        value: U256,
        init_code: &'a [u8],
        target_gas: Option<u64>,
    },
    Suicide {
        address: H160,
        target: H160,
        balance: U256,
    },
    CreateOutput {
        address: H160,
        code: &'a [u8],
    },
    /// Gas allocated to and left by the settling frame, before restoring its caller.
    /// The difference is frame gas consumed, including nested work, before refund caps
    /// and transaction floors. A reverted frame can return unused gas; a discarded one
    /// cannot, even if its meter still had gas (e.g. an invalid opcode).
    FrameGasSettled {
        /// Actual allocation after the applicable 63/64 limit and value stipend.
        gas_limit: u64,
        /// Unused gas eligible to be credited to the parent. Zero if the allocation
        /// was lost during setup (e.g. a CREATE collision) or the frame was discarded.
        gas_left: u64,
    },
    Exit {
        reason: &'a ExitReason,
        return_value: &'a [u8],
    },
    TransactCall {
        caller: H160,
        address: H160,
        value: U256,
        data: &'a [u8],
        gas_limit: u64,
    },
    TransactCreate {
        caller: H160,
        value: U256,
        init_code: &'a [u8],
        gas_limit: u64,
        address: H160,
    },
    TransactCreate2 {
        caller: H160,
        value: U256,
        init_code: &'a [u8],
        salt: H256,
        gas_limit: u64,
        address: H160,
    },
    PrecompileSubcall {
        code_address: H160,
        transfer: &'a Option<Transfer>,
        input: &'a [u8],
        target_gas: Option<u64>,
        is_static: bool,
        context: &'a Context,
    },
}

// Expose `listener::with` to the crate only.
pub(crate) fn with<F: FnOnce(&mut (dyn EventListener + 'static))>(f: F) {
    listener::with(f);
}

/// Deliver executor events to `new` for the duration of `f`. The `'static` bound applies to
/// the listener type, not the borrow. Runtime and gasometer listeners have separate scopes.
///
/// A nested `using` temporarily replaces the outer listener and restores it on return or
/// unwind. From an `event` callback, install a different listener before running another
/// execution: dispatching to the already borrowed listener panics.
///
/// With `std` the scope is thread-local. Without `std`, `environmental` uses global storage:
/// run traced execution on a single thread, even when no listener is installed.
pub fn using<R, F: FnOnce() -> R>(new: &mut (dyn EventListener + 'static), f: F) -> R {
    listener::using(new, f)
}
