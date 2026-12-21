//! Gas accounting within the **current meter**; these are not call entry/exit events.
//!
//! Snapshots describe the meter **before** the reported change. `Some` does not mean
//! the charge succeeded. `None` means the meter had already failed. An operation that
//! rejects its input before it can determine a cost (e.g. overflowing memory gas)
//! need not emit an event. Do not infer success, failure, or frame gas from event counts.

use super::Snapshot;

environmental::environmental!(listener: dyn EventListener + 'static);

pub trait EventListener {
    fn event(&mut self, event: Event);
}

impl Snapshot {
    /// Spendable gas, excluding the refund counter. Gasometer-produced snapshots satisfy
    /// `used_gas + memory_gas <= gas_limit`; callers constructing their own must uphold it.
    #[must_use]
    pub const fn gas(&self) -> u64 {
        self.gas_limit - self.used_gas - self.memory_gas
    }
}

#[derive(Debug, Copy, Clone)]
pub enum Event {
    /// An attempted fixed charge of `cost` (not including memory expansion). The gas a caller
    /// forwards to a child frame is debited from the caller's meter this way.
    RecordCost {
        cost: u64,
        snapshot: Option<Snapshot>,
    },
    /// Signed delta to the refund counter, not a credit to spendable gas.
    RecordRefund {
        refund: i64,
        snapshot: Option<Snapshot>,
    },
    /// A credit against previous charges, e.g. unused child gas returned to the parent.
    /// This is not the 2,300 gas added to a value-transferring CALL.
    RecordStipend {
        stipend: u64,
        snapshot: Option<Snapshot>,
    },
    /// An attempted opcode charge. `gas_cost` excludes expansion; `memory_gas` is
    /// the **total** memory cost at the new size. Only its increase over the snapshot
    /// would be charged. `gas_refund` is the signed refund delta.
    ///
    /// If the state-access affordability check fails, this reports only the known
    /// pre-access cost and zero refund. The full state-dependent cost was never read.
    RecordDynamicCost {
        gas_cost: u64,
        memory_gas: u64,
        gas_refund: i64,
        snapshot: Option<Snapshot>,
    },
    /// Intrinsic cost after transaction gas and floor checks pass, before recording it.
    /// `cost` is the intrinsic charge, not the EIP-7623 floor or the final gas used.
    RecordTransaction {
        cost: u64,
        snapshot: Option<Snapshot>,
    },
}

// Expose `listener::with` to the crate only.
pub(crate) fn with<F: FnOnce(&mut (dyn EventListener + 'static))>(f: F) {
    listener::with(f);
}

/// Deliver gasometer events to `new` for the duration of `f`.
///
/// The scope is separate from the executor and runtime listeners; the nesting, re-entrancy
/// and `no_std` rules of [`crate::tracing::using`] apply to it as well.
pub fn using<R, F: FnOnce() -> R>(new: &mut (dyn EventListener + 'static), f: F) -> R {
    listener::using(new, f)
}
