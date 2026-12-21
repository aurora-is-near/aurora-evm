use crate::prelude::*;
use crate::{Context, ExitError, ExitFatal, ExitReason, ExitRevert, ExitSucceed, Transfer};
use primitive_types::{H160, H256};

/// The outcome of a recognized precompile. [`PrecompileSet::execute`] returns
/// `None` instead when the executor should run the account's bytecode.
pub type PrecompileResult = Result<PrecompileOutput, PrecompileFailure>;

/// Data returned by a precompile on success.
#[derive(Debug, Eq, PartialEq, Clone)]
pub struct PrecompileOutput {
    pub exit_status: ExitSucceed,
    pub output: Vec<u8>,
}

/// Data returned by a precompile in case of failure.
#[derive(Debug, Eq, PartialEq, Clone)]
pub enum PrecompileFailure {
    /// Discard the frame's changes and consume its remaining gas. No output is returned.
    Error { exit_status: ExitError },
    /// Roll back the frame's changes, return the output bytes and release unused gas
    /// to the caller. Gas already charged is not restored. A failed gas charge cannot
    /// be turned into a revert by returning this variant.
    Revert {
        exit_status: ExitRevert,
        output: Vec<u8>,
    },
    /// Mark this failure as fatal, and all EVM execution stacks must be exited.
    Fatal { exit_status: ExitFatal },
}

impl From<ExitError> for PrecompileFailure {
    fn from(error: ExitError) -> Self {
        Self::Error { exit_status: error }
    }
}

/// Handle provided to a precompile to interact with the EVM.
pub trait PrecompileHandle {
    /// Perform subcall in provided context.
    /// Precompile specifies in which context the subcall is executed.
    /// A fatal subcall is terminal: the precompile must stop. The stack executor
    /// preserves that fatal reason regardless of the precompile's return value;
    /// subsequent subcalls do not execute and state changes cannot commit.
    ///
    /// Unlike ordinary bytecode calls, this synchronous call re-enters the stack
    /// executor on the native stack. A chain of precompile callbacks can exhaust
    /// that stack before reaching the EVM depth limit. The host must provide
    /// enough stack space or bound callback nesting in its precompiles.
    fn call(
        &mut self,
        to: H160,
        transfer: Option<Transfer>,
        input: Vec<u8>,
        gas_limit: Option<u64>,
        is_static: bool,
        context: &Context,
    ) -> (ExitReason, Vec<u8>);

    /// Record cost to the Runtime gasometer.
    ///
    /// # Errors
    /// Return `ExitError`
    fn record_cost(&mut self, cost: u64) -> Result<(), ExitError>;

    /// Record Substrate specific cost.
    ///
    /// # Errors
    /// Return `ExitError`
    fn record_external_cost(
        &mut self,
        ref_time: Option<u64>,
        proof_size: Option<u64>,
        storage_growth: Option<u64>,
    ) -> Result<(), ExitError>;

    /// Refund Substrate specific cost.
    fn refund_external_cost(&mut self, ref_time: Option<u64>, proof_size: Option<u64>);

    /// Retreive the remaining gas.
    fn remaining_gas(&self) -> u64;

    /// Record a log.
    ///
    /// # Errors
    /// Return `ExitError`
    fn log(&mut self, address: H160, topics: Vec<H256>, data: Vec<u8>) -> Result<(), ExitError>;

    /// Retreive the code address (what is the address of the precompile being called).
    fn code_address(&self) -> H160;

    /// Retreive the input data the precompile is called with.
    fn input(&self) -> &[u8];

    /// Retreive the context in which the precompile is executed.
    fn context(&self) -> &Context;

    /// Is the precompile call is done statically.
    fn is_static(&self) -> bool;

    /// Retreive the gas limit of this call.
    fn gas_limit(&self) -> Option<u64>;
}

/// Precompiles active for the selected fork. Pricing and dispatch must agree on membership.
pub trait PrecompileSet {
    /// Dispatch by [`PrecompileHandle::code_address`], which may differ from the
    /// execution context's address (e.g. `DELEGATECALL`). Do not assume a prior
    /// [`Self::is_precompile`] check. Return `Some` even on failure. For an unknown
    /// address, return `None` without charging gas or changing state: bytecode runs next.
    fn execute(&self, handle: &mut impl PrecompileHandle) -> Option<PrecompileResult>;

    /// Report membership without executing code. Keep this check cheap: it can
    /// precede [`Self::execute`] or occur on its own, for example during `BALANCE`.
    ///
    /// Under [EIP-2929: Gas cost increases for state access opcodes](https://eips.ethereum.org/EIPS/eip-2929),
    /// ordinary transactions treat precompiles as warm from the start. In a
    /// [system call](super::StackExecutor::system_call), access pricing uses the
    /// journal instead: a precompile is cold until first accessed.
    fn is_precompile(&self, address: H160) -> bool;
}

impl PrecompileSet for () {
    fn execute(&self, _: &mut impl PrecompileHandle) -> Option<PrecompileResult> {
        None
    }

    fn is_precompile(&self, _: H160) -> bool {
        false
    }
}

/// Function adapter for `BTreeMap<H160, PrecompileFn>`. Receives the input,
/// frame gas limit, execution context and effective static flag, in that order.
///
/// On success the map adapter charges the returned cost exactly once; a charge
/// failure replaces the output with an error. On failure there is no separate
/// cost in this interface. A revert keeps its payload and the unused frame gas;
/// use a handle-based implementation to charge partial work before reverting.
pub type PrecompileFn =
    fn(&[u8], Option<u64>, &Context, bool) -> Result<(PrecompileOutput, u64), PrecompileFailure>;

impl PrecompileSet for BTreeMap<H160, PrecompileFn> {
    fn execute(&self, handle: &mut impl PrecompileHandle) -> Option<PrecompileResult> {
        let address = handle.code_address();

        self.get(&address).map(|precompile| {
            let input = handle.input();
            let gas_limit = handle.gas_limit();
            let context = handle.context();
            let is_static = handle.is_static();

            match (*precompile)(input, gas_limit, context, is_static) {
                Ok((output, cost)) => {
                    handle.record_cost(cost)?;
                    Ok(output)
                }
                Err(err) => Err(err),
            }
        })
    }

    /// Checks whether a precompile is registered at `address` without running it.
    /// The executor uses this lookup for EIP-2929 pricing in ordinary transactions,
    /// not in system calls. [`Self::execute`] looks up the function independently.
    fn is_precompile(&self, address: H160) -> bool {
        self.contains_key(&address)
    }
}
