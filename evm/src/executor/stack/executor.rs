use crate::backend::{Backend, Basic};
use crate::core::utils::{U64_MAX, U256_ZERO};
use crate::core::{ExitFatal, InterpreterHandler, JumpDestCache, Machine};
use crate::executor::stack::precompile::{
    PrecompileFailure, PrecompileHandle, PrecompileOutput, PrecompileSet,
};
use crate::executor::stack::tagged_runtime::{RuntimeKind, TaggedRuntime};
use crate::gasometer::{self, Gasometer, StorageTarget};
use crate::maybe_borrowed::MaybeBorrowed;
use crate::prelude::*;
use crate::runtime::Resolve;
use crate::{
    Capture, Config, Context, CreateScheme, ExitError, ExitReason, Handler, Opcode, Runtime,
    Transfer,
};
use core::{cmp::min, convert::Infallible};
use primitive_types::{H160, H256, U256};
use sha3::{Digest, Keccak256};
use smallvec::{SmallVec, smallvec};

macro_rules! emit_exit {
    ($reason:expr) => {{
        let reason = $reason;
        event!(Exit {
            reason: &reason,
            return_value: &Vec::new(),
        });
        reason
    }};
    ($reason:expr, $return_value:expr) => {{
        let reason = $reason;
        let return_value = $return_value;
        event!(Exit {
            reason: &reason,
            return_value: &return_value,
        });
        (reason, return_value)
    }};
}
macro_rules! try_or_fail {
    ( $e:expr ) => {
        match $e {
            Ok(v) => v,
            Err(e) => return Capture::Exit((e.into(), Vec::new())),
        }
    };
}

const DEFAULT_CALL_STACK_CAPACITY: usize = 4;

const fn l64(gas: u64) -> u64 {
    gas - gas / 64
}

pub enum StackExitKind {
    Succeeded,
    Reverted,
    Failed,
}

/// Executor-ready representation of one EIP-7702 authorization entry.
///
/// The transaction layer creates exactly one value for every signed authorization, including an
/// invalid one, because intrinsic gas is charged for every list entry:
///
/// - `authority` is the address recovered by EIP-7702 step 3 when `is_valid` is true; the executor
///   does not read it for an invalid entry;
/// - `address` is the signed delegation target;
/// - `nonce` is the account nonce to which the authorization is bound;
/// - `is_valid` records whether the transaction layer completed steps 1 and 3 successfully.
///
/// [`StackExecutor`] skips entries with `is_valid == false`. For the remaining entries it applies
/// step 2 and the state-dependent steps 4–9 in list order.
///
/// See [EIP-7702 authorization processing](https://eips.ethereum.org/EIPS/eip-7702#behavior).
#[derive(Default, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "with-serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Authorization {
    pub authority: H160,
    pub address: H160,
    pub nonce: u64,
    pub is_valid: bool,
}

impl Authorization {
    /// Create a new `Authorization` with given `authority`, `address`, and `nonce`.
    #[must_use]
    pub const fn new(authority: H160, address: H160, nonce: u64, is_valid: bool) -> Self {
        Self {
            authority,
            address,
            nonce,
            is_valid,
        }
    }

    /// Returns `true` if `authority` is delegated to `address`.
    /// `0xef0100 ++ address`, and it is always 23 bytes.
    #[must_use]
    pub fn is_delegated(code: &[u8]) -> bool {
        code.len() == 23 && code.starts_with(&[0xEF, 0x01, 0x00])
    }

    /// Get `authority` delegated `address`.
    /// It checks, is it delegation designation (EIP-7702).
    #[must_use]
    pub fn get_delegated_address(code: &[u8]) -> Option<H160> {
        if Self::is_delegated(code) {
            // `code` size is always 23 bytes.
            Some(H160::from_slice(&code[3..]))
        } else {
            None
        }
    }

    /// Returns the delegation code as composing: `0xef0100 ++ address`.
    /// Result code is always 23 bytes.
    #[must_use]
    pub fn delegation_code(&self) -> Vec<u8> {
        let mut code = Vec::with_capacity(23);
        code.extend(&[0xEF, 0x01, 0x00]);
        code.extend(self.address.as_bytes());
        code
    }
}

/// EIP-161 emptiness of an authority, decided from what steps 5 and 6 of the EIP-7702
/// authorization procedure have already read: its basic fields and its own code.
///
/// Step 7, the refund for an authority that is not empty, therefore asks the state nothing
/// more. The result must equal [`StackState::is_empty`] for the same account at the same
/// moment. `Basic` is destructured in full, so a new account field cannot be overlooked here.
pub const fn is_authority_account_empty(basic: Basic, code: &[u8]) -> bool {
    let Basic { balance, nonce } = basic;

    balance.is_zero() && nonce.is_zero() && code.is_empty()
}

#[derive(Default, Clone, Debug)]
pub struct Accessed {
    pub accessed_addresses: BTreeSet<H160>,
    pub accessed_storage: BTreeSet<(H160, H256)>,
    pub authority: BTreeMap<H160, H160>,
}

impl Accessed {
    pub fn access_address(&mut self, address: H160) {
        self.accessed_addresses.insert(address);
    }

    pub fn access_addresses<I>(&mut self, addresses: I)
    where
        I: Iterator<Item = H160>,
    {
        self.accessed_addresses.extend(addresses);
    }

    pub fn access_storages<I>(&mut self, storages: I)
    where
        I: Iterator<Item = (H160, H256)>,
    {
        for storage in storages {
            self.accessed_storage.insert((storage.0, storage.1));
        }
    }

    /// Add authority to the accessed authority list (EIP-7702).
    pub fn add_authority(&mut self, authority: H160, address: H160) {
        self.authority.insert(authority, address);
    }

    /// Remove authority from the accessed authority list (EIP-7702).
    pub fn remove_authority(&mut self, authority: H160) {
        self.authority.remove(&authority);
    }

    /// Get authority from the accessed authority list (EIP-7702).
    #[must_use]
    pub fn get_authority_target(&self, authority: H160) -> Option<H160> {
        self.authority.get(&authority).copied()
    }

    /// Check if authority is in the accessed authority list (EIP-7702).
    #[must_use]
    pub fn is_authority(&self, authority: H160) -> bool {
        self.authority.contains_key(&authority)
    }
}

#[derive(Clone, Debug)]
pub struct StackSubstateMetadata<'config> {
    gasometer: Gasometer<'config>,
    is_static: bool,
    depth: Option<usize>,
    accessed: Option<Accessed>,
}

impl<'config> StackSubstateMetadata<'config> {
    #[must_use]
    pub fn new(gas_limit: u64, config: &'config Config) -> Self {
        let accessed = if config.increase_state_access_gas {
            Some(Accessed::default())
        } else {
            None
        };
        Self {
            gasometer: Gasometer::new(gas_limit, config),
            is_static: false,
            depth: None,
            accessed,
        }
    }

    /// Swallow commit implements part of logic for `exit_commit`:
    /// - Record opcode stipend.
    /// - Record an explicit refund.
    /// - Merge warmed accounts and storages
    ///
    /// # Errors
    /// Return `ExitError` that is thrown by gasometer gas calculation errors.
    pub fn swallow_commit(&mut self, other: Self) -> Result<(), ExitError> {
        self.gasometer.record_stipend(other.gasometer.gas())?;
        self.gasometer
            .record_refund(other.gasometer.refunded_gas())?;

        // Merge warmed accounts and storages
        if let (Some(other_accessed), Some(self_accessed)) =
            (other.accessed, self.accessed.as_mut())
        {
            super::merge::union(
                &mut self_accessed.accessed_addresses,
                other_accessed.accessed_addresses,
            );
            super::merge::union(
                &mut self_accessed.accessed_storage,
                other_accessed.accessed_storage,
            );
            super::merge::overlay(&mut self_accessed.authority, other_accessed.authority);
        }

        Ok(())
    }

    /// Swallow revert implements part of logic for `exit_commit`:
    /// - Record opcode stipend.
    ///
    /// # Errors
    /// Return `ExitError` that is thrown by gasometer gas calculation errors.
    pub fn swallow_revert(&mut self, other: &Self) -> Result<(), ExitError> {
        self.gasometer.record_stipend(other.gasometer.gas())
    }

    /// Swallow revert implements part of logic for `exit_commit`:
    /// At the moment, it does nothing.
    pub const fn swallow_discard(&self, _other: &Self) {}

    #[must_use]
    pub fn spit_child(&self, gas_limit: u64, is_static: bool) -> Self {
        Self {
            gasometer: Gasometer::new(gas_limit, self.gasometer.config()),
            is_static: is_static || self.is_static,
            depth: self.depth.map_or(Some(0), |n| Some(n + 1)),
            accessed: self.accessed.as_ref().map(|_| Accessed::default()),
        }
    }

    #[must_use]
    pub const fn gasometer(&self) -> &Gasometer<'config> {
        &self.gasometer
    }

    pub const fn gasometer_mut(&mut self) -> &mut Gasometer<'config> {
        &mut self.gasometer
    }

    #[must_use]
    pub const fn is_static(&self) -> bool {
        self.is_static
    }

    #[must_use]
    pub const fn depth(&self) -> Option<usize> {
        self.depth
    }

    pub fn access_address(&mut self, address: H160) {
        if let Some(accessed) = &mut self.accessed {
            accessed.access_address(address);
        }
    }

    pub fn access_addresses<I>(&mut self, addresses: I)
    where
        I: Iterator<Item = H160>,
    {
        if let Some(accessed) = &mut self.accessed {
            accessed.access_addresses(addresses);
        }
    }

    pub fn access_storage(&mut self, address: H160, key: H256) {
        if let Some(accessed) = &mut self.accessed {
            accessed.accessed_storage.insert((address, key));
        }
    }

    pub fn access_storages<I>(&mut self, storages: I)
    where
        I: Iterator<Item = (H160, H256)>,
    {
        if let Some(accessed) = &mut self.accessed {
            accessed.access_storages(storages);
        }
    }

    /// Used for gas calculation logic.
    /// It's most significant for `cold/warm` gas calculation as warmed addresses spent less gas.
    #[must_use]
    pub const fn accessed(&self) -> &Option<Accessed> {
        &self.accessed
    }

    /// Add authority to accessed list (related to EIP-7702)
    pub fn add_authority(&mut self, authority: H160, address: H160) {
        if let Some(accessed) = &mut self.accessed {
            accessed.add_authority(authority, address);
        }
    }

    /// Remove authority from accessed list (related to EIP-7702)
    pub fn remove_authority(&mut self, authority: H160) {
        if let Some(accessed) = &mut self.accessed {
            accessed.remove_authority(authority);
        }
    }
}

#[auto_impl::auto_impl(& mut, Box)]
/// Journaled execution state.
pub trait StackState<'config>: Backend {
    fn metadata(&self) -> &StackSubstateMetadata<'config>;
    fn metadata_mut(&mut self) -> &mut StackSubstateMetadata<'config>;

    fn enter(&mut self, gas_limit: u64, is_static: bool);
    /// # Errors
    /// Return `ExitError`
    fn exit_commit(&mut self) -> Result<(), ExitError>;
    /// # Errors
    /// Return `ExitError`
    fn exit_revert(&mut self) -> Result<(), ExitError>;
    /// # Errors
    /// Return `ExitError`
    fn exit_discard(&mut self) -> Result<(), ExitError>;

    fn is_empty(&self, address: H160) -> bool;
    fn deleted(&self, address: H160) -> bool;
    fn is_created(&self, address: H160) -> bool;
    fn is_cold(&self, address: H160) -> bool;
    fn is_storage_cold(&self, address: H160, key: H256) -> bool;

    /// # Errors
    /// Return `ExitError`
    fn inc_nonce(&mut self, address: H160) -> Result<(), ExitError>;
    fn set_storage(&mut self, address: H160, key: H256, value: H256);
    fn reset_storage(&mut self, address: H160);
    fn log(&mut self, address: H160, topics: Vec<H256>, data: Vec<u8>);
    fn set_deleted(&mut self, address: H160);
    fn set_created(&mut self, address: H160);
    /// Replaces the account's code. For delegation-cache handling in the in-memory state, see
    /// [`MemoryStackSubstate::set_code`](super::MemoryStackSubstate::set_code).
    fn set_code(&mut self, address: H160, code: Vec<u8>);
    /// # Errors
    /// Return `ExitError`
    fn transfer(&mut self, transfer: Transfer) -> Result<(), ExitError>;
    fn reset_balance(&mut self, address: H160);
    fn touch(&mut self, address: H160);

    /// # Errors
    /// Return `ExitError`
    fn record_external_operation(
        &mut self,
        #[allow(clippy::used_underscore_binding)] _op: crate::ExternalOperation,
    ) -> Result<(), ExitError> {
        Ok(())
    }

    /// # Errors
    /// Return `ExitError`
    fn record_external_dynamic_opcode_cost(
        &mut self,
        #[allow(clippy::used_underscore_binding)] _opcode: Opcode,
        #[allow(clippy::used_underscore_binding)] _gas_cost: gasometer::GasCost,
        #[allow(clippy::used_underscore_binding)] _target: StorageTarget,
    ) -> Result<(), ExitError> {
        Ok(())
    }

    /// # Errors
    /// Return `ExitError`
    fn record_external_cost(
        &mut self,
        #[allow(clippy::used_underscore_binding)] _ref_time: Option<u64>,
        #[allow(clippy::used_underscore_binding)] _proof_size: Option<u64>,
        #[allow(clippy::used_underscore_binding)] _storage_growth: Option<u64>,
    ) -> Result<(), ExitError> {
        Ok(())
    }

    fn refund_external_cost(
        &mut self,
        #[allow(clippy::used_underscore_binding)] _ref_time: Option<u64>,
        #[allow(clippy::used_underscore_binding)] _proof_size: Option<u64>,
    ) {
    }

    /// Set tstorage value of address at index.
    /// EIP-1153: Transient storage
    ///
    /// # Errors
    /// Return `ExitError`
    fn tstore(&mut self, address: H160, index: H256, value: U256) -> Result<(), ExitError>;
    /// Get tstorage value of address at index.
    /// EIP-1153: Transient storage
    ///
    /// # Errors
    /// Return `ExitError`
    fn tload(&mut self, address: H160, index: H256) -> Result<U256, ExitError>;

    /// EIP-7702 - check is authority cold.
    fn is_authority_cold(&mut self, address: H160) -> Option<bool>;

    /// EIP-7702 - get authority target address.
    fn get_authority_target(&mut self, address: H160) -> Option<H160>;
}

/// Stack-based executor.
///
/// The `transact_*` methods execute a message, not a signed envelope, and do not
/// validate it. Under Ethereum rules the host must reject an invalid transaction
/// before calling them: check the sender, nonce, gas limits and funds for value
/// plus fees. The host also handles fee settlement and initializes the root
/// gasometer with the same gas limit it passes to the method.
///
/// A transaction that fails those checks still produces a journal, and its effects
/// are not uniform. Insufficient funds for the transfer are detected *after* the
/// sender nonce is incremented for a call but *before* it is incremented for a
/// creation. Insufficient intrinsic gas and
/// [EIP-3860: Limit and meter initcode](https://eips.ethereum.org/EIPS/eip-3860)
/// size rejections exhaust the gasometer before the nonce changes. A host that
/// applies such a journal takes these effects as they are: a rejection that leaves
/// the nonce unchanged lets the same signed transaction be charged again. In
/// contrast, a valid transaction that reverts during execution still advances the
/// sender nonce.
pub struct StackExecutor<'config, 'precompiles, S, P> {
    config: &'config Config,
    state: S,
    precompile_set: &'precompiles P,
    /// Shared by nested calls, including precompile subcalls, until the root execution ends.
    jump_dests: JumpDestCache,
    /// Disables implicit precompile warmth for the entire system call tree.
    /// The journal still tracks actual accesses and rolls them back on revert.
    system_call_active: bool,
}

impl<'config, 'precompiles, S: StackState<'config>, P: PrecompileSet>
    StackExecutor<'config, 'precompiles, S, P>
{
    /// Return a reference of the Config.
    pub const fn config(&self) -> &'config Config {
        self.config
    }

    /// Return a reference to the precompile set.
    pub const fn precompiles(&self) -> &'precompiles P {
        self.precompile_set
    }

    /// Create a new stack-based executor with given precompiles.
    pub const fn new_with_precompiles(
        state: S,
        config: &'config Config,
        precompile_set: &'precompiles P,
    ) -> Self {
        Self {
            config,
            state,
            precompile_set,
            jump_dests: JumpDestCache::new(),
            system_call_active: false,
        }
    }

    pub const fn state(&self) -> &S {
        &self.state
    }

    pub const fn state_mut(&mut self) -> &mut S {
        &mut self.state
    }

    // Moving out generic state requires a destructor that is not const, even on Rust 1.100.
    #[allow(clippy::missing_const_for_fn)]
    pub fn into_state(self) -> S {
        self.state
    }

    /// Open a child substate with its own gasometer. When driving frames manually,
    /// reserve `gas_limit` on the parent first: this method does not debit it,
    /// but [`Self::exit_substate`] credits unused child gas on success or revert.
    pub fn enter_substate(&mut self, gas_limit: u64, is_static: bool) {
        self.state.enter(gas_limit, is_static);
    }

    /// Exit a substate.
    ///
    /// # Panics
    /// Panic occurs if a result is an empty `substate` stack.
    ///
    /// # Errors
    /// Return `ExitError`
    pub fn exit_substate(&mut self, kind: &StackExitKind) -> Result<(), ExitError> {
        // The child's meter is no longer available once the parent is restored.
        event!(FrameGasSettled {
            gas_limit: self.state.metadata().gasometer.gas_limit(),
            gas_left: match kind {
                StackExitKind::Failed => 0,
                StackExitKind::Succeeded | StackExitKind::Reverted => self.gas(),
            },
        });
        match kind {
            StackExitKind::Succeeded => self.state.exit_commit(),
            StackExitKind::Reverted => self.state.exit_revert(),
            StackExitKind::Failed => self.state.exit_discard(),
        }
    }

    /// Run a caller-supplied root in the current substate, driving nested calls
    /// and creations through completion. Use this instead of calling
    /// [`Runtime::run`] directly with this executor: only the executor can access
    /// the child runtimes inside its interrupts.
    ///
    /// This does not open or settle the root substate, even on failure. The host
    /// owns that boundary. Use the `transact_*` methods for transaction setup,
    /// including intrinsic gas and sender nonce handling.
    pub fn execute(&mut self, runtime: &mut Runtime) -> ExitReason {
        let mut call_stack: SmallVec<[TaggedRuntime; DEFAULT_CALL_STACK_CAPACITY]> =
            smallvec!(TaggedRuntime {
                kind: RuntimeKind::Execute,
                inner: MaybeBorrowed::Borrowed(runtime),
            });
        let (reason, _, _) = self.execute_with_call_stack(&mut call_stack);
        self.jump_dests.clear();
        reason
    }

    /// Run a transaction or system-call root. A precompile can finish it directly,
    /// including after nested EVM execution. Release its maps in either case.
    fn finish_root<T>(
        &mut self,
        capture: Capture<(ExitReason, Vec<u8>), T>,
        into_runtime: impl FnOnce(T) -> TaggedRuntime<'static>,
    ) -> (ExitReason, Vec<u8>) {
        let (reason, output) = match capture {
            Capture::Exit(result) => result,
            Capture::Trap(interrupt) => {
                let mut stack = smallvec!(into_runtime(interrupt));
                let (reason, _, output) = self.execute_with_call_stack(&mut stack);
                (reason, output)
            }
        };
        self.jump_dests.clear();
        emit_exit!(reason, output)
    }

    /// Execute using Runtimes on the `call_stack` until it returns.
    fn execute_with_call_stack(
        &mut self,
        call_stack: &mut SmallVec<[TaggedRuntime<'_>; DEFAULT_CALL_STACK_CAPACITY]>,
    ) -> (ExitReason, Option<H160>, Vec<u8>) {
        // This `interrupt_runtime` is used to pass the runtime obtained from the
        // `Capture::Trap` branch in the match below back to the top of the call stack.
        // The reason we can't simply `push` the runtime directly onto the stack in the
        // `Capture::Trap` branch is because the borrow-checker complains that the stack
        // is already borrowed as long as we hold a pointer on the last element
        // (i.e. the currently executing runtime).
        let mut interrupt_runtime = None;
        loop {
            if let Some(rt) = interrupt_runtime.take() {
                call_stack.push(rt);
            }
            let Some(runtime) = call_stack.last_mut() else {
                return (
                    ExitReason::Fatal(ExitFatal::UnhandledInterrupt),
                    None,
                    Vec::new(),
                );
            };
            let reason = {
                let inner_runtime = &mut runtime.inner;
                match inner_runtime.run(self) {
                    Capture::Exit(reason) => reason,
                    Capture::Trap(Resolve::Call(rt, _)) => {
                        interrupt_runtime = Some(rt.0);
                        continue;
                    }
                    Capture::Trap(Resolve::Create(rt, _)) => {
                        interrupt_runtime = Some(rt.0);
                        continue;
                    }
                }
            };
            // A runtime reaching the end of code must not hide an earlier gasometer failure.
            let reason = match (reason, self.state.metadata().gasometer.check()) {
                (ExitReason::Succeed(_) | ExitReason::Revert(_), Err(error)) => error.into(),
                (reason, _) => reason,
            };
            let runtime_kind = runtime.kind;
            let (reason, maybe_address, return_data) = match runtime_kind {
                RuntimeKind::Create(created_address) => {
                    let (reason, maybe_address, return_data) = self.exit_substate_for_create(
                        created_address,
                        reason,
                        runtime.inner.machine().return_value(),
                    );
                    (reason, maybe_address, return_data)
                }
                RuntimeKind::Call(code_address) => {
                    let return_data = self.exit_substate_for_call(
                        code_address,
                        &reason,
                        runtime.inner.machine().return_value(),
                    );
                    (reason, None, return_data)
                }
                RuntimeKind::Execute => (reason, None, runtime.inner.machine().return_value()),
            };
            // We're done with that runtime now, so can pop it off the call stack
            call_stack.pop();
            // Now pass the results from that runtime on to the next one in the stack
            let Some(runtime) = call_stack.last_mut() else {
                return (reason, None, return_data);
            };
            emit_exit!(&reason, &return_data);
            let inner_runtime = &mut runtime.inner;
            let maybe_error = match runtime_kind {
                RuntimeKind::Create(_) => {
                    inner_runtime.finish_create(reason, maybe_address, return_data)
                }
                RuntimeKind::Call(_) | RuntimeKind::Execute => {
                    inner_runtime.finish_call(reason, return_data)
                }
            };
            // A failed continuation halts the parent, not the executor. The next iteration
            // closes that frame through the same cleanup and tracing path as any other exit.
            if let Err(e) = maybe_error {
                inner_runtime.exit(e);
            }
        }
    }

    /// Get remaining gas.
    pub fn gas(&self) -> u64 {
        self.state.metadata().gasometer.gas()
    }

    fn record_create_transaction_cost(
        &mut self,
        init_code: &[u8],
        access_list: &[(H160, Vec<H256>)],
    ) -> Result<(), ExitError> {
        let transaction_cost = gasometer::create_transaction_cost(init_code, access_list);
        let gasometer = &mut self.state.metadata_mut().gasometer;
        gasometer.record_transaction(transaction_cost)
    }

    /// Execute a `CREATE` transaction. See [`StackExecutor`] for host validation.
    pub fn transact_create(
        &mut self,
        caller: H160,
        value: U256,
        init_code: Vec<u8>,
        gas_limit: u64,
        access_list: Vec<(H160, Vec<H256>)>, // See EIP-2930
    ) -> (ExitReason, Vec<u8>) {
        if self.nonce(caller) >= U64_MAX {
            return (ExitError::MaxNonce.into(), Vec::new());
        }

        let address = self.create_address(CreateScheme::Legacy { caller });

        event!(TransactCreate {
            caller,
            value,
            init_code: &init_code,
            gas_limit,
            address,
        });

        if let Some(limit) = self.config.max_initcode_size
            && init_code.len() > limit
        {
            self.state.metadata_mut().gasometer.fail();
            return emit_exit!(ExitError::CreateContractLimit.into(), Vec::new());
        }

        if let Err(e) = self.record_create_transaction_cost(&init_code, &access_list) {
            return emit_exit!(e.into(), Vec::new());
        }

        self.warm_addresses_and_storage(caller, address, access_list);

        let capture = self.create_inner(
            caller,
            CreateScheme::Legacy { caller },
            value,
            init_code,
            Some(gas_limit),
            false,
        );
        self.finish_root(capture, |interrupt| interrupt.0)
    }

    /// Create at a host-supplied address. In addition to [`StackExecutor`]'s
    /// preconditions, the host must enforce any applicable initcode size limit:
    /// this extension charges the EIP-3860 word cost when enabled but does not check size.
    #[cfg(feature = "create-fixed")]
    pub fn transact_create_fixed(
        &mut self,
        caller: H160,
        address: H160,
        value: U256,
        init_code: Vec<u8>,
        gas_limit: u64,
        access_list: Vec<(H160, Vec<H256>)>, // See EIP-2930
    ) -> (ExitReason, Vec<u8>) {
        let address = self.create_address(CreateScheme::Fixed(address));

        event!(TransactCreate {
            caller,
            value,
            init_code: &init_code,
            gas_limit,
            address
        });

        if let Err(e) = self.record_create_transaction_cost(&init_code, &access_list) {
            return emit_exit!(e.into(), Vec::new());
        }

        self.warm_addresses_and_storage(caller, address, access_list);

        let capture = self.create_inner(
            caller,
            CreateScheme::Fixed(address),
            value,
            init_code,
            Some(gas_limit),
            false,
        );
        self.finish_root(capture, |interrupt| interrupt.0)
    }

    /// Execute a `CREATE2` transaction. See [`StackExecutor`] for host validation.
    #[allow(clippy::too_many_arguments)]
    pub fn transact_create2(
        &mut self,
        caller: H160,
        value: U256,
        init_code: Vec<u8>,
        salt: H256,
        gas_limit: u64,
        access_list: Vec<(H160, Vec<H256>)>, // See EIP-2930
    ) -> (ExitReason, Vec<u8>) {
        if let Some(limit) = self.config.max_initcode_size
            && init_code.len() > limit
        {
            self.state.metadata_mut().gasometer.fail();
            // No transaction start was emitted: deriving its address would hash
            // rejected initcode. Do not send an unmatched Exit.
            return (ExitError::CreateContractLimit.into(), Vec::new());
        }

        let code_hash =
            H256::from_slice(<[u8; 32]>::from(Keccak256::digest(&init_code)).as_slice());
        let address = self.create_address(CreateScheme::Create2 {
            caller,
            code_hash,
            salt,
        });
        event!(TransactCreate2 {
            caller,
            value,
            init_code: &init_code,
            salt,
            gas_limit,
            address,
        });

        if let Err(e) = self.record_create_transaction_cost(&init_code, &access_list) {
            return emit_exit!(e.into(), Vec::new());
        }

        self.warm_addresses_and_storage(caller, address, access_list);

        let capture = self.create_inner(
            caller,
            CreateScheme::Create2 {
                caller,
                code_hash,
                salt,
            },
            value,
            init_code,
            Some(gas_limit),
            false,
        );
        self.finish_root(capture, |interrupt| interrupt.0)
    }

    /// Execute a `CALL` transaction. See [`StackExecutor`] for host validation.
    ///
    /// ## Notes
    /// - `access_list` associated to [EIP-2930: Optional access lists](https://eips.ethereum.org/EIPS/eip-2930)
    /// - `authorization_list` associated to [EIP-7702: Authorized accounts](https://eips.ethereum.org/EIPS/eip-7702)
    #[allow(clippy::too_many_arguments)]
    pub fn transact_call(
        &mut self,
        caller: H160,
        address: H160,
        value: U256,
        data: Vec<u8>,
        gas_limit: u64,
        access_list: Vec<(H160, Vec<H256>)>,
        authorization_list: Vec<Authorization>,
    ) -> (ExitReason, Vec<u8>) {
        event!(TransactCall {
            caller,
            address,
            value,
            data: &data,
            gas_limit,
        });

        if self.nonce(caller) >= U64_MAX {
            return emit_exit!(ExitError::MaxNonce.into(), Vec::new());
        }

        let transaction_cost =
            gasometer::call_transaction_cost(&data, &access_list, authorization_list.len());
        let gasometer = &mut self.state.metadata_mut().gasometer;
        match gasometer.record_transaction(transaction_cost) {
            Ok(()) => (),
            Err(e) => return emit_exit!(e.into(), Vec::new()),
        }

        if let Err(e) = self.state.inc_nonce(caller) {
            return emit_exit!(e.into(), Vec::new());
        }

        self.warm_addresses_and_storage(caller, address, access_list);
        // EIP-7702 processes authorizations after incrementing the transaction sender's nonce.
        if let Err(e) = self.authorized_accounts(authorization_list) {
            return emit_exit!(e.into(), Vec::new());
        }

        let context = Context {
            caller,
            address,
            apparent_value: value,
        };

        let capture = self.call_inner(
            address,
            Some(Transfer {
                source: caller,
                target: address,
                value,
            }),
            data,
            Some(gas_limit),
            false,
            false,
            false,
            context,
        );
        self.finish_root(capture, |interrupt| interrupt.0)
    }

    /// Execute a protocol call before or after the block's user transactions.
    ///
    /// Before transactions:
    /// - [EIP-4788: Beacon block root in the EVM](https://eips.ethereum.org/EIPS/eip-4788)
    /// - [EIP-2935: Serve historical block hashes from state](https://eips.ethereum.org/EIPS/eip-2935)
    ///
    /// After transactions:
    /// - [EIP-7002: Execution layer triggerable withdrawals](https://eips.ethereum.org/EIPS/eip-7002)
    /// - [EIP-7251: Increase the MAX_EFFECTIVE_BALANCE](https://eips.ethereum.org/EIPS/eip-7251)
    ///
    /// Give each call a fresh state: `30_000_000` gas, empty address and storage access sets,
    /// and empty transient storage. This method neither clears existing entries nor prewarms
    /// the caller, target, coinbase or precompiles. A precompile is cold until first accessed.
    /// Child frames inherit warm addresses and slots, but pass new accesses back only on success.
    ///
    /// - `caller` is the protocol-defined `SYSTEM_ADDRESS` (`0xfffffffffffffffffffffffffffffffffffffffe`).
    /// - `value` is always zero — no ETH is transferred.
    /// - `address` — the system contract to call (e.g. the `beacon_root` or `blockhash` contract).
    /// - `data` is the input specified by the protocol, which may be empty.
    ///
    /// Additional behavioral overrides:
    /// - No `Transfer` is performed: balance checks on the caller are skipped entirely.
    /// - The caller's nonce is not incremented, and no base transaction cost is recorded.
    /// - The call is not static, meaning the callee can freely modify the state.
    pub fn system_call(
        &mut self,
        caller: H160,
        address: H160,
        data: Vec<u8>,
    ) -> (ExitReason, Vec<u8>) {
        let context = Context {
            caller,
            address,
            apparent_value: U256::zero(),
        };

        // `call_inner` can run a precompile immediately or return a runtime for `finish_root`.
        // Restore ordinary pricing only after the root and all its children have exited.
        self.system_call_active = true;
        let capture = self.call_inner(address, None, data, None, false, false, false, context);
        let outcome = self.finish_root(capture, |interrupt| interrupt.0);
        self.system_call_active = false;
        outcome
    }

    /// Returns the transaction's used gas, or a candidate limit when [`Config::estimate`] is set.
    pub fn used_gas(&self) -> u64 {
        if self.config.estimate {
            return self.candidate_gas_limit();
        }

        // Avoid uncontrolled `u64` casting
        let refunded_gas =
            u64::try_from(self.state.metadata().gasometer.refunded_gas()).unwrap_or_default();
        let total_used_gas = self.state.metadata().gasometer.total_used_gas();
        let total_used_gas_refunded = self.state.metadata().gasometer.total_used_gas()
            - min(
                total_used_gas / self.config.max_refund_quotient,
                refunded_gas,
            );
        // EIP-7623: max(total_used_gas, floor_gas)
        if self.config.has_floor_gas
            && total_used_gas_refunded < self.state.metadata().gasometer.floor_gas()
        {
            self.state.metadata().gasometer.floor_gas()
        } else {
            total_used_gas_refunded
        }
    }

    /// An initial limit for the caller to verify by replay. Refunds cannot fund execution.
    fn candidate_gas_limit(&self) -> u64 {
        let gasometer = &self.state.metadata().gasometer;
        let total = gasometer.total_used_gas();
        let base = if self.config.has_floor_gas {
            total.max(gasometer.floor_gas())
        } else {
            total
        };
        let padded = base.saturating_add(self.config.call_stipend);
        // floor(padded * 64 / 63), without overflowing the intermediate product.
        min(padded.saturating_add(padded / 63), gasometer.gas_limit())
    }

    /// Get fee needed for the current executor, given the price.
    /// Multiplies [`Self::used_gas`] by the price; in estimate mode this is a quote, not a bill.
    pub fn fee(&self, price: U256) -> U256 {
        let used_gas = self.used_gas();
        U256::from(used_gas).saturating_mul(price)
    }

    /// Get account nonce.
    /// NOTE: we don't need to cache it as by default it's `MemoryStackState` with cache flow
    pub fn nonce(&self, address: H160) -> U256 {
        self.state.basic(address).nonce
    }

    /// Check if the existing account is "create collision".
    /// [EIP-7610](https://eips.ethereum.org/EIPS/eip-7610)
    pub fn is_create_collision(&self, address: H160) -> bool {
        self.state.has_code(address)
            || self.nonce(address) > U256_ZERO
            || !self.state.is_empty_storage(address)
    }

    /// Get the created address from given scheme.
    pub fn create_address(&self, scheme: CreateScheme) -> H160 {
        match scheme {
            CreateScheme::Create2 {
                caller,
                code_hash,
                salt,
            } => {
                let mut hasher = Keccak256::new();
                hasher.update([0xff]);
                hasher.update(&caller[..]);
                hasher.update(&salt[..]);
                hasher.update(&code_hash[..]);
                H256::from_slice(<[u8; 32]>::from(hasher.finalize()).as_slice()).into()
            }
            CreateScheme::Legacy { caller } => {
                let nonce = self.nonce(caller);
                let mut stream = rlp::RlpStream::new_list(2);
                stream.append(&caller);
                stream.append(&nonce);
                H256::from_slice(<[u8; 32]>::from(Keccak256::digest(stream.out())).as_slice())
                    .into()
            }
            CreateScheme::Fixed(address) => address,
        }
    }

    /// According to `EIP-2930` - `access_list` should be warmed.
    /// This function warms addresses and storage keys.
    ///
    /// [EIP-2930: Optional access lists](https://eips.ethereum.org/EIPS/eip-2930)
    pub fn warm_access_list(&mut self, access_list: Vec<(H160, Vec<H256>)>) {
        let addresses = access_list.iter().map(|a| a.0);
        self.state.metadata_mut().access_addresses(addresses);

        let storage_keys = access_list
            .into_iter()
            .flat_map(|(address, keys)| keys.into_iter().map(move |key| (address, key)));
        self.state.metadata_mut().access_storages(storage_keys);
    }

    /// Warm addresses and storage keys.
    /// - According to `EIP-2929` the addresses should be warmed:
    ///   1. caller (tx.sender)
    ///   2. address (tx.to or the address being created if it is a contract creation transaction)
    /// - Warm coinbase according to `EIP-3651`
    /// - Warm `access_list` according to `EIP-2931`
    ///
    /// ## References
    /// - [EIP-2929: Gas cost increases for state access opcodes](https://eips.ethereum.org/EIPS/eip-2929)
    /// - [EIP-2930: Optional access lists](https://eips.ethereum.org/EIPS/eip-2930)
    /// - [EIP-3651: Warm COINBASE](https://eips.ethereum.org/EIPS/eip-3651)
    fn warm_addresses_and_storage(
        &mut self,
        caller: H160,
        address: H160,
        access_list: Vec<(H160, Vec<H256>)>,
    ) {
        if self.config.increase_state_access_gas {
            if self.config.warm_coinbase_address {
                // Warm coinbase address for EIP-3651
                let coinbase = self.block_coinbase();
                self.state
                    .metadata_mut()
                    .access_addresses([caller, address, coinbase].iter().copied());
            } else {
                self.state
                    .metadata_mut()
                    .access_addresses([caller, address].iter().copied());
            }

            self.warm_access_list(access_list);
        }
    }

    /// Authorized accounts behavior.
    ///
    /// Applies EIP-7702 step 2 and steps 4–9 to prepared authorizations:
    /// 2. Verify the `nonce` is less than `2**64 - 1`.
    /// 4. Add `authority` to `accessed_addresses`
    /// 5. Verify the code of `authority` is either empty or already delegated.
    /// 6. Verify the `nonce` of `authority` is equal to `nonce` (of address).
    /// 7. Add `PER_EMPTY_ACCOUNT_COST - PER_AUTH_BASE_COST` to the gas refund counter
    ///    if the authority is not empty under EIP-161.
    /// 8. Set the code of `authority` to be `0xef0100 || address`. This is a delegation designation.
    /// 9. Increase the `nonce` of `authority` by one.
    ///
    /// Steps 1 and 3 must be applied before calling this function:
    /// 1. Verify the chain id is either 0 or the chain’s current ID.
    /// 3. `authority = ecrecover(...)`
    ///
    /// See: [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702#behavior)
    ///
    /// # Errors
    /// Returns an error if an authority nonce or the refund counter cannot be updated.
    fn authorized_accounts(
        &mut self,
        authorization_list: Vec<Authorization>,
    ) -> Result<(), ExitError> {
        if !self.config.has_authorization_list {
            return Ok(());
        }
        let mut refunded_accounts = 0;

        let state = self.state_mut();
        let mut warm_authority: Vec<H160> = Vec::with_capacity(authorization_list.len());
        for authority in authorization_list {
            // The transaction layer keeps one prepared entry per signed authorization. An entry
            // that failed step 1 or 3 remains for intrinsic-gas accounting but has no state effects.
            if !authority.is_valid {
                continue;
            }

            // 2. Verify the `nonce` is less than `2**64 - 1`.
            if U256::from(authority.nonce) >= U64_MAX {
                continue;
            }

            // 4. Add authority to accessed_addresses (as defined in EIP-2929)
            warm_authority.push(authority.authority);
            // 5. Verify the code of authority is either empty or already delegated.
            let authority_code = state.code_rc(authority.authority);
            if !authority_code.is_empty() && !Authorization::is_delegated(&authority_code) {
                continue;
            }

            // 6. Verify the nonce of authority is equal to nonce.
            let basic = state.basic(authority.authority);
            if basic.nonce != U256::from(authority.nonce) {
                continue;
            }

            // 7. Count this authority for the refund if its pre-update state is not empty.
            if !is_authority_account_empty(basic, &authority_code) {
                refunded_accounts += 1;
            }
            // 8. Set the code of authority to be `0xef0100 || address`. This is a delegation designation.
            // * As a special case, if address is 0x0000000000000000000000000000000000000000 do not write the designation.
            //   Clear the account’s code.
            let delegation_clearing = if authority.address.is_zero() {
                state.set_code(authority.authority, Vec::new());
                true
            } else {
                state.set_code(authority.authority, authority.delegation_code());
                false
            };
            // 9. Increase the nonce of authority by one.
            state.inc_nonce(authority.authority)?;

            // Add/Remove to authority access list cache
            if delegation_clearing {
                state.metadata_mut().remove_authority(authority.authority);
            } else {
                state
                    .metadata_mut()
                    .add_authority(authority.authority, authority.address);
            }
        }
        // Warm addresses for [Step 4].
        self.state
            .metadata_mut()
            .access_addresses(warm_authority.into_iter());

        self.state
            .metadata_mut()
            .gasometer
            .record_authority_refund(refunded_accounts)
    }

    /// Calculates the gas limit of a call or a creation and records it in the gasometer.
    ///
    /// The callee is offered the requested gas, capped at what the caller may forward: all of
    /// its remaining gas, or 63/64 of it from EIP-150 on (Yellow Paper `L(n) = n - floor(n / 64)`).
    fn calc_gas_limit_and_record(
        &mut self,
        target_gas: Option<u64>,
        take_l64: bool,
    ) -> Result<u64, ExitError> {
        let initial_after_gas = self.state.metadata().gasometer.gas();
        let after_gas = if take_l64 && self.config.call_l64_after_gas {
            l64(initial_after_gas)
        } else {
            initial_after_gas
        };
        let target_gas = target_gas.unwrap_or(after_gas);
        let gas_limit = min(target_gas, after_gas);
        self.state.metadata_mut().gasometer.record_cost(gas_limit)?;
        Ok(gas_limit)
    }

    /// Start a creation without implicitly warming the creator.
    /// Ordinary transactions prewarm the sender and target. Nested CALLs and creations
    /// warm their destinations before entry, but a system call can start with a cold creator.
    fn create_inner(
        &mut self,
        caller: H160,
        scheme: CreateScheme,
        value: U256,
        init_code: Vec<u8>,
        target_gas: Option<u64>,
        take_l64: bool,
    ) -> Capture<(ExitReason, Vec<u8>), StackExecutorCreateInterrupt<'static>> {
        let address = self.create_address(scheme);

        event!(Create {
            caller,
            address,
            scheme,
            value,
            init_code: &init_code,
            target_gas
        });

        // A creator nonce that cannot be incremented fails the creation as the depth and balance
        // checks below do (EELS `generic_create`); checked after the `Create` event, so that the
        // `Exit` event of the failure closes this creation rather than the calling frame.
        if self.nonce(caller) >= U64_MAX {
            return Capture::Exit((ExitError::MaxNonce.into(), Vec::new()));
        }

        if let Some(depth) = self.state.metadata().depth {
            // As Depth incremented in `enter_substate` we must check depth counter
            // early to verify exceeding Stack limit. It allows avoid
            // issue with wrong detection `CallTooDeep` for Create.
            if depth + 1 > self.config.call_stack_limit {
                return Capture::Exit((ExitError::CallTooDeep.into(), Vec::new()));
            }
        }

        // Check is transfer value is enough
        if self.balance(caller) < value {
            return Capture::Exit((ExitError::OutOfFund.into(), Vec::new()));
        }

        // EIP-2929: warm only the destination. Do not prewarm a cold `caller`.
        // Record it after the nonce, depth and balance checks but in the creating frame,
        // so a collision or initcode revert cannot undo the access.
        self.state.metadata_mut().access_address(address);

        let gas_limit = try_or_fail!(self.calc_gas_limit_and_record(target_gas, take_l64));

        // Setup failures consume the allocation before a child substate exists.
        let failed_setup = |error: ExitError| {
            event!(FrameGasSettled {
                gas_limit,
                gas_left: 0,
            });
            Capture::Exit((error.into(), Vec::new()))
        };
        // Increment the caller's nonce even if creation subsequently collides.
        if let Err(error) = self.state.inc_nonce(caller) {
            return failed_setup(error);
        }

        // Check for a creation collision (EIP-7610) before entering the child.
        if self.is_create_collision(address) {
            return failed_setup(ExitError::CreateCollision);
        }

        // Enter to execution substate
        self.enter_substate(gas_limit, false);

        // Check nonce and increment it for created address after  entering substate
        if self.config.create_increase_nonce
            && let Err(error) = self.state.inc_nonce(address)
        {
            try_or_fail!(self.exit_substate(&StackExitKind::Failed));
            return Capture::Exit((error.into(), Vec::new()));
        }

        // Transfer funds if needed
        let transfer = Transfer {
            source: caller,
            target: address,
            value,
        };
        match self.state.transfer(transfer) {
            Ok(()) => (),
            Err(e) => {
                let _ = self.exit_substate(&StackExitKind::Reverted);
                return Capture::Exit((ExitReason::Error(e), Vec::new()));
            }
        }
        // It needed for CANCUN hard fork EIP-6780 we should mark account as created
        // to handle SELFDESTRUCT in the same transaction
        self.state.set_created(address);

        // Init EVM runtime in Context
        let context = Context {
            address,
            caller,
            apparent_value: value,
        };
        let runtime = Runtime::new(
            Rc::new(init_code),
            Rc::new(Vec::new()),
            context,
            self.config.stack_limit,
            self.config.memory_limit,
        );

        // Set Runtime kind with pre-init Runtime and return Trap, that mean continue execution
        Capture::Trap(StackExecutorCreateInterrupt(TaggedRuntime {
            kind: RuntimeKind::Create(address),
            inner: MaybeBorrowed::Owned(runtime),
        }))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn call_inner(
        &mut self,
        code_address: H160,
        transfer: Option<Transfer>,
        input: Vec<u8>,
        target_gas: Option<u64>,
        is_static: bool,
        take_l64: bool,
        take_stipend: bool,
        context: Context,
    ) -> Capture<(ExitReason, Vec<u8>), StackExecutorCallInterrupt<'static>> {
        event!(Call {
            code_address,
            transfer: &transfer,
            input: &input,
            target_gas,
            is_static,
            context: &context,
        });

        let mut gas_limit = try_or_fail!(self.calc_gas_limit_and_record(target_gas, take_l64));

        if let Some(transfer) = transfer.as_ref()
            && take_stipend
            && transfer.value != U256_ZERO
        {
            gas_limit = gas_limit.saturating_add(self.config.call_stipend);
        }

        // EIP-7702: an account with a delegation designation runs the code of its target,
        // read as is, so a designation there is not followed and a delegation loop ends.
        let delegate = self.get_authority_target(code_address);
        // Warm Delegated address after access
        if let Some(target_address) = delegate {
            self.warm_target((target_address, None));
        }
        let code = self.state.code_rc(delegate.unwrap_or(code_address));

        self.enter_substate(gas_limit, is_static);
        // The entered frame inherits static mode from its caller.
        let frame_is_static = self.state.metadata().is_static();
        // Custom pre-EIP-161 static calls must preserve absence in the journal itself:
        // a temporary empty entry would also suppress a later CALL's new-account fee.
        let preserve_absence = self.config.empty_considered_exists && frame_is_static;
        if !preserve_absence || self.state.exists(context.address) {
            self.state.touch(context.address);
        }

        if let Some(depth) = self.state.metadata().depth
            && depth > self.config.call_stack_limit
        {
            let _ = self.exit_substate(&StackExitKind::Reverted);
            return Capture::Exit((ExitError::CallTooDeep.into(), Vec::new()));
        }

        // Transfer funds if needed
        if let Some(transfer) = transfer {
            let result = if preserve_absence && transfer.value == U256_ZERO {
                // Keep touches of existing accounts, but do not let a zero transfer
                // materialize either endpoint. CALL pricing is unchanged.
                for address in [transfer.source, transfer.target] {
                    if address != context.address && self.state.exists(address) {
                        self.state.touch(address);
                    }
                }
                Ok(())
            } else {
                self.state.transfer(transfer)
            };
            match result {
                Ok(()) => (),
                Err(e) => {
                    let _ = self.exit_substate(&StackExitKind::Reverted);
                    return Capture::Exit((ExitReason::Error(e), Vec::new()));
                }
            }
        }

        let precompiles = self.precompile_set;
        let mut handle = StackExecutorHandle {
            executor: self,
            code_address,
            input: &input,
            gas_limit: Some(gas_limit),
            context: &context,
            is_static: frame_is_static,
            subcall_fatal: None,
        };
        let result = precompiles.execute(&mut handle);
        // Even a precompile that ignores its subcall's result cannot mask a fatal exit.
        let result = handle.subcall_fatal.map_or(result, |exit_status| {
            Some(Err(PrecompileFailure::Fatal { exit_status }))
        });
        if let Some(result) = result {
            // A precompile cannot turn a failed gas charge into success or a revert.
            let result = match (result, self.state.metadata().gasometer.check()) {
                (Ok(_) | Err(PrecompileFailure::Revert { .. }), Err(exit_status)) => {
                    Err(PrecompileFailure::Error { exit_status })
                }
                (result, _) => result,
            };
            return match result {
                Ok(PrecompileOutput {
                    exit_status,
                    output,
                }) => {
                    let _ = self.exit_substate(&StackExitKind::Succeeded);
                    Capture::Exit((ExitReason::Succeed(exit_status), output))
                }
                Err(PrecompileFailure::Error { exit_status }) => {
                    let _ = self.exit_substate(&StackExitKind::Failed);
                    Capture::Exit((ExitReason::Error(exit_status), Vec::new()))
                }
                Err(PrecompileFailure::Revert {
                    exit_status,
                    output,
                }) => {
                    let _ = self.exit_substate(&StackExitKind::Reverted);
                    Capture::Exit((ExitReason::Revert(exit_status), output))
                }
                Err(PrecompileFailure::Fatal { exit_status }) => {
                    self.state.metadata_mut().gasometer.fail();
                    let _ = self.exit_substate(&StackExitKind::Failed);
                    Capture::Exit((ExitReason::Fatal(exit_status), Vec::new()))
                }
            };
        }

        let machine = Machine::with_cached_code(
            code,
            Rc::new(input),
            self.config.stack_limit,
            self.config.memory_limit,
            &mut self.jump_dests,
        );
        let runtime = Runtime::with_machine(machine, context);

        Capture::Trap(StackExecutorCallInterrupt(TaggedRuntime {
            kind: RuntimeKind::Call(code_address),
            inner: MaybeBorrowed::Owned(runtime),
        }))
    }

    fn exit_substate_for_create(
        &mut self,
        created_address: H160,
        reason: ExitReason,
        return_data: Vec<u8>,
    ) -> (ExitReason, Option<H160>, Vec<u8>) {
        // EIP-3541: Reject new contract code starting with the 0xEF byte (EOF Magic)
        fn check_first_byte_eof_magic(config: &Config, code: &[u8]) -> Result<(), ExitError> {
            if config.disallow_executable_format && Some(&0xEF) == code.first() {
                return Err(ExitError::CreateContractStartingWithEF);
            }
            Ok(())
        }

        log::debug!(target: "evm", "Create execution using address {created_address}: {reason:?}");

        match reason {
            ExitReason::Succeed(s) => {
                let mut out = return_data;
                let address = created_address;
                // As of EIP-3541 code starting with 0xef cannot be deployed
                if let Err(e) = check_first_byte_eof_magic(self.config, &out) {
                    self.state.metadata_mut().gasometer.fail();
                    let _ = self.exit_substate(&StackExitKind::Failed);
                    return (e.into(), None, Vec::new());
                }

                if let Some(limit) = self.config.create_contract_limit
                    && out.len() > limit
                {
                    self.state.metadata_mut().gasometer.fail();
                    let _ = self.exit_substate(&StackExitKind::Failed);
                    return (ExitError::CreateContractLimit.into(), None, Vec::new());
                }

                // EELS Frontier keeps initcode effects and gas when code deposit cannot be
                // paid. Price without charging so this case does not fail the gasometer.
                let mut deposit_cost = gasometer::code_deposit_cost(out.len());
                if !self.config.create_fails_on_code_deposit_oog
                    && !deposit_cost.as_ref().is_ok_and(|&cost| cost <= self.gas())
                {
                    out.clear();
                    deposit_cost = Ok(0);
                }

                match deposit_cost
                    .and_then(|cost| self.state.metadata_mut().gasometer.record_cost(cost))
                {
                    Ok(()) => {
                        let exit_result = self.exit_substate(&StackExitKind::Succeeded);
                        event!(CreateOutput {
                            address,
                            code: &out,
                        });
                        self.state.set_code(address, out);
                        if let Err(e) = exit_result {
                            return (e.into(), None, Vec::new());
                        }
                        (ExitReason::Succeed(s), Some(address), Vec::new())
                    }
                    Err(e) => {
                        // Pricing overflow must fail the frame just like an unaffordable charge.
                        self.state.metadata_mut().gasometer.fail();
                        let _ = self.exit_substate(&StackExitKind::Failed);
                        (ExitReason::Error(e), None, Vec::new())
                    }
                }
            }
            ExitReason::Error(e) => {
                self.state.metadata_mut().gasometer.fail();
                let _ = self.exit_substate(&StackExitKind::Failed);
                (ExitReason::Error(e), None, Vec::new())
            }
            ExitReason::Revert(e) => {
                let _ = self.exit_substate(&StackExitKind::Reverted);
                (ExitReason::Revert(e), None, return_data)
            }
            ExitReason::Fatal(e) => {
                self.state.metadata_mut().gasometer.fail();
                let _ = self.exit_substate(&StackExitKind::Failed);
                (ExitReason::Fatal(e), None, Vec::new())
            }
        }
    }

    fn exit_substate_for_call(
        &mut self,
        code_address: H160,
        reason: &ExitReason,
        return_data: Vec<u8>,
    ) -> Vec<u8> {
        log::debug!(target: "evm", "Call execution using address {code_address}: {reason:?}");
        match reason {
            ExitReason::Succeed(_) => {
                let _ = self.exit_substate(&StackExitKind::Succeeded);
                return_data
            }
            ExitReason::Error(_) => {
                let _ = self.exit_substate(&StackExitKind::Failed);
                Vec::new()
            }
            ExitReason::Revert(_) => {
                let _ = self.exit_substate(&StackExitKind::Reverted);
                return_data
            }
            ExitReason::Fatal(_) => {
                self.state.metadata_mut().gasometer.fail();
                let _ = self.exit_substate(&StackExitKind::Failed);
                Vec::new()
            }
        }
    }

    /// Check whether an address has already been created.
    fn is_created(&self, address: H160) -> bool {
        self.state.is_created(address)
    }
}

impl<'config, S: StackState<'config>, P: PrecompileSet> InterpreterHandler
    for StackExecutor<'config, '_, S, P>
{
    #[inline]
    fn before_bytecode(
        &mut self,
        opcode: Opcode,
        _pc: usize,
        machine: &Machine,
        address: &H160,
    ) -> Result<(), ExitError> {
        #[cfg(feature = "tracing")]
        {
            use crate::runtime::tracing::Event::Step;
            crate::runtime::tracing::with(|listener| {
                #[allow(clippy::used_underscore_binding)]
                listener.event(Step {
                    address: *address,
                    opcode,
                    position: &Ok(_pc),
                    stack: machine.stack(),
                    memory: machine.memory(),
                });
            });
        }

        #[cfg(feature = "print-debug")]
        println!("### {opcode}");
        if let Some(cost) = gasometer::static_opcode_cost(opcode) {
            self.state
                .metadata_mut()
                .gasometer
                .record_cost(u64::from(cost))?;
        } else {
            let is_static = self.state.metadata().is_static;
            let mut prepared_memory_gas = None;
            let (gas_cost, memory_cost) = gasometer::dynamic_opcode_cost(
                *address,
                opcode,
                machine.stack(),
                is_static,
                self.config,
                self,
                |executor, gas, memory| {
                    prepared_memory_gas = Some(
                        executor
                            .state
                            .metadata_mut()
                            .gasometer
                            .check_gas(gas, memory)?,
                    );
                    Ok(())
                },
            )?;

            self.state
                .metadata_mut()
                .gasometer
                .record_dynamic_cost_prepared(gas_cost, memory_cost, prepared_memory_gas)?;
        }
        Ok(())
    }

    #[cfg(feature = "tracing")]
    #[inline]
    fn after_bytecode(
        &mut self,
        result: &Result<(), Capture<ExitReason, crate::core::Trap>>,
        machine: &Machine,
    ) {
        use crate::runtime::tracing::Event::StepResult;
        crate::runtime::tracing::with(|listener| {
            listener.event(StepResult {
                result,
                return_value: machine.return_value().as_slice(),
            });
        });
    }
}

pub struct StackExecutorCallInterrupt<'borrow>(TaggedRuntime<'borrow>);

pub struct StackExecutorCreateInterrupt<'borrow>(TaggedRuntime<'borrow>);

impl<'config, S: StackState<'config>, P: PrecompileSet> Handler
    for StackExecutor<'config, '_, S, P>
{
    type CreateInterrupt = StackExecutorCreateInterrupt<'static>;
    type CreateFeedback = Infallible;
    type CallInterrupt = StackExecutorCallInterrupt<'static>;
    type CallFeedback = Infallible;

    /// Get account balance
    /// NOTE: we don't need to cache it as by default it's `MemoryStackState` with cache flow
    fn balance(&self, address: H160) -> U256 {
        self.state.basic(address).balance
    }

    /// Fetch the code size of an address.
    /// The code is fetched to measure it; a backend that shares its code hands it over
    /// without a copy.
    ///
    /// According to EIP-7702, the code size of a delegated address is the size of its
    /// delegation designation (23 bytes), not of the delegated code.
    /// <https://eips.ethereum.org/EIPS/eip-7702#delegation-designation>
    fn code_size(&mut self, address: H160) -> U256 {
        U256::from(self.state.code_rc(address).len())
    }

    /// Return the account's own code hash for `EXTCODEHASH`.
    ///
    /// EIP-1052 distinguishes an absent or EIP-161-empty account (zero) from a non-empty
    /// account with no code (Keccak-256 of empty input). For an existing account, the
    /// executor asks the state for the hash; a backend may return it directly or compute it
    /// from the code. For EIP-7702, this hashes the designation, not the delegate's code.
    /// <https://eips.ethereum.org/EIPS/eip-7702#delegation-designation>
    fn code_hash(&mut self, address: H160) -> H256 {
        if !self.exists(address) {
            return H256::default();
        }
        self.state.code_hash(address)
    }

    /// Get account code
    fn code(&self, address: H160) -> Vec<u8> {
        self.state.code(address)
    }

    /// Get account storage by index
    fn storage(&self, address: H160, index: H256) -> H256 {
        self.state.storage(address, index)
    }

    fn original_storage(&self, address: H160, index: H256) -> H256 {
        self.state.original_storage(address, index)
    }

    /// Check is account exists on backend side
    fn exists(&self, address: H160) -> bool {
        if self.config.empty_considered_exists {
            self.state.exists(address)
        } else {
            self.state.exists(address) && !self.state.is_empty(address)
        }
    }

    /// Ordinary transactions treat precompiles as warm without inserting them into the
    /// access set. System calls consult the journal for them just like any other address.
    fn is_cold(&mut self, address: H160, maybe_index: Option<H256>) -> bool {
        match maybe_index {
            None => {
                (self.system_call_active || !self.precompile_set.is_precompile(address))
                    && self.state.is_cold(address)
            }
            Some(index) => self.state.is_storage_cold(address, index),
        }
    }

    fn gas_left(&self) -> U256 {
        U256::from(self.state.metadata().gasometer.gas())
    }

    fn gas_price(&self) -> U256 {
        self.state.gas_price()
    }

    fn origin(&self) -> H160 {
        self.state.origin()
    }

    fn block_hash(&self, number: U256) -> H256 {
        self.state.block_hash(number)
    }
    fn block_number(&self) -> U256 {
        self.state.block_number()
    }
    fn block_coinbase(&self) -> H160 {
        self.state.block_coinbase()
    }
    fn block_timestamp(&self) -> U256 {
        self.state.block_timestamp()
    }
    fn block_difficulty(&self) -> U256 {
        self.state.block_difficulty()
    }
    fn block_randomness(&self) -> Option<H256> {
        self.state.block_randomness()
    }
    fn block_gas_limit(&self) -> U256 {
        self.state.block_gas_limit()
    }
    fn block_base_fee_per_gas(&self) -> U256 {
        self.state.block_base_fee_per_gas()
    }
    fn chain_id(&self) -> U256 {
        self.state.chain_id()
    }
    fn deleted(&self, address: H160) -> bool {
        self.state.deleted(address)
    }

    fn set_storage(&mut self, address: H160, index: H256, value: H256) -> Result<(), ExitError> {
        self.state.set_storage(address, index, value);
        Ok(())
    }

    fn log(&mut self, address: H160, topics: Vec<H256>, data: Vec<u8>) -> Result<(), ExitError> {
        self.state.log(address, topics, data);
        Ok(())
    }

    /// Mark account as deleted
    /// - SELFDESTRUCT - CANCUN hard fork: EIP-6780
    fn mark_delete(&mut self, address: H160, target: H160) -> Result<(), ExitError> {
        let is_created = self.is_created(address);
        // SELFDESTRUCT - CANCUN hard fork: EIP-6780 - selfdestruct only if contract is created in the same tx
        if self.config.has_restricted_selfdestruct && !is_created && address == target {
            // State is not changed:
            // * if we are after Cancun upgrade specify the target is
            // same as selfdestructed account. The balance stays unchanged.
            return Ok(());
        }

        let balance = self.balance(address);

        event!(Suicide {
            target,
            address,
            balance,
        });

        self.state.transfer(Transfer {
            source: address,
            target,
            value: balance,
        })?;
        self.state.reset_balance(address);
        // For CANCUN hard fork SELFDESTRUCT (EIP-6780) state is not changed
        // or if SELFDESTRUCT in the same TX - account should selfdestruct
        if !self.config.has_restricted_selfdestruct || self.is_created(address) {
            self.state.set_deleted(address);
        }

        Ok(())
    }

    #[cfg(not(feature = "tracing"))]
    fn create(
        &mut self,
        caller: H160,
        scheme: CreateScheme,
        value: U256,
        init_code: Vec<u8>,
        target_gas: Option<u64>,
    ) -> Capture<(ExitReason, Vec<u8>), Self::CreateInterrupt> {
        self.create_inner(caller, scheme, value, init_code, target_gas, true)
    }

    #[cfg(feature = "tracing")]
    fn create(
        &mut self,
        caller: H160,
        scheme: CreateScheme,
        value: U256,
        init_code: Vec<u8>,
        target_gas: Option<u64>,
    ) -> Capture<(ExitReason, Vec<u8>), Self::CreateInterrupt> {
        let capture = self.create_inner(caller, scheme, value, init_code, target_gas, true);

        if let Capture::Exit((ref reason, ref return_value)) = capture {
            emit_exit!(reason, return_value);
        }

        capture
    }

    #[cfg(not(feature = "tracing"))]
    fn call(
        &mut self,
        code_address: H160,
        transfer: Option<Transfer>,
        input: Vec<u8>,
        target_gas: Option<u64>,
        is_static: bool,
        context: Context,
    ) -> Capture<(ExitReason, Vec<u8>), Self::CallInterrupt> {
        self.call_inner(
            code_address,
            transfer,
            input,
            target_gas,
            is_static,
            true,
            true,
            context,
        )
    }

    #[cfg(feature = "tracing")]
    fn call(
        &mut self,
        code_address: H160,
        transfer: Option<Transfer>,
        input: Vec<u8>,
        target_gas: Option<u64>,
        is_static: bool,
        context: Context,
    ) -> Capture<(ExitReason, Vec<u8>), Self::CallInterrupt> {
        let capture = self.call_inner(
            code_address,
            transfer,
            input,
            target_gas,
            is_static,
            true,
            true,
            context,
        );

        if let Capture::Exit((ref reason, ref return_value)) = capture {
            emit_exit!(reason, return_value);
        }

        capture
    }

    fn record_external_operation(&mut self, op: crate::ExternalOperation) -> Result<(), ExitError> {
        self.state.record_external_operation(op)
    }

    /// Returns `None` if `Cancun` hard fork is not enabled
    /// via `has_blob_base_fee` config.
    ///
    /// [EIP-4844]: Shard Blob Transactions
    /// [EIP-7516]: BLOBBASEFEE instruction
    fn blob_base_fee(&self) -> Option<u128> {
        if self.config.has_blob_base_fee {
            self.state.blob_gas_price()
        } else {
            None
        }
    }

    fn get_blob_hash(&self, index: usize) -> Option<U256> {
        if self.config.has_shard_blob_transactions {
            self.state.get_blob_hash(index)
        } else {
            None
        }
    }

    fn tstore(&mut self, address: H160, index: H256, value: U256) -> Result<(), ExitError> {
        if self.config.has_transient_storage {
            self.state.tstore(address, index, value)
        } else {
            Err(ExitError::InvalidCode(Opcode::TSTORE))
        }
    }

    fn tload(&mut self, address: H160, index: H256) -> Result<U256, ExitError> {
        if self.config.has_transient_storage {
            self.state.tload(address, index)
        } else {
            Err(ExitError::InvalidCode(Opcode::TLOAD))
        }
    }

    /// Return the target address of the authority delegation designation (EIP-7702).
    fn get_authority_target(&mut self, address: H160) -> Option<H160> {
        if self.config.has_authorization_list {
            self.state.get_authority_target(address)
        } else {
            None
        }
    }

    // Warm target according to EIP-2929
    // It warm up the target address or storage value by key. If in the target tuple
    // the storage is `None` then it's warming up the address.
    fn warm_target(&mut self, target: (H160, Option<H256>)) {
        match target {
            (address, None) => self.state.metadata_mut().access_address(address),
            (address, Some(key)) => self.state.metadata_mut().access_storage(address, key),
        }
    }
}

struct StackExecutorHandle<'inner, 'config, 'precompiles, S, P> {
    executor: &'inner mut StackExecutor<'config, 'precompiles, S, P>,
    code_address: H160,
    input: &'inner [u8],
    gas_limit: Option<u64>,
    context: &'inner Context,
    is_static: bool,
    subcall_fatal: Option<ExitFatal>,
}

impl<'config, S: StackState<'config>, P: PrecompileSet> PrecompileHandle
    for StackExecutorHandle<'_, 'config, '_, S, P>
{
    /// Performs the subcall in the context the precompile provides.
    ///
    /// The subcall is priced as the `CALL` opcode it stands in for (Yellow Paper Appendix H.2,
    /// `C_CALL`), which no opcode records for it. As in `dynamic_opcode_cost`, the gas known
    /// before the state access is checked first, then the target and its EIP-7702 delegate are
    /// warmed and the full cost is recorded: a target the frame cannot afford is never read, and
    /// a later access to the target is priced warm. A static frame transfers no value, as with
    /// the opcode.
    fn call(
        &mut self,
        code_address: H160,
        transfer: Option<Transfer>,
        input: Vec<u8>,
        gas_limit: Option<u64>,
        is_static: bool,
        context: &Context,
    ) -> (ExitReason, Vec<u8>) {
        if let Some(fatal) = &self.subcall_fatal {
            return (ExitReason::Fatal(fatal.clone()), Vec::new());
        }
        let value = transfer
            .as_ref()
            .map_or(U256_ZERO, |transfer| transfer.value);
        if self.is_static && !value.is_zero() {
            // The subcall fails as the `CALL` opcode does in a static context (execution specs:
            // `WriteInStaticContext`), and the frame's gas is consumed.
            self.executor.state.metadata_mut().gasometer.fail();
            return (
                ExitReason::Error(ExitError::InvalidCode(Opcode::CALL)),
                Vec::new(),
            );
        }
        // The input is priced as the memory a `CALL` reads it from, at offset zero.
        let memory_cost = Some(gasometer::MemoryCost {
            offset: 0,
            len: input.len(),
        });
        let target_is_cold = self.executor.is_cold(code_address, None);
        let prepared_memory_gas = match self.executor.state.metadata_mut().gasometer.check_gas(
            gasometer::call_access_gas(target_is_cold, !value.is_zero(), self.executor.config),
            memory_cost,
        ) {
            Ok(memory_gas) => memory_gas,
            Err(error) => return (ExitReason::Error(error), Vec::new()),
        };
        let delegated_designator_is_cold =
            gasometer::get_and_set_warm(self.executor, code_address, target_is_cold);
        let gas_cost = gasometer::GasCost::Call {
            value,
            // `None` forwards the available gas in `call_inner`; it is not an explicit
            // request for `u64::MAX`, which would fail the pre-EIP-150 affordability check.
            gas: gas_limit.map_or(U256_ZERO, U256::from),
            target_is_cold,
            delegated_designator_is_cold,
            new_account_charged: gasometer::call_checks_account(value, self.executor.config)
                && !self.executor.exists(code_address),
        };
        if let Err(error) = self
            .executor
            .state
            .metadata_mut()
            .gasometer
            .record_dynamic_cost_prepared(gas_cost, memory_cost, Some(prepared_memory_gas))
        {
            return (ExitReason::Error(error), Vec::new());
        }

        event!(PrecompileSubcall {
            code_address,
            transfer: &transfer,
            input: &input,
            target_gas: gas_limit,
            is_static,
            context
        });

        // Perform the subcall
        let result = match Handler::call(
            self.executor,
            code_address,
            transfer,
            input,
            gas_limit,
            is_static,
            context.clone(),
        ) {
            Capture::Exit((s, v)) => (s, v),
            Capture::Trap(rt) => {
                // Ideally this would pass the interrupt back to the executor so it could be
                // handled like any other call, however the type signature of this function does
                // not allow it. For now we'll make a recursive call instead of making a breaking
                // change to the precompile API. But this means a custom precompile could still
                // potentially cause a stack overflow if you're not careful.
                let mut call_stack: SmallVec<[TaggedRuntime; DEFAULT_CALL_STACK_CAPACITY]> =
                    smallvec!(rt.0);
                let (reason, _, return_data) =
                    self.executor.execute_with_call_stack(&mut call_stack);
                emit_exit!(reason, return_data)
            }
        };
        if let ExitReason::Fatal(fatal) = &result.0 {
            self.executor.state.metadata_mut().gasometer.fail();
            self.subcall_fatal = Some(fatal.clone());
        }
        result
    }

    /// Record cost to the Runtime gasometer.
    fn record_cost(&mut self, cost: u64) -> Result<(), ExitError> {
        self.executor
            .state
            .metadata_mut()
            .gasometer
            .record_cost(cost)
    }

    /// Record Substrate specific cost.
    fn record_external_cost(
        &mut self,
        ref_time: Option<u64>,
        proof_size: Option<u64>,
        storage_growth: Option<u64>,
    ) -> Result<(), ExitError> {
        // The same stop signal as in `log`; the fatal reason replaces it.
        if self.subcall_fatal.is_some() {
            return Err(ExitError::OutOfGas);
        }
        self.executor
            .state
            .record_external_cost(ref_time, proof_size, storage_growth)
    }

    /// Refund Substrate specific cost.
    fn refund_external_cost(&mut self, ref_time: Option<u64>, proof_size: Option<u64>) {
        if self.subcall_fatal.is_some() {
            return;
        }
        self.executor
            .state
            .refund_external_cost(ref_time, proof_size);
    }

    /// Retrieve the remaining gas.
    fn remaining_gas(&self) -> u64 {
        self.executor.state.metadata().gasometer.gas()
    }

    /// Record a log.
    fn log(&mut self, address: H160, topics: Vec<H256>, data: Vec<u8>) -> Result<(), ExitError> {
        // After a fatal subcall this error only tells the precompile to stop: the executor
        // replaces whatever it returns with the fatal reason. `ExitError` has no fatal
        // variant, so this matches what the failed gasometer returns from `record_cost`.
        if self.subcall_fatal.is_some() {
            return Err(ExitError::OutOfGas);
        }
        Handler::log(self.executor, address, topics, data)
    }

    /// Retrieve the code address (what is the address of the precompile being called).
    fn code_address(&self) -> H160 {
        self.code_address
    }

    /// Retrieve the input data the precompile is called with.
    fn input(&self) -> &[u8] {
        self.input
    }

    /// Retrieve the context in which the precompile is executed.
    fn context(&self) -> &Context {
        self.context
    }

    /// Is the precompile call is done statically.
    fn is_static(&self) -> bool {
        self.is_static
    }

    /// Retrieve the gas limit of this call.
    fn gas_limit(&self) -> Option<u64> {
        self.gas_limit
    }
}
