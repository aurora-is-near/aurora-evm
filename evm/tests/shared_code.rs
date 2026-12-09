//! A backend may share the code of an account with the executor through
//! [`Backend::code_rc`]; the executor then runs that allocation as is and reuses the jump
//! destination map it built for it.
//!
//! The execution scenarios compare the gas, state and results of copying and sharing backends
//! across nested calls, creation, re-creation after `SELFDESTRUCT`, and EIP-7702 delegation.
//! Lifetime tests also observe when the sharing backend regains exclusive ownership of code.

use aurora_evm::backend::{
    Apply, ApplyBackend, Backend, Basic, Log, MemoryAccount, MemoryBackend, MemoryVicinity,
};
use aurora_evm::executor::stack::{
    Authorization, MemoryStackState, PrecompileFailure, PrecompileHandle, PrecompileOutput,
    PrecompileSet, StackExecutor, StackSubstateMetadata,
};
use aurora_evm::{Config, Context, ExitReason, ExitRevert, ExitSucceed, Runtime, Valids};
use primitive_types::{H160, H256, U256};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::{Rc, Weak};

const STOP: u8 = 0x00;
const ADD: u8 = 0x01;
const ISZERO: u8 = 0x15;
const CALLER: u8 = 0x33;
const CALLDATASIZE: u8 = 0x36;
const CODECOPY: u8 = 0x39;
const EXTCODESIZE: u8 = 0x3b;
const EXTCODECOPY: u8 = 0x3c;
const RETURNDATASIZE: u8 = 0x3d;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const GAS: u8 = 0x5a;
const JUMPDEST: u8 = 0x5b;
const DUP1: u8 = 0x80;
const CREATE: u8 = 0xf0;
const CALL: u8 = 0xf1;
const RETURN: u8 = 0xf3;
const CREATE2: u8 = 0xf5;
const REVERT: u8 = 0xfd;
const SELFDESTRUCT: u8 = 0xff;

const GAS_LIMIT: u64 = 10_000_000;

const fn address(byte: u8) -> H160 {
    H160::repeat_byte(byte)
}

/// The transaction sender.
const SENDER: H160 = address(0xee);
/// The contract every transaction calls; its code is replaced before each transaction.
const DRIVER: H160 = address(0xdd);

/// A minimal assembler with one-byte jump labels.
#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<&'static str, usize>,
    references: Vec<(usize, &'static str)>,
}

impl Asm {
    fn op(mut self, opcode: u8) -> Self {
        self.code.push(opcode);
        self
    }

    fn push(mut self, data: &[u8]) -> Self {
        assert!((1..=32).contains(&data.len()));

        self.code.push(0x5f + u8::try_from(data.len()).unwrap());
        self.code.extend_from_slice(data);
        self
    }

    fn push_offset(self, offset: usize) -> Self {
        self.push(&u16::try_from(offset).unwrap().to_be_bytes())
    }

    /// `PUSH1` of the offset `label` is placed at.
    fn push_label(mut self, label: &'static str) -> Self {
        self.code.push(0x60);
        self.references.push((self.code.len(), label));
        self.code.push(0);
        self
    }

    fn label(mut self, label: &'static str) -> Self {
        assert!(self.labels.insert(label, self.code.len()).is_none());

        self
    }

    fn jumpdest(self, label: &'static str) -> Self {
        self.label(label).op(JUMPDEST)
    }

    fn bytes(mut self, bytes: &[u8]) -> Self {
        self.code.extend_from_slice(bytes);
        self
    }

    fn build(mut self) -> Vec<u8> {
        for (position, label) in self.references {
            self.code[position] = u8::try_from(self.labels[label]).unwrap();
        }

        self.code
    }
}

/// Where a leaf contract keeps its jump destinations.
#[derive(Clone, Copy)]
enum Layout {
    A,
    B,
}

/// Runtime code returning `value` as a word, or self-destructing when it gets call data.
///
/// Both layouts are equally long and reach their body and their self-destruct through jumps.
/// A destination of one layout is push data or another opcode in the other one
/// (see [`layouts_do_not_share_jump_destinations`]), so code of one layout fails with
/// `InvalidJump` if it runs with the jump destination map of the other.
fn leaf(layout: Layout, value: u8) -> Vec<u8> {
    let asm = Asm::default()
        .op(CALLDATASIZE)
        .push_label("destruct")
        .op(JUMPI)
        .push_label("body")
        .op(JUMP);
    let asm = match layout {
        Layout::A => asm.push(&[JUMPDEST]),
        Layout::B => asm.op(STOP),
    };
    let asm = asm
        .jumpdest("body")
        .push(&[value])
        .push(&[0])
        .op(MSTORE)
        .push(&[0x20])
        .push(&[0])
        .op(RETURN)
        .jumpdest("destruct")
        .op(CALLER)
        .op(SELFDESTRUCT);
    match layout {
        Layout::A => asm,
        Layout::B => asm.op(STOP),
    }
    .build()
}

/// Init code deploying `runtime`.
fn init_code_of(runtime: &[u8]) -> Vec<u8> {
    Asm::default()
        .push(&[u8::try_from(runtime.len()).unwrap()])
        .op(DUP1)
        .push_label("runtime")
        .push(&[0])
        .op(CODECOPY)
        .push(&[0])
        .op(RETURN)
        .label("runtime")
        .bytes(runtime)
        .build()
}

/// Init code deploying a copy of the code `template` has at that moment. The init code
/// itself does not change, so `CREATE2` gives contracts with different code one address.
fn init_code_copying(template: H160) -> Vec<u8> {
    Asm::default()
        .push(template.as_bytes())
        .op(EXTCODESIZE)
        .op(DUP1)
        .push(&[0])
        .push(&[0])
        .push(template.as_bytes())
        .op(EXTCODECOPY)
        .push(&[0])
        .op(RETURN)
        .build()
}

/// Code creating a contract from `init_code` with `create_opcode` (`CREATE2` uses the zero
/// salt) and returning its address, or zero if the creation failed.
fn factory(create_opcode: u8, init_code: &[u8]) -> Vec<u8> {
    let init_len = [u8::try_from(init_code.len()).unwrap()];
    let asm = Asm::default()
        .push(&init_len)
        .push_label("init_code")
        .push(&[0])
        .op(CODECOPY);
    let asm = if create_opcode == CREATE2 {
        asm.push(&[0])
    } else {
        asm
    };
    asm.push(&init_len)
        .push(&[0])
        .push(&[0])
        .op(create_opcode)
        .push(&[0])
        .op(MSTORE)
        .push(&[0x20])
        .push(&[0])
        .op(RETURN)
        .label("init_code")
        .bytes(init_code)
        .build()
}

/// One call made by the driver contract.
#[derive(Clone, Copy)]
enum Step {
    /// Call the address without call data.
    Call(H160),
    /// Call the address an earlier step, a call to a factory, returned.
    CallCreatedBy(usize),
    /// Call the address with one byte of call data: a leaf self-destructs.
    Destruct(H160),
    /// Self-destruct the leaf an earlier step created.
    DestructCreatedBy(usize),
}

/// Success flag, full return-data length in bytes, and the first word copied by CALL.
type Observed = (bool, usize, U256);
const OBSERVATION_SIZE: usize = 0x60;

/// Run each call in turn and return one three-word observation per step.
fn driver(steps: &[Step]) -> Vec<u8> {
    let returned_word = |step: usize| step * OBSERVATION_SIZE + 0x40;
    let mut asm = Asm::default();

    for (index, step) in steps.iter().enumerate() {
        let call_data_len = match step {
            Step::Call(_) | Step::CallCreatedBy(_) => 0,
            Step::Destruct(_) | Step::DestructCreatedBy(_) => 1,
        };
        // CALL takes: gas, address, value, args offset, args size, return offset, return size.
        asm = asm
            .push(&[0x20])
            .push_offset(returned_word(index))
            .push(&[call_data_len])
            .push(&[0])
            .push(&[0]);
        asm = match step {
            Step::Call(target) | Step::Destruct(target) => asm.push(target.as_bytes()),
            Step::CallCreatedBy(factory_step) | Step::DestructCreatedBy(factory_step) => {
                assert!(*factory_step < index);

                asm.push_offset(returned_word(*factory_step)).op(MLOAD)
            }
        };
        let base = index * OBSERVATION_SIZE;
        asm = asm
            .op(GAS)
            .op(CALL)
            .op(RETURNDATASIZE)
            .push_offset(base + 0x20)
            .op(MSTORE)
            .push_offset(base)
            .op(MSTORE);
    }

    asm.push_offset(steps.len() * OBSERVATION_SIZE)
        .push(&[0])
        .op(RETURN)
        .build()
}

fn observed(output: &[u8]) -> Vec<Observed> {
    let (observations, remainder) = output.as_chunks::<OBSERVATION_SIZE>();

    assert_eq!(remainder, []);

    observations
        .iter()
        .map(|chunk| {
            let success = U256::from_big_endian(&chunk[..0x20]);

            assert!(success <= U256::one());

            (
                success == U256::one(),
                usize::try_from(U256::from_big_endian(&chunk[0x20..0x40])).unwrap(),
                U256::from_big_endian(&chunk[0x40..]),
            )
        })
        .collect()
}

fn returned(value: u8) -> Observed {
    (true, 32, U256::from(value))
}

fn created(address: H160) -> Observed {
    (true, 32, U256::from_big_endian(address.as_bytes()))
}

/// A successful call that returned nothing: the target has no code or self-destructed.
const NOTHING: Observed = (true, 0, U256::zero());
/// The factory call succeeded, but creation failed and the factory returned a zero word.
const NOT_CREATED: Observed = (true, 32, U256::zero());

fn vicinity() -> &'static MemoryVicinity {
    static VICINITY: std::sync::LazyLock<MemoryVicinity> =
        std::sync::LazyLock::new(|| MemoryVicinity {
            gas_price: U256::zero(),
            effective_gas_price: U256::zero(),
            origin: SENDER,
            chain_id: U256::one(),
            block_hashes: Vec::new(),
            block_number: U256::one(),
            block_coinbase: H160::zero(),
            block_timestamp: U256::one(),
            block_difficulty: U256::zero(),
            block_gas_limit: U256::from(GAS_LIMIT),
            block_base_fee_per_gas: U256::zero(),
            block_randomness: Some(H256::zero()),
            blob_gas_price: None,
            blob_hashes: Vec::new(),
        });

    &VICINITY
}

/// A backend the scenarios can be replayed on.
trait TestBackend: Backend + ApplyBackend {
    fn new(state: BTreeMap<H160, MemoryAccount>) -> Self;
    fn state(&self) -> &BTreeMap<H160, MemoryAccount>;
    /// Replaces the code of an account between transactions.
    fn set_code(&mut self, address: H160, code: Vec<u8>);
    /// Calls to the owned `code` API, not allocations that first populate the sharing backend.
    fn owned_code_reads(&self) -> Option<usize>;
}

impl TestBackend for MemoryBackend<'static> {
    fn new(state: BTreeMap<H160, MemoryAccount>) -> Self {
        MemoryBackend::new(vicinity(), state)
    }

    fn state(&self) -> &BTreeMap<H160, MemoryAccount> {
        MemoryBackend::state(self)
    }

    fn set_code(&mut self, address: H160, code: Vec<u8>) {
        self.state_mut().entry(address).or_default().code = code;
    }

    fn owned_code_reads(&self) -> Option<usize> {
        None
    }
}

/// A backend that hands out one `Rc` per account code, as a backend with a code cache does,
/// and forgets them whenever its state changes.
struct SharingBackend {
    inner: MemoryBackend<'static>,
    shared: RefCell<BTreeMap<H160, Rc<Vec<u8>>>>,
    owned_code_reads: Cell<usize>,
}

impl Backend for SharingBackend {
    fn gas_price(&self) -> U256 {
        self.inner.gas_price()
    }
    fn origin(&self) -> H160 {
        self.inner.origin()
    }
    fn block_hash(&self, number: U256) -> H256 {
        self.inner.block_hash(number)
    }
    fn block_number(&self) -> U256 {
        self.inner.block_number()
    }
    fn block_coinbase(&self) -> H160 {
        self.inner.block_coinbase()
    }
    fn block_timestamp(&self) -> U256 {
        self.inner.block_timestamp()
    }
    fn block_difficulty(&self) -> U256 {
        self.inner.block_difficulty()
    }
    fn block_randomness(&self) -> Option<H256> {
        self.inner.block_randomness()
    }
    fn block_gas_limit(&self) -> U256 {
        self.inner.block_gas_limit()
    }
    fn block_base_fee_per_gas(&self) -> U256 {
        self.inner.block_base_fee_per_gas()
    }
    fn chain_id(&self) -> U256 {
        self.inner.chain_id()
    }
    fn exists(&self, address: H160) -> bool {
        self.inner.exists(address)
    }
    fn basic(&self, address: H160) -> Basic {
        self.inner.basic(address)
    }
    fn code(&self, address: H160) -> Vec<u8> {
        self.owned_code_reads.set(self.owned_code_reads.get() + 1);
        self.inner.code(address)
    }
    fn code_rc(&self, address: H160) -> Rc<Vec<u8>> {
        Rc::clone(
            self.shared
                .borrow_mut()
                .entry(address)
                .or_insert_with(|| Rc::new(self.inner.code(address))),
        )
    }
    fn code_hash(&self, address: H160) -> H256 {
        self.inner.code_hash(address)
    }
    fn has_code(&self, address: H160) -> bool {
        self.inner.has_code(address)
    }
    fn storage(&self, address: H160, index: H256) -> H256 {
        self.inner.storage(address, index)
    }
    fn is_empty_storage(&self, address: H160) -> bool {
        self.inner.is_empty_storage(address)
    }
    fn original_storage(&self, address: H160, index: H256) -> H256 {
        self.inner.original_storage(address, index)
    }
    fn blob_gas_price(&self) -> Option<u128> {
        self.inner.blob_gas_price()
    }
    fn get_blob_hash(&self, index: usize) -> Option<U256> {
        self.inner.get_blob_hash(index)
    }
}

impl ApplyBackend for SharingBackend {
    fn apply<A, I, L>(&mut self, values: A, logs: L, delete_empty: bool)
    where
        A: IntoIterator<Item = Apply<I>>,
        I: IntoIterator<Item = (H256, H256)>,
        L: IntoIterator<Item = Log>,
    {
        self.shared.get_mut().clear();
        self.inner.apply(values, logs, delete_empty);
    }
}

impl TestBackend for SharingBackend {
    fn new(state: BTreeMap<H160, MemoryAccount>) -> Self {
        Self {
            inner: MemoryBackend::new(vicinity(), state),
            shared: RefCell::default(),
            owned_code_reads: Cell::new(0),
        }
    }

    fn state(&self) -> &BTreeMap<H160, MemoryAccount> {
        self.inner.state()
    }

    fn set_code(&mut self, address: H160, code: Vec<u8>) {
        self.shared.get_mut().clear();
        self.inner.set_code(address, code);
    }

    fn owned_code_reads(&self) -> Option<usize> {
        Some(self.owned_code_reads.get())
    }
}

/// What one transaction did, as far as a caller can tell.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    reason: ExitReason,
    observed: Vec<Observed>,
    used_gas: u64,
    state: BTreeMap<H160, MemoryAccount>,
}

/// A transaction calling the driver contract, which makes `steps`.
struct Transaction {
    steps: Vec<Step>,
    authorization_list: Vec<Authorization>,
    /// Code written to accounts before the transaction, outside of the EVM.
    code_updates: Vec<(H160, Vec<u8>)>,
}

impl Transaction {
    fn new(steps: &[Step]) -> Self {
        Self {
            steps: steps.to_vec(),
            authorization_list: Vec::new(),
            code_updates: Vec::new(),
        }
    }

    fn with_authorization(mut self, authorization: Authorization) -> Self {
        self.authorization_list.push(authorization);
        self
    }

    fn with_code_update(mut self, address: H160, code: Vec<u8>) -> Self {
        self.code_updates.push((address, code));
        self
    }
}

/// Runs the transaction in an executor of its own and applies its changes to the backend.
fn transact<B: TestBackend>(backend: &mut B, config: &Config, transaction: Transaction) -> Outcome {
    for (address, code) in transaction.code_updates {
        backend.set_code(address, code);
    }

    backend.set_code(DRIVER, driver(&transaction.steps));

    let (reason, output, used_gas, values, logs) = {
        let metadata = StackSubstateMetadata::new(GAS_LIMIT, config);
        let state = MemoryStackState::new(metadata, &*backend);
        let mut executor = StackExecutor::new_with_precompiles(state, config, &());
        let (reason, output) = executor.transact_call(
            SENDER,
            DRIVER,
            U256::zero(),
            Vec::new(),
            GAS_LIMIT,
            Vec::new(),
            transaction.authorization_list,
        );
        let used_gas = executor.used_gas();
        let (values, logs) = executor.into_state().deconstruct();
        let values: Vec<Apply<Vec<(H256, H256)>>> = values
            .into_iter()
            .map(|apply| match apply {
                Apply::Modify {
                    address,
                    basic,
                    code,
                    storage,
                    reset_storage,
                } => Apply::Modify {
                    address,
                    basic,
                    code,
                    storage: storage.into_iter().collect(),
                    reset_storage,
                },
                Apply::Delete { address } => Apply::Delete { address },
            })
            .collect();
        let logs: Vec<Log> = logs.into_iter().collect();
        (reason, output, used_gas, values, logs)
    };
    backend.apply(values, logs, true);

    Outcome {
        reason,
        observed: observed(&output),
        used_gas,
        state: backend.state().clone(),
    }
}

const fn account(code: Vec<u8>) -> MemoryAccount {
    MemoryAccount {
        nonce: U256::one(),
        balance: U256::zero(),
        storage: BTreeMap::new(),
        code,
    }
}

/// Builds a transaction from the outcomes of the transactions before it.
type TransactionBuilder<'a> = &'a dyn Fn(&[Outcome]) -> Transaction;

/// Runs the transactions on a backend of type `B`.
fn replay<B: TestBackend>(
    config: &Config,
    state: &BTreeMap<H160, MemoryAccount>,
    transactions: &[TransactionBuilder],
) -> (Vec<Outcome>, Option<usize>) {
    let mut backend = B::new(state.clone());
    let mut outcomes = Vec::new();

    for transaction in transactions {
        let outcome = transact(&mut backend, config, transaction(&outcomes));

        assert_eq!(outcome.reason, ExitReason::Succeed(ExitSucceed::Returned));

        outcomes.push(outcome);
    }

    (outcomes, backend.owned_code_reads())
}

/// Replays the transactions on a copying and on a sharing backend, requires identical
/// outcomes and returns them with the sharing backend's number of owned code reads.
fn replay_on_both_backends(
    config: &Config,
    state: &BTreeMap<H160, MemoryAccount>,
    transactions: &[TransactionBuilder],
) -> (Vec<Outcome>, usize) {
    let (copying, _) = replay::<MemoryBackend<'static>>(config, state, transactions);
    let (sharing, owned_code_reads) = replay::<SharingBackend>(config, state, transactions);

    assert_eq!(copying, sharing);

    (sharing, owned_code_reads.unwrap())
}

/// The address a factory step of an earlier transaction returned.
fn created_in(outcome: &Outcome, step: usize) -> H160 {
    let (success, return_size, word) = outcome.observed[step];

    assert!(success);
    assert_eq!(return_size, 32);
    assert!(!word.is_zero());

    H160::from_slice(&word.to_big_endian()[12..])
}

/// The address `factory` gives the first contract it creates from `state`.
fn first_created_by(config: &Config, state: &BTreeMap<H160, MemoryAccount>, factory: H160) -> H160 {
    let (outcomes, _) = replay::<MemoryBackend<'static>>(
        config,
        state,
        &[&|_| Transaction::new(&[Step::Call(factory)])],
    );
    created_in(&outcomes[0], 0)
}

#[test]
fn layouts_do_not_share_jump_destinations() {
    let a = leaf(Layout::A, 1);
    let b = leaf(Layout::B, 1);

    assert_eq!(a.len(), b.len());

    let destinations = |code: &[u8]| -> Vec<usize> {
        let valids = Valids::new(code);
        (0..code.len())
            .filter(|position| valids.is_valid(*position))
            .collect()
    };
    let (a_destinations, b_destinations) = (destinations(&a), destinations(&b));

    assert_eq!(a_destinations.len(), 2);
    assert_eq!(b_destinations.len(), 2);
    assert!(
        a_destinations
            .iter()
            .all(|position| !b_destinations.contains(position))
    );
}

#[test]
fn nested_calls_resume_with_the_parent_map_after_a_child_revert() {
    let parent = address(0xa1);
    let child = address(0xb2);

    // The child jumps to its own destination and reverts with a recognizable word.
    let mut child_code = Asm::default()
        .push_label("revert")
        .op(JUMP)
        .jumpdest("revert")
        .push(&[41])
        .push(&[0])
        .op(MSTORE)
        .push(&[32])
        .push(&[0])
        .op(REVERT)
        .build();

    // The parent must resume with its own map, take the branch, and return the child's word + 1.
    let parent_code = Asm::default()
        .push(&[32])
        .push(&[0])
        .push(&[0])
        .push(&[0])
        .push(&[0])
        .push(child.as_bytes())
        .op(GAS)
        .op(CALL)
        .op(ISZERO)
        .push_label("resume")
        .op(JUMPI)
        .op(STOP)
        .jumpdest("resume")
        .push(&[0])
        .op(MLOAD)
        .push(&[1])
        .op(ADD)
        .push(&[0])
        .op(MSTORE)
        .push(&[32])
        .push(&[0])
        .op(RETURN)
        .build();
    child_code.resize(parent_code.len(), STOP);

    assert_ne!(Valids::new(&parent_code), Valids::new(&child_code));

    let state = BTreeMap::from([
        (SENDER, account(Vec::new())),
        (parent, account(parent_code)),
        (child, account(child_code)),
    ]);
    let calls = [Step::Call(parent), Step::Call(child), Step::Call(parent)];
    let (outcomes, owned_code_reads) =
        replay_on_both_backends(&Config::osaka(), &state, &[&|_| Transaction::new(&calls)]);

    assert_eq!(
        outcomes[0].observed,
        [returned(42), (false, 32, U256::from(41)), returned(42)]
    );
    assert_eq!(owned_code_reads, 0);
}

#[test]
fn finishing_a_transaction_releases_its_cached_code_before_the_executor_is_dropped() {
    let target = address(0xa1);
    let config = Config::osaka();

    for (exit, expected) in [
        (RETURN, ExitReason::Succeed(ExitSucceed::Returned)),
        (REVERT, ExitReason::Revert(ExitRevert::Reverted)),
    ] {
        let code = Asm::default()
            .push_label("exit")
            .op(JUMP)
            .jumpdest("exit")
            .push(&[0])
            .push(&[0])
            .op(exit)
            .build();
        let backend = SharingBackend::new(BTreeMap::from([
            (SENDER, account(Vec::new())),
            (target, account(code)),
        ]));
        let code = Rc::downgrade(&backend.code_rc(target));
        let metadata = StackSubstateMetadata::new(GAS_LIMIT, &config);
        let state = MemoryStackState::new(metadata, &backend);
        let mut executor = StackExecutor::new_with_precompiles(state, &config, &());
        let (reason, _) = executor.transact_call(
            SENDER,
            target,
            U256::zero(),
            Vec::new(),
            GAS_LIMIT,
            Vec::new(),
            Vec::new(),
        );

        assert_eq!(reason, expected);
        // Only the backend still owns the code, even though the executor is still alive.
        assert_eq!(code.strong_count(), 1);
    }
}

/// Reports how many owners the child's code has after each reverted subcall, before root exit.
struct RepeatingPrecompile {
    child: H160,
    code: Weak<Vec<u8>>,
}

impl PrecompileSet for RepeatingPrecompile {
    fn is_precompile(&self, address: H160) -> bool {
        address == DRIVER
    }

    fn execute(
        &self,
        handle: &mut impl PrecompileHandle,
    ) -> Option<Result<PrecompileOutput, PrecompileFailure>> {
        if !self.is_precompile(handle.code_address()) {
            return None;
        }

        let context = Context {
            caller: DRIVER,
            address: self.child,
            apparent_value: U256::zero(),
        };
        let mut owners = Vec::new();

        for _ in 0..2 {
            let (reason, _) = handle.call(self.child, None, Vec::new(), None, false, &context);

            assert_eq!(reason, ExitReason::Revert(ExitRevert::Reverted));

            owners.push(u8::try_from(self.code.strong_count()).unwrap());
        }

        Some(Ok(PrecompileOutput {
            exit_status: ExitSucceed::Returned,
            output: owners,
        }))
    }
}

#[test]
fn cached_code_survives_reverted_precompile_subcalls_until_the_root_exits() {
    let child = address(0xb2);
    let code = Asm::default()
        .push_label("revert")
        .op(JUMP)
        .jumpdest("revert")
        .push(&[0])
        .push(&[0])
        .op(REVERT)
        .build();
    let backend = SharingBackend::new(BTreeMap::from([
        (SENDER, account(Vec::new())),
        (child, account(code)),
    ]));
    let precompile = RepeatingPrecompile {
        child,
        code: Rc::downgrade(&backend.code_rc(child)),
    };
    let config = Config::osaka();
    let metadata = StackSubstateMetadata::new(GAS_LIMIT, &config);
    let state = MemoryStackState::new(metadata, &backend);
    let mut executor = StackExecutor::new_with_precompiles(state, &config, &precompile);
    let (reason, owners) = executor.transact_call(
        SENDER,
        DRIVER,
        U256::zero(),
        Vec::new(),
        GAS_LIMIT,
        Vec::new(),
        Vec::new(),
    );

    assert_eq!(reason, ExitReason::Succeed(ExitSucceed::Returned));
    // Inside the precompile: backend + cache. After the root exits: backend only.
    assert_eq!(owners, [2, 2]);
    assert_eq!(precompile.code.strong_count(), 1);
}

/// Records how many owners a code allocation has whenever the precompile is called.
struct OwnersObserver {
    address: H160,
    code: Weak<Vec<u8>>,
    seen: RefCell<Vec<usize>>,
}

impl PrecompileSet for OwnersObserver {
    fn is_precompile(&self, address: H160) -> bool {
        address == self.address
    }

    fn execute(
        &self,
        handle: &mut impl PrecompileHandle,
    ) -> Option<Result<PrecompileOutput, PrecompileFailure>> {
        if !self.is_precompile(handle.code_address()) {
            return None;
        }

        self.seen.borrow_mut().push(self.code.strong_count());

        Some(Ok(PrecompileOutput {
            exit_status: ExitSucceed::Returned,
            output: Vec::new(),
        }))
    }
}

/// An executor over a sharing backend with the observing precompile.
type ObservedExecutor<'a> =
    StackExecutor<'a, 'a, MemoryStackState<'a, 'a, SharingBackend>, OwnersObserver>;
/// Starts one root execution and returns its exit reason.
type Root<'a> = &'a dyn Fn(&mut ObservedExecutor<'_>) -> ExitReason;

/// Every kind of root execution keeps the code it called until it exits and releases it
/// then: a call, a create and a `CREATE2` transaction, a system call, and a runtime passed
/// to `execute`.
#[test]
fn every_root_execution_releases_its_cached_code_when_it_exits() {
    let target = address(0xa1);
    let root = address(0xc3);
    let observer = address(0x0f);
    let config = Config::osaka();
    let target_code = Asm::default()
        .push_label("stop")
        .op(JUMP)
        .jumpdest("stop")
        .op(STOP)
        .build();

    // Calls the target, whose code the executor caches, and then the observing precompile.
    let mut root_code = Asm::default();

    for callee in [target, observer] {
        root_code = root_code
            .push(&[0])
            .push(&[0])
            .push(&[0])
            .push(&[0])
            .push(&[0])
            .push(callee.as_bytes())
            .op(GAS)
            .op(CALL);
    }

    let root_code = root_code.op(STOP).build();

    let roots: [(&str, Root<'_>); 5] = [
        ("call transaction", &|executor| {
            let (reason, _) = executor.transact_call(
                SENDER,
                root,
                U256::zero(),
                Vec::new(),
                GAS_LIMIT,
                Vec::new(),
                Vec::new(),
            );
            reason
        }),
        ("create transaction", &|executor| {
            let (reason, _) = executor.transact_create(
                SENDER,
                U256::zero(),
                root_code.clone(),
                GAS_LIMIT,
                Vec::new(),
            );
            reason
        }),
        ("create2 transaction", &|executor| {
            let (reason, _) = executor.transact_create2(
                SENDER,
                U256::zero(),
                root_code.clone(),
                H256::zero(),
                GAS_LIMIT,
                Vec::new(),
            );
            reason
        }),
        ("system call", &|executor| {
            let (reason, _) = executor.system_call(SENDER, root, Vec::new());
            reason
        }),
        ("execute", &|executor| {
            let context = Context {
                address: root,
                caller: SENDER,
                apparent_value: U256::zero(),
            };
            let mut runtime = Runtime::new(
                Rc::new(root_code.clone()),
                Rc::new(Vec::new()),
                context,
                config.stack_limit,
                config.memory_limit,
            );
            executor.execute(&mut runtime)
        }),
    ];

    for (name, run) in roots {
        let backend = SharingBackend::new(BTreeMap::from([
            (SENDER, account(Vec::new())),
            (target, account(target_code.clone())),
            (root, account(root_code.clone())),
        ]));
        let precompile = OwnersObserver {
            address: observer,
            code: Rc::downgrade(&backend.code_rc(target)),
            seen: RefCell::default(),
        };
        let metadata = StackSubstateMetadata::new(GAS_LIMIT, &config);
        let state = MemoryStackState::new(metadata, &backend);
        let mut executor = StackExecutor::new_with_precompiles(state, &config, &precompile);
        let reason = run(&mut executor);

        assert!(reason.is_succeed(), "{name}: {reason:?}");
        // While the root runs: the backend and the cache. After it: the backend alone,
        // although the executor is still alive.
        assert_eq!(*precompile.seen.borrow(), [2], "{name}");
        assert_eq!(precompile.code.strong_count(), 1, "{name}");
    }
}

/// Contracts created by `CREATE` and `CREATE2` are called in the transaction that creates
/// them, between calls to a contract of the other layout that the backend shares.
#[test]
fn calls_contracts_created_in_the_same_transaction() {
    let existing = address(0x01);
    let plain_factory = address(0x02);
    let salted_factory = address(0x03);
    let state = BTreeMap::from([
        (SENDER, account(Vec::new())),
        (existing, account(leaf(Layout::A, 0xa1))),
        (
            plain_factory,
            account(factory(CREATE, &init_code_of(&leaf(Layout::B, 0xb1)))),
        ),
        (
            salted_factory,
            account(factory(CREATE2, &init_code_of(&leaf(Layout::B, 0xb2)))),
        ),
    ]);

    let config = Config::osaka();
    let plain_child = first_created_by(&config, &state, plain_factory);
    let salted_child = first_created_by(&config, &state, salted_factory);

    assert_ne!(plain_child, salted_child);

    let (outcomes, owned_code_reads) = replay_on_both_backends(
        &config,
        &state,
        &[
            &|_| {
                Transaction::new(&[
                    // The addresses are called while they have no code yet.
                    Step::Call(plain_child),
                    Step::Call(salted_child),
                    Step::Call(existing),
                    Step::Call(plain_factory),
                    Step::CallCreatedBy(3),
                    Step::Call(existing),
                    Step::Call(salted_factory),
                    Step::CallCreatedBy(6),
                    Step::Call(plain_child),
                    Step::Call(existing),
                    Step::Call(salted_child),
                ])
            },
            // The created code is now served by the backend.
            &|_| {
                Transaction::new(&[
                    Step::Call(plain_child),
                    Step::Call(existing),
                    Step::Call(salted_child),
                    Step::Call(plain_child),
                ])
            },
        ],
    );

    assert_eq!(
        outcomes[0].observed,
        [
            NOTHING,
            NOTHING,
            returned(0xa1),
            created(plain_child),
            returned(0xb1),
            returned(0xa1),
            created(salted_child),
            returned(0xb2),
            returned(0xb1),
            returned(0xa1),
            returned(0xb2),
        ]
    );
    assert_eq!(
        outcomes[1].observed,
        [
            returned(0xb1),
            returned(0xa1),
            returned(0xb2),
            returned(0xb1)
        ]
    );
    assert_eq!(outcomes[1].state[&plain_child].code, leaf(Layout::B, 0xb1));
    assert_eq!(outcomes[1].state[&salted_child].code, leaf(Layout::B, 0xb2));
    // Executing the calls and creations does not request owned code from the backend.
    assert_eq!(owned_code_reads, 0);
}

/// Holds the code the factory of the re-creation scenarios deploys.
const TEMPLATE: H160 = address(0x01);
/// Creates a copy of the template's code with `CREATE2`, always at the same address.
const FACTORY: H160 = address(0x02);
/// Contracts of both layouts that never change and stay shared by the backend.
const STABLE_A: H160 = address(0x0a);
const STABLE_B: H160 = address(0x0b);

fn recreation_state() -> BTreeMap<H160, MemoryAccount> {
    BTreeMap::from([
        (SENDER, account(Vec::new())),
        (TEMPLATE, account(leaf(Layout::A, 0xa1))),
        (
            FACTORY,
            account(factory(CREATE2, &init_code_copying(TEMPLATE))),
        ),
        (STABLE_A, account(leaf(Layout::A, 0xaa))),
        (STABLE_B, account(leaf(Layout::B, 0xbb))),
    ])
}

/// A contract is created by `CREATE2` and self-destructs in one transaction (EIP-6780), and
/// the next transaction creates other code at the same address.
#[test]
fn calls_a_contract_recreated_after_selfdestruct_in_its_creating_transaction() {
    let state = recreation_state();

    let (outcomes, owned_code_reads) = replay_on_both_backends(
        &Config::osaka(),
        &state,
        &[
            &|_| {
                Transaction::new(&[
                    Step::Call(STABLE_A),
                    Step::Call(STABLE_B),
                    Step::Call(TEMPLATE),
                    Step::Call(FACTORY),
                    Step::CallCreatedBy(3),
                    Step::DestructCreatedBy(3),
                    // The account is only removed when the transaction ends.
                    Step::CallCreatedBy(3),
                    Step::Call(FACTORY),
                    Step::CallCreatedBy(3),
                ])
            },
            &|outcomes| {
                let recreated = created_in(&outcomes[0], 3);
                Transaction::new(&[
                    Step::Call(STABLE_A),
                    Step::Call(STABLE_B),
                    Step::Call(recreated),
                    Step::Call(FACTORY),
                    Step::Call(recreated),
                    Step::Call(TEMPLATE),
                    Step::Call(recreated),
                ])
                .with_code_update(TEMPLATE, leaf(Layout::B, 0xb1))
            },
            &|outcomes| {
                let recreated = created_in(&outcomes[0], 3);
                Transaction::new(&[
                    Step::Call(STABLE_A),
                    Step::Call(STABLE_B),
                    Step::Call(recreated),
                    Step::Call(TEMPLATE),
                    Step::Call(recreated),
                ])
            },
        ],
    );

    let recreated = created_in(&outcomes[0], 3);

    assert_eq!(
        outcomes[0].observed,
        [
            returned(0xaa),
            returned(0xbb),
            returned(0xa1),
            created(recreated),
            returned(0xa1),
            NOTHING,
            returned(0xa1),
            NOT_CREATED,
            returned(0xa1),
        ]
    );
    assert!(!outcomes[0].state.contains_key(&recreated));
    assert_eq!(
        outcomes[1].observed,
        [
            returned(0xaa),
            returned(0xbb),
            NOTHING,
            created(recreated),
            returned(0xb1),
            returned(0xb1),
            returned(0xb1),
        ]
    );
    assert_eq!(
        outcomes[2].observed,
        [
            returned(0xaa),
            returned(0xbb),
            returned(0xb1),
            returned(0xb1),
            returned(0xb1)
        ]
    );
    assert_eq!(outcomes[2].state[&recreated].code, leaf(Layout::B, 0xb1));
    // One `EXTCODECOPY` of the template per executed init code, nothing else.
    assert_eq!(owned_code_reads, 2);
}

/// Before EIP-6780 a contract the backend already holds self-destructs, and a later
/// transaction creates other code at its address: the backend serves two different codes for
/// one address over time.
#[test]
fn calls_a_contract_recreated_after_selfdestruct_of_stored_code() {
    let state = recreation_state();

    let (outcomes, owned_code_reads) = replay_on_both_backends(
        &Config::shanghai(),
        &state,
        &[
            &|_| {
                Transaction::new(&[
                    Step::Call(STABLE_A),
                    Step::Call(STABLE_B),
                    Step::Call(FACTORY),
                    Step::CallCreatedBy(2),
                ])
            },
            &|outcomes| {
                let recreated = created_in(&outcomes[0], 2);
                Transaction::new(&[
                    Step::Call(STABLE_A),
                    Step::Call(STABLE_B),
                    Step::Call(recreated),
                    Step::Destruct(recreated),
                    // The account is only removed when the transaction ends.
                    Step::Call(recreated),
                    Step::Call(FACTORY),
                ])
            },
            &|outcomes| {
                let recreated = created_in(&outcomes[0], 2);
                Transaction::new(&[
                    Step::Call(STABLE_A),
                    Step::Call(STABLE_B),
                    Step::Call(recreated),
                    Step::Call(FACTORY),
                    Step::Call(recreated),
                    Step::Call(recreated),
                ])
                .with_code_update(TEMPLATE, leaf(Layout::B, 0xb1))
            },
            &|outcomes| {
                let recreated = created_in(&outcomes[0], 2);
                Transaction::new(&[
                    Step::Call(STABLE_A),
                    Step::Call(STABLE_B),
                    Step::Call(recreated),
                    Step::Call(TEMPLATE),
                    Step::Call(recreated),
                ])
            },
        ],
    );

    let recreated = created_in(&outcomes[0], 2);

    assert_eq!(
        outcomes[0].observed,
        [
            returned(0xaa),
            returned(0xbb),
            created(recreated),
            returned(0xa1)
        ]
    );
    assert_eq!(outcomes[0].state[&recreated].code, leaf(Layout::A, 0xa1));
    assert_eq!(
        outcomes[1].observed,
        [
            returned(0xaa),
            returned(0xbb),
            returned(0xa1),
            NOTHING,
            returned(0xa1),
            NOT_CREATED
        ]
    );
    assert!(!outcomes[1].state.contains_key(&recreated));
    assert_eq!(
        outcomes[2].observed,
        [
            returned(0xaa),
            returned(0xbb),
            NOTHING,
            created(recreated),
            returned(0xb1),
            returned(0xb1)
        ]
    );
    assert_eq!(
        outcomes[3].observed,
        [
            returned(0xaa),
            returned(0xbb),
            returned(0xb1),
            returned(0xb1),
            returned(0xb1)
        ]
    );
    assert_eq!(outcomes[3].state[&recreated].code, leaf(Layout::B, 0xb1));
    assert_eq!(owned_code_reads, 2);
}

/// An account delegated to one contract (EIP-7702) is re-delegated to a contract of the
/// other layout by the transaction that calls it, and its delegation is cleared later.
#[test]
fn calls_an_account_whose_delegation_changes() {
    let first_target = address(0x01);
    let second_target = address(0x02);
    let authority = address(0x03);
    let delegation_to =
        |target: H160| Authorization::new(authority, target, 0, true).delegation_code();
    let state = BTreeMap::from([
        (SENDER, account(Vec::new())),
        (first_target, account(leaf(Layout::A, 0xa1))),
        (second_target, account(leaf(Layout::B, 0xb1))),
        (authority, account(delegation_to(first_target))),
    ]);
    let calls = [
        Step::Call(authority),
        Step::Call(first_target),
        Step::Call(authority),
        Step::Call(second_target),
        Step::Call(authority),
    ];

    let (outcomes, owned_code_reads) = replay_on_both_backends(
        &Config::osaka(),
        &state,
        &[
            &|_| Transaction::new(&calls),
            // The backend still holds the old delegation while the calls run.
            &|_| {
                Transaction::new(&calls).with_authorization(Authorization::new(
                    authority,
                    second_target,
                    1,
                    true,
                ))
            },
            &|_| Transaction::new(&calls),
            &|_| {
                Transaction::new(&calls).with_authorization(Authorization::new(
                    authority,
                    H160::zero(),
                    2,
                    true,
                ))
            },
            &|_| Transaction::new(&calls),
        ],
    );

    let delegated_to_first = [
        returned(0xa1),
        returned(0xa1),
        returned(0xa1),
        returned(0xb1),
        returned(0xa1),
    ];
    let delegated_to_second = [
        returned(0xb1),
        returned(0xa1),
        returned(0xb1),
        returned(0xb1),
        returned(0xb1),
    ];
    let not_delegated = [NOTHING, returned(0xa1), NOTHING, returned(0xb1), NOTHING];

    assert_eq!(outcomes[0].observed, delegated_to_first);
    assert_eq!(
        outcomes[0].state[&authority].code,
        delegation_to(first_target)
    );
    assert_eq!(outcomes[1].observed, delegated_to_second);
    assert_eq!(
        outcomes[1].state[&authority].code,
        delegation_to(second_target)
    );
    assert_eq!(outcomes[2].observed, delegated_to_second);
    assert_eq!(outcomes[3].observed, not_delegated);
    assert_eq!(outcomes[3].state[&authority].code, Vec::<u8>::new());
    assert_eq!(outcomes[4].observed, not_delegated);
    // Resolving the authority and its target uses the shared API.
    assert_eq!(owned_code_reads, 0);
}
