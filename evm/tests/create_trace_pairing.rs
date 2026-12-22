//! Transaction announcements, early rejections and the frame events that follow them.
//!
//! A `CREATE` or `CREATE2` that fails on an exhausted creator nonce, too little balance for the
//! endowment or the call depth limit emits its `Create` tracing event before the `Exit` event of
//! the failure. A tracer that opens a frame on `Call`/`Create` and closes one on `Exit` thus
//! keeps the calling frame open.
//!
//! EELS `generic_create` fails all three without a child frame: zero is pushed and the gas meant
//! for the child stays with the caller, so the three failures cost the same.
#![cfg(feature = "tracing")]

use std::{cell::Cell, collections::BTreeMap};

use aurora_evm::backend::{Backend, Basic, MemoryAccount, MemoryBackend, MemoryVicinity};
use aurora_evm::executor::stack::{
    Authorization, MemoryStackState, StackExecutor, StackExitKind, StackState,
    StackSubstateMetadata,
};
use aurora_evm::tracing::{Event, EventListener, using};
use aurora_evm::{Config, CreateScheme, ExitError, ExitReason, ExitSucceed, Opcode};
use primitive_types::{H160, H256, U256};

const CALLER: H160 = H160([0xca; 20]);
const CREATOR: H160 = H160([0xc1; 20]);
const GAS_LIMIT: u64 = 200_000;
/// Intrinsic gas, three `PUSH1`, `CREATE`, `ISZERO`, `PUSH1` and a cold zero-to-one `SSTORE`
/// (Yellow Paper Appendix G, EIP-2929); `CREATE2` adds a `PUSH1` for the salt and no hashing
/// for empty initcode.
const FAILED_CREATION_GAS: u64 = 21_000 + 3 * 3 + 32_000 + 3 + 3 + 22_100;

/// Transaction and frame boundaries in emission order.
#[derive(Debug, PartialEq, Eq)]
enum Frame {
    TransactCall,
    TransactCreate,
    TransactCreate2,
    Call,
    Create,
    CreateOutput,
    Settled(u64, u64),
    Exit(ExitReason),
}

#[derive(Default)]
struct Frames {
    events: Vec<Frame>,
}

impl EventListener for Frames {
    fn event(&mut self, event: Event<'_>) {
        match event {
            Event::TransactCall { .. } => self.events.push(Frame::TransactCall),
            Event::TransactCreate { .. } => self.events.push(Frame::TransactCreate),
            Event::TransactCreate2 { .. } => self.events.push(Frame::TransactCreate2),
            Event::Call { .. } => self.events.push(Frame::Call),
            Event::Create { .. } => self.events.push(Frame::Create),
            Event::FrameGasSettled {
                gas_limit,
                gas_left,
            } => self.events.push(Frame::Settled(gas_limit, gas_left)),
            Event::Exit {
                reason,
                return_value,
            } => {
                // All transactions and child frames exercised here return empty data.
                assert_eq!(return_value, b"");

                self.events.push(Frame::Exit(reason.clone()));
            }
            Event::CreateOutput { .. } => self.events.push(Frame::CreateOutput),
            Event::Suicide { .. } | Event::PrecompileSubcall { .. } => {
                panic!("unexpected event: {event:?}");
            }
        }
    }
}

struct Outcome {
    frames: Vec<Frame>,
    reason: ExitReason,
    gas: u64,
    /// One when the creation pushed zero and the creator went on to store `ISZERO` of it.
    failed: H256,
    creator_nonce: U256,
}

fn vicinity() -> MemoryVicinity {
    MemoryVicinity {
        gas_price: U256::one(),
        effective_gas_price: U256::one(),
        origin: CALLER,
        chain_id: U256::one(),
        block_hashes: Vec::new(),
        block_number: U256::one(),
        block_coinbase: H160::zero(),
        block_timestamp: U256::one(),
        block_difficulty: U256::zero(),
        block_randomness: None,
        block_gas_limit: U256::from(30_000_000),
        block_base_fee_per_gas: U256::zero(),
        blob_gas_price: None,
        blob_hashes: Vec::new(),
    }
}

fn account(nonce: u64, code: Vec<u8>) -> MemoryAccount {
    MemoryAccount {
        nonce: U256::from(nonce),
        balance: U256::zero(),
        storage: BTreeMap::new(),
        code,
    }
}

/// `[PUSH1 0 (salt)]`, `PUSH1 0` (size), `PUSH1 0` (offset), `PUSH1 value`, `CREATE`/`CREATE2`,
/// then `SSTORE(0, ISZERO(result))`.
fn creation_code(create2: bool, value: u8) -> Vec<u8> {
    let push = |value: u8| [Opcode::PUSH1.as_u8(), value];
    let mut code = Vec::new();

    if create2 {
        code.extend(push(0));
    }

    for operand in [0, 0, value] {
        code.extend(push(operand));
    }

    let create = if create2 {
        Opcode::CREATE2
    } else {
        Opcode::CREATE
    };
    code.push(create.as_u8());
    code.push(Opcode::ISZERO.as_u8());
    code.extend(push(0));
    code.push(Opcode::SSTORE.as_u8());
    code
}

fn run(config: &Config, create2: bool, value: u8, creator_nonce: u64) -> Outcome {
    let vicinity = vicinity();
    let backend = MemoryBackend::new(
        &vicinity,
        BTreeMap::from([
            (CALLER, account(1, Vec::new())),
            (
                CREATOR,
                account(creator_nonce, creation_code(create2, value)),
            ),
        ]),
    );
    let mut frames = Frames::default();
    let state = MemoryStackState::new(StackSubstateMetadata::new(GAS_LIMIT, config), &backend);
    let mut executor = StackExecutor::new_with_precompiles(state, config, &());
    let (reason, _) = using(&mut frames, || {
        executor.transact_call(
            CALLER,
            CREATOR,
            U256::zero(),
            Vec::new(),
            GAS_LIMIT,
            Vec::new(),
            Vec::new(),
        )
    });
    Outcome {
        frames: frames.events,
        reason,
        gas: executor.used_gas(),
        failed: executor.state().storage(CREATOR, H256::zero()),
        creator_nonce: executor.state().basic(CREATOR).nonce,
    }
}

#[test]
fn failed_creations_pair_their_create_and_exit_events() {
    let stopped = ExitReason::Succeed(ExitSucceed::Stopped);
    let prague = Config::prague();
    let mut depth_limited = Config::prague();
    // The calling frame is the deepest allowed, so it cannot create.
    depth_limited.call_stack_limit = 0;

    for create2 in [false, true] {
        for (error, config, value, creator_nonce) in [
            (ExitError::MaxNonce, &prague, 0, u64::MAX),
            (ExitError::OutOfFund, &prague, 1, 1),
            (ExitError::CallTooDeep, &depth_limited, 0, 1),
        ] {
            let case = format!("{error:?}, CREATE2: {create2}");
            let outcome = run(config, create2, value, creator_nonce);

            assert_eq!(
                outcome.frames,
                [
                    Frame::TransactCall,
                    Frame::Call,
                    Frame::Create,
                    Frame::Exit(ExitReason::Error(error)),
                    Frame::Settled(GAS_LIMIT - 21_000, GAS_LIMIT - outcome.gas),
                    Frame::Exit(stopped.clone()),
                ],
                "{case}"
            );
            assert_eq!(outcome.reason, stopped, "{case}");
            assert_eq!(outcome.failed, H256(U256::one().to_big_endian()), "{case}");
            assert_eq!(outcome.creator_nonce, U256::from(creator_nonce), "{case}");
            assert_eq!(
                outcome.gas,
                FAILED_CREATION_GAS + u64::from(create2) * 3,
                "{case}"
            );
        }
    }
}

enum Transaction {
    Call(Vec<Authorization>),
    Create(Vec<u8>),
    Create2(Vec<u8>),
    #[cfg(feature = "create-fixed")]
    CreateFixed,
}

fn transact(backend: &impl Backend, tx: Transaction, limit: u64) -> (ExitReason, Vec<u8>, u64) {
    let config = Config::prague();
    let state = MemoryStackState::new(StackSubstateMetadata::new(limit, &config), backend);
    let mut executor = StackExecutor::new_with_precompiles(state, &config, &());
    let value = U256::zero();
    let (reason, output) = match tx {
        Transaction::Call(auth) => {
            executor.transact_call(CALLER, CREATOR, value, Vec::new(), limit, Vec::new(), auth)
        }
        Transaction::Create(code) => {
            executor.transact_create(CALLER, value, code, limit, Vec::new())
        }
        Transaction::Create2(code) => {
            executor.transact_create2(CALLER, value, code, H256::zero(), limit, Vec::new())
        }
        #[cfg(feature = "create-fixed")]
        Transaction::CreateFixed => {
            executor.transact_create_fixed(CALLER, CREATOR, value, Vec::new(), limit, Vec::new())
        }
    };
    (reason, output, executor.used_gas())
}

/// Rejection before the root frame: no Call/Create, no settlement and no return data.
fn check_rejection(
    backend: &impl Backend,
    tx: Transaction,
    limit: u64,
    error: ExitError,
    gas_used: u64,
    start: Option<Frame>,
) {
    let mut frames = Frames::default();
    let (reason, output, gas) = using(&mut frames, || transact(backend, tx, limit));

    assert_eq!(reason, ExitReason::Error(error));
    assert_eq!(output, b"");
    assert_eq!(gas, gas_used);

    if let Some(start) = start {
        assert_eq!(frames.events, [start, Frame::Exit(reason)]);
    } else {
        assert_eq!(frames.events, []);
    }
}

#[test]
fn an_exhausted_nonce_is_reported_for_call_but_precedes_the_create_announcement() {
    let env = vicinity();
    let backend = MemoryBackend::new(
        &env,
        BTreeMap::from([(CALLER, account(u64::MAX, Vec::new()))]),
    );

    check_rejection(
        &backend,
        Transaction::Call(Vec::new()),
        GAS_LIMIT,
        ExitError::MaxNonce,
        0,
        Some(Frame::TransactCall),
    );
    check_rejection(
        &backend,
        Transaction::Create(Vec::new()),
        GAS_LIMIT,
        ExitError::MaxNonce,
        0,
        None,
    );
}

#[test]
fn oversized_initcode_closes_create_but_does_not_announce_create2() {
    let env = vicinity();
    let backend = MemoryBackend::new(&env, BTreeMap::new());
    let max = Config::prague().max_initcode_size.unwrap();

    // Only CREATE2 needs a hash of the initcode to announce the destination address.
    check_rejection(
        &backend,
        Transaction::Create(vec![0; max + 1]),
        GAS_LIMIT,
        ExitError::CreateContractLimit,
        GAS_LIMIT,
        Some(Frame::TransactCreate),
    );
    check_rejection(
        &backend,
        Transaction::Create2(vec![0; max + 1]),
        GAS_LIMIT,
        ExitError::CreateContractLimit,
        GAS_LIMIT,
        None,
    );

    // Exactly at the limit CREATE2 must announce the address. The 49,152 zero bytes
    // are valid initcode but their intrinsic cost exceeds this transaction's gas limit.
    check_rejection(
        &backend,
        Transaction::Create2(vec![0; max]),
        GAS_LIMIT,
        ExitError::OutOfGas,
        GAS_LIMIT,
        Some(Frame::TransactCreate2),
    );
}

#[test]
fn insufficient_intrinsic_gas_closes_each_announced_transaction() {
    let env = vicinity();
    let backend = MemoryBackend::new(&env, BTreeMap::new());

    for (tx, start, intrinsic) in [
        (Transaction::Call(Vec::new()), Frame::TransactCall, 21_000),
        (
            Transaction::Create(Vec::new()),
            Frame::TransactCreate,
            53_000,
        ),
        (
            Transaction::Create2(Vec::new()),
            Frame::TransactCreate2,
            53_000,
        ),
        #[cfg(feature = "create-fixed")]
        (Transaction::CreateFixed, Frame::TransactCreate, 53_000),
    ] {
        let limit = intrinsic - 1;
        check_rejection(&backend, tx, limit, ExitError::OutOfGas, limit, Some(start));
    }
}

/// Simulate a host nonce write failure after validation. A stable in-memory account
/// cannot reach either error path: the executor checks the nonce before incrementing it.
struct NonceRaisedAfterFirstRead<'vicinity> {
    inner: MemoryBackend<'vicinity>,
    failing_address: H160,
    read: Cell<bool>,
}

macro_rules! forward_to_inner {
    ($(fn $name:ident($($arg:ident: $kind:ty),*) -> $out:ty;)*) => {$(
        fn $name(&self, $($arg: $kind),*) -> $out {
            self.inner.$name($($arg),*)
        }
    )*};
}

impl Backend for NonceRaisedAfterFirstRead<'_> {
    fn basic(&self, address: H160) -> Basic {
        let mut basic = self.inner.basic(address);

        if address == self.failing_address && self.read.replace(true) {
            basic.nonce = U256::from(u64::MAX);
        }

        basic
    }

    forward_to_inner! {
        fn gas_price() -> U256;
        fn origin() -> H160;
        fn block_hash(number: U256) -> H256;
        fn block_number() -> U256;
        fn block_coinbase() -> H160;
        fn block_timestamp() -> U256;
        fn block_difficulty() -> U256;
        fn block_randomness() -> Option<H256>;
        fn block_gas_limit() -> U256;
        fn block_base_fee_per_gas() -> U256;
        fn chain_id() -> U256;
        fn exists(address: H160) -> bool;
        fn code(address: H160) -> Vec<u8>;
        fn storage(address: H160, index: H256) -> H256;
        fn is_empty_storage(address: H160) -> bool;
        fn original_storage(address: H160, index: H256) -> H256;
        fn blob_gas_price() -> Option<u128>;
        fn get_blob_hash(index: usize) -> Option<U256>;
    }
}

#[test]
fn sender_and_authority_nonce_write_failures_close_the_call_attempt() {
    let env = vicinity();
    let authority = H160([0xaa; 20]);
    let authorization = Authorization::new(authority, CREATOR, 0, true);

    // Reaching the authority increment requires charging the EIP-7702 tuple and
    // successfully incrementing the sender's nonce first.
    for (failing_address, authorizations, gas_used) in [
        (CALLER, Vec::new(), 21_000),
        (authority, vec![authorization], 21_000 + 25_000),
    ] {
        let backend = NonceRaisedAfterFirstRead {
            inner: MemoryBackend::new(&env, BTreeMap::new()),
            failing_address,
            read: Cell::new(false),
        };
        check_rejection(
            &backend,
            Transaction::Call(authorizations),
            GAS_LIMIT,
            ExitError::MaxNonce,
            gas_used,
            Some(Frame::TransactCall),
        );
    }
}

#[test]
fn a_successful_creation_pairs_its_create_and_exit_events() {
    let stopped = ExitReason::Succeed(ExitSucceed::Stopped);

    for create2 in [false, true] {
        let outcome = run(&Config::prague(), create2, 0, 1);
        // Empty initcode costs no execution gas: the entire EIP-150 allocation returns.
        let pushes = if create2 { 4 } else { 3 };
        let available = GAS_LIMIT - 21_000 - 32_000 - 3 * pushes;
        let allocated = available - available / 64;

        assert_eq!(
            outcome.frames,
            [
                Frame::TransactCall,
                Frame::Call,
                Frame::Create,
                Frame::Settled(allocated, allocated),
                Frame::CreateOutput,
                Frame::Exit(stopped.clone()),
                Frame::Settled(GAS_LIMIT - 21_000, GAS_LIMIT - outcome.gas),
                Frame::Exit(stopped.clone()),
            ],
            "CREATE2: {create2}"
        );
        assert_eq!(outcome.reason, stopped, "CREATE2: {create2}");
        assert_eq!(outcome.failed, H256::zero(), "CREATE2: {create2}");
        assert_eq!(outcome.creator_nonce, U256::from(2), "CREATE2: {create2}");
    }
}

/// A `CREATE2` transaction reaches the same nonce check, so its failure is paired as well.
#[test]
fn a_create2_transaction_with_an_exhausted_nonce_pairs_its_events() {
    let config = Config::prague();
    let vicinity = vicinity();
    let backend = MemoryBackend::new(
        &vicinity,
        BTreeMap::from([(CALLER, account(u64::MAX, Vec::new()))]),
    );
    let mut frames = Frames::default();
    let state = MemoryStackState::new(StackSubstateMetadata::new(GAS_LIMIT, &config), &backend);
    let mut executor = StackExecutor::new_with_precompiles(state, &config, &());
    let (reason, _) = using(&mut frames, || {
        executor.transact_create2(
            CALLER,
            U256::zero(),
            Vec::new(),
            H256::zero(),
            GAS_LIMIT,
            Vec::new(),
        )
    });
    let max_nonce = ExitReason::Error(ExitError::MaxNonce);

    assert_eq!(
        frames.events,
        [
            Frame::TransactCreate2,
            Frame::Create,
            Frame::Exit(max_nonce.clone())
        ]
    );
    assert_eq!(reason, max_nonce);
    assert_eq!(executor.state().basic(CALLER).nonce, U256::from(u64::MAX));
}

#[test]
fn create_collision_consumes_its_allocation_without_starting_initcode() {
    let config = Config::prague();
    let vicinity = vicinity();
    let backend = MemoryBackend::new(&vicinity, BTreeMap::new());
    let state = MemoryStackState::new(StackSubstateMetadata::new(GAS_LIMIT, &config), &backend);
    let mut executor = StackExecutor::new_with_precompiles(state, &config, &());
    let target = executor.create_address(CreateScheme::Legacy { caller: CALLER });
    executor
        .state_mut()
        .set_code(target, vec![Opcode::STOP.as_u8()]);
    let mut frames = Frames::default();
    let (reason, _) = using(&mut frames, || {
        executor.transact_create(CALLER, U256::zero(), Vec::new(), GAS_LIMIT, Vec::new())
    });

    assert_eq!(reason, ExitReason::Error(ExitError::CreateCollision));
    assert_eq!(
        frames.events,
        [
            Frame::TransactCreate,
            Frame::Create,
            Frame::Settled(GAS_LIMIT - 53_000, 0),
            Frame::Exit(reason)
        ]
    );
    assert_eq!(executor.used_gas(), GAS_LIMIT);
}

#[test]
fn nested_listeners_restore_the_outer_scope() {
    let env = vicinity();
    let backend = MemoryBackend::new(&env, BTreeMap::new());
    let mut outer = Frames::default();
    let mut inner = Frames::default();

    // Insufficient intrinsic gas leaves just the announcement and its matching exit.
    using(&mut outer, || {
        transact(&backend, Transaction::Call(Vec::new()), 0);
        using(&mut inner, || {
            transact(&backend, Transaction::Create(Vec::new()), 0)
        });
        transact(&backend, Transaction::Create2(Vec::new()), 0);
    });
    transact(&backend, Transaction::Call(Vec::new()), 0);
    let out_of_gas = || Frame::Exit(ExitReason::Error(ExitError::OutOfGas));

    assert_eq!(inner.events, [Frame::TransactCreate, out_of_gas()]);
    assert_eq!(
        outer.events,
        [
            Frame::TransactCall,
            out_of_gas(),
            Frame::TransactCreate2,
            out_of_gas(),
        ]
    );
}

#[cfg(feature = "create-fixed")]
#[test]
fn fixed_address_creation_has_one_exit_for_the_root_and_transaction() {
    let env = vicinity();
    let backend = MemoryBackend::new(&env, BTreeMap::new());
    let mut frames = Frames::default();
    let (reason, output, gas) = using(&mut frames, || {
        transact(&backend, Transaction::CreateFixed, GAS_LIMIT)
    });
    let allocated = GAS_LIMIT - 53_000;

    assert_eq!(reason, ExitReason::Succeed(ExitSucceed::Stopped));
    assert_eq!(output, b"");
    assert_eq!(gas, 53_000);
    assert_eq!(
        frames.events,
        [
            Frame::TransactCreate,
            Frame::Create,
            Frame::Settled(allocated, allocated),
            Frame::CreateOutput,
            Frame::Exit(reason),
        ]
    );
}

#[test]
fn manually_managed_substates_report_only_settlement() {
    let config = Config::prague();
    let vicinity = vicinity();
    let backend = MemoryBackend::new(&vicinity, BTreeMap::new());
    let state = MemoryStackState::new(StackSubstateMetadata::new(GAS_LIMIT, &config), &backend);
    let mut executor = StackExecutor::new_with_precompiles(state, &config, &());
    let mut frames = Frames::default();
    using(&mut frames, || {
        executor.enter_substate(3000, false);
        executor.exit_substate(&StackExitKind::Failed).unwrap();
    });

    assert_eq!(frames.events, [Frame::Settled(3000, 0)]);
}
