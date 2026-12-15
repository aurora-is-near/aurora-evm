//! EIP-7702 step 7: an authorization refunds `PER_EMPTY_ACCOUNT_COST - PER_AUTH_BASE_COST`
//! when its authority is not empty.
//!
//! Steps 5 and 6 have already read the authority's code and basic fields, so the refund
//! decision asks the backend nothing more.

use std::cell::RefCell;
use std::collections::BTreeMap;

use aurora_evm::backend::{Backend, Basic, MemoryAccount, MemoryBackend, MemoryVicinity};
use aurora_evm::executor::stack::{
    Authorization, MemoryStackState, StackExecutor, StackState, StackSubstateMetadata,
};
use aurora_evm::{Config, Opcode};
use primitive_types::{H160, H256, U256};

const CALLER: H160 = H160([0xca; 20]);
const AUTHORITY: H160 = H160([0xaa; 20]);
const TARGET: H160 = H160([0xcc; 20]);
const DELEGATE: H160 = H160([0xde; 20]);
/// The base cost of a transaction and `PER_EMPTY_ACCOUNT_COST` for its one authorization.
const INTRINSIC_GAS: u64 = 21_000 + 25_000;
/// `PER_EMPTY_ACCOUNT_COST - PER_AUTH_BASE_COST`.
const REFUND: i64 = 12_500;

/// A `MemoryBackend` recording the account queries that reach it for the authority.
struct AuthorityReads<'a> {
    inner: MemoryBackend<'a>,
    queries: RefCell<Vec<&'static str>>,
}

impl AuthorityReads<'_> {
    fn record(&self, address: H160, query: &'static str) {
        if address == AUTHORITY {
            self.queries.borrow_mut().push(query);
        }
    }
}

impl Backend for AuthorityReads<'_> {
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
        self.record(address, "exists");
        self.inner.exists(address)
    }
    fn basic(&self, address: H160) -> Basic {
        self.record(address, "basic");
        self.inner.basic(address)
    }
    fn code(&self, address: H160) -> Vec<u8> {
        self.record(address, "code");
        self.inner.code(address)
    }
    fn code_hash(&self, address: H160) -> H256 {
        self.record(address, "code_hash");
        self.inner.code_hash(address)
    }
    fn has_code(&self, address: H160) -> bool {
        self.record(address, "has_code");
        self.inner.has_code(address)
    }
    fn storage(&self, address: H160, index: H256) -> H256 {
        self.record(address, "storage");
        self.inner.storage(address, index)
    }
    fn is_empty_storage(&self, address: H160) -> bool {
        self.record(address, "is_empty_storage");
        self.inner.is_empty_storage(address)
    }
    fn original_storage(&self, address: H160, index: H256) -> H256 {
        self.record(address, "original_storage");
        self.inner.original_storage(address, index)
    }
    fn blob_gas_price(&self) -> Option<u128> {
        self.inner.blob_gas_price()
    }
    fn get_blob_hash(&self, index: usize) -> Option<U256> {
        self.inner.get_blob_hash(index)
    }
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

fn account(nonce: u64, balance: u64, code: Vec<u8>) -> MemoryAccount {
    MemoryAccount {
        nonce: U256::from(nonce),
        balance: U256::from(balance),
        storage: BTreeMap::new(),
        code,
    }
}

struct Outcome {
    /// The refund counter after the transaction, before the cap of one fifth of the gas used.
    refund: i64,
    used_gas: u64,
    /// The backend queries about the authority, in order.
    queries: Vec<&'static str>,
}

/// A call to `TARGET`, which stops at once, carrying one valid authorization of `AUTHORITY`.
fn run(authority: Option<MemoryAccount>) -> Outcome {
    let config = Config::prague();
    let vicinity = vicinity();
    let nonce = authority
        .as_ref()
        .map_or(0, |account| account.nonce.as_u64());
    let mut accounts = BTreeMap::from([
        (CALLER, account(1, 0, Vec::new())),
        (TARGET, account(1, 0, vec![Opcode::STOP.as_u8()])),
    ]);
    accounts.extend(authority.map(|account| (AUTHORITY, account)));
    let backend = AuthorityReads {
        inner: MemoryBackend::new(&vicinity, accounts),
        queries: RefCell::default(),
    };
    let state = MemoryStackState::new(StackSubstateMetadata::new(100_000, &config), &backend);
    let mut executor = StackExecutor::new_with_precompiles(state, &config, &());
    let (reason, _) = executor.transact_call(
        CALLER,
        TARGET,
        U256::zero(),
        Vec::new(),
        100_000,
        Vec::new(),
        vec![Authorization::new(AUTHORITY, DELEGATE, nonce, true)],
    );

    assert!(reason.is_succeed(), "{reason:?}");
    assert_eq!(
        executor.state().code(AUTHORITY),
        Authorization::new(AUTHORITY, DELEGATE, nonce, true).delegation_code()
    );

    Outcome {
        refund: executor.state().metadata().gasometer().refunded_gas(),
        used_gas: executor.used_gas(),
        queries: backend.queries.take(),
    }
}

#[test]
fn only_a_non_empty_authority_is_refunded() {
    let delegated = Authorization::new(AUTHORITY, TARGET, 0, true).delegation_code();
    // Each field that makes an account non-empty is set alone.
    let cases = [
        ("absent", None, false),
        ("existing but empty", Some(account(0, 0, Vec::new())), false),
        ("nonce", Some(account(1, 0, Vec::new())), true),
        ("balance", Some(account(0, 1, Vec::new())), true),
        ("code", Some(account(0, 0, delegated)), true),
    ];

    for (case, authority, refunded) in cases {
        let outcome = run(authority);
        // The refund is capped at one fifth of the gas used: 9,200 of the 12,500.
        let (refund, used_gas) = if refunded {
            (REFUND, INTRINSIC_GAS - INTRINSIC_GAS / 5)
        } else {
            (0, INTRINSIC_GAS)
        };

        assert_eq!(outcome.refund, refund, "{case}");
        assert_eq!(outcome.used_gas, used_gas, "{case}");
    }
}

#[test]
fn the_refund_decision_reads_nothing_from_the_backend() {
    let delegated = Authorization::new(AUTHORITY, TARGET, 0, true).delegation_code();
    let cases = [
        ("absent", None),
        ("existing but empty", Some(account(0, 0, Vec::new()))),
        ("nonce", Some(account(1, 0, Vec::new()))),
        ("balance", Some(account(0, 1, Vec::new()))),
        ("code", Some(account(0, 0, delegated))),
    ];

    for (case, authority) in cases {
        let outcome = run(authority);

        // Step 5 reads the code and step 6 the basic fields; the last query loads the
        // journal entry that step 8 writes the delegation into. Step 7 adds none.
        assert_eq!(outcome.queries, ["code", "basic", "basic"], "{case}");
    }
}
