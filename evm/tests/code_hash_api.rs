//! Public journal code ownership and export through the backend's `Apply` API.

use aurora_evm::Config;
use aurora_evm::backend::{
    Apply, ApplyBackend, ApplyCode, Backend, Basic, KECCAK_EMPTY, Log, MemoryAccount,
    MemoryBackend, MemoryVicinity,
};
use aurora_evm::executor::stack::{
    JournalCode, MemoryStackAccount, MemoryStackState, StackExitKind, StackState,
    StackSubstateMetadata,
};
use primitive_types::{H160, H256, U256};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;

const fn vicinity() -> MemoryVicinity {
    MemoryVicinity {
        gas_price: U256::zero(),
        effective_gas_price: U256::zero(),
        origin: H160::zero(),
        chain_id: U256::one(),
        block_hashes: Vec::new(),
        block_number: U256::zero(),
        block_coinbase: H160::zero(),
        block_timestamp: U256::zero(),
        block_difficulty: U256::zero(),
        block_gas_limit: U256::zero(),
        block_base_fee_per_gas: U256::zero(),
        block_randomness: None,
        blob_gas_price: None,
        blob_hashes: Vec::new(),
    }
}

#[test]
fn memory_stack_account_supports_public_struct_literals() {
    let account = MemoryStackAccount {
        basic: Basic::default(),
        code: vec![0x5b].into(),
        reset: false,
    };

    assert_eq!(account.code.as_bytes(), Some([0x5b].as_slice()));
}

#[test]
fn empty_code_does_not_retain_a_reserved_buffer() {
    let code = JournalCode::from(Vec::with_capacity(32));

    assert!(matches!(code, JournalCode::Empty));
    assert_eq!(code.hash(), Some(KECCAK_EMPTY));
    assert_eq!(code.into_bytes().unwrap().capacity(), 0);
}

#[test]
fn a_journal_owner_can_export_code_without_deconstructing_a_state() {
    let bytes = vec![0x60, 0x00];
    let buffer = bytes.as_ptr();
    let version = JournalCode::from(bytes);
    let cached = version.hash().unwrap();
    let (bytes, hash) = version.into_apply_code().unwrap().into_parts();

    assert_eq!(bytes.as_ptr(), buffer);
    assert_eq!(bytes, [0x60, 0x00]);
    assert_eq!(hash, cached);
    assert!(JournalCode::NotSet.into_apply_code().is_none());
    assert_eq!(
        JournalCode::Empty.into_apply_code().unwrap().into_parts(),
        (Vec::new(), KECCAK_EMPTY)
    );
}

#[test]
fn deconstruct_moves_unique_bytecode_and_preserves_an_external_owner() {
    let unique = H160::from_low_u64_be(1);
    let shared = H160::from_low_u64_be(2);
    let vicinity = vicinity();
    let config = Config::osaka();
    let mut backend = MemoryBackend::new(&vicinity, BTreeMap::new());
    let mut state = MemoryStackState::new(StackSubstateMetadata::new(0, &config), &backend);
    let bytes = vec![0x5b, 0x00];
    let unique_ptr = bytes.as_ptr();
    let external = JournalCode::from(vec![0x60, 0x01, 0x00]);
    let shared_ptr = external.as_bytes().unwrap().as_ptr();
    state.set_code(unique, bytes);
    state.account_mut(shared).code = external.clone();
    let (updates, logs) = state.deconstruct();
    backend.apply(updates, logs, false);

    assert_eq!(backend.state()[&unique].code, [0x5b, 0x00]);
    assert_eq!(backend.state()[&unique].code.as_ptr(), unique_ptr);
    assert_eq!(backend.state()[&shared].code, external.as_bytes().unwrap());
    assert_ne!(backend.state()[&shared].code.as_ptr(), shared_ptr);
    assert_eq!(Some(backend.code_hash(shared)), external.hash());

    // The surviving owner can now reclaim the original bytes without copying.
    let bytes = external.into_bytes().unwrap();

    assert_eq!(bytes, [0x60, 0x01, 0x00]);
    assert_eq!(bytes.as_ptr(), shared_ptr);
}

#[test]
fn deconstruct_distinguishes_a_touch_from_an_explicit_code_clear() {
    let contract = H160::from_low_u64_be(1);
    let vicinity = vicinity();
    let config = Config::osaka();

    for clear in [false, true] {
        let account = MemoryAccount {
            code: vec![0x5b],
            ..MemoryAccount::default()
        };
        let mut backend = MemoryBackend::new(&vicinity, BTreeMap::from([(contract, account)]));
        let mut state = MemoryStackState::new(StackSubstateMetadata::new(0, &config), &backend);
        state.touch(contract);

        if clear {
            state.set_code(contract, Vec::new());
        }

        let (updates, logs) = state.deconstruct();
        let updates: Vec<_> = updates.into_iter().collect();
        let [Apply::Modify { address, code, .. }] = updates.as_slice() else {
            panic!("expected one account modification");
        };

        assert_eq!(*address, contract);
        assert_eq!(
            code.as_ref().map(ApplyCode::as_bytes),
            clear.then_some([].as_slice())
        );

        backend.apply(updates, logs, false);
        let expected: &[u8] = if clear { &[] } else { &[0x5b] };

        assert_eq!(backend.state()[&contract].code, expected);
    }
}

// A bytecode store that installs a replacement and its hash as one value.
#[derive(Default)]
struct CodeStore(BTreeMap<H160, (Vec<u8>, H256)>);

impl ApplyBackend for CodeStore {
    fn apply<A, I, L>(&mut self, values: A, _logs: L, _delete_empty: bool)
    where
        A: IntoIterator<Item = Apply<I>>,
        I: IntoIterator<Item = (H256, H256)>,
        L: IntoIterator<Item = Log>,
    {
        for update in values {
            match update {
                Apply::Modify {
                    address,
                    code: Some(code),
                    ..
                } => {
                    self.0.insert(address, code.into_parts());
                }
                Apply::Modify { code: None, .. } => {}
                Apply::Delete { address } => {
                    self.0.remove(&address);
                }
            }
        }
    }
}

#[test]
fn applying_the_journal_exports_only_the_surviving_code_version() {
    let address = H160::from_low_u64_be(1);
    let caller = H160::from_low_u64_be(2);
    let cleared = H160::from_low_u64_be(3);
    let vicinity = vicinity();
    let config = Config::prague();
    let backend = MemoryBackend::new(&vicinity, BTreeMap::new());

    for exit in [
        StackExitKind::Succeeded,
        StackExitKind::Reverted,
        StackExitKind::Failed,
    ] {
        let mut state = MemoryStackState::new(StackSubstateMetadata::new(0, &config), &backend);
        state.set_code(address, vec![0x5b]);
        state.touch(caller);
        state.set_code(cleared, Vec::new());
        state.enter(0, false);
        let parent_hash = state.code_hash(address);
        state.set_code(address, vec![0x60, 0x00]);
        let child_hash = state.code_hash(address);

        assert_ne!(parent_hash, child_hash);

        let expected = match exit {
            StackExitKind::Succeeded => {
                state.exit_commit().unwrap();
                vec![0x60, 0x00]
            }
            StackExitKind::Reverted => {
                state.exit_revert().unwrap();
                vec![0x5b]
            }
            StackExitKind::Failed => {
                state.exit_discard().unwrap();
                vec![0x5b]
            }
        };
        let unchanged = vec![0x30];
        let unchanged_hash = H256::from_slice(&Keccak256::digest(&unchanged));
        let expected_hash = H256::from_slice(&Keccak256::digest(&expected));
        let mut store = CodeStore(BTreeMap::from([(
            caller,
            (unchanged.clone(), unchanged_hash),
        )]));
        let (updates, logs) = state.deconstruct();
        store.apply(updates, logs, false);

        assert_eq!(store.0[&address], (expected, expected_hash));
        assert_eq!(store.0[&caller], (unchanged, unchanged_hash));
        assert_eq!(store.0[&cleared], (Vec::new(), KECCAK_EMPTY));
    }
}
