use super::{Apply, ApplyBackend, Backend, Basic, KECCAK_EMPTY, Log, code_hash_of};
use crate::core::utils::U256_ZERO;
use crate::prelude::*;
use primitive_types::{H160, H256, U256};

/// Vicinity value of a memory backend.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(
    feature = "with-codec",
    derive(scale_codec::Encode, scale_codec::Decode, scale_info::TypeInfo)
)]
#[cfg_attr(feature = "with-serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MemoryVicinity {
    /// Gas price.
    pub gas_price: U256,
    /// Effective gas price.
    pub effective_gas_price: U256,
    /// Origin.
    pub origin: H160,
    /// Chain ID.
    pub chain_id: U256,
    /// Ancestor hashes for `BLOCKHASH`, starting with the parent at index 0.
    /// `MemoryBackend` ignores entries beyond the first 256 and returns zero for missing entries.
    pub block_hashes: Vec<H256>,
    /// Environmental block number.
    pub block_number: U256,
    /// Environmental coinbase.
    pub block_coinbase: H160,
    /// Environmental block timestamp.
    pub block_timestamp: U256,
    /// Environmental block difficulty.
    pub block_difficulty: U256,
    /// Environmental block gas limit.
    pub block_gas_limit: U256,
    /// The block's base fee per gas from London onward.
    ///
    /// - [EIP-1559: Fee market change for ETH 1.0 chain](https://eips.ethereum.org/EIPS/eip-1559)
    /// - [EIP-3198: BASEFEE opcode](https://eips.ethereum.org/EIPS/eip-3198)
    pub block_base_fee_per_gas: U256,
    /// The block's `prev_randao` from the Merge onward; `None` selects proof-of-work difficulty.
    ///
    /// [EIP-4399: Supplant DIFFICULTY opcode with PREVRANDAO][eip-4399]
    ///
    /// [eip-4399]: https://eips.ethereum.org/EIPS/eip-4399
    pub block_randomness: Option<H256>,
    /// The block's blob base fee, required from Cancun even for transactions without blobs.
    ///
    /// - [EIP-4844: Shard Blob Transactions](https://eips.ethereum.org/EIPS/eip-4844)
    /// - [EIP-7516: BLOBBASEFEE instruction](https://eips.ethereum.org/EIPS/eip-7516)
    pub blob_gas_price: Option<u128>,
    /// Versioned blob hashes for this transaction in `BLOBHASH` index order.
    ///
    /// [EIP-4844: Shard Blob Transactions](https://eips.ethereum.org/EIPS/eip-4844)
    pub blob_hashes: Vec<U256>,
}

/// Account information of a memory backend.
#[derive(Default, Clone, Debug, Eq, PartialEq)]
#[cfg_attr(
    feature = "with-codec",
    derive(scale_codec::Encode, scale_codec::Decode, scale_info::TypeInfo)
)]
#[cfg_attr(feature = "with-serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MemoryAccount {
    /// Account nonce.
    pub nonce: U256,
    /// Account balance.
    pub balance: U256,
    /// Full account storage.
    pub storage: BTreeMap<H256, H256>,
    /// Account code.
    pub code: Vec<u8>,
}

/// Memory backend, storing all state values in a `BTreeMap` in memory.
#[derive(Clone, Debug)]
pub struct MemoryBackend<'vicinity> {
    vicinity: &'vicinity MemoryVicinity,
    state: BTreeMap<H160, MemoryAccount>,
    logs: Vec<Log>,
}

impl<'vicinity> MemoryBackend<'vicinity> {
    /// Create a new memory backend.
    #[must_use]
    pub const fn new(
        vicinity: &'vicinity MemoryVicinity,
        state: BTreeMap<H160, MemoryAccount>,
    ) -> Self {
        Self {
            vicinity,
            state,
            logs: Vec::new(),
        }
    }

    /// Get the underlying `BTreeMap` storing the state.
    #[must_use]
    pub const fn state(&self) -> &BTreeMap<H160, MemoryAccount> {
        &self.state
    }

    /// Get mutable access to the underlying state.
    pub const fn state_mut(&mut self) -> &mut BTreeMap<H160, MemoryAccount> {
        &mut self.state
    }
}

impl Backend for MemoryBackend<'_> {
    #[allow(clippy::misnamed_getters)]
    fn gas_price(&self) -> U256 {
        self.vicinity.effective_gas_price
    }
    fn origin(&self) -> H160 {
        self.vicinity.origin
    }

    fn block_hash(&self, number: U256) -> H256 {
        let current = self.vicinity.block_number;
        if number >= current {
            return H256::zero();
        }

        let depth = current - number;
        let hashes = &self.vicinity.block_hashes;
        if depth > U256::from(hashes.len().min(256)) {
            return H256::zero();
        }

        // Depth is now 1..=256 and the parent is at index 0.
        hashes[depth.as_usize() - 1]
    }

    fn block_number(&self) -> U256 {
        self.vicinity.block_number
    }
    fn block_coinbase(&self) -> H160 {
        self.vicinity.block_coinbase
    }
    fn block_timestamp(&self) -> U256 {
        self.vicinity.block_timestamp
    }
    fn block_difficulty(&self) -> U256 {
        self.vicinity.block_difficulty
    }
    fn block_randomness(&self) -> Option<H256> {
        self.vicinity.block_randomness
    }
    fn block_gas_limit(&self) -> U256 {
        self.vicinity.block_gas_limit
    }
    fn block_base_fee_per_gas(&self) -> U256 {
        self.vicinity.block_base_fee_per_gas
    }

    fn chain_id(&self) -> U256 {
        self.vicinity.chain_id
    }

    fn exists(&self, address: H160) -> bool {
        self.state.contains_key(&address)
    }

    fn basic(&self, address: H160) -> Basic {
        self.state
            .get(&address)
            .map_or_else(Basic::default, |a| Basic {
                balance: a.balance,
                nonce: a.nonce,
            })
    }

    fn code(&self, address: H160) -> Vec<u8> {
        self.state
            .get(&address)
            .map_or_else(Vec::new, |v| v.code.clone())
    }

    fn code_hash(&self, address: H160) -> H256 {
        self.state
            .get(&address)
            .map_or(KECCAK_EMPTY, |account| code_hash_of(&account.code))
    }

    fn has_code(&self, address: H160) -> bool {
        self.state.get(&address).is_some_and(|v| !v.code.is_empty())
    }

    fn storage(&self, address: H160, index: H256) -> H256 {
        self.state
            .get(&address)
            .and_then(|v| v.storage.get(&index).copied())
            .unwrap_or_default()
    }

    fn is_empty_storage(&self, address: H160) -> bool {
        self.state
            .get(&address)
            .is_none_or(|account| account.storage.values().all(H256::is_zero))
    }

    fn original_storage(&self, address: H160, index: H256) -> H256 {
        self.storage(address, index)
    }
    fn blob_gas_price(&self) -> Option<u128> {
        self.vicinity.blob_gas_price
    }
    fn get_blob_hash(&self, index: usize) -> Option<U256> {
        self.vicinity.blob_hashes.get(index).copied()
    }
}

impl ApplyBackend for MemoryBackend<'_> {
    fn apply<A, I, L>(&mut self, values: A, logs: L, delete_empty: bool)
    where
        A: IntoIterator<Item = Apply<I>>,
        I: IntoIterator<Item = (H256, H256)>,
        L: IntoIterator<Item = Log>,
    {
        for apply in values {
            match apply {
                Apply::Modify {
                    address,
                    basic,
                    code,
                    storage,
                    reset_storage,
                } => {
                    let is_empty = {
                        let account = self.state.entry(address).or_default();
                        account.balance = basic.balance;
                        account.nonce = basic.nonce;
                        if let Some(code) = code {
                            account.code = code.into_bytes();
                        }

                        if reset_storage {
                            account.storage = BTreeMap::new();
                        }

                        let zeros = account
                            .storage
                            .iter()
                            .filter(|(_, v)| v == &&H256::default())
                            .map(|(k, _)| *k)
                            .collect::<Vec<H256>>();

                        for zero in zeros {
                            account.storage.remove(&zero);
                        }

                        for (index, value) in storage {
                            if value == H256::default() {
                                account.storage.remove(&index);
                            } else {
                                account.storage.insert(index, value);
                            }
                        }

                        account.balance == U256_ZERO
                            && account.nonce == U256_ZERO
                            && account.code.is_empty()
                    };

                    if is_empty && delete_empty {
                        self.state.remove(&address);
                    }
                }
                Apply::Delete { address } => {
                    self.state.remove(&address);
                }
            }
        }

        for log in logs {
            self.logs.push(log);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vicinity() -> MemoryVicinity {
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
            block_randomness: None,
            block_gas_limit: U256::zero(),
            block_base_fee_per_gas: U256::zero(),
            blob_gas_price: None,
            blob_hashes: Vec::new(),
        }
    }

    fn account(balance: u64, nonce: u64, code: Vec<u8>) -> MemoryAccount {
        MemoryAccount {
            balance: U256::from(balance),
            nonce: U256::from(nonce),
            storage: BTreeMap::new(),
            code,
        }
    }

    /// `has_code` is `code_hash != KECCAK_EMPTY`, and `code_hash` is the hash of `code`.
    fn assert_code_invariants(backend: &MemoryBackend<'_>, address: H160) {
        let code_hash = backend.code_hash(address);
        assert_eq!(code_hash, code_hash_of(&backend.code(address)));
        assert_eq!(backend.has_code(address), code_hash != KECCAK_EMPTY);
    }

    #[test]
    fn storage_emptiness_depends_on_values_not_map_entries() {
        let env = vicinity();
        let funded = H160::repeat_byte(1);
        let storage_only = H160::repeat_byte(2);
        let empty = H160::repeat_byte(3);
        let mut zero_slot = account(1, 0, Vec::new());
        zero_slot.storage.insert(H256::zero(), H256::zero());
        let mut nonzero_slot = MemoryAccount::default();
        nonzero_slot
            .storage
            .insert(H256::zero(), H256::repeat_byte(1));
        let backend = MemoryBackend::new(
            &env,
            BTreeMap::from([
                (funded, zero_slot),
                (storage_only, nonzero_slot),
                (empty, MemoryAccount::default()),
            ]),
        );

        assert!(backend.is_empty_storage(H160::zero()));
        assert!(backend.is_empty_storage(empty));
        assert!(backend.is_empty_storage(funded));
        assert!(!backend.is_empty_storage(storage_only));
    }

    #[test]
    fn create_ignores_zero_slots_but_collides_on_nonzero_storage() {
        use crate::executor::stack::{MemoryStackState, StackExecutor, StackSubstateMetadata};
        use crate::{Config, CreateScheme, ExitError, ExitReason};

        const GAS_LIMIT: u64 = 100_000;
        let env = vicinity();
        let config = Config::prague();
        let caller = H160::repeat_byte(1);
        let mut backend = MemoryBackend::new(&env, BTreeMap::new());
        let target = {
            let state =
                MemoryStackState::new(StackSubstateMetadata::new(GAS_LIMIT, &config), &backend);
            StackExecutor::new_with_precompiles(state, &config, &())
                .create_address(CreateScheme::Legacy { caller })
        };
        // Each transaction starts from the supplied backend, without applying the previous one.
        let create = |backend: &MemoryBackend<'_>| {
            let state =
                MemoryStackState::new(StackSubstateMetadata::new(GAS_LIMIT, &config), backend);
            StackExecutor::new_with_precompiles(state, &config, &())
                .transact_create(caller, U256::zero(), Vec::new(), GAS_LIMIT, Vec::new())
                .0
        };
        let slots = &mut backend.state_mut().entry(target).or_default().storage;
        slots.insert(H256::zero(), H256::zero());
        let result = create(&backend);

        assert!(result.is_succeed(), "{result:?}");

        // Keep the zero slot first so checking only the first value would miss the collision.
        let slots = &mut backend.state_mut().entry(target).or_default().storage;
        slots.insert(H256::repeat_byte(1), H256::repeat_byte(1));
        let result = create(&backend);

        assert_eq!(result, ExitReason::Error(ExitError::CreateCollision));
    }

    #[test]
    fn code_hash_and_has_code_follow_the_stored_code() {
        let eoa = H160::from_low_u64_be(1);
        let contract = H160::from_low_u64_be(2);
        let absent = H160::from_low_u64_be(3);
        let code = vec![0x60, 0x01, 0x00];
        let vicinity = vicinity();
        let backend = MemoryBackend::new(
            &vicinity,
            BTreeMap::from([
                (eoa, account(1, 0, Vec::new())),
                (contract, account(0, 1, code.clone())),
            ]),
        );

        assert_eq!(backend.code_hash(eoa), KECCAK_EMPTY);
        assert!(!backend.has_code(eoa));
        assert_eq!(backend.code_hash(absent), KECCAK_EMPTY);
        assert!(!backend.has_code(absent));
        assert_eq!(backend.code_hash(contract), code_hash_of(&code));
        assert!(backend.has_code(contract));
        for address in [eoa, contract, absent] {
            assert_code_invariants(&backend, address);
        }
    }

    #[test]
    fn code_export_preserves_a_cache_hit_without_forcing_a_miss() {
        use crate::executor::stack::{MemoryStackState, StackState, StackSubstateMetadata};

        let config = crate::Config::prague();
        let vicinity = vicinity();
        let backend = MemoryBackend::new(&vicinity, BTreeMap::new());
        let address = H160::from_low_u64_be(1);

        for read in [false, true] {
            let mut state = MemoryStackState::new(StackSubstateMetadata::new(0, &config), &backend);
            state.set_code(address, vec![0x5b]);
            let expected_cache = read.then(|| state.code_hash(address));
            let (updates, _) = state.deconstruct();
            let update = updates.into_iter().next().unwrap();
            let Apply::Modify {
                code: Some(code), ..
            } = update
            else {
                panic!("expected installed bytecode");
            };

            assert_eq!(code.cached_hash, expected_cache);
            assert_eq!(code.into_parts(), (vec![0x5b], code_hash_of(&[0x5b])));
        }
    }

    #[test]
    fn block_hash_limits_long_history_to_the_previous_256_blocks() {
        let mut env = vicinity();
        env.block_number = 300.into();
        env.block_hashes = (1..=257).map(H256::from_low_u64_be).collect();
        let backend = MemoryBackend::new(&env, BTreeMap::new());

        // Truncating this future number to u64 would select the parent.
        let future = (U256::one() << 64) + U256::from(299);

        assert_eq!(backend.block_hash(299.into()), H256::from_low_u64_be(1));
        assert_eq!(backend.block_hash(298.into()), H256::from_low_u64_be(2));
        assert_eq!(backend.block_hash(44.into()), H256::from_low_u64_be(256));
        assert_eq!(backend.block_hash(43.into()), H256::zero());
        assert_eq!(backend.block_hash(300.into()), H256::zero());
        assert_eq!(backend.block_hash(301.into()), H256::zero());
        assert_eq!(backend.block_hash(future), H256::zero());
        assert_eq!(backend.block_hash(U256::MAX), H256::zero());
    }

    #[test]
    fn block_hash_distinguishes_missing_history_from_block_zero() {
        let mut env = vicinity();
        env.block_number = 2.into();
        let empty = MemoryBackend::new(&env, BTreeMap::new());

        assert_eq!(empty.block_hash(1.into()), H256::zero());

        let parent = H256::repeat_byte(1);
        env.block_hashes.push(parent);
        let short = MemoryBackend::new(&env, BTreeMap::new());

        assert_eq!(short.block_hash(1.into()), parent);
        assert_eq!(short.block_hash(U256::zero()), H256::zero());

        let genesis = H256::repeat_byte(2);
        env.block_hashes.push(genesis);
        let complete = MemoryBackend::new(&env, BTreeMap::new());

        assert_eq!(complete.block_hash(U256::zero()), genesis);
    }

    #[test]
    fn applied_code_changes_the_code_hash() {
        let address = H160::from_low_u64_be(1);
        let code = vec![0x60, 0x01, 0x00];
        let vicinity = vicinity();
        let mut backend = MemoryBackend::new(&vicinity, BTreeMap::new());
        let modify = |code: Option<Vec<u8>>| {
            vec![Apply::Modify {
                address,
                basic: Basic {
                    balance: U256::zero(),
                    nonce: U256::one(),
                },
                code: code.map(Into::into),
                storage: Vec::<(H256, H256)>::new(),
                reset_storage: false,
            }]
        };

        backend.apply(modify(Some(code.clone())), Vec::<Log>::new(), true);
        assert_eq!(backend.code_hash(address), code_hash_of(&code));
        assert!(backend.has_code(address));
        assert_code_invariants(&backend, address);

        // `None` leaves the code unchanged.
        backend.apply(modify(None), Vec::<Log>::new(), true);
        assert_eq!(backend.code_hash(address), code_hash_of(&code));
        assert!(backend.has_code(address));

        backend.apply(modify(Some(Vec::new())), Vec::<Log>::new(), true);
        assert_eq!(backend.code_hash(address), KECCAK_EMPTY);
        assert!(!backend.has_code(address));
        assert_code_invariants(&backend, address);

        backend.apply(
            vec![Apply::<Vec<(H256, H256)>>::Delete { address }],
            Vec::<Log>::new(),
            true,
        );
        assert!(!backend.exists(address));
        assert_eq!(backend.code_hash(address), KECCAK_EMPTY);
        assert!(!backend.has_code(address));
    }
}
