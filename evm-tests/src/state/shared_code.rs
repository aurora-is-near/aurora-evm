use aurora_evm::backend::{Backend, Basic, MemoryBackend};
use primitive_types::{H160, H256, U256};
use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

/// Read-only backend for one state-test execution. Recovering the state for `apply`
/// consumes the wrapper and its code cache, so later cases never reuse stale bytecode.
pub(super) struct SharedCodeBackend<'a> {
    inner: MemoryBackend<'a>,
    codes: RefCell<BTreeMap<H160, Rc<Vec<u8>>>>,
}

impl<'a> SharedCodeBackend<'a> {
    pub(super) const fn new(inner: MemoryBackend<'a>) -> Self {
        Self {
            inner,
            codes: RefCell::new(BTreeMap::new()),
        }
    }

    pub(super) fn into_inner(self) -> MemoryBackend<'a> {
        self.inner
    }
}

impl Backend for SharedCodeBackend<'_> {
    fn code_rc(&self, address: H160) -> Rc<Vec<u8>> {
        Rc::clone(
            self.codes
                .borrow_mut()
                .entry(address)
                .or_insert_with(|| Rc::new(self.inner.code(address))),
        )
    }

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
        self.inner.code(address)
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

#[cfg(test)]
mod tests {
    use super::*;
    use aurora_evm::backend::MemoryVicinity;

    #[test]
    fn shares_unchanged_code_only_within_one_view() {
        let vicinity = MemoryVicinity {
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
        };
        let mut backend = MemoryBackend::new(&vicinity, BTreeMap::new());
        let target = H160::from_low_u64_be(1);
        backend.state_mut().entry(target).or_default().code = vec![0x5b, 0x00];
        let view = SharedCodeBackend::new(backend);
        let first = view.code_rc(target);
        let second = view.code_rc(target);

        assert!(Rc::ptr_eq(&first, &second));
        assert_eq!(*first, view.code(target));
        assert!(view.code_rc(H160::zero()).is_empty());

        let mut backend = view.into_inner();
        backend.state_mut().entry(target).or_default().code = vec![0x00, 0x5b];
        let next_view = SharedCodeBackend::new(backend);
        let replacement = next_view.code_rc(target);

        assert!(!Rc::ptr_eq(&first, &replacement));
        assert_eq!(*replacement, next_view.code(target));
        assert_eq!(*first, [0x5b, 0x00]);
    }
}
