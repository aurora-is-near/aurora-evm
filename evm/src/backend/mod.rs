//! # EVM backends
//!
//! Backends store state information of the VM, and exposes it to runtime.
use crate::prelude::*;
use primitive_types::{H160, H256, U256};
use sha3::{Digest, Keccak256};

pub use self::memory::{MemoryAccount, MemoryBackend, MemoryVicinity};

mod memory;

/// `keccak256` of empty code: the code hash of an account without code.
pub const KECCAK_EMPTY: H256 = H256([
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
]);

/// `keccak256` of the code bytes.
pub(crate) fn code_hash_of(code: &[u8]) -> H256 {
    if code.is_empty() {
        return KECCAK_EMPTY;
    }
    H256::from_slice(<[u8; 32]>::from(Keccak256::digest(code)).as_slice())
}

/// Basic account information.
///
#[derive(Clone, Copy, Eq, PartialEq, Debug, Default)]
#[cfg_attr(
    feature = "with-codec",
    derive(scale_codec::Encode, scale_codec::Decode, scale_info::TypeInfo)
)]
#[cfg_attr(feature = "with-serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Basic {
    /// Account balance.
    pub balance: U256,
    /// Account nonce.
    pub nonce: U256,
}

/// An Ethereum log, encoded as RLP `[address, topics, data]` with byte-string data.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "with-codec",
    derive(scale_codec::Encode, scale_codec::Decode, scale_info::TypeInfo)
)]
#[cfg_attr(feature = "with-serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Log {
    pub address: H160,
    pub topics: Vec<H256>,
    pub data: Vec<u8>,
}

impl rlp::Encodable for Log {
    fn rlp_append(&self, stream: &mut rlp::RlpStream) {
        stream.begin_list(3);
        stream.append(&self.address);
        stream.append_list(&self.topics);
        stream.append(&self.data.as_slice());
    }
}

/// Decodes one canonical RLP log: a 20-byte address, a list of 32-byte topics, and byte-string
/// data. Rejects malformed fields and trailing bytes after the log.
impl rlp::Decodable for Log {
    fn decode(rlp: &rlp::Rlp<'_>) -> Result<Self, rlp::DecoderError> {
        // Rlp's list iterator treats malformed items as the end of the list.
        // Advance by validated item lengths instead, including within the topics list.
        fn take_item<'a>(input: &mut &'a [u8]) -> Result<rlp::Rlp<'a>, rlp::DecoderError> {
            if input.is_empty() {
                return Err(rlp::DecoderError::RlpIncorrectListLen);
            }

            let len = rlp::Rlp::new(input).payload_info()?.total();
            let (item, rest) = input.split_at(len);
            *input = rest;

            Ok(rlp::Rlp::new(item))
        }

        if !rlp.is_list() {
            return Err(rlp::DecoderError::RlpExpectedToBeList);
        }
        if rlp.payload_info()?.total() != rlp.as_raw().len() {
            return Err(rlp::DecoderError::RlpIsTooBig);
        }

        let mut fields = rlp.data()?;
        let address = take_item(&mut fields)?;
        let topics = take_item(&mut fields)?;
        let data = take_item(&mut fields)?;

        if !fields.is_empty() {
            return Err(rlp::DecoderError::RlpIncorrectListLen);
        }
        if !topics.is_list() {
            return Err(rlp::DecoderError::RlpExpectedToBeList);
        }

        let address = address.as_val()?;
        let mut topic_bytes = topics.data()?;
        let mut decoded_topics = Vec::new();

        while !topic_bytes.is_empty() {
            decoded_topics.push(take_item(&mut topic_bytes)?.as_val()?);
        }

        Ok(Self {
            address,
            topics: decoded_topics,
            data: data.as_val()?,
        })
    }
}

/// An owned code replacement, including an explicit replacement with empty code.
///
/// External producers supply only the bytes. Only the journal can attach a cached
/// hash, and the bytes cannot be mutated while that hash is attached.
#[derive(Clone, Debug)]
pub struct ApplyCode {
    bytes: Vec<u8>,
    cached_hash: Option<H256>,
}

impl ApplyCode {
    /// Carries the hash, if known, from the same immutable journal version as `bytes`.
    pub(crate) const fn from_parts(bytes: Vec<u8>, cached_hash: Option<H256>) -> Self {
        Self { bytes, cached_hash }
    }

    /// Borrows the code without hashing it.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Takes the code without hashing it.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Takes the code and its Keccak-256 hash. Only a cache miss on non-empty code
    /// requires hashing; clearing code always yields [`KECCAK_EMPTY`].
    #[must_use]
    pub fn into_parts(self) -> (Vec<u8>, H256) {
        let hash = self
            .cached_hash
            .unwrap_or_else(|| code_hash_of(&self.bytes));
        (self.bytes, hash)
    }
}

impl From<Vec<u8>> for ApplyCode {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            cached_hash: None,
        }
    }
}

/// Apply state operation.
#[derive(Clone, Debug)]
pub enum Apply<I> {
    /// Modify or create at address.
    Modify {
        /// Address.
        address: H160,
        /// Basic information of the address.
        basic: Basic,
        /// Replaces code and hash together. `None` leaves both unchanged.
        code: Option<ApplyCode>,
        /// Storage iterator.
        storage: I,
        /// Whether storage should be wiped empty before applying the storage
        /// iterator.
        reset_storage: bool,
    },
    /// Delete address.
    Delete {
        /// Address.
        address: H160,
    },
}

/// EVM backend.
#[auto_impl::auto_impl(&, Arc, Box)]
pub trait Backend {
    /// Gas price. Unused for London.
    fn gas_price(&self) -> U256;
    /// Origin.
    fn origin(&self) -> H160;
    /// Returns the hash at the absolute block height `number` for `BLOCKHASH`.
    /// Implementations must return zero unless `number` is one of the 256 blocks preceding
    /// the current block. The interpreter does not enforce this window.
    ///
    /// See the [Yellow Paper, Appendix H, opcode 0x40][blockhash].
    ///
    /// [EIP-2935: Serve historical block hashes from state][eip-2935] does not extend this window.
    ///
    /// [blockhash]: https://ethereum.github.io/yellowpaper/paper.pdf
    /// [eip-2935]: https://eips.ethereum.org/EIPS/eip-2935
    fn block_hash(&self, number: U256) -> H256;
    /// Environmental block number.
    fn block_number(&self) -> U256;
    /// Environmental coinbase.
    fn block_coinbase(&self) -> H160;
    /// Environmental block timestamp.
    fn block_timestamp(&self) -> U256;
    /// Environmental block difficulty.
    fn block_difficulty(&self) -> U256;
    /// Supply `prev_randao` from the Merge onward. For proof-of-work blocks, return
    /// `None` so opcode `0x44` reads [`Self::block_difficulty`] instead.
    ///
    /// [EIP-4399: Supplant DIFFICULTY opcode with PREVRANDAO][eip-4399]
    ///
    /// [eip-4399]: https://eips.ethereum.org/EIPS/eip-4399
    fn block_randomness(&self) -> Option<H256>;
    /// Environmental block gas limit.
    fn block_gas_limit(&self) -> U256;
    /// Returns the block's base fee per gas from London onward.
    ///
    /// - [EIP-1559: Fee market change for ETH 1.0 chain](https://eips.ethereum.org/EIPS/eip-1559)
    /// - [EIP-3198: BASEFEE opcode](https://eips.ethereum.org/EIPS/eip-3198)
    fn block_base_fee_per_gas(&self) -> U256;
    /// Environmental chain ID.
    fn chain_id(&self) -> U256;

    /// Whether account at address exists.
    fn exists(&self, address: H160) -> bool;
    /// Get basic account information.
    fn basic(&self, address: H160) -> Basic;
    /// Get account code.
    fn code(&self, address: H160) -> Vec<u8>;
    /// Returns the same code bytes as [`Self::code`] at the same state, including for
    /// accounts without code. The default wraps the vector returned by [`Self::code`].
    /// Backends that retain code in memory can return a clone of the same `Rc` for repeated
    /// reads of unchanged code, avoiding a byte copy. Sharing is optional. A caller may keep
    /// a shared `Rc` until its top-level execution ends.
    fn code_rc(&self, address: H160) -> Rc<Vec<u8>> {
        Rc::new(self.code(address))
    }
    /// Get account code hash: `keccak256` of the code, [`KECCAK_EMPTY`] for an account
    /// without code, including a non-existent one.
    ///
    /// A backend that stores the hash, like a witness, can answer without the code bytes.
    fn code_hash(&self, address: H160) -> H256 {
        code_hash_of(&self.code(address))
    }
    /// Check if the account has code, i.e. its code hash is not [`KECCAK_EMPTY`].
    fn has_code(&self, address: H160) -> bool {
        !self.code(address).is_empty()
    }
    /// Get storage value of address at index.
    fn storage(&self, address: H160, index: H256) -> H256;
    /// Returns true if the account has no nonzero storage values.
    fn is_empty_storage(&self, address: H160) -> bool;
    /// Returns the slot's original value for SSTORE net metering (EIP-2200).
    ///
    /// A transaction-entry snapshot can delegate to [`Self::storage`]. An overlay must
    /// preserve the original across writes; zero denotes an empty slot, not missing data.
    fn original_storage(&self, address: H160, index: H256) -> H256;
    /// Returns the block's blob base fee for `BLOBBASEFEE`.
    /// Supply `Some(fee)` from Cancun onward, even for transactions without blobs.
    /// The opcode treats `None` as zero; it does not calculate the fee.
    ///
    /// - [EIP-4844: Shard Blob Transactions](https://eips.ethereum.org/EIPS/eip-4844)
    /// - [EIP-7516: BLOBBASEFEE instruction](https://eips.ethereum.org/EIPS/eip-7516)
    fn blob_gas_price(&self) -> Option<u128>;
    /// Returns the transaction's versioned blob hash at `index` for `BLOBHASH`,
    /// or `None` if the index is out of range.
    ///
    /// [EIP-4844: Shard Blob Transactions][blobhash]
    ///
    /// [blobhash]: https://eips.ethereum.org/EIPS/eip-4844#opcode-to-get-versioned-hashes
    fn get_blob_hash(&self, index: usize) -> Option<U256>;
}

/// EVM backend that can apply changes.
pub trait ApplyBackend {
    /// Apply given values and logs at backend.
    fn apply<A, I, L>(&mut self, values: A, logs: L, delete_empty: bool)
    where
        A: IntoIterator<Item = Apply<I>>,
        I: IntoIterator<Item = (H256, H256)>,
        L: IntoIterator<Item = Log>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A backend with code only, so `code_hash` and `has_code` come from the trait defaults.
    struct CodeOnly(Vec<u8>);

    impl Backend for CodeOnly {
        fn gas_price(&self) -> U256 {
            U256::zero()
        }
        fn origin(&self) -> H160 {
            H160::zero()
        }
        fn block_hash(&self, _: U256) -> H256 {
            H256::zero()
        }
        fn block_number(&self) -> U256 {
            U256::zero()
        }
        fn block_coinbase(&self) -> H160 {
            H160::zero()
        }
        fn block_timestamp(&self) -> U256 {
            U256::zero()
        }
        fn block_difficulty(&self) -> U256 {
            U256::zero()
        }
        fn block_randomness(&self) -> Option<H256> {
            None
        }
        fn block_gas_limit(&self) -> U256 {
            U256::zero()
        }
        fn block_base_fee_per_gas(&self) -> U256 {
            U256::zero()
        }
        fn chain_id(&self) -> U256 {
            U256::zero()
        }
        fn exists(&self, _: H160) -> bool {
            true
        }
        fn basic(&self, _: H160) -> Basic {
            Basic::default()
        }
        fn code(&self, _: H160) -> Vec<u8> {
            self.0.clone()
        }
        fn storage(&self, _: H160, _: H256) -> H256 {
            H256::zero()
        }
        fn is_empty_storage(&self, _: H160) -> bool {
            true
        }
        fn original_storage(&self, _: H160, _: H256) -> H256 {
            H256::zero()
        }
        fn blob_gas_price(&self) -> Option<u128> {
            None
        }
        fn get_blob_hash(&self, _: usize) -> Option<U256> {
            None
        }
    }

    fn code_hash_of_backend<B: Backend>(backend: B) -> (H256, bool) {
        let address = H160::zero();
        (backend.code_hash(address), backend.has_code(address))
    }

    #[test]
    fn keccak_empty_is_the_hash_of_empty_code() {
        assert_eq!(KECCAK_EMPTY.as_bytes(), &Keccak256::digest([])[..]);
        assert_eq!(code_hash_of(&[]), KECCAK_EMPTY);
        assert_ne!(code_hash_of(&[0x00]), KECCAK_EMPTY);
    }

    #[test]
    fn default_code_hash_and_has_code_derive_from_code() {
        assert_eq!(
            code_hash_of_backend(CodeOnly(Vec::new())),
            (KECCAK_EMPTY, false)
        );

        let code = vec![0x60, 0x01, 0x00];
        let (code_hash, has_code) = code_hash_of_backend(CodeOnly(code.clone()));
        assert_eq!(code_hash, code_hash_of(&code));
        assert_ne!(code_hash, KECCAK_EMPTY);
        assert!(has_code);
    }

    #[test]
    fn default_code_rc_wraps_a_fresh_copy_of_code() {
        let address = H160::zero();
        let code = vec![0x60, 0x01, 0x00];
        let contract = CodeOnly(code.clone());
        let first = contract.code_rc(address);
        let second = contract.code_rc(address);

        // Nobody else owns the default result, so nothing can present it again.
        assert_eq!(*first, code);
        assert_eq!(Rc::strong_count(&first), 1);
        assert!(!Rc::ptr_eq(&first, &second));
        assert!(CodeOnly(Vec::new()).code_rc(address).is_empty());
    }

    #[test]
    fn default_methods_are_forwarded_through_references_and_boxes() {
        let code = vec![0x60, 0x01, 0x00];
        let expected = (code_hash_of(&code), true);
        let contract = CodeOnly(code);
        assert_eq!(code_hash_of_backend(&contract), expected);
        assert_eq!(code_hash_of_backend(Box::new(contract)), expected);
    }
}
