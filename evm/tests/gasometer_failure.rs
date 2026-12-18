//! A failed gasometer must preserve the original error when the executor tries to fund a child.

use aurora_evm::backend::{MemoryBackend, MemoryVicinity};
use aurora_evm::executor::stack::{MemoryStackState, StackExecutor, StackSubstateMetadata};
use aurora_evm::gasometer::GasCost;
use aurora_evm::{Capture, Config, Context, CreateScheme, ExitError, ExitReason, Handler, Opcode};
use primitive_types::{H160, U256};
use std::collections::BTreeMap;

const CALLER: H160 = H160([0xca; 20]);
const CONTRACT: H160 = H160([0xcc; 20]);

#[test]
fn boxed_handler_preserves_the_gasometer_error_on_call_and_create() {
    let config = Config::osaka();
    let vicinity = MemoryVicinity {
        gas_price: U256::zero(),
        effective_gas_price: U256::zero(),
        origin: CALLER,
        chain_id: U256::one(),
        block_hashes: Vec::new(),
        block_number: U256::one(),
        block_coinbase: H160::zero(),
        block_timestamp: U256::zero(),
        block_difficulty: U256::zero(),
        block_gas_limit: U256::from(1_000_000),
        block_base_fee_per_gas: U256::zero(),
        block_randomness: None,
        blob_gas_price: None,
        blob_hashes: Vec::new(),
    };
    let backend = MemoryBackend::new(&vicinity, BTreeMap::new());
    let mut metadata = StackSubstateMetadata::new(100_000, &config);

    // An unassigned opcode gives us a failure distinguishable from OutOfGas.
    let opcode = Opcode(0x0c);
    let error = ExitError::InvalidCode(opcode);
    let meter = metadata.gasometer_mut();
    let result = meter.record_dynamic_cost(GasCost::Invalid(opcode), None);

    assert_eq!(result, Err(error.clone()));
    assert_eq!(meter.gas(), 0);
    assert_eq!(meter.record_cost(0), Err(error.clone()));

    let state = MemoryStackState::new(metadata, &backend);
    let mut executor = Box::new(StackExecutor::new_with_precompiles(state, &config, &()));
    let context = Context {
        caller: CALLER,
        address: CONTRACT,
        apparent_value: U256::zero(),
    };
    let call = Handler::call(
        &mut executor,
        CONTRACT,
        None,
        Vec::new(),
        None,
        false,
        context,
    );
    let scheme = CreateScheme::Legacy { caller: CALLER };
    let create = Handler::create(
        &mut executor,
        CALLER,
        scheme,
        U256::zero(),
        Vec::new(),
        None,
    );

    assert!(
        matches!(call, Capture::Exit((ExitReason::Error(e), data)) if e == error && data.is_empty())
    );
    assert!(
        matches!(create, Capture::Exit((ExitReason::Error(e), data)) if e == error && data.is_empty())
    );
    assert_eq!(executor.nonce(CALLER), U256::zero());
}
