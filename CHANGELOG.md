# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `Memory::effective_data()` returns an MSIZE-sized snapshot, borrowing materialized
  bytes when possible and padding unwritten bytes with zeroes when needed.
- `Backend::code_rc` defaults to wrapping the result of `code`. Backends can override it
  to share existing code without copying its bytes.
- `executor::stack` now re-exports `PrecompileResult`, the result type returned by a
  recognized precompile. Implementations of `PrecompileSet::execute` can use
  `Option<PrecompileResult>` without defining their own alias.

### Changed

- **Breaking:** Removed the unused `Handler::is_empty_storage` method. Remove it from
  custom `Handler` implementations. `Backend::is_empty_storage` is unchanged and is
  still used for contract creation collision checks.
- **Breaking:** `GasCost::Call::new_account_charged` replaces `target_exists`: set it
  when the new-account surcharge is due, not when the target exists.
  `CALL` pricing records `ExternalOperation::IsEmpty` and queries the
  target only when its status can affect that surcharge. `CALLCODE`, `DELEGATECALL`,
  and `STATICCALL` no longer carry `target_exists` or record `IsEmpty` during pricing.
  Ethereum gas charges are unchanged.
- **Breaking:** `Apply::Modify::code` is now `Option<ApplyCode>`. Producers use
  `Some(bytes.into())` to replace code, including clearing it, or `None` to preserve it.
  Producers holding a `JournalCode` use `into_apply_code()` to preserve its cached hash.
  Consumers storing a code hash should use `into_parts()` to take both bytes and hash,
  reusing any journal hash instead of computing it again. Byte-only consumers use
  `as_bytes()` or `into_bytes()` without forcing a hash. External producers cannot
  supply an unchecked hash.
- Committing nested memory frames merges storage and access lists without rebuilding a
  large parent for each small child. Exporting the journal walks accounts and slots in order.
- **Breaking (tracing):** A rejected opcode now emits `StepResult(Exit)`.
  `StepResult(Trap)` is a handoff, not completion: record one opcode result on the new
  `TrapResult` event after runtime handling, including storage access and nested calls.
  Update exhaustive event matches: attach storage events to the pending instruction,
  not a second trace row. Track frame depth from executor call/create and exit events.
  Falling off the end of bytecode still produces no synthetic STOP row.
- **Breaking (tracing):** handle the new executor event `FrameGasSettled` in exhaustive
  matches. It reports the frame's actual gas limit and unused gas before `Exit`.
  An attempt rejected before gas is assigned has no settlement.
- **Breaking:** `Config::max_refund_quotient` is now a `NonZeroU64`. Custom schedules must
  supply a positive divisor; preset refund caps are unchanged.
- **Breaking (custom schedules only):** A value CALL or CALLCODE must cover
  `Config::call_stipend` from its own opcode charge, in ordinary execution and in estimate
  mode; otherwise it fails with `OutOfGas`. Presets are unaffected: their stipend of 2,300 is
  below the 9,000 charged for a value transfer.
- **Breaking:** The fields of `I256` are now private to prevent inconsistent signs and
  magnitudes. Replace tuple construction with `I256::from(word)` using a two's-complement
  `U256`, and use `into_parts()` instead of field access or destructuring.
  `value % I256::zero()` now returns zero instead of panicking. The `SMOD` opcode
  already returned zero for a zero divisor.
- **Breaking (estimate mode only):** Frames use ordinary SSTORE pricing and gas forwarding.
  `StackExecutor::used_gas()` now reports an optimistic candidate: take the larger of gross
  gas and the calldata floor, add the configured stipend, scale by 64/63 and cap at the root
  gas limit. Refunds do not reduce the candidate. Verify it by re-executing on the same state;
  it is not a gas bill or a guaranteed limit.
- **Breaking:** `MemoryStackAccount::code` is now `JournalCode`, the journal's code override.
  `JournalCode::default()` keeps the backend code; `bytes.into()` installs the bytes, and
  empty bytes clear the code.
  `MemoryStackAccount`, `MemoryStackSubstate`, and `MemoryStackState` no longer implement
  `Send` or `Sync`.
- Memory stack frames share the immutable bytes and lazy hash of each installed code version.
  The first hash request fills the cache even if it comes from a child that later reverts.
  Explicitly cleared code needs no allocation and returns the known empty hash.
- **Breaking:** `Backend::original_storage` now returns `H256` instead of `Option<H256>`.
  Transaction-entry snapshots may return `self.storage(address, index)`; journaled backends
  must return the original, not the current slot value. Only legacy SSTORE pricing skips this read.
- **Breaking:** `Config` adds `has_static_call` and `create_fails_on_code_deposit_oog`.
  Exhaustive struct literals must supply both fields; existing preset constructors set
  them according to the corresponding EIP-214 and EIP-2 rules.
- CREATE and CREATE2 validate the EIP-3860 initcode size and charge its word cost during
  opcode pricing, before copying or hashing initcode and invoking the creation handler.
  The initcode fee is included in `RecordDynamicCost`, replacing the later `RecordCost`
  event; oversized initcode fails pricing with `OutOfGas` without a gasometer cost event
  for the rejected opcode.
- **Breaking:** `GasCost::Create` is now `GasCost::Create { len: U256 }`, carrying the
  initcode length like `Create2`. Both variants include the EIP-3860 word cost and size
  check when enabled, including through the public `Gasometer::gas_cost` and
  `Gasometer::record_dynamic_cost` methods. Direct callers of `StackExecutor`'s
  `Handler::create` must include EIP-3860 in their opcode validation/pricing;
  the callback no longer performs that charge.
- CALL-family opcodes read their memory operands before the target is warmed or inspected,
  so operand errors precede those `Handler` calls. For a cold target delegating to itself
  (EIP-7702), the `GasCost` of a CALL-family opcode reports the target cold and the delegate
  warm; the total charge is unchanged.
- An opcode rejected before its state access (see below) records no gas and consumes all
  remaining gas. With the `tracing` feature, the gasometer emits one `RecordDynamicCost`
  event for it, carrying the gas it checked (the cost known before the access) and the
  memory gas, where the full cost was reported before; the snapshot still carries the gas
  the step had.
- A `CALL` with value in a static context, and a `DELEGATECALL` on a configuration without
  it, fail with `InvalidCode` even when their memory operands are missing or do not fit
  memory, where `StackUnderflow` or `OutOfGas` was reported before; all gas is consumed
  either way.
- The `std` feature no longer enables the optional tracing, SCALE, or Serde dependencies
  on its own; it still forwards their `std` features when they are enabled.
- `StackExecutor` uses shared code for calls, EIP-7702 designation checks, and
  `EXTCODESIZE`. Within one top-level execution, call frames reuse jump destination
  maps, keyed by shared code allocation rather than account address.
- **Breaking:** `StackExecutor` holds single-threaded `Rc` handles and no longer
  implements `Send` or `Sync`, even when its state and precompiles do.
- EIP-7702 authorization processing uses the authority's already-read code, balance and
  nonce to decide the refund. In the in-memory state this avoids a second `Backend::basic`
  lookup and a conditional `Backend::has_code` lookup when the authority is not yet journaled.
- **Breaking:** `StackExecutor` reports `ExitError::DesignatedInvalid` for the designated
  invalid opcode `INVALID` (`0xfe`), where `ExitError::InvalidCode(Opcode::INVALID)` was
  reported before. `Gasometer::gas_cost` and `Gasometer::record_dynamic_cost` return the
  same error for `GasCost::Invalid(Opcode::INVALID)`. Unassigned opcodes and opcodes
  disabled by the configuration still fail with `InvalidCode`. All remaining gas is
  consumed either way, and with `tracing` the same events are emitted; only the reported
  error differs. Callers that match `InvalidCode(Opcode(0xfe))` must match
  `DesignatedInvalid` instead.
- The dynamic gas of `SHA3`, `CALLDATACOPY`, `CODECOPY`, `RETURNDATACOPY`, `MCOPY`,
  `EXTCODECOPY`, `CREATE2`, `LOG0` to `LOG4` and `EXP` is computed in 64-bit arithmetic.
  Byte lengths are rounded up to 32-byte words with a shift instead of 256-bit divisions.
  Charges and `OutOfGas` conditions are unchanged.

### Removed

- **Breaking:** Removed the associated types `Handler::CallFeedback` and
  `Handler::CreateFeedback` and the methods `Handler::call_feedback` and
  `Handler::create_feedback`. Nothing called them. Remove all four from `Handler`
  implementations; an implementation that still declares them no longer compiles.
  Interrupts are still resumed with `Runtime::finish_call` and `Runtime::finish_create`.
- **Breaking:** Removed `ExternalOperation::AccountBasicRead`,
  `ExternalOperation::AddressCodeRead` and `ExternalOperation::Write`, which were never
  recorded. Remove their match arms. `ExternalOperation::IsEmpty` is the only variant
  left: `StackState::record_external_operation` still receives it for the account
  existence check that prices `CALL` and `SELFDESTRUCT`.
- **Breaking:** Removed `StackState::record_external_dynamic_opcode_cost` and its
  parameter type `gasometer::StorageTarget`. The executor never called the hook. Remove
  overrides and imports. `record_external_operation`, `record_external_cost` and
  `refund_external_cost` are unchanged.
- **Breaking:** Removed the `Opcode` constants of the EOF proposal, which this EVM never
  executed: `DATALOAD` (`0xd0`), `DATALOADN` (`0xd1`), `DATASIZE` (`0xd2`), `DATACOPY`
  (`0xd3`), `RJUMP` (`0xe0`), `RJUMPI` (`0xe1`), `RJUMPV` (`0xe2`), `CALLF` (`0xe3`),
  `RETF` (`0xe4`), `JUMPF` (`0xe5`), `DUPN` (`0xe6`), `SWAPN` (`0xe7`), `EXCHANGE`
  (`0xe8`), `EOFCREATE` (`0xec`), `RETURNCONTRACT` (`0xee`), `RETURNDATALOAD` (`0xf7`),
  `EXTCALL` (`0xf8`), `EXTDELEGATECALL` (`0xf9`) and `EXTSTATICCALL` (`0xfb`). Use
  `Opcode(byte)` to name these bytes. Executing them still fails with
  `ExitError::InvalidCode`. `Display` now prints `UNKNOWN` for `0xf7`, `0xf8`, `0xf9`
  and `0xfb`, as it already did for the other fifteen.
- **Breaking:** The crate-root module `aurora_evm::maybe_borrowed` is now private, so
  `aurora_evm::maybe_borrowed::MaybeBorrowed` is no longer exported. No public signature
  uses the type. Callers that used it on their own need their own owned-or-borrowed
  wrapper.
- **Breaking:** Removed `Handler::authority_code`. Custom handlers should remove this
  method from their trait implementation; `get_authority_target` is unchanged.
- The public `gasometer::dynamic_opcode_cost`. Pricing a dynamic opcode now includes the
  check before its state access, which needs the executor's gasometer, so the function is
  crate-private and called from `StackExecutor::before_bytecode`.

### Fixed

- `MemoryBackend` no longer treats explicitly stored zero values as occupied storage.
  Zero-only storage can no longer cause a false CREATE or CREATE2 collision.
- If resuming a parent after CALL or CREATE fails, the executor now closes that frame
  through the normal exit path instead of returning with frames still open. Fatal subcalls
  discard all affected frames; a precompile cannot turn them into success, revert, or
  a normal CALL failure.
- `MemoryBackend::block_hash` now enforces the 256-block `BLOCKHASH` window even when
  `MemoryVicinity::block_hashes` contains a longer history. Index 0 is the parent;
  the 256th ancestor is available, and older queries return zero.
- Restore `with-codec` builds: SCALE index 15 remains `InvalidCode`, 16 remains
  `CreateContractStartingWithEF`, and `UsizeOverflow` uses the distinct index 17.
- Direct `Gasometer::record_stipend` calls cannot return more gas than was charged: the excess
  fails the gasometer with `OutOfGas` instead of underflowing the gas used.
- With a finite `Config::memory_limit`, `Memory::resize_offset` and `Memory::resize_end`
  now return `OutOfGas` if the word-rounded end exceeds the cap. An opcode exceeding
  the cap on a read or write halts its frame with `OutOfGas` instead
  of reading past the cap or reaching a fatal write error. CALL output ranges are checked
  before child entry; return-data copy failures are not ordinary call failures.
  Default presets remain uncapped.
- `Memory::get` now reserves the output once, avoiding reallocation when a read spans
  stored bytes and an unwritten tail. It does not add the requested offset and length;
  the output length must still fit in a host allocation. Unwritten bytes remain zero,
  and `RETURN` and `REVERT` produce the same data at the same gas cost.
- Committing a child that touches an account no longer discards a parent storage reset
  or exposes pre-reset slots to later reads and SSTORE pricing.
- Static calls with custom pre-EIP-161 account-existence rules no longer materialize
  absent accounts through touches or zero-value transfers. Existing-account touches
  and CALL pricing are unchanged, including the new-account fee for nested zero-value
  CALLs and subsequent nonstatic CALLs to the same absent address.
- STATICCALL is rejected before stack or state access when disabled by `Config` and
  never charges the new-account fee, including with custom account-existence rules.
- Frontier contract creation preserves initcode effects and returns an empty contract
  when code-deposit gas is insufficient. EIP-2 configurations still fail creation.
- Code-deposit cost overflow now fails the gasometer with `OutOfGas` instead of
  overflowing or wrapping the charge in the public `Gasometer::record_deposit` method.
- A creation that cannot set the nonce of the new account closes its frame as failed
  instead of returning with the frame still open. Before, the caller went on running on the
  child's gas meter and journal, and exporting the state at the end panicked. The gas
  allocated to the creation is consumed; the creator's nonce increment is kept.
- `Handler::create` may finish a creation immediately with a revert or a fatal exit: debug
  builds no longer panic on them. An immediate success is still rejected in debug builds,
  because only a trap can deliver the created address.
- `Runtime::finish_create` keeps return data only for a revert (EIP-211). Data passed with
  an error or a success no longer reaches `RETURNDATASIZE` and `RETURNDATACOPY`.
  `StackExecutor` never passed such data, so its results are unchanged.
- **Breaking:** `Log` RLP encodes `data` as a byte string, not a list of bytes. The decoder
  requires exactly one complete log and rejects previously emitted list-form data and trailing bytes.
- A final CREATE or CREATE2 exceeding the EIP-3860 initcode limit or unable to pay its
  initcode charge now aborts and rolls back the calling frame through opcode pricing,
  instead of allowing the frame to succeed at end of code with a failed gasometer.
  As an additional safeguard, bytecode and precompile exits reject success or revert
  with a failed gasometer; a successful frame with exactly zero gas remaining is still valid.
- With `tracing`, `transact_call` now emits `Exit` after `TransactCall` if the sender nonce
  is exhausted, incrementing it fails, or EIP-7702 authorization processing returns an error.
  `transact_create2` no longer emits a stray `Exit` for oversized initcode rejected before
  `TransactCreate2`. Execution results, gas charges and state changes are unchanged.
- Precompile subcalls with no explicit gas limit now forward the available gas on Frontier
  and other pre-EIP-150 configurations instead of failing as if `u64::MAX` were requested.
  Explicit limits still undergo the fork's existing affordability check.
- `Gasometer::record_cost` compares the charge with the remaining gas rather than adding it
  to gas already used. Excessive charges return `OutOfGas` and fail the gasometer instead of
  overflowing in debug builds or wrapping in release builds, including after a prior failure.
- `Gasometer::record_dynamic_cost` debits the memory and opcode cost from the gas still
  available instead of adding them to the gas already used. A charge whose total does not fit
  in `u64` returns `OutOfGas` and fails the gasometer. Before, with a gas limit of `u64::MAX`
  such a charge could be accepted and overflow the gas used, panicking in debug builds and
  wrapping in release builds; once the frame had paid for memory, the error was returned but
  the gasometer kept reporting gas and accepting later charges.
- With the `tracing` feature, a `CREATE` or `CREATE2` whose creator nonce is `2^64 - 1` emits
  its `Create` event before the `Exit` event of the `MaxNonce` failure, as creations failing the
  depth or balance check do. Before, that `Exit` had no matching `Create`, so a tracer pairing
  the events closed the calling frame instead. A `CREATE2` or fixed-address creation
  transaction from such a sender now also emits `Create` before its `Exit`. Execution outcomes
  and gas are unchanged.
- `StackExecutor::system_call` no longer prewarms precompiles. `CREATE` and `CREATE2`
  warm the destination without warming the creator. In a system call, `BALANCE`
  now costs 2,600 gas instead of 100 when it first touches a cold precompile or creator.
  Gas of ordinary transactions does not change: they still start with warm precompiles,
  and the creator is already warm there.
- A precompile's subcall (`PrecompileHandle::call`) is priced as the `CALL` opcode it stands
  in for, input-memory expansion included: the gas known before the state access is checked
  before the target is read, and the target and its EIP-7702 delegate become warm in the
  calling frame. Later accesses pay the warm price unless that frame or an enclosing frame
  reverts; a callee revert alone preserves this warmth. Before, the target was read before the
  cost was recorded and stayed cold, so every later access paid the cold price again and a
  target delegating to itself paid two cold accesses. A subcall with value from a static frame
  now fails as a `CALL` with value does, instead of transferring.
- Reject unaffordable CALL-family, SELFDESTRUCT and EIP-2200 SSTORE operations before
  state access, allowing execution witnesses to omit data those operations never need.
  The check covers the cost known before the access (Yellow Paper `C_EXTRA` without
  `C_NEW`, the cold beneficiary access, the EIP-2200 stipend rule); execution outcomes and
  gas are unchanged, and the public `Handler` trait is unchanged.
- Estimate mode applies the same EIP-150 forwarding cap as ordinary execution. Previously,
  requests above the cap, including `CREATE` and precompile subcalls with no explicit gas limit,
  could fail with `OutOfGas` instead of forwarding the capped amount.
- In estimate mode (`Config::estimate`), EIP-7702 authorization refunds no longer reduce
  the reported gas usage. Previously, authorizing an existing account could produce an
  estimate below the transaction's intrinsic gas requirement. Execution-mode refunds and
  authorization processing are unchanged.

## [3.2.0] - 2026-10-28

This release lets backends provide account code hashes and code presence without loading
bytecode. It also corrects the EIP-7623 gas floor calculation on 32-bit targets.

### Added

- `Backend::code_hash`, `Backend::has_code`, and `backend::KECCAK_EMPTY` [[#137]].
  `code_hash` returns the hash of the account's own code, or `KECCAK_EMPTY` for empty code,
  including absent accounts. `has_code` reports whether the account has non-empty code.
  Both methods have defaults based on `code`, so existing backend implementations do not
  need to add them. Call sites may need disambiguation if another trait provides methods
  with the same names.
- Unit tests for the new backend methods, code changes across substates, intrinsic gas,
  and the EIP-7623 token count [[#136]], [[#137]].

### Changed

- `EXTCODEHASH` now uses `Backend::code_hash`; EIP-161 account emptiness and creation
  collision checks use `Backend::has_code` [[#137]]. To serve these paths without bytecode,
  a witness backend must override both methods using account metadata. The defaults still
  load code; this release provides the API, not a witness backend implementation.
- `MemoryBackend` implements both methods without cloning code. `MemoryStackState` uses
  code set in the current transaction before consulting its backend [[#137]]. Hashes of
  locally stored code are still computed from the bytes. `EXTCODEHASH` continues to return
  zero for absent or empty accounts and the designator's own hash for delegated accounts.
  Bytecode access for execution, `EXTCODESIZE`, `EXTCODECOPY`, and EIP-7702 is unchanged.
- Intrinsic gas calculation now uses ordinary `u64` arithmetic instead of saturating
  arithmetic [[#136]]. Results are unchanged when the calculation fits in `u64`, apart
  from the 32-bit gas floor correction below. Callers supplying synthetic `TransactionCost`
  values or custom gas schedules must keep intermediate values and totals within `u64`:
  overflow now panics when overflow checks are enabled and wraps when they are disabled,
  rather than saturating.

### Fixed

- EIP-7623 calldata tokens are widened to `u64` before multiplication and addition [[#136]].
  Previously, the token count saturated at `usize::MAX` on 32-bit targets, underestimating
  the gas floor when `4 * non_zero_data_len + zero_data_len` exceeded `2^32 - 1` (for
  example, at `2^30` non-zero bytes).

## [3.1.0] - 2026-10-05

**EEST `tests@v20.0.2` Release**

The test suite moves to the EEST `tests@v20.0.2` fixtures, a single build for every fork up to
Osaka, and now runs the **Osaka** state tests in CI: neither the `execution-spec-tests` v5.4.0
stable bundle nor `ethereum/tests` v17.0 contains state tests for Osaka. It also checks logs
and receipts, and validates the transaction signature, chain ID and nonce.

The new fixtures uncovered an **EIP-2929** bug in the `CREATE` / `CREATE2` address warming;
its fix is the only change to the EVM core. The public API of `aurora-evm` is unchanged, but
transactions that hit the bug now use more gas (see **Fixed**).

### Added
- **EEST `tests@v20.0.2` fixture support** in the test suite [[#128]]:
  - The strictly parsed `_info` and `post[]` objects now accept the new `metadata` (ignored) and `receipt` fields. The receipt is parsed strictly as well; its `bloom`, `rlp`, `transactionHash`, `type` and pre-Byzantium `postState` fields are accepted but not verified.
  - `config.chainid` sets the chain ID of the test instead of the hard-coded `1`, which stays the default for fixtures without it; `transaction.chainId` is parsed too.
  - Recognized the `TangerineWhistle` and `SpuriousDragon` fork names, as aliases of `EIP150` and `EIP158`.
  - The transaction origin falls back to the fixture `sender` when the fixture has no secret key, as for transactions with an invalid signature.
- **Logs and receipt verification** of state tests [[#128]]:
  - The `keccak256(rlp(logs))` hash of the emitted logs is compared with `post[].logs` for every fixture; this field was parsed before but never checked. On a mismatch, the expected logs from the receipt, when present, are printed next to the actual ones.
  - For fixtures with a `post[].receipt`, its `status` and `cumulativeGasUsed` are compared with the exit reason and the gas used by the transaction.
  - A transaction that the runner does not execute (an expected validation error, an unsupported transaction type, a sender with code per **EIP-3607**, or a contract creation rejected with an expected exception) must have neither logs nor a receipt in the fixture.
  - Every failure states what did not match in the new `FailedTestDetails::reason` field, which the verbose failed output prints; `expected_hash` / `actual_hash` hold the post-state hash or the logs hash accordingly.
- **Transaction validity checks** in the test suite [[#128]]:
  - **Signature** (`InvalidTxReason::InvalidSignature`, `TransactionException.INVALID_SIGNATURE_VRS`): the signed transaction (`txbytes`) is decoded for every envelope — legacy, types 1-4 and the EIP-4844 network form with blobs. It must satisfy `0 < r < secp256k1n` and `0 < s <= secp256k1n / 2` (**EIP-2**) with a well-formed `v` / `y_parity`, its public key must be recoverable from the signing hash, and the recovered address must be the sender the fixture executes the transaction with.
  - **Chain ID** (`InvalidTxReason::InvalidChainId`, `TransactionException.INVALID_CHAINID`): the signed chain ID of **EIP-155** legacy and typed transactions, and `transaction.chainId` when present, must match the chain ID of the test.
  - **Nonce**: `InvalidTxReason::NonceIsMax` (`TransactionException.NONCE_IS_MAX`, `TR_NonceHasMaxValue`) for a nonce of `2^64 - 1` (**EIP-2681**), and `NonceTooHigh` / `NonceTooLow` (`TransactionException.NONCE_MISMATCH_TOO_HIGH` / `TransactionException.NONCE_MISMATCH_TOO_LOW`) when the nonce differs from the sender nonce.
  - The composite `TransactionException.INVALID_SIGNATURE_VRS|TransactionException.INVALID_CHAINID` is accepted for both `InvalidSignature` and `InvalidChainId`.
- **Osaka rules** in the test suite [[#127]]:
  - **EIP-7825**: a transaction gas limit above `2^24` is rejected with the new `InvalidTxReason::GasLimitExceedsMaximum` (`TransactionException.GAS_LIMIT_EXCEEDS_MAXIMUM`), checked before the other gas validations.
  - **EIP-7594**: a blob transaction carries at most 6 blobs (`InvalidTxReason::TooManyBlobs`); `TransactionException.TYPE_3_TX_MAX_BLOB_GAS_ALLOWANCE_EXCEEDED` alone is now also accepted for this reason.
  - **EIP-7951**: added the `P256VERIFY` (`secp256r1`) precompile at `0x100` to the Osaka precompile set of the test runner.
  - Osaka shares the Prague handling of the vicinity validation errors `PriorityFeeTooLarge` and `GasPriceLessThanBlockBaseFee`.
- Added unit tests for the logs hash, and for the signature decoding and public key recovery of every transaction envelope [[#128]].

### Changed
- **CI fixtures**: replaced the `execution-spec-tests` **v5.4.0** stable bundle with the single EEST **`tests@v20.0.2`** build, now published in `ethereum/execution-specs`. It covers every fork up to Osaka, so the Osaka state tests now run in CI [[#128]].
  [[#127]] had first enabled them with the v5.4.0 `develop` bundle, which this build replaced.
- **CI 32-bit jobs**: the unit and Ethereum tests run in a `64-bit` / `32-bit` matrix, whose `32-bit` entry cross-compiles for `i686-unknown-linux-gnu` with `gcc-multilib` on `ubuntu-latest`. It replaces the separate i386 Debian bullseye container jobs based on `vxcontrol/run-on-arch-action` [[#127]].
- **CI**: added `Swatinem/rust-cache@v2` to every job, keyed by the matrix architecture in the test workflow, and bumped `actions/checkout` from v4 to v7 [[#127]].
- **Test suite dependencies**: bumped `aurora-engine-precompiles` from 2.1.0 to 2.1.1 [[#127]] and then to **2.2.0** [[#128]], and enabled the `rlp` feature of `primitive-types` for the logs hash and the signature decoding [[#128]].

### Fixed
- **`CREATE` / `CREATE2` address warming** (**EIP-2929**): the address of the contract being created is now added to the accessed addresses only after the call depth (`CallTooDeep`) and caller balance (`OutOfFund`) checks have passed, matching the Ethereum execution specs [[#128]].
  Previously it was warmed before these checks, so a `CREATE` / `CREATE2` that failed one of them left the would-be contract address warm, and later accesses to it were charged `WARM_STORAGE_READ_COST` (100 gas) instead of `COLD_ACCOUNT_ACCESS_COST` (2600 gas). This affects Berlin and later forks; contract creation transactions are not affected, as their address is warm from the start of the transaction. Uncovered by the new EEST test `tests/berlin/eip2929_gas_cost_increases/test_create.py::test_create_insufficient_balance`.
- **`BLOCKHASH` in state tests**: the test vicinity now provides hashes for the 256 most recent blocks (fewer near genesis), computed as `keccak256` of the decimal block number per the state test convention. Previously it provided none, so `BLOCKHASH` always returned zero [[#128]].

## [3.0.0] - 2026-09-03

**Osaka Hard Fork Release**

The primary purpose of this release is support for the **Osaka** hard fork: **EIP-7939**
(`CLZ`) in the EVM core, and the **EIP-7823** / **EIP-7883** `MODEXP` rules through the
Osaka precompile set — precompiles are supplied by the host, not by this crate.

**History**: the Osaka work [[#99]] branched off `v2.2.0` and landed on the mainline
*before* the `v2.2.1` gasometer line, which was merged afterwards via [[#104]].
Consequently **`v3.0.0` contains every change of `v2.2.1`**, even though Osaka carries a
lower pull request number.

### Added
- **Osaka Hard Fork Support** [[#99]]:
  - Added the `Config::osaka()` configuration — Prague plus the new `has_clz` flag.
  - **EIP-7939**: Implemented the `CLZ` (Count Leading Zeros) opcode `0x1E`, priced at `G_low` (5 gas), with unit tests. For pre-Osaka configurations the opcode is rejected with `ExitError::InvalidCode`.
  - Added the Osaka precompile set to the test runner, which activates the `MODEXP` rules of **EIP-7823** (input size bounds) and **EIP-7883** (increased gas cost).
- **System calls**: Added `StackExecutor::system_call` to execute the protocol-level calls required by **EIP-4788**, **EIP-2935**, **EIP-7002** and **EIP-7251** [[#111]].
  - The caller is supplied by the host, which is expected to pass the protocol-defined `SYSTEM_ADDRESS`; the executor does not enforce it.
  - The call carries zero value and performs no transfer, so the caller balance is not checked, the nonce is not incremented, no base transaction cost is recorded, and the context is not static. The gas limit is inherited from the executor's `StackSubstateMetadata` — per the EIPs the host must construct the executor with `30_000_000` gas.
- Extended the `with-serde` feature: `Authorization` now derives `serde::Serialize` and `serde::Deserialize` [[#106]].
- Enabled **Osaka** state test coverage by moving the CI fixtures to `execution-spec-tests` **v5.4.0** [[#105]].
- Added transaction validation reasons to the test suite: `AccessListNotSupported` and `AuthorizationListNotSupportedForCreate` [[#105]].
- Added new CLI options to the `state` subcommand of `aurora-evm-jsontests` [[#108]]:
  - `--dump_successful_tx <FILE_NAME>` — dumps every executed and applied transaction to a JSON file.
  - `--slow_tests` — prints a benchmark report of the slowest tests.
- Added unit tests covering the account `is_empty` logic against both the substate cache and the backend [[#110]].
- Added this `CHANGELOG.md` [[#107]].

### Changed
- Merged the **v2.2.1** gasometer refactoring line into the mainline, together with a comment typo fix [[#104]]. See the `2.2.1` section below for its contents.
- **Toolchain**: Pinned Rust to **1.97.0** in `rust-toolchain.toml`, up from 1.86.0 [[#115]].
  - **Breaking**: building the workspace now requires Rust 1.97.0. No `rust-version` key is declared, so the minimum version is not enforced by Cargo.
  - Moved the `rust` and `clippy` lint configuration into `[workspace.lints]` — out of the crate-level attributes in `evm/src/lib.rs` and out of the `[lints.clippy]` block of `evm-tests/Cargo.toml` — and simplified the CI clippy invocations accordingly.
- **Breaking**: `Config` gained the public field `has_clz`; code constructing `Config` with a struct literal must be updated [[#99]].
- Replaced the git dependencies `aurora-engine-modexp` and `aurora-engine-precompiles` (tag `3.10.0-rc.1`) with the published `aurora-engine-precompiles` **2.1.0** crate in the test suite [[#99]].
- The test suite now derives intrinsic gas and the EIP-7623 gas floor from `Gasometer::calculate_intrinsic_gas_and_gas_floor` instead of its own implementation [[#105]].
- Consolidated the CI test fixtures into that single **v5.4.0** stable bundle, replacing the former `pectra-devnet-6@v1.0.0`, `v4.5.0` stable and `v4.5.0` static bundles [[#105]].
- Refactored the `MemoryStackSubstate` lookups (`known_account`, `deleted`, `is_created`, `recursive_is_cold`) into flatter combinator form and added doc comments to its public accessors [[#109]].
- `aurora-evm-jsontests` now depends on `aurora-evm` with the `with-serde` feature enabled [[#108]].
- Simplified path handling and test skipping in the test runner [[#102]].
- Corrected doc comments to use angle-bracketed intra-doc URLs, and applied assorted clippy-driven cleanups [[#115]].

### Removed
- **Breaking**: Removed `MemoryStackSubstate::known_empty`; the emptiness logic now lives entirely in `MemoryStackState::is_empty` [[#110]].
- Removed the test suite EIP-7623 helper module `types::eip_7623` in favour of the gasometer API [[#105]].

### Fixed
- **Account emptiness check** (EIP-161 state clearing): for an account already cached in the substate, `MemoryStackState::is_empty` now reads `balance` and `nonce` from that cache and consults the backend only for the account code [[#110]].
  Previously, a cached account with zero balance and nonce but without cached code made the whole check fall through to the backend, so balance and nonce changes performed during execution were discarded and account emptiness could be reported incorrectly. On that fall-through path `Backend::basic` was also queried twice; it is now queried once.
- Transaction validation in the test suite now rejects a type-4 (`TxType::EOAAccountCode`, EIP-7702) transaction used for contract creation, and a type-1 (access list) transaction before Berlin [[#105]].
- Accepted the `execution-spec-tests` v5.4.0 exception names `TransactionException.TYPE_1_TX_PRE_FORK`, `TransactionException.TYPE_2_TX_PRE_FORK`, `TransactionException.TYPE_4_TX_PRE_FORK`, `TransactionException.INTRINSIC_GAS_BELOW_FLOOR_GAS_COST` and the composite `TransactionException.INTRINSIC_GAS_TOO_LOW|TransactionException.INTRINSIC_GAS_BELOW_FLOOR_GAS_COST` [[#105]].

## [2.2.1] - 2026-01-23
### Added
- Utilities for consolidated gas calculation and verification: `intrinsic_gas_and_gas_floor` and `calculate_intrinsic_gas_and_gas_floor` [[#100]].

### Changed
- **Gasometer Refactoring**: Major refactoring of the `gasometer` module to improve transaction processing consistency [[#100]].
- Improved transaction verification: Implemented enforced checks for gas limits and the "gas floor" threshold according to EIP-7623.
- Optimized gas calculation logic, reducing code redundancy between contract call and creation paths.

### Fixed
- Fixed `floor gas` calculation for EIP-7623: Replaced the configurable value with the fixed constant `21000`, as required by the protocol specification [[#100]].

## [2.2.0] - 2026-01-07
### Added
- Added support for **Prague** and **Osaka** hard forks in the test suite [[#95]].
- Added support for new EIPs in tests:
  - **EIP-4844**: Blob pricing.
  - **EIP-7623**: Calldata cost.
  - **EIP-7702**: Authorization.
- Implemented a precompile for KZG blob verification in the test environment.
- Added state dump functionality (`dump-state`) for debugging purposes.

### Changed
- **Global Test Refactoring**: Completely restructured `aurora-evm-tests` (formerly `jsontests`) [[#95]].
- Renamed the package to `aurora-evm-jsontests`.
- Removed obsolete crates `ethjson` and `ethcore-builtin`.
- Reworked `test-runner`: Implemented config-based setup, test filtering, and improved reporting.
- Updated Rust toolchain to version 1.86.0 for tests.

### Removed
- Removed code associated with the `GPL-3.0` license.
- Removed legacy specification parsing code and old EVM test helpers.

## [2.1.3] - 2025-07-12
### Changed
- **Toolchain Downgrade**: Downgraded Rust version from 1.87.0 to 1.81.0 to ensure compatibility [[#96]].
- Removed `const` qualifiers from several methods (`state_mut`, `gasometer_mut`, `stack_mut`, `memory_mut`) to support older Rust versions.
- Replaced the unstable `is_none_or` method with standard `Option::map_or` in storage and buffer verification logic.

## [2.1.2] - 2025-06-11
### Fixed
- **Gas Cost Fixes**: Fixed and refactored gas calculation for `EXT-*` and `BALANCE` opcodes in scenarios without delegated gas computation [[#94]].
- Resolved potential inconsistency in "cold" and "hot" address access logic that arose after extracting the gas module.

### Changed
- Added clippy allowances for `const fn` to support compatibility with `Rust v1.86`.

## [2.1.1] - 2025-06-06
### Changed
- Updated Rust toolchain to version **1.87** [[#93]].
- Updated Rust toolchain to version **1.86** [[#89]].

### Added
- Updated `execution-spec-tests` suite:
  - Added version **v4.5.0** (Hradčany) [[#92]].
  - Added version **v4.4.0** (Stromovka) [[#90]].
  - Added version **v4.3.0** (Vltava) [[#88]].

## [2.1.0] - 2025-04-21
### Performance
- **Optimizations**:
  - Optimized `CALLDATALOAD` opcode execution [[#87]].
  - Implemented memory operation optimizations (replaced loops with `copy_from_slice`).
  - **Result**: NEAR gas consumption reduced by approximately **3%**.

### Changed
- Code Refactoring: Added `ZERO` and `ONE` constants for the `U256` type to simplify the codebase [[#87]].
- Updated `ethereum/tests` suite to version **v17.0** [[#86]].
- Improved error messages in tests (added filenames to assertions).
- Split CI into separate workflows for the linter and eth-tests.

## [2.0.0] - 2025-03-26
### Added
- **Prague Hard Fork Support**: Full implementation of the Prague hard fork [[#67]].
  - **EIP-7702**: Implemented "Set Code Account" (EOA code delegation).
  - **EIP-7623**: Increased calldata cost to reduce block size.
  - **EIP-2537**: Added precompiles for BLS12-381 curve operations.
  - **EIP-4399**: Supplant DIFFICULTY opcode with PREVRANDAO.
  - **EIP-7069**: Revamped CALL instructions.
- Added comprehensive tests for all new EIPs [[#85]].

### Changed
- Consolidated EVM crate structure and standardized error handling [[#81]].
- Updated internal dependencies and module visibility for the major release [[#74]].

## [1.0.0] - 2025-03-21

**First Major Release** by @mrLSD

This release marks the final transformation of the project from a SputnikVM fork into the standalone **Aurora EVM** product.

### Added
- **Cancun Hard Fork**: Full support for Cancun hard fork functionality.
- **New Architecture**: Consolidated the project into a single `aurora-evm` crate, eliminating the fragmentation of the original SputnikVM.
- **Test Coverage**: Achieved **100% test coverage** using `ethereum/tests` and `ethereum/execution-spec-tests` suites.

### Performance
- Implemented significant performance optimizations.
- **Result**: NEAR gas consumption reduced by **at least 2x** compared to the original SputnikVM (based on Aurora Engine benchmarks).

### Changed
- Complete codebase refactoring to improve readability and maintainability.
- Redesigned module structure.

[//]: # (Link Definitions)

[3.2.0]: https://github.com/aurora-is-near/aurora-evm/compare/v3.1.0...v3.2.0
[3.1.0]: https://github.com/aurora-is-near/aurora-evm/compare/v3.0.0...v3.1.0
[3.0.0]: https://github.com/aurora-is-near/aurora-evm/compare/v2.2.1...v3.0.0
[2.2.1]: https://github.com/aurora-is-near/aurora-evm/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/aurora-is-near/aurora-evm/compare/v2.1.3...v2.2.0
[2.1.3]: https://github.com/aurora-is-near/aurora-evm/compare/v2.1.2...v2.1.3
[2.1.2]: https://github.com/aurora-is-near/aurora-evm/compare/v2.1.1...v2.1.2
[2.1.1]: https://github.com/aurora-is-near/aurora-evm/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/aurora-is-near/aurora-evm/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/aurora-is-near/aurora-evm/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/aurora-is-near/aurora-evm/releases/tag/v1.0.0

[#137]: https://github.com/aurora-is-near/aurora-evm/pull/137
[#136]: https://github.com/aurora-is-near/aurora-evm/pull/136
[#128]: https://github.com/aurora-is-near/aurora-evm/pull/128
[#127]: https://github.com/aurora-is-near/aurora-evm/pull/127
[#115]: https://github.com/aurora-is-near/aurora-evm/pull/115
[#111]: https://github.com/aurora-is-near/aurora-evm/pull/111
[#110]: https://github.com/aurora-is-near/aurora-evm/pull/110
[#109]: https://github.com/aurora-is-near/aurora-evm/pull/109
[#108]: https://github.com/aurora-is-near/aurora-evm/pull/108
[#107]: https://github.com/aurora-is-near/aurora-evm/pull/107
[#106]: https://github.com/aurora-is-near/aurora-evm/pull/106
[#105]: https://github.com/aurora-is-near/aurora-evm/pull/105
[#104]: https://github.com/aurora-is-near/aurora-evm/pull/104
[#102]: https://github.com/aurora-is-near/aurora-evm/pull/102
[#100]: https://github.com/aurora-is-near/aurora-evm/pull/100
[#99]: https://github.com/aurora-is-near/aurora-evm/pull/99
[#96]: https://github.com/aurora-is-near/aurora-evm/pull/96
[#95]: https://github.com/aurora-is-near/aurora-evm/pull/95
[#94]: https://github.com/aurora-is-near/aurora-evm/pull/94
[#93]: https://github.com/aurora-is-near/aurora-evm/pull/93
[#92]: https://github.com/aurora-is-near/aurora-evm/pull/92
[#90]: https://github.com/aurora-is-near/aurora-evm/pull/90
[#89]: https://github.com/aurora-is-near/aurora-evm/pull/89
[#88]: https://github.com/aurora-is-near/aurora-evm/pull/88
[#87]: https://github.com/aurora-is-near/aurora-evm/pull/87
[#86]: https://github.com/aurora-is-near/aurora-evm/pull/86
[#85]: https://github.com/aurora-is-near/aurora-evm/pull/85
[#81]: https://github.com/aurora-is-near/aurora-evm/pull/81
[#74]: https://github.com/aurora-is-near/aurora-evm/pull/74
[#67]: https://github.com/aurora-is-near/aurora-evm/pull/67
