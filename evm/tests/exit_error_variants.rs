//! Hosts match `ExitError` exhaustively, so its set of variants is part of the public API.

use aurora_evm::{ExitError, Opcode};

/// The SCALE tag of each variant, checked here without the `with-codec` feature.
///
/// The match has no wildcard arm on purpose: restoring `UsizeOverflow` or adding
/// a variant does not compile until it is listed here.
const fn wire_tag(error: &ExitError) -> u8 {
    match error {
        ExitError::StackUnderflow => 0,
        ExitError::StackOverflow => 1,
        ExitError::InvalidJump => 2,
        ExitError::InvalidRange => 3,
        ExitError::DesignatedInvalid => 4,
        ExitError::CallTooDeep => 5,
        ExitError::CreateCollision => 6,
        ExitError::CreateContractLimit => 7,
        ExitError::OutOfOffset => 8,
        ExitError::OutOfGas => 9,
        ExitError::OutOfFund => 10,
        ExitError::PCUnderflow => 11,
        ExitError::CreateEmpty => 12,
        ExitError::Other(_) => 13,
        ExitError::MaxNonce => 14,
        ExitError::InvalidCode(_) => 15,
        ExitError::CreateContractStartingWithEF => 16,
    }
}

#[test]
fn exit_error_ends_at_tag_16_without_usize_overflow() {
    let errors = [
        ExitError::StackUnderflow,
        ExitError::StackOverflow,
        ExitError::InvalidJump,
        ExitError::InvalidRange,
        ExitError::DesignatedInvalid,
        ExitError::CallTooDeep,
        ExitError::CreateCollision,
        ExitError::CreateContractLimit,
        ExitError::OutOfOffset,
        ExitError::OutOfGas,
        ExitError::OutOfFund,
        ExitError::PCUnderflow,
        ExitError::CreateEmpty,
        ExitError::Other("E".into()),
        ExitError::MaxNonce,
        ExitError::InvalidCode(Opcode::INVALID),
        ExitError::CreateContractStartingWithEF,
    ];
    let tags: Vec<u8> = errors.iter().map(wire_tag).collect();

    // Every variant is listed once, in declaration order, and 16 is the last tag.
    assert_eq!(tags, (0..=16).collect::<Vec<u8>>());
}
