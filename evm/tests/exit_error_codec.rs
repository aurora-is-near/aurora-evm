#![cfg(feature = "with-codec")]

use aurora_evm::{ExitError, Opcode};
use scale_codec::{DecodeAll, Encode};
use scale_info::{TypeDef, TypeInfo};

#[test]
fn exit_errors_keep_their_distinct_wire_tags_and_payloads() {
    let cases: &[(ExitError, &[u8])] = &[
        (ExitError::StackUnderflow, &[0]),
        (ExitError::StackOverflow, &[1]),
        (ExitError::InvalidJump, &[2]),
        (ExitError::InvalidRange, &[3]),
        (ExitError::DesignatedInvalid, &[4]),
        (ExitError::CallTooDeep, &[5]),
        (ExitError::CreateCollision, &[6]),
        (ExitError::CreateContractLimit, &[7]),
        (ExitError::OutOfOffset, &[8]),
        (ExitError::OutOfGas, &[9]),
        (ExitError::OutOfFund, &[10]),
        (ExitError::PCUnderflow, &[11]),
        (ExitError::CreateEmpty, &[12]),
        (ExitError::Other("E".into()), &[13, 4, b'E']),
        (ExitError::MaxNonce, &[14]),
        (ExitError::InvalidCode(Opcode::INVALID), &[15, 0xfe]),
        (ExitError::CreateContractStartingWithEF, &[16]),
    ];
    let TypeDef::Variant(errors) = ExitError::type_info().type_def else {
        panic!("ExitError must be a SCALE enum");
    };
    let declared: Vec<_> = errors
        .variants
        .iter()
        .map(|variant| variant.index)
        .collect();
    let pinned: Vec<_> = cases.iter().map(|(_, bytes)| bytes[0]).collect();

    // The declaration follows wire-tag order; every variant must have a fixture.
    assert_eq!(declared, pinned);

    for (error, bytes) in cases {
        assert_eq!(error.encode(), *bytes);
        assert_eq!(ExitError::decode_all(&mut &bytes[..]).as_ref(), Ok(error));
    }

    // A lone tag 15 is a truncated InvalidCode. The removed UsizeOverflow leaves no tag
    // behind: 16 is the last one.
    assert!(ExitError::decode_all(&mut &[15][..]).is_err());
    assert!(ExitError::decode_all(&mut &[17][..]).is_err());
}
