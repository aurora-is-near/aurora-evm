use aurora_evm_block_execution::block::{Block, BlockBody, Header};
use aurora_evm_block_execution::constants::EMPTY_ROOT_HASH;
use primitive_types::H256;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn block() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aurora-evm-jsontests"));
    command.arg("block");
    command
}

// The RLP is deliberately not a decodable block. Parsing the JSON must preserve it as bytes.
fn fixture(network: &str) -> Value {
    let hash = format!("0x{}", "00".repeat(32));
    json!({
        "_info": {"fixture-format": "blockchain_test"},
        "network": network,
        "config": {"chainid": "0x01", "network": network},
        "pre": {},
        "genesisBlockHeader": {
            "parentHash": hash, "uncleHash": hash, "stateRoot": hash,
            "transactionsTrie": hash, "receiptTrie": hash, "mixHash": hash, "hash": hash,
            "coinbase": format!("0x{}", "00".repeat(20)),
            "bloom": format!("0x{}", "00".repeat(256)),
            "difficulty": "0x00", "number": "0x00", "timestamp": "0x00",
            "gasLimit": "0xffff", "gasUsed": "0x00", "extraData": "0x",
            "nonce": "0x0000000000000000"
        },
        "genesisRLP": "0xc0",
        "blocks": [{"rlp": "0xff"}],
        "postState": {},
        "lastblockhash": hash
    })
}

/// An empty Cancun block consumes no gas. Recompute the hash even for a wrong gas
/// commitment so that only execution can detect the mismatch.
fn cancun_fixture(gas_used: u64) -> Value {
    let header = Header {
        gas_limit: 30_000_000,
        base_fee_per_gas: Some(1),
        withdrawals_root: Some(EMPTY_ROOT_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(H256::zero()),
        ..Header::default()
    };
    let genesis = Block::new(header, BlockBody::new(Vec::new(), Some(Vec::new())));
    let mut child = genesis.clone();
    child.header.parent_hash = genesis.header.hash_slow();
    child.header.number = 1;
    child.header.timestamp = 12;
    child.header.gas_used = gas_used;

    let mut case = fixture("Cancun");
    case["genesisBlockHeader"]["hash"] = json!(child.header.parent_hash);
    case["genesisBlockHeader"]["stateRoot"] = json!(genesis.state_root);
    case["genesisRLP"] = json!(format!("0x{}", hex::encode(rlp::encode(&genesis))));
    case["blocks"][0]["rlp"] = json!(format!("0x{}", hex::encode(rlp::encode(&child))));
    case["lastblockhash"] = json!(child.header.hash_slow());
    case
}

fn parse_file(name: &str, contents: &str, args: &[&str]) -> Output {
    let path =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.json", std::process::id()));
    fs::write(&path, contents).unwrap();
    let output = block().arg(&path).args(args).output().unwrap();
    fs::remove_file(path).unwrap();
    output
}

/// A fresh directory for one test, replacing anything an interrupted run left behind.
#[cfg(unix)]
fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn validation_checks_execution_and_fixture_commitments_after_filtering() {
    let mut by_hash = cancun_fixture(0);
    by_hash.as_object_mut().unwrap().remove("postState");
    by_hash["postStateHash"] = json!(EMPTY_ROOT_HASH);
    let mut wrong_root = by_hash.clone();
    wrong_root["postStateHash"] = json!(format!("0x{}", "11".repeat(32)));
    let input = json!({
        "valid_full": cancun_fixture(0),
        "valid_hash": by_hash,
        "bad_gas": cancun_fixture(1),
        "bad_root": wrong_root
    })
    .to_string();
    let output = parse_file("validate", &input, &["-n", "valid_"]);
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(output.status.success());
    assert!(stdout.contains("Stateless validation: 2 passed, 0 failed, 0 skipped"));

    let output = parse_file("validate", &input, &[]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout.contains("Stateless validation: 2 passed, 2 failed, 0 skipped"));
    assert!(stderr.contains("::bad_gas [Cancun]: blocks[0]"), "{stderr}");
    assert!(stderr.contains("GasUsedMismatch"), "{stderr}");
    assert!(
        stderr.contains("::bad_root [Cancun]: post-state root"),
        "{stderr}"
    );
}

#[test]
fn validation_does_not_count_skipped_scenarios_as_successes() {
    let mut negative = fixture("Prague");
    negative["blocks"][0]["expectException"] = json!("BlockException.RLP_STRUCTURES_ENCODING");
    let mut chain = fixture("Osaka");
    chain["blocks"] = json!([{"rlp": "0xff"}, {"rlp": "0xff"}]);
    let input = json!({
        "negative": negative,
        "chain": chain,
        "transition": fixture("PragueToOsakaAtTime15k"),
        "unsupported": fixture("Frontier")
    });
    let output = parse_file("skipped", &input.to_string(), &[]);
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout.contains("Stateless validation: 0 passed, 0 failed, 4 skipped"));
}

#[test]
fn discovery_requires_a_path_and_filter_values() {
    for args in [&[][..], &[".", "--network"], &[".", "-n"]] {
        let output = block().args(args).output().unwrap();

        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stdout, b"");
    }
}

#[test]
fn discovery_parses_each_json_path_once_in_sorted_order() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("block-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let nested = Path::new("nested").join("deeper").join("b.json");
    fs::create_dir_all(dir.join("nested/deeper")).unwrap();
    fs::create_dir(dir.join("nested/.meta")).unwrap();
    fs::write(
        dir.join(&nested),
        json!({"same": fixture("Frontier")}).to_string(),
    )
    .unwrap();
    fs::write(
        dir.join("a.json"),
        json!({"same": cancun_fixture(0)}).to_string(),
    )
    .unwrap();
    fs::write(dir.join("nested/notes.txt"), "").unwrap();
    fs::write(dir.join("nested/.meta/index.json"), "").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink("..", dir.join("nested/parent")).unwrap();

    let output = block()
        .current_dir(&dir)
        .args(["nested", "a.json"])
        .arg(&nested)
        .arg("-v")
        .output()
        .unwrap();
    fs::remove_dir_all(&dir).unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();

    let mut lines = stdout.lines();

    assert!(output.status.success(), "{stderr}");
    assert_eq!(lines.next(), Some("a.json::same [Cancun]"));
    assert_eq!(
        lines.next().unwrap(),
        format!("{}::same [Frontier]", nested.display())
    );
    assert_eq!(lines.next(), Some("JSON files: 2"));
    assert!(stdout.contains("Fixtures parsed: 2"));
    assert!(
        stdout.contains("Fixtures matched: 2 (1 on supported networks, 1 on unsupported networks)")
    );
    assert!(stdout.contains("Stateless validation: 1 passed, 0 failed, 1 skipped"));
}

#[test]
fn filters_match_the_name_substring_and_exact_network_together() {
    let mut transition = fixture("ParisToShanghaiAtTime15k");
    transition["blocks"] = json!([
        {"rlp": "0x01"},
        {"rlp": "0xff", "expectException": "BlockException.RLP_STRUCTURES_ENCODING"},
        {
            "rlp": "0x02",
            "expectException": "BlockException.INVALID_GASLIMIT|TransactionException.NONCE_MISMATCH_TOO_HIGH"
        }
    ]);
    let input = json!({
        "first_blob_case": transition,
        "second_blob_case": cancun_fixture(0),
        "different_case": fixture("ParisToShanghaiAtTime15k")
    })
    .to_string();
    let output = parse_file(
        "filters",
        &input,
        &["-n", "blob", "--network", "ParisToShanghaiAtTime15k", "-v"],
    );
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout.contains("Stateless validation: 0 passed, 0 failed, 1 skipped"));
    assert!(stdout.contains("::first_blob_case [ParisToShanghaiAtTime15k]"));
    assert!(!stdout.contains("second_blob_case"));
    assert!(!stdout.contains("different_case"));
    assert!(stdout.contains("Fixtures parsed: 3"));
    assert!(stdout.contains("Fixtures matched: 1"));
    assert!(stdout.contains("Blocks in matched fixtures: 3 (expected rejections: 2)"));

    let output = parse_file("filters", &input, &["--network", "Cancun", "-v"]);
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(output.status.success());
    assert!(stdout.contains("::second_blob_case [Cancun]"));
    assert!(stdout.contains("Fixtures matched: 1"));
}

#[test]
fn an_empty_selection_fails_and_names_the_networks_found() {
    let input = json!({
        "cancun_case": fixture("Cancun"),
        "prague_case": fixture("Prague")
    })
    .to_string();

    // A misspelled network reports the networks that do occur.
    let output = parse_file("empty-network", &input, &["--network", "Pragu"]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout.contains("Fixtures parsed: 2"), "{stdout}");
    assert!(stdout.contains("Fixtures matched: 0"), "{stdout}");
    assert!(
        stderr.contains("network `Pragu` does not occur in the parsed fixtures"),
        "{stderr}"
    );
    assert!(stderr.contains("found: Cancun, Prague"), "{stderr}");

    // A known network can still select nothing in combination with a name filter.
    let output = parse_file(
        "empty-name",
        &input,
        &["--network", "Prague", "--test-name", "absent"],
    );
    let stderr = String::from_utf8(output.stderr).unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains("No fixtures matched the supplied paths and filters"),
        "{stderr}"
    );

    // So does a file without fixtures.
    let output = parse_file("empty-file", "{}", &[]);

    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("Fixtures parsed: 0")
    );
}

#[cfg(unix)]
#[test]
fn paths_resolving_to_the_same_file_are_parsed_once_and_file_symlinks_are_followed() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("aliases");
    let outside = temp_dir("aliases-outside");
    fs::create_dir(dir.join("links")).unwrap();
    fs::write(
        dir.join("a.json"),
        json!({"local": cancun_fixture(0)}).to_string(),
    )
    .unwrap();
    fs::write(
        outside.join("b.json"),
        json!({"linked": cancun_fixture(0)}).to_string(),
    )
    .unwrap();
    symlink("../a.json", dir.join("links/to-a.json")).unwrap();
    symlink(outside.join("b.json"), dir.join("links/to-b.json")).unwrap();

    let output = block()
        .current_dir(&dir)
        .args([".", "./a.json", "a.json", "-v"])
        .output()
        .unwrap();
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&outside).unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();

    let mut lines = stdout.lines();

    assert!(output.status.success(), "{stderr}");
    assert_eq!(lines.next(), Some("./a.json::local [Cancun]"));
    assert_eq!(lines.next(), Some("./links/to-b.json::linked [Cancun]"));
    assert_eq!(lines.next(), Some("JSON files: 2"));
}

#[cfg(unix)]
#[test]
fn a_dangling_json_symlink_is_an_error() {
    let dir = temp_dir("dangling");
    fs::write(
        dir.join("a.json"),
        json!({"case": fixture("Osaka")}).to_string(),
    )
    .unwrap();
    std::os::unix::fs::symlink("missing.json", dir.join("broken.json")).unwrap();

    // A dangling link with another extension is not a fixture candidate.
    std::os::unix::fs::symlink("missing.txt", dir.join("notes.txt")).unwrap();

    let output = block().arg(&dir).output().unwrap();
    fs::remove_dir_all(&dir).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stderr.contains("broken.json"), "{stderr}");
    assert!(!stderr.contains("notes.txt"), "{stderr}");
}

#[test]
fn post_state_or_its_hash_is_required_exactly_once() {
    let hash = EMPTY_ROOT_HASH;
    let mut by_hash = cancun_fixture(0);
    by_hash.as_object_mut().unwrap().remove("postState");
    by_hash["postStateHash"] = json!(hash);
    let output = parse_file("post-hash", &json!({"case": by_hash}).to_string(), &[]);

    assert!(output.status.success());

    let mut both = fixture("Prague");
    both["postStateHash"] = json!(hash);
    let mut neither = fixture("Prague");
    neither.as_object_mut().unwrap().remove("postState");

    for (name, case) in [("post-both", both), ("post-neither", neither)] {
        let output = parse_file(name, &json!({"case": case}).to_string(), &[]);
        let stderr = String::from_utf8(output.stderr).unwrap();

        assert_eq!(output.status.code(), Some(1), "{name}");
        assert!(
            stderr.contains("case: exactly one of postState and postStateHash is required"),
            "{stderr}"
        );
    }
}

#[test]
fn amsterdam_fields_are_accepted_and_unknown_fields_rejected() {
    let mut case = fixture("Amsterdam");
    case["genesisBlockHeader"]["blockAccessListHash"] = json!(format!("0x{}", "22".repeat(32)));
    case["genesisBlockHeader"]["slotNumber"] = json!("0x00");
    case["blocks"] = json!([{"rlp": "0x01", "blockAccessList": []}]);
    let output = parse_file("amsterdam", &json!({"case": case.clone()}).to_string(), &[]);
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout.contains("0 on supported networks, 1 on unsupported networks"));
    assert!(stdout.contains("Stateless validation: 0 passed, 0 failed, 1 skipped"));

    case["genesisBlockHeader"]["futureField"] = json!("0x00");
    let output = parse_file("future", &json!({"case": case}).to_string(), &[]);
    let stderr = String::from_utf8(output.stderr).unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stderr.contains("unknown field `futureField`"), "{stderr}");
}

#[test]
fn invalid_block_reports_file_name_fixture_and_index_even_when_filtered_out() {
    let mut case = fixture("Cancun");
    case["blocks"] = json!([{"rlp": "0x01"}, {"rlp": "0xgg"}]);
    let input = json!({"bad_case": case}).to_string();
    let output = parse_file("bad-block", &input, &["--network", "Osaka"]);
    let stderr = String::from_utf8(output.stderr).unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stderr.contains("bad-block-"), "{stderr}");
    assert!(stderr.contains("bad_case: blocks[1]"), "{stderr}");
    assert_eq!(output.stdout, b"");
}

#[test]
fn rejects_conflicting_networks_and_trailing_json() {
    let mut case = fixture("Prague");
    case["network"] = json!("Osaka");
    let output = parse_file("network", &json!({"conflict": case}).to_string(), &[]);
    let stderr = String::from_utf8(output.stderr).unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stderr.contains("conflict: network does not match config.network"));

    let input = format!("{} {{}}", json!({"case": fixture("Prague")}));
    let output = parse_file("trailing", &input, &[]);

    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("trailing characters")
    );
}

#[test]
fn discovery_rejects_missing_paths_non_json_files_and_empty_directories() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("empty-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("notes.txt"), "").unwrap();

    for (path, message) in [
        ("missing.json", "missing.json"),
        ("notes.txt", "Expected a JSON file or directory: notes.txt"),
        (".", "No JSON files found"),
    ] {
        let output = block().current_dir(&dir).arg(path).output().unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();

        assert_eq!(output.status.code(), Some(1));
        assert!(stderr.contains(message), "{stderr}");
        assert_eq!(output.stdout, b"");
    }

    fs::remove_dir_all(&dir).unwrap();
}
