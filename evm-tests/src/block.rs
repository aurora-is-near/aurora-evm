use crate::types::blockchain::read_fixtures;
use clap::{ArgMatches, Command, arg, value_parser};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};

mod validation;

pub fn command() -> Command {
    Command::new("block")
        .about("Run EEST blockchain fixtures using stateless validation")
        .after_help(
            "Directories are searched recursively. Hidden entries and directory symlinks found \
             inside them are skipped; file symlinks are followed. Each canonical path is parsed \
             once. Only single-block Cancun, Prague and Osaka fixtures without expectException \
             are executed. A run with no eligible fixtures fails.",
        )
        .arg(arg!(<PATH> ... "JSON file or directory").value_parser(value_parser!(PathBuf)))
        .arg(arg!(-n --"test-name" <TEST_NAME> "Match a substring of the fixture name"))
        .arg(arg!(--network <NETWORK> "Match the exact network, including fork transitions"))
        .arg(arg!(-v --verbose "List matching fixtures and their networks"))
}

#[derive(Default)]
struct Summary {
    parsed: usize,
    matched: usize,
    supported: usize,
    blocks: usize,
    expected_rejections: usize,
    passed: usize,
    failed: usize,
}

pub fn run(matches: &ArgMatches) -> Result<(), String> {
    let files = discover(matches)?;
    let test_name = matches.get_one::<String>("test-name");
    let network = matches.get_one::<String>("network");
    let verbose = matches.get_flag("verbose");
    let mut summary = Summary::default();
    // Every network seen in the input, to explain a `--network` value that matches nothing.
    let mut networks = BTreeSet::new();

    for path in &files {
        let file = fs::File::open(path).map_err(|err| format!("{}: {err}", path.display()))?;
        read_fixtures(BufReader::new(file), |name, fixture| {
            summary.parsed += 1;
            let actual = &fixture.config.network;

            if !networks.contains(actual.as_str()) {
                networks.insert(actual.as_str().to_owned());
            }

            if test_name.is_some_and(|filter| !name.contains(filter))
                || network.is_some_and(|filter| actual.as_str() != filter)
            {
                return;
            }

            // CI compares these lines with the EEST index; keep the format stable.
            if verbose {
                println!("{}::{name} [{}]", path.display(), actual.as_str());
            }

            summary.matched += 1;
            summary.supported += usize::from(actual.is_supported());
            summary.blocks += fixture.blocks.len();
            summary.expected_rejections += fixture
                .blocks
                .iter()
                .filter(|block| block.expect_exception.is_some())
                .count();

            if let Some(result) = validation::validate(&fixture) {
                match result {
                    Ok(()) => summary.passed += 1,
                    Err(error) => {
                        summary.failed += 1;
                        eprintln!("{}::{name} [{}]: {error}", path.display(), actual.as_str());
                    }
                }
            }
        })
        .map_err(|err| format!("{}: {err}", path.display()))?;
    }

    println!("JSON files: {}", files.len());
    println!("Fixtures parsed: {}", summary.parsed);
    println!(
        "Fixtures matched: {} ({} on supported networks, {} on unsupported networks)",
        summary.matched,
        summary.supported,
        summary.matched - summary.supported
    );
    println!(
        "Blocks in matched fixtures: {} (expected rejections: {})",
        summary.blocks, summary.expected_rejections
    );
    println!(
        "Stateless validation: {} passed, {} failed, {} skipped",
        summary.passed,
        summary.failed,
        summary.matched - summary.passed - summary.failed
    );

    if summary.matched == 0 {
        return Err(no_match_error(network, &networks));
    }
    if summary.failed != 0 {
        return Err(format!(
            "{} block fixtures failed validation",
            summary.failed
        ));
    }
    if summary.passed == 0 {
        return Err("No matching fixtures eligible for stateless validation".into());
    }

    Ok(())
}

/// An empty selection is an error, so that a misspelled filter cannot pass as a clean run.
fn no_match_error(network: Option<&String>, seen: &BTreeSet<String>) -> String {
    match network {
        Some(network) if !seen.contains(network) => format!(
            "No fixtures matched: network `{network}` does not occur in the parsed fixtures \
             (found: {})",
            seen.iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        _ => "No fixtures matched the supplied paths and filters".into(),
    }
}

fn discover(matches: &ArgMatches) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();

    for path in matches.get_many::<PathBuf>("PATH").into_iter().flatten() {
        let metadata = fs::metadata(path).map_err(|err| format!("{}: {err}", path.display()))?;

        if metadata.is_dir() {
            collect_files(path, &mut files)?;
        } else if metadata.is_file() && is_json(path) {
            files.push(path.clone());
        } else {
            return Err(format!(
                "Expected a JSON file or directory: {}",
                path.display()
            ));
        }
    }

    if files.is_empty() {
        return Err("No JSON files found in the supplied paths".into());
    }

    files.sort_unstable();

    // Keep the first path in sorted order for each canonical path. This merges symlink
    // aliases but leaves distinct hard links separate. Output uses the original spelling.
    let mut resolved = HashSet::with_capacity(files.len());
    let mut unique = Vec::with_capacity(files.len());
    for path in files {
        let real = fs::canonicalize(&path).map_err(|err| format!("{}: {err}", path.display()))?;
        if resolved.insert(real) {
            unique.push(path);
        }
    }

    Ok(unique)
}

fn is_json(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "json")
}

fn collect_files(dir: &Path, files: &mut Vec<PathBuf>) -> Result<(), String> {
    let read_error = |err: io::Error| format!("{}: {err}", dir.display());

    for entry in fs::read_dir(dir).map_err(read_error)? {
        let entry = entry.map_err(read_error)?;

        if entry.file_name().as_encoded_bytes().starts_with(b".") {
            continue;
        }

        // Follow file symlinks but not directory symlinks: only the latter can form a cycle.
        let path = entry.path();
        let error = |err: io::Error| format!("{}: {err}", path.display());
        let kind = entry.file_type().map_err(error)?;

        if kind.is_dir() {
            collect_files(&path, files)?;
        } else if is_json(&path)
            && (kind.is_file()
                || kind.is_symlink() && fs::metadata(&path).map_err(error)?.is_file())
        {
            files.push(path);
        }
    }

    Ok(())
}
