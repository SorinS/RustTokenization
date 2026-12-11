use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::process::exit;
use std::time::Instant;

use rtokenization::{
    DataTokenProcessor, EncryptTokenProcessor, LongDataTokenProcessor, NumberTokenProcessor, PolicyLoader, Tokenizer,
    hex_decode, hex_encode,
};

const DEMO_KEY_HEX: &str = "0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210";

#[derive(Clone, Copy, PartialEq)]
enum Operation {
    Tokenize,
    Detokenize,
    Roundtrip,
}

enum Output {
    File(String),
    Console,
    Null,
}

fn usage() {
    println!(
        "Usage: rtokenization -p <policy.json> -i <input> [options]

Options:
  -p, --policy <file>      Policy JSON file (alias --policy-file; must contain key_value)
      --policy-name <name> Policy name (required if file contains multiple policies)
  -i, --input <file>       Input file (one value per line, ISO-8859-1)
  -o, --output <file>      Output file
  -m, --mode <op>          TOKENIZE, DETOKENIZE or ROUNDTRIP (alias --operation; default ROUNDTRIP)
  -c, --console            Write results to the console
  -n, --null               Discard output (benchmark mode, default)
  -b, --buffer <size>      Accepted for compatibility (e.g. 10M); ignored
      --demo               Run demo
  -h, --help               Show help

Raw mode (hex in/out, one value per line on stdin, for cross-language tests):
  rtokenization raw <DATA|NUMBER|LONGDATA|ENCRYPT> <TOKENIZE|DETOKENIZE> <hexkey>"
    );
}

fn fail(msg: &str) -> ! {
    eprintln!("Error: {msg}");
    exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("raw") {
        run_raw(&args[1..]);
        return;
    }

    let mut policy_file = None;
    let mut policy_name = None;
    let mut input_file = None;
    let mut output = Output::Null;
    let mut mode = "ROUNDTRIP".to_string();

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().cloned().unwrap_or_else(|| fail(&format!("{arg} needs a value")));
        match arg.as_str() {
            "-p" | "--policy" | "--policy-file" | "-policy" => policy_file = Some(value()),
            "--policy-name" | "-policy-name" => policy_name = Some(value()),
            "-i" | "--input" | "-input" => input_file = Some(value()),
            "-o" | "--output" | "-output" => output = Output::File(value()),
            "-m" | "--mode" | "--operation" | "-mode" => mode = value(),
            "-b" | "--buffer" | "-buffer" => {
                value();
            }
            "-c" | "--console" | "-console" => output = Output::Console,
            "-n" | "--null" | "-null" => output = Output::Null,
            "--demo" | "-demo" => return run_demo(),
            "-h" | "--help" | "-help" => return usage(),
            other if input_file.is_none() && !other.starts_with('-') => input_file = Some(other.to_string()),
            other => fail(&format!("unknown option '{other}'")),
        }
    }

    let Some(input_file) = input_file else { return run_demo() };
    let Some(policy_file) = policy_file else {
        fail("Policy file is required (-p <file>)\n       Policy must contain key_value field with the encryption key")
    };

    let operation = match mode.to_uppercase().as_str() {
        "TOKENIZE" => Operation::Tokenize,
        "DETOKENIZE" => Operation::Detokenize,
        "ROUNDTRIP" => Operation::Roundtrip,
        other => fail(&format!("Unknown operation '{other}'")),
    };

    let policies = PolicyLoader::load_file(&policy_file).unwrap_or_else(|e| fail(&e.to_string()));
    let policy = match &policy_name {
        Some(name) => policies
            .iter()
            .find(|p| &p.name == name)
            .unwrap_or_else(|| fail(&format!("Policy '{name}' not found in policy file"))),
        None if policies.len() == 1 => &policies[0],
        None => fail("--policy-name is required when policy file contains multiple policies"),
    };

    let allowed = match operation {
        Operation::Tokenize => policy.is_operation_allowed("tokenize"),
        Operation::Detokenize => policy.is_operation_allowed("detokenize"),
        Operation::Roundtrip => policy.is_operation_allowed("tokenize") && policy.is_operation_allowed("detokenize"),
    };
    if !allowed {
        fail(&format!("Operation '{}' is not allowed by policy '{}'", mode.to_uppercase(), policy.name));
    }
    if !policy.enabled {
        fail(&format!("Policy '{}' is not enabled", policy.name));
    }
    if !policy.is_active {
        fail(&format!("Policy '{}' is not active", policy.name));
    }
    let tokenizer = policy.create_tokenizer().unwrap_or_else(|e| fail(&e.to_string()));

    let content = fs::read(&input_file).unwrap_or_else(|e| fail(&format!("Input file '{input_file}': {e}")));
    let lines = split_lines(&content);

    println!("Policy:    {} (from {policy_file})", policy.name);
    println!("Type:      {}", policy.function());
    println!("Input:     {input_file} ({} lines)", lines.len());

    let mut out: Option<Box<dyn Write>> = match &output {
        Output::File(path) => Some(Box::new(BufWriter::new(
            fs::File::create(path).unwrap_or_else(|e| fail(&format!("{path}: {e}"))),
        ))),
        Output::Console => Some(Box::new(BufWriter::new(io::stdout()))),
        Output::Null => None,
    };

    let start = Instant::now();
    let mut errors = 0usize;
    for line in &lines {
        let result = match operation {
            Operation::Tokenize => tokenizer.tokenize(line),
            Operation::Detokenize => tokenizer.detokenize(line),
            Operation::Roundtrip => tokenizer.tokenize(line).and_then(|t| tokenizer.detokenize(&t)),
        };
        let result = result.unwrap_or_else(|e| {
            errors += 1;
            if errors <= 3 {
                eprintln!("Error on '{}': {e}", String::from_utf8_lossy(line));
            }
            Vec::new()
        });
        if operation == Operation::Roundtrip && result != *line {
            errors += 1;
        }
        if let Some(w) = out.as_mut() {
            w.write_all(&result).and_then(|_| w.write_all(b"\n")).unwrap_or_else(|e| fail(&e.to_string()));
        }
    }
    if let Some(mut w) = out {
        w.flush().unwrap_or_else(|e| fail(&e.to_string()));
    }

    let secs = start.elapsed().as_secs_f64();
    println!("=== Results ===");
    println!("Time:      {:.2} ms", secs * 1000.0);
    println!("Speed:     {:.0} lines/sec", lines.len() as f64 / secs);
    println!("Errors:    {errors}");
}

/// Split on '\n', dropping a trailing '\r' per line (like Java readLine / Go Scanner).
fn split_lines(content: &[u8]) -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = content
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l).to_vec())
        .collect();
    if content.ends_with(b"\n") || content.is_empty() {
        lines.pop();
    }
    lines
}

fn make_tokenizer(kind: &str, key: &[u8]) -> Box<dyn Tokenizer> {
    match kind.to_uppercase().as_str() {
        "DATA" => Box::new(DataTokenProcessor::new(key)),
        "NUMBER" => Box::new(NumberTokenProcessor::new(key)),
        "LONG" | "LONGDATA" => Box::new(LongDataTokenProcessor::new(key)),
        "ENC" | "ENCRYPT" => Box::new(EncryptTokenProcessor::new(key)),
        other => fail(&format!("unknown type '{other}'")),
    }
}

fn run_raw(args: &[String]) {
    if args.len() != 3 {
        usage();
        exit(2);
    }
    let key = hex_decode(&args[2]).unwrap_or_else(|| fail("key is not valid hex"));
    let tokenizer = make_tokenizer(&args[0], &key);
    let tokenize = matches!(args[1].to_uppercase().as_str(), "T" | "TOKENIZE");

    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap_or_else(|e| fail(&e.to_string()));
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    for line in input.lines() {
        let result = hex_decode(line)
            .ok_or(())
            .and_then(|data| if tokenize { tokenizer.tokenize(&data) } else { tokenizer.detokenize(&data) }.map_err(|_| ()));
        match result {
            Ok(v) => writeln!(out, "{}", hex_encode(&v)),
            Err(()) => writeln!(out, "ERR"),
        }
        .unwrap_or_else(|e| fail(&e.to_string()));
    }
}

fn run_demo() {
    let key = hex_decode(DEMO_KEY_HEX).unwrap();
    println!("=== RustTokenization demo (key {DEMO_KEY_HEX}) ===\n");
    for (kind, input) in [
        ("DATA", "George@acme.com"),
        ("NUMBER", "4111111111111111"),
        ("LONGDATA", "This is a very very long comment field...."),
        ("ENCRYPT", "This is a very very long comment field...."),
    ] {
        let t = make_tokenizer(kind, &key);
        let token = t.tokenize(input.as_bytes()).unwrap();
        let clear = t.detokenize(&token).unwrap();
        println!("{kind}:");
        println!("   Input:       {input}");
        println!("   Token:       {}", latin1_display(&token));
        println!("   Detokenized: {}", latin1_display(&clear));
        println!("   Match: {}\n", clear == input.as_bytes());
    }
}

/// Show Latin-1 bytes as Unicode text for the terminal.
fn latin1_display(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}
