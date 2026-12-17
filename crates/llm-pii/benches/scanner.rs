//! Scanner benches over the inputs shared with the regex guardrail benches in `agentgateway`.
//!
//! ```sh
//! cargo bench -p agent-llm-pii --bench scanner
//! ```

use agent_llm_pii::{Event, Plan};
use divan::Bencher;
use divan::counter::BytesCount;

#[path = "shared/inputs.rs"]
mod inputs;
#[path = "shared/rule_sets.rs"]
mod rule_sets;
#[path = "shared/search_inputs.rs"]
mod search_inputs;

use inputs::{KINDS, SIZES};
use rule_sets::{finds, rules};

fn main() {
	divan::main();
}

/// Whole bodies, scanned in one push.
mod whole {
	use divan::Bencher;

	use super::bench_whole;

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn ssn_sin<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_whole(b, "ssn_sin", kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn cards<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_whole(b, "cards", kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn phone<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_whole(b, "phone", kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn numeric<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_whole(b, "numeric", kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn email<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_whole(b, "email", kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn url<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_whole(b, "url", kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn all<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_whole(b, "all", kind, SIZE);
	}
}

/// A 64 KiB body arriving in chunks of `CHUNK` bytes, as streamed responses do.
mod streamed {
	use divan::Bencher;

	use super::bench_streamed;

	#[divan::bench(args = super::KINDS, consts = [16, 256, 4096])]
	fn ssn_sin<const CHUNK: usize>(b: Bencher, kind: &str) {
		bench_streamed(b, "ssn_sin", kind, CHUNK);
	}

	#[divan::bench(args = super::KINDS, consts = [16, 256, 4096])]
	fn phone<const CHUNK: usize>(b: Bencher, kind: &str) {
		bench_streamed(b, "phone", kind, CHUNK);
	}

	#[divan::bench(args = super::KINDS, consts = [16, 256, 4096])]
	fn numeric<const CHUNK: usize>(b: Bencher, kind: &str) {
		bench_streamed(b, "numeric", kind, CHUNK);
	}

	#[divan::bench(args = super::KINDS, consts = [16, 256, 4096])]
	fn email<const CHUNK: usize>(b: Bencher, kind: &str) {
		bench_streamed(b, "email", kind, CHUNK);
	}

	#[divan::bench(args = super::KINDS, consts = [16, 256, 4096])]
	fn url<const CHUNK: usize>(b: Bencher, kind: &str) {
		bench_streamed(b, "url", kind, CHUNK);
	}

	#[divan::bench(args = super::KINDS, consts = [16, 256, 4096])]
	fn all<const CHUNK: usize>(b: Bencher, kind: &str) {
		bench_streamed(b, "all", kind, CHUNK);
	}
}

/// Email and URL inputs the regex guardrail benches do not share, whole and streamed.
mod search {
	use divan::Bencher;

	use super::search_inputs::KINDS;
	use super::{SIZES, bench_streamed, bench_whole};

	#[divan::bench(args = KINDS, consts = SIZES)]
	fn email<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_whole(b, "email", kind, SIZE);
	}

	#[divan::bench(args = KINDS, consts = SIZES)]
	fn url<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_whole(b, "url", kind, SIZE);
	}

	#[divan::bench(args = KINDS, consts = [16, 256, 4096])]
	fn streamed_email<const CHUNK: usize>(b: Bencher, kind: &str) {
		bench_streamed(b, "email", kind, CHUNK);
	}

	#[divan::bench(args = KINDS, consts = [16, 256, 4096])]
	fn streamed_url<const CHUNK: usize>(b: Bencher, kind: &str) {
		bench_streamed(b, "url", kind, CHUNK);
	}
}

#[divan::bench(args = rule_sets::RULE_SETS)]
fn compile_plan(b: Bencher, rule_set: &str) {
	b.bench(|| Plan::new(divan::black_box(rules(rule_set))));
}

fn bench_whole(b: Bencher, rule_set: &str, kind: &str, size: usize) {
	let plan = Plan::new(rules(rule_set));
	let text = input(kind, size);
	let mut matches = 0;
	plan.scan(&text, |event| {
		matches += usize::from(is_match(&event));
	});
	assert_eq!(matches > 0, finds(rule_set, kind), "{rule_set} on {kind}");
	b.counter(BytesCount::of_str(&text)).bench(|| {
		let mut matches = 0;
		plan.scan(divan::black_box(&text), |event| {
			matches += usize::from(is_match(&event));
		});
		matches
	});
}

fn bench_streamed(b: Bencher, rule_set: &str, kind: &str, chunk: usize) {
	let plan = Plan::new(rules(rule_set));
	let text = input(kind, 65536);
	// inputs are mostly ASCII, and are cut on character boundaries
	let chunks = chunks(&text, chunk);
	b.counter(BytesCount::of_str(&text)).bench(|| {
		let mut matches = 0;
		let mut scanner = plan.scanner();
		for chunk in &chunks {
			scanner.push(divan::black_box(chunk), |event| {
				matches += usize::from(is_match(&event));
			});
		}
		scanner.finish(|event| matches += usize::from(is_match(&event)));
		matches
	});
}

/// The input `kind` names, from either list.
fn input(kind: &str, size: usize) -> String {
	if search_inputs::KINDS.contains(&kind) {
		search_inputs::input(kind, size)
	} else {
		inputs::input(kind, size)
	}
}

const fn is_match(event: &Event<'_>) -> bool {
	matches!(event, Event::Match { .. })
}

fn chunks(text: &str, size: usize) -> Vec<&str> {
	let mut chunks = Vec::new();
	let mut start = 0;
	while start < text.len() {
		let mut end = (start + size).min(text.len());
		while !text.is_char_boundary(end) {
			end += 1;
		}
		chunks.push(&text[start..end]);
		start = end;
	}
	chunks
}
