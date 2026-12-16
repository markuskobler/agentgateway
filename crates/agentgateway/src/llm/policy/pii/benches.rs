//! Regex guardrail benches. Recognition and policy evaluation are measured separately.
//!
//! ```sh
//! AGENTGATEWAY_BENCH_NO_PPROF=1 cargo bench -p agentgateway --features internal_benches --bench bench_tests -- pii
//! ```

use divan::Bencher;
use divan::counter::BytesCount;

use crate::llm::policy::{
	Action, Builtin, GuardrailPhase, Policy, RegexResult, RegexRule, RegexRules,
};

/// Input sizes in bytes; an input repeats its unit until it reaches the size.
const SIZES: &[usize] = &[128, 4096, 65536];

const KINDS: &[&str] = &[
	"prose",
	"numeric_table",
	"dense_phones",
	"valid_identifiers",
	"invalid_identifiers",
	"mixed_unicode",
	"long_failed_candidates",
];

const RULE_SETS: &[&str] = &["ssn_sin", "phone", "numeric", "builtins", "custom"];

const POSITIONS: &[&str] = &["early", "late", "absent"];

mod recognize {
	use divan::Bencher;

	use super::bench_recognize;
	use crate::llm::policy::Builtin;

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn ssn<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_recognize(b, Builtin::Ssn, kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn ca_sin<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_recognize(b, Builtin::CaSin, kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn credit_card<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_recognize(b, Builtin::CreditCard, kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn phone<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_recognize(b, Builtin::PhoneNumber, kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn email<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_recognize(b, Builtin::Email, kind, SIZE);
	}
}

mod mask {
	use divan::Bencher;

	use super::bench_mask;

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn ssn_sin<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_mask(b, "ssn_sin", kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn phone<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_mask(b, "phone", kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn numeric<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_mask(b, "numeric", kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn builtins<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_mask(b, "builtins", kind, SIZE);
	}

	#[divan::bench(args = super::KINDS, consts = super::SIZES)]
	fn custom<const SIZE: usize>(b: Bencher, kind: &str) {
		bench_mask(b, "custom", kind, SIZE);
	}
}

/// Reject and audit stop at the first rule with a hit; the position shows whether a rule stops early.
mod first_hit {
	use divan::Bencher;

	use super::bench_first_hit;
	use crate::llm::policy::Action;

	#[divan::bench(args = super::POSITIONS, consts = super::SIZES)]
	fn reject<const SIZE: usize>(b: Bencher, position: &str) {
		bench_first_hit(b, Action::Reject, position, SIZE);
	}

	#[divan::bench(args = super::POSITIONS, consts = super::SIZES)]
	fn audit<const SIZE: usize>(b: Bencher, position: &str) {
		bench_first_hit(b, Action::Audit, position, SIZE);
	}
}

fn bench_recognize(b: Bencher, builtin: Builtin, kind: &str, size: usize) {
	let text = input(kind, size);
	let found = !recognize(&builtin, &text).is_empty();
	assert_eq!(found, recognizes(&builtin, kind), "{builtin:?} on {kind}");
	b.counter(BytesCount::of_str(&text))
		.bench(|| recognize(&builtin, divan::black_box(&text)));
}

fn bench_mask(b: Bencher, rule_set: &str, kind: &str, size: usize) {
	let text = input(kind, size);
	let rules = RegexRules {
		action: Action::Mask,
		rules: rules(rule_set),
	};
	let masked = evaluate(&text, &rules);
	assert_eq!(
		matches!(masked, Some(RegexResult::Mask(_))),
		masks(rule_set, kind),
		"{rule_set} on {kind}"
	);
	b.counter(BytesCount::of_str(&text))
		.bench(|| evaluate(divan::black_box(&text), &rules));
}

fn bench_first_hit(b: Bencher, action: Action, position: &str, size: usize) {
	let text = positioned_input(position, size);
	let rules = RegexRules {
		action,
		rules: rules("builtins"),
	};
	let hit = evaluate(&text, &rules).is_some();
	assert_eq!(hit, position != "absent", "{position}");
	b.counter(BytesCount::of_str(&text))
		.bench(|| evaluate(divan::black_box(&text), &rules));
}

fn recognize(builtin: &Builtin, text: &str) -> Vec<super::recognizer_result::RecognizerResult> {
	let recognizer = match builtin {
		Builtin::Ssn => &*super::SSN,
		Builtin::CreditCard => &*super::CC,
		Builtin::PhoneNumber => &*super::PHONE,
		Builtin::Email => &*super::EMAIL,
		Builtin::CaSin => &*super::CA_SIN,
	};
	recognizer.recognize(text)
}

fn evaluate(text: &str, rules: &RegexRules) -> Option<RegexResult> {
	Policy::apply_prompt_guard_regex(text, rules, GuardrailPhase::Request)
}

/// Whether `builtin` finds anything in inputs of `kind`, at every size.
///
/// This describes the current recognizers, false positives included, so a bench measures the
/// path it claims to.
fn recognizes(builtin: &Builtin, kind: &str) -> bool {
	let kinds: &[&str] = match builtin {
		// false positive: `invalid_identifiers` holds no valid SSN
		Builtin::Ssn => &["valid_identifiers", "invalid_identifiers", "mixed_unicode"],
		// false positive: `invalid_identifiers` holds no valid SIN
		Builtin::CaSin => &["valid_identifiers", "invalid_identifiers"],
		Builtin::CreditCard => &["valid_identifiers"],
		// false positives: dates, decimals and failed digit runs parse as phones
		Builtin::PhoneNumber => &[
			"numeric_table",
			"dense_phones",
			"valid_identifiers",
			"invalid_identifiers",
			"mixed_unicode",
			"long_failed_candidates",
		],
		Builtin::Email => &["valid_identifiers", "mixed_unicode"],
	};
	kinds.contains(&kind)
}

/// Whether masking with `rule_set` changes inputs of `kind`, at every size.
fn masks(rule_set: &str, kind: &str) -> bool {
	rules(rule_set).iter().any(|rule| match rule {
		RegexRule::Builtin { builtin } => recognizes(builtin, kind),
		RegexRule::Regex { .. } => kind == "valid_identifiers",
	})
}

fn rules(rule_set: &str) -> Vec<RegexRule> {
	let builtin = |builtin| RegexRule::Builtin { builtin };
	let regex = |pattern| RegexRule::Regex {
		pattern: regex::Regex::new(pattern).unwrap(),
	};
	let numeric = || {
		vec![
			builtin(Builtin::Ssn),
			builtin(Builtin::CaSin),
			builtin(Builtin::CreditCard),
			builtin(Builtin::PhoneNumber),
		]
	};
	match rule_set {
		"ssn_sin" => vec![builtin(Builtin::Ssn), builtin(Builtin::CaSin)],
		"phone" => vec![builtin(Builtin::PhoneNumber)],
		"numeric" => numeric(),
		"builtins" => {
			let mut rules = numeric();
			rules.push(builtin(Builtin::Email));
			rules
		},
		"custom" => vec![
			builtin(Builtin::Email),
			regex(r"\bsk-[A-Za-z0-9]{20,}\b"),
			builtin(Builtin::Ssn),
			regex(r"(?i)password\s*[:=]\s*\S+"),
			builtin(Builtin::PhoneNumber),
		],
		_ => unreachable!("unknown rule set {rule_set}"),
	}
}

fn input(kind: &str, size: usize) -> String {
	let unit = match kind {
		"prose" => {
			"The quarterly review covers onboarding, support quality and the roadmap. \
			 Teams agreed to revisit the plan after the next release.\n"
		},
		"numeric_table" => {
			"| 2028-05-05 | 1234.56 | 40.7128 | -74.0060 | 98.6% | 3.14159 | 05.11.2028 | 17 |\n"
		},
		"dense_phones" => "call 415-555-2671, (212) 555-0100 or +44 20 7946 0958; fax 646.555.0199\n",
		"valid_identifiers" => {
			"ssn 536-90-4413, sin 046 454 286, card 4111 1111 1111 1111, amex 378282246310005, \
			 mail ops@example.com, key sk-abcdefghijklmnopqrstuvwx, password: hunter2\n"
		},
		"invalid_identifiers" => {
			"ssn 000-12-3456, sin 046 454 287, card 4111 1111 1111 1112, ref 912-34-5678, id 123-00-4567\n"
		},
		"mixed_unicode" => {
			"电话号码请见附件。jöhn.doe@example.com 写道：ñandú 536-90-4413 — café https://example.com/路径 ✓\n"
		},
		"long_failed_candidates" => {
			"1234 5678 9012 3456 7890 1234 5678 9012 3456 7890 \
			 9999999999999999999999999999999999999999999999999999999999999999\n"
		},
		_ => unreachable!("unknown kind {kind}"),
	};
	repeat_to(unit, size)
}

/// Prose with one SSN at the start, at the end, or nowhere.
fn positioned_input(position: &str, size: usize) -> String {
	let prose = input("prose", size);
	match position {
		"early" => format!("ssn 536-90-4413 {prose}"),
		"late" => format!("{prose} ssn 536-90-4413"),
		"absent" => prose,
		_ => unreachable!("unknown position {position}"),
	}
}

fn repeat_to(unit: &str, size: usize) -> String {
	unit.repeat(size.div_ceil(unit.len()))
}

#[test]
fn bench_inputs_match_expectations() {
	let builtins = [
		Builtin::Ssn,
		Builtin::CaSin,
		Builtin::CreditCard,
		Builtin::PhoneNumber,
		Builtin::Email,
	];
	let mut failures = Vec::new();
	// the largest size only repeats the 4 KiB input, and is slow in debug builds
	for &size in &SIZES[..2] {
		for kind in KINDS {
			let text = input(kind, size);
			for builtin in &builtins {
				let found = !recognize(builtin, &text).is_empty();
				if found != recognizes(builtin, kind) {
					failures.push(format!(
						"recognize {builtin:?} on {kind}/{size}: found {found}"
					));
				}
			}
			for rule_set in RULE_SETS {
				let rules = RegexRules {
					action: Action::Mask,
					rules: rules(rule_set),
				};
				let masked = evaluate(&text, &rules).is_some();
				if masked != masks(rule_set, kind) {
					failures.push(format!("mask {rule_set} on {kind}/{size}: masked {masked}"));
				}
			}
		}
		for position in POSITIONS {
			for action in [Action::Reject, Action::Audit] {
				let name = format!("{action:?}");
				let rules = RegexRules {
					action,
					rules: rules("builtins"),
				};
				let hit = evaluate(&positioned_input(position, size), &rules).is_some();
				if hit != (*position != "absent") {
					failures.push(format!("{name} {position}/{size}: hit {hit}"));
				}
			}
		}
	}
	assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// Regional phone parses per input, the dominant cost on numeric text.
#[test]
fn phone_parse_calls() {
	let mut calls = Vec::new();
	for &size in &SIZES[..2] {
		for kind in KINDS {
			let text = input(kind, size);
			let before = super::phone_recognizer::parse_calls();
			recognize(&Builtin::PhoneNumber, &text);
			let parses = super::phone_recognizer::parse_calls() - before;
			calls.push(format!(
				"{kind}/{size}: {} bytes, {parses} parses",
				text.len()
			));
		}
	}
	insta::assert_snapshot!(calls.join("\n"));
}
