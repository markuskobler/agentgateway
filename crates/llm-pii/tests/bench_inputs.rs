//! Checks the scanner bench inputs without building the benches.

use agent_llm_pii::{Event, Plan};

#[path = "../benches/shared/inputs.rs"]
mod inputs;
#[path = "../benches/shared/rule_sets.rs"]
mod rule_sets;
#[path = "../benches/shared/search_inputs.rs"]
mod search_inputs;

use inputs::SIZES;
use rule_sets::{RULE_SETS, finds, rules};

#[test]
fn bench_inputs_match_expectations() {
	let mut failures = Vec::new();
	for rule_set in RULE_SETS {
		let plan = Plan::new(rules(rule_set));
		for &size in SIZES {
			let shared = inputs::KINDS
				.iter()
				.map(|kind| (kind, inputs::input(kind, size)));
			let search =
				(search_inputs::KINDS.iter()).map(|kind| (kind, search_inputs::input(kind, size)));
			for (kind, text) in shared.chain(search) {
				let mut found = false;
				plan.scan(&text, |event| {
					found |= matches!(event, Event::Match { .. });
				});
				if found != finds(rule_set, kind) {
					failures.push(format!("{rule_set} on {kind}/{size}: found {found}"));
				}
			}
		}
	}
	assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
