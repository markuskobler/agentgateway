//! Bench inputs shared by the scanner benches here and the regex guardrail benches in
//! `agentgateway`, so both measure the same text.

/// Input sizes in bytes; an input repeats its unit until it reaches the size.
pub const SIZES: &[usize] = &[128, 4096, 65536];

pub const KINDS: &[&str] = &[
	"prose",
	"numeric_table",
	"dense_phones",
	"valid_identifiers",
	"invalid_identifiers",
	"mixed_unicode",
	"long_failed_candidates",
];

#[must_use]
pub fn input(kind: &str, size: usize) -> String {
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
	unit.repeat(size.div_ceil(unit.len()))
}
