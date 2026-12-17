//! Rule sets the scanner benches compile, and what each finds in the shared inputs.

use agent_llm_pii::Kind;

pub const RULE_SETS: &[&str] = &[
	"ssn_sin", "cards", "phone", "numeric", "email", "url", "all",
];

pub fn rules(rule_set: &str) -> Vec<Option<Kind>> {
	let kinds: &[Kind] = match rule_set {
		"ssn_sin" => &[Kind::Ssn, Kind::CaSin],
		"cards" => &[Kind::CreditCard],
		"phone" => &[Kind::PhoneNumber],
		"numeric" => &[Kind::Ssn, Kind::CaSin, Kind::CreditCard, Kind::PhoneNumber],
		"email" => &[Kind::Email],
		"url" => &[Kind::Url],
		"all" => &[
			Kind::Ssn,
			Kind::CaSin,
			Kind::CreditCard,
			Kind::PhoneNumber,
			Kind::Email,
			Kind::Url,
		],
		_ => unreachable!("unknown rule set {rule_set}"),
	};
	kinds.iter().copied().map(Some).collect()
}

/// Whether `rule_set` finds anything in inputs of `kind`, from either input list, at every size, so
/// a bench measures the path it claims to.
#[must_use]
pub fn finds(rule_set: &str, kind: &str) -> bool {
	match rule_set {
		"ssn_sin" => matches!(kind, "valid_identifiers" | "mixed_unicode"),
		"phone" => kind == "dense_phones",
		"numeric" => ["ssn_sin", "cards", "phone"]
			.iter()
			.any(|rule_set| finds(rule_set, kind)),
		"cards" => kind == "valid_identifiers",
		"email" => matches!(
			kind,
			"valid_identifiers" | "mixed_unicode" | "long_local_parts" | "quoted_unicode"
		),
		"url" => matches!(kind, "mixed_unicode" | "url_punctuation"),
		"all" => ["numeric", "email", "url"]
			.iter()
			.any(|rule_set| finds(rule_set, kind)),
		_ => unreachable!("unknown rule set {rule_set}"),
	}
}
