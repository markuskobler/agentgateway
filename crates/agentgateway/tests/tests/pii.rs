//! Behavior specification for the regex guardrail's builtin and custom rules.
//!
//! Cases run through the public request guard, so they hold for any recognizer implementation.
//! Each group is one snapshot recording what the guard does for mask, reject and audit. A case can
//! also state the outcome it should have; where the current implementation differs, the snapshot
//! records a `gap` instead of failing, so closing a gap shows up as a reviewed snapshot change.

use agentgateway::llm::Policy;
use agentgateway::llm::types::completions;
use agentgateway::proxy::httpproxy::PolicyClient;
use agentgateway::telemetry::log::GuardrailLog;
use agentgateway::telemetry::metrics::GuardrailAction;
use agentgateway::test_helpers::proxymock;
use serde::Serialize;
use serde_json::{Value, json};

#[tokio::test]
async fn identifiers() {
	let ssn = || [b("ssn")];
	let sin = || [b("caSin")];
	assert_group(
		"identifiers",
		vec![
			case("ssn_dashed", ssn(), "SSN 536-90-4413.").masks("SSN <SSN>."),
			case("ssn_spaced", ssn(), "SSN 536 90 4413").masks("SSN <SSN>"),
			case("ssn_dotted", ssn(), "SSN 536.90.4413").masks("SSN <SSN>"),
			case("ssn_compact", ssn(), "SSN 536904413").masks("SSN <SSN>"),
			case("ssn_area_000", ssn(), "000-12-3456").no_match(),
			case("ssn_area_666", ssn(), "666-12-3456").no_match(),
			case("ssn_area_9xx", ssn(), "912-34-5678").no_match(),
			case("ssn_group_00", ssn(), "123-00-4567").no_match(),
			case("ssn_serial_0000", ssn(), "123-45-0000").no_match(),
			case("ssn_invalid_then_valid", ssn(), "000-12-3456 536-90-4413").masks("000-12-3456 <SSN>"),
			case("ssn_mixed_separators", ssn(), "536-90.4413 and 536 90-4413").no_match(),
			// SSNs have no checksum, so only the standard grouping counts; this one is ZIP+4
			case("ssn_five_then_four", ssn(), "12345-6789").no_match(),
			case("ssn_three_then_six", ssn(), "123-456789").no_match(),
			case("ssn_bond_and_year", ssn(), "Bond 101.25 2028").no_match(),
			case("ssn_decimal_before", ssn(), "x 1.536904413").no_match(),
			case("ssn_decimal_after", ssn(), "536904413.5 and 536-90-4413.5").no_match(),
			case("ssn_glued_digit", ssn(), "5369044130").no_match(),
			case("ssn_comma_neighbor", ssn(), "1001,536904413").masks("1001,<SSN>"),
			case("sin_spaced", sin(), "My SIN is 046 454 286.").masks("My SIN is <CA_SIN>."),
			case("sin_dashed", sin(), "046-454-286").masks("<CA_SIN>"),
			case("sin_compact", sin(), "046454286").masks("<CA_SIN>"),
			case("sin_bad_checksum", sin(), "046 454 287").no_match(),
			case("sin_8_series", sin(), "846454288 and 846 454 288").no_match(),
			case("sin_all_zero", sin(), "000 000 000").no_match(),
			case("sin_mixed_separators", sin(), "046-454 286 and 046 454-286").no_match(),
			case("sin_decimal", sin(), "The coefficient is -0.000088782.").no_match(),
			case("sin_luhn_valid_decimal", sin(), "value 1.046454286").no_match(),
			case("sin_after_group", sin(), "ref 123 046 454 286").masks("ref 123 <CA_SIN>"),
			case("both_sin_first", [b("caSin"), b("ssn")], "id 046454286 ok").masks("id <CA_SIN> ok"),
			case("both_ssn_first", [b("ssn"), b("caSin")], "id 046454286 ok").masks("id <SSN> ok"),
			case(
				"both_distinct_values",
				[b("ssn"), b("caSin")],
				"ssn 536-90-4413, sin 046-454-286",
			)
			.masks("ssn <SSN>, sin <CA_SIN>"),
		],
	)
	.await;
}

#[tokio::test]
async fn cards() {
	let card = || [b("creditCard")];
	assert_group(
		"cards",
		vec![
			case("visa_compact", card(), "4111111111111111").masks("<CREDIT_CARD>"),
			case("visa_spaced", card(), "card 4111 1111 1111 1111 ok").masks("card <CREDIT_CARD> ok"),
			case("visa_hyphenated", card(), "card 4111-1111-1111-1111.").masks("card <CREDIT_CARD>."),
			case("mastercard", card(), "5555-5555-5555-4444").masks("<CREDIT_CARD>"),
			case("amex_compact", card(), "378282246310005").masks("<CREDIT_CARD>"),
			case("amex_spaced", card(), "3782 822463 10005").masks("<CREDIT_CARD>"),
			case("invalid_checksum", card(), "4111 1111 1111 1112").no_match(),
			// spaces and hyphens may mix; rejecting them would make the card easy to hide
			case("mixed_separators", card(), "4111-1111 1111-1111").masks("<CREDIT_CARD>"),
			case(
				"valid_suffix_after_rejected_prefix",
				card(),
				"x 4000 4111 1111 1111 1111",
			)
			.masks("x 4000 <CREDIT_CARD>"),
			// both 16-digit windows pass Luhn
			case(
				"two_valid_overlapping_windows",
				card(),
				"4008 4111 1111 1111 1111",
			)
			.masks("<CREDIT_CARD>"),
			case("decimal_fraction", card(), "0.4111111111111111").no_match(),
			case("decimal_whole", card(), "4111111111111111.5").no_match(),
			case(
				"two_cards",
				card(),
				"4111-1111-1111-1111 and 5555-5555-5555-4444",
			)
			.masks("<CREDIT_CARD> and <CREDIT_CARD>"),
			case(
				"card_with_phone_rule",
				[b("phoneNumber"), b("creditCard")],
				"card 4111 1111 1111 1111 ok",
			)
			.masks("card <CREDIT_CARD> ok"),
		],
	)
	.await;
}

#[tokio::test]
async fn phones() {
	let phone = || [b("phoneNumber")];
	let phone_and_card = || [b("phoneNumber"), b("creditCard")];
	assert_group(
		"phones",
		vec![
			case(
				"adjacent_international",
				phone(),
				"+1 212 555 0100 +44 20 7946 0958",
			)
			.masks("<PHONE_NUMBER> <PHONE_NUMBER>"),
			case("adjacent_comma", phone(), "212-555-0100,646-555-0199")
				.masks("<PHONE_NUMBER>,<PHONE_NUMBER>"),
			case("tab_separated", phone(), "212-555-0100\t646-555-0199")
				.masks("<PHONE_NUMBER>\t<PHONE_NUMBER>"),
			case("tab_inside", phone(), "212\t555\t0100"),
			case("nonbreaking_spaces", phone(), "212\u{a0}555\u{a0}0100").masks("<PHONE_NUMBER>"),
			case(
				"narrow_nonbreaking_spaces",
				phone(),
				"212\u{202f}555\u{202f}0100",
			),
			case(
				"newline_ends_number",
				phone(),
				"Call (212) 555-0100\n123 in the next line",
			)
			.masks("Call <PHONE_NUMBER>\n123 in the next line"),
			case("newline_inside", phone(), "212 555\n0100"),
			case(
				"sentence_punctuation",
				phone(),
				"call 212-555-0100 or +1-646-555-0199 or (718) 555-0142.",
			)
			.masks("call <PHONE_NUMBER> or <PHONE_NUMBER> or <PHONE_NUMBER>."),
			case("parens_around", phone(), "Call (415-555-2671)").masks("Call (<PHONE_NUMBER>)"),
			case("area_code_parens", phone(), "(415) 555-2671").masks("<PHONE_NUMBER>"),
			case("unmatched_open_paren", phone(), "(415 555 2671").masks("(<PHONE_NUMBER>"),
			case("unmatched_close_paren", phone(), "415) 555-2671"),
			case("dotted", phone(), "212.555.0100 646.555.0199").masks("<PHONE_NUMBER> <PHONE_NUMBER>"),
			case("slash_separated", phone(), "212-555-0100 / 646-555-0199")
				.masks("<PHONE_NUMBER> / <PHONE_NUMBER>"),
			case(
				"after_invalid_card",
				phone(),
				"4111 1111 1111 1112 415 555 2671",
			)
			.masks("4111 1111 1111 1112 <PHONE_NUMBER>"),
			case(
				"before_valid_card",
				phone_and_card(),
				"415 555 2671 4111 1111 1111 1111",
			)
			.masks("<PHONE_NUMBER> <CREDIT_CARD>"),
			case(
				"after_valid_card",
				phone_and_card(),
				"4111 1111 1111 1111 0207 946 0958",
			)
			.masks("<CREDIT_CARD> <PHONE_NUMBER>"),
			case("german_local", phone(), "0301 2345 6789").masks("<PHONE_NUMBER>"),
		],
	)
	.await;
}

#[tokio::test]
async fn exclusions() {
	let phone = || [b("phoneNumber")];
	assert_group(
		"exclusions",
		vec![
			case("date_year_first", phone(), "Report due on 2028-05-05.").no_match(),
			case("date_year_first_dotted", phone(), "2028.05.05").no_match(),
			case("date_year_last_day_first", phone(), "15-11-2028").no_match(),
			case("date_year_last_month_first", phone(), "11-15-2028").no_match(),
			case("date_year_last_dotted", phone(), "05.11.2028").no_match(),
			case("date_in_filename", phone(), "backup-2028-05-05-full.tar").no_match(),
			case("date_with_time", phone(), "2028-05-05T10:30:00Z").no_match(),
			case("date_beside_phone", phone(), "2028-05-05 415 555 2671")
				.masks("2028-05-05 <PHONE_NUMBER>"),
			case("improbable_month", phone(), "2028-13-05"),
			case("improbable_day_and_month", phone(), "31-31-2028"),
			// Dusseldorf numbers: the year is not 19xx or 20xx
			case("not_a_century", phone(), "0211-12-12").masks("<PHONE_NUMBER>"),
			case("coordinates", phone(), "40.7128 -74.0060").no_match(),
			case("coordinates_in_parens", phone(), "(40.7128, -74.0060)").no_match(),
			case("decimal_sequence", phone(), "1.5 2.5 3.5 4.5 5.5").no_match(),
			case("decimal_long_fraction", phone(), "3.4155552671").no_match(),
			case("leading_zero_dotted", phone(), "089.1234567").masks("<PHONE_NUMBER>"),
			case("leading_dot", phone(), ".4155552671").masks(".<PHONE_NUMBER>"),
			case(
				"mistyped_card_phone_only",
				phone(),
				"ref 4111 1111 1111 1112",
			)
			.no_match(),
			case("mistyped_amex_phone_only", phone(), "3782-822463-10005").no_match(),
			case(
				"two_card_layouts",
				phone(),
				"5555 5555 5555 4440 3782 822463 10005",
			)
			.no_match(),
		],
	)
	.await;
}

#[tokio::test]
async fn mixed_content() {
	assert_group(
		"mixed_content",
		vec![
			case(
				"phone_in_email",
				[b("phoneNumber"), b("email")],
				"mail john.4155552671@example.com now",
			)
			.masks("mail <EMAIL_ADDRESS> now"),
			case(
				"markdown",
				[b("phoneNumber"), b("email")],
				"**Call** `415-555-2671` or [mail](mailto:a@example.com).",
			)
			.masks("**Call** `<PHONE_NUMBER>` or [mail](mailto:<EMAIL_ADDRESS>)."),
			// identical spans go to the earlier rule
			case(
				"json",
				[b("phoneNumber"), b("ssn"), b("email")],
				r#"{"phone":"415-555-2671","ssn":"536-90-4413","email":"a@example.com"}"#,
			),
			case(
				"unicode_letters_around_phone",
				[b("phoneNumber")],
				"电话4155552671号",
			)
			.masks("电话<PHONE_NUMBER>号"),
			case("unicode_letters_around_ssn", [b("ssn")], "é536-90-4413é"),
			case(
				"unicode_email",
				[b("phoneNumber"), b("email")],
				"mail jöhn.4155552671@example.com ñow",
			)
			.masks("mail jö<EMAIL_ADDRESS> ñow"),
			case(
				"fullwidth_digits",
				[b("phoneNumber"), b("ssn")],
				"４１５-５５５-２６７１ ５３６-９０-４４１３",
			),
			case(
				"custom_regex_inside_card",
				[re(r"\d{4}"), b("creditCard")],
				"card 4111-1111-1111-1111 ok",
			)
			.masks("card <CREDIT_CARD> ok"),
			case(
				"custom_regex_beside_card",
				[b("creditCard"), re(r"\d{2}")],
				"Card number: 4111-1111-1111-1111 or id:12-34",
			)
			.masks("Card number: <CREDIT_CARD> or id:<masked>-<masked>"),
			case(
				"custom_regex_partial_overlap",
				[re(r"example\.com/secret"), b("email")],
				"mail john@example.com/secret now",
			)
			.masks("mail <masked> now"),
			case("zero_width_regex_no_text", [re("a*")], "bbb").no_match(),
			case("zero_width_regex_with_text", [re("a*")], "baab").masks("b<masked>b"),
			case("word_boundary_regex", [re(r"\b")], "two words").no_match(),
			case("placeholder_like_text", [b("ssn")], "<SSN> is 536-90-4413").masks("<SSN> is <SSN>"),
			case(
				"regex_matching_its_placeholder",
				[re("<masked>")],
				"x <masked> y",
			)
			.masks("x <masked> y"),
			case(
				"later_regex_does_not_see_placeholder",
				[b("email"), re("ADDRESS")],
				"mail john@example.com now",
			)
			.masks("mail <EMAIL_ADDRESS> now"),
			case("repeated_rule", [b("ssn"), b("ssn")], "536-90-4413").masks("<SSN>"),
			case(
				"chained_regex_overlaps",
				[re("abc"), re("cdef"), re("fgh")],
				"é abcdefgh é",
			)
			.masks("é <masked> é"),
			case("adjacent_regex_matches", [re(r"\d{2}")], "id:1234").masks("id:<masked><masked>"),
		],
	)
	.await;
}

#[tokio::test]
async fn limits() {
	let numeric = || [b("ssn"), b("caSin"), b("creditCard"), b("phoneNumber")];
	let zeros = "0".repeat(100);
	let nines = "9".repeat(200);
	assert_group(
		"limits",
		vec![
			case(
				"empty_input",
				[numeric().as_slice(), &[b("email")]].concat(),
				"",
			)
			.no_match(),
			case("long_digit_run", numeric(), &"1".repeat(300)).no_match(),
			case(
				"ssn_after_zero_run",
				numeric(),
				&format!("{zeros} 536-90-4413"),
			)
			.masks(&format!("{zeros} <SSN>")),
			case(
				"phone_after_long_run",
				numeric(),
				&format!("{}415 555 2671", "1 ".repeat(130)),
			),
			case(
				"card_after_long_run",
				numeric(),
				&format!("{nines} 4111 1111 1111 1111"),
			)
			.masks(&format!("{nines} <CREDIT_CARD>")),
			case("repeated_hyphens", numeric(), &"-".repeat(300)).no_match(),
			case(
				"doubled_card_separators",
				numeric(),
				"4111--1111--1111--1111",
			),
			case(
				"wide_phone_spacing",
				numeric(),
				"+1   (415)   555   -   2671",
			),
			case("phone_within_32_bytes", numeric(), "+1 (415) 555 - 2671").masks("<PHONE_NUMBER>"),
			case("seven_word_phone", numeric(), "+1 4 1 5 5 5 5 2 6 7 1"),
			case("sixteen_digit_phone_run", numeric(), "+1 415 555 2671 0000"),
			case("utf8_after_phone", numeric(), "4155552671é").masks("<PHONE_NUMBER>é"),
			case("utf8_before_ssn", numeric(), "ñ536-90-4413"),
			case("arabic_indic_digits", numeric(), "٥٣٦-٩٠-٤٤١٣").no_match(),
		],
	)
	.await;
}

fn b(builtin: &str) -> Value {
	json!({ "builtin": builtin })
}

fn re(pattern: &str) -> Value {
	json!({ "pattern": pattern })
}

struct Case {
	name: &'static str,
	rules: Vec<Value>,
	input: String,
	want: Option<Outcome>,
}

fn case(name: &'static str, rules: impl Into<Vec<Value>>, input: &str) -> Case {
	Case {
		name,
		rules: rules.into(),
		input: input.to_string(),
		want: None,
	}
}

impl Case {
	fn masks(mut self, masked: &str) -> Self {
		self.want = Some(Outcome::Masked(masked.to_string()));
		self
	}

	fn no_match(mut self) -> Self {
		self.want = Some(Outcome::NoMatch);
		self
	}
}

#[derive(Debug, Clone, PartialEq, Serialize)]
enum Outcome {
	NoMatch,
	Masked(String),
}

#[derive(Serialize)]
struct Record {
	name: &'static str,
	input: String,
	rules: Vec<Value>,
	mask: Outcome,
	rejects: bool,
	audits: bool,
	/// The specified outcome, present only where the guard does not meet it.
	#[serde(skip_serializing_if = "Option::is_none")]
	gap: Option<Gap>,
}

#[derive(Serialize)]
struct Gap {
	#[serde(skip_serializing_if = "Option::is_none")]
	mask: Option<Outcome>,
	/// Reject and audit must trigger exactly when mask would change the text.
	#[serde(skip_serializing_if = "Option::is_none")]
	rejects: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	audits: Option<bool>,
}

async fn assert_group(group: &str, cases: Vec<Case>) {
	let mut records = Vec::new();
	for case in cases {
		let mask = run_mask(&case.input, &case.rules).await;
		let rejects = run_guard("reject", &case.input, &case.rules).await == GuardrailAction::Reject;
		let audits = run_guard("audit", &case.input, &case.rules).await == GuardrailAction::Audit;
		let gap = case.want.and_then(|want| {
			let triggers = matches!(want, Outcome::Masked(_));
			let gap = Gap {
				mask: (mask != want).then_some(want),
				rejects: (rejects != triggers).then_some(triggers),
				audits: (audits != triggers).then_some(triggers),
			};
			(gap.mask.is_some() || gap.rejects.is_some() || gap.audits.is_some()).then_some(gap)
		});
		records.push(Record {
			name: case.name,
			input: case.input,
			rules: case.rules,
			mask,
			rejects,
			audits,
			gap,
		});
	}
	insta::assert_yaml_snapshot!(group, records);
}

async fn run_mask(input: &str, rules: &[Value]) -> Outcome {
	let (action, request) = evaluate("mask", input, rules).await;
	let content = request["messages"][0]["content"]
		.as_str()
		.expect("text content")
		.to_string();
	match action {
		GuardrailAction::Mask => Outcome::Masked(content),
		GuardrailAction::Allow => {
			assert_eq!(content, input, "an allowed request must be unchanged");
			Outcome::NoMatch
		},
		other => panic!("unexpected {other:?} for a mask guard"),
	}
}

async fn run_guard(action: &str, input: &str, rules: &[Value]) -> GuardrailAction {
	evaluate(action, input, rules).await.0
}

/// Runs one regex request guard over a single user message, returning the recorded action and the
/// request as it would be forwarded.
async fn evaluate(action: &str, input: &str, rules: &[Value]) -> (GuardrailAction, Value) {
	let policy: Policy = serde_json::from_value(json!({
		"promptGuard": {
			"request": [{ "regex": { "action": action, "rules": rules } }],
		},
	}))
	.expect("valid guard policy");
	let mut request: completions::Request = serde_json::from_value(json!({
		"model": "gpt-4o",
		"messages": [{ "role": "user", "content": input }],
	}))
	.expect("valid request");
	let log = GuardrailLog::default();
	let rejection = policy
		.apply_prompt_guard(
			&policy_client(),
			&mut request,
			&http::HeaderMap::new(),
			None,
			None,
			Some(&log),
		)
		.await
		.expect("regex guards do not fail");
	let entries = log.take().unwrap_or_default();
	let recorded = match entries.as_slice() {
		[] => GuardrailAction::Allow,
		[entry] => entry.action,
		_ => panic!("one guard records at most one entry, got {}", entries.len()),
	};
	assert_eq!(
		rejection.is_some(),
		recorded == GuardrailAction::Reject,
		"a rejection response must match the recorded action"
	);
	(recorded, serde_json::to_value(&request).unwrap())
}

fn policy_client() -> PolicyClient {
	let proxy = proxymock::setup_proxy_test("{}").expect("proxy test harness");
	PolicyClient::new(proxy.inputs())
}
