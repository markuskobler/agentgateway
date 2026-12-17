//! Detection corpus for the builtin kinds.
//!
//! Each snapshot records what scanning a whole input reports. Every case must also give the same
//! events when the input arrives split at any point or one character at a time, so the snapshots
//! hold for streamed bodies too.

use std::fmt::Write;

use agent_llm_pii::{Event, Hit, Kind, Plan};
use rstest::rstest;

use Kind::{CaSin, CreditCard, Email, PhoneNumber, Ssn, Url};

#[test]
fn identifiers() {
	assert_corpus(
		"identifiers",
		&[
			case("ssn_dashed", &[Ssn], "SSN 536-90-4413."),
			case("ssn_spaced", &[Ssn], "SSN 536 90 4413"),
			case("ssn_dotted", &[Ssn], "SSN 536.90.4413"),
			case("ssn_compact", &[Ssn], "SSN 536904413"),
			case("ssn_invalid_then_valid", &[Ssn], "000-12-3456 536-90-4413"),
			case(
				"ssn_mixed_separators",
				&[Ssn],
				"536-90.4413 and 536 90-4413",
			),
			// the ZIP+4 shape, and a grouping no SSN uses
			case("ssn_five_then_four", &[Ssn], "12345-6789"),
			case("ssn_three_then_six", &[Ssn], "123-456789"),
			case("ssn_bond_and_year", &[Ssn], "Bond 101.25 2028"),
			case(
				"ssn_decimal_before",
				&[Ssn],
				"x 1.536904413 and 1.536-90-4413",
			),
			case("ssn_negative_decimal", &[Ssn], "-0.000088782"),
			case(
				"ssn_wrong_group_lengths",
				&[Ssn],
				"101-25 2028 and 101 25-2028",
			),
			// SSA never assigns these areas, groups or serials
			case("ssn_area_000", &[Ssn], "000-90-4413"),
			case("ssn_area_666", &[Ssn], "666-90-4413"),
			case("ssn_area_900s", &[Ssn], "936-90-4413"),
			case("ssn_group_00", &[Ssn], "536-00-4413"),
			case("ssn_serial_0000", &[Ssn], "536-90-0000"),
			case("ssn_glued_letters", &[Ssn], "x536904413 536-90-4413_"),
			case(
				"ssn_two_values",
				&[Ssn],
				"123-45-6789,536-90-4413 or 536 90 4413",
			),
			case("ssn_decimal_after", &[Ssn], "536904413.5 and 536-90-4413.5"),
			case("ssn_glued_digit", &[Ssn], "5369044130"),
			case("ssn_comma_neighbor", &[Ssn], "1001,536904413"),
			case(
				"ssn_after_prefixes",
				&[Ssn],
				"+536-90-4413 (536-90-4413) 1-536-90-4413",
			),
			case("sin_spaced", &[CaSin], "My SIN is 046 454 286."),
			case("sin_dashed", &[CaSin], "046-454-286"),
			case("sin_compact", &[CaSin], "046454286"),
			// 8 is for business numbers; 0 is assigned to individuals
			case("sin_business_number", &[CaSin], "846 454 285"),
			case("sin_all_zeros", &[CaSin], "000 000 000"),
			case("sin_dotted", &[CaSin], "046.454.286"),
			case("sin_decimal", &[CaSin], "The coefficient is -0.000088782."),
			case("sin_luhn_valid_decimal", &[CaSin], "value 1.046454286"),
			case(
				"sin_decimal_after",
				&[CaSin],
				"046454286.5 and 046 454 286.5",
			),
			case(
				"sin_failed_checksum_sequence",
				&[CaSin],
				"123 456 789 and 123456789",
			),
			case(
				"sin_two_values",
				&[CaSin],
				"046-454-286,130-692-544 or 456789015",
			),
			case("sin_after_group", &[CaSin], "ref 123 046 454 286"),
			case("sin_windows_share_a_group", &[CaSin], "046 454 286 454 004"),
			case(
				"ssn_and_sin",
				&[Ssn, CaSin],
				"ssn 536-90-4413, sin 046-454-286",
			),
		],
	);
}

#[test]
fn cards() {
	assert_corpus(
		"cards",
		&[
			case("visa_compact", &[CreditCard], "4111111111111111"),
			case("visa_spaced", &[CreditCard], "card 4111 1111 1111 1111 ok"),
			case(
				"visa_hyphenated",
				&[CreditCard],
				"card 4111-1111-1111-1111.",
			),
			case("mastercard", &[CreditCard], "5555-5555-5555-4444"),
			case("amex_compact", &[CreditCard], "378282246310005"),
			case("amex_spaced", &[CreditCard], "3782 822463 10005"),
			case("invalid_checksum", &[CreditCard], "4111 1111 1111 1112"),
			case("mixed_separators", &[CreditCard], "4111-1111 1111-1111"),
			case(
				"valid_suffix_after_rejected_prefix",
				&[CreditCard],
				"x 4000 4111 1111 1111 1111",
			),
			case(
				"two_valid_overlapping_windows",
				&[CreditCard],
				"4008 4111 1111 1111 1111",
			),
			case("decimal_fraction", &[CreditCard], "0.4111111111111111"),
			case("decimal_whole", &[CreditCard], "4111111111111111.5"),
			case(
				"two_cards",
				&[CreditCard],
				"4111-1111-1111-1111 and 5555-5555-5555-4444",
			),
			case("in_parens", &[CreditCard], "(4111 1111 1111 1111)"),
			case(
				"glued_letters",
				&[CreditCard],
				"x4111111111111111 4111111111111111é",
			),
			case("glued_digit", &[CreditCard], "44111111111111111"),
			case("diners_layout", &[CreditCard], "3056 930902 5904"),
			case("thirteen_digits", &[CreditCard], "4222222222222"),
			case("nineteen_digits", &[CreditCard], "4111111111111111110"),
			// Luhn-valid, but too short or too long for a card
			case("twelve_digits", &[CreditCard], "411111111117"),
			case("twenty_digits", &[CreditCard], "41111111111111111115"),
			// Luhn-valid, but major industry identifiers 7 to 9 and 0 are not payment cards
			case("issuer_7", &[CreditCard], "7111111111111114"),
			case("issuer_8", &[CreditCard], "8111111111111112"),
			case("issuer_9", &[CreditCard], "9111111111111110"),
			case("issuer_0", &[CreditCard], "0111111111111119"),
			// a dot is not a card separator
			case("dotted", &[CreditCard], "4111.1111.1111.1111"),
			case("wrong_layout", &[CreditCard], "41111 1111 1111 111"),
		],
	);
}

#[test]
fn phones() {
	let phone = &[PhoneNumber];
	let phone_and_card = &[PhoneNumber, CreditCard];
	assert_corpus(
		"phones",
		&[
			case(
				"adjacent_international",
				phone,
				"+1 212 555 0100 +44 20 7946 0958",
			),
			case("adjacent_comma", phone, "212-555-0100,646-555-0199"),
			case("tab_separated", phone, "212-555-0100\t646-555-0199"),
			case("tab_inside", phone, "212\t555\t0100"),
			case("nonbreaking_spaces", phone, "212\u{a0}555\u{a0}0100"),
			case(
				"narrow_nonbreaking_spaces",
				phone,
				"212\u{202f}555\u{202f}0100",
			),
			case(
				"newline_ends_number",
				phone,
				"Call (212) 555-0100\n123 in the next line",
			),
			case("newline_inside", phone, "212 555\n0100"),
			case(
				"sentence_punctuation",
				phone,
				"call 212-555-0100 or +1-646-555-0199 or (718) 555-0142.",
			),
			case("parens_around", phone, "Call (415-555-2671)"),
			case("area_code_parens", phone, "(415) 555-2671"),
			case("unmatched_open_paren", phone, "(415 555 2671"),
			case("unmatched_close_paren", phone, "415) 555-2671"),
			case("dotted", phone, "212.555.0100 646.555.0199"),
			case("slash_separated", phone, "212-555-0100 / 646-555-0199"),
			case(
				"after_invalid_card",
				phone,
				"4111 1111 1111 1112 415 555 2671",
			),
			// the same inputs with and without cards enabled: a card is never read as phones
			case("valid_card_alone", phone, "4111 1111 1111 1111"),
			case(
				"valid_card_alone_with_cards",
				phone_and_card,
				"4111 1111 1111 1111",
			),
			case(
				"before_valid_card_phone_only",
				phone,
				"415 555 2671 4111 1111 1111 1111",
			),
			case(
				"after_valid_card_phone_only",
				phone,
				"4111 1111 1111 1111 0207 946 0958",
			),
			case(
				"after_invalid_card_with_cards",
				phone_and_card,
				"4111 1111 1111 1112 415 555 2671",
			),
			case(
				"before_valid_card",
				phone_and_card,
				"415 555 2671 4111 1111 1111 1111",
			),
			case(
				"after_valid_card",
				phone_and_card,
				"4111 1111 1111 1111 0207 946 0958",
			),
			case("german_local", phone, "0301 2345 6789"),
			// local numbers are too ambiguous without a label
			case("whole_or_halves", phone, "5552671 5552671"),
			case("letters_around", phone, "电话4155552671号 and 4155552671é"),
			case("leading_dot", phone, ".4155552671"),
			case("in_email", phone, "mail john.4155552671@example.com now"),
			case(
				"markdown",
				phone,
				"**Call** `415-555-2671` or [mail](mailto:a@example.com).",
			),
			case(
				"json_with_ssn",
				&[PhoneNumber, Ssn],
				r#"{"phone":"415-555-2671","ssn":"536-90-4413"}"#,
			),
			case("fullwidth_digits", phone, "４１５-５５５-２６７１"),
		],
	);
}

/// Dates, decimals and card layouts are never phone numbers, even when only phones are enabled.
#[test]
fn exclusions() {
	let phone = &[PhoneNumber];
	assert_corpus(
		"exclusions",
		&[
			case("date_year_first", phone, "Report due on 2028-05-05."),
			case("date_year_first_dotted", phone, "2028.05.05"),
			case("date_year_last_day_first", phone, "15-11-2028"),
			case("date_year_last_month_first", phone, "11-15-2028"),
			case("date_year_last_dotted", phone, "05.11.2028"),
			case("date_in_filename", phone, "backup-2028-05-05-full.tar"),
			case("date_with_time", phone, "2028-05-05T10:30:00Z"),
			case("date_beside_phone", phone, "2028-05-05 415 555 2671"),
			case("improbable_month", phone, "2028-13-05"),
			case("improbable_day_and_month", phone, "31-31-2028"),
			// Dusseldorf numbers: the year is not 19xx or 20xx
			case("not_a_century", phone, "0211-12-12"),
			case("coordinates", phone, "40.7128 -74.0060"),
			case("coordinates_in_parens", phone, "(40.7128, -74.0060)"),
			case("decimal_sequence", phone, "1.5 2.5 3.5 4.5 5.5"),
			case("decimal_long_fraction", phone, "3.4155552671"),
			case("leading_zero_dotted", phone, "089.1234567"),
			case("mistyped_card", phone, "ref 4111 1111 1111 1112"),
			case(
				"mistyped_card_mixed_separators",
				phone,
				"ref 4111-1111 1111-1112",
			),
			case("mistyped_amex", phone, "3782-822463-10005"),
			case(
				"two_card_layouts",
				phone,
				"5555 5555 5555 4440 3782 822463 10005",
			),
		],
	);
}

#[test]
fn emails() {
	let email = &[Email];
	let all = &[Email, Ssn, CaSin, CreditCard, PhoneNumber];
	assert_corpus(
		"emails",
		&[
			case("plain", email, "Contact ops@example.com for access."),
			case("tagged_and_subdomain", email, "a.b+tag@mail.example.co.uk"),
			case("sentence_end", email, "Write to ops@example.com."),
			case("angle_brackets", email, "Ops <ops@example.com>"),
			case("markdown_mailto", email, "[ops](mailto:ops@example.com)"),
			case("json", email, r#"{"email":"ops@example.com"}"#),
			case("unicode_local_part", email, "jöhn.doe@example.com"),
			case("cjk_around", email, "电话ops@example.com写道"),
			case(
				"quoted_local_part",
				email,
				r#"Mail "ops team"@example.com now"#,
			),
			case("ip_literal", email, "Mail ops@[192.0.2.1] now"),
			case("two_ats", email, "a@b.com@c.com"),
			case("no_dot", email, "ops@localhost"),
			case("handle", email, "ping @ops in chat"),
			case("internationalized_domain", email, "ops@bücher.example"),
			case("no_local_part", email, "write to @example.com"),
			case("no_domain", email, "write to ops@ now"),
			case("empty_label", email, "ops@example..com"),
			case("double_dot_local_part", email, "john..doe@example.com"),
			case("parenthesized", email, "(ops@example.com)"),
			case("quoted_with_comma", email, "'ops@example.com', then"),
			case("trailing_question", email, "ops@example.com?"),
			case("quoted_pair", email, r#""a\"b"@example.com"#),
			case("unclosed_quote", email, r#""ops team@example.com"#),
			case("phone_in_local_part", all, "john.4155552671@example.com"),
			case("phone_beside", all, "ops@example.com 415-555-2671"),
		],
	);
}

#[test]
fn urls() {
	let url = &[Url];
	let all = &[Url, Email, Ssn, CaSin, CreditCard, PhoneNumber];
	assert_corpus(
		"urls",
		&[
			case(
				"with_scheme",
				url,
				"Open https://example.com/a?token=abc now",
			),
			case("www", url, "see www.example.com, ok"),
			case("sentence_end", url, "See https://example.com/docs."),
			case(
				"markdown_link",
				url,
				"see [docs](https://example.com/a_(b)) now",
			),
			case("json", url, r#"{"url": "https://example.com/a"}"#),
			case("cjk_around", url, "详见https://example.com/a。然后"),
			case("bare_domain", url, "example.com is not a URL here"),
			case("email_in_url", all, "https://user:pass@example.com/x"),
			case("mailto", all, "mailto:ops@example.com"),
			case("phone_in_url", all, "https://example.com/call/415-555-2671"),
			case(
				"card_in_query",
				all,
				"https://pay.example.com/?card=4111111111111111",
			),
		],
	);
}

/// The same input under different plans.
#[test]
fn plans() {
	let both = "id 046454286 ok";
	let mixed = "ssn 536-90-4413 card 4111 1111 1111 1111";
	assert_corpus(
		"plans",
		&[
			case("same_digits_ssn_first", &[Ssn, CaSin], both),
			case("same_digits_sin_first", &[CaSin, Ssn], both),
			case("same_digits_ssn_only", &[Ssn], both),
			case("same_digits_sin_only", &[CaSin], both),
			case("repeated_kind", &[Ssn, Ssn], "536-90-4413"),
			case("cards_only", &[CreditCard], mixed),
			case("identifiers_only", &[Ssn, CaSin], mixed),
			case("all_numeric", &[Ssn, CaSin, CreditCard], mixed),
			case("nothing_enabled", &[], mixed),
			// `None` holds the index of a rule scanned elsewhere, such as a custom regex
			rules_case(
				"custom_slots",
				&[None, Some(Ssn), None, Some(CreditCard)],
				mixed,
			),
			rules_case("only_custom_slots", &[None, None], mixed),
			case("card_rule_twice", &[CreditCard, Ssn, CreditCard], mixed),
		],
	);
}

#[test]
fn limits() {
	let numeric = &[Ssn, CaSin, CreditCard, PhoneNumber];
	assert_corpus(
		"limits",
		&[
			case("empty_input", numeric, ""),
			case("long_digit_run", numeric, &"1".repeat(300)),
			case(
				"ssn_after_zero_run",
				numeric,
				&format!("{} 536-90-4413", "0".repeat(100)),
			),
			case(
				"card_after_long_run",
				numeric,
				&format!("{} 4111 1111 1111 1111", "9".repeat(200)),
			),
			// the 256-character run cap falls inside the card
			case(
				"card_across_run_cap",
				numeric,
				&format!("{} 4111 1111 1111 1111", "9".repeat(245)),
			),
			case(
				"ssn_across_run_cap",
				numeric,
				&format!("{} 536-90-4413", "1".repeat(250)),
			),
			case(
				"phone_after_long_run",
				numeric,
				&format!("{}415 555 2671", "1 ".repeat(130)),
			),
			case(
				"phone_across_run_cap",
				numeric,
				&format!("{} 415 555 2671", "1".repeat(240)),
			),
			case("wide_phone_spacing", numeric, "+1   (415)   555   -   2671"),
			case("phone_within_32_bytes", numeric, "+1 (415) 555 - 2671"),
			// 35 bytes with the country code, so only the rest is one number
			case(
				"phone_beyond_32_bytes",
				numeric,
				"+1     (415)     555     -     2671",
			),
			case("seven_word_phone", numeric, "+1 4 1 5 5 5 5 2 6 7 1"),
			case("sixteen_digit_phone_run", numeric, "+1 415 555 2671 0000"),
			case("utf8_after_phone", numeric, "4155552671é"),
			case("repeated_hyphens", numeric, &"-".repeat(300)),
			case("doubled_card_separators", numeric, "4111--1111--1111--1111"),
			case("utf8_before_ssn", numeric, "ñ536-90-4413"),
			case("unicode_letters_around_ssn", numeric, "é536-90-4413é"),
			case("fullwidth_digits", numeric, "５３６-９０-４４１３"),
			case("arabic_indic_digits", numeric, "٥٣٦-٩٠-٤٤١٣"),
			case(
				"json",
				numeric,
				r#"{"ssn":"536-90-4413","sin":"046 454 286","card":"4111111111111111"}"#,
			),
		],
	);
}

#[test]
fn everyday_numbers_and_network_addresses() {
	let rules = [Email, Url, PhoneNumber, Ssn, CaSin, CreditCard];
	let plan = Plan::new(rules.map(Some));
	for input in [
		"2026-12-16T16:22:17.123+05:30",
		"16.12.2026 08:45",
		"allow 198.51.100.192/27",
		"listen [2001:db8::42]:8443",
		"mass = 9.4155550103 kg",
		"<value>0.4111111111111111</value>",
		"card typo 4111111111111112",
	] {
		let case = case(input, &rules, input);
		assert_streams_the_same(&case, &plan, &[Piece::Text(input.to_string())]);
	}

	let input = "2026-12-16: call 202-555-0157 or use sandbox card 4111111111111111.";
	let case = case("phone_and_card_after_date", &rules, input);
	assert_streams_the_same(
		&case,
		&plan,
		&[
			Piece::Text("2026-12-16: call ".to_string()),
			Piece::Match(
				"202-555-0157".to_string(),
				vec![Hit {
					rule: 2,
					range: 17..29,
				}],
			),
			Piece::Text(" or use sandbox card ".to_string()),
			Piece::Match(
				"4111111111111111".to_string(),
				vec![Hit {
					rule: 5,
					range: 50..66,
				}],
			),
			Piece::Text(".".to_string()),
		],
	);
}

#[rstest]
#[case::fullwidth_prefix(PhoneNumber, "９2025550155", None)]
#[case::arabic_suffix(PhoneNumber, "2025550155٤", None)]
#[case::fullwidth_country_code(PhoneNumber, "１4155552671", None)]
#[case::unspaced_prose(PhoneNumber, "电话4155552671号", Some("4155552671"))]
#[case::superscript(PhoneNumber, "4155552671²", Some("4155552671"))]
#[case::extension(PhoneNumber, "4155552671X12", Some("4155552671"))]
#[case::guillemets(Email, "Contact «qa@example.test».", Some("qa@example.test"))]
#[case::curly_quotes(Email, "Contact “qa@example.test”.", Some("qa@example.test"))]
#[case::nonbreaking_space(Email, "Contact\u{a0}qa@example.test", Some("qa@example.test"))]
#[case::ideographic_space(Email, "user\u{3000}qa@example.test", Some("qa@example.test"))]
#[case::combining_mark(
	Email,
	"Contact «e\u{301}quipe@exemple.test».",
	Some("e\u{301}quipe@exemple.test")
)]
fn unicode_boundaries(#[case] kind: Kind, #[case] input: &str, #[case] wanted: Option<&str>) {
	let plan = Plan::new([Some(kind)]);
	let case = case("unicode_boundary", &[kind], input);
	let mut expected = Vec::new();
	if let Some(mailbox_or_number) = wanted {
		let start = input.find(mailbox_or_number).unwrap();
		let end = start + mailbox_or_number.len();
		if start > 0 {
			expected.push(Piece::Text(input[..start].to_string()));
		}
		expected.push(Piece::Match(
			mailbox_or_number.to_string(),
			vec![Hit {
				rule: 0,
				range: start..end,
			}],
		));
		if end < input.len() {
			expected.push(Piece::Text(input[end..].to_string()));
		}
	} else {
		expected.push(Piece::Text(input.to_string()));
	}
	assert_eq!(pieces(&plan, &[input]), expected);
	assert_streams_the_same(&case, &plan, &expected);
}

/// After every push, the scanner keeps at most one run and the context before it, however long
/// the input.
#[test]
fn buffer_stays_bounded_on_long_failed_candidates() {
	// a run is at most 256 characters of up to 4 bytes, plus 2 bytes of left context
	const MOST_BUFFERED: usize = 256 * 4 + 2;
	let plan = Plan::new([Some(Ssn), Some(CaSin), Some(CreditCard)]);
	let inputs = [
		"1".repeat(10_000),
		"1 ".repeat(5_000),
		"4111 1111 1111 1112 ".repeat(500),
		"536-90-4413.".repeat(1_000),
	];
	for input in inputs {
		let mut scanner = plan.scanner();
		let mut most = 0;
		for chunk in input.as_bytes().chunks(64) {
			scanner.push(std::str::from_utf8(chunk).unwrap(), |_| {});
			most = most.max(scanner.buffered());
		}
		scanner.finish(|_| {});
		assert!(
			most <= MOST_BUFFERED,
			"{:?}: buffered {most} bytes",
			&input[..24]
		);
	}
}

struct Case {
	name: &'static str,
	/// The configured rules, in order; `None` for a rule scanned elsewhere.
	rules: Vec<Option<Kind>>,
	input: String,
}

fn case(name: &'static str, kinds: &[Kind], input: &str) -> Case {
	let rules: Vec<_> = kinds.iter().copied().map(Some).collect();
	rules_case(name, &rules, input)
}

fn rules_case(name: &'static str, rules: &[Option<Kind>], input: &str) -> Case {
	Case {
		name,
		rules: rules.to_vec(),
		input: input.to_string(),
	}
}

fn assert_corpus(group: &str, cases: &[Case]) {
	let mut snapshot = String::new();
	for case in cases {
		let plan = Plan::new(case.rules.iter().copied());
		let whole = pieces(&plan, &[&case.input]);
		assert_streams_the_same(case, &plan, &whole);
		render(&mut snapshot, case, &whole);
	}
	insta::assert_snapshot!(group, snapshot);
}

fn assert_streams_the_same(case: &Case, plan: &Plan, whole: &[Piece]) {
	let input = case.input.as_str();
	let reassembled: String = whole
		.iter()
		.map(|piece| match piece {
			Piece::Text(text) | Piece::Match(text, _) => text.as_str(),
		})
		.collect();
	assert_eq!(reassembled, input, "{}: text changed", case.name);
	for split in (0..=input.len()).filter(|&i| input.is_char_boundary(i)) {
		assert_eq!(
			pieces(plan, &[&input[..split], &input[split..]]),
			whole,
			"{}: split at {split}",
			case.name
		);
	}
	let chars: Vec<String> = input.chars().map(String::from).collect();
	let chars: Vec<&str> = chars.iter().map(String::as_str).collect();
	assert_eq!(
		pieces(plan, &chars),
		whole,
		"{}: one char at a time",
		case.name
	);
}

#[derive(Debug, PartialEq, Eq)]
enum Piece {
	Text(String),
	Match(String, Vec<Hit>),
}

/// Events from scanning `chunks`, with neighboring text joined so chunk edges don't show.
fn pieces(plan: &Plan, chunks: &[&str]) -> Vec<Piece> {
	let mut pieces = Vec::new();
	let mut collect = |event: Event<'_>| match event {
		Event::Text(text) => match pieces.last_mut() {
			Some(Piece::Text(previous)) => previous.push_str(text),
			_ => pieces.push(Piece::Text(text.to_string())),
		},
		Event::Match { text, hits } => pieces.push(Piece::Match(text.to_string(), hits.to_vec())),
	};
	let mut scanner = plan.scanner();
	for chunk in chunks {
		scanner.push(chunk, &mut collect);
	}
	scanner.finish(&mut collect);
	pieces
}

fn render(out: &mut String, case: &Case, pieces: &[Piece]) {
	let shown: String = case.input.chars().take(80).collect();
	let more = case.input.len() - shown.len();
	let rules: Vec<String> = case
		.rules
		.iter()
		.map(|rule| rule.map_or_else(|| "Custom".to_string(), |kind| format!("{kind:?}")))
		.collect();
	writeln!(out, "{} [{}]", case.name, rules.join(", ")).unwrap();
	if more == 0 {
		writeln!(out, "  input: {:?}", case.input).unwrap();
	} else {
		writeln!(out, "  input: {shown:?} and {more} more bytes").unwrap();
	}
	let mut matched = false;
	for piece in pieces {
		let Piece::Match(text, hits) = piece else {
			continue;
		};
		matched = true;
		writeln!(out, "  {text:?}").unwrap();
		for hit in hits {
			let kind = case.rules[hit.rule].expect("a custom rule has no builtin hits");
			writeln!(out, "    {kind:?} {:?} rule {}", hit.range, hit.rule).unwrap();
		}
	}
	if !matched {
		writeln!(out, "  no match").unwrap();
	}
	out.push('\n');
}
