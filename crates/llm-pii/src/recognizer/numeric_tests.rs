use rstest::rstest;

use super::run::MAX_RUN_BYTES;
use super::*;
use crate::{Event, Hit, Plan};

#[rstest]
#[case::dashed("536-90-4413")]
#[case::spaced("536 90 4413")]
#[case::dotted("536.90.4413")]
#[case::compact("536904413")]
#[case::area_899("899-12-3456")]
#[case::lowest_parts("001-01-0001")]
fn ssn_accepts(#[case] text: &str) {
	assert_eq!(found(&[Kind::Ssn], text), [(Kind::Ssn, text)]);
}

#[rstest]
#[case::area_000("000-12-3456")]
#[case::area_666("666-12-3456")]
#[case::area_900("900-12-3456")]
#[case::area_912("912-34-5678")]
#[case::area_999("999-99-9999")]
#[case::group_00("123-00-4567")]
#[case::serial_0000("123-45-0000")]
#[case::mixed_separators("536-90.4413")]
#[case::no_break_spaces("536\u{a0}90\u{a0}4413")]
#[case::doubled_separators("536--90--4413")]
#[case::five_then_four("12345-6789")]
#[case::three_then_six("123-456789")]
#[case::ten_digits("5369044130")]
fn ssn_rejects(#[case] text: &str) {
	assert_eq!(found(&[Kind::Ssn], text), []);
}

#[rstest]
#[case::spaced("046 454 286")]
#[case::dashed("046-454-286")]
#[case::compact("046454286")]
#[case::temporary_resident("900 000 001")]
#[case::high_digits("987 654 324")]
fn sin_accepts(#[case] text: &str) {
	assert_eq!(found(&[Kind::CaSin], text), [(Kind::CaSin, text)]);
}

#[rstest]
#[case::bad_checksum("046 454 287")]
#[case::business_series("846454288")]
#[case::business_series_spaced("846 454 288")]
#[case::all_zero("000000000")]
#[case::all_zero_spaced("000 000 000")]
#[case::all_zero_dashed("000-000-000")]
#[case::dotted("046.454.286")]
#[case::dash_then_space("046-454 286")]
#[case::space_then_dash("046 454-286")]
#[case::ten_digits("1046454286")]
fn sin_rejects(#[case] text: &str) {
	assert_eq!(found(&[Kind::CaSin], text), []);
}

#[rstest]
#[case::visa_compact("4111111111111111")]
#[case::visa_spaced("4111 1111 1111 1111")]
#[case::visa_hyphenated("4111-1111-1111-1111")]
#[case::mastercard("5555-5555-5555-4444")]
#[case::mastercard_2_series("2223003122003222")]
#[case::amex_compact("378282246310005")]
#[case::amex_spaced("3782 822463 10005")]
#[case::diners_hyphenated("3056-930902-5904")]
#[case::discover_spaced("6011 1111 1111 1117")]
#[case::thirteen_digits("4222222222222")]
#[case::nineteen_digits("4111111111111111110")]
#[case::mixed_separators("4111-1111 1111-1111")]
#[case::amex_mixed_separators("3782 822463-10005")]
fn card_accepts(#[case] text: &str) {
	assert_eq!(found(&[Kind::CreditCard], text), [(Kind::CreditCard, text)]);
}

#[rstest]
#[case::bad_checksum("4111 1111 1111 1112")]
#[case::hyphen_and_dot("4111-1111.1111-1111")]
#[case::dotted("4111.1111.1111.1111")]
#[case::no_break_spaces("4111\u{a0}1111\u{a0}1111\u{a0}1111")]
#[case::four_four_eight("4111 1111 11111111")]
#[case::five_three_four_four("41111 111 1111 1111")]
#[case::twelve_digits("411111111111")]
#[case::twenty_digits("41111111111111111115")]
#[case::starts_with_0("0111111111111119")]
#[case::starts_with_7("7111111111111114")]
#[case::starts_with_9("9111111111111110")]
fn card_rejects(#[case] text: &str) {
	assert_eq!(found(&[Kind::CreditCard], text), []);
}

/// Letters of any script glue a number to a word, and digits of any script continue it. Emoji,
/// footnotes and invisible characters do neither.
#[rstest]
#[case::emoji_with_a_variation_selector("☎\u{fe0f}536-90-4413", true)]
#[case::keycap("1\u{fe0f}\u{20e3}536-90-4413", true)]
#[case::footnote("536-90-4413²", true)]
#[case::zero_width_joiner("\u{200d}536-90-4413", true)]
#[case::accented_letter("é536-90-4413", false)]
#[case::cjk_letter("536-90-4413号", false)]
#[case::underscore("536-90-4413_", false)]
#[case::arabic_digit_before("٣536-90-4413", false)]
#[case::arabic_digit_after("536-90-4413٣", false)]
#[case::fullwidth_digit("５536-90-4413", false)]
#[case::circled_number("①536-90-4413", true)]
#[case::fraction("536-90-4413½", true)]
fn word_characters_around_a_number(#[case] text: &str, #[case] found_ssn: bool) {
	let want = Vec::from_iter(found_ssn.then_some((Kind::Ssn, "536-90-4413")));
	assert_eq!(found(&[Kind::Ssn], text), want);
}

/// The run length cap falls at every offset inside the value or right after it, and the value is
/// still found once, however the text is split.
#[rstest]
#[case::ssn(Kind::Ssn, "536-90-4413")]
#[case::sin(Kind::CaSin, "046 454 286")]
#[case::sin_compact(Kind::CaSin, "046454286")]
#[case::card(Kind::CreditCard, "4111 1111 1111 1111")]
#[case::card_compact(Kind::CreditCard, "4111111111111111")]
#[case::phone(Kind::PhoneNumber, "+1 (415) 555 - 2671")]
#[case::phone_compact(Kind::PhoneNumber, "4155552671")]
fn found_across_the_run_cap(#[case] kind: Kind, #[case] value: &str) {
	let plan = Plan::new([Some(kind)]);
	for offset in 1..=value.len() {
		let text = across_the_cap(value, offset);
		let start = MAX_RUN_BYTES - offset;
		assert_eq!(
			found(&[kind], &text),
			[(kind, value)],
			"cap after {offset} bytes"
		);
		let want = [Hit {
			rule: 0,
			range: start..start + value.len(),
		}];
		for split in 0..=text.len() {
			assert_eq!(
				scan_chunks(&plan, &[&text[..split], &text[split..]]),
				want,
				"cap after {offset} bytes, split at {split}"
			);
		}
	}
}

#[test]
fn reports_ssn_and_sin_for_the_same_digits() {
	assert_eq!(
		found(&[Kind::Ssn, Kind::CaSin], "id 046454286"),
		[(Kind::Ssn, "046454286"), (Kind::CaSin, "046454286")]
	);
	assert_eq!(
		found(&[Kind::Ssn], "id 046454286"),
		[(Kind::Ssn, "046454286")]
	);
	assert_eq!(found(&[], "id 046454286"), []);
}

#[test]
fn rule_order_picks_the_rules_not_the_kinds() {
	let hits = |rules: &[Option<Kind>]| -> Vec<Hit> {
		let plan = Plan::new(rules.iter().copied());
		let mut hits = Vec::new();
		plan.scan("id 046454286", |event| {
			if let Event::Match { hits: group, .. } = event {
				hits.extend_from_slice(group);
			}
		});
		hits
	};
	let at = |rule| Hit { rule, range: 3..12 };
	assert_eq!(
		hits(&[Some(Kind::CaSin), None, Some(Kind::Ssn), Some(Kind::CaSin)]),
		[at(0), at(2), at(3)]
	);
	assert_eq!(hits(&[Some(Kind::Ssn), Some(Kind::CaSin)]), [at(0), at(1)]);
	assert_eq!(hits(&[Some(Kind::CaSin), Some(Kind::Ssn)]), [at(0), at(1)]);
}

#[test]
fn chunking_does_not_change_identifiers() {
	let plan = Plan::new([Some(Kind::Ssn), Some(Kind::CaSin), Some(Kind::CreditCard)]);
	let cases = [
		"SSN: 123-45-6789 or 536-90-4413, SIN 046 454 286 454 004.",
		"x 1.536904413 and 536904413.5 and -0.000088782 then 046454286",
		"é536-90-4413é ñ 536-90-4413 (536.90.4413) +046-454-286",
		"Bond 101.25 2028, 1-536-90-4413, 536-90-4413",
		// a word character glued on the left only shows up in text the scanner already released
		"x536904413 é536-90-4413 then 536-90-4413",
		"card 4008 4111 1111 1111 1111, x 4000 4111 1111 1111 1111 and 378282246310005.",
		"0.4111111111111111 4111111111111111.5 4111-1111 1111-1111 3782 822463 10005",
		"046454286",
	];
	for text in cases {
		let want = scan_chunks(&plan, &[text]);
		assert!(!want.is_empty(), "{text:?} should have hits");
		for split in (0..=text.len()).filter(|&i| text.is_char_boundary(i)) {
			assert_eq!(
				scan_chunks(&plan, &[&text[..split], &text[split..]]),
				want,
				"{text:?} split at {split}"
			);
		}
		let chars: Vec<String> = text.chars().map(String::from).collect();
		let chars: Vec<&str> = chars.iter().map(String::as_str).collect();
		assert_eq!(
			scan_chunks(&plan, &chars),
			want,
			"{text:?} one char at a time"
		);
	}
}

/// What the numeric recognizer reports for a complete text with `kinds` enabled, as slices of it.
fn found<'t>(kinds: &[Kind], text: &'t str) -> Vec<(Kind, &'t str)> {
	let plan = Plan::new(kinds.iter().copied().map(Some));
	let mut found = Vec::new();
	for recognizer in plan.recognizers() {
		assert_eq!(recognizer.scan(text, 0, true, &mut found), text.len());
	}
	found
		.into_iter()
		.map(|found| (found.kind, &text[found.range]))
		.collect()
}

/// `value` preceded by a run of digits that the length cap cuts `offset` bytes into `value`.
fn across_the_cap(value: &str, offset: usize) -> String {
	let digits = MAX_RUN_BYTES - offset - 1;
	format!("{} {value} end", "1".repeat(digits))
}

fn scan_chunks(plan: &Plan, chunks: &[&str]) -> Vec<Hit> {
	let mut hits = Vec::new();
	let mut collect = |event: Event<'_>| {
		if let Event::Match { hits: group, .. } = event {
			hits.extend_from_slice(group);
		}
	};
	let mut scanner = plan.scanner();
	for chunk in chunks {
		scanner.push(chunk, &mut collect);
	}
	scanner.finish(&mut collect);
	hits
}

/// Separators can fill the rest of a run's window, so the length cap falls far beyond the run's
/// last digit.
#[test]
fn separators_fill_the_window_after_a_run() {
	let plan = Plan::new([Some(Kind::Ssn)]);
	let text = format!("1{}536-90-4413", " ".repeat(MAX_RUN_BYTES));
	let start = text.len() - "536-90-4413".len();
	assert_eq!(found(&[Kind::Ssn], &text), [(Kind::Ssn, "536-90-4413")]);
	let want = [Hit {
		rule: 0,
		range: start..text.len(),
	}];
	for split in 0..=text.len() {
		assert_eq!(
			scan_chunks(&plan, &[&text[..split], &text[split..]]),
			want,
			"split at {split}"
		);
	}
}
