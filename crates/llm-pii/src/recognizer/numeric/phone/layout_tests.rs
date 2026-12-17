use std::ops::Range;

use rstest::rstest;

use super::{LABEL_WINDOW, is_label, is_phone};
use crate::{Event, Kind, Plan};

#[rstest]
#[case::international("+44 20 7946 0958")]
#[case::international_compact("+442079460958")]
#[case::optional_trunk_zero("+44 (0)20 7946 0958")]
#[case::fictional_north_american("+1 (555) 123-4567")]
#[case::hyphen_after_area_code("+46 8-123 456 78")]
#[case::spaces_then_hyphens("+7 912 345-67-89")]
#[case::shortest_international("+298 211234")]
#[case::double_zero("0044 20 7946 0958")]
#[case::double_zero_apart("00 49 30 23125 014")]
#[case::dialed_from_north_america("011 44 20 7946 0958")]
#[case::delhi_is_not_an_exit_code("011 7929 2598")]
#[case::area_code_in_parens("(415) 555-2671")]
#[case::area_code_closed_only("415) 555-2671")]
#[case::area_code_in_parens_glued("(11)96123-4567")]
#[case::trunk_prefix_before_parens("8 (912) 345-67-89")]
#[case::trunk_prefix("020 7946 0958")]
#[case::trunk_prefix_pairs("01 99 00 12 34")]
#[case::trunk_prefix_compact("07700900123")]
#[case::german_mobile_compact("015123456789")]
#[case::slash_after_area_code("030/23125014")]
#[case::spaced_slash_after_area_code("0171 / 392 00 12")]
#[case::north_american("415-555-2671")]
#[case::north_american_spaced("1 415 555 2671")]
#[case::north_american_compact("4155552671")]
#[case::north_american_two_groups("415-5552671")]
#[case::indian_mobile("98765 43210")]
#[case::indian_mobile_compact("9810012345")]
#[case::brazilian_mobile("11 96123-4567")]
#[case::brazilian_landline("11 2345-6789")]
#[case::narrow_spaces("212\u{202f}555\u{202f}0100")]
fn recognized_by_layout(#[case] text: &str) {
	assert!(is_phone(text, 0..text.len()));
}

#[rstest]
#[case::second_plus("+1 415 +555 2671")]
#[case::plus_inside("415+555+2671")]
#[case::second_parens("(100) (200) (300)")]
#[case::late_parens("415 555 (2671)")]
#[case::doubled_hyphen("415--555--2671")]
#[case::tab_between_columns("212\t555\t0100")]
#[case::plus_and_zero("+0123456789")]
#[case::signed_thousands("+1 234 567")]
#[case::short_international("+5000000")]
#[case::ssn("036-90-4413")]
#[case::sin("046 454 286")]
#[case::spaced_date_and_hour("05 11 2028 10")]
#[case::zip_plus_four("02138-1234")]
#[case::brazilian_postal_code("01310-100")]
#[case::row_of_numbers("415 100 2000")]
#[case::epoch_seconds("1765843200")]
#[case::ipv4("192.168.100.200")]
#[case::amex("378282246310005")]
#[case::space_after_hyphens("030 231-25 014")]
#[case::slashed_date("05/11/2028")]
#[case::slashed_month("012/2028")]
#[case::slashed_tax_number("093/815/08152")]
#[case::slash_without_trunk_prefix("415/5552671")]
#[case::local("12345678")]
#[case::local_exchange("555-0199")]
fn not_recognized_by_layout(#[case] text: &str) {
	assert!(!is_phone(text, 0..text.len()));
}

/// Only the digits are the candidate, so the text around them decides.
#[rstest]
#[case::letters_before("SKU4155552671", false)]
#[case::letters_after("4155552671a", false)]
#[case::underscore("id_4155552671", false)]
#[case::extension("4155552671x12", true)]
#[case::extension_uppercase("4155552671X12", true)]
#[case::extension_spelled_out("4155552671ext.12", true)]
#[case::word_like_an_extension("4155552671xyz", false)]
#[case::extension_without_digits("4155552671x", false)]
#[case::extension_then_letters("4155552671x12b", false)]
#[case::extension_too_long("4155552671x4155552672", false)]
#[case::unspaced_script("电话4155552671号", true)]
#[case::identifier_prefix("INV-4155552671", false)]
#[case::number_sign("#4155552671", false)]
#[case::currency("€4155552671", false)]
#[case::label("Phone: 12345678", true)]
#[case::label_uppercase("TEL 12345678", true)]
#[case::label_snake_case("phone_number=5550199", true)]
#[case::label_in_a_sentence("Call me at 12345678", true)]
#[case::label_and_number("my phone number is 5550199", true)]
#[case::other_word_after_a_label("phone order 12345678", false)]
#[case::label_and_unit("call duration 1234567 ms", false)]
#[case::label_before_a_prefix("Phone #4155552671", true)]
#[case::other_word("Order: 12345678", false)]
#[case::label_after("12345678 phone", false)]
#[case::label_on_the_line_above("Phone\n12345678", true)]
fn decided_by_the_text_around(#[case] text: &str, #[case] phone: bool) {
	let digit = |c: char| c.is_ascii_digit();
	let start = text.find(digit).unwrap();
	let len = text[start..].find(|c| !digit(c));
	let end = len.map_or(text.len(), |len| start + len);
	assert_eq!(is_phone(text, start..end), phone);
}

#[rstest]
#[case::capitals("TEL", true)]
#[case::accent("Teléfono", true)]
#[case::own_capital("WhatsApp", true)]
#[case::key("homePhone", true)]
#[case::key_with_number("userPhoneNumber", true)]
#[case::key_lowercase("phonenumber", true)]
#[case::numbered("phone2", true)]
#[case::microphone("microphone", false)]
#[case::headphones("headphones", false)]
#[case::saxophone("Saxophone", false)]
#[case::iphone("iPhone", false)]
#[case::recall("recall", false)]
#[case::order("orderNumber", false)]
fn labels(#[case] word: &str, #[case] label: bool) {
	assert_eq!(is_label(word), label);
	let text = format!("{word}: 12345678");
	assert_eq!(is_phone(&text, word.len() + 2..text.len()), label);
}

/// A label makes an ambiguous grouping a phone number, but not the layout of something else.
#[rstest]
#[case::eight_digits("1234 5678", true)]
#[case::foreign_pairs("22 12 34 56", true)]
#[case::dotted_groups("912.345.678", true)]
#[case::ip_address("192.168.100.200", false)]
#[case::zip_plus_four("12345-6789", false)]
#[case::ssn("536-90-4413", false)]
#[case::unassigned_ssn("000-12-3456", false)]
#[case::date("05 11 2028", false)]
#[case::date_year_first("2028 11 05", false)]
#[case::date_and_hour("05 11 2028 10", false)]
fn decided_by_layout_after_a_label(#[case] number: &str, #[case] phone: bool) {
	let text = format!("Phone: {number}");
	assert_eq!(is_phone(&text, "Phone: ".len()..text.len()), phone);
}

/// A label counts for the first number after it only.
#[test]
fn a_number_ends_the_reach_of_a_label() {
	let text = "Phone 5550199 12345678";
	assert!(is_phone(text, 6..13));
	assert!(!is_phone(text, 14..22));
}

/// A label at every distance up to past the window is seen the same whole, split anywhere, and
/// with other kinds enabled, though the scanner then buffers different amounts of text.
#[test]
fn labels_do_not_depend_on_chunks_or_other_kinds() {
	let phone = Plan::new([Some(Kind::PhoneNumber)]);
	let all = Plan::new([
		Some(Kind::PhoneNumber),
		Some(Kind::Ssn),
		Some(Kind::Email),
		Some(Kind::Url),
	]);
	for before in ["", "é", "xx ", "micro", "some earlier text, "] {
		for distance in 1..=LABEL_WINDOW + 2 {
			let text = format!("{before}phone{}12345678 end", " ".repeat(distance));
			let start = text.find('1').unwrap();
			// the window must show where the word begins: after another character, or at the start
			// of the stream
			let is_word = before.is_empty() || before.ends_with(' ');
			let seen = is_word && start - before.len() < LABEL_WINDOW;
			let want = Vec::from_iter(seen.then_some(start..start + 8));
			for plan in [&phone, &all] {
				for (split, found) in found_at_every_split(plan, &text) {
					assert_eq!(found, want, "{text:?} split at {split}");
				}
			}
		}
	}
}

/// A stream waits for what may be an extension, so the letters after a number decide the same
/// however they arrive.
#[rstest]
#[case::extension("4155552671x12 end", true)]
#[case::spelled_out("415-555-2671ext.12, end", true)]
#[case::at_the_end("4155552671x12", true)]
#[case::word("4155552671xyz end", false)]
#[case::part_of_a_word("4155552671ext", false)]
#[case::too_long("4155552671x1234567", false)]
fn extensions_do_not_depend_on_chunks(#[case] text: &str, #[case] phone: bool) {
	let end = text.find(['x', 'e']).unwrap();
	let want = Vec::from_iter(phone.then_some(0..end));
	let plan = Plan::new([Some(Kind::PhoneNumber)]);
	for (split, found) in found_at_every_split(&plan, text) {
		assert_eq!(found, want, "{text:?} split at {split}");
	}
}

/// The ranges found in `text` pushed as two chunks, for each place it can be split.
fn found_at_every_split(plan: &Plan, text: &str) -> Vec<(usize, Vec<Range<usize>>)> {
	let splits = (0..=text.len()).filter(|&at| text.is_char_boundary(at));
	splits
		.map(|split| {
			let mut found = Vec::new();
			let mut collect = |event: Event<'_>| {
				if let Event::Match { hits, .. } = event {
					found.extend(hits.iter().map(|hit| hit.range.clone()));
				}
			};
			let mut scanner = plan.scanner();
			scanner.push(&text[..split], &mut collect);
			scanner.push(&text[split..], &mut collect);
			scanner.finish(&mut collect);
			(split, found)
		})
		.collect()
}
