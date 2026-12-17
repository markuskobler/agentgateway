use regex::Regex;
use rstest::rstest;

use super::*;
use crate::parse::LONGEST_UNDECIDED;
use crate::{Event, Kind, Plan};

#[rstest]
#[case::plain("mail ops@example.com now", &["ops@example.com"])]
#[case::subdomains("a.b+c_d-e@mail.example.co.uk", &["a.b+c_d-e@mail.example.co.uk"])]
#[case::trailing_dot("write to ops@example.com.", &["ops@example.com"])]
#[case::digits_in_local_part("mail john.4155552671@example.com now", &["john.4155552671@example.com"])]
#[case::all_atext("a!#$%&'*+-/=?^_`{|}~b@example.com", &["a!#$%&'*+-/=?^_`{|}~b@example.com"])]
#[case::non_ascii("mail jöhn@exämple.com now", &["jöhn@exämple.com"])]
#[case::cjk_around("电话ops@example.com写道", &["电话ops@example.com写道"])]
#[case::specials_around("<a@example.com>, (b@example.com); [c@example.com]", &[
	"a@example.com",
	"b@example.com",
	"c@example.com",
])]
#[case::markdown("[mail](mailto:a@example.com).", &["a@example.com"])]
#[case::path_after("mail john@example.com/secret now", &["john@example.com"])]
#[case::punctuation_after("mail ops@example.com! now", &["ops@example.com"])]
#[case::two("a@x.io, b@y.io", &["a@x.io", "b@y.io"])]
#[case::second_at_in_domain("a@b.com@c.com", &["a@b.com"])]
#[case::second_at_in_local_part("a@b@c.com", &["b@c.com"])]
#[case::leading_dot(".ops@example.com", &[".ops@example.com"])]
#[case::trailing_dot_in_local_part("ops.@example.com", &["ops.@example.com"])]
#[case::double_dot("john..doe@example.com", &["john..doe@example.com"])]
#[case::ellipsis("see...ops@example.com", &["see...ops@example.com"])]
#[case::only_dots("...@example.com", &[])]
#[case::quoted("mail \"john doe\"@example.com now", &["\"john doe\"@example.com"])]
#[case::quoted_specials(r#""a@b,c"@example.com"#, &[r#""a@b,c"@example.com"#])]
#[case::quoted_pair(r#""a\"b\\c"@example.com"#, &[r#""a\"b\\c"@example.com"#])]
#[case::quoted_after_text(r#"x"a"@example.com"#, &[r#""a"@example.com"#])]
#[case::quoted_not_before_at(r#"say "hi" to ops@example.com"#, &["ops@example.com"])]
#[case::empty_quoted(r#"""@example.com"#, &[])]
#[case::quoted_line_break("\"a\nb\"@example.com", &[])]
#[case::ipv4_literal("a@[192.0.2.1]", &["a@[192.0.2.1]"])]
#[case::ipv6_literal("a@[IPv6:2001:db8::1].", &["a@[IPv6:2001:db8::1]"])]
#[case::name_literal("a@[example.com]", &[])]
#[case::bad_ipv4_literal("a@[192.0.2.300]", &[])]
#[case::ipv6_literal_without_tag("a@[2001:db8::1]", &["a@[2001:db8::1]"])]
#[case::internationalized_domain("ops@bücher.example", &["ops@bücher.example"])]
#[case::hindi_domain("ops@उदाहरण.परीक्षा।", &["ops@उदाहरण.परीक्षा"])]
#[case::thai_domain("ops@ตัวอย่าง.ทดสอบ ok", &["ops@ตัวอย่าง.ทดสอบ"])]
#[case::decomposed_domain("ops@bu\u{308}cher.example", &["ops@bu\u{308}cher.example"])]
#[case::decomposed_kana_domain("ops@か\u{3099}.example", &["ops@か\u{3099}.example"])]
#[case::persian_domain_with_joiner("ops@نامه\u{200c}ای.com", &["ops@نامه\u{200c}ای.com"])]
#[case::chinese_comma_after("ops@example.com，然后", &["ops@example.com"])]
#[case::underscore_label("ops@_dmarc.example.com", &["ops@_dmarc.example.com"])]
#[case::hyphens_at_label_edges("ops@-example-.com", &["ops@-example-.com"])]
#[case::no_dot("ops@localhost", &[])]
#[case::empty_label("ops@example..com", &[])]
#[case::no_local_part("@example.com", &[])]
#[case::no_domain("ops@ example.com", &[])]
fn finds(#[case] text: &str, #[case] want: &[&str]) {
	assert_eq!(emails(text), want);
}

/// Parts longer than RFC 5321 allows are still masked whole.
#[rstest]
#[case::long_local_part(format!("{}@example.com", "a".repeat(100)))]
#[case::long_label(format!("a@{}.com", "b".repeat(300)))]
#[case::long_domain(format!("a@b.{}", "c".repeat(300)))]
fn oversized_addresses(#[case] text: String) {
	assert_eq!(emails(&text), [text.as_str()]);
}

/// Text that only a later `@` or dot could make an address is held for a bounded stretch, so a
/// long token does not stall a stream. Past it, the text is no address, and no part of it is one.
#[rstest]
#[case::token_with_no_at(&"aB3-_".repeat(2 * LONGEST_UNDECIDED), "", &[])]
#[case::unclosed_quote(&format!("\"{}", "a".repeat(2 * LONGEST_UNDECIDED)), "", &[])]
#[case::label_with_no_dot(&format!("a@{}", "b".repeat(2 * LONGEST_UNDECIDED)), ".com", &[])]
#[case::local_part_over_the_hold(&"a".repeat(2 * LONGEST_UNDECIDED), "@example.com", &[])]
// 3-byte characters, so the hold limit falls inside one
#[case::multibyte_local_part_over_the_hold(&"電".repeat(LONGEST_UNDECIDED), "@example.com", &[])]
fn streams_hold_a_bounded_stretch(
	#[case] streamed: &str,
	#[case] last: &str,
	#[case] lengths: &[usize],
) {
	let plan = Plan::new([Some(Kind::Email)]);
	let mut scanner = plan.scanner();
	let mut found = Vec::new();
	let mut collect = |event: Event<'_>| {
		if let Event::Match { hits, .. } = event {
			found.extend(hits.iter().map(|hit| hit.range.len()));
		}
	};
	let mut most = 0;
	// 99 bytes end on a boundary of both 1-byte and 3-byte characters
	for chunk in streamed.as_bytes().chunks(99) {
		scanner.push(std::str::from_utf8(chunk).unwrap(), &mut collect);
		most = most.max(scanner.buffered());
	}
	scanner.push(last, &mut collect);
	scanner.finish(&mut collect);
	assert!(most <= LONGEST_UNDECIDED + 100, "buffered {most} bytes");
	assert_eq!(found, lengths);
}

/// An address that only matches more than [`LONGEST_UNDECIDED`] bytes after its start is not
/// found, whether the text arrives whole or in chunks, so no part of it is reported either.
#[test]
fn chunking_does_not_change_a_long_local_part() {
	let plan = Plan::new([Some(Kind::Email)]);
	let text = format!("{}@example.com", "a".repeat(LONGEST_UNDECIDED + 808));
	let chunks: Vec<&str> = text
		.as_bytes()
		.chunks(100)
		.map(|chunk| std::str::from_utf8(chunk).unwrap())
		.collect();
	assert!(ranges(&plan, &[&text]).is_empty());
	assert!(ranges(&plan, &chunks).is_empty());
}

#[test]
fn chunking_does_not_change_a_long_first_domain_label() {
	let plan = Plan::new([Some(Kind::Email)]);
	let prefix = format!("a@{}", "b".repeat(LONGEST_UNDECIDED));
	let text = format!("{prefix}.com");
	assert!(ranges(&plan, &[&text]).is_empty());
	assert!(ranges(&plan, &[&prefix, ".com"]).is_empty());
	// within the hold, a shorter label is found
	let text = format!("a@{}.com", "b".repeat(LONGEST_UNDECIDED / 2));
	let address = 0..text.len();
	let whole = vec![address];
	assert_eq!(ranges(&plan, &[&text]), whole);
	let split = text.len() - ".com".len();
	assert_eq!(ranges(&plan, &[&text[..split], &text[split..]]), whole);
}

/// An address may start right where another ends, with a character that would otherwise continue
/// the first one's run, so a chunk boundary there must not hide it.
#[test]
fn addresses_back_to_back_stream_like_whole_text() {
	let plan = Plan::new([Some(Kind::Email)]);
	let text = "to a@b.example/c@d.example+e@f.example!";
	let whole = ranges(&plan, &[text]);
	assert_eq!(whole, [3..14, 14..26, 26..38]);
	for split in 0..=text.len() {
		assert_eq!(
			ranges(&plan, &[&text[..split], &text[split..]]),
			whole,
			"split at {split}"
		);
	}
	let chars: Vec<String> = text.chars().map(String::from).collect();
	let chars: Vec<&str> = chars.iter().map(String::as_str).collect();
	assert_eq!(ranges(&plan, &chars), whole, "one character at a time");
}

#[test]
fn growing_domain_is_held_whole() {
	let plan = Plan::new([Some(Kind::Email)]);
	let text = format!("a@b.{}", "c".repeat(2 * LONGEST_UNDECIDED));
	let chunks: Vec<&str> = text
		.as_bytes()
		.chunks(100)
		.map(|chunk| std::str::from_utf8(chunk).unwrap())
		.collect();
	let found = ranges(&plan, &chunks);
	assert_eq!(found.len(), 1);
	assert_eq!(found[0], 0..text.len());
}

/// Every short string over small alphabets gives what a regex search for the grammar finds, whole
/// and split at every point. Domain literals are left out, since a regex cannot check their
/// addresses.
#[rstest]
#[case::quoting(&['a', '.', '@', '"', ' ', 'é'], 7)]
#[case::punctuation(&['a', '.', '@', '!', '-', '。'], 6)]
fn matches_a_regex_search(#[case] alphabet: &[char], #[case] longest: u32) {
	let local = r#"[[\x21-\x7e]--[()<>\[\]:;@\\,"]]|[\P{ASCII}&&\p{XID_Continue}]"#;
	let atext = r#"[[\x21-\x7e]--[.()<>\[\]:;@\\,"]]|[\P{ASCII}&&\p{XID_Continue}]"#;
	let quoted = r#""(?:[^\x00-\x08\x0a-\x1f\x7f"\\]|\\[^\x00-\x08\x0a-\x1f\x7f])+""#;
	let regex = Regex::new(&format!(
		r"(?:{quoted}|(?:{local})*(?:{atext})(?:{local})*)@[\w-]+(?:\.[\w-]+)+"
	))
	.unwrap();
	let plan = Plan::new([Some(Kind::Email)]);
	let mut text = String::new();
	for len in 0..=longest {
		for mut n in 0..alphabet.len().pow(len) {
			text.clear();
			for _ in 0..len {
				text.push(alphabet[n % alphabet.len()]);
				n /= alphabet.len();
			}
			let want: Vec<Range<usize>> = regex.find_iter(&text).map(|m| m.range()).collect();
			assert_eq!(ranges(&plan, &[&text]), want, "{text:?}");
			for split in (0..=text.len()).filter(|&i| text.is_char_boundary(i)) {
				assert_eq!(
					ranges(&plan, &[&text[..split], &text[split..]]),
					want,
					"{text:?} split at {split}"
				);
			}
		}
	}
}

fn emails(text: &str) -> Vec<&str> {
	let plan = Plan::new([Some(Kind::Email)]);
	ranges(&plan, &[text])
		.into_iter()
		.map(|range| &text[range])
		.collect()
}

fn ranges(plan: &Plan, chunks: &[&str]) -> Vec<Range<usize>> {
	let mut ranges = Vec::new();
	let mut collect = |event: Event<'_>| {
		if let Event::Match { hits, .. } = event {
			ranges.extend(hits.iter().map(|hit| hit.range.clone()));
		}
	};
	let mut scanner = plan.scanner();
	for chunk in chunks {
		scanner.push(chunk, &mut collect);
	}
	scanner.finish(&mut collect);
	ranges
}
