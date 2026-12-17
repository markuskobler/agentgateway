use std::ops::Range;

use regex::Regex;
use rstest::rstest;

use super::*;
use crate::parse::LONGEST_UNDECIDED;
use crate::{Event, Kind, Plan};

#[rstest]
#[case::query("https://example.com?token=abc")]
#[case::fragment("https://example.com#frag")]
#[case::port_and_path("https://example.com:8443/secret/path")]
#[case::localhost("http://localhost:8080/admin")]
#[case::ip("http://10.0.0.1/admin")]
#[case::ipv6("http://[::1]:8080/a")]
#[case::long_port("http://example.com:99999999/a")]
#[case::www_with_port("www.example.com:8080/a?b=c")]
#[case::upper_case("HTTPS://EXAMPLE.COM/A")]
#[case::scheme_and_www("https://www.test.com/a")]
#[case::credentials("https://user:pass@example.com/x")]
#[case::unlisted_tld("https://example.community/secret")]
#[case::cluster_local("http://my-svc.default.svc.cluster.local:8080/admin")]
#[case::unicode_host("https://münchen.de/a")]
#[case::query_brackets("https://example.com/a?q[]=1")]
#[case::asterisk_inside("https://example.com/a*b")]
fn whole_urls(#[case] url: &str) {
	assert_eq!(urls(url), [url]);
}

#[rstest]
#[case::sentence_end("See https://example.com/docs.", &["https://example.com/docs"])]
#[case::question("Is it https://example.com/a?!", &["https://example.com/a"])]
#[case::in_parens("(see https://example.com/a)", &["https://example.com/a"])]
#[case::balanced_parens(
	"https://en.wikipedia.org/wiki/Rust_(language), ok",
	&["https://en.wikipedia.org/wiki/Rust_(language)"],
)]
#[case::markdown_link("see [docs](https://example.com/a_(b)) now", &["https://example.com/a_(b)"])]
#[case::backticks("see `https://example.com/a` ok", &["https://example.com/a"])]
#[case::bold("**https://example.com/a**", &["https://example.com/a"])]
#[case::square_brackets("[https://example.com/a]", &["https://example.com/a"])]
#[case::angle_brackets("<https://example.com/a>", &["https://example.com/a"])]
#[case::json(r#"{"url": "https://example.com/a"}"#, &["https://example.com/a"])]
#[case::single_quotes("['https://a.com','https://b.com']", &["https://a.com", "https://b.com"])]
#[case::several(
	"Visit https://example.com or http://another-site.org or www.test.com",
	&["https://example.com", "http://another-site.org", "www.test.com"],
)]
#[case::w_in_scheme("see news://example.com", &["news://example.com"])]
#[case::www_list("see www.example.com, www2.example.org; ok", &["www.example.com", "www2.example.org"])]
#[case::cjk_around("详见https://example.com/a。然后", &["https://example.com/a"])]
#[case::template("https://example.com/users/{id}", &["https://example.com/users/"])]
#[case::after_an_emoji("➡\u{fe0f}www.example.com", &["www.example.com"])]
#[case::hindi_path("https://example.com/योजना ok", &["https://example.com/योजना"])]
#[case::ascii_scheme_only("http\u{17f}://example.com", &[])]
#[case::no_host("http://", &[])]
#[case::dot_host("https://.", &[])]
#[case::www_inside_word("awww.cute.com", &[])]
#[case::www_then_space("www. test", &[])]
#[case::four_digit_www("www1234.example.com", &[])]
fn finds(#[case] text: &str, #[case] want: &[&str]) {
	assert_eq!(urls(text), want);
}

#[test]
fn oversized_urls() {
	let scheme = format!("{}://example.com", "a".repeat(100));
	assert_eq!(urls(&scheme), [scheme.as_str()]);
	let long = format!("https://example.com/{}", "a".repeat(2 * LONGEST_UNDECIDED));
	assert_eq!(urls(&long), [long.as_str()]);
	let closing = format!("https://example.com/{}", ")".repeat(200_000));
	assert_eq!(urls(&closing), ["https://example.com/"]);
}

/// Prefixes and left context that a chunk boundary can cut.
#[rstest]
#[case::longest_www_prefix("see www123.example.com ok")]
#[case::www_after_word_character("é_www.example.com and www.example.org")]
#[case::scheme_across_chunks("see https://example.com/a), then ftp://b.example")]
#[case::unicode_host("详见https://münchen.de/a。")]
fn streams_like_whole_text(#[case] text: &str) {
	let plan = Plan::new([Some(Kind::Url)]);
	let whole = ranges(&plan, &[text]);
	for split in (0..=text.len()).filter(|&i| text.is_char_boundary(i)) {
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

/// Text that only a later `://` could make a URL is held for a bounded stretch, so a long token
/// does not stall a stream. Past it, the text is no URL, and no part of it is one.
#[rstest]
#[case::token_with_no_scheme_end(&"aB3+.-x-".repeat(LONGEST_UNDECIDED / 4), "://example.com", &[])]
fn streams_hold_a_bounded_stretch(
	#[case] streamed: &str,
	#[case] last: &str,
	#[case] lengths: &[usize],
) {
	let plan = Plan::new([Some(Kind::Url)]);
	let mut scanner = plan.scanner();
	let mut found = Vec::new();
	let mut collect = |event: Event<'_>| {
		if let Event::Match { hits, .. } = event {
			found.extend(hits.iter().map(|hit| hit.range.len()));
		}
	};
	let mut most = 0;
	for chunk in chunks(streamed, 100) {
		scanner.push(chunk, &mut collect);
		most = most.max(scanner.buffered());
	}
	scanner.push(last, &mut collect);
	scanner.finish(&mut collect);
	assert!(most <= LONGEST_UNDECIDED + 100, "buffered {most} bytes");
	assert_eq!(found, lengths);
}

/// A scheme candidate that waits past the hold is given up, but a `www` URL starting inside it is
/// still found.
#[test]
fn url_inside_a_scheme_candidate_past_the_hold() {
	let plan = Plan::new([Some(Kind::Url)]);
	let text = format!("-www.example.com{} ", "x".repeat(2 * LONGEST_UNDECIDED));
	let want = [Range {
		start: 1,
		end: text.len() - 1,
	}];
	assert_eq!(ranges(&plan, &[&text]), want);
	let split = text.len() - 1;
	assert_eq!(ranges(&plan, &[&text[..split], &text[split..]]), want);
	assert_eq!(ranges(&plan, &chunks(&text, 100)), want);
}

/// A URL is held until it ends, however long, so no part of it is released unmasked.
#[test]
fn growing_url_is_held_whole() {
	let plan = Plan::new([Some(Kind::Url)]);
	let text = format!("https://example.com/{}", "a".repeat(2 * LONGEST_UNDECIDED));
	let chunks = chunks(&text, 100);
	let found = ranges(&plan, &chunks);
	assert_eq!(found.len(), 1);
	assert_eq!(found[0], 0..text.len());
}

/// Every short string over a small alphabet gives what the reference regex finds, trimmed, whole
/// and split at every point.
#[test]
fn matches_the_reference_regex() {
	let regex = Regex::new(
		r"(?:[a-zA-Z][a-zA-Z0-9+.\-]+://[\p{Alphabetic}\p{N}\[_]|\b[wW]{3}[0-9]{0,3}\.[\p{Alphabetic}\p{N}])[\p{Alphabetic}\p{N}\-._~:/?#\[\]@!$&()*+,;=%]*",
	)
	.unwrap();
	let plan = Plan::new([Some(Kind::Url)]);
	// the Kelvin sign is a letter that folds to `k`, but a scheme is ASCII
	let alphabet = ['w', 'a', ':', '/', '.', ' ', ')', '\u{212A}'];
	let mut text = String::new();
	for len in 0..=6 {
		for mut n in 0..alphabet.len().pow(len) {
			text.clear();
			for _ in 0..len {
				text.push(alphabet[n % alphabet.len()]);
				n /= alphabet.len();
			}
			let want: Vec<Range<usize>> = regex
				.find_iter(&text)
				.map(|m| m.start()..m.start() + trimmed_len(m.as_str()))
				.collect();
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

/// `text` in pieces of at most `size` bytes, cut on character boundaries.
fn chunks(text: &str, size: usize) -> Vec<&str> {
	let mut chunks = Vec::new();
	let mut start = 0;
	while start < text.len() {
		let end = text.floor_char_boundary((start + size).min(text.len()));
		chunks.push(&text[start..end]);
		start = end;
	}
	chunks
}

fn urls(text: &str) -> Vec<&str> {
	let plan = Plan::new([Some(Kind::Url)]);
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
