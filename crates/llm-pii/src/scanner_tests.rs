use std::fmt::Write;

use super::*;
use crate::kind::Kind;
use crate::recognizer::Recognizer;
use crate::recognizer::fake::{overlapping_recognizer, regex_recognizer};

#[test]
fn chunking_does_not_change_events() {
	use Kind::*;
	let cases: Vec<Case> = vec![
		(vec![ssn()], vec![Some(Ssn)], "SSN 536-90-4413."),
		(
			vec![ssn()],
			vec![Some(Ssn)],
			"ñ536-90-4413é and 536-90-4413",
		),
		(vec![ssn()], vec![Some(Ssn)], "1536-90-4413 536-90-44131"),
		(
			vec![card()],
			vec![Some(CreditCard)],
			"4008 4111 1111 1111 1111",
		),
		(
			vec![card()],
			vec![Some(CreditCard)],
			"x 4000 4111 1111 1111 1111 and 4111 1111 1111 1111",
		),
		(vec![pairs()], vec![Some(PhoneNumber)], "id:1234567 and 89"),
		(
			chain(),
			vec![Some(Ssn), Some(Email), Some(Url)],
			"é abcdefgh é abc fgh",
		),
		(
			vec![nine_digits()],
			vec![Some(CaSin), None, Some(Ssn), Some(CaSin)],
			"ids 046454286 and 1046454286",
		),
		(
			vec![
				regex_recognizer(r"\b\d{9}\b", [Ssn], 4, 9 + 4),
				card(),
				pairs(),
			],
			vec![Some(Ssn), Some(CreditCard), Some(PhoneNumber)],
			"536904413 4111 1111 1111 1111 77",
		),
		(vec![ssn()], vec![Some(Ssn)], ""),
		(vec![], vec![None], "no builtin rules"),
	];
	for (recognizers, rules, text) in cases {
		let plan = Plan::with_recognizers(rules, recognizers);
		let want = reference(&plan, text);
		let check = |chunks: &[&str], how: &str| {
			assert_eq!(scan_chunks(&plan, text, chunks), want, "{text:?} {how}");
		};
		check(&[text], "whole");
		for split in boundaries(text) {
			check(
				&[&text[..split], &text[split..]],
				&format!("split at {split}"),
			);
		}
		for a in boundaries(text) {
			for b in boundaries(text).filter(|&b| b >= a) {
				check(
					&[&text[..a], "", &text[a..b], &text[b..]],
					&format!("split at {a} and {b}"),
				);
			}
		}
		let chars: Vec<String> = text.chars().map(String::from).collect();
		let chars: Vec<&str> = chars.iter().map(String::as_str).collect();
		check(&chars, "one char at a time");
	}
}

#[test]
fn chunking_does_not_change_events_on_small_inputs() {
	use Kind::*;
	let recognizers = [
		regex_recognizer(r"\b1-1\b", [Ssn], 4, 7),
		regex_recognizer("11", [CaSin], 0, 2),
		overlapping_recognizer("1 1", [CreditCard], 0, 3),
		regex_recognizer("ab", [Email], 0, 2),
		regex_recognizer("bc", [Url], 0, 2),
	];
	let plan = Plan::with_recognizers(
		[
			Some(Ssn),
			Some(CaSin),
			Some(CreditCard),
			Some(Email),
			Some(Url),
		],
		recognizers,
	);
	let alphabet = ['1', '-', ' ', 'a', 'b', 'c'];
	let mut text = String::new();
	for len in 0..=6 {
		for mut n in 0..alphabet.len().pow(len) {
			text.clear();
			for _ in 0..len {
				text.push(alphabet[n % alphabet.len()]);
				n /= alphabet.len();
			}
			let want = reference(&plan, &text);
			for split in boundaries(&text) {
				let got = scan_chunks(&plan, &text, &[&text[..split], &text[split..]]);
				assert_eq!(got, want, "{text:?} split at {split}");
			}
		}
	}
}

#[test]
fn reports_every_rule_for_one_classification() {
	let rules = [Some(Kind::CaSin), None, Some(Kind::Ssn), Some(Kind::CaSin)];
	let plan = Plan::with_recognizers(rules, [nine_digits()]);
	assert_eq!(
		scan_chunks(&plan, "id 046454286", &["id 046454286"]),
		[
			Piece::Text("id ".into()),
			Piece::Match(vec![hit(0, 3..12), hit(2, 3..12), hit(3, 3..12)]),
		]
	);
}

#[test]
fn overlapping_hits_stay_one_group() {
	let plan = Plan::with_recognizers([Some(Kind::CreditCard)], [card()]);
	let text = "4008 4111 1111 1111 1111 ok";
	assert_eq!(
		scan_chunks(&plan, text, &[text]),
		[
			Piece::Match(vec![hit(0, 0..19), hit(0, 5..24)]),
			Piece::Text(" ok".into()),
		]
	);
}

#[test]
fn releases_text_no_path_can_reach() {
	let plan = Plan::with_recognizers([Some(Kind::Ssn)], [ssn()]);
	// the SSN recognizer decides a start once 15 bytes follow it
	assert_eq!(
		events_per_push(&plan, &["nothing to see in this text", " either"]),
		["nothing to s", "ee in t", "his text either"]
	);
}

#[test]
fn holds_a_candidate_until_it_resolves() {
	let plan = Plan::with_recognizers([Some(Kind::CreditCard)], [card()]);
	assert_eq!(
		events_per_push(
			&plan,
			&[
				"Your card is 4111 ",
				"1111 1111 ",
				"1111 and your order ",
				"is ready."
			],
		),
		[
			"",
			"Your ",
			"card is ",
			"[0:4111 1111 1111 1111] a",
			"nd your order is ready.",
		]
	);
}

#[test]
fn buffer_stays_within_reach_on_plain_text() {
	let plan = Plan::with_recognizers([Some(Kind::Ssn)], [ssn()]);
	let mut scanner = plan.scanner();
	for _ in 0..1000 {
		scanner.push("lorem ipsum ", |_| {});
		assert!(scanner.buffered() <= 4 + 15 + "lorem ipsum ".len());
	}
}

/// Recognizers, configured rules and the text to scan.
type Case = (Vec<Recognizer>, Vec<Option<Kind>>, &'static str);

fn ssn() -> Recognizer {
	regex_recognizer(r"\b\d{3}-\d{2}-\d{4}\b", [Kind::Ssn], 4, 11 + 4)
}

fn card() -> Recognizer {
	overlapping_recognizer(r"\b4\d{3}(?: \d{4}){3}\b", [Kind::CreditCard], 4, 19 + 4)
}

/// One classification reported as two kinds, like a 9-digit SSN that is also a SIN.
fn nine_digits() -> Recognizer {
	regex_recognizer(r"\b\d{9}\b", [Kind::Ssn, Kind::CaSin], 4, 9 + 4)
}

fn pairs() -> Recognizer {
	regex_recognizer(r"\d{2}", [Kind::PhoneNumber], 0, 2)
}

/// Overlapping hits from separate recognizers. The kinds only label the patterns.
fn chain() -> Vec<Recognizer> {
	vec![
		regex_recognizer("abc", [Kind::Ssn], 0, 3),
		regex_recognizer("cdef", [Kind::Email], 0, 4),
		regex_recognizer("fgh", [Kind::Url], 0, 3),
	]
}

/// Scanner output with adjacent text joined.
#[derive(Debug, PartialEq, Eq)]
enum Piece {
	Text(String),
	Match(Vec<Hit>),
}

fn hit(rule: usize, range: std::ops::Range<usize>) -> Hit {
	Hit { rule, range }
}

/// The expected pieces of a complete text, without the scanner: each recognizer decides the whole
/// text at once, then transitively overlapping hits become one group.
fn reference(plan: &Plan, text: &str) -> Vec<Piece> {
	let mut hits = Vec::new();
	for recognizer in plan.recognizers() {
		let mut found = Vec::new();
		assert_eq!(recognizer.scan(text, 0, true, &mut found), text.len());
		for found in found {
			hits.extend(
				plan
					.rules_for(found.kind)
					.map(|rule| hit(rule, found.range.clone())),
			);
		}
	}
	hits.sort_unstable_by_key(|hit| (hit.range.start, hit.range.end, hit.rule));
	let mut pieces = Vec::new();
	let mut copied = 0;
	let mut hits = hits.as_slice();
	while let [first, ..] = hits {
		let mut end = first.range.end;
		let len = hits
			.iter()
			.take_while(|hit| {
				let joins = hit.range.start < end;
				if joins {
					end = end.max(hit.range.end);
				}
				joins
			})
			.count();
		push_text(&mut pieces, &text[copied..first.range.start]);
		pieces.push(Piece::Match(hits[..len].to_vec()));
		copied = end;
		hits = &hits[len..];
	}
	push_text(&mut pieces, &text[copied..]);
	pieces
}

/// Scans `chunks` of `text` and checks that each match covers exactly its hits in `text`.
fn scan_chunks(plan: &Plan, text: &str, chunks: &[&str]) -> Vec<Piece> {
	assert_eq!(chunks.concat(), text);
	let mut pieces = Vec::new();
	let mut collect = |event: Event<'_>| match event {
		Event::Text(released) => push_text(&mut pieces, released),
		Event::Match {
			text: covered,
			hits,
		} => {
			let start = hits.iter().map(|hit| hit.range.start).min().unwrap();
			let end = hits.iter().map(|hit| hit.range.end).max().unwrap();
			assert_eq!(covered, &text[start..end], "{hits:?}");
			pieces.push(Piece::Match(hits.to_vec()));
		},
	};
	let mut scanner = plan.scanner();
	for chunk in chunks {
		scanner.push(chunk, &mut collect);
	}
	scanner.finish(&mut collect);
	pieces
}

fn push_text(pieces: &mut Vec<Piece>, text: &str) {
	if text.is_empty() {
		return;
	}
	if let Some(Piece::Text(last)) = pieces.last_mut() {
		last.push_str(text);
	} else {
		pieces.push(Piece::Text(text.to_string()));
	}
}

/// What each push releases, then what `finish` releases, with matches as `[rules:text]`.
fn events_per_push(plan: &Plan, chunks: &[&str]) -> Vec<String> {
	fn render(out: &mut String, event: &Event<'_>) {
		match event {
			Event::Text(text) => out.push_str(text),
			Event::Match { text, hits } => {
				let rules: Vec<String> = hits.iter().map(|hit| hit.rule.to_string()).collect();
				write!(out, "[{}:{text}]", rules.join(",")).unwrap();
			},
		}
	}
	let mut pushes = Vec::new();
	let mut scanner = plan.scanner();
	for chunk in chunks {
		let mut out = String::new();
		scanner.push(chunk, |event| render(&mut out, &event));
		pushes.push(out);
	}
	let mut out = String::new();
	scanner.finish(|event| render(&mut out, &event));
	pushes.push(out);
	pushes
}

fn boundaries(text: &str) -> impl Iterator<Item = usize> + '_ {
	(0..=text.len()).filter(|&i| text.is_char_boundary(i))
}
