//! How well phone numbers are told apart from other digits, on text labelled by hand.
//!
//! Each file marks the numbers a reader would call phone numbers. Its snapshot counts exact
//! matches and lists every disagreement, so a grammar change shows what it wins and loses. A
//! disagreement records a gap or an ambiguous format. These synthetic examples measure exact
//! ranges for the included layouts and lookalikes. They do not estimate production accuracy.

use std::fmt::Write;
use std::ops::Range;

use agent_llm_pii::{Event, Kind, Plan};

/// Examples the grammars are tuned against.
#[test]
fn labelled_phones() {
	insta::assert_snapshot!(score(include_str!("labelled_phones.txt")));
}

/// Held-out examples for tracking how the recognizer generalizes.
#[test]
fn holdout_phones() {
	insta::assert_snapshot!(score(include_str!("holdout_phones.txt")));
}

fn score(labelled: &str) -> String {
	let plan = Plan::new([Some(Kind::PhoneNumber)]);
	let (mut right, mut wrong, mut missed) = (0, 0, 0);
	let mut disagreements = String::new();
	let mut open = String::new();
	let mut section = "";
	for line in labelled.lines() {
		if line.is_empty() || line.starts_with("# ") {
			continue;
		}
		if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']'))
			&& name
				.bytes()
				.all(|b| b.is_ascii_lowercase() || b"_0?".contains(&b))
		{
			section = name;
			continue;
		}
		let (text, want) = parse(line);
		let got = phones(&plan, &text);
		let shown: Vec<&str> = got.iter().map(|range| &text[range.clone()]).collect();
		if section == "open" {
			writeln!(open, "  {text:?}: {shown:?}").unwrap();
			continue;
		}
		let exact = got.iter().filter(|range| want.contains(range)).count();
		right += exact;
		wrong += got.len() - exact;
		missed += want.len() - exact;
		if got != want {
			writeln!(disagreements, "  [{section}] {line:?}: {shown:?}").unwrap();
		}
	}
	format!(
		"{right} found, {wrong} wrongly reported, {missed} missed\n\n\
		 disagreements\n{disagreements}\nopen\n{open}"
	)
}

/// The text of a line without its markup, and the ranges marked in it.
fn parse(line: &str) -> (String, Vec<Range<usize>>) {
	let mut text = String::new();
	let mut marked = Vec::new();
	let mut start = 0;
	let mut chars = line.chars();
	while let Some(c) = chars.next() {
		match c {
			'«' => start = text.len(),
			'»' => marked.push(start..text.len()),
			'\\' => match chars.next() {
				Some('t') => text.push('\t'),
				Some('n') => text.push('\n'),
				Some('\\') => text.push('\\'),
				Some('u') => {
					let hex: String = chars.by_ref().skip(1).take_while(|&c| c != '}').collect();
					let code = u32::from_str_radix(&hex, 16).unwrap();
					text.push(char::from_u32(code).unwrap());
				},
				other => panic!("{line:?}: unknown escape {other:?}"),
			},
			c => text.push(c),
		}
	}
	(text, marked)
}

fn phones(plan: &Plan, text: &str) -> Vec<Range<usize>> {
	let mut phones = Vec::new();
	plan.scan(text, |event| {
		if let Event::Match { hits, .. } = event {
			phones.extend(hits.iter().map(|hit| hit.range.clone()));
		}
	});
	phones
}
