//! Phone numbers within a run.
//!
//! A run is split into words at whitespace and slashes and read as a sequence of numbers: phone numbers
//! and card layouts. The reading covers the most digits, then uses the fewest numbers, so
//! `415 555 2671 4111 1111 1111 1111` is a phone number and a card rather than a card that starts
//! at `2671`. A card layout is part of the reading whether or not its checksum passes, so a
//! mistyped card never turns into a phone number. Groups that form a date or a decimal belong to
//! no number. [`layout`] decides which spans are phone numbers.

use std::cmp::Reverse;
use std::ops::Range;

use winnow::Parser;
use winnow::combinator::{alt, not, terminated};
use winnow::token::{one_of, take_while};

use super::identifiers::{card_layout, joined};
use super::run::{Run, is_digit};
use crate::parse::{Parsed, parse_at, parse_complete};
use layout::is_phone;

pub mod layout;

/// Bytes in the longest span of words parsed as one number.
pub const LONGEST_SPAN: usize = 32;
const MOST_WORDS: usize = 6;
/// A number shorter than 7 digits is too ambiguous; E.164 allows at most 15.
const DIGITS: Range<usize> = 7..16;

/// The phone numbers in `run` starting before `starts_before`.
pub fn phones(text: &str, run: &Run, starts_before: usize) -> Vec<Range<usize>> {
	let words = Words::new(text, run);
	let mut candidates = Vec::new();
	for first in (0..words.len()).take_while(|&first| words.spans[first].start < starts_before) {
		words.card_layouts(first, &mut candidates);
		words.phones(first, &mut candidates);
	}
	best_reading(&candidates, words.len())
}

/// Whether more text could show that an extension follows a number ending at `end`.
pub fn awaits_extension(text: &str, end: usize) -> bool {
	parse_at(text, end, false, layout::extension) == Parsed::Undecided
}

/// Words of a run read as one number.
#[derive(Debug)]
struct Candidate {
	words: Range<usize>,
	digits: usize,
	reading: Reading,
}

#[derive(Debug)]
enum Reading {
	/// A card layout, valid or not. It reports nothing here, but its words are no phone number.
	Card,
	Phone(Range<usize>),
}

/// The phone numbers in the best reading of a run's `words`, given candidates in order of their
/// first word. The best reading covers the most digits, then uses the fewest numbers; on a tie the
/// earlier candidate wins.
fn best_reading(candidates: &[Candidate], words: usize) -> Vec<Range<usize>> {
	// From each word on: the digits covered and numbers used by the best reading, and the
	// candidate it starts with.
	let mut best = vec![(0, Reverse(0)); words + 1];
	let mut starts_with: Vec<Option<&Candidate>> = vec![None; words];
	let mut before = candidates;
	for first in (0..words).rev() {
		best[first] = best[first + 1];
		let split = before.partition_point(|candidate| candidate.words.start < first);
		for candidate in &before[split..] {
			let (rest_digits, Reverse(rest_numbers)) = best[candidate.words.end];
			let score = (rest_digits + candidate.digits, Reverse(rest_numbers + 1));
			if score > best[first] {
				best[first] = score;
				starts_with[first] = Some(candidate);
			}
		}
		before = &before[..split];
	}

	let mut phones = Vec::new();
	let mut word = 0;
	while word < words {
		let Some(candidate) = starts_with[word] else {
			word += 1;
			continue;
		};
		if let Reading::Phone(range) = &candidate.reading {
			phones.push(range.clone());
		}
		word = candidate.words.end;
	}
	phones
}

/// A run split into words, with the digit groups each word holds.
struct Words<'a> {
	text: &'a str,
	run: &'a Run,
	spans: Vec<Range<usize>>,
	/// The groups in each word, as a range of indexes into `run.groups`.
	groups: Vec<Range<usize>>,
	/// Whether each group belongs to a date or a decimal.
	blocked: Vec<bool>,
}

impl<'a> Words<'a> {
	fn new(text: &'a str, run: &'a Run) -> Self {
		let spans = words(text, run);
		let mut groups = Vec::with_capacity(spans.len());
		let mut next_group = 0;
		for span in &spans {
			let first = next_group;
			while next_group < run.groups.len() && run.groups[next_group].end <= span.end {
				next_group += 1;
			}
			groups.push(first..next_group);
		}
		Self {
			text,
			run,
			spans,
			groups,
			blocked: blocked_groups(text, run),
		}
	}

	fn len(&self) -> usize {
		self.spans.len()
	}

	/// Digits in the groups of words `first..=last`.
	fn digits(&self, first: usize, last: usize) -> usize {
		self.run.groups[self.groups[first].start..self.groups[last].end]
			.iter()
			.map(Range::len)
			.sum()
	}

	/// Adds the card layout at the first group of word `first`, if any, once for each word it may
	/// end with. Card layouts go before the phone numbers at the same word, so a phone number needs
	/// strictly more digits to replace one.
	fn card_layouts(&self, first: usize, candidates: &mut Vec<Candidate>) {
		let Some(layout) = self
			.run
			.groups
			.get(self.groups[first].start)
			.and_then(|group| {
				parse_complete(
					&self.text[..self.run.range.end],
					group.start,
					card_layout.span(),
				)
			})
		else {
			return;
		};
		for last in first..self.len().min(first + 4) {
			let ends_layout = self.run.groups[self.groups[first].start..self.groups[last].end]
				.last()
				.is_some_and(|group| group.end == layout.end);
			if ends_layout {
				candidates.push(Candidate {
					words: first..last + 1,
					digits: self.digits(first, last),
					reading: Reading::Card,
				});
			}
		}
	}

	/// Adds the phone numbers that start at word `first`, shortest first. A span stops growing at
	/// a date or decimal, past [`LONGEST_SPAN`] bytes, [`MOST_WORDS`] words or the most digits a
	/// phone number has.
	fn phones(&self, first: usize, candidates: &mut Vec<Candidate>) {
		for last in first..self.len().min(first + MOST_WORDS) {
			if self.spans[last].end - self.spans[first].start > LONGEST_SPAN {
				break;
			}
			if self.blocked[self.groups[last].clone()].contains(&true) {
				break;
			}
			let digits = self.digits(first, last);
			if digits >= DIGITS.end {
				break;
			}
			if digits < DIGITS.start {
				continue;
			}
			let span = trim(self.text, self.spans[first].start..self.spans[last].end);
			if is_phone(self.text, span.clone()) {
				candidates.push(Candidate {
					words: first..last + 1,
					digits,
					reading: Reading::Phone(span),
				});
			}
		}
	}
}

/// The run split at whitespace and slashes, as byte ranges.
fn words(text: &str, run: &Run) -> Vec<Range<usize>> {
	let mut words = Vec::new();
	let mut start = None;
	for (offset, c) in text[run.range.clone()].char_indices() {
		let at = run.range.start + offset;
		match (c.is_whitespace() || c == '/', start) {
			(true, Some(word_start)) => {
				words.push(word_start..at);
				start = None;
			},
			(false, None) => start = Some(at),
			_ => {},
		}
	}
	if let Some(word_start) = start {
		words.push(word_start..run.range.end);
	}
	words
}

/// The span without leading separators or trailing non-digits. A leading `(` stays only when the
/// span closes it, so `(415 555 2671` reports the digits and `(415) 555-2671` the whole number.
fn trim(text: &str, span: Range<usize>) -> Range<usize> {
	let digits_end = span.start
		+ text[span.clone()]
			.rfind(|c: char| c.is_ascii_digit())
			.expect("a span with digits")
		+ 1;
	let mut start = span.start
		+ text[span]
			.find(|c: char| c.is_ascii_digit() || c == '+' || c == '(')
			.expect("a span with digits");
	if text[start..].starts_with('(') && !text[start..digits_end].contains(')') {
		start += 1;
	}
	start..digits_end
}

/// Marks the groups that belong to a date or a decimal.
fn blocked_groups(text: &str, run: &Run) -> Vec<bool> {
	let groups = &run.groups;
	let mut blocked = vec![false; groups.len()];
	for (index, group) in groups.iter().enumerate() {
		if is_date(&text[..run.range.end], group.start) {
			blocked[index..index + 3].fill(true);
		}
		if is_decimal(text, groups, index) {
			blocked[index..index + 2].fill(true);
		}
	}
	blocked
}

/// Whether a date starts at `start` and fills its groups: `2028-05-05`, `2028.05.05`,
/// `15-11-2028`, `11-15-2028` or `05.11.2028`. The year is 19xx or 20xx, and when it comes last
/// the month and day may come in either order.
fn is_date(run: &str, start: usize) -> bool {
	const SEPARATORS: &[char] = &['-', '.'];
	let date = alt((
		joined([4, 2, 2], SEPARATORS)
			.verify(|&(year, month, day): &(&str, &str, &str)| {
				is_year(year) && is_month(month) && is_day(day)
			})
			.void(),
		joined([2, 2, 4], SEPARATORS)
			.verify(|&(first, second, year): &(&str, &str, &str)| {
				is_year(year) && (is_day(first) && is_month(second) || is_month(first) && is_day(second))
			})
			.void(),
	));
	parse_complete(run, start, terminated(date, not(one_of(is_digit)))).is_some()
}

fn is_year(year: &str) -> bool {
	year.starts_with("19") || year.starts_with("20")
}

fn is_month(month: &str) -> bool {
	month
		.parse()
		.is_ok_and(|month: u32| (1..=12).contains(&month))
}

fn is_day(day: &str) -> bool {
	day.parse().is_ok_and(|day: u32| (1..=31).contains(&day))
}

/// Whether groups `index` and `index + 1` form a decimal such as `1.5` or `0.000088782`: joined by
/// a dot that does not continue into a dotted chain like `212.555.0100` on either side. An integer
/// part with a leading zero, as in `089.1234567`, is a dialing prefix rather than a number.
fn is_decimal(text: &str, groups: &[Range<usize>], index: usize) -> bool {
	let chained_before = index > 0 && &text[groups[index - 1].end..groups[index].start] == ".";
	let run_end = groups.last().expect("a run has a group").end;
	let decimal = (
		take_while(1.., is_digit).verify(|whole: &str| whole == "0" || !whole.starts_with('0')),
		'.',
		take_while(1.., is_digit),
		not(('.', one_of(is_digit))),
	);
	!chained_before && parse_complete(&text[..run_end], groups[index].start, decimal).is_some()
}

#[cfg(test)]
#[path = "phone_tests.rs"]
mod tests;
