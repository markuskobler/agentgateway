use std::ops::Range;

use winnow::Parser;
use winnow::combinator::{opt, preceded, separated};
use winnow::error::ModalResult;
use winnow::token::{one_of, take_while};

use crate::parse::{Input, Parsed, parse_at};

/// Longest run in bytes. It bounds how far ahead a numeric recognizer reads, and so how much of a
/// stream it holds.
pub const MAX_RUN_BYTES: usize = 256;

/// ASCII digit groups joined by separators, the unit every numeric kind is recognized in.
///
/// A run may start with one `+` or `(` and ends at its last digit. The separators between two
/// groups are the text between their ranges, so `1.5` is two groups joined by a dot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
	pub range: Range<usize>,
	pub groups: Vec<Range<usize>>,
	/// Where [`MAX_RUN_BYTES`] stopped reading, when the text after it may continue the run.
	pub cut: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum NextRun {
	Found(Run),
	/// A run may start here, but more text is needed to know where it ends.
	Undecided(usize),
	/// No run starts at or after the search position.
	None,
}

/// Finds the first run starting at or after `from`. Without `finished`, a run that later text
/// could extend is reported as undecided rather than cut short.
pub fn next_run(text: &str, from: usize, finished: bool) -> NextRun {
	let mut at = from;
	while let Some(start) = find_run_start(text, at) {
		let limit = text.floor_char_boundary(text.len().min(start + MAX_RUN_BYTES));
		let capped = limit < text.len();
		match parse_at(&text[..limit], start, finished || capped, run) {
			Parsed::Match(groups, end) => {
				return NextRun::Found(Run {
					range: start..end,
					groups,
					cut: (capped && text[end..limit].chars().all(is_separator)).then_some(limit),
				});
			},
			// a `+` or `(` without a digit
			Parsed::NoMatch => at = start + 1,
			Parsed::Undecided => return NextRun::Undecided(start),
		}
	}
	NextRun::None
}

/// The first ASCII digit, `+` or `(` from `at` on. Blocks are tested whole, without stopping at
/// the first byte, so the compiler can check each block with vector instructions.
fn find_run_start(text: &str, at: usize) -> Option<usize> {
	const BLOCK: usize = 32;
	let starts_run = |b: u8| b.is_ascii_digit() | (b == b'+') | (b == b'(');
	let bytes = &text.as_bytes()[at..];
	let (blocks, _) = bytes.as_chunks::<BLOCK>();
	let skipped = blocks
		.iter()
		.take_while(|block| !block.iter().fold(false, |any, &b| any | starts_run(b)))
		.count();
	let from = skipped * BLOCK;
	bytes[from..]
		.iter()
		.position(|&b| starts_run(b))
		.map(|offset| at + from + offset)
}

/// Digit groups joined by separators, after an optional `+` or `(`. Separators that no digit
/// follows are not part of the run.
fn run(input: &mut Input<'_>) -> ModalResult<Vec<Range<usize>>> {
	preceded(
		opt(one_of(['+', '('])),
		separated(
			1..,
			take_while(1.., is_digit).span(),
			take_while(1.., is_separator),
		),
	)
	.parse_next(input)
}

pub const fn is_digit(c: char) -> bool {
	c.is_ascii_digit()
}

/// Characters that may join digit groups: the phone number candidate set, spaces of every width
/// but no line breaks. Each grammar decides which of them its format uses.
const fn is_separator(c: char) -> bool {
	matches!(
		c,
		'\t' | ' ' | '-' | '.' | '/' | '(' | ')' | '+' | '\u{a0}' | '\u{1680}' | '\u{2000}'
			..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
	)
}

#[cfg(test)]
#[path = "run_tests.rs"]
mod tests;
