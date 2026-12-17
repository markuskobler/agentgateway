//! Runs winnow grammars over the text a recognizer has been shown so far.
//!
//! A grammar is anchored: it parses forward from a candidate start and never looks behind it, so a
//! recognizer checks any left context before running one. Until the stream is finished the input is
//! partial, so a grammar that reaches the end of the text asks for more instead of failing, and the
//! recognizer holds that start until more text arrives.
//!
//! A start that asks for more is undecided, in one of two ways:
//!
//! - A growing match: read as complete, the text so far already matches, and more text could only
//!   extend it, as when a URL's path may go on.
//! - A speculative prefix: read as complete, the text so far does not match, and only later text
//!   could make it one, as when a run of letters waits for an `@` or `://`.

use std::ops::Range;

use winnow::Parser;
use winnow::error::{ContextError, ErrMode, ModalResult};
use winnow::stream::{LocatingSlice, Location, Partial, Stream, StreamIsPartial};

use crate::recognizer::{Found, Search};

/// Text a grammar reads. Spans are byte offsets into the whole text, not the candidate.
pub type Input<'i> = Partial<LocatingSlice<&'i str>>;

/// A grammar for one kind of match. It returns the range to report, which may stop short of what
/// it read, as when a URL leaves out trailing punctuation.
pub type Grammar = for<'i> fn(&mut Input<'i>) -> ModalResult<Range<usize>>;

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed<O> {
	/// What the grammar returned, and where it stopped reading.
	Match(O, usize),
	NoMatch,
	/// Only more text can decide: the grammar reached the end of partial input.
	Undecided,
}

/// Runs `grammar` from `start`. Without `finished`, a grammar that reaches the end of `text` leaves
/// the start undecided.
pub fn parse_at<'i, O>(
	text: &'i str,
	start: usize,
	finished: bool,
	mut grammar: impl Parser<Input<'i>, O, ErrMode<ContextError>>,
) -> Parsed<O> {
	let mut input = Partial::new(LocatingSlice::new(text));
	if finished {
		let _ = input.complete();
	}
	let _ = input.next_slice(start);
	match grammar.parse_next(&mut input) {
		Ok(output) => Parsed::Match(output, input.current_token_start()),
		Err(ErrMode::Backtrack(_) | ErrMode::Cut(_)) => Parsed::NoMatch,
		Err(ErrMode::Incomplete(_)) => Parsed::Undecided,
	}
}

/// Runs `grammar` from `start` over text that nothing follows.
pub fn parse_complete<'i, O>(
	text: &'i str,
	start: usize,
	grammar: impl Parser<Input<'i>, O, ErrMode<ContextError>>,
) -> Option<O> {
	match parse_at(text, start, true, grammar) {
		Parsed::Match(output, _) => Some(output),
		Parsed::NoMatch => None,
		Parsed::Undecided => unreachable!("complete input never asks for more"),
	}
}

/// Bytes after a start within which a grammar must match or know it cannot. A candidate that
/// already matches when read as complete is held until it ends; any other is given up.
pub const LONGEST_UNDECIDED: usize = 8192;

/// What comes before a candidate start, as [`find_all`] tells a recognizer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Before {
	/// A match ends at the start, so it may begin the next one whatever text comes before it.
	Resumed,
	/// The recognizer checks the text before the start.
	Text,
}

/// Runs the grammar `search` offers for each start from `from` on, reports its matches, and
/// returns the earliest start that later text could still change.
///
/// Matches do not overlap: like a regex search, scanning resumes where a match stopped reading,
/// and that position may start the next match whatever comes before it. Any other start, `from`
/// included, depends on the text before it, so a call picks up where the last one stopped as if
/// the text had arrived whole.
///
/// An undecided start is held. A growing match is held however long it gets, since releasing its
/// end would leak it. A speculative prefix is held for at most [`LONGEST_UNDECIDED`] bytes so a
/// long token cannot stall the stream. Whole text is read the same way, so a start that needs more
/// than that before it can match is never one, however the text arrives.
pub fn find_all(
	search: &Search,
	text: &str,
	from: usize,
	finished: bool,
	found: &mut Vec<Found>,
) -> usize {
	let kind = search.kind;
	// where the last match ended, and where the matches that lead up to it began
	let mut resume_at = None;
	let mut chain_start = (from, found.len());
	let mut at = from;
	loop {
		if resume_at != Some(at) {
			at = (search.next_start)(text, at);
		}
		let Some(c) = text[at..].chars().next() else {
			break;
		};
		let before = if resume_at == Some(at) {
			Before::Resumed
		} else {
			Before::Text
		};
		let Some(grammar) = (search.grammar_at)(text, at, before) else {
			at += c.len_utf8();
			continue;
		};
		match parse_within_hold(text, at, finished, grammar) {
			Parsed::Match(range, end) => {
				assert!(end > at, "{kind:?} matched nothing at {at}");
				if before == Before::Text {
					chain_start = (at, found.len());
				}
				found.push(Found { kind, range });
				at = end;
				resume_at = Some(end);
			},
			Parsed::NoMatch => at += c.len_utf8(),
			// the next call reads the start as text, so hold the matches that make it one
			Parsed::Undecided
				if before == Before::Resumed && (search.grammar_at)(text, at, Before::Text).is_none() =>
			{
				let (start, matches_before) = chain_start;
				found.truncate(matches_before);
				return start;
			},
			Parsed::Undecided => return at,
		}
	}
	text.len()
}

/// Runs `grammar` from `start`, deciding a speculative prefix from the [`LONGEST_UNDECIDED`] bytes
/// after `start` alone, so the outcome does not depend on how much text has arrived beyond them.
fn parse_within_hold(
	text: &str,
	start: usize,
	finished: bool,
	grammar: Grammar,
) -> Parsed<Range<usize>> {
	let hold_end = start + LONGEST_UNDECIDED;
	if hold_end >= text.len() {
		return parse_at(text, start, finished, grammar);
	}
	let held = &text[..text.floor_char_boundary(hold_end)];
	match parse_at(held, start, false, grammar) {
		Parsed::Undecided if parse_complete(held, start, grammar).is_some() => {
			parse_at(text, start, finished, grammar)
		},
		Parsed::Undecided => Parsed::NoMatch,
		decided => decided,
	}
}

/// Where the run of `in_run` characters that ends at `end` starts, looking back no further than
/// `at`. `None` when the run goes on before `at`, so it starts at a position already passed.
pub fn run_start(text: &str, at: usize, end: usize, in_run: fn(char) -> bool) -> Option<usize> {
	let start = at + text[at..end].trim_end_matches(in_run).len();
	(start > at || !text[..at].ends_with(in_run)).then_some(start)
}
