use std::ops::Range;

use unicode_ident::is_xid_continue;

use crate::kind::Kind;
use crate::parse::{Before, Grammar, find_all};

pub mod email;
#[cfg(test)]
pub mod fake;
pub mod numeric;
pub mod url;

/// Reads text for the kinds a plan enables.
///
/// The scanner only shows a recognizer part of the stream, so a recognizer must be local: what it
/// reports for a start may depend only on the text from [`Recognizer::before`] bytes before that
/// start onwards. A recognizer keeps no state between calls, and reports a match only once it is
/// decided, whole.
#[derive(Debug)]
pub enum Recognizer {
	/// Identifiers, cards and phone numbers, read in one pass over runs of digit groups.
	Numeric(numeric::Numeric),
	Search(Search),
	/// A stand-in recognizer, to test the scanner apart from the real grammars.
	#[cfg(test)]
	Fake(fake::RegexRecognizer),
}

/// One kind found like a regex search: its grammar is tried at each start that `grammar_at`
/// allows, and scanning resumes where a match stopped reading. See [`find_all`] for how undecided
/// starts are held in a stream.
#[derive(Debug)]
pub struct Search {
	pub kind: Kind,
	/// Bytes before a start that `grammar_at` reads.
	pub before: usize,
	/// The grammar to run from a start, or `None` when no match of the kind can start there.
	pub grammar_at: fn(&str, usize, Before) -> Option<Grammar>,
	/// The first position from `at` on where a match could start or wait for more text, found
	/// from text the kind must contain, such as an `@`. It is only asked where scanning does not
	/// resume, so it may pass over a start that `grammar_at` would refuse there, and every
	/// position it passes over is one where the grammar fails whatever text follows.
	pub next_start: fn(text: &str, at: usize) -> usize,
}

impl Recognizer {
	/// Bytes of text before a candidate start that [`Recognizer::scan`] may read.
	pub const fn before(&self) -> usize {
		match self {
			Self::Numeric(numbers) => numbers.before(),
			Self::Search(search) => search.before,
			#[cfg(test)]
			Self::Fake(fake) => fake.before,
		}
	}

	/// Reports every hit that starts in `from..next`, and returns `next`: the earliest start that
	/// later text could still change. With `finished`, no more text follows, so `next` is the end
	/// of `text`.
	pub fn scan(&self, text: &str, from: usize, finished: bool, found: &mut Vec<Found>) -> usize {
		match self {
			Self::Numeric(numbers) => numbers.scan(text, from, finished, found),
			Self::Search(search) => find_all(search, text, from, finished, found),
			#[cfg(test)]
			Self::Fake(fake) => fake.scan(text, from, finished, found),
		}
	}
}

/// Whether `c` belongs to a word, so a number or `www` right beside it is part of that word.
///
/// The digits of any script are, since they continue the number. Marks such as an emoji's variation
/// selector, and numbers such as the footnote in `536-90-4413²`, are not.
pub fn is_word(c: char) -> bool {
	c.is_alphabetic() || c == '_' || c.is_numeric() && is_xid_continue(c)
}

/// Whether `c` may go on a name in some script: a letter, a mark on one, a digit, or a connector.
///
/// Email domains and URLs share it, so an internationalized domain is read the same in both. It
/// is what Unicode lets an identifier contain, which is close to what a domain may hold and leaves
/// out spaces, punctuation and currency signs.
pub fn continues_name(c: char) -> bool {
	is_xid_continue(c)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
	pub kind: Kind,
	pub range: Range<usize>,
}
