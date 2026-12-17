//! A regex standing in for a real adapter, to test the scanner and plan apart from the grammars.

use regex::Regex;

use crate::kind::Kind;
use crate::recognizer::{Found, Recognizer};

/// A regex as a recognizer. `\b` reads one character, up to 4 bytes, on either side.
#[derive(Debug)]
pub struct RegexRecognizer {
	regex: Regex,
	kinds: Vec<Kind>,
	pub before: usize,
	/// Bytes after a start the regex may read: its longest match plus any lookahead.
	after: usize,
	overlapping: bool,
}

pub fn regex_recognizer(
	regex: &str,
	kinds: impl IntoIterator<Item = Kind>,
	before: usize,
	after: usize,
) -> Recognizer {
	Recognizer::Fake(RegexRecognizer {
		regex: Regex::new(regex).unwrap(),
		kinds: kinds.into_iter().collect(),
		before,
		after,
		overlapping: false,
	})
}

pub fn overlapping_recognizer(
	regex: &str,
	kinds: impl IntoIterator<Item = Kind>,
	before: usize,
	after: usize,
) -> Recognizer {
	Recognizer::Fake(RegexRecognizer {
		regex: Regex::new(regex).unwrap(),
		kinds: kinds.into_iter().collect(),
		before,
		after,
		overlapping: true,
	})
}

impl RegexRecognizer {
	pub fn scan(&self, text: &str, mut from: usize, finished: bool, found: &mut Vec<Found>) -> usize {
		let decided = if finished {
			text.len()
		} else {
			text.floor_char_boundary(text.len().saturating_sub(self.after))
		};
		while from < decided {
			let Some(m) = self
				.regex
				.find_at(text, from)
				.filter(|m| m.start() < decided)
			else {
				return decided;
			};
			for &kind in &self.kinds {
				found.push(Found {
					kind,
					range: m.range(),
				});
			}
			from = if self.overlapping {
				m.start() + text[m.start()..].chars().next().unwrap().len_utf8()
			} else {
				m.end()
			};
		}
		from
	}
}
