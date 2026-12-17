use crate::kind::Kind;
use crate::parse::{Grammar, parse_complete};
use crate::recognizer::{Found, is_word};
use run::{NextRun, Run, next_run};

pub mod identifiers;
mod phone;
mod run;

/// Bytes in the longest window any kind accepts: a phone number, which spans more bytes than any
/// identifier or card.
const LONGEST_WINDOW: usize = phone::LONGEST_SPAN;

/// The numeric kinds a plan enables, recognized in runs of digit groups. Each run is parsed once
/// for all of them.
#[derive(Debug, Default)]
pub struct Numeric {
	/// Identifier and card grammars, each with the kind it reports.
	pub identifiers: Vec<(Kind, Grammar)>,
	pub phones: bool,
}

impl Numeric {
	pub fn is_empty(&self) -> bool {
		self.identifiers.is_empty() && !self.phones
	}

	/// Bytes read before a window. Two characters decide whether it continues a number: a digit,
	/// or a dot after a digit, both ASCII when they matter. A phone number may also have a label.
	pub const fn before(&self) -> usize {
		if self.phones {
			phone::layout::LABEL_WINDOW
		} else {
			2
		}
	}

	pub fn scan(&self, text: &str, mut from: usize, finished: bool, found: &mut Vec<Found>) -> usize {
		loop {
			match next_run(text, from, finished) {
				NextRun::Found(run)
					if self.phones && !finished && phone::awaits_extension(text, run.range.end) =>
				{
					return run.range.start;
				},
				NextRun::Found(run) => {
					let next = resume_after(text, &run);
					self.recognize(text, &run, next, found);
					from = next;
				},
				NextRun::Undecided(start) => return start,
				NextRun::None => return text.len(),
			}
		}
	}

	/// Reports the enabled kinds in `run` that start before `starts_before`.
	///
	/// Identifiers and cards are tried at every group that does not continue a number, so
	/// overlapping windows are all reported, and a valid card after a rejected prefix in the same
	/// run is still found. A card that overlaps one of the run's phone numbers reads the run
	/// another way and is skipped.
	///
	/// Each grammar in [`identifiers`] also reads where its number ends, from the text after it.
	/// The run is decided, so that text is already here and the grammars can treat their input as
	/// complete.
	fn recognize(&self, text: &str, run: &Run, starts_before: usize, found: &mut Vec<Found>) {
		let phones = if self.phones {
			phone::phones(text, run, starts_before)
		} else {
			Vec::new()
		};
		let starts = run
			.groups
			.iter()
			.map(|group| group.start)
			.take_while(|&start| start < starts_before)
			.filter(|&start| starts_number(text, start));
		for start in starts {
			for &(kind, grammar) in &self.identifiers {
				let Some(range) = parse_complete(text, start, grammar) else {
					continue;
				};
				if kind == Kind::CreditCard
					&& phones
						.iter()
						.any(|phone| phone.start < range.end && range.start < phone.end)
				{
					continue;
				}
				found.push(Found { kind, range });
			}
		}
		found.extend(phones.into_iter().map(|range| Found {
			kind: Kind::PhoneNumber,
			range,
		}));
	}
}

/// Where scanning continues after `run`, and where its windows stop starting.
///
/// A run cut at the length cap goes on in the text after the cut, so a window starting near the
/// cut may cross it. Those windows are left to the next run, which starts at the first of them and
/// sees them whole, including a `+` or `(` written before its first group. Windows starting earlier
/// end before the cut.
fn resume_after(text: &str, run: &Run) -> usize {
	let Some(cut) = run.cut else {
		return run.range.end;
	};
	let resume = run
		.groups
		.iter()
		.map(|group| {
			let prefixed =
				group.start > run.range.start && matches!(text.as_bytes()[group.start - 1], b'+' | b'(');
			group.start - usize::from(prefixed)
		})
		.find(|&start| start + LONGEST_WINDOW > cut)
		.unwrap_or(run.range.end);
	assert!(
		resume > run.range.start,
		"a cut run is longer than any window"
	);
	resume
}

/// Whether a number may start at `start`: not glued to a word character, and not the fraction of
/// a decimal (`1.5`).
fn starts_number(text: &str, start: usize) -> bool {
	let mut before = text[..start].chars().rev();
	match before.next() {
		Some('.') => !before.next().is_some_and(|c| c.is_ascii_digit()),
		Some(c) => !is_word(c),
		None => true,
	}
}

#[cfg(test)]
#[path = "numeric_tests.rs"]
mod tests;
