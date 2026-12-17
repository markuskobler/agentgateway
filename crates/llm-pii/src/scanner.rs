use crate::Plan;
use crate::recognizer::Found;
use std::ops::Range;

/// A confirmed match, in stream byte offsets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
	/// Index of the configured rule that reports it.
	pub rule: usize,
	pub range: Range<usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
	/// Text that no hit touches.
	Text(&'a str),
	/// Transitively overlapping hits, ordered by start, end and rule, and the text they cover.
	Match { text: &'a str, hits: &'a [Hit] },
}

/// Scans one text stream with a plan and emits text and hit groups in stream order.
///
/// The hits do not depend on how the stream is split into chunks; only adjacent text events can be
/// split at chunk boundaries. An email address or URL is found only if its grammar can tell within
/// 8 KiB of its start that it matches, so text such as an 8 KiB run of letters waiting for an `@`
/// is not held longer than that, and an address that only matches later is not found.
///
/// Growing matches and groups of overlapping hits stay buffered until they can be emitted whole.
/// The caller must cap [`Scanner::buffered`] and reject the stream if the cap is exceeded. Call
/// [`Scanner::finish`] only at the actual end of the stream. Calling it at a cut can shorten a match.
pub struct Scanner<'a> {
	plan: &'a Plan,
	/// Largest `Recognizer::before` among the plan's recognizers.
	before: usize,
	buffer: String,
	/// Stream offset of the first byte in `buffer`.
	buffer_start: usize,
	/// Stream offset up to which events were emitted.
	emitted: usize,
	/// Per recognizer, the stream offset of the earliest start it has not decided.
	next: Vec<usize>,
	/// Confirmed hits not yet emitted.
	pending: Vec<Hit>,
	found: Vec<Found>,
}

impl<'a> Scanner<'a> {
	pub(crate) fn new(plan: &'a Plan) -> Self {
		Self {
			before: plan
				.recognizers()
				.iter()
				.map(|recognizer| recognizer.before())
				.max()
				.unwrap_or(0),
			next: vec![0; plan.recognizers().len()],
			plan,
			buffer: String::new(),
			buffer_start: 0,
			emitted: 0,
			pending: Vec::new(),
			found: Vec::new(),
		}
	}

	pub fn push(&mut self, chunk: &str, emit: impl FnMut(Event<'_>)) {
		self.buffer.push_str(chunk);
		self.advance(false, emit);
	}

	/// Releases everything still held, now that no more text follows.
	///
	/// # Panics
	///
	/// Panics if a recognizer breaks its contract, for example by leaving text undecided once
	/// the stream is finished.
	pub fn finish(mut self, emit: impl FnMut(Event<'_>)) {
		self.advance(true, emit);
		assert!(self.pending.is_empty() && self.emitted == self.end());
	}

	/// Bytes currently held, including context kept for recognizers. A caller must cap this; see
	/// [`Scanner`].
	#[must_use]
	pub const fn buffered(&self) -> usize {
		self.buffer.len()
	}

	const fn end(&self) -> usize {
		self.buffer_start + self.buffer.len()
	}

	fn advance(&mut self, finished: bool, emit: impl FnMut(Event<'_>)) {
		self.confirm_hits(finished);
		let frontier = self
			.next
			.iter()
			.copied()
			.min()
			.unwrap_or_else(|| self.end());
		self.release(frontier, emit);
		self.trim(frontier);
	}

	/// Runs each recognizer over the text it has not decided, and expands its hits into rule hits.
	fn confirm_hits(&mut self, finished: bool) {
		for (index, recognizer) in self.plan.recognizers().iter().enumerate() {
			let from = self.next[index] - self.buffer_start;
			let next = recognizer.scan(&self.buffer, from, finished, &mut self.found);
			assert!(
				next >= from
					&& self.buffer.is_char_boundary(next)
					&& (!finished || next == self.buffer.len()),
				"{recognizer:?} returned {next} from {from} in {} bytes",
				self.buffer.len()
			);
			for found in self.found.drain(..) {
				assert!(
					self.plan.rules_for(found.kind).next().is_some()
						&& (from..next).contains(&found.range.start)
						&& found.range.start < found.range.end
						&& found.range.end <= self.buffer.len(),
					"{recognizer:?} reported {found:?} while deciding {from}..{next}"
				);
				let range = found.range.start + self.buffer_start..found.range.end + self.buffer_start;
				self
					.pending
					.extend(self.plan.rules_for(found.kind).map(|rule| Hit {
						rule,
						range: range.clone(),
					}));
			}
			self.next[index] = next + self.buffer_start;
		}
	}

	/// Emits text and complete hit groups before `frontier`, where the next hit could start.
	fn release(&mut self, frontier: usize, mut emit: impl FnMut(Event<'_>)) {
		self
			.pending
			.sort_unstable_by_key(|hit| (hit.range.start, hit.range.end, hit.rule));
		let text = |range: Range<usize>| {
			&self.buffer[range.start - self.buffer_start..range.end - self.buffer_start]
		};
		let mut released = frontier;
		let mut done = 0;
		while done < self.pending.len() {
			let start = self.pending[done].range.start;
			let mut end = self.pending[done].range.end;
			let mut group_end = done + 1;
			while let Some(hit) = self.pending.get(group_end)
				&& hit.range.start < end
			{
				end = end.max(hit.range.end);
				group_end += 1;
			}
			if end > frontier {
				// a later hit could still join this group
				released = released.min(start);
				break;
			}
			if self.emitted < start {
				emit(Event::Text(text(self.emitted..start)));
			}
			emit(Event::Match {
				text: text(start..end),
				hits: &self.pending[done..group_end],
			});
			self.emitted = end;
			done = group_end;
		}
		if self.emitted < released {
			emit(Event::Text(text(self.emitted..released)));
			self.emitted = released;
		}
		self.pending.drain(..done);
	}

	/// Drops text that is emitted and outside every recognizer's left context.
	fn trim(&mut self, frontier: usize) {
		let keep_from = self.emitted.min(frontier.saturating_sub(self.before));
		let cut = self
			.buffer
			.floor_char_boundary(keep_from.saturating_sub(self.buffer_start));
		self.buffer.drain(..cut);
		self.buffer_start += cut;
	}
}

#[cfg(test)]
#[path = "scanner_tests.rs"]
mod tests;
