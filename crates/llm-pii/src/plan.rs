use crate::kind::Kind;
use crate::recognizer::numeric::{Numeric, identifiers};
use crate::recognizer::{Recognizer, email, url};
use crate::scanner::{Event, Scanner};

/// Configured rules compiled for scanning, shared by every stream that uses them.
#[derive(Debug)]
pub struct Plan {
	/// The configured rules, in order; `None` for a rule scanned elsewhere.
	rules: Vec<Option<Kind>>,
	/// What reads the text for the kinds the rules name, each kind read by exactly one.
	recognizers: Vec<Recognizer>,
}

impl Plan {
	/// Compiles ordered rules. `None` stands for a rule scanned elsewhere, such as a custom regex;
	/// it keeps its index so hits still refer to the configured order.
	pub fn new(rules: impl IntoIterator<Item = Option<Kind>>) -> Self {
		let rules: Vec<Option<Kind>> = rules.into_iter().collect();
		let mut numbers = Numeric::default();
		let mut searches = Vec::new();
		for (index, &rule) in rules.iter().enumerate() {
			let Some(kind) = rule else {
				continue;
			};
			if rules[..index].contains(&rule) {
				continue;
			}
			match kind {
				Kind::Ssn => numbers.identifiers.push((kind, identifiers::ssn)),
				Kind::CaSin => numbers.identifiers.push((kind, identifiers::sin)),
				Kind::CreditCard => numbers.identifiers.push((kind, identifiers::card)),
				Kind::PhoneNumber => numbers.phones = true,
				Kind::Email => searches.push(Recognizer::Search(email::SEARCH)),
				Kind::Url => searches.push(Recognizer::Search(url::SEARCH)),
			}
		}
		let mut recognizers = Vec::new();
		if !numbers.is_empty() {
			recognizers.push(Recognizer::Numeric(numbers));
		}
		recognizers.extend(searches);
		Self { rules, recognizers }
	}

	/// Scans a complete text.
	pub fn scan(&self, text: &str, mut emit: impl FnMut(Event<'_>)) {
		let mut scanner = self.scanner();
		scanner.push(text, &mut emit);
		scanner.finish(emit);
	}

	/// Starts scanning a stream.
	#[must_use]
	pub fn scanner(&self) -> Scanner<'_> {
		Scanner::new(self)
	}

	/// Rules with the scanner's real recognizers replaced, to test the scanner apart from the
	/// grammars.
	#[cfg(test)]
	pub(crate) fn with_recognizers(
		rules: impl IntoIterator<Item = Option<Kind>>,
		recognizers: impl IntoIterator<Item = Recognizer>,
	) -> Self {
		Self {
			rules: rules.into_iter().collect(),
			recognizers: recognizers.into_iter().collect(),
		}
	}

	/// Indices of the rules that report `kind`, in configured order.
	pub(crate) fn rules_for(&self, kind: Kind) -> impl Iterator<Item = usize> + '_ {
		self
			.rules
			.iter()
			.enumerate()
			.filter(move |&(_, &rule)| rule == Some(kind))
			.map(|(index, _)| index)
	}

	pub(crate) fn recognizers(&self) -> &[Recognizer] {
		&self.recognizers
	}
}

#[cfg(test)]
#[path = "plan_tests.rs"]
mod tests;
