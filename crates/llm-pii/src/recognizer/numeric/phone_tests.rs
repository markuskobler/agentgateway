use rstest::rstest;

use std::ops::Range;

use super::{Candidate, Reading, best_reading, is_date, is_decimal};
use crate::recognizer::numeric::run::{NextRun, next_run};

#[rstest]
#[case::year_first("2028-05-05", true)]
#[case::year_first_dotted("2028.05.05", true)]
#[case::day_first("15-11-2028", true)]
#[case::month_first("11-15-2028", true)]
#[case::year_last_dotted("05.11.2028", true)]
#[case::last_century("1999-12-31", true)]
#[case::month_13("2028-13-05", false)]
#[case::day_32("2028-05-32", false)]
#[case::day_00("2028-05-00", false)]
#[case::both_over_12("31-31-2028", false)]
#[case::not_a_century("0211-12-12", false)]
#[case::year_2100("2100-05-05", false)]
#[case::mixed_separators("2028-05.05", false)]
#[case::spaces("2028 05 05", false)]
#[case::short_year("28-05-05", false)]
fn dates(#[case] text: &str, #[case] date: bool) {
	assert_eq!(is_date(text, 0), date);
}

/// Whether the first two groups form a decimal.
#[rstest]
#[case::fraction("1.5", true)]
#[case::zero("0.000088782", true)]
#[case::long_fraction("3.4155552671", true)]
#[case::after_a_space("1 3.5", false)]
#[case::leading_zero("089.1234567", false)]
#[case::dotted_chain("212.555.0100", false)]
#[case::hyphen("1-5", false)]
#[case::two_dots("1..5", false)]
fn decimals(#[case] text: &str, #[case] decimal: bool) {
	let groups = groups(text);
	assert_eq!(is_decimal(text, &groups, 0), decimal);
}

fn groups(text: &str) -> Vec<Range<usize>> {
	let NextRun::Found(run) = next_run(text, 0, true) else {
		panic!("{text:?}: no run");
	};
	run.groups
}

fn phone(words: Range<usize>, digits: usize, range: Range<usize>) -> Candidate {
	Candidate {
		words,
		digits,
		reading: Reading::Phone(range),
	}
}

#[test]
fn best_reading_covers_the_most_digits() {
	let candidates = [
		phone(0..1, 7, 0..8),
		phone(0..2, 10, 0..17),
		phone(1..2, 7, 9..17),
	];
	assert_eq!(best_reading(&candidates, 2), [0..8, 9..17]);
}

#[test]
fn best_reading_uses_the_fewest_numbers_for_the_same_digits() {
	let candidates = [
		phone(0..1, 7, 0..8),
		phone(0..2, 14, 0..17),
		phone(1..2, 7, 9..17),
	];
	assert_eq!(
		best_reading(&candidates, 2),
		vec![Range { start: 0, end: 17 }]
	);
}

#[test]
fn a_card_layout_keeps_its_words_on_a_tie() {
	let card = Candidate {
		words: 0..4,
		digits: 16,
		reading: Reading::Card,
	};
	let candidates = [card, phone(0..4, 16, 0..19)];
	assert_eq!(best_reading(&candidates, 4), [] as [Range<usize>; 0]);
}
