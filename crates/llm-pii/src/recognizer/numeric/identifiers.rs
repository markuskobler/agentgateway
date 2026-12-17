//! Identifier and card grammars, and the digit groups, layouts and checks they are built from.
//!
//! Each grammar reads one format from a group that may start a number, wrapped in [`number`] so a
//! match also ends where the number does. The numeric recognizer finds runs of digit groups and
//! tries every enabled grammar at each start, so a grammar needs nothing from the scanner.

use std::ops::Range;

use winnow::Parser;
use winnow::combinator::{alt, not, terminated};
use winnow::error::{ContextError, ErrMode, ModalResult};
use winnow::stream::Range as Occurrences;
use winnow::token::{one_of, take_while};

use super::run::is_digit;
use crate::parse::Input;
use crate::recognizer::is_word;

/// `123-45-6789`, `123.45.6789`, `123 45 6789` or `123456789`.
pub fn ssn(input: &mut Input<'_>) -> ModalResult<Range<usize>> {
	number(
		alt((
			(digits(3), digits(2), digits(4)),
			joined([3, 2, 4], &['-', '.', ' ']),
		))
		.verify(is_assignable_ssn),
	)
	.parse_next(input)
}

/// Whether the SSA could have issued it (POMS RM 10201.035). The 900 series is never assigned, so
/// ITINs are not matched.
fn is_assignable_ssn(&(area, group, serial): &(&str, &str, &str)) -> bool {
	!matches!(area, "000" | "666") && !area.starts_with('9') && group != "00" && serial != "0000"
}

/// `046-454-286`, `046 454 286` or `046454286`.
pub fn sin(input: &mut Input<'_>) -> ModalResult<Range<usize>> {
	number(
		alt((
			(digits(3), digits(3), digits(3)),
			joined([3, 3, 3], &['-', ' ']),
		))
		.take()
		.verify(is_assignable_sin),
	)
	.parse_next(input)
}

/// Luhn-valid and not all zeros. 8 is reserved for business numbers; 0 is kept, the CRA assigns it
/// to individuals.
fn is_assignable_sin(sin: &str) -> bool {
	!sin.starts_with('8') && sin.bytes().any(|b| matches!(b, b'1'..=b'9')) && luhn(sin)
}

/// 13 to 19 digits, or a [card layout](card_layout).
pub fn card(input: &mut Input<'_>) -> ModalResult<Range<usize>> {
	number(
		alt((digits(13..=19).void(), card_layout))
			.take()
			.verify(is_payment_card),
	)
	.parse_next(input)
}

/// Luhn-valid and from an issuer whose numbers start with 1 to 6. Major industry identifiers 7 to
/// 9 and 0 are not payment cards.
fn is_payment_card(card: &str) -> bool {
	card.starts_with(['1', '2', '3', '4', '5', '6']) && luhn(card)
}

/// `4111 1111 1111 1111`, `3782 822463 10005` or `3056 930902 5904`, with a space or hyphen
/// between groups. The two may mix, since a card is no less likely for it and rejecting it would
/// make a card easy to hide. Only the shape: the checksum is [`is_payment_card`]'s to check.
pub fn card_layout(input: &mut Input<'_>) -> ModalResult<()> {
	fn gap(input: &mut Input<'_>) -> ModalResult<char> {
		one_of([' ', '-']).parse_next(input)
	}
	(
		digits(4),
		gap,
		alt((
			(digits(4), gap, digits(4), gap, digits(4)).void(),
			(digits(6), gap, digits(4..=5)).void(),
		)),
	)
		.void()
		.parse_next(input)
}

/// `count` ASCII digits, as many as it allows; a longer group fails at whatever checks its end.
pub fn digits<'i>(
	count: impl Into<Occurrences>,
) -> impl Parser<Input<'i>, &'i str, ErrMode<ContextError>> {
	take_while(count, is_digit)
}

/// Three digit groups of `lengths`, joined by one of `separators` used the same way both times.
pub fn joined<'i>(
	lengths: [usize; 3],
	separators: &'static [char],
) -> impl Parser<Input<'i>, (&'i str, &'i str, &'i str), ErrMode<ContextError>> {
	move |input: &mut Input<'i>| {
		let first = digits(lengths[0]).parse_next(input)?;
		let separator = one_of(separators).parse_next(input)?;
		let (second, _, third) =
			(digits(lengths[1]), separator, digits(lengths[2])).parse_next(input)?;
		Ok((first, second, third))
	}
}

/// The span `grammar` reads, which must end the number.
fn number<'i, O>(
	grammar: impl Parser<Input<'i>, O, ErrMode<ContextError>>,
) -> impl Parser<Input<'i>, Range<usize>, ErrMode<ContextError>> {
	terminated(grammar.span(), ends_number)
}

/// Not followed by a word character, or by a dot and a digit as in `1.5`.
fn ends_number(input: &mut Input<'_>) -> ModalResult<()> {
	not(alt((
		one_of(is_word).void(),
		('.', one_of(is_digit)).void(),
	)))
	.parse_next(input)
}

/// Luhn-valid over the ASCII digits of `number`, ignoring its separators.
fn luhn(number: &str) -> bool {
	let sum: u32 = number
		.bytes()
		.filter(u8::is_ascii_digit)
		.rev()
		.enumerate()
		.map(|(index, digit)| {
			let digit = u32::from(digit - b'0');
			if index % 2 == 1 {
				let doubled = digit * 2;
				if doubled > 9 { doubled - 9 } else { doubled }
			} else {
				digit
			}
		})
		.sum();
	sum.is_multiple_of(10)
}
