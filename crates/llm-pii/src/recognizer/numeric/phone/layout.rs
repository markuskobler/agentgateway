//! How phone numbers are written.
//!
//! The question is whether someone meant these digits as a phone number, not whether a carrier
//! could have assigned it, so the grammars describe layouts and need no numbering plan. An
//! international prefix, an area code in parentheses, a trunk `0` or a familiar national grouping
//! is enough by itself. Other digits, such as `12345678`, are a phone number only after a
//! [label](follows_label) like `Phone:`, and never when they have the layout of something else.

use std::ops::Range;

use winnow::Parser;
use winnow::ascii::Caseless;
use winnow::combinator::{alt, delimited, eof, not, opt, peek, preceded, repeat, separated};
use winnow::error::{ContextError, ErrMode, ModalResult};
use winnow::token::{one_of, take_while};

use crate::parse::{Input, parse_complete};
use crate::recognizer::continues_name;
use crate::recognizer::numeric::identifiers::digits;
use crate::recognizer::numeric::run::is_digit;

/// Bytes before a number searched for a label.
pub const LABEL_WINDOW: usize = 24;

/// Whether `span`, which starts with a digit, `+` or `(` and ends with a digit, is a phone number.
///
/// An [`extension`] may follow it, so a stream must hold the span while one is undecided.
pub fn is_phone(text: &str, span: Range<usize>) -> bool {
	let reads_as = |grammar: fn(&mut Input<'_>) -> ModalResult<()>| {
		parse_complete(&text[..span.end], span.start, grammar).is_some()
	};
	!is_inside_word(text, &span)
		&& (reads_as(formatted)
			|| reads_as(compact) && !follows_identifier_prefix(text, span.start)
			|| reads_as(slashed_area_code) && !text[..span.start].ends_with('/')
			|| follows_label(text, span.start) && reads_as(local))
}

/// A number whose prefix or grouping shows it is a phone number.
fn formatted(input: &mut Input<'_>) -> ModalResult<()> {
	alt((
		whole(international),
		whole(area_code_in_parens),
		whole(trunk_prefixed),
		whole(north_american),
		whole(indian_mobile),
		whole(brazilian),
	))
	.parse_next(input)
}

/// `+44 20 7946 0958`, `+49 (0)30 23125-014`, `0044 20 7946 0958` or, dialed from North America,
/// `011 44 20 7946 0958`.
fn international(input: &mut Input<'_>) -> ModalResult<()> {
	let prefix = alt(("+".void(), ("00", opt(gap)).void(), ("011", gap).void()));
	let area_code = (parenthesized(1..=5), opt(gap));
	let number = (digits(1..), opt(gap), opt(area_code), opt(national)).take();
	preceded(
		prefix,
		// the North American and Russian plans have one length, and any other calling code leaves
		// at least 8 digits
		number.verify(|number: &str| match number.as_bytes()[0] {
			b'0' => false,
			b'1' | b'7' => digit_count(number) == 11,
			_ => digit_count(number) >= 8,
		}),
	)
	.void()
	.parse_next(input)
}

/// `(020) 7946 0958`, `(11) 96123-4567` or, after a trunk prefix, `8 (912) 345-67-89`.
fn area_code_in_parens(input: &mut Input<'_>) -> ModalResult<()> {
	let trunk_prefix = (one_of(['1', '8']), opt(gap));
	let number = (parenthesized(2..=5), opt(gap), national).take();
	preceded(
		opt(trunk_prefix),
		number.verify(|number: &str| digit_count(number) >= 8),
	)
	.void()
	.parse_next(input)
}

/// `020 7946 0958`, `07700 900123`, `0211-12-12` or `01 99 00 12 34`: the `0` most countries dial
/// before an area code.
fn trunk_prefixed(input: &mut Input<'_>) -> ModalResult<()> {
	let sin = (digits(3), gap, digits(3), gap, digits(3));
	preceded(
		(peek('0'), not(other_format), not(whole(sin))),
		(trunk_area_code(1..=5), gap, subscriber(2)),
	)
	.verify(|&(area, _, rest)| {
		let fewest_digits = match area.len() {
			2 => 9,
			3 | 4 => 8,
			// a ZIP+4 and a Brazilian postal code also start with five digits
			_ => 10,
		};
		(fewest_digits..=12).contains(&(area.len() + digit_count(rest)))
	})
	.void()
	.parse_next(input)
}

/// `030/23125014` or `0171 / 392 00 12`, as area codes are often set off in German.
fn slashed_area_code(input: &mut Input<'_>) -> ModalResult<()> {
	let slash = (opt(spaces), '/', opt(spaces));
	whole(
		(trunk_area_code(2..=4), slash, subscriber(2))
			.take()
			.verify(|number: &str| (9..=12).contains(&digit_count(number))),
	)
	.parse_next(input)
}

/// `415-555-2671`, `1 415 555 2671` or `415-5552671`.
fn north_american(input: &mut Input<'_>) -> ModalResult<()> {
	let punctuated = (
		one_of('1'..='9'),
		digits(2),
		opt(')'),
		punctuation,
		digits(3),
		punctuation,
		digits(4),
	);
	// with nothing but spaces, a row of numbers looks the same, so the digits must fit too
	let spaced = (
		north_american_area,
		opt(')'),
		gap,
		one_of('2'..='9'),
		digits(2),
		opt(gap),
		digits(4),
	);
	let after_country_code = ('1', gap, north_american_area, one_of('2'..='9'), digits(6));
	alt((
		whole((opt(('1', gap)), punctuated)),
		whole((opt(('1', gap)), spaced)),
		whole(after_country_code),
	))
	.parse_next(input)
}

/// `98765 43210`.
fn indian_mobile(input: &mut Input<'_>) -> ModalResult<()> {
	(one_of('6'..='9'), digits(4), gap, digits(5))
		.void()
		.parse_next(input)
}

/// `11 96123-4567`, `11 961234567` or `11 2345-6789`.
fn brazilian(input: &mut Input<'_>) -> ModalResult<()> {
	let mobile = ('9', digits(4), opt(punctuation), digits(4)).void();
	let landline = (digits(4), punctuation, digits(4)).void();
	(digits(2), gap, alt((mobile, landline)))
		.void()
		.parse_next(input)
}

/// A national number without separators: `4155552671`, `14155552671`, `9876543210`, `02079460958`
/// or `11961234567`.
fn compact(input: &mut Input<'_>) -> ModalResult<()> {
	let subscriber = || (one_of('2'..='9'), digits(6));
	alt((
		whole((opt('1'), north_american_area, subscriber())),
		whole((one_of('6'..='9'), digits(9))),
		// German mobile numbers have a digit more than other trunk-prefixed numbers
		whole(("01", digits(10))),
		whole(('0', one_of('1'..='9'), digits(8..=9))),
		whole((one_of('1'..='9'), one_of('1'..='9'), '9', digits(8))),
	))
	.parse_next(input)
}

fn north_american_area<'i>(input: &mut Input<'i>) -> ModalResult<&'i str> {
	(one_of('2'..='9'), digits(2)).take().parse_next(input)
}

/// Any grouping a label can make a phone number, such as `555-0199` or `912 34 56 78`.
fn local(input: &mut Input<'_>) -> ModalResult<()> {
	whole(preceded(not(other_format), national)).parse_next(input)
}

/// Layouts that are something else even after a label: an SSN, a ZIP+4, an IPv4 address, or a date
/// written with spaces, with or without a time. Other dates never get here.
fn other_format(input: &mut Input<'_>) -> ModalResult<()> {
	let ssn = (digits(3), gap, digits(2), gap, digits(4));
	let zip_plus_four = (digits(5), '-', digits(4));
	let ip_byte = digits(1..=3).try_map(str::parse::<u8>);
	let ip_address = separated::<_, _, (), _, _, _, _>(4, ip_byte, '.');
	let year = || (alt(("19", "20")), digits(2));
	let year_first = (year(), gap, digits(2), gap, digits(2));
	let year_last = (
		digits(2),
		gap,
		digits(2),
		gap,
		year(),
		not(one_of(is_digit)),
	);
	alt((
		whole(ssn),
		whole(zip_plus_four),
		whole(ip_address),
		(year_first, not(one_of(is_digit))).void(),
		year_last.void(),
	))
	.parse_next(input)
}

/// A first group, usually an area code and followed by any gap, then a [`subscriber`] number.
fn national<'i>(input: &mut Input<'i>) -> ModalResult<&'i str> {
	(digits(1..), opt((gap, subscriber(1))))
		.take()
		.parse_next(input)
}

/// Groups of at least `shortest` digits, joined by spaces and then by hyphens or dots, as in
/// `7946 0958` or `345 67-89`. A space after those ends the number, so it does not run on into the
/// next column.
fn subscriber<'i>(shortest: usize) -> impl Parser<Input<'i>, &'i str, ErrMode<ContextError>> {
	let spaced = separated::<_, _, (), _, _, _, _>(1.., digits(shortest..), spaces);
	let punctuated = repeat::<_, _, (), _, _>(0.., (punctuation, digits(shortest..)).void());
	(spaced, punctuated).take()
}

/// A single `0`, then `rest` more digits.
fn trunk_area_code<'i>(
	rest: impl Into<winnow::stream::Range>,
) -> impl Parser<Input<'i>, &'i str, ErrMode<ContextError>> {
	('0', not('0'), digits(rest)).take()
}

fn parenthesized<'i>(
	count: impl Into<winnow::stream::Range>,
) -> impl Parser<Input<'i>, &'i str, ErrMode<ContextError>> {
	delimited('(', digits(count), ')')
}

/// What may follow a number without a space, as in `4155552671x12` or `4155552671ext.12`.
pub fn extension(input: &mut Input<'_>) -> ModalResult<()> {
	(
		alt((Caseless("ext"), Caseless("x"))),
		opt('.'),
		digits(1..=6),
		not(one_of(|c: char| c.is_ascii_alphanumeric() || c == '_')),
	)
		.void()
		.parse_next(input)
}

/// What joins two groups: spaces, or a hyphen or dot that may have spaces around it.
fn gap(input: &mut Input<'_>) -> ModalResult<()> {
	alt((punctuation, spaces)).parse_next(input)
}

fn punctuation(input: &mut Input<'_>) -> ModalResult<()> {
	(opt(spaces), one_of(['-', '.']), opt(spaces))
		.void()
		.parse_next(input)
}

/// Spaces of any width. A tab separates columns, not groups.
fn spaces(input: &mut Input<'_>) -> ModalResult<()> {
	take_while(1.., |c: char| c.is_whitespace() && c != '\t')
		.void()
		.parse_next(input)
}

/// `grammar`, reading to the end of the span.
fn whole<'i, O>(
	grammar: impl Parser<Input<'i>, O, ErrMode<ContextError>>,
) -> impl Parser<Input<'i>, (), ErrMode<ContextError>> {
	(grammar, eof).void()
}

fn digit_count(number: &str) -> usize {
	number.bytes().filter(u8::is_ascii_digit).count()
}

/// A phone cannot split an ASCII word or a run of digits from several scripts. Letters from
/// scripts written without spaces can appear directly beside it.
fn is_inside_word(text: &str, span: &Range<usize>) -> bool {
	let is_word = |c: char| {
		if c.is_ascii() {
			c.is_ascii_alphanumeric() || c == '_'
		} else {
			c.is_numeric() && !c.is_alphabetic() && continues_name(c)
		}
	};
	text[..span.start].ends_with(is_word)
		|| text[span.end..].starts_with(is_word) && parse_complete(text, span.end, extension).is_none()
}

/// Whether a mark right before `start` makes unseparated digits an identifier or an amount:
/// `INV-4155552671`, `#4155552671` or `$4155552671`.
fn follows_identifier_prefix(text: &str, start: usize) -> bool {
	text[..start].ends_with(['-', '#', '$', '€', '£'])
}

/// Whether a word for a phone introduces the number at `start`, as in `Call me at 12345678` or
/// `{"phone":"12345678"}`. Only words that link the two may come between, so the number in
/// `phone order 12345678` is not a phone number.
///
/// Only [`LABEL_WINDOW`] bytes are read. A stream keeps no more than that, so a word that may
/// begin before the window does not count, wherever the text was split.
fn follows_label(text: &str, start: usize) -> bool {
	const LINKS: &[&str] = &[
		"at", "home", "is", "me", "my", "no", "nr", "number", "office", "on", "us", "work",
	];
	let window = &text[text.ceil_char_boundary(start.saturating_sub(LABEL_WINDOW))..start];
	let mut words = window.rsplit(|c: char| !c.is_alphanumeric());
	let label = words
		.find(|word| !word.is_empty() && !LINKS.iter().any(|link| word.eq_ignore_ascii_case(link)));
	let is_whole = start < LABEL_WINDOW || words.next().is_some();
	label.is_some_and(|label| is_whole && is_label(label))
}

/// Whether `word` names a phone, alone as in `Tel` or at the end of a key such as `homePhone`,
/// `userPhoneNumber` or `phone2`.
fn is_label(word: &str) -> bool {
	const LABELS: &[&str] = &[
		"call",
		"cell",
		"cellphone",
		"fax",
		"mob",
		"mobile",
		"phone",
		"phonenumber",
		"phones",
		"sms",
		"tel",
		"telefon",
		"telefone",
		"telefonnummer",
		"telefono",
		"telephone",
		"teléfono",
		"tfno",
		"tlf",
		"téléphone",
		"whatsapp",
	];
	let names_phone = |name: &str| LABELS.iter().any(|label| name.eq_ignore_ascii_case(label));
	let key = word.trim_end_matches(|c: char| c.is_ascii_digit());
	let key = key
		.strip_suffix("Number")
		.or_else(|| key.strip_suffix("No"))
		.unwrap_or(key);
	// one letter before the last capital is a product name such as `iPhone`, not a key
	let last_part = key
		.rfind(char::is_uppercase)
		.filter(|&capital| capital > 1 && key[..capital].ends_with(char::is_lowercase))
		.map(|capital| &key[capital..]);
	names_phone(key) || last_part.is_some_and(names_phone)
}

#[cfg(test)]
#[path = "layout_tests.rs"]
mod tests;
