//! Recognizes addresses by the addr-spec grammar of RFC 5322, as Go's `net/mail.ParseAddress` reads
//! it, with a domain as RFC 5321 delivers to. Where an address breaks a rule but is still plainly
//! an address, it is masked whole rather than leaving part of it in the clear:
//!
//! - The local part is a non-empty quoted string, or atext joined by dots. RFC 6532 lets atext hold
//!   every non-ASCII character, but unquoted text keeps only letters, marks and digits of any
//!   script, so spaces and quotation marks such as `«` or `“` around an address stay outside it.
//!   Leading, trailing and repeated dots are accepted, as Go's permissive atoms accept them.
//! - The domain is a host name of at least two labels, or a domain literal holding an IPv4 or IPv6
//!   address, with or without the `IPv6:` tag. A label is letters, digits, marks, `_` and `-` in
//!   any order, so internationalized names are read in their Unicode form. Go also accepts a single
//!   label, but in text that finds handles and `user@host` notation rather than addresses.
//! - The domain ends before a dot that no label follows, so a sentence's full stop is not part of
//!   it.
//! - Lengths are not limited, so an oversized address is still masked, as long as it matches within
//!   [`LONGEST_UNDECIDED`](crate::parse::LONGEST_UNDECIDED) bytes of its start.
//! - Display names, angle brackets, groups, comments and folding white space around the address
//!   are not read. An address inside them is found on its own.

use std::net::{IpAddr, Ipv6Addr};
use std::ops::Range;

use winnow::Parser;
use winnow::combinator::{alt, delimited, preceded, repeat, separated};
use winnow::error::ModalResult;
use winnow::stream::FindSlice;
use winnow::token::{one_of, take_while};

use crate::kind::Kind;
use crate::parse::{Before, Grammar, Input, run_start};
use crate::recognizer::{Search, continues_name};

/// Email addresses as the module describes. An address starts where scanning resumes or after a
/// character outside the local part, which takes up to 4 bytes.
pub const SEARCH: Search = Search {
	kind: Kind::Email,
	before: 4,
	grammar_at,
	next_start,
};

/// Like a regex search, an address starts at the first character it can: the start of a run of
/// local part characters, or any quote.
fn grammar_at(text: &str, at: usize, before: Before) -> Option<Grammar> {
	let starts_local_part = text[at..].starts_with(is_local)
		&& (before == Before::Resumed || !text[..at].ends_with(is_local));
	(text[at..].starts_with('"') || starts_local_part).then_some(addr_spec)
}

/// An address holds an `@` after its local part, so the next start is a quote, the start of the
/// run of local part characters before an `@`, or the start of the run at the end of the text,
/// which later text may follow with an `@`.
fn next_start(text: &str, at: usize) -> usize {
	let mut from = at;
	while let Some(found) = (&text.as_bytes()[from..]).find_slice((b'@', b'"')) {
		let next = from + found.start;
		if text.as_bytes()[next] == b'"' {
			return next;
		}
		if let Some(start) = run_start(text, at, next, is_local) {
			return start;
		}
		from = next + 1;
	}
	run_start(text, at, text.len(), is_local).unwrap_or(text.len())
}

fn addr_spec(input: &mut Input<'_>) -> ModalResult<Range<usize>> {
	(alt((quoted_string, dotted_atext)), '@', domain)
		.span()
		.parse_next(input)
}

fn dotted_atext(input: &mut Input<'_>) -> ModalResult<()> {
	take_while(1.., is_local)
		.verify(|local: &str| local.contains(is_atext))
		.void()
		.parse_next(input)
}

fn quoted_string(input: &mut Input<'_>) -> ModalResult<()> {
	let quoted_pair = preceded('\\', one_of(|c| is_vchar(c) || is_wsp(c)));
	let content = alt((
		take_while(1.., |c| is_qtext(c) || is_wsp(c)).void(),
		quoted_pair.void(),
	));
	delimited('"', repeat::<_, _, (), _, _>(1.., content), '"').parse_next(input)
}

/// A dot that no label follows is left unread.
fn domain(input: &mut Input<'_>) -> ModalResult<()> {
	let host_name = separated::<_, _, (), _, _, _, _>(2.., take_while(1.., is_label), '.');
	alt((domain_literal, host_name)).parse_next(input)
}

fn domain_literal(input: &mut Input<'_>) -> ModalResult<()> {
	delimited('[', take_while(0.., is_dtext), ']')
		.verify(|dtext: &str| match dtext.strip_prefix("IPv6:") {
			Some(address) => address.parse::<Ipv6Addr>().is_ok(),
			None => dtext.parse::<IpAddr>().is_ok(),
		})
		.void()
		.parse_next(input)
}

fn is_local(c: char) -> bool {
	c == '.' || is_atext(c)
}

/// ASCII atext, or a non-ASCII character that may continue a name.
fn is_atext(c: char) -> bool {
	match c {
		'.' | '(' | ')' | '<' | '>' | '[' | ']' | ':' | ';' | '@' | '\\' | ',' | '"' => false,
		'!'..='~' => true,
		c => !c.is_ascii() && continues_name(c),
	}
}

fn is_label(c: char) -> bool {
	c == '-' || continues_name(c)
}

fn is_qtext(c: char) -> bool {
	is_vchar(c) && !matches!(c, '\\' | '"')
}

fn is_dtext(c: char) -> bool {
	is_vchar(c) && !matches!(c, '[' | ']' | '\\')
}

/// A visible character, counting every non-ASCII one as RFC 6532 does.
const fn is_vchar(c: char) -> bool {
	matches!(c, '!'..='~') || !c.is_ascii()
}

const fn is_wsp(c: char) -> bool {
	matches!(c, ' ' | '\t')
}

#[cfg(test)]
#[path = "email_tests.rs"]
mod tests;
