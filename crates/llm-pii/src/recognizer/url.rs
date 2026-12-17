use std::ops::Range;

use winnow::Parser;
use winnow::ascii::Caseless;
use winnow::combinator::{alt, peek, preceded};
use winnow::error::{ContextError, ErrMode, ModalResult};
use winnow::stream::FindSlice;
use winnow::token::{one_of, take_while};

use crate::kind::Kind;
use crate::parse::{Before, Grammar, Input, run_start};
use crate::recognizer::{Search, continues_name, is_word};

/// URLs start with a scheme followed by `://` or a host starting with `www`. Trailing punctuation
/// and unbalanced closing brackets are left out, so `(see https://example.com/a).` reports
/// `https://example.com/a`.
///
/// A URL that is still growing stays held however long it gets; the caller bounds that
/// through [`crate::Scanner::buffered`].
///
/// `www` starts a URL only after a character that is not part of a word, which takes up to 4 bytes.
pub const SEARCH: Search = Search {
	kind: Kind::Url,
	before: 4,
	grammar_at,
	next_start,
};

/// Like a regex search, a scheme is tried only from the start of a run of scheme characters, and
/// `www` only at a word boundary.
fn grammar_at(text: &str, at: usize, before: Before) -> Option<Grammar> {
	let previous = text[..at].chars().next_back();
	let scheme = text[at..].starts_with(is_scheme)
		&& (before == Before::Resumed || !previous.is_some_and(is_scheme));
	let www = text[at..].starts_with(['w', 'W']) && !previous.is_some_and(is_word);
	match (scheme, www) {
		(true, true) => Some(scheme_or_www_url),
		(true, false) => Some(scheme_url),
		(false, true) => Some(www_url),
		(false, false) => None,
	}
}

/// A URL starts at a `w`, or at the start of the run of scheme characters before `://`. The run
/// that holds a `w` is tried too, as is a run at the end of the text, or before the start of a
/// `://` there, which later text may still complete.
fn next_start(text: &str, at: usize) -> usize {
	let mut from = at;
	while let Some(found) = (&text.as_bytes()[from..]).find_slice((b'w', b'W', b':')) {
		let next = from + found.start;
		if text.as_bytes()[next] != b':' {
			return run_start(text, at, next, is_scheme).unwrap_or(next);
		}
		let rest = &text[next..];
		if (rest.starts_with("://") || "://".starts_with(rest))
			&& let Some(start) = run_start(text, at, next, is_scheme)
		{
			return start;
		}
		from = next + 1;
	}
	run_start(text, at, text.len(), is_scheme).unwrap_or(text.len())
}

fn scheme_or_www_url(input: &mut Input<'_>) -> ModalResult<Range<usize>> {
	alt((scheme_url, www_url)).parse_next(input)
}

/// `scheme://` and a host character, then the rest of the URL. The scheme starts at the first
/// letter among the scheme characters.
fn scheme_url(input: &mut Input<'_>) -> ModalResult<Range<usize>> {
	let scheme = (
		one_of(|c: char| c.is_ascii_alphabetic()),
		take_while(1.., is_scheme),
	);
	let url = (scheme, "://", peek(one_of(starts_host)), body);
	preceded(
		take_while(0.., |c: char| is_scheme(c) && !c.is_ascii_alphabetic()),
		trimmed(url),
	)
	.parse_next(input)
}

/// `www`, up to three digits, a dot and a host character, then the rest of the URL.
fn www_url(input: &mut Input<'_>) -> ModalResult<Range<usize>> {
	let url = (
		Caseless("www"),
		take_while(0..=3, |c: char| c.is_ascii_digit()),
		'.',
		peek(one_of(char::is_alphanumeric)),
		body,
	);
	trimmed(url).parse_next(input)
}

fn body<'i>(input: &mut Input<'i>) -> ModalResult<&'i str> {
	take_while(0.., is_body).parse_next(input)
}

fn is_scheme(c: char) -> bool {
	c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')
}

/// Whether a host may start with `c`, counting the bracket around an IPv6 address.
fn starts_host(c: char) -> bool {
	c.is_alphanumeric() || matches!(c, '[' | '_')
}

/// Part of a name or number of any script, or ASCII punctuation that RFC 3986 gives a place in a URL. The
/// single quote has one too, but more often ends a quoted URL.
fn is_body(c: char) -> bool {
	const NOT_IN_URLS: [char; 10] = ['"', '\'', '<', '>', '\\', '^', '`', '{', '|', '}'];
	continues_name(c) || c.is_ascii_punctuation() && !NOT_IN_URLS.contains(&c) || c.is_alphanumeric()
}

/// The range of what `url` reads, without its [trailing punctuation](trimmed_len).
fn trimmed<'i, O>(
	url: impl Parser<Input<'i>, O, ErrMode<ContextError>>,
) -> impl Parser<Input<'i>, Range<usize>, ErrMode<ContextError>> {
	url
		.take()
		.with_span()
		.map(|(url, span): (&str, Range<usize>)| span.start..span.start + trimmed_len(url))
}

/// Drops trailing punctuation, and closing brackets that the URL does not open, so a URL keeps
/// `(language)` in `wiki/Rust_(language)` but not the `)` that closes a sentence around it.
fn trimmed_len(url: &str) -> usize {
	let url = url.as_bytes();
	let excess = |open: u8, close: u8| {
		let count = |byte: u8| url.iter().fold(0, |n, &b| n + usize::from(b == byte));
		count(close).saturating_sub(count(open))
	};
	let (mut parens, mut brackets) = (excess(b'(', b')'), excess(b'[', b']'));
	let mut len = url.len();
	loop {
		match url[..len].last() {
			Some(b'.' | b',' | b';' | b':' | b'!' | b'?' | b'*') => {},
			Some(b')') if parens > 0 => parens -= 1,
			Some(b']') if brackets > 0 => brackets -= 1,
			_ => return len,
		}
		len -= 1;
	}
}

#[cfg(test)]
#[path = "url_tests.rs"]
mod tests;
