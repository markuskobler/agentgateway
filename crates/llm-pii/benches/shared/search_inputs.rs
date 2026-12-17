//! Inputs for the email and URL searches, beyond those shared with the regex guardrail benches.

pub const KINDS: &[&str] = &[
	"at_signs",
	"long_local_parts",
	"quoted_unicode",
	"url_punctuation",
];

#[must_use]
pub fn input(kind: &str, size: usize) -> String {
	let unit = match kind {
		"at_signs" => "ping @ops and @team-lead, meet @ 10am, a@b, user@localhost, x@ y, @@ done\n",
		"long_local_parts" => {
			"token aB3-_aB3-_aB3-_aB3-_aB3-_aB3-_aB3-_aB3-_aB3-_aB3-_aB3-_aB3-_aB3-_aB3-_aB3-_ \
			 from first.middle.last.department.team.region.company@mail.example.com\n"
		},
		"quoted_unicode" => {
			"from \"john doe\"@example.com, \"a\\\"b\"@example.org, jöhn@exämple.com and 用户@例子.中国 \
			 say \"hi\" to all\n"
		},
		"url_punctuation" => {
			"see (https://example.com/a). [docs](https://en.wikipedia.org/wiki/Rust_(language)), \
			 www.test.com; mailto:x, ftp:/nope, \"http://a.io/b?c=d&e=f\"!\n"
		},
		_ => unreachable!("unknown kind {kind}"),
	};
	unit.repeat(size.div_ceil(unit.len()))
}
