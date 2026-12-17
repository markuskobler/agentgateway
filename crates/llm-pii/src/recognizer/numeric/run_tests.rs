use super::*;

#[test]
fn parses_groups_and_separators() {
	// text, then the run followed by its groups
	let cases: &[Case] = &[
		(
			"call (415) 555-2671.",
			&["(415) 555-2671", "415", "555", "2671"],
		),
		(
			"+1 (212) 555-0100",
			&["+1 (212) 555-0100", "1", "212", "555", "0100"],
		),
		("x 1.536904413", &["1.536904413", "1", "536904413"]),
		("-0.000088782.", &["0.000088782", "0", "000088782"]),
		// separators that no digit follows stay outside
		("4111 1111 - ok", &["4111 1111", "4111", "1111"]),
		("é536-90-4413é", &["536-90-4413", "536", "90", "4413"]),
		(
			"212\u{a0}555\u{a0}0100",
			&["212\u{a0}555\u{a0}0100", "212", "555", "0100"],
		),
		("212\t555", &["212\t555", "212", "555"]),
		("030/23125014", &["030/23125014", "030", "23125014"]),
		("id:12", &["12", "12"]),
	];
	for (text, want) in cases {
		let NextRun::Found(run) = next_run(text, 0, true) else {
			panic!("{text:?}: no run");
		};
		let mut got = vec![&text[run.range.clone()]];
		got.extend(run.groups.iter().map(|group| &text[group.clone()]));
		assert_eq!(&got, want, "{text:?}");
		assert_eq!(run.cut, None, "{text:?}");
	}
}

#[test]
fn line_breaks_end_a_run() {
	assert_eq!(runs("212 555\n0100"), ["212 555", "0100"]);
	assert_eq!(runs("212 555\r\n0100"), ["212 555", "0100"]);
}

#[test]
fn a_lone_prefix_or_separator_is_not_a_run() {
	assert_eq!(next_run("call + now", 0, true), NextRun::None);
	assert_eq!(next_run("(-.)", 0, true), NextRun::None);
	assert_eq!(runs("a+b (1) c"), ["(1"]);
}

#[test]
fn caps_run_length() {
	let digits = "1".repeat(300);
	let NextRun::Found(run) = next_run(&digits, 0, true) else {
		panic!("no run");
	};
	assert_eq!(
		(run.range.clone(), run.cut),
		(0..MAX_RUN_BYTES, Some(MAX_RUN_BYTES))
	);
	// the rest of the digits form the next run, glued to the first
	let NextRun::Found(rest) = next_run(&digits, run.range.end, true) else {
		panic!("no second run");
	};
	assert_eq!(rest.range, MAX_RUN_BYTES..300);

	let pairs = "1 ".repeat(200);
	let NextRun::Found(run) = next_run(&pairs, 0, true) else {
		panic!("no run");
	};
	assert_eq!(run.cut, Some(MAX_RUN_BYTES));
	assert!(run.range.len() <= MAX_RUN_BYTES);
	assert!(pairs[run.range].ends_with('1'));
}

#[test]
fn separators_cut_at_the_cap_still_cut_the_run() {
	// the budget runs out after one of the two spaces, before the next group
	let text = format!("{}  (415)", "1".repeat(MAX_RUN_BYTES - 2));
	let NextRun::Found(run) = next_run(&text, 0, true) else {
		panic!("no run");
	};
	assert_eq!(
		(run.range, run.cut),
		(0..MAX_RUN_BYTES - 2, Some(MAX_RUN_BYTES))
	);
}

#[test]
fn waits_for_text_that_could_extend_a_run() {
	for text in [
		"4111 1111",
		"4111 1111 ",
		"4111 1111 -",
		"call (",
		"call +",
		"+1",
	] {
		assert!(
			matches!(next_run(text, 0, false), NextRun::Undecided(_)),
			"{text:?} should wait"
		);
	}
	for text in ["4111 1111 x", "4111 1111 -x", "4111 1111\n"] {
		assert!(
			matches!(next_run(text, 0, false), NextRun::Found(_)),
			"{text:?} is decided"
		);
	}
	assert_eq!(next_run("no digits here", 0, false), NextRun::None);
	assert_eq!(next_run("call (", 0, false), NextRun::Undecided(5));
}

#[test]
fn chunking_does_not_change_runs() {
	let cases = [
		"call (415) 555-2671 or +1 (212) 555-0100.",
		"ssn 536-90-4413, sin 046 454 286, card 4111 1111 1111 1111",
		"x 1.536904413 and -0.000088782. done",
		"é536-90-4413é ñ4155552671",
		"212\u{a0}555\u{a0}0100\t646-555-0199\n0100",
		"trailing 4111 1111 - and ( + ",
		"",
	];
	let long = format!("{} {} end", "1".repeat(300), "1 ".repeat(200));
	for text in cases.iter().copied().chain([long.as_str()]) {
		let want = runs_of(text, &[text.len()]);
		for split in (0..=text.len()).filter(|&i| text.is_char_boundary(i)) {
			assert_eq!(
				runs_of(text, &[split, text.len()]),
				want,
				"{text:?} split at {split}"
			);
		}
		let every_char: Vec<usize> = (1..=text.len())
			.filter(|&i| text.is_char_boundary(i))
			.collect();
		assert_eq!(
			runs_of(text, &every_char),
			want,
			"{text:?} one char at a time"
		);
	}
}

#[test]
fn chunking_does_not_change_runs_on_small_inputs() {
	let alphabet = ['1', ' ', '-', '/', '(', '+', 'a', '\n'];
	let mut text = String::new();
	for len in 0..=6 {
		for mut n in 0..alphabet.len().pow(len) {
			text.clear();
			for _ in 0..len {
				text.push(alphabet[n % alphabet.len()]);
				n /= alphabet.len();
			}
			let want = runs_of(&text, &[text.len()]);
			for split in 0..=text.len() {
				assert_eq!(
					runs_of(&text, &[split, text.len()]),
					want,
					"{text:?} split at {split}"
				);
			}
		}
	}
}

type Case = (&'static str, &'static [&'static str]);

#[test]
fn finds_run_starts_like_a_byte_by_byte_search() {
	for byte in 0..=0x7f_u8 {
		for position in 0..70 {
			let filler = "é".repeat(position / 2) + &"x".repeat(position % 2);
			let text = format!("{filler}é{}-é", char::from(byte));
			for at in (0..=text.len()).filter(|&at| text.is_char_boundary(at)) {
				let want = text.as_bytes()[at..]
					.iter()
					.position(|&b| b.is_ascii_digit() || matches!(b, b'+' | b'('))
					.map(|offset| at + offset);
				assert_eq!(find_run_start(&text, at), want, "{text:?} from {at}");
			}
		}
	}
}

/// The text of every run in a complete text.
fn runs(text: &str) -> Vec<&str> {
	let mut found = Vec::new();
	let mut from = 0;
	while let NextRun::Found(run) = next_run(text, from, true) {
		from = run.range.end;
		found.push(&text[run.range]);
	}
	found
}

/// Runs found when the text arrives in prefixes ending at `ends`, keeping only decided runs.
fn runs_of(text: &str, ends: &[usize]) -> Vec<Run> {
	let mut found = Vec::new();
	let mut from = 0;
	for &end in ends {
		let finished = end == text.len();
		loop {
			match next_run(&text[..end], from, finished) {
				NextRun::Found(run) => {
					from = run.range.end;
					found.push(run);
				},
				NextRun::Undecided(start) => {
					assert!(!finished);
					from = start;
					break;
				},
				NextRun::None => {
					from = end;
					break;
				},
			}
		}
	}
	found
}
