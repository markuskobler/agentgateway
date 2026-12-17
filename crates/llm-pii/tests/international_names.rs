//! The same names in email addresses and URLs, which read domains of every script alike.

use std::ops::Range;

use agent_llm_pii::{Event, Kind, Plan};
use rstest::rstest;

/// Text that ends a domain or a URL path: punctuation, currency signs, spaces and emoji.
const AFTER: &[&str] = &[
	"",
	" ",
	" 500",
	"৳500",
	"₹500",
	"€500",
	"฿500",
	"，然后",
	"。",
	"।",
	"، ثم",
	"؟",
	"”",
	"»",
	"\u{a0}ok",
	"\u{200b}ok",
	"☎\u{fe0f}",
];

/// Each name is a domain, then a path segment, query value and fragment of the same script.
#[rstest]
#[case::ascii("example.com", "docs")]
#[case::german("bücher.example", "straße")]
#[case::decomposed_accent("bu\u{308}cher.example", "cafe\u{301}")]
#[case::vietnamese_decomposed("tie\u{302}\u{301}ng.example", "Vie\u{323}\u{302}t")]
#[case::hindi("उदाहरण.परीक्षा", "हिन्दी")]
#[case::bengali("উদাহরণ.বাংলা", "প্রশ্ন")]
#[case::tamil("உதாரணம்.இந்தியா", "தமிழ்")]
#[case::telugu("ఉదాహరణ.భారత్", "తెలుగు")]
#[case::sinhala("උදාහරණ.ලංකා", "ප්\u{200d}රශ්නය")]
#[case::arabic("مثال.إختبار", "صفحة")]
#[case::arabic_vowel_marks("مِثَال.مصر", "كِتَابٌ")]
#[case::arabic_digits("مثال١٢.مصر", "٢٠٢٥")]
#[case::persian_joiner("نامه\u{200c}ای.ایران", "می\u{200c}خواهم")]
#[case::hebrew("דוגמה.ישראל", "שָׁלוֹם")]
#[case::thai("ตัวอย่าง.ไทย", "ที่นี่")]
#[case::lao("ຕົວຢ່າງ.ລາວ", "ຢູ່ນີ້")]
#[case::burmese("ဥပမာ.မြန်မာ", "စာမျက်နှာ")]
#[case::khmer("ឧទាហរណ៍.ខ្មែរ", "ទំព័រ")]
#[case::japanese("例え.テスト", "レフ・トルストイ")]
#[case::japanese_decomposed("か\u{3099}.example", "ハ\u{309a}")]
#[case::chinese("例子.中国", "页面")]
#[case::korean("실례.테스트", "페이지")]
#[case::greek("παράδειγμα.δοκιμή", "σελίδα")]
#[case::cyrillic("пример.испытание", "страница")]
#[case::armenian("օրինակ.հայ", "էջ")]
#[case::georgian("მაგალითი.გე", "გვერდი")]
#[case::ethiopic("ምሳሌ.ኢትዮጵያ", "ገጽ")]
#[case::tibetan("དཔེ\u{f39}ར.example", "བོད\u{f84}")]
fn read_whole_in_emails_and_urls(#[case] domain: &str, #[case] name: &str) {
	for after in AFTER {
		for address in [
			format!("ops@{domain}"),
			format!("https://{domain}"),
			format!("www.{domain}"),
			format!("https://{domain}/{name}?q={name}&r=1#{name}"),
			format!("www.{domain}:8080/{name}/{name}"),
		] {
			let text = format!("see {address}{after}");
			let end = text.len() - after.len();
			assert_found(&text, "see ".len()..end);
		}
	}
}

/// What one match covers, whole, split in two anywhere, and one character at a time.
fn assert_found(text: &str, want: Range<usize>) {
	let want = [want];
	assert_eq!(found(&[text]), want, "{text:?}");
	for split in (0..=text.len()).filter(|&at| text.is_char_boundary(at)) {
		let chunks = [&text[..split], &text[split..]];
		assert_eq!(found(&chunks), want, "{text:?} split at {split}");
	}
	let characters: Vec<&str> = text.split_inclusive(|_: char| true).collect();
	assert_eq!(found(&characters), want, "{text:?} one character at a time");
}

fn found(chunks: &[&str]) -> Vec<Range<usize>> {
	let plan = Plan::new([Some(Kind::Email), Some(Kind::Url)]);
	let mut ranges = Vec::new();
	let mut collect = |event: Event<'_>| {
		if let Event::Match { hits, .. } = event {
			ranges.extend(hits.iter().map(|hit| hit.range.clone()));
		}
	};
	let mut scanner = plan.scanner();
	for chunk in chunks {
		scanner.push(chunk, &mut collect);
	}
	scanner.finish(&mut collect);
	ranges
}
