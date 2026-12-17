use super::*;

#[test]
fn maps_each_kind_to_every_rule_naming_it() {
	// a custom regex holds index 1
	let plan = Plan::new([Some(Kind::CaSin), None, Some(Kind::Ssn), Some(Kind::CaSin)]);
	assert_eq!(plan.rules_for(Kind::CaSin).collect::<Vec<_>>(), [0, 3]);
	assert_eq!(plan.rules_for(Kind::Ssn).collect::<Vec<_>>(), [2]);
	assert_eq!(plan.rules_for(Kind::PhoneNumber).count(), 0);
}

#[test]
fn rules_without_kinds_need_no_recognizers() {
	for plan in [Plan::new([]), Plan::new([None, None])] {
		assert!(plan.recognizers().is_empty());
	}
}

/// Each kind is read once however many rules name it, and numeric kinds share one recognizer.
#[test]
fn reads_each_kind_once() {
	use Kind::*;
	let plan = Plan::new([
		Some(Url),
		Some(Ssn),
		Some(Ssn),
		Some(Email),
		Some(Url),
		Some(CaSin),
	]);
	assert_eq!(read_by(&plan), [vec![Ssn, CaSin], vec![Url], vec![Email]]);
}

/// Phone recognition reads card layouts itself, so enabling phones enables nothing else.
#[test]
fn phones_read_no_other_kind() {
	let plan = Plan::new([Some(Kind::PhoneNumber)]);
	assert_eq!(read_by(&plan), [vec![Kind::PhoneNumber]]);
}

/// The kinds each recognizer reads, in order.
fn read_by(plan: &Plan) -> Vec<Vec<Kind>> {
	plan
		.recognizers()
		.iter()
		.map(|recognizer| match recognizer {
			Recognizer::Numeric(numbers) => {
				let mut kinds: Vec<Kind> = numbers.identifiers.iter().map(|&(kind, _)| kind).collect();
				if numbers.phones {
					kinds.push(Kind::PhoneNumber);
				}
				kinds
			},
			Recognizer::Search(search) => vec![search.kind],
			Recognizer::Fake(_) => unreachable!("Plan::new builds only real recognizers"),
		})
		.collect()
}
