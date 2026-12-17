/// A kind of personal data the scanner can recognize.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
	Ssn,
	CaSin,
	CreditCard,
	PhoneNumber,
	Email,
	Url,
}
