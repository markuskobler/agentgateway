//! Recognizes email addresses, URLs, identifiers, payment cards and phone numbers in text.
//!
//! The regex guardrail in `agentgateway` decides what to do with a match: mask, reject or audit.
//! This crate only finds the matches, so it has no dependency on gateway configuration types.
//!
//! # How it fits together
//!
//! | Module | Responsibility |
//! |---|---|
//! | `plan` | Holds the configured rules and wires each [`Kind`] to what reads it, in one match. |
//! | `scanner` | Buffers a stream, tracks how far each recognizer has decided, and releases text and groups of overlapping hits in order. |
//! | `parse` | Runs anchored winnow grammars over partial input and drives email and URL searches. |
//! | `recognizer/email`, `recognizer/url` | A grammar for one kind each, searched wherever a match may start. |
//! | `recognizer/numeric` | Reads each run of digit groups once for every numeric kind, trying identifier and card grammars at each group that may start a number. |
//! | `recognizer/numeric/identifiers` | Identifier and card grammars with their checks, and the digit groups and layouts they are built from. |
//! | `recognizer/numeric/phone` | Chooses between phone and card readings of the same digits. |
//! | `recognizer/numeric/phone/layout` | Recognizes phone layouts and labels that identify local numbers. |
//!
//! # Searches and numbers
//!
//! Email addresses and URLs are searched the way a regex finds matches: leftmost first, and
//! scanning resumes where a match ends, so their matches never overlap. Plain Rust finds where a
//! match could start, such as the run before an `@`, and the grammar is run only there.
//!
//! Numbers are read differently, because the same digits can hold more than one value. Every
//! identifier and card grammar is tried at every digit group that may start a number, so
//! `046 454 286 454 004` holds two overlapping SINs, and `046454286` is both an SSN and a SIN.
//! Phone numbers and card layouts are then chosen as one reading of the whole run, since a card's
//! digits are never also a phone number.
//!
//! # Adding a format
//!
//! Wire each new [`Kind`] in [`Plan::new`]. Numeric identifiers use the shared digit-run search.
//! Other formats can follow the email search, which uses a marker required by its grammar to skip
//! ahead to possible starts. Add corpus cases to `tests/corpus.rs` to check whole and streamed input.

mod kind;
mod parse;
mod plan;
mod recognizer;
mod scanner;

pub use kind::Kind;
pub use plan::Plan;
pub use scanner::{Event, Hit, Scanner};
