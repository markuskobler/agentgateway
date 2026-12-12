//! Push provider SSE bytes and take client SSE bytes after each read. A frame can yield
//! multiple events. The writer consumes each one before the decoder releases the frame.

use std::borrow::Cow;

use bytes::{Bytes, BytesMut};
use tokio_util::codec::Decoder;

use super::{Drops, Speed, StopReason, Usage, completions, messages};
use crate::parse::sse_decoder::{SseDecoder, SseFrame};

#[cfg(test)]
mod tests;
mod usage;
pub use usage::UsageUpdate;

pub enum Event<'a> {
	Start {
		id: String,
		model: String,
		speed: Option<Speed>,
		service_tier: Option<String>,
	},
	Text(Cow<'a, str>),
	Reasoning(Cow<'a, str>),
	Signature(Cow<'a, str>),
	ToolStart {
		index: u32,
		id: String,
		name: String,
		signature: Option<String>,
	},
	ToolArguments {
		index: u32,
		arguments: Cow<'a, str>,
	},
}

#[derive(Debug)]
pub struct StreamError {
	pub kind: ErrorKind,
	pub message: String,
}

#[derive(Debug)]
pub enum ErrorKind {
	Server,
	Overloaded,
	RateLimit,
	Billing,
	Other(String),
}

impl StreamError {
	pub fn invalid(message: impl Into<String>) -> Self {
		Self {
			kind: ErrorKind::Server,
			message: message.into(),
		}
	}
}

/// Reports usage before emitting deltas. Only a terminal event returns a stop reason.
pub trait Decode: Default {
	fn decode(
		&mut self,
		data: &[u8],
		state: &mut StreamState,
		emit: impl FnMut(Event<'_>),
	) -> Result<Option<StopReason>, StreamError>;
}

pub struct StreamState {
	pub usage: UsageUpdate,
	pub drops: Drops,
	pub draining: bool,
}

pub type MessagesToCompletions = ToCompletions<messages::read_stream::Reader>;

#[cfg(test)]
type CompletionsToCompletions = ToCompletions<completions::read_stream::Reader>;

pub struct ToCompletions<R> {
	frames: SseDecoder,
	input: BytesMut,
	reader: R,
	state: StreamState,
	writer: completions::write_stream::Writer,
	finished: bool,
}

impl<R: Decode> ToCompletions<R> {
	pub fn new(max_event_bytes: usize, created: u32) -> Self {
		Self {
			frames: SseDecoder::new(max_event_bytes),
			input: BytesMut::new(),
			reader: R::default(),
			state: StreamState {
				usage: UsageUpdate::default(),
				drops: Drops::new(false),
				draining: false,
			},
			writer: completions::write_stream::Writer::new(created),
			finished: false,
		}
	}

	pub fn push(&mut self, chunk: &[u8]) {
		if self.finished {
			return;
		}
		self.input.extend_from_slice(chunk);
		while !self.finished {
			let frame = match self.frames.decode(&mut self.input) {
				Ok(Some(SseFrame::Event(data))) => data,
				Ok(Some(SseFrame::TooLarge)) => {
					self.fail("SSE event exceeds the size limit");
					continue;
				},
				Ok(None) => break,
				Err(error) => {
					self.fail(&error.to_string());
					break;
				},
			};
			let result = self
				.reader
				.decode(&frame, &mut self.state, |event| self.writer.write(event));
			match result {
				Ok(Some(reason)) => {
					self
						.writer
						.finish(reason, self.state.usage.totals(), &mut self.state.drops);
					self.finished = true;
				},
				Ok(None) => {},
				Err(error) => self.reject(error),
			}
		}
	}

	pub fn fail(&mut self, message: &str) {
		self.reject(StreamError::invalid(message));
	}

	fn reject(&mut self, error: StreamError) {
		if !self.finished && !self.state.draining {
			self.state.draining = true;
			self.writer.fail(error);
		}
	}

	pub fn finish(&mut self) {
		if !self.finished {
			self.fail("Stream ended before its terminal event");
			self.finished = true;
		}
	}

	pub fn take_output(&mut self) -> Bytes {
		self.writer.output.split().freeze()
	}

	pub fn early_failure(&self) -> Option<&async_openai::error::WrappedError> {
		self.writer.early_failure.as_ref()
	}

	pub fn usage(&self) -> Option<Usage> {
		self.state.usage.totals()
	}

	pub fn drops(&mut self) -> &mut Drops {
		&mut self.state.drops
	}
}
