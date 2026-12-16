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

pub type StreamError = super::ProviderError;

impl super::ProviderError {
	/// A provider stream the gateway cannot carry on with.
	pub fn invalid(message: impl Into<String>) -> Self {
		Self {
			kind: super::ProviderErrorKind::Server,
			message: message.into(),
		}
	}
}

/// Reads one provider format. Usage is recorded before the frame's deltas are emitted.
pub trait Decode: Default {
	fn decode(
		&mut self,
		data: &[u8],
		state: &mut StreamState,
		emit: impl FnMut(Event<'_>),
	) -> Result<Progress, StreamError>;

	/// How the provider said the reply ended, or `None` if it stopped without saying.
	fn ending(&mut self) -> Option<Ending>;
}

pub enum Progress {
	More,
	/// The provider's terminal event.
	Done,
}

#[derive(Default)]
pub struct Ending {
	/// `None` when the provider ended the reply without a reason.
	pub reason: Option<StopReason>,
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

	/// Pushes provider bytes without observing the events.
	#[cfg(test)]
	pub fn push(&mut self, chunk: &[u8]) {
		self.push_observed(chunk, |_| {});
	}

	/// Pushes provider bytes, showing each decoded event to `observe` before it is written.
	pub fn push_observed(&mut self, chunk: &[u8], mut observe: impl FnMut(&Event<'_>)) {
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
			let result = self.reader.decode(&frame, &mut self.state, |event| {
				observe(&event);
				self.writer.write(event)
			});
			match result {
				Ok(Progress::Done) => self.complete(),
				Ok(Progress::More) => {},
				Err(error) => self.reject(error),
			}
		}
	}

	/// Ends the reply when the provider's stream closes. Input that stops inside an event is a cut
	/// off reply, unless the provider had already said how the reply ended.
	pub fn finish(&mut self) {
		if self.finished {
			return;
		}
		let truncated = self.frames.decode_eof(&mut self.input).is_err();
		let ending = self.reader.ending();
		if truncated && ending.as_ref().is_none_or(|end| end.reason.is_none()) {
			self.fail("Stream ended inside an event");
		}
		self.complete_with(ending);
	}

	pub fn fail(&mut self, message: &str) {
		self.reject(StreamError::invalid(message));
	}

	fn complete(&mut self) {
		let ending = self.reader.ending();
		self.complete_with(ending);
	}

	fn complete_with(&mut self, ending: Option<Ending>) {
		self.finished = true;
		if self.state.draining {
			return;
		}
		self
			.writer
			.finish(ending, self.state.usage.totals(), &mut self.state.drops);
	}

	fn reject(&mut self, error: StreamError) {
		if !self.finished && !self.state.draining {
			self.state.draining = true;
			self.writer.fail(error);
		}
	}

	pub fn take_output(&mut self) -> Bytes {
		self.writer.output.split().freeze()
	}

	pub fn early_failure(&self) -> Option<&async_openai::error::WrappedError> {
		self.writer.early_failure.as_ref()
	}

	#[cfg(test)]
	pub fn usage(&self) -> Option<Usage> {
		self.state.usage.totals()
	}

	pub fn reader(&self) -> &R {
		&self.reader
	}

	#[cfg(test)]
	pub fn drops(&mut self) -> &mut Drops {
		&mut self.state.drops
	}
}
