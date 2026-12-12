//! Push provider SSE bytes and take client SSE bytes after each read. The caller owns the
//! transport and supplies the creation timestamp. Only the open block needs tracking.

use bytes::{Bytes, BytesMut};
use tokio_util::codec::Decoder;

use super::{Speed, StopReason, Usage};
use crate::conversion::messages::from_completions::stream_error;
use crate::parse::sse_decoder::{SseDecoder, SseFrame};

mod completions;
mod messages;
#[cfg(test)]
mod tests;

enum Event {
	Start {
		id: String,
		model: String,
		speed: Option<Speed>,
		service_tier: Option<String>,
	},
	Text(String),
	Reasoning(String),
	Signature(String),
	ToolStart {
		id: String,
		name: String,
	},
	ToolArguments(String),
	ToolEnd,
	Finish {
		reason: StopReason,
		usage: Usage,
	},
}

pub struct MessagesToCompletions {
	frames: SseDecoder,
	input: BytesMut,
	reader: messages::Reader,
	writer: completions::Writer,
}

impl MessagesToCompletions {
	pub fn new(max_event_bytes: usize, created: u32) -> Self {
		Self {
			frames: SseDecoder::new(max_event_bytes),
			input: BytesMut::new(),
			reader: messages::Reader::default(),
			writer: completions::Writer::new(created),
		}
	}

	pub fn push(&mut self, chunk: &[u8]) {
		if self.reader.finished() {
			return;
		}
		self.input.extend_from_slice(chunk);
		while !self.reader.finished() {
			match self.frames.decode(&mut self.input) {
				Ok(Some(SseFrame::Event(data))) => match self.reader.read(&data) {
					Ok(Some(event)) => self.writer.write(event),
					Ok(None) => {},
					Err(error) => self.writer.fail(stream_error(error)),
				},
				Ok(Some(SseFrame::TooLarge)) => self.fail("Messages event exceeds the size limit"),
				Ok(None) => break,
				Err(error) => {
					self.fail(&error.to_string());
					break;
				},
			}
		}
	}

	/// A transport failure can still be followed by provider usage while draining.
	pub fn fail(&mut self, message: &str) {
		if !self.reader.finished() {
			self.reader.drain();
			self.writer.fail(stream_error(messages::invalid(message)));
		}
	}

	pub fn finish(&mut self) {
		if !self.reader.finished() {
			self.fail("Messages stream ended before message_stop");
			self.reader.close();
		}
	}

	pub fn take_output(&mut self) -> Bytes {
		self.writer.output.split().freeze()
	}

	/// The caller can still send an HTTP error if no client event was written.
	pub fn early_failure(&self) -> Option<&async_openai::error::WrappedError> {
		self.writer.early_failure.as_ref()
	}

	pub fn usage(&self) -> Option<Usage> {
		self.reader.usage()
	}
}
