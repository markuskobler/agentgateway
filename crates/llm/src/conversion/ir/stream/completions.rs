use async_openai::error::WrappedError;
use bytes::{BufMut, BytesMut};

use super::Event;
use crate::conversion::ir::completions::reply::write_service_tier;
use crate::types::completions::typed::{
	ChatChoiceStream, ChatCompletionMessageToolCallChunk, FunctionCallStream, FunctionType, Role,
	StreamResponse, StreamResponseDelta as Delta,
};

pub struct Writer {
	chunk: StreamResponse,
	started: bool,
	tool_index: u32,
	has_arguments: bool,
	failed: bool,
	pub early_failure: Option<WrappedError>,
	pub output: BytesMut,
}

impl Writer {
	pub fn new(created: u32) -> Self {
		Self {
			chunk: StreamResponse {
				id: String::new(),
				model: String::new(),
				created,
				object: "chat.completion.chunk".into(),
				service_tier: None,
				system_fingerprint: None,
				choices: vec![],
				usage: None,
			},
			started: false,
			tool_index: 0,
			has_arguments: false,
			failed: false,
			early_failure: None,
			output: BytesMut::new(),
		}
	}

	pub fn write(&mut self, event: Event) {
		let mut delta = Delta::default();
		match event {
			Event::Start {
				id,
				model,
				speed,
				service_tier,
			} => {
				self.chunk.id = id;
				self.chunk.model = model;
				self.chunk.service_tier = write_service_tier(speed, service_tier);
				return;
			},
			Event::Text(text) => delta.content = Some(text),
			Event::Reasoning(text) => delta.reasoning_content = Some(text),
			Event::Signature(signature) => delta.reasoning_signature = Some(signature),
			Event::ToolStart { id, name } => {
				self.has_arguments = false;
				delta.tool_calls = Some(vec![self.tool(Some(id), Some(name), None)]);
			},
			Event::ToolArguments(arguments) => {
				self.has_arguments = true;
				delta.tool_calls = Some(vec![self.tool(None, None, Some(arguments))]);
			},
			Event::ToolEnd => {
				if !self.has_arguments {
					delta.tool_calls = Some(vec![self.tool(None, None, Some("{}".into()))]);
				}
				self.tool_index += 1;
				if self.has_arguments {
					return;
				}
			},
			Event::Finish { reason, usage } => {
				self.chunk.usage = Some(usage.into());
				self.emit(ChatChoiceStream::with_finish_reason((&reason).into()));
				self.output.extend_from_slice(b"data: [DONE]\n\n");
				return;
			},
		}
		self.emit(ChatChoiceStream::with_delta(delta));
	}

	fn tool(
		&self,
		id: Option<String>,
		name: Option<String>,
		arguments: Option<String>,
	) -> ChatCompletionMessageToolCallChunk {
		ChatCompletionMessageToolCallChunk {
			index: self.tool_index,
			r#type: id.as_ref().map(|_| FunctionType::Function),
			id,
			function: Some(FunctionCallStream { name, arguments }),
			extra_content: None,
		}
	}

	fn emit(&mut self, mut choice: ChatChoiceStream) {
		if !self.started {
			self.started = true;
			choice.delta.role = Some(Role::Assistant);
		}
		self.chunk.choices.push(choice);
		write_event(&mut self.output, &self.chunk);
		self.chunk.choices.clear();
	}

	pub fn fail(&mut self, error: WrappedError) {
		if self.failed {
			return;
		}
		self.failed = true;
		if !self.started {
			self.early_failure = Some(error);
		} else {
			write_event(&mut self.output, &error);
		}
	}
}

fn write_event(output: &mut BytesMut, value: &impl serde::Serialize) {
	// Compact JSON escapes newlines in strings, so each event needs only one data line.
	output.extend_from_slice(b"data: ");
	serde_json::to_writer(output.writer(), value)
		.expect("Completions events contain only JSON values");
	output.extend_from_slice(b"\n\n");
}
