use std::borrow::Cow;

use async_openai::error::WrappedError;
use bytes::{BufMut, BytesMut};
use serde::Serialize;

use super::write::{finish_reason, write_service_tier};
use crate::conversion::ir::stream::{ErrorKind, Event, StreamError};
use crate::conversion::ir::{self, Drops, StopReason};
use crate::types::completions::typed::{
	ExtraContent, FinishReason, FunctionType, GoogleExtraContent, Role, ServiceTier, Usage,
};

pub struct Writer {
	id: String,
	model: String,
	created: u32,
	service_tier: Option<ServiceTier>,
	started: bool,
	calls_tool: bool,
	pub early_failure: Option<WrappedError>,
	pub output: BytesMut,
}

impl Writer {
	pub fn new(created: u32) -> Self {
		Self {
			id: String::new(),
			model: String::new(),
			created,
			service_tier: None,
			started: false,
			calls_tool: false,
			early_failure: None,
			output: BytesMut::new(),
		}
	}

	pub fn write(&mut self, event: Event<'_>) {
		let mut delta = Delta::default();
		match event {
			Event::Start {
				id,
				model,
				speed,
				service_tier,
			} => {
				self.id = id;
				self.model = model;
				self.service_tier = write_service_tier(speed, service_tier);
				return;
			},
			Event::Text(text) => delta.content = Some(text),
			Event::Reasoning(text) => delta.reasoning_content = Some(text),
			Event::Signature(signature) => delta.reasoning_signature = Some(signature),
			Event::ToolStart {
				index,
				id,
				name,
				signature,
			} => {
				self.calls_tool = true;
				delta.tool_calls = Some([ToolCall {
					index,
					id: Some(id),
					r#type: Some(FunctionType::Function),
					extra_content: signature.map(|value| ExtraContent {
						google: Some(GoogleExtraContent {
							thought_signature: Some(value),
						}),
					}),
					function: Function {
						name: Some(name),
						arguments: None,
					},
				}]);
			},
			Event::ToolArguments { index, arguments } => {
				delta.tool_calls = Some([ToolCall {
					index,
					id: None,
					r#type: None,
					extra_content: None,
					function: Function {
						name: None,
						arguments: Some(arguments),
					},
				}]);
			},
		}
		self.emit(delta, None, None);
	}

	pub fn finish(&mut self, reason: StopReason, usage: Option<ir::Usage>, drops: &mut Drops) {
		let finish = finish_reason(&reason, self.calls_tool, drops);
		self.emit(Delta::default(), Some(finish), usage.map(Usage::from));
		self.output.extend_from_slice(b"data: [DONE]\n\n");
	}

	fn emit(
		&mut self,
		mut delta: Delta<'_>,
		finish_reason: Option<FinishReason>,
		usage: Option<Usage>,
	) {
		if !self.started {
			self.started = true;
			delta.role = Some(Role::Assistant);
		}
		let chunk = Chunk {
			id: &self.id,
			choices: [Choice {
				index: 0,
				delta,
				finish_reason,
			}],
			created: self.created,
			model: &self.model,
			service_tier: self.service_tier.as_ref(),
			system_fingerprint: (),
			object: CHUNK_OBJECT,
			usage,
		};
		write_event(&mut self.output, &chunk);
	}

	pub fn fail(&mut self, error: StreamError) {
		let error = WrappedError {
			error: error.into(),
		};
		if !self.started {
			self.early_failure = Some(error);
		} else {
			write_event(&mut self.output, &error);
		}
	}
}

fn write_event(output: &mut BytesMut, value: &impl Serialize) {
	// Compact JSON escapes newlines in strings, so each event needs only one data line.
	output.extend_from_slice(b"data: ");
	serde_json::to_writer(output.writer(), value)
		.expect("Completions events contain only JSON values");
	output.extend_from_slice(b"\n\n");
}

const CHUNK_OBJECT: &str = "chat.completion.chunk";

// The shared Completions types own every delta. These views borrow it for one frame.
#[derive(Serialize)]
struct Chunk<'a> {
	id: &'a str,
	choices: [Choice<'a>; 1],
	created: u32,
	model: &'a str,
	service_tier: Option<&'a ServiceTier>,
	// Always null: the IR does not carry a provider's system fingerprint.
	system_fingerprint: (),
	object: &'static str,
	usage: Option<Usage>,
}

#[derive(Serialize)]
struct Choice<'a> {
	index: u32,
	delta: Delta<'a>,
	#[serde(skip_serializing_if = "Option::is_none")]
	finish_reason: Option<FinishReason>,
}

#[derive(Default, Serialize)]
struct Delta<'a> {
	content: Option<Cow<'a, str>>,
	#[serde(skip_serializing_if = "Option::is_none")]
	tool_calls: Option<[ToolCall<'a>; 1]>,
	#[serde(skip_serializing_if = "Option::is_none")]
	role: Option<Role>,
	#[serde(skip_serializing_if = "Option::is_none")]
	reasoning_content: Option<Cow<'a, str>>,
	#[serde(skip_serializing_if = "Option::is_none")]
	reasoning_signature: Option<Cow<'a, str>>,
}

#[derive(Serialize)]
struct ToolCall<'a> {
	index: u32,
	#[serde(skip_serializing_if = "Option::is_none")]
	id: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	r#type: Option<FunctionType>,
	function: Function<'a>,
	#[serde(skip_serializing_if = "Option::is_none")]
	extra_content: Option<ExtraContent>,
}

#[derive(Serialize)]
struct Function<'a> {
	#[serde(skip_serializing_if = "Option::is_none")]
	name: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	arguments: Option<Cow<'a, str>>,
}

impl From<StreamError> for async_openai::error::ApiError {
	fn from(error: StreamError) -> Self {
		let (kind, code) = match error.kind {
			ErrorKind::RateLimit => ("rate_limit_error", Some("rate_limit_exceeded")),
			ErrorKind::Overloaded => ("server_error", Some("server_is_overloaded")),
			ErrorKind::Billing => ("insufficient_quota", Some("insufficient_quota")),
			ErrorKind::Server => ("server_error", None),
			ErrorKind::Other(ref name) => (name.as_str(), None),
		};
		Self {
			message: error.message,
			r#type: Some(kind.to_string()),
			param: None,
			code: code.map(str::to_string),
			misalignment: None,
		}
	}
}
