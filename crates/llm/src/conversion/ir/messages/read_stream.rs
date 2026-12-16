use std::borrow::Cow;
use std::collections::HashMap;

use serde::Deserialize;

use super::decode::read_stop_reason;
use crate::conversion::ir::Usage;
use crate::conversion::ir::messages::read_served_speed;
use crate::conversion::ir::stream::{Decode, Ending, Event, Progress, StreamError, StreamState};
use crate::conversion::messages::StreamingToolCalls;
use crate::types::messages::typed::{
	ContentBlock, MessagesStreamEvent as Wire, StopReason as Stop,
};
use crate::types::messages::{AccountingUsage, UsageIteration};

/// Reads what it recognizes and skips the rest: providers add event types, and a reply that is
/// missing a part the gateway cannot read is more use to the client than a failed one.
#[derive(Default)]
pub struct Reader {
	started: bool,
	/// Open blocks whose deltas depend on how the block started.
	blocks: HashMap<usize, Block>,
	next_tool: u32,
	usage: Option<AccountingUsage>,
	ending: Option<Ending>,
	// Provider values the IR does not carry, kept for logging.
	stop_reason: Option<Stop>,
	iterations: Vec<UsageIteration>,
	pub tool_calls: StreamingToolCalls,
}

enum Block {
	Tool { index: u32, has_arguments: bool },
	Ignored,
}

impl Decode for Reader {
	fn decode(
		&mut self,
		data: &[u8],
		state: &mut StreamState,
		mut emit: impl FnMut(Event<'_>),
	) -> Result<Progress, StreamError> {
		if is_content_block_delta(data) {
			if !state.draining
				&& let Some(event) = self.decode_delta(data, state)
			{
				emit(event);
			}
			return Ok(Progress::More);
		}
		let Ok(wire) = serde_json::from_slice::<Wire>(data) else {
			state.drops.unread("event");
			return Ok(Progress::More);
		};
		match &wire {
			Wire::MessageStart { message } if self.usage.is_none() => {
				self.record_usage(message.usage.accounting(), state);
			},
			Wire::MessageDelta { usage, delta } => {
				self.stop_reason = delta.stop_reason.or(self.stop_reason);
				if !usage.iterations.is_empty() {
					self.iterations.clone_from(&usage.iterations);
				}
				self.record_usage(usage.accumulate(self.usage.unwrap_or_default()), state);
			},
			_ => {},
		}
		if state.draining {
			return Ok(Progress::More);
		}
		match wire {
			Wire::MessageStart { message } if !self.started => {
				self.started = true;
				emit(Event::Start {
					id: message.id,
					model: message.model,
					speed: read_served_speed(message.usage.speed.as_ref()),
					service_tier: message.usage.service_tier,
				});
			},
			Wire::ContentBlockStart {
				index,
				content_block,
			} => match content_block {
				ContentBlock::Text(text) if !text.text.is_empty() => emit(Event::Text(text.text.into())),
				ContentBlock::Thinking { thinking, .. } if !thinking.is_empty() => {
					emit(Event::Reasoning(thinking.into()));
				},
				ContentBlock::Text(_) | ContentBlock::Thinking { .. } => {},
				ContentBlock::ServerToolUse {
					id, name, input, ..
				} => {
					self
						.tool_calls
						.start(index, id.as_str(), name.as_str(), &input);
					self.blocks.insert(index, Block::Ignored);
				},
				ContentBlock::ToolUse {
					id, name, input, ..
				} => {
					// Logs include server tools, so only client calls get a new index.
					self
						.tool_calls
						.start(index, id.as_str(), name.as_str(), &input);
					let tool = self.next_tool;
					self.next_tool += 1;
					self.blocks.insert(
						index,
						Block::Tool {
							index: tool,
							has_arguments: false,
						},
					);
					emit(Event::ToolStart {
						index: tool,
						signature: None,
						id,
						name,
					});
				},
				_ => {
					state.drops.unread(|| format!("content[{index}]"));
					self.blocks.insert(index, Block::Ignored);
				},
			},
			Wire::ContentBlockStop { index } => {
				if let Some(Block::Tool {
					index,
					has_arguments: false,
				}) = self.blocks.remove(&index)
				{
					emit(Event::ToolArguments {
						index,
						arguments: "{}".into(),
					});
				}
			},
			Wire::MessageDelta { delta, .. } => {
				let ending = self.ending.get_or_insert_default();
				if delta.stop_reason.is_some() {
					ending.reason = Some(read_stop_reason(delta.stop_reason, delta.stop_sequence));
				}
			},
			Wire::MessageStop => return Ok(Progress::Done),
			Wire::Error { error } => return Err(error.into()),
			Wire::Ping => {},
			Wire::MessageStart { .. } | Wire::ContentBlockDelta { .. } => state.drops.unread("event"),
		}
		Ok(Progress::More)
	}

	fn ending(&mut self) -> Option<Ending> {
		self.ending.take()
	}
}

impl Reader {
	/// Anthropic's own counts, which keep cache tokens apart from `input_tokens`.
	pub fn accounting(&self) -> Option<AccountingUsage> {
		self.usage
	}

	/// The stop reason as Anthropic sent it.
	pub fn stop_reason(&self) -> Option<Stop> {
		self.stop_reason
	}

	/// Per-pass usage from the latest `message_delta` that reported it.
	pub fn iterations(&self) -> &[UsageIteration] {
		&self.iterations
	}

	fn record_usage(&mut self, usage: AccountingUsage, state: &mut StreamState) {
		self.usage = Some(usage);
		state.usage.apply(Usage::from(usage).into());
	}

	fn decode_delta<'a>(&mut self, data: &'a [u8], state: &mut StreamState) -> Option<Event<'a>> {
		let Ok(DeltaFrame { index, delta }) = serde_json::from_slice(data) else {
			state.drops.unread("event");
			return None;
		};
		let block = self.blocks.get_mut(&index);
		if block.is_some()
			&& delta.kind == "input_json_delta"
			&& let Some(Payload(arguments)) = &delta.partial_json
		{
			self.tool_calls.append_arguments(index, arguments);
		}
		if matches!(block, Some(Block::Ignored)) {
			return None;
		}
		let event = match (delta.kind.as_ref(), block) {
			("text_delta", _) => delta.text.map(|text| Event::Text(text.0)),
			("thinking_delta", _) => delta.thinking.map(|text| Event::Reasoning(text.0)),
			("signature_delta", _) => delta.signature.map(|text| Event::Signature(text.0)),
			(
				"input_json_delta",
				Some(Block::Tool {
					index,
					has_arguments,
				}),
			) => {
				if let Some(Payload(arguments)) = &delta.partial_json
					&& arguments.is_empty()
				{
					return None;
				}
				delta.partial_json.map(|arguments| {
					*has_arguments = true;
					Event::ToolArguments {
						index: *index,
						arguments: arguments.0,
					}
				})
			},
			("citations_delta", _) => {
				state
					.drops
					.unsupported(|| format!("content[{index}].citations"));
				return None;
			},
			_ => None,
		};
		if event.is_none() {
			state.drops.unread(|| format!("content[{index}].delta"));
		}
		event
	}
}

// Deltas carry nearly all streamed output. A flat struct borrows their strings from the frame,
// where the shared tagged enums would buffer and copy each one.
fn is_content_block_delta(data: &[u8]) -> bool {
	#[derive(Deserialize)]
	struct Frame<'a> {
		#[serde(rename = "type", borrow)]
		kind: Cow<'a, str>,
	}
	serde_json::from_slice::<Frame>(data).is_ok_and(|frame| frame.kind == "content_block_delta")
}

#[derive(Deserialize)]
struct DeltaFrame<'a> {
	index: usize,
	#[serde(borrow)]
	delta: Delta<'a>,
}

#[derive(Deserialize)]
struct Delta<'a> {
	#[serde(rename = "type", borrow)]
	kind: Cow<'a, str>,
	#[serde(borrow)]
	text: Option<Payload<'a>>,
	#[serde(borrow)]
	thinking: Option<Payload<'a>>,
	#[serde(borrow)]
	signature: Option<Payload<'a>>,
	#[serde(borrow)]
	partial_json: Option<Payload<'a>>,
}

// Serde borrows a `Cow` only when it is a field marked `borrow`, so it can't sit inside `Option`
// directly. Escaped strings still need decoded storage.
#[derive(Deserialize)]
#[serde(transparent)]
struct Payload<'a>(#[serde(borrow)] Cow<'a, str>);
