use std::borrow::Cow;

use serde::Deserialize;

use super::decode::read_stop_reason;
use crate::conversion::ir::messages::read_served_speed;
use crate::conversion::ir::stream::{Decode, ErrorKind, Event, StreamError, StreamState};
use crate::conversion::ir::{StopReason, Usage};
use crate::types::messages::AccountingUsage;
use crate::types::messages::typed::{
	ContentBlock, MessagesError, MessagesStreamEvent as Wire, Role, StopReason as Stop,
};

#[derive(Default)]
pub struct Reader {
	stage: Stage,
	usage: Option<AccountingUsage>,
	next_tool: u32,
}

#[derive(Default)]
enum Stage {
	#[default]
	Initial,
	BetweenBlocks,
	Open(usize, Block),
	Stopping(StopReason),
}

enum Block {
	Text,
	Reasoning,
	Tool { index: u32, has_arguments: bool },
	Ignored,
}

impl Decode for Reader {
	fn decode(
		&mut self,
		data: &[u8],
		state: &mut StreamState,
		mut emit: impl FnMut(Event<'_>),
	) -> Result<Option<StopReason>, StreamError> {
		if is_content_block_delta(data) {
			if !state.draining
				&& let Some(event) = self.decode_delta(data, state)?
			{
				emit(event);
			}
			return Ok(None);
		}
		let wire: Wire = match serde_json::from_slice(data) {
			Ok(wire) => wire,
			Err(_) if informational(data) => {
				state.drops.unread("event.type");
				return Ok(None);
			},
			Err(_) => return Err(StreamError::invalid("Invalid Messages stream event")),
		};
		match &wire {
			Wire::MessageStart { message } if self.usage.is_none() => {
				let usage = message.usage.accounting();
				self.usage = Some(usage);
				state.usage.apply(Usage::from(usage).into());
			},
			Wire::MessageDelta { usage, .. } => {
				if let Some(previous) = self.usage {
					let usage = usage.accumulate(previous);
					self.usage = Some(usage);
					state.usage.apply(Usage::from(usage).into());
				}
			},
			_ => {},
		}
		if state.draining {
			return Ok(None);
		}
		let event = match wire {
			Wire::Ping => None,
			Wire::Error { error } => return Err(error.into()),
			Wire::MessageStart { message }
				if matches!(self.stage, Stage::Initial) && matches!(message.role, Role::Assistant) =>
			{
				self.stage = Stage::BetweenBlocks;
				Some(Event::Start {
					id: message.id,
					model: message.model,
					speed: read_served_speed(message.usage.speed.as_ref()),
					service_tier: message.usage.service_tier,
				})
			},
			Wire::ContentBlockStart {
				index,
				content_block,
			} if matches!(self.stage, Stage::BetweenBlocks) => {
				let (block, event) = match content_block {
					ContentBlock::Text(text) => (
						Block::Text,
						(!text.text.is_empty()).then_some(Event::Text(text.text.into())),
					),
					ContentBlock::Thinking { thinking, .. } => (
						Block::Reasoning,
						(!thinking.is_empty()).then_some(Event::Reasoning(thinking.into())),
					),
					ContentBlock::ToolUse { id, name, .. } => {
						let tool = self.next_tool;
						self.next_tool += 1;
						(
							Block::Tool {
								index: tool,
								has_arguments: false,
							},
							Some(Event::ToolStart {
								index: tool,
								signature: None,
								id,
								name,
							}),
						)
					},
					_ => {
						state.drops.unread(|| format!("content[{index}]"));
						(Block::Ignored, None)
					},
				};
				self.stage = Stage::Open(index, block);
				event
			},
			Wire::ContentBlockStop { index } => {
				let Stage::Open(open, block) = &self.stage else {
					return Err(StreamError::invalid("Stop outside a content block"));
				};
				if *open != index {
					return Err(StreamError::invalid("Stop for the wrong content block"));
				}
				let end = match block {
					Block::Tool {
						index,
						has_arguments: false,
					} => Some(Event::ToolArguments {
						index: *index,
						arguments: "{}".into(),
					}),
					_ => None,
				};
				self.stage = Stage::BetweenBlocks;
				end
			},
			Wire::MessageDelta { delta, .. } => {
				// A token limit can cut off a tool without a block stop. Don't invent arguments.
				if !matches!(self.stage, Stage::BetweenBlocks)
					&& !matches!(
						(&self.stage, delta.stop_reason),
						(Stage::Open(_, Block::Tool { .. }), Some(Stop::MaxTokens))
					) {
					return Err(StreamError::invalid("Unexpected message_delta"));
				}
				if delta.stop_reason.is_some() {
					self.stage = Stage::Stopping(read_stop_reason(delta.stop_reason, delta.stop_sequence));
				}
				None
			},
			Wire::MessageStop => {
				let Stage::Stopping(reason) = &self.stage else {
					return Err(StreamError::invalid("Missing Messages stop reason"));
				};
				return Ok(Some(reason.clone()));
			},
			_ => return Err(StreamError::invalid("Unexpected Messages event order")),
		};
		if let Some(event) = event {
			emit(event);
		}
		Ok(None)
	}
}

impl Reader {
	fn decode_delta<'a>(
		&mut self,
		data: &'a [u8],
		state: &mut StreamState,
	) -> Result<Option<Event<'a>>, StreamError> {
		let DeltaFrame { index, delta } = serde_json::from_slice(data)
			.map_err(|_| StreamError::invalid("Invalid Messages stream event"))?;
		let Stage::Open(open, block) = &mut self.stage else {
			return Err(StreamError::invalid("Delta outside a content block"));
		};
		if index != *open {
			return Err(StreamError::invalid("Delta for the wrong content block"));
		}
		let event = match (block, delta.kind.as_ref()) {
			(Block::Ignored, _) => None,
			(Block::Text, "text_delta") => Some(Event::Text(required(delta.text)?)),
			(Block::Text, "citations_delta") => {
				state
					.drops
					.unsupported(|| format!("content[{index}].citations"));
				None
			},
			(Block::Reasoning, "thinking_delta") => Some(Event::Reasoning(required(delta.thinking)?)),
			(Block::Reasoning, "signature_delta") => Some(Event::Signature(required(delta.signature)?)),
			(
				Block::Tool {
					index,
					has_arguments,
				},
				"input_json_delta",
			) => {
				let arguments = required(delta.partial_json)?;
				if arguments.is_empty() {
					return Ok(None);
				}
				*has_arguments = true;
				Some(Event::ToolArguments {
					index: *index,
					arguments,
				})
			},
			_ => {
				return Err(StreamError::invalid(
					"Delta does not match the open content block",
				));
			},
		};
		Ok(event)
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

fn required(field: Option<Payload<'_>>) -> Result<Cow<'_, str>, StreamError> {
	field
		.map(|payload| payload.0)
		.ok_or_else(|| StreamError::invalid("Invalid Messages stream event"))
}

// An unknown event with a payload might contain output or a call requiring client action.
fn informational(data: &[u8]) -> bool {
	let Ok(serde_json::Value::Object(fields)) = serde_json::from_slice(data) else {
		return false;
	};
	fields.len() == 1
		&& fields
			.get("type")
			.and_then(serde_json::Value::as_str)
			.is_some_and(|kind| {
				!matches!(
					kind,
					"message_start"
						| "message_delta"
						| "content_block_start"
						| "content_block_delta"
						| "content_block_stop"
						| "error"
				)
			})
}

impl From<MessagesError> for StreamError {
	fn from(error: MessagesError) -> Self {
		let kind = match error.r#type.as_str() {
			"rate_limit_error" => ErrorKind::RateLimit,
			"overloaded_error" => ErrorKind::Overloaded,
			"billing_error" => ErrorKind::Billing,
			"api_error" => ErrorKind::Server,
			_ => ErrorKind::Other(error.r#type),
		};
		Self {
			kind,
			message: error.message,
		}
	}
}
