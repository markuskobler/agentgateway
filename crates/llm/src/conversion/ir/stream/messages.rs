use super::{Event, StopReason, Usage};
use crate::conversion::ir::messages::read_served_speed;
use crate::types::messages::AccountingUsage;
use crate::types::messages::typed::{
	ContentBlock, ContentBlockDelta, MessagesError, MessagesStreamEvent as Wire, Role,
	StopReason as Stop,
};

#[derive(Default)]
pub struct Reader {
	stage: Stage,
	usage: Option<AccountingUsage>,
}

#[derive(Default)]
enum Stage {
	#[default]
	Initial,
	BetweenBlocks,
	Open(usize, Block),
	Stopping(StopReason),
	Draining,
	Finished,
}

enum Block {
	Text,
	Reasoning,
	Tool,
	Ignored,
}

impl Reader {
	pub fn read(&mut self, data: &[u8]) -> Result<Option<Event>, MessagesError> {
		let result = self.decode(data);
		if result.is_err() {
			self.drain();
		}
		result
	}

	fn decode(&mut self, data: &[u8]) -> Result<Option<Event>, MessagesError> {
		let wire =
			serde_json::from_slice(data).map_err(|_| invalid("Invalid Messages stream event"))?;
		match &wire {
			Wire::MessageStart { message } if self.usage.is_none() => {
				self.usage = Some(message.usage.accounting())
			},
			Wire::MessageDelta { usage, .. } => {
				if let Some(previous) = self.usage {
					self.usage = Some(usage.accumulate(previous));
				}
			},
			_ => {},
		}
		if matches!(self.stage, Stage::Draining) {
			if matches!(wire, Wire::MessageStop) {
				self.close();
			}
			return Ok(None);
		}
		let event = match wire {
			Wire::Ping => None,
			Wire::Error { error } => return Err(error),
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
						(!text.text.is_empty()).then_some(Event::Text(text.text)),
					),
					ContentBlock::Thinking { thinking, .. } => (
						Block::Reasoning,
						(!thinking.is_empty()).then_some(Event::Reasoning(thinking)),
					),
					ContentBlock::ToolUse { id, name, .. } | ContentBlock::ServerToolUse { id, name, .. } => {
						(Block::Tool, Some(Event::ToolStart { id, name }))
					},
					_ => (Block::Ignored, None),
				};
				self.stage = Stage::Open(index, block);
				event
			},
			Wire::ContentBlockDelta { index, delta } => {
				let Stage::Open(open, block) = &self.stage else {
					return Err(invalid("Delta outside a content block"));
				};
				if index != *open {
					return Err(invalid("Delta for the wrong content block"));
				}
				match (block, delta) {
					(Block::Text, ContentBlockDelta::TextDelta { text }) => Some(Event::Text(text)),
					(Block::Text, ContentBlockDelta::CitationsDelta { .. }) | (Block::Ignored, _) => None,
					(Block::Reasoning, ContentBlockDelta::ThinkingDelta { thinking }) => {
						Some(Event::Reasoning(thinking))
					},
					(Block::Reasoning, ContentBlockDelta::SignatureDelta { signature }) => {
						Some(Event::Signature(signature))
					},
					(Block::Tool, ContentBlockDelta::InputJsonDelta { partial_json }) => {
						(!partial_json.is_empty()).then_some(Event::ToolArguments(partial_json))
					},
					_ => return Err(invalid("Delta does not match the open content block")),
				}
			},
			Wire::ContentBlockStop { index } if matches!(self.stage, Stage::Open(open, _) if open == index) =>
			{
				let tool = matches!(self.stage, Stage::Open(_, Block::Tool));
				self.stage = Stage::BetweenBlocks;
				tool.then_some(Event::ToolEnd)
			},
			Wire::MessageDelta { delta, .. } => {
				// A token limit can cut off a tool without a block stop. Don't invent arguments.
				if !matches!(self.stage, Stage::BetweenBlocks)
					&& !matches!(
						(&self.stage, delta.stop_reason),
						(Stage::Open(_, Block::Tool), Some(Stop::MaxTokens))
					) {
					return Err(invalid("Unexpected message_delta"));
				}
				if let Some(reason) = delta.stop_reason {
					self.stage = Stage::Stopping(match reason {
						Stop::EndTurn | Stop::PauseTurn => StopReason::Completed,
						Stop::ToolUse => StopReason::ToolUse,
						Stop::MaxTokens => StopReason::Length,
						Stop::StopSequence => StopReason::StopSequence(delta.stop_sequence),
						Stop::Refusal => StopReason::ContentFilter,
						Stop::ModelContextWindowExceeded => StopReason::ContextWindow,
					});
				}
				None
			},
			Wire::MessageStop => {
				let Stage::Stopping(reason) = &self.stage else {
					return Err(invalid("Missing Messages stop reason"));
				};
				let event = Event::Finish {
					reason: reason.clone(),
					usage: self.usage().expect("message_start carries usage"),
				};
				self.close();
				Some(event)
			},
			_ => return Err(invalid("Unexpected Messages event order")),
		};
		Ok(event)
	}

	pub fn usage(&self) -> Option<Usage> {
		self.usage.map(Usage::from)
	}

	pub fn drain(&mut self) {
		self.stage = Stage::Draining;
	}

	pub fn close(&mut self) {
		self.stage = Stage::Finished;
	}

	pub fn finished(&self) -> bool {
		matches!(self.stage, Stage::Finished)
	}
}

pub fn invalid(message: &str) -> MessagesError {
	MessagesError {
		r#type: "api_error".into(),
		message: message.into(),
	}
}
