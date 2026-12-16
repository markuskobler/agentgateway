//! Translation-only reader for exercising the IR. Native Completions traffic uses passthrough.

use serde::Deserialize;

use super::decode::{read_service_tier, read_stop_reason as stop_reason};
use crate::conversion::ir::stream::{
	Decode, Ending, Event, Progress, StreamError, StreamState, UsageUpdate,
};
use crate::conversion::ir::{StopReason, Usage};
use crate::types::completions::typed::{self as chat, ChatChoiceStream};

#[derive(Default)]
pub struct Reader {
	started: bool,
	stop: Option<StopReason>,
	next_tool: u32,
}

impl Decode for Reader {
	fn decode(
		&mut self,
		data: &[u8],
		state: &mut StreamState,
		mut emit: impl FnMut(Event<'_>),
	) -> Result<Progress, StreamError> {
		if data == b"[DONE]" {
			return Ok(Progress::Done);
		}
		let chunk: Chunk = serde_json::from_slice(data)
			.map_err(|_| StreamError::invalid("Invalid Completions chunk"))?;
		if let Some(usage) = chunk.usage {
			state.usage.apply(usage.into());
		}
		if state.draining || chunk.choices.is_empty() {
			return Ok(Progress::More);
		}
		if !self.started {
			let (speed, service_tier) = read_service_tier(chunk.service_tier);
			emit(Event::Start {
				id: chunk.id,
				model: chunk.model,
				speed,
				service_tier,
			});
			self.started = true;
		}
		for choice in chunk.choices {
			if choice.index != 0 {
				state.drops.unread(|| format!("choices[{}]", choice.index));
				continue;
			}
			if self.stop.is_some() {
				return Err(StreamError::invalid("Choice after finish reason"));
			}
			self.choice(choice, &mut emit)?;
		}
		Ok(Progress::More)
	}

	fn ending(&mut self) -> Option<Ending> {
		self.stop.take().map(|reason| Ending {
			reason: Some(reason),
		})
	}
}

impl Reader {
	fn choice(
		&mut self,
		choice: ChatChoiceStream,
		emit: &mut impl FnMut(Event<'_>),
	) -> Result<(), StreamError> {
		let delta = choice.delta;
		if let Some(text) = delta.reasoning() {
			emit(Event::Reasoning(text.into()));
		}
		if let Some(signature) = delta.reasoning_signature {
			emit(Event::Signature(signature.into()));
		}
		if let Some(text) = delta.content {
			emit(Event::Text(text.into()));
		}
		if delta.refusal.is_some() {
			return Err(StreamError::invalid("Unsupported refusal delta"));
		}
		#[expect(
			deprecated,
			reason = "the legacy function_call field also requests client action"
		)]
		if delta.function_call.is_some() {
			return Err(StreamError::invalid("Unsupported legacy function call"));
		}
		for call in delta.tool_calls.into_iter().flatten() {
			let index = call.index;
			let signature = call.thought_signature().map(str::to_owned);
			let function = call
				.function
				.ok_or_else(|| StreamError::invalid("Missing function delta"))?;
			match (call.id, function.name) {
				(Some(id), Some(name)) if index == self.next_tool => {
					emit(Event::ToolStart {
						index,
						id,
						name,
						signature,
					});
					self.next_tool += 1;
				},
				(None, None) if index < self.next_tool => {},
				_ => return Err(StreamError::invalid("Unexpected tool call delta")),
			}
			if let Some(arguments) = function.arguments {
				emit(Event::ToolArguments {
					index,
					arguments: arguments.into(),
				});
			}
		}
		if let Some(reason) = choice.finish_reason {
			self.stop = Some(stop_reason(Some(reason), &choice.rest));
		}
		Ok(())
	}
}

#[derive(Deserialize)]
struct Chunk {
	id: String,
	#[serde(default)]
	model: String,
	service_tier: Option<chat::ServiceTier>,
	choices: Vec<ChatChoiceStream>,
	usage: Option<Counts>,
}

// The buffered wire type defaults absent counts to zero. A stream can report them separately.
#[derive(Deserialize)]
struct Counts {
	prompt_tokens: Option<u32>,
	completion_tokens: Option<u32>,
	#[serde(flatten)]
	details: chat::Usage,
}

impl From<Counts> for UsageUpdate {
	fn from(counts: Counts) -> Self {
		let mut usage = counts.details;
		usage.prompt_tokens = counts.prompt_tokens.unwrap_or_default();
		usage.completion_tokens = counts.completion_tokens.unwrap_or_default();
		let mut update = Self::from(Usage::from(&usage));
		update.input_tokens = counts.prompt_tokens.map(u64::from);
		if counts.completion_tokens.is_none()
			&& (counts.prompt_tokens.is_none() || usage.total_tokens == 0)
		{
			update.output_tokens = None;
		}
		update
	}
}
