use std::borrow::Cow;

use super::{Decode, Event, MessagesToCompletions};

const BASIC: &str = include_str!("../../../tests/response/anthropic/stream_basic.json");

#[test]
fn waits_for_message_stop_before_sending_finish_reason() {
	let (body, _) = BASIC.split_once("event: message_stop").unwrap();
	let mut reply = MessagesToCompletions::new(1024, 123);
	reply.push(body.as_bytes());
	let output = String::from_utf8(reply.take_output().to_vec()).unwrap();
	assert!(output.contains("Hi there"));
	assert!(!output.contains("finish_reason"));
	reply.finish();
	let output = String::from_utf8(reply.take_output().to_vec()).unwrap();
	assert!(output.contains(r#""finish_reason":"stop""#));
	assert!(output.ends_with("data: [DONE]\n\n"));
	reply.finish();
	assert!(reply.take_output().is_empty());
}

#[test]
fn fails_before_output_and_drains_for_usage() {
	let mut reply = MessagesToCompletions::new(1024, 123);
	assert_eq!(reply.usage(), None);
	let (start, rest) = BASIC.split_once("event: content_block_start").unwrap();
	reply.push(start.as_bytes());
	reply.push(
		b"data: {\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"failed\"}}\n\n",
	);
	assert!(reply.early_failure().is_some());
	reply.push(rest.as_bytes());
	reply.finish();
	assert!(reply.take_output().is_empty());
	let usage = reply.usage().unwrap();
	assert_eq!((usage.input_tokens, usage.output_tokens), (40, 21));
}

#[test]
fn rejects_oversized_events() {
	let mut reply = MessagesToCompletions::new(32, 123);
	reply.push(BASIC.as_bytes());
	assert!(reply.early_failure().is_some());
	assert!(reply.take_output().is_empty());
}

#[test]
fn reports_one_late_error_even_without_a_provider_id() {
	let input = BASIC.replace("msg_016wbjv5k86nxxd8CEZwSQnA", "");
	let (start, _) = input.split_once("event: ping").unwrap();
	let mut reply = MessagesToCompletions::new(1024, 123);
	reply.push(start.as_bytes());
	assert!(!reply.take_output().is_empty());
	reply.fail("upstream disconnected");
	reply.finish();
	assert!(reply.early_failure().is_none());
	let output = String::from_utf8(reply.take_output().to_vec()).unwrap();
	assert_eq!(output.matches("data: ").count(), 1);
	assert!(output.contains("upstream disconnected"));
}

/// Events the reader cannot place or read are left out, and the rest of the reply still arrives.
#[rstest::rstest]
#[case::not_json("broken", "event")]
#[case::unknown_event(r#"{"type":"new_event","info":1}"#, "event")]
#[case::second_start(r#"{"type":"message_start","message":{"id":"other","type":"message","role":"assistant","model":"other","content":[],"usage":{"input_tokens":1,"output_tokens":1}}}"#, "event")]
#[case::unknown_delta(
	r#"{"type":"content_block_delta","index":0,"delta":{"type":"new_delta","x":1}}"#,
	"content[0].delta"
)]
#[case::delta_without_payload(
	r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta"}}"#,
	"content[0].delta"
)]
#[case::arguments_without_a_tool(r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{}"}}"#, "content[0].delta")]
#[case::unknown_block(
	r#"{"type":"content_block_start","index":9,"content_block":{"type":"new_block","x":1}}"#,
	"content[9]"
)]
fn skips_what_it_cannot_read(#[case] event: &str, #[case] dropped: &str) {
	let (start, rest) = BASIC.split_once("event: content_block_stop").unwrap();
	let mut reply = MessagesToCompletions::new(1024, 123);
	*reply.drops() = super::Drops::new(true);
	reply.push(format!("{start}data: {event}\n\nevent: content_block_stop{rest}").as_bytes());
	let paths: Vec<_> = reply.drops().list.iter().map(|d| d.path.clone()).collect();
	assert_eq!(paths, [dropped]);
	assert_eq!(reply.take_output(), translate(BASIC));
}

#[test]
fn ignores_a_stop_for_a_block_that_is_not_open() {
	let input = BASIC.replace(
		"event: message_delta",
		"data: {\"type\":\"content_block_stop\",\"index\":7}\n\nevent: message_delta",
	);
	assert_eq!(translate(&input), translate(BASIC));
}

#[test]
fn later_message_delta_updates_usage_and_keeps_the_stop_reason() {
	let input = BASIC.replace(
		"event: message_stop",
		"data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":null},\"usage\":{\"output_tokens\":99}}\n\nevent: message_stop",
	);
	let output = String::from_utf8(translate(&input).to_vec()).unwrap();
	assert_eq!(output.matches("finish_reason").count(), 1);
	assert!(output.contains(r#""finish_reason":"stop""#));
	assert!(output.contains(r#""completion_tokens":99"#));
}

/// A reply with no usable stop reason is closed without claiming one.
#[rstest::rstest]
#[case::unknown_reason(BASIC.replace("end_turn", "new_reason"))]
#[case::no_reason(BASIC.replace("\"stop_reason\":\"end_turn\"", "\"stop_reason\":null"))]
#[case::closed_mid_reply(BASIC.split_once("event: content_block_stop").unwrap().0.to_string())]
#[case::empty(String::new())]
fn missing_stop_reason_sends_no_finish_reason(#[case] input: String) {
	let output = String::from_utf8(translate(&input).to_vec()).unwrap();
	assert!(!output.contains("finish_reason"), "{output}");
	assert!(!output.contains("\"error\""), "{output}");
	assert!(output.ends_with("data: [DONE]\n\n"), "{output}");
}

#[test]
fn usage_without_a_stop_reason_does_not_hide_truncation() {
	let (prefix, _) = BASIC.split_once(r#"{"type":"message_stop"#).unwrap();
	let input = prefix.replace("\"end_turn\"", "null") + r#"{"type":"mess"#;
	let output = String::from_utf8(translate(&input).to_vec()).unwrap();
	assert!(output.contains("Stream ended inside an event"), "{output}");
	assert!(!output.contains("[DONE]"));
}

/// Input that stops inside an event lost data, unless the reply had already ended.
#[rstest::rstest]
#[case::inside_a_delta("Hi there", false)]
#[case::inside_message_stop("{\"type\":\"message_stop", true)]
fn input_that_stops_inside_an_event(#[case] cut_at: &str, #[case] complete: bool) {
	let end = BASIC.rfind(cut_at).unwrap() + 4;
	let mut reply = MessagesToCompletions::new(1024, 123);
	reply.push(&BASIC.as_bytes()[..end]);
	reply.finish();
	if complete {
		assert_eq!(reply.take_output(), translate(BASIC));
	} else {
		assert!(reply.early_failure().is_some());
	}
}

#[rstest::rstest]
#[case(include_str!("../../../tests/response/anthropic/stream_thinking.json"))]
#[case(include_str!("../../../tests/response/anthropic/stream_truncated_tool.json"))]
fn borrows_unescaped_deltas_from_the_frame(#[case] stream: &str) {
	let mut reader = super::messages::read_stream::Reader::default();
	let mut state = super::StreamState {
		usage: Default::default(),
		drops: super::Drops::new(false),
		draining: false,
	};
	let mut borrowed = 0;
	let mut escaped = 0;
	for frame in stream
		.lines()
		.filter_map(|line| line.strip_prefix("data: "))
	{
		let raw_payload = delta_payload(frame);
		reader
			.decode(frame.as_bytes(), &mut state, |event| {
				let Some(raw_payload) = raw_payload else {
					return;
				};
				let payload = match event {
					Event::Text(s)
					| Event::Reasoning(s)
					| Event::Signature(s)
					| Event::ToolArguments { arguments: s, .. } => s,
					_ => return,
				};
				if raw_payload.contains('\\') {
					assert!(matches!(payload, Cow::Owned(_)));
					escaped += 1;
				} else {
					assert!(
						frame.as_bytes().as_ptr_range().contains(&payload.as_ptr()),
						"{frame}"
					);
					borrowed += 1;
				}
			})
			.unwrap();
	}
	assert!(borrowed > 0 && escaped > 0);
}

// The payload of a `content_block_delta` frame as raw JSON, before unescaping.
fn delta_payload(frame: &str) -> Option<&str> {
	use std::collections::HashMap;

	use serde::Deserialize;
	use serde_json::value::RawValue;

	#[derive(Deserialize)]
	struct Frame<'a> {
		#[serde(rename = "type")]
		kind: &'a str,
		#[serde(borrow)]
		delta: Option<HashMap<&'a str, &'a RawValue>>,
	}
	let frame: Frame = serde_json::from_str(frame).unwrap();
	if frame.kind != "content_block_delta" {
		return None;
	}
	let delta = frame.delta.unwrap();
	let payload = ["text", "thinking", "signature", "partial_json"]
		.into_iter()
		.find_map(|field| delta.get(field))
		.unwrap();
	Some(payload.get())
}

#[rstest::rstest]
#[case("tool_use", "end_turn")]
#[case("server_tool_use", "pause_turn")]
fn streamed_tool_reply_matches_buffered(#[case] kind: &str, #[case] stop: &str) {
	use crate::conversion::ir::{Drops, ReadIntoIr, WriteFromIr};
	use crate::types::{completions::typed as chat, messages::typed::MessagesResponse};
	use serde_json::{Value, json};
	let input = include_str!("../../../tests/response/anthropic/stream_tool.json")
		.replace("\"type\":\"tool_use\"", &format!("\"type\":\"{kind}\""))
		.replace(
			"\"stop_reason\":\"tool_use\"",
			&format!("\"stop_reason\":\"{stop}\""),
		);
	let mut reply = MessagesToCompletions::new(1024, 123);
	reply.push(input.as_bytes());
	reply.finish();
	let output = String::from_utf8(reply.take_output().to_vec()).unwrap();
	let mut chunks = output
		.lines()
		.filter_map(|line| line.strip_prefix("data: "))
		.collect::<Vec<_>>();
	assert_eq!(chunks.pop(), Some("[DONE]"));
	let chunks = chunks
		.into_iter()
		.map(|line| serde_json::from_str::<Value>(line).unwrap())
		.collect::<Vec<_>>();
	let mut drops = Drops::new(true);
	let wire: MessagesResponse = serde_json::from_value(json!({
        "id":"msg_tool", "type":"message", "role":"assistant", "model":"claude-haiku-4-5-20251001",
        "content":[{"type":kind,"id":"toolu_01A","name":"get_weather","input":{"location":"San Francisco"}}],
        "stop_reason":stop, "usage":{"input_tokens":15,"output_tokens":12}
    })).unwrap();
	let Ok(buffered) = chat::Response::from_ir(wire.into_ir(&mut drops).unwrap(), &mut drops);
	let expected = serde_json::to_value(buffered).unwrap();
	let last = chunks.last().unwrap();
	assert_eq!(last["usage"], expected["usage"]);
	assert_eq!(
		last["choices"][0]["finish_reason"],
		expected["choices"][0]["finish_reason"]
	);
	let deltas = chunks
		.iter()
		.filter_map(|chunk| chunk["choices"][0]["delta"]["tool_calls"].get(0))
		.collect::<Vec<_>>();
	let tool = &expected["choices"][0]["message"]["tool_calls"][0];
	if tool.is_null() {
		assert!(deltas.is_empty());
	} else {
		assert_eq!(deltas[0]["id"], tool["id"]);
		assert_eq!(deltas[0]["function"]["name"], tool["function"]["name"]);
		let arguments: String = deltas
			.iter()
			.filter_map(|d| d["function"]["arguments"].as_str())
			.collect();
		assert_eq!(arguments, tool["function"]["arguments"]);
	}
}

#[rstest::rstest]
#[case("stream", "stop", 286)]
#[case("stream-parallel_tool_calls", "tool_calls", 72)]
#[case("stream-truncated_tool_call", "length", 12)]
#[case("stream-content_filter", "content_filter", 0)]
#[case("stream-azure_prompt_filter", "stop", 1)]
#[case("stream-length", "length", 40)]
#[case("stream-vllm_reasoning", "stop", 23)]
#[case("stream-gemini_thinking", "stop", 50)]
#[case("stream-gemini_tool_signature", "tool_calls", 36)]
#[case("stream_mistral_reasoning", "stop", 233)]
#[case("stream_tool_empty_content", "tool_calls", 8)]
fn completions_translation(#[case] fixture: &str, #[case] finish: &str, #[case] tokens: u64) {
	let input =
		std::fs::read_to_string(format!("src/tests/response/completions/{fixture}.json")).unwrap();
	let expected = fold(&input);
	for size in [1, input.len()] {
		let mut reply = super::CompletionsToCompletions::new(16384, 123);
		let mut output = Vec::new();
		for chunk in input.as_bytes().chunks(size) {
			reply.push(chunk);
			output.extend_from_slice(&reply.take_output());
		}
		reply.finish();
		output.extend_from_slice(&reply.take_output());
		let output = String::from_utf8(output).unwrap();
		assert!(output.ends_with("data: [DONE]\n\n"), "{fixture}: {output}");
		assert_eq!(fold(&output), expected, "{fixture}");
		let last = output
			.lines()
			.filter_map(|l| l.strip_prefix("data: "))
			.rev()
			.nth(1)
			.unwrap();
		let chunk: serde_json::Value = serde_json::from_str(last).unwrap();
		assert_eq!(chunk["choices"][0]["finish_reason"], finish);
		assert_eq!(chunk["usage"]["completion_tokens"], tokens);
	}
}

#[derive(Debug, Default, PartialEq)]
struct Answer {
	text: String,
	reasoning: String,
	tools: std::collections::BTreeMap<
		u32,
		crate::types::completions::typed::ChatCompletionMessageToolCallChunk,
	>,
}

fn fold(stream: &str) -> Answer {
	use crate::types::completions::typed::StreamResponse;
	let mut answer = Answer::default();
	for data in stream
		.lines()
		.filter_map(|l| l.strip_prefix("data: "))
		.take_while(|s| *s != "[DONE]")
	{
		let chunk: StreamResponse = serde_json::from_str(data).unwrap();
		for choice in chunk.choices {
			let delta = choice.delta;
			answer
				.text
				.push_str(delta.content.as_deref().unwrap_or_default());
			answer
				.reasoning
				.push_str(delta.reasoning().unwrap_or_default());
			for mut call in delta.tool_calls.into_iter().flatten() {
				let arguments = call
					.function
					.as_mut()
					.unwrap()
					.arguments
					.take()
					.unwrap_or_default();
				let tool = answer.tools.entry(call.index).or_insert(call);
				tool
					.function
					.as_mut()
					.unwrap()
					.arguments
					.get_or_insert_default()
					.push_str(&arguments);
			}
		}
	}
	answer
}

#[test]
fn completions_unknown_finish_is_an_error() {
	let mut reply = super::CompletionsToCompletions::new(2048, 123);
	reply.push(include_bytes!(
		"../../../tests/response/completions/stream-copilot_finish_reason_error.json"
	));
	reply.finish();
	assert!(reply.early_failure().is_some());
	assert!(reply.take_output().is_empty());
}

#[test]
fn completions_preserves_counts_across_partial_usage_updates() {
	let mut reply = super::CompletionsToCompletions::new(2048, 123);
	for usage in [r#"{"prompt_tokens":12}"#, r#"{"completion_tokens":0}"#] {
		reply.push(
			format!(
				r#"data: {{"id":"x","object":"chat.completion.chunk","choices":[],"usage":{usage}}}

"#
			)
			.as_bytes(),
		);
	}
	let usage = reply.usage().unwrap();
	assert_eq!((usage.input_tokens, usage.output_tokens), (12, 0));
}

#[test]
fn usage_keeps_previous_counts_and_distinguishes_zero() {
	let mut usage = super::UsageUpdate::default();
	usage.apply(super::UsageUpdate {
		input_tokens: Some(17),
		cache_read_tokens: Some(8),
		..Default::default()
	});
	assert!(usage.totals().is_none());
	usage.apply(super::UsageUpdate {
		output_tokens: Some(0),
		cache_read_tokens: Some(0),
		..Default::default()
	});
	let usage = usage.totals().unwrap();
	assert_eq!(usage.input_tokens, 17);
	assert_eq!(usage.output_tokens, 0);
	assert_eq!(usage.cache_read_tokens, Some(0));
	assert_eq!(usage.cache_write_tokens, None);
}

#[test]
fn completions_requires_done_and_drains_usage_after_failure() {
	let stream = include_str!("../../../tests/response/completions/stream.json");
	let (body, usage) = stream.rsplit_once("data: {").unwrap();
	let mut reply = super::CompletionsToCompletions::new(2048, 123);
	reply.push(body.as_bytes());
	let body = String::from_utf8(reply.take_output().to_vec()).unwrap();
	assert!(body.contains("Hi"));
	assert!(!body.contains("finish_reason"));
	reply.fail("interrupted");
	reply.push(format!("data: {{{usage}").as_bytes());
	reply.finish();
	let output = String::from_utf8(reply.take_output().to_vec()).unwrap();
	assert!(output.contains("interrupted"));
	assert!(!output.contains("[DONE]"));
	assert_eq!(reply.usage().unwrap().output_tokens, 286);
}

fn translate(input: &str) -> bytes::Bytes {
	let mut reply = MessagesToCompletions::new(1024, 123);
	reply.push(input.as_bytes());
	reply.finish();
	assert!(reply.early_failure().is_none());
	reply.take_output()
}
