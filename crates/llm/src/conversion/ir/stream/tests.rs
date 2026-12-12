use super::MessagesToCompletions;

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
	let error = reply.take_output();
	assert!(error.starts_with(b"data: {\"error\":"));
	assert!(!error.ends_with(b"[DONE]\n\n"));
	reply.finish();
	assert!(reply.take_output().is_empty());
}

#[test]
fn fails_before_output_and_drains_for_usage() {
	let mut reply = MessagesToCompletions::new(1024, 123);
	assert_eq!(reply.usage(), None);
	let (start, rest) = BASIC.split_once("event: content_block_start").unwrap();
	reply.push(start.as_bytes());
	reply.push(b"data: broken\n\n");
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

#[rstest::rstest]
#[case(
	"event: content_block_start",
	r#"{"type":"content_block_stop","index":0}"#
)]
#[case(
	"event: content_block_delta",
	r#"{"type":"content_block_stop","index":1}"#
)]
#[case(
	"event: content_block_delta",
	r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}"#
)]
#[case("event: content_block_delta", r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{}"}}"#)]
fn rejects_invalid_block_order(#[case] before: &str, #[case] event: &str) {
	let (prefix, _) = BASIC.split_once(before).unwrap();
	let mut reply = MessagesToCompletions::new(1024, 123);
	reply.push(format!("{prefix}data: {event}\n\n").as_bytes());
	assert!(reply.early_failure().is_some());
	assert!(reply.take_output().is_empty());
}
