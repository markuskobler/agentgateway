//! Serves a client stream from an IR stream translator.
//!
//! The body reads upstream only when the client polls for more output, and hands back whatever
//! that one upstream chunk produced, so a slow client holds back the provider instead of making
//! the gateway buffer the reply.
//!
//! What the reader cannot recognize is skipped. Three things fail a reply: an `error` event from
//! the provider, an event over the size limit, and input that fails or stops inside an event.
//! - After the first chunk, the client gets an OpenAI error event and no `[DONE]`, so it cannot
//!   read the failed reply as a complete one.
//! - Before the first chunk, the client gets the error event and then `[DONE]`. The response
//!   status was sent before the body, so it stays 200.
//! - When the upstream body itself fails, the client body fails too, after the error event if
//!   output had started.
//!
//! A stream that closes between events without a stop reason ends with `[DONE]` and no finish
//! reason.

use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Instant;

use ::http::HeaderMap;
use agent_core::strng;
use agent_http::{Body, RawBody};
use bytes::Bytes;
use http_body::{Body as HttpBody, Frame};
use pin_project_lite::pin_project;

use super::ir::Speed;
use super::ir::stream::{Event, MessagesToCompletions};
use super::messages::StreamingToolCalls;
use crate::types::messages::{AccountingUsage, usage_lines};
use crate::{LogContentFields, StreamingUsageGuard, types};

/// Translates an Anthropic Messages stream for a Chat Completions client.
pub(crate) fn messages_to_completions(
	body: Body,
	buffer_limit: usize,
	log: StreamingUsageGuard,
	log_content: LogContentFields,
) -> Body {
	let created = chrono::Utc::now().timestamp() as u32;
	let mut reply = MessagesToCompletions::new(buffer_limit, created);
	reply.reader.tool_calls = StreamingToolCalls::new(log_content.tool_calls);
	let translator = Translator {
		reply,
		log,
		completion: log_content.completion.then(String::new),
		last_token_at: None,
		logged_usage: None,
		early_failure_sent: false,
		closed: false,
	};
	body.transform_stream(|upstream| {
		RawBody::new(IrBody {
			upstream,
			translator,
			trailers: None,
			ended: false,
			pending_error: None,
		})
	})
}

pin_project! {
	struct IrBody {
		#[pin]
		upstream: RawBody,
		translator: Translator,
		trailers: Option<HeaderMap>,
		ended: bool,
		pending_error: Option<axum_core::Error>,
	}
}

impl HttpBody for IrBody {
	type Data = Bytes;
	type Error = axum_core::Error;

	fn poll_frame(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
	) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
		let mut this = self.project();
		loop {
			if *this.ended {
				if let Some(error) = this.pending_error.take() {
					return Poll::Ready(Some(Err(error)));
				}
				return Poll::Ready(
					this
						.trailers
						.take()
						.map(|trailers| Ok(Frame::trailers(trailers))),
				);
			}
			let output = match ready!(this.upstream.as_mut().poll_frame(cx)) {
				Some(Ok(frame)) => match frame.into_data() {
					Ok(data) => this.translator.push(&data),
					Err(frame) => {
						if let Ok(trailers) = frame.into_trailers() {
							*this.trailers = Some(trailers);
						}
						continue;
					},
				},
				Some(Err(error)) => {
					*this.ended = true;
					*this.pending_error = Some(error);
					this.translator.abort()
				},
				None => {
					*this.ended = true;
					this.translator.finish()
				},
			};
			// A chunk can hold only part of an event; read on until there is output to send.
			if !output.is_empty() {
				return Poll::Ready(Some(Ok(Frame::data(output))));
			}
		}
	}
}

/// The IR translator and the telemetry it reports through the usage guard.
struct Translator {
	reply: MessagesToCompletions,
	log: StreamingUsageGuard,
	completion: Option<String>,
	last_token_at: Option<Instant>,
	logged_usage: Option<AccountingUsage>,
	early_failure_sent: bool,
	closed: bool,
}

impl Translator {
	fn push(&mut self, chunk: &[u8]) -> Bytes {
		let Self {
			reply,
			log,
			completion,
			last_token_at,
			..
		} = self;
		reply.push_observed(chunk, |event| {
			observe(event, log, completion, last_token_at);
		});
		self.output()
	}

	fn finish(&mut self) -> Bytes {
		self.reply.finish();
		let output = self.output();
		self.close();
		output
	}

	/// The upstream body failed, which fails the client body. That is the only signal a client
	/// needs when nothing was sent yet.
	fn abort(&mut self) -> Bytes {
		self.early_failure_sent = true;
		self.reply.fail("Upstream stream failed");
		self.finish()
	}

	fn output(&mut self) -> Bytes {
		self.log_usage();
		if !self.early_failure_sent
			&& let Some(error) = self.reply.early_failure()
		{
			self.early_failure_sent = true;
			let mut event = b"data: ".to_vec();
			serde_json::to_writer(&mut event, error).expect("an OpenAI error is plain JSON");
			event.extend_from_slice(b"\n\ndata: [DONE]\n\n");
			return Bytes::from(event);
		}
		self.reply.take_output()
	}

	/// Counts arrive in `message_start` and `message_delta`, including after an error.
	fn log_usage(&mut self) {
		let usage = self.reply.reader.accounting();
		if usage != self.logged_usage
			&& let Some(usage) = usage
		{
			self.logged_usage = Some(usage);
			self.log.update(|r| usage.apply(&mut r.response));
		}
	}

	/// Records what the reply produced, once, at the end of input or when the client goes away.
	fn close(&mut self) {
		if std::mem::replace(&mut self.closed, true) {
			return;
		}
		self.log_usage();
		let reader = &mut self.reply.reader;
		let reason = reader.stop_reason().as_ref().and_then(types::serialize_str);
		let mut lines = (!reader.iterations().is_empty()).then(|| usage_lines(reader.iterations()));
		let mut completion = self.completion.take();
		let mut output_messages = reader.tool_calls.take_output_messages(reason.clone());
		self.log.update(|r| {
			if let Some(lines) = lines.take() {
				r.response.usage_lines = lines;
			}
			if let Some(completion) = completion.take() {
				r.response.completion = Some(vec![completion]);
			}
			if let Some(reason) = &reason {
				r.response.set_finish_reason(0, reason.clone());
			}
			if output_messages.is_some() {
				r.response.output_messages = output_messages.take();
			}
		});
	}
}

impl Drop for Translator {
	fn drop(&mut self) {
		self.close();
	}
}

fn observe(
	event: &Event<'_>,
	log: &StreamingUsageGuard,
	completion: &mut Option<String>,
	last_token_at: &mut Option<Instant>,
) {
	match event {
		Event::Start {
			id,
			model,
			speed,
			service_tier,
		} => log.update(|r| {
			r.response.provider_model = Some(strng::new(model));
			r.response.response_id = Some(strng::new(id));
			r.response.service_tier = match speed {
				Some(Speed::Fast) => Some(strng::literal!("fast")),
				_ => service_tier.as_deref().map(strng::new),
			};
		}),
		Event::Text(text) => {
			if let Some(completion) = completion {
				completion.push_str(text);
			}
			record_token(log, last_token_at);
		},
		Event::Reasoning(_) | Event::Signature(_) | Event::ToolArguments { .. } => {
			record_token(log, last_token_at)
		},
		Event::ToolStart { .. } => {},
	}
}

fn record_token(log: &StreamingUsageGuard, last_token_at: &mut Option<Instant>) {
	let now = Instant::now();
	match last_token_at.replace(now) {
		None => log.update(|r| r.response.first_token = Some(now)),
		Some(previous) => log.update(|r| {
			r.response
				.inter_chunk_latencies
				.record(now.duration_since(previous))
		}),
	}
}
