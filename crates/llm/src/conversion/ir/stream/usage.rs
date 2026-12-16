use super::Usage;

/// Cumulative provider counts. A missing count keeps the previous value, including zero.
#[derive(Clone, Copy, Debug, Default)]
pub struct UsageUpdate {
	pub input_tokens: Option<u64>,
	pub output_tokens: Option<u64>,
	pub reasoning_tokens: Option<u64>,
	pub cache_read_tokens: Option<u64>,
	pub cache_write_tokens: Option<u64>,
	pub input_audio_tokens: Option<u64>,
	pub output_audio_tokens: Option<u64>,
}

impl UsageUpdate {
	pub fn apply(&mut self, next: Self) {
		self.input_tokens = next.input_tokens.or(self.input_tokens);
		self.output_tokens = next.output_tokens.or(self.output_tokens);
		self.reasoning_tokens = next.reasoning_tokens.or(self.reasoning_tokens);
		self.cache_read_tokens = next.cache_read_tokens.or(self.cache_read_tokens);
		self.cache_write_tokens = next.cache_write_tokens.or(self.cache_write_tokens);
		self.input_audio_tokens = next.input_audio_tokens.or(self.input_audio_tokens);
		self.output_audio_tokens = next.output_audio_tokens.or(self.output_audio_tokens);
	}

	pub fn totals(self) -> Option<Usage> {
		Some(Usage {
			input_tokens: self.input_tokens?,
			output_tokens: self.output_tokens?,
			reasoning_tokens: self.reasoning_tokens,
			cache_read_tokens: self.cache_read_tokens,
			cache_write_tokens: self.cache_write_tokens,
			input_audio_tokens: self.input_audio_tokens,
			output_audio_tokens: self.output_audio_tokens,
		})
	}
}

impl From<Usage> for UsageUpdate {
	fn from(value: Usage) -> Self {
		Self {
			input_tokens: Some(value.input_tokens),
			output_tokens: Some(value.output_tokens),
			reasoning_tokens: value.reasoning_tokens,
			cache_read_tokens: value.cache_read_tokens,
			cache_write_tokens: value.cache_write_tokens,
			input_audio_tokens: value.input_audio_tokens,
			output_audio_tokens: value.output_audio_tokens,
		}
	}
}
