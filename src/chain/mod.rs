/// Chain interaction module
///
/// This module provides functionality for:
/// - Connecting to Quantus nodes
/// - Submitting transactions and extrinsics
/// - Querying chain state
/// - Managing RPC connections
pub mod client;
pub(crate) mod metadata_validation;
pub mod quantus_subxt;
pub mod signing;

use std::sync::OnceLock;

/// SCALE-encoded runtime metadata bundled with this CLI build.
pub(crate) const BUNDLED_METADATA_BYTES: &[u8] = include_bytes!("../quantus_metadata.scale");

/// Decoded bundled runtime metadata, cached for the lifetime of the process.
pub(crate) fn bundled_metadata() -> &'static subxt::Metadata {
	static METADATA: OnceLock<subxt::Metadata> = OnceLock::new();
	METADATA.get_or_init(|| {
		<subxt::Metadata as codec::Decode>::decode(&mut &BUNDLED_METADATA_BYTES[..])
			.expect("valid checked-in metadata")
	})
}

#[cfg(test)]
pub(crate) fn test_metadata() -> subxt::Metadata {
	bundled_metadata().clone()
}
