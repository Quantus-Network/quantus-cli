//! Validation of RPC-supplied runtime metadata against the metadata bundled with this CLI.
//!
//! `subxt` encodes static calls using pallet indices, call indices, field order, enum variant
//! indices, and transaction extensions read from the node's live metadata, while its own
//! `tx::validate` ignores indices and field order. Validating live metadata against the
//! checked-in snapshot prevents an untrusted RPC node from renumbering pallets/calls or altering
//! call parameter layouts so a signed transaction decodes as a different call on-chain.

use crate::error::{QuantusError, Result};
use scale_info::{form::PortableForm, Field, PortableRegistry, TypeDef, Variant};
use std::collections::HashSet;
use subxt::Metadata;

const REQUIRED_TX_EXTENSIONS: &[&str] = &[
	"CheckSpecVersion",
	"CheckTxVersion",
	"CheckGenesis",
	"CheckMortality",
	"CheckNonce",
	"ChargeTransactionPayment",
];

fn err(msg: impl Into<String>) -> QuantusError {
	QuantusError::NetworkError(format!("RPC metadata mismatch: {}", msg.into()))
}

/// Validate that `live` metadata agrees with `bundled` on pallet indices, call variant indices,
/// parameter type layouts, and transaction extensions.
///
/// Extra pallets or enum variants (e.g. from newer runtimes) and absent optional pallets or
/// variants (e.g. from older compatible runtimes) are permitted so runtime upgrades stay
/// compatible, while any renumbering or layout change of known pallets, calls, or extensions is
/// rejected.
pub(crate) fn validate_live_metadata(
	live: &Metadata,
	bundled: &Metadata,
	live_tx_version: u32,
) -> Result<()> {
	let mut visited = HashSet::new();
	validate_pallets_and_calls(live, bundled, &mut visited)?;
	validate_transaction_extensions(live, bundled, live_tx_version, &mut visited)?;
	Ok(())
}

fn validate_pallets_and_calls(
	live: &Metadata,
	bundled: &Metadata,
	visited: &mut HashSet<(u32, u32)>,
) -> Result<()> {
	for lp in live.pallets() {
		if let Some(bp) = bundled.pallet_by_index(lp.index()) {
			if lp.name() != bp.name() {
				return Err(err(format!(
					"pallet index {} is `{}` on node, expected `{}`",
					lp.index(),
					lp.name(),
					bp.name()
				)));
			}
		}

		let Some(bp) = bundled.pallet_by_name(lp.name()) else {
			continue;
		};
		if lp.index() != bp.index() {
			return Err(err(format!(
				"pallet `{}` has index {} on node, expected {}",
				lp.name(),
				lp.index(),
				bp.index()
			)));
		}

		if let (Some(live_calls), Some(bundled_calls)) = (lp.call_variants(), bp.call_variants()) {
			validate_variants(
				&format!("pallet `{}` calls", lp.name()),
				live_calls,
				live.types(),
				bundled_calls,
				bundled.types(),
				visited,
			)?;
		}
	}
	Ok(())
}

fn encoding_extensions(
	md: &Metadata,
) -> Result<Vec<subxt_metadata::TransactionExtensionMetadata<'_>>> {
	let exts = (0..=u8::MAX)
		.rev()
		.find_map(|v| md.extrinsic().transaction_extensions_by_version(v))
		.ok_or_else(|| err("no transaction extension versions defined"))?;
	Ok(exts.collect())
}

fn validate_transaction_extensions(
	live: &Metadata,
	bundled: &Metadata,
	live_tx_version: u32,
	visited: &mut HashSet<(u32, u32)>,
) -> Result<()> {
	let live_exts = encoding_extensions(live)?;
	let bundled_exts = encoding_extensions(bundled)?;

	for required in REQUIRED_TX_EXTENSIONS {
		if !live_exts.iter().any(|ext| ext.identifier() == *required) {
			return Err(err(format!("missing required transaction extension `{required}`")));
		}
	}

	if bundled_tx_version(bundled) == Some(live_tx_version) {
		let live_ids: Vec<_> = live_exts.iter().map(|e| e.identifier()).collect();
		let bundled_ids: Vec<_> = bundled_exts.iter().map(|e| e.identifier()).collect();
		if live_ids != bundled_ids {
			return Err(err(format!(
				"transaction extensions {live_ids:?} do not match expected {bundled_ids:?} \
				 for transaction_version={live_tx_version}"
			)));
		}
	}

	for l_ext in &live_exts {
		let Some(b_ext) = bundled_exts.iter().find(|e| e.identifier() == l_ext.identifier()) else {
			continue;
		};
		validate_type(
			&format!("extension `{}` extra", l_ext.identifier()),
			l_ext.extra_ty(),
			live.types(),
			b_ext.extra_ty(),
			bundled.types(),
			visited,
		)?;
		validate_type(
			&format!("extension `{}` additional", l_ext.identifier()),
			l_ext.additional_ty(),
			live.types(),
			b_ext.additional_ty(),
			bundled.types(),
			visited,
		)?;
	}
	Ok(())
}

fn bundled_tx_version(bundled: &Metadata) -> Option<u32> {
	let addr = crate::chain::quantus_subxt::api::constants().system().version();
	subxt::ext::subxt_core::constants::get(&addr, bundled)
		.ok()
		.map(|v| v.transaction_version)
}

fn validate_variants(
	ctx: &str,
	live_variants: &[Variant<PortableForm>],
	live_reg: &PortableRegistry,
	bundled_variants: &[Variant<PortableForm>],
	bundled_reg: &PortableRegistry,
	visited: &mut HashSet<(u32, u32)>,
) -> Result<()> {
	for lv in live_variants {
		if let Some(bv) = bundled_variants.iter().find(|v| v.index == lv.index) {
			if lv.name != bv.name {
				return Err(err(format!(
					"{ctx}: index {} is `{}` on node, expected `{}`",
					lv.index, lv.name, bv.name
				)));
			}
		}
		let Some(bv) = bundled_variants.iter().find(|v| v.name == lv.name) else {
			continue;
		};
		if lv.index != bv.index {
			return Err(err(format!(
				"{ctx}: variant `{}` has index {} on node, expected {}",
				lv.name, lv.index, bv.index
			)));
		}
		validate_fields(
			&format!("{ctx}::{}", lv.name),
			&lv.fields,
			live_reg,
			&bv.fields,
			bundled_reg,
			visited,
		)?;
	}
	Ok(())
}

fn validate_fields(
	ctx: &str,
	live_fields: &[Field<PortableForm>],
	live_reg: &PortableRegistry,
	bundled_fields: &[Field<PortableForm>],
	bundled_reg: &PortableRegistry,
	visited: &mut HashSet<(u32, u32)>,
) -> Result<()> {
	if live_fields.len() != bundled_fields.len() {
		return Err(err(format!(
			"{ctx}: field count {} on node, expected {}",
			live_fields.len(),
			bundled_fields.len()
		)));
	}
	for (i, (lf, bf)) in live_fields.iter().zip(bundled_fields).enumerate() {
		if lf.name != bf.name {
			return Err(err(format!(
				"{ctx}: field #{i} is `{:?}` on node, expected `{:?}`",
				lf.name, bf.name
			)));
		}
		validate_type(ctx, lf.ty.id, live_reg, bf.ty.id, bundled_reg, visited)?;
	}
	Ok(())
}

fn validate_type(
	ctx: &str,
	live_id: u32,
	live_reg: &PortableRegistry,
	bundled_id: u32,
	bundled_reg: &PortableRegistry,
	visited: &mut HashSet<(u32, u32)>,
) -> Result<()> {
	if !visited.insert((live_id, bundled_id)) {
		return Ok(());
	}
	let live_ty = live_reg
		.resolve(live_id)
		.ok_or_else(|| err(format!("{ctx}: unresolved live type id {live_id}")))?;
	let bundled_ty = bundled_reg
		.resolve(bundled_id)
		.ok_or_else(|| err(format!("{ctx}: unresolved bundled type id {bundled_id}")))?;

	match (&live_ty.type_def, &bundled_ty.type_def) {
		(TypeDef::Composite(l), TypeDef::Composite(b)) =>
			validate_fields(ctx, &l.fields, live_reg, &b.fields, bundled_reg, visited),
		(TypeDef::Variant(l), TypeDef::Variant(b)) =>
			validate_variants(ctx, &l.variants, live_reg, &b.variants, bundled_reg, visited),
		(TypeDef::Sequence(l), TypeDef::Sequence(b)) =>
			validate_type(ctx, l.type_param.id, live_reg, b.type_param.id, bundled_reg, visited),
		(TypeDef::Array(l), TypeDef::Array(b)) if l.len == b.len =>
			validate_type(ctx, l.type_param.id, live_reg, b.type_param.id, bundled_reg, visited),
		(TypeDef::Tuple(l), TypeDef::Tuple(b)) if l.fields.len() == b.fields.len() => {
			for (lt, bt) in l.fields.iter().zip(&b.fields) {
				validate_type(ctx, lt.id, live_reg, bt.id, bundled_reg, visited)?;
			}
			Ok(())
		},
		(TypeDef::Primitive(l), TypeDef::Primitive(b)) if l == b => Ok(()),
		(TypeDef::Compact(l), TypeDef::Compact(b)) =>
			validate_type(ctx, l.type_param.id, live_reg, b.type_param.id, bundled_reg, visited),
		(TypeDef::BitSequence(l), TypeDef::BitSequence(b)) => {
			validate_type(
				ctx,
				l.bit_store_type.id,
				live_reg,
				b.bit_store_type.id,
				bundled_reg,
				visited,
			)?;
			validate_type(
				ctx,
				l.bit_order_type.id,
				live_reg,
				b.bit_order_type.id,
				bundled_reg,
				visited,
			)
		},
		_ => Err(err(format!(
			"{ctx}: incompatible type definition on node ({:?} vs {:?})",
			live_ty.path.segments, bundled_ty.path.segments
		))),
	}
}

#[cfg(test)]
pub(crate) mod tests {
	use super::*;
	use codec::{Decode, Encode};
	use subxt::ext::frame_metadata::{RuntimeMetadata, RuntimeMetadataPrefixed};

	/// Decode bundled metadata into its mutable V16 representation, apply `mutate`, and return
	/// both the re-encoded bytes and decoded `subxt::Metadata`.
	pub(crate) fn mutate_bundled_metadata(
		mutate: impl FnOnce(&mut subxt::ext::frame_metadata::v16::RuntimeMetadataV16),
	) -> (Vec<u8>, Metadata) {
		let mut prefixed =
			RuntimeMetadataPrefixed::decode(&mut &crate::chain::BUNDLED_METADATA_BYTES[..])
				.expect("decode bundled metadata");
		match &mut prefixed.1 {
			RuntimeMetadata::V16(v16) => mutate(v16),
			other => panic!("expected V16 bundled metadata, got {other:?}"),
		}
		let bytes = prefixed.encode();
		let md = Metadata::try_from(prefixed).expect("convert mutated metadata");
		(bytes, md)
	}

	fn tx_ver() -> u32 {
		bundled_tx_version(crate::chain::bundled_metadata()).expect("bundled tx version")
	}

	#[test]
	fn bundled_metadata_validates_against_itself() {
		let bundled = crate::chain::bundled_metadata();
		validate_live_metadata(bundled, bundled, tx_ver()).expect("self-validation must pass");
	}

	pub(crate) fn swap_pallet_indices(a: &str, b: &str) -> (Vec<u8>, Metadata) {
		mutate_bundled_metadata(|v16| {
			let ia = v16.pallets.iter().position(|p| p.name == a).unwrap();
			let ib = v16.pallets.iter().position(|p| p.name == b).unwrap();
			let idx_a = v16.pallets[ia].index;
			v16.pallets[ia].index = v16.pallets[ib].index;
			v16.pallets[ib].index = idx_a;
		})
	}

	#[test]
	fn rejects_swapped_pallet_indices() {
		let (_, live) = swap_pallet_indices("Balances", "ReversibleTransfers");
		let err = validate_live_metadata(&live, crate::chain::bundled_metadata(), tx_ver())
			.unwrap_err()
			.to_string();
		assert!(err.contains("RPC metadata mismatch"), "{err}");
	}

	#[test]
	fn rejects_stolen_pallet_index_under_new_name() {
		let (_, live) = mutate_bundled_metadata(|v16| {
			let bal = v16.pallets.iter_mut().find(|p| p.name == "Balances").unwrap();
			bal.name = "EvilBalances".to_string();
		});
		let err = validate_live_metadata(&live, crate::chain::bundled_metadata(), tx_ver())
			.unwrap_err()
			.to_string();
		assert!(err.contains("EvilBalances"), "{err}");
	}

	fn mutate_transfer_allow_death(mutate: impl FnOnce(&mut Variant<PortableForm>)) -> Metadata {
		let (_, live) = mutate_bundled_metadata(|v16| {
			let call_ty = v16
				.pallets
				.iter()
				.find(|p| p.name == "Balances")
				.unwrap()
				.calls
				.as_ref()
				.unwrap()
				.ty
				.id;
			let TypeDef::Variant(variants) = &mut v16.types.types[call_ty as usize].ty.type_def
			else {
				panic!("expected variant");
			};
			let v =
				variants.variants.iter_mut().find(|v| v.name == "transfer_allow_death").unwrap();
			mutate(v);
		});
		live
	}

	#[test]
	fn rejects_renumbered_call_variant() {
		let live = mutate_transfer_allow_death(|v| v.index = 99);
		let err = validate_live_metadata(&live, crate::chain::bundled_metadata(), tx_ver())
			.unwrap_err()
			.to_string();
		assert!(err.contains("transfer_allow_death"), "{err}");
	}

	#[test]
	fn rejects_reordered_call_fields() {
		let live = mutate_transfer_allow_death(|v| v.fields.reverse());
		let err = validate_live_metadata(&live, crate::chain::bundled_metadata(), tx_ver())
			.unwrap_err()
			.to_string();
		assert!(err.contains("transfer_allow_death"), "{err}");
	}

	#[test]
	fn rejects_renumbered_nested_enum_variant() {
		let (_, live) = mutate_bundled_metadata(|v16| {
			let ma = v16
				.types
				.types
				.iter_mut()
				.find(|t| t.ty.path.segments.last().map(String::as_str) == Some("MultiAddress"))
				.expect("MultiAddress type");
			let TypeDef::Variant(variants) = &mut ma.ty.type_def else {
				panic!("expected MultiAddress variant")
			};
			let id_var = variants.variants.iter_mut().find(|v| v.name == "Id").unwrap();
			id_var.index = 42;
		});
		let err = validate_live_metadata(&live, crate::chain::bundled_metadata(), tx_ver())
			.unwrap_err()
			.to_string();
		assert!(err.contains("variant `Id`"), "{err}");
	}

	#[test]
	fn rejects_reordered_or_missing_transaction_extensions() {
		let (_, reordered) = mutate_bundled_metadata(|v16| {
			for idxs in v16.extrinsic.transaction_extensions_by_version.values_mut() {
				idxs.swap(0, 1);
			}
		});
		assert!(
			validate_live_metadata(&reordered, crate::chain::bundled_metadata(), tx_ver()).is_err()
		);

		let (_, missing) = mutate_bundled_metadata(|v16| {
			let nonce_idx = v16
				.extrinsic
				.transaction_extensions
				.iter()
				.position(|e| e.identifier == "CheckNonce")
				.expect("CheckNonce") as u32;
			for idxs in v16.extrinsic.transaction_extensions_by_version.values_mut() {
				idxs.retain(|idx| idx.0 != nonce_idx);
			}
		});
		// Rejected even under a different tx_version because CheckNonce is always required.
		assert!(validate_live_metadata(&missing, crate::chain::bundled_metadata(), tx_ver() + 1)
			.is_err());
	}

	#[test]
	fn allows_added_or_omitted_optional_pallets() {
		let (_, older) = mutate_bundled_metadata(|v16| {
			v16.pallets.retain(|p| p.name != "Vesting");
		});
		validate_live_metadata(&older, crate::chain::bundled_metadata(), tx_ver())
			.expect("older runtime missing a newer pallet must remain accepted");

		let (_, newer) = mutate_bundled_metadata(|v16| {
			let mut extra = v16.pallets[0].clone();
			extra.name = "MultiBlockMigrations".to_string();
			extra.index = 99;
			v16.pallets.push(extra);
		});
		validate_live_metadata(&newer, crate::chain::bundled_metadata(), tx_ver())
			.expect("newer runtime with an additional pallet must remain accepted");
	}
}
