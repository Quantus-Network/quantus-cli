use crate::{
	chain::{client::QuantusClient, quantus_subxt},
	cli::common::{
		resolve_address_with_subxt_account_id, resolve_to_subxt_account_id, SubxtAccountId32,
	},
	error::Result,
	log_info, log_print, log_success, log_verbose,
};
use colored::Colorize;

/// Account balance data
pub struct AccountBalanceData {
	pub free: u128,
	pub reserved: u128,
	pub frozen: u128,
}

/// Get full account balance data (free, reserved, frozen) from on-chain storage.
pub async fn get_account_data(
	quantus_client: &QuantusClient,
	account_address: &str,
) -> Result<AccountBalanceData> {
	use quantus_subxt::api;

	log_verbose!("💰 Querying balance for account: {}", account_address.bright_green());

	let account_id = resolve_to_subxt_account_id(account_address)?;

	// Build the storage key for `System::Account` and fetch (or default-init) it.
	let storage_addr = api::storage().system().account(account_id);

	// Get the latest block hash to read from the latest state (not finalized)
	let latest_block_hash = quantus_client.get_latest_block().await?;

	let storage_at = quantus_client.client().storage().at(latest_block_hash);

	let account_info = storage_at.fetch_or_default(&storage_addr).await.map_err(|e| {
		crate::error::QuantusError::NetworkError(format!("Failed to fetch account info: {e:?}"))
	})?;

	Ok(AccountBalanceData {
		free: account_info.data.free,
		reserved: account_info.data.reserved,
		frozen: account_info.data.frozen,
	})
}

/// Get the `free` balance for the given account using on-chain storage.
pub async fn get_balance(quantus_client: &QuantusClient, account_address: &str) -> Result<u128> {
	let data = get_account_data(quantus_client, account_address).await?;
	Ok(data.free)
}

/// Get chain properties for formatting (uses system.rs ChainHead API)
pub async fn get_chain_properties(quantus_client: &QuantusClient) -> Result<(String, u8)> {
	// Use the shared ChainHead API from system.rs to avoid duplication
	match crate::cli::system::get_complete_chain_info(quantus_client.node_url()).await {
		Ok(chain_info) => {
			log_verbose!(
				"💰 Token: {} with {} decimals",
				chain_info.token.symbol,
				chain_info.token.decimals
			);

			Ok((chain_info.token.symbol, chain_info.token.decimals))
		},
		Err(e) => {
			log_verbose!("❌ ChainHead API failed: {:?}", e);
			Err(e)
		},
	}
}

/// Format balance with token symbol
pub async fn format_balance_with_symbol(
	quantus_client: &QuantusClient,
	amount: u128,
) -> Result<String> {
	let (symbol, decimals) = get_chain_properties(quantus_client).await?;
	let formatted_amount = format_balance(amount, decimals);
	Ok(format!("{formatted_amount} {symbol}"))
}

/// Format balance with proper decimals
pub fn format_balance(amount: u128, decimals: u8) -> String {
	if decimals == 0 {
		return amount.to_string();
	}

	let Some(divisor) = 10_u128.checked_pow(decimals as u32) else {
		return format!("<unsupported decimals: {decimals}>");
	};
	let whole_part = amount / divisor;
	let fractional_part = amount % divisor;

	if fractional_part == 0 {
		whole_part.to_string()
	} else {
		let fractional_str = format!("{:0width$}", fractional_part, width = decimals as usize);
		let fractional_str = fractional_str.trim_end_matches('0');

		if fractional_str.is_empty() {
			whole_part.to_string()
		} else {
			format!("{whole_part}.{fractional_str}")
		}
	}
}

/// Parse human-readable amount string to raw chain units
pub async fn parse_amount(quantus_client: &QuantusClient, amount_str: &str) -> Result<u128> {
	let (_, decimals) = get_chain_properties(quantus_client).await?;
	parse_amount_with_decimals(amount_str, decimals)
}

/// Parse amount string with specific decimals
pub fn parse_amount_with_decimals(amount_str: &str, decimals: u8) -> Result<u128> {
	let amount_part = amount_str.trim();

	if amount_part.is_empty() {
		return Err(crate::error::QuantusError::Generic("Amount cannot be empty".to_string()));
	}

	if amount_part.starts_with('-') {
		return Err(crate::error::QuantusError::Generic("Amount cannot be negative".to_string()));
	}

	let normalized_amount_part = amount_part.strip_prefix('+').unwrap_or(amount_part);
	let mut parts = normalized_amount_part.split('.');
	let whole_part = parts.next().unwrap_or_default();
	let fractional_part = parts.next();
	if parts.next().is_some() {
		return Err(crate::error::QuantusError::Generic(format!(
			"Invalid amount format: '{amount_part}'. Use plain decimal strings like '10', '10.5', or '0.0001'"
		)));
	}

	if whole_part.is_empty() && fractional_part.is_none() {
		return Err(crate::error::QuantusError::Generic(format!(
			"Invalid amount format: '{amount_part}'. Use plain decimal strings like '10', '10.5', or '0.0001'"
		)));
	}

	if !whole_part.is_empty() && !whole_part.chars().all(|ch| ch.is_ascii_digit()) {
		return Err(crate::error::QuantusError::Generic(format!(
			"Invalid amount format: '{amount_part}'. Use plain decimal strings like '10', '10.5', or '0.0001'"
		)));
	}

	let fractional_part = fractional_part.unwrap_or_default();
	if !fractional_part.is_empty() && !fractional_part.chars().all(|ch| ch.is_ascii_digit()) {
		return Err(crate::error::QuantusError::Generic(format!(
			"Invalid amount format: '{amount_part}'. Use plain decimal strings like '10', '10.5', or '0.0001'"
		)));
	}

	if whole_part.is_empty() && fractional_part.is_empty() {
		return Err(crate::error::QuantusError::Generic(format!(
			"Invalid amount format: '{amount_part}'. Use plain decimal strings like '10', '10.5', or '0.0001'"
		)));
	}

	if fractional_part.len() > decimals as usize {
		return Err(crate::error::QuantusError::Generic(format!(
			"Too many decimal places. Maximum {decimals} decimal places allowed for this chain"
		)));
	}

	let multiplier = 10_u128.checked_pow(decimals as u32).ok_or_else(|| {
		crate::error::QuantusError::Generic(format!("Unsupported chain decimals value: {decimals}"))
	})?;

	let whole_value = if whole_part.is_empty() {
		0
	} else {
		whole_part.parse::<u128>().map_err(|_| {
			crate::error::QuantusError::Generic(format!(
				"Amount is too large to represent: '{amount_part}'"
			))
		})?
	};

	let whole_raw = whole_value.checked_mul(multiplier).ok_or_else(|| {
		crate::error::QuantusError::Generic(format!(
			"Amount is too large to represent: '{amount_part}'"
		))
	})?;

	let fractional_raw = if fractional_part.is_empty() {
		0
	} else {
		let fractional_value = fractional_part.parse::<u128>().map_err(|_| {
			crate::error::QuantusError::Generic(format!(
				"Amount is too large to represent: '{amount_part}'"
			))
		})?;
		let padding = decimals as usize - fractional_part.len();
		let scale = 10_u128.checked_pow(padding as u32).ok_or_else(|| {
			crate::error::QuantusError::Generic(format!(
				"Unsupported chain decimals value: {decimals}"
			))
		})?;
		fractional_value.checked_mul(scale).ok_or_else(|| {
			crate::error::QuantusError::Generic(format!(
				"Amount is too large to represent: '{amount_part}'"
			))
		})?
	};

	let raw_amount = whole_raw.checked_add(fractional_raw).ok_or_else(|| {
		crate::error::QuantusError::Generic(format!(
			"Amount is too large to represent: '{amount_part}'"
		))
	})?;

	if raw_amount == 0 {
		return Err(crate::error::QuantusError::Generic(
			"Amount too small to represent in chain units".to_string(),
		));
	}

	Ok(raw_amount)
}

/// Validate and format amount for display before sending
pub async fn validate_and_format_amount(
	quantus_client: &QuantusClient,
	amount_str: &str,
) -> Result<(u128, String)> {
	let raw_amount = parse_amount(quantus_client, amount_str).await?;
	let formatted = format_balance_with_symbol(quantus_client, raw_amount).await?;
	Ok((raw_amount, formatted))
}

pub(crate) fn checked_add(lhs: u128, rhs: u128, context: &str) -> Result<u128> {
	lhs.checked_add(rhs).ok_or_else(|| {
		crate::error::QuantusError::Generic(format!("Value overflow while computing {context}"))
	})
}

pub fn effective_tip_amount(tip: Option<u128>) -> u128 {
	tip.unwrap_or_default()
}

pub(crate) fn positive_tip_amount(tip: Option<u128>) -> Option<u128> {
	tip.filter(|tip_amount| *tip_amount > 0)
}

pub(crate) fn build_transfer_call_for_account_id(
	to_account_id: SubxtAccountId32,
	amount: u128,
	keep_alive: bool,
) -> Box<dyn subxt::tx::Payload + Send + Sync> {
	let dest = subxt::ext::subxt_core::utils::MultiAddress::Id(to_account_id);
	let balances = quantus_subxt::api::tx().balances();
	if keep_alive {
		Box::new(balances.transfer_keep_alive(dest, amount))
	} else {
		Box::new(balances.transfer_allow_death(dest, amount))
	}
}

/// Move the whole free balance, with the chain deducting the exact fee.
///
/// `keep_alive` leaves the existential deposit behind instead of reaping the account.
fn build_transfer_all_call_for_account_id(
	to_account_id: SubxtAccountId32,
	keep_alive: bool,
) -> Box<dyn subxt::tx::Payload + Send + Sync> {
	Box::new(
		quantus_subxt::api::tx().balances().transfer_all(
			subxt::ext::subxt_core::utils::MultiAddress::Id(to_account_id),
			keep_alive,
		),
	)
}

pub(crate) fn build_batch_transfer_call(
	transfers: &[(String, u128)],
) -> Result<impl subxt::tx::Payload> {
	use quantus_subxt::api::runtime_types::{
		pallet_balances::pallet::Call as BalancesCall, quantus_runtime::RuntimeCall,
	};

	let mut calls = Vec::with_capacity(transfers.len());
	for (to_address, amount) in transfers {
		let to_account_id = resolve_to_subxt_account_id(to_address)?;

		calls.push(RuntimeCall::Balances(BalancesCall::transfer_allow_death {
			dest: subxt::ext::subxt_core::utils::MultiAddress::Id(to_account_id),
			value: *amount,
		}));
	}

	// batch_all is atomic: any child call failure aborts and reverts the whole batch.
	// utility.batch() can partially apply earlier calls and still return Ok.
	Ok(quantus_subxt::api::tx().utility().batch_all(calls))
}

pub async fn estimate_transaction_partial_fee<Call>(
	quantus_client: &QuantusClient,
	signer: &crate::wallet::WalletSigner,
	call: &Call,
	tip: Option<u128>,
) -> Result<u128>
where
	Call: subxt::tx::Payload,
{
	// Cold wallets can't sign locally; the fixed-length Dilithium signature
	// means a dummy-signature estimate is just as accurate.
	if let crate::wallet::WalletSigner::Cold { address, .. } = signer {
		use sp_core::crypto::Ss58Codec;
		let account = sp_core::crypto::AccountId32::from_ss58check_with_version(address)
			.map_err(|e| {
				crate::error::QuantusError::Generic(format!("Invalid cold wallet address: {e:?}"))
			})?
			.0;
		return crate::cli::cold_signing::estimate_cold_fee(
			quantus_client,
			call,
			&account,
			tip.unwrap_or(0),
		)
		.await
		.ok_or(crate::error::QuantusError::NetworkError(
			"Failed to estimate transaction fee".to_string(),
		));
	}
	let from_keypair = signer.as_hot().expect("cold arm returned above");
	let signer = from_keypair.to_subxt_signer(quantus_client.signing_context()).map_err(|e| {
		crate::error::QuantusError::NetworkError(format!("Failed to convert keypair: {e:?}"))
	})?;

	use subxt::config::DefaultExtrinsicParamsBuilder;
	let mut params_builder =
		DefaultExtrinsicParamsBuilder::new().mortal(crate::cli::cold_signing::MORTALITY_BLOCKS);
	if let Some(tip_amount) = tip {
		params_builder = params_builder.tip(tip_amount);
	}

	let mut tx_client = quantus_client.client().tx();
	let signed_tx =
		tx_client
			.create_signed(call, &signer, params_builder.build())
			.await
			.map_err(|e| {
				crate::error::QuantusError::NetworkError(format!(
					"Failed to prepare transaction for fee estimation: {e:?}"
				))
			})?;

	quantus_client.partial_fee(signed_tx.encoded()).await
}

pub(crate) async fn ensure_balance_covers_call<Call>(
	quantus_client: &QuantusClient,
	signer: &crate::wallet::WalletSigner,
	call: &Call,
	balance: u128,
	exact_required: u128,
	submit_tip: Option<u128>,
	label: &str,
) -> Result<()>
where
	Call: subxt::tx::Payload,
{
	if balance < exact_required {
		return Err(crate::error::QuantusError::InsufficientBalance {
			available: balance,
			required: exact_required,
		});
	}

	match estimate_transaction_partial_fee(quantus_client, signer, call, submit_tip).await {
		Ok(estimated_fee) => {
			let estimated_total =
				checked_add(exact_required, estimated_fee, "required balance including fee")?;
			if balance < estimated_total {
				let formatted_balance = format_balance_with_symbol(quantus_client, balance).await?;
				let formatted_needed =
					format_balance_with_symbol(quantus_client, estimated_total).await?;
				let formatted_fee =
					format_balance_with_symbol(quantus_client, estimated_fee).await?;
				if let Some(tip_amount) = submit_tip {
					let formatted_tip =
						format_balance_with_symbol(quantus_client, tip_amount).await?;
					return Err(crate::error::QuantusError::Generic(format!(
						"Insufficient balance for {label}. Have: {formatted_balance}, Need: {formatted_needed} (tip: {formatted_tip}, estimated fee: {formatted_fee})"
					)));
				}
				return Err(crate::error::QuantusError::Generic(format!(
					"Insufficient balance for {label}. Have: {formatted_balance}, Need: {formatted_needed} (estimated fee: {formatted_fee})"
				)));
			}

			let formatted_estimated_fee =
				format_balance_with_symbol(quantus_client, estimated_fee).await?;
			log_verbose!("💸 Estimated network fee: {}", formatted_estimated_fee.bright_cyan());
		},
		Err(err) =>
			if submit_tip.is_some() {
				log_verbose!(
					"⚠️  Fee estimation unavailable; proceeding with exact amount+tip check only: {}",
					err
				);
			} else {
				log_verbose!(
					"⚠️  Fee estimation unavailable; proceeding with exact amount check only: {}",
					err
				);
			},
	}

	Ok(())
}

async fn submit_transfer_call<Call>(
	quantus_client: &QuantusClient,
	signer: &crate::wallet::WalletSigner,
	transfer_call: Call,
	submit_tip: Option<u128>,
	nonce: Option<u32>,
	execution_mode: crate::cli::common::ExecutionMode,
) -> Result<(subxt::utils::H256, Option<subxt::utils::H256>)>
where
	Call: subxt::tx::Payload,
{
	if let Some(manual_nonce) = nonce {
		log_verbose!("🔢 Using manual nonce: {}", manual_nonce);
		crate::cli::common::submit_transaction_with_nonce_and_inclusion_block(
			quantus_client,
			signer,
			transfer_call,
			submit_tip,
			manual_nonce,
			execution_mode,
		)
		.await
	} else {
		crate::cli::common::submit_transaction_with_inclusion_block(
			quantus_client,
			signer,
			transfer_call,
			submit_tip,
			execution_mode,
		)
		.await
	}
}

/// Transfer tokens with automatic nonce.
///
/// Pass `Some(0)` or `None` to omit a tip.
#[allow(dead_code)] // Used by external libraries via lib.rs export
pub async fn transfer(
	quantus_client: &QuantusClient,
	signer: &crate::wallet::WalletSigner,
	to_address: &str,
	amount: u128,
	tip: Option<u128>,
	execution_mode: crate::cli::common::ExecutionMode,
) -> Result<subxt::utils::H256> {
	transfer_with_nonce(quantus_client, signer, to_address, amount, tip, None, execution_mode).await
}

/// Transfer tokens with manual nonce override.
///
/// Pass `Some(0)` or `None` to omit a tip.
pub async fn transfer_with_nonce(
	quantus_client: &QuantusClient,
	signer: &crate::wallet::WalletSigner,
	to_address: &str,
	amount: u128,
	tip: Option<u128>,
	nonce: Option<u32>,
	execution_mode: crate::cli::common::ExecutionMode,
) -> Result<subxt::utils::H256> {
	log_verbose!("🚀 Creating transfer transaction...");
	log_verbose!("   From: {}", signer.try_account_id_ss58check()?.bright_cyan());
	log_verbose!("   To: {}", to_address.bright_green());
	log_verbose!("   Amount: {}", amount);

	// Resolve the destination address (could be wallet name or SS58 address)
	let (resolved_address, to_account_id) = resolve_address_with_subxt_account_id(to_address)?;
	log_verbose!("   Resolved to: {}", resolved_address.bright_green());

	log_verbose!("✍️  Creating balance transfer extrinsic...");

	let transfer_call = build_transfer_call_for_account_id(to_account_id, amount, false);
	let submit_tip = positive_tip_amount(tip);

	// Submit the transaction with optional manual nonce
	let (tx_hash, _) = submit_transfer_call(
		quantus_client,
		signer,
		transfer_call,
		submit_tip,
		nonce,
		execution_mode,
	)
	.await?;

	log_verbose!("📋 Transaction submitted: {:?}", tx_hash);

	Ok(tx_hash)
}

pub(crate) async fn validate_batch_transfer_request(
	quantus_client: &QuantusClient,
	signer: &crate::wallet::WalletSigner,
	transfers: &[(String, u128)],
) -> Result<()> {
	log_verbose!("🚀 Preparing batch transfer transaction with {} transfers...", transfers.len());
	log_verbose!("   From: {}", signer.try_account_id_ss58check()?.bright_cyan());

	if transfers.is_empty() {
		return Err(crate::error::QuantusError::Generic(
			"No transfers provided for batch".to_string(),
		));
	}

	let (safe_limit, recommended_limit) = get_batch_limits(quantus_client).await?;

	if transfers.len() as u32 > recommended_limit {
		return Err(crate::error::QuantusError::Generic(format!(
			"Too many transfers in batch ({}) - chain batched calls limit is {} (safe: {})",
			transfers.len(),
			recommended_limit,
			safe_limit
		)));
	}

	if transfers.len() as u32 > safe_limit {
		log_verbose!(
			"⚠️  Large batch ({} transfers) - approaching chain limits (safe: {}, max: {})",
			transfers.len(),
			safe_limit,
			recommended_limit
		);
	}

	for (to_address, amount) in transfers {
		resolve_to_subxt_account_id(to_address)?;
		log_verbose!("   To: {} Amount: {}", to_address.bright_green(), amount);
	}

	Ok(())
}

pub(crate) async fn submit_prebuilt_batch_transfer_call<Call>(
	quantus_client: &QuantusClient,
	signer: &crate::wallet::WalletSigner,
	transfers: &[(String, u128)],
	batch_call: Call,
	tip: Option<u128>,
	execution_mode: crate::cli::common::ExecutionMode,
) -> Result<subxt::utils::H256>
where
	Call: subxt::tx::Payload,
{
	log_verbose!("📤 Submitting batch extrinsic with {} calls...", transfers.len());

	let tx_hash = crate::cli::common::submit_transaction(
		quantus_client,
		signer,
		batch_call,
		positive_tip_amount(tip),
		execution_mode,
	)
	.await?;

	log_verbose!("📋 Batch transaction submitted: {:?}", tx_hash);

	Ok(tx_hash)
}

/// Batch transfer tokens to multiple recipients in a single transaction
pub async fn batch_transfer(
	quantus_client: &QuantusClient,
	signer: &crate::wallet::WalletSigner,
	transfers: Vec<(String, u128)>, // (to_address, amount) pairs
	tip: Option<u128>,
	execution_mode: crate::cli::common::ExecutionMode,
) -> Result<subxt::utils::H256> {
	validate_batch_transfer_request(quantus_client, signer, &transfers).await?;
	log_verbose!("✍️  Creating batch extrinsic with {} calls...", transfers.len());
	let batch_call = build_batch_transfer_call(&transfers)?;
	submit_prebuilt_batch_transfer_call(
		quantus_client,
		signer,
		&transfers,
		batch_call,
		tip,
		execution_mode,
	)
	.await
}

// (Removed custom `AccountData` struct – we now use the runtime-generated type)

/// Handle the send command for a fixed amount
#[allow(clippy::too_many_arguments)]
pub async fn handle_send_command(
	from_wallet: String,
	to_address: String,
	amount_str: &str,
	node_url: &str,
	password: Option<String>,
	password_file: Option<String>,
	tip: Option<String>,
	nonce: Option<u32>,
	keep_alive: bool,
	execution_mode: crate::cli::common::ExecutionMode,
) -> Result<()> {
	send_from_wallet(
		from_wallet,
		to_address,
		Some(amount_str),
		node_url,
		password,
		password_file,
		tip,
		nonce,
		keep_alive,
		execution_mode,
	)
	.await
}

/// Handle `send --all`: sweep the whole free balance with `Balances::transfer_all`, the chain
/// deducting the exact fee. `keep_alive` leaves the existential deposit behind instead of
/// reaping the account.
#[allow(clippy::too_many_arguments)]
pub async fn handle_send_all_command(
	from_wallet: String,
	to_address: String,
	node_url: &str,
	password: Option<String>,
	password_file: Option<String>,
	tip: Option<String>,
	nonce: Option<u32>,
	keep_alive: bool,
	execution_mode: crate::cli::common::ExecutionMode,
) -> Result<()> {
	send_from_wallet(
		from_wallet,
		to_address,
		None,
		node_url,
		password,
		password_file,
		tip,
		nonce,
		keep_alive,
		execution_mode,
	)
	.await
}

/// `amount_str` is `None` for a sweep.
#[allow(clippy::too_many_arguments)]
async fn send_from_wallet(
	from_wallet: String,
	to_address: String,
	amount_str: Option<&str>,
	node_url: &str,
	password: Option<String>,
	password_file: Option<String>,
	tip: Option<String>,
	nonce: Option<u32>,
	keep_alive: bool,
	execution_mode: crate::cli::common::ExecutionMode,
) -> Result<()> {
	// Create quantus chain client
	let quantus_client = QuantusClient::new(node_url).await?;

	// Parse and validate the amount. With `--all` the chain computes it, so there is
	// nothing to validate and nothing to reserve against.
	let (amount, formatted_amount) = match amount_str {
		Some(raw) => {
			let (value, formatted) = validate_and_format_amount(&quantus_client, raw).await?;
			(Some(value), formatted)
		},
		None => (None, "the entire free balance".to_string()),
	};

	// Resolve the destination address (could be wallet name or SS58 address)
	let (resolved_address, to_account_id) = resolve_address_with_subxt_account_id(&to_address)?;

	log_info!("🚀 Initiating transfer of {} to {}", formatted_amount, resolved_address);
	log_verbose!(
		"🚀 {} Sending {} to {}",
		"SEND".bright_cyan().bold(),
		formatted_amount.bright_yellow().bold(),
		resolved_address.bright_green()
	);

	log_verbose!("📦 Using wallet: {}", from_wallet.bright_blue().bold());

	// Hot wallets decrypt locally; cold (watch-only) wallets sign over QR in
	// the submit stage — this command doesn't need to know which it is.
	let signer = crate::wallet::load_signer_from_wallet(&from_wallet, password, password_file)?;

	// Get account information
	let from_account_id = signer.try_account_id_ss58check()?;
	let balance = get_balance(&quantus_client, &from_account_id).await?;

	// Get formatted balance with proper decimals
	let formatted_balance = format_balance_with_symbol(&quantus_client, balance).await?;
	log_verbose!("💰 Current balance: {}", formatted_balance.bright_yellow());

	// Parse tip amount if provided
	let tip_amount = if let Some(tip_str) = &tip {
		Some(parse_amount(&quantus_client, tip_str).await?)
	} else {
		None
	};
	let effective_tip = effective_tip_amount(tip_amount);
	let submit_tip = positive_tip_amount(tip_amount);

	let transfer_call = match amount {
		// `transfer_all` asks the chain to move everything minus the exact fee, so the
		// balance precheck an estimate would drive has nothing to check.
		None => build_transfer_all_call_for_account_id(to_account_id, keep_alive),
		Some(value) => {
			let exact_required = checked_add(value, effective_tip, "required send balance")?;
			let call = build_transfer_call_for_account_id(to_account_id, value, keep_alive);
			ensure_balance_covers_call(
				&quantus_client,
				&signer,
				&call,
				balance,
				exact_required,
				submit_tip,
				"send",
			)
			.await?;
			call
		},
	};

	// Create and submit transaction
	log_verbose!("✍️  {} Signing transaction...", "SIGN".bright_magenta().bold());

	// Submit transaction
	let (tx_hash, included_in) = submit_transfer_call(
		&quantus_client,
		&signer,
		transfer_call,
		submit_tip,
		nonce,
		execution_mode,
	)
	.await?;

	print_send_result(&quantus_client, &from_account_id, tx_hash, included_in, execution_mode).await
}

/// Print the post-submission summary (status, new balance, fee).
async fn print_send_result(
	quantus_client: &QuantusClient,
	from_account_id: &str,
	tx_hash: subxt::utils::H256,
	included_in: Option<subxt::utils::H256>,
	execution_mode: crate::cli::common::ExecutionMode,
) -> Result<()> {
	let transaction_stage = execution_mode.transaction_stage();
	log_print!(
		"✅ {} Transaction {}. Hash: {:?}",
		"SUCCESS".bright_green().bold(),
		transaction_stage.status_label(),
		tx_hash
	);

	let Some(block_hash) = included_in else {
		log_print!(
			"ℹ️  The transaction was {} but this command did not wait for block inclusion. Use --wait-for-transaction or --finalized to wait before returning.",
			transaction_stage.success_detail()
		);
		return Ok(());
	};

	log_success!(
		"🎉 {} Transaction {}.",
		"FINISHED".bright_green().bold(),
		transaction_stage.success_detail()
	);

	// Show updated balance with proper formatting
	let new_balance = get_balance(quantus_client, from_account_id).await?;
	let formatted_new_balance = format_balance_with_symbol(quantus_client, new_balance).await?;

	// What the chain took, tip included, read from the included transaction: a balance delta
	// cannot separate it from what `--all` moved. Not `TransactionFeePaid`, which omits the
	// refund an account reaped by `--all` forfeits.
	if crate::log::is_verbose() {
		use quantus_subxt::api::mining_rewards::events::FeesCollected;
		let collected = crate::cli::common::find_extrinsic_event::<FeesCollected>(
			quantus_client.client(),
			&block_hash,
			&tx_hash,
		)
		.await?
		.ok_or_else(|| {
			crate::error::QuantusError::Generic(format!(
				"Transaction {tx_hash:?} emitted no MiningRewards::FeesCollected event"
			))
		})?;
		let formatted_fee = format_balance_with_symbol(quantus_client, collected.amount).await?;
		log_verbose!("💸 Transaction fee: {}", formatted_fee.bright_cyan());
	}

	log_print!("💰 New balance: {}", formatted_new_balance.bright_yellow());

	Ok(())
}

/// Load transfers from JSON file
pub async fn load_transfers_from_file(file_path: &str) -> Result<Vec<(String, u128)>> {
	use serde_json;
	use std::fs;

	#[derive(serde::Deserialize)]
	struct TransferEntry {
		to: String,
		amount: String,
	}

	let content = fs::read_to_string(file_path).map_err(|e| {
		crate::error::QuantusError::Generic(format!("Failed to read batch file: {e:?}"))
	})?;

	let entries: Vec<TransferEntry> = serde_json::from_str(&content).map_err(|e| {
		crate::error::QuantusError::Generic(format!("Failed to parse batch file JSON: {e:?}"))
	})?;

	let mut transfers = Vec::new();
	for entry in entries {
		// Batch file amounts are raw smallest-unit integers.
		let amount = entry.amount.parse::<u128>().map_err(|e| {
			crate::error::QuantusError::Generic(format!("Invalid amount '{}': {e:?}", entry.amount))
		})?;
		transfers.push((entry.to, amount));
	}

	Ok(transfers)
}

/// Derive CLI safe/recommended batch limits from the runtime call-count limit.
pub(crate) fn limits_from_batched_calls_limit(batched_calls_limit: u32) -> (u32, u32) {
	(batched_calls_limit / 2, batched_calls_limit)
}

/// Get chain constants for batch limits
pub async fn get_batch_limits(quantus_client: &QuantusClient) -> Result<(u32, u32)> {
	let constants = quantus_client.client().constants();
	let batched_calls_limit = constants
		.at(&quantus_subxt::api::constants().utility().batched_calls_limit())
		.map_err(|e| {
			crate::error::QuantusError::Generic(format!(
				"Failed to read Utility::batched_calls_limit from runtime metadata: {e:?}"
			))
		})?;
	let (safe_limit, recommended_limit) = limits_from_batched_calls_limit(batched_calls_limit);

	log_verbose!("📊 Chain batched calls limit: {} (safe: {})", batched_calls_limit, safe_limit);

	Ok((safe_limit, recommended_limit))
}

#[cfg(test)]
mod tests {
	use super::{
		build_batch_transfer_call, build_transfer_all_call_for_account_id,
		build_transfer_call_for_account_id, effective_tip_amount, format_balance,
		limits_from_batched_calls_limit, parse_amount_with_decimals, SubxtAccountId32,
	};
	use subxt::tx::Payload;

	/// Substrate Alice (valid SS58); used only to construct a call for metadata checks.
	const TEST_DEST: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

	#[test]
	fn batch_transfer_call_uses_atomic_batch_all() {
		let call = build_batch_transfer_call(&[(TEST_DEST.to_string(), 1)]).unwrap();
		let details = call.validation_details().expect("static payload exposes call metadata");
		assert_eq!(details.pallet_name, "Utility");
		assert_eq!(
			details.call_name, "batch_all",
			"user-facing batch transfers must be atomic (utility.batch_all), not utility.batch"
		);
	}

	/// `send` keeps `transfer_allow_death` (call index 0) as its default; `--keep-alive` changes
	/// the call index alone, to `transfer_keep_alive` (3).
	#[test]
	fn send_transfers_allow_death_unless_keep_alive() {
		let metadata = crate::chain::test_metadata();
		let dest = SubxtAccountId32::from([7u8; 32]);
		let allow_death = build_transfer_call_for_account_id(dest.clone(), 1, false)
			.encode_call_data(&metadata)
			.unwrap();
		let keep_alive = build_transfer_call_for_account_id(dest, 1, true)
			.encode_call_data(&metadata)
			.unwrap();
		let balances = metadata.pallet_by_name("Balances").unwrap().index();
		assert_eq!(allow_death[..2], [balances, 0], "default is transfer_allow_death");
		assert_eq!(keep_alive[..2], [balances, 3], "--keep-alive is transfer_keep_alive");
		assert_eq!(allow_death[2..], keep_alive[2..], "only the call index differs");
	}

	/// `--all` is `transfer_all` (call index 4), not a transfer of a guessed amount: the chain
	/// deducts the exact fee. `--keep-alive` is its trailing flag byte.
	#[test]
	fn send_all_builds_transfer_all_with_keep_alive_flag() {
		let metadata = crate::chain::test_metadata();
		let dest = SubxtAccountId32::from([9u8; 32]);
		let reap = build_transfer_all_call_for_account_id(dest.clone(), false)
			.encode_call_data(&metadata)
			.unwrap();
		let keep = build_transfer_all_call_for_account_id(dest, true)
			.encode_call_data(&metadata)
			.unwrap();
		let balances = metadata.pallet_by_name("Balances").unwrap().index();
		assert_eq!(reap[..2], [balances, 4], "--all is transfer_all");
		assert_eq!(reap[reap.len() - 1], 0, "default reaps the sender");
		assert_eq!(keep[keep.len() - 1], 1, "--keep-alive leaves the existential deposit");
		assert_eq!(reap[..reap.len() - 1], keep[..keep.len() - 1], "only the flag differs");
	}

	#[test]
	fn parses_exact_decimal_amounts() {
		assert_eq!(parse_amount_with_decimals("0.1", 12).unwrap(), 100_000_000_000);
		assert_eq!(parse_amount_with_decimals("0.000000000001", 12).unwrap(), 1);
		assert_eq!(parse_amount_with_decimals("1.000000000000", 12).unwrap(), 1_000_000_000_000);
	}

	#[test]
	fn accepts_single_leading_plus_for_positive_amounts() {
		assert_eq!(parse_amount_with_decimals("+1.0", 12).unwrap(), 1_000_000_000_000);
		assert_eq!(parse_amount_with_decimals("+0.000000000001", 12).unwrap(), 1);
	}

	#[test]
	fn rejects_malformed_and_invalid_amounts() {
		assert!(parse_amount_with_decimals("", 12).is_err());
		assert!(parse_amount_with_decimals("-1", 12).is_err());
		assert!(parse_amount_with_decimals("abc", 12).is_err());
		assert!(parse_amount_with_decimals("1e3", 12).is_err());
		assert!(parse_amount_with_decimals("1.2.3", 12).is_err());
		assert!(parse_amount_with_decimals("0", 12).is_err());
		assert!(parse_amount_with_decimals("0.000000000000", 12).is_err());
		assert!(parse_amount_with_decimals("0.0000000000001", 12).is_err());
	}

	#[test]
	fn rejects_invalid_plus_prefixed_amounts() {
		assert!(parse_amount_with_decimals("+", 12).is_err());
		assert!(parse_amount_with_decimals("++1", 12).is_err());
		assert!(parse_amount_with_decimals("+0", 12).is_err());
	}

	#[test]
	fn handles_u128_boundaries_exactly() {
		assert_eq!(parse_amount_with_decimals(&u128::MAX.to_string(), 0).unwrap(), u128::MAX);

		let factor = 10_u128.pow(12);
		let whole = u128::MAX / factor;
		let fractional = u128::MAX % factor;
		let max_value = format!("{whole}.{:012}", fractional);
		assert_eq!(parse_amount_with_decimals(&max_value, 12).unwrap(), u128::MAX);

		let overflow = format!("{}.0", whole + 1);
		assert!(parse_amount_with_decimals(&overflow, 12).is_err());
	}

	#[test]
	fn batch_limits_come_from_runtime_batched_calls_limit() {
		// Heuristic weight/length estimates previously returned unrelated numbers and
		// validate_batch_transfer_request fell back to (500, 1000) on errors.
		let (safe, recommended) = limits_from_batched_calls_limit(40);
		assert_eq!(recommended, 40, "recommended must be Utility::batched_calls_limit");
		assert_eq!(safe, 20, "safe limit is half the runtime call-count limit");
		assert_ne!(recommended, 1000, "must not use the hard-coded heuristic fallback");
	}

	#[test]
	fn format_balance_rejects_unsupported_decimals_without_panic() {
		let formatted = std::panic::catch_unwind(|| format_balance(u128::MAX, 39))
			.expect("format_balance must not panic on unsupported decimals");
		assert!(
			formatted.contains("unsupported decimals"),
			"expected unsupported-decimals marker, got: {formatted}"
		);
		assert_eq!(format_balance(1_500_000_000_000, 12), "1.5");
		assert_eq!(format_balance(42, 0), "42");
	}

	#[test]
	fn default_tip_amount_is_zero() {
		assert_eq!(effective_tip_amount(None), 0);
	}

	#[test]
	fn provided_tip_amount_is_preserved() {
		assert_eq!(effective_tip_amount(Some(42)), 42);
	}
}
