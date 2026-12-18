use crate::core::utils::{U256_ONE, U256_ZERO};
use crate::core::ExitError;
use crate::gasometer::consts;
use crate::Config;
use primitive_types::{H256, U256};

/// Code-deposit gas, without charging or changing the gasometer on failure.
#[inline]
pub fn code_deposit_cost(len: usize) -> Result<u64, ExitError> {
    u64::try_from(len)
        .ok()
        .and_then(|len| len.checked_mul(u64::from(consts::G_CODEDEPOSIT)))
        .ok_or(ExitError::OutOfGas)
}

pub fn call_extra_check(gas: U256, after_gas: u64, config: &Config) -> Result<(), ExitError> {
    if config.err_on_call_with_more_gas && U256::from(after_gas) < gas {
        Err(ExitError::OutOfGas)
    } else {
        Ok(())
    }
}

pub fn suicide_refund(already_removed: bool) -> i64 {
    if already_removed {
        0
    } else {
        i64::from(consts::R_SUICIDE)
    }
}

#[allow(clippy::collapsible_else_if)]
pub fn sstore_refund(original: H256, current: H256, new: H256, config: &Config) -> i64 {
    if config.sstore_gas_metering {
        if current == new {
            0
        } else {
            if original == current && new == H256::default() {
                config.refund_sstore_clears
            } else {
                let mut refund = 0;

                if original != H256::default() {
                    if current == H256::default() {
                        refund -= config.refund_sstore_clears;
                    } else if new == H256::default() {
                        refund += config.refund_sstore_clears;
                    }
                }

                if original == new {
                    let for_refund = if original == H256::default() {
                        config.gas_sstore_set - config.gas_sload
                    } else {
                        config.gas_sstore_reset - config.gas_sload
                    };
                    refund += i64::try_from(for_refund).unwrap_or(i64::MAX);
                }

                refund
            }
        }
    } else {
        if current != H256::default() && new == H256::default() {
            config.refund_sstore_clears
        } else {
            0
        }
    }
}

/// EIP-3860: the initcode size limit and word cost charged with a creation opcode.
fn initcode_cost(len: U256, config: &Config) -> Result<u64, ExitError> {
    let Some(limit) = config.max_initcode_size else {
        return Ok(0);
    };
    if len > U256::from(limit) {
        return Err(ExitError::OutOfGas);
    }
    // It's safe to get `u64` from `len`, as `len` is `usize`
    Ok(consts::G_INITCODE_WORD * len.low_u64().div_ceil(32))
}

pub fn create_cost(len: U256, config: &Config) -> Result<u64, ExitError> {
    Ok(consts::G_CREATE + initcode_cost(len, config)?)
}

/// Round up without adding 31 to a possibly full-width EVM word.
fn words_for_bytes(len: U256) -> U256 {
    // A five-bit shift divides by 32 without a wide division; the low limb decides the remainder.
    let words = len >> 5;
    if len.low_u32().is_multiple_of(32) {
        words
    } else {
        words + U256_ONE
    }
}

/// All per-unit prices here are positive, so a count wider than u64 cannot fit the gas budget.
fn linear_cost(base: u64, units: U256, price: u32) -> Result<u64, ExitError> {
    u64::try_from(units)
        .ok()
        .and_then(|count| count.checked_mul(u64::from(price)))
        .and_then(|cost| base.checked_add(cost))
        .ok_or(ExitError::OutOfGas)
}

pub fn create2_cost(len: U256, config: &Config) -> Result<u64, ExitError> {
    let initcode = initcode_cost(len, config)?;
    let hash_and_create = linear_cost(consts::G_CREATE, words_for_bytes(len), consts::G_SHA3WORD)?;
    hash_and_create
        .checked_add(initcode)
        .ok_or(ExitError::OutOfGas)
}

pub fn exp_cost(power: U256, config: &Config) -> Result<u64, ExitError> {
    // EXP charges per significant exponent byte. Zero has no significant bytes.
    let bytes = (256 - power.leading_zeros()).div_ceil(8);
    config
        .gas_expbyte
        .checked_mul(u64::from(bytes))
        .and_then(|cost| cost.checked_add(u64::from(consts::G_EXP)))
        .ok_or(ExitError::OutOfGas)
}

pub fn verylowcopy_cost(len: U256) -> Result<u64, ExitError> {
    linear_cost(
        u64::from(consts::G_VERYLOW),
        words_for_bytes(len),
        consts::G_COPY,
    )
}

pub fn ext_codecopy_cost(len: U256, is_cold: bool, config: &Config) -> Result<u64, ExitError> {
    let access_cost = non_delegated_access_cost(is_cold, config.gas_ext_code, config);
    linear_cost(access_cost, words_for_bytes(len), consts::G_COPY)
}

pub fn log_cost(n: u8, len: U256) -> Result<u64, ExitError> {
    let base_cost = consts::G_LOG + consts::G_LOGTOPIC * u32::from(n);
    linear_cost(u64::from(base_cost), len, consts::G_LOGDATA)
}

pub fn sha3_cost(len: U256) -> Result<u64, ExitError> {
    linear_cost(
        u64::from(consts::G_SHA3),
        words_for_bytes(len),
        consts::G_SHA3WORD,
    )
}

pub const fn sload_cost(is_cold: bool, config: &Config) -> u64 {
    if config.increase_state_access_gas {
        if is_cold {
            config.gas_sload_cold
        } else {
            config.gas_storage_read_warm
        }
    } else {
        config.gas_sload
    }
}

#[allow(clippy::collapsible_else_if)]
pub fn sstore_cost(
    original: H256,
    current: H256,
    new: H256,
    gas: u64,
    is_cold: bool,
    config: &Config,
) -> Result<u64, ExitError> {
    let gas_cost = if config.sstore_gas_metering {
        if config.sstore_revert_under_stipend && gas <= config.call_stipend {
            return Err(ExitError::OutOfGas);
        }

        if new == current {
            config.gas_sload
        } else {
            if original == current {
                if original.is_zero() {
                    config.gas_sstore_set
                } else {
                    config.gas_sstore_reset
                }
            } else {
                config.gas_sload
            }
        }
    } else {
        if current.is_zero() && !new.is_zero() {
            config.gas_sstore_set
        } else {
            config.gas_sstore_reset
        }
    };
    Ok(
        // In EIP-2929 we charge extra if the slot has not been used yet in this transaction
        if is_cold {
            gas_cost + config.gas_sload_cold
        } else {
            gas_cost
        },
    )
}

pub fn suicide_cost(value: U256, is_cold: bool, target_exists: bool, config: &Config) -> u64 {
    let eip161 = !config.empty_considered_exists;
    let should_charge_topup = if eip161 {
        value != U256_ZERO && !target_exists
    } else {
        !target_exists
    };

    let suicide_gas_topup = if should_charge_topup {
        config.gas_suicide_new_account
    } else {
        0
    };

    let mut gas = config.gas_suicide + suicide_gas_topup;
    if config.increase_state_access_gas && is_cold {
        gas += config.gas_account_access_cold;
    }
    gas
}

/// Before EIP-161 every CALL to a missing target pays for a new account. Since
/// EIP-161 only a nonzero transfer can incur the charge (Yellow Paper, Appendix H).
pub const fn call_checks_account(value: U256, config: &Config) -> bool {
    config.empty_considered_exists || !value.is_zero()
}

/// Inputs to the CALL-family charge, named to distinguish the independent surcharges.
pub(super) struct CallCost {
    pub target_is_cold: bool,
    pub delegated_designator_is_cold: Option<bool>,
    pub transfers_value: bool,
    pub new_account_charged: bool,
}

impl CallCost {
    pub(super) fn gas(self, config: &Config) -> Result<u64, ExitError> {
        let transfer_cost = if self.transfers_value {
            consts::G_CALLVALUE
        } else {
            0
        };
        let creation_cost = if self.new_account_charged {
            consts::G_NEWACCOUNT
        } else {
            0
        };
        let cost = address_access_cost(
            self.target_is_cold,
            self.delegated_designator_is_cold,
            config.gas_call,
            config,
        ) + u64::from(transfer_cost)
            + u64::from(creation_cost);

        // Unused stipend returns to the caller; a value call must fund it from its own charge.
        if self.transfers_value && config.call_stipend > cost {
            return Err(ExitError::OutOfGas);
        }

        Ok(cost)
    }
}

pub const fn non_delegated_access_cost(is_cold: bool, regular_value: u64, config: &Config) -> u64 {
    match (config.increase_state_access_gas, is_cold) {
        (false, _) => regular_value,
        (true, true) => config.gas_account_access_cold,
        (true, false) => config.gas_storage_read_warm,
    }
}

pub const fn address_access_cost(
    is_cold: bool,
    delegated_designator_is_cold: Option<bool>,
    regular_value: u64,
    config: &Config,
) -> u64 {
    if config.increase_state_access_gas {
        let mut gas = if is_cold {
            config.gas_account_access_cold
        } else {
            config.gas_storage_read_warm
        };
        if config.has_authorization_list {
            if let Some(target_is_cold) = delegated_designator_is_cold {
                if target_is_cold {
                    gas += config.gas_account_access_cold;
                } else {
                    gas += config.gas_storage_read_warm;
                }
            }
        }
        gas
    } else {
        regular_value
    }
}
