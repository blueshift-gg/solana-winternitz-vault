pub mod open_vault;
pub use open_vault::*;

pub mod close_vault;
pub use close_vault::*;

pub mod split_vault;
pub use split_vault::*;

pub mod vault_instructions;
pub use vault_instructions::*;

use pinocchio::{account_info::AccountInfo, program_error::ProgramError, ProgramResult};
use solana_winternitz::VerifyingKey;

/// Verifies that `vault` matches the PDA derived from `sha256(verifying_key)` and `bump`.
pub(crate) fn verify_vault_pda(
    verifying_key: &VerifyingKey,
    bump: &[u8; 1],
    vault: &AccountInfo,
) -> ProgramResult {
    let vk_hash = solana_nostd_sha256::hash(verifying_key.as_bytes());
    if solana_nostd_sha256::hashv(&[
        vk_hash.as_ref(),
        bump.as_ref(),
        crate::ID.as_ref(),
        b"ProgramDerivedAddress",
    ])
    .ne(vault.key())
    {
        return Err(ProgramError::MissingRequiredSignature);
    }
    Ok(())
}
