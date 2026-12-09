use arrayref::array_refs;
use pinocchio::{account_info::AccountInfo, program_error::ProgramError, ProgramResult};
use solana_winternitz::{Signature, VerifyingKey, PUBLIC_KEY_LEN, SIGNATURE_LEN};

use super::verify_vault_pda;

const SPLIT_VAULT_DATA_LEN: usize = PUBLIC_KEY_LEN + SIGNATURE_LEN + 8 + 1;

pub struct SplitVault {
    verifying_key: VerifyingKey,
    signature: Signature,
    amount: u64,
    bump: [u8; 1],
}

impl SplitVault {
    pub fn deserialize(bytes: &[u8]) -> Result<Self, ProgramError> {
        let data: [u8; SPLIT_VAULT_DATA_LEN] = bytes
            .try_into()
            .map_err(|_| ProgramError::InvalidInstructionData)?;

        let (vk_bytes, sig_bytes, amount_bytes, bump) =
            array_refs![&data, PUBLIC_KEY_LEN, SIGNATURE_LEN, 8, 1];

        Ok(Self {
            verifying_key: VerifyingKey::from_bytes(vk_bytes),
            signature: Signature::from_bytes(sig_bytes),
            amount: u64::from_le_bytes(*amount_bytes),
            bump: *bump,
        })
    }

    pub fn process(&self, accounts: &[AccountInfo]) -> ProgramResult {
        let [vault, split, refund] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };

        if vault.key() == split.key() || vault.key() == refund.key() {
            return Err(ProgramError::InvalidAccountData);
        }

        let remainder = vault
            .lamports()
            .checked_sub(self.amount)
            .ok_or(ProgramError::InsufficientFunds)?;

        // Assemble domain-separated Split message digest
        let digest = solana_nostd_sha256::hashv(&[
            b"split_vault",
            vault.key(),
            &self.amount.to_le_bytes(),
            split.key(),
            refund.key(),
        ]);

        // Bind verifying key to vault PDA first, then verify Winternitz signature
        verify_vault_pda(&self.verifying_key, &self.bump, vault)?;
        self.verifying_key
            .verify(&digest, &self.signature)
            .map_err(|_| ProgramError::MissingRequiredSignature)?;

        // Close Vault, send split balance to Split account, refund remainder to Refund account
        {
            let mut split_lamports = split.try_borrow_mut_lamports()?;
            *split_lamports = split_lamports
                .checked_add(self.amount)
                .ok_or(ProgramError::ArithmeticOverflow)?;
        }
        {
            let mut refund_lamports = refund.try_borrow_mut_lamports()?;
            *refund_lamports = refund_lamports
                .checked_add(remainder)
                .ok_or(ProgramError::ArithmeticOverflow)?;
        }

        vault.close()
    }
}
