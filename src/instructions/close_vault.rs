use arrayref::array_refs;
use pinocchio::{account_info::AccountInfo, program_error::ProgramError, ProgramResult};
use solana_winternitz::{Signature, VerifyingKey, PUBLIC_KEY_LEN, SIGNATURE_LEN};

use super::verify_vault_pda;

const CLOSE_VAULT_DATA_LEN: usize = PUBLIC_KEY_LEN + SIGNATURE_LEN + 1;

pub struct CloseVault {
    verifying_key: VerifyingKey,
    signature: Signature,
    bump: [u8; 1],
}

impl CloseVault {
    pub fn deserialize(bytes: &[u8]) -> Result<Self, ProgramError> {
        let data: [u8; CLOSE_VAULT_DATA_LEN] = bytes
            .try_into()
            .map_err(|_| ProgramError::InvalidInstructionData)?;

        let (vk_bytes, sig_bytes, bump) = array_refs![&data, PUBLIC_KEY_LEN, SIGNATURE_LEN, 1];

        Ok(Self {
            verifying_key: VerifyingKey::from_bytes(vk_bytes),
            signature: Signature::from_bytes(sig_bytes),
            bump: *bump,
        })
    }

    pub fn process(&self, accounts: &[AccountInfo]) -> ProgramResult {
        let [vault, refund] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };

        if vault.key() == refund.key() {
            return Err(ProgramError::InvalidAccountData);
        }

        // Assemble domain-separated Close message digest
        let digest = solana_nostd_sha256::hashv(&[b"close_vault", vault.key(), refund.key()]);

        // Bind verifying key to vault PDA first, then verify Winternitz signature
        verify_vault_pda(&self.verifying_key, &self.bump, vault)?;
        self.verifying_key
            .verify(&digest, &self.signature)
            .map_err(|_| ProgramError::MissingRequiredSignature)?;

        // Close Vault and refund balance to Refund account
        {
            let mut refund_lamports = refund.try_borrow_mut_lamports()?;
            *refund_lamports = refund_lamports
                .checked_add(vault.lamports())
                .ok_or(ProgramError::ArithmeticOverflow)?;
        }
        vault.close()
    }
}
