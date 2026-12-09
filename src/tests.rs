#[cfg(test)]
mod tests {
    use mollusk_svm::{program::keyed_account_for_system_program, result::Check, Mollusk};
    use solana_sdk::{
        account::AccountSharedData,
        compute_budget,
        instruction::{AccountMeta, Instruction},
        message::Message,
        program_error::ProgramError,
        pubkey::Pubkey,
        signature::{Keypair, SIGNATURE_BYTES},
        signer::Signer,
        transaction::Transaction,
    };
    use solana_winternitz::{hazmat::SecretKey, SigningError};

    use crate::VaultInstructions;

    fn next_fill(state: &mut u64) -> impl FnMut(&mut [u8]) -> Result<(), SigningError> + '_ {
        move |buf: &mut [u8]| {
            for chunk in buf.chunks_mut(8) {
                *state = state.wrapping_add(0x9e3779b97f4a7c15);
                let mut z = *state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
                z ^= z >> 31;
                let bytes = z.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    fn generate_key(seed: u64) -> SecretKey {
        let mut state = seed;
        SecretKey::generate(next_fill(&mut state)).expect("key generation")
    }

    fn sign_digest(sk: &SecretKey, digest: &[u8; 32], seed: u64) -> solana_winternitz::Signature {
        let mut state = seed;
        sk.sign_at(0, digest, next_fill(&mut state))
            .expect("signing")
    }

    fn vault_pda(vk: &solana_winternitz::VerifyingKey, program_id: &Pubkey) -> (Pubkey, u8) {
        let vk_hash = solana_nostd_sha256::hash(vk.as_bytes());
        Pubkey::find_program_address(&[&vk_hash], program_id)
    }

    fn split_digest(vault: &Pubkey, amount: u64, split: &Pubkey, refund: &Pubkey) -> [u8; 32] {
        solana_nostd_sha256::hashv(&[
            b"split_vault",
            vault.as_ref(),
            &amount.to_le_bytes(),
            split.as_ref(),
            refund.as_ref(),
        ])
    }

    fn close_digest(vault: &Pubkey, refund: &Pubkey) -> [u8; 32] {
        solana_nostd_sha256::hashv(&[b"close_vault", vault.as_ref(), refund.as_ref()])
    }

    #[test]
    fn open_vault() {
        let sk = generate_key(1);
        let vk = sk.verifying_key();
        let vk_hash = solana_nostd_sha256::hash(vk.as_bytes());

        let program_id = Pubkey::new_from_array(crate::ID);
        let keypair = Keypair::new();
        let payer = keypair.pubkey();
        let (vault, bump) = Pubkey::find_program_address(&[&vk_hash], &program_id);
        let (system_program, system_program_data) = keyed_account_for_system_program();

        let open_vault_instruction = Instruction::new_with_bytes(
            program_id,
            &[
                [VaultInstructions::OpenVault as u8].as_ref(),
                vk_hash.as_ref(),
                [bump].as_ref(),
            ]
            .concat(),
            vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(vault, false),
                AccountMeta::new_readonly(system_program, false),
            ],
        );

        let mollusk = Mollusk::new(&program_id, "target/deploy/solana_winternitz_vault");

        let result = mollusk.process_instruction(
            &open_vault_instruction,
            &[
                (
                    payer,
                    AccountSharedData::new(100_000_000u64, 0, &Pubkey::default()),
                ),
                (vault, AccountSharedData::new(0, 0, &Pubkey::default())),
                (system_program, system_program_data),
            ],
        );

        assert!(!result.program_result.is_err());
    }

    #[test]
    fn split_vault() {
        let sk = generate_key(2);
        let vk = sk.verifying_key();

        let program_id = Pubkey::new_from_array(crate::ID);
        let keypair = Keypair::new();

        let (vault, bump) = vault_pda(&vk, &program_id);
        let (split, _) = vault_pda(&generate_key(3).verifying_key(), &program_id);
        let (refund, _) = vault_pda(&generate_key(4).verifying_key(), &program_id);

        let amount = 1337u64;
        let digest = split_digest(&vault, amount, &split, &refund);
        let signature = sign_digest(&sk, &digest, 100);

        let split_vault_instruction = Instruction::new_with_bytes(
            program_id,
            &[
                [VaultInstructions::SplitVault as u8].as_ref(),
                vk.as_bytes().as_ref(),
                signature.as_bytes().as_ref(),
                amount.to_le_bytes().as_ref(),
                [bump].as_ref(),
            ]
            .concat(),
            vec![
                AccountMeta::new(vault, false),
                AccountMeta::new(split, false),
                AccountMeta::new(refund, false),
            ],
        );

        let mollusk = Mollusk::new(&program_id, "target/deploy/solana_winternitz_vault");

        let result = mollusk.process_and_validate_instruction(
            &split_vault_instruction,
            &[
                (
                    vault,
                    AccountSharedData::new(100_000_000u64, 0, &program_id),
                ),
                (split, AccountSharedData::new(0, 0, &program_id)),
                (refund, AccountSharedData::new(0, 0, &program_id)),
            ],
            &[
                Check::success(),
                Check::account(&vault).lamports(0).build(),
                Check::account(&split).lamports(amount).build(),
                Check::account(&refund)
                    .lamports(100_000_000u64 - amount)
                    .build(),
            ],
        );

        assert!(!result.program_result.is_err());

        // Ensure our transaction isn't oversized
        let compute_unit_limit_instruction =
            compute_budget::ComputeBudgetInstruction::set_compute_unit_limit(900000);
        let compute_unit_price_instruction =
            compute_budget::ComputeBudgetInstruction::set_compute_unit_price(200000);
        let message = Message::new(
            &[
                compute_unit_limit_instruction,
                compute_unit_price_instruction,
                split_vault_instruction,
            ],
            Some(&keypair.pubkey()),
        );
        let mut tx = Transaction::new_unsigned(message);
        tx.sign(&[keypair], [0x09u8; 32].into());
        let len = tx.message.serialize().len() + core::mem::size_of::<u8>() + SIGNATURE_BYTES;
        assert!(len <= 1232);
    }

    #[test]
    fn close_vault() {
        let sk = generate_key(5);
        let vk = sk.verifying_key();

        let program_id = Pubkey::new_from_array(crate::ID);
        let keypair = Keypair::new();
        let to = keypair.pubkey();
        let (vault, bump) = vault_pda(&vk, &program_id);
        let digest = close_digest(&vault, &to);
        let signature = sign_digest(&sk, &digest, 200);

        let close_vault_instruction = Instruction::new_with_bytes(
            program_id,
            &[
                [VaultInstructions::CloseVault as u8].as_ref(),
                vk.as_bytes().as_ref(),
                signature.as_bytes().as_ref(),
                [bump].as_ref(),
            ]
            .concat(),
            vec![AccountMeta::new(vault, false), AccountMeta::new(to, true)],
        );

        let mollusk = Mollusk::new(&program_id, "target/deploy/solana_winternitz_vault");

        let result = mollusk.process_and_validate_instruction(
            &close_vault_instruction,
            &[
                (
                    vault,
                    AccountSharedData::new(100_000_000u64, 0, &program_id),
                ),
                (to, AccountSharedData::new(900_000_000u64, 0, &program_id)),
            ],
            &[
                Check::success(),
                Check::account(&vault).lamports(0).build(),
                Check::account(&to).lamports(1_000_000_000u64).build(),
            ],
        );

        assert!(!result.program_result.is_err());

        // Ensure our transaction isn't oversized
        let compute_unit_limit_instruction =
            compute_budget::ComputeBudgetInstruction::set_compute_unit_limit(900000);
        let compute_unit_price_instruction =
            compute_budget::ComputeBudgetInstruction::set_compute_unit_price(200000);
        let message = Message::new(
            &[
                compute_unit_limit_instruction,
                compute_unit_price_instruction,
                close_vault_instruction,
            ],
            Some(&keypair.pubkey()),
        );
        let mut tx = Transaction::new_unsigned(message);
        tx.sign(&[keypair], [0x09u8; 32].into());
        let len = tx.message.serialize().len() + core::mem::size_of::<u8>() + SIGNATURE_BYTES;
        assert!(len <= 1232);
    }

    #[test]
    fn split_vault_rejects_insufficient_funds() {
        let sk = generate_key(6);
        let vk = sk.verifying_key();
        let program_id = Pubkey::new_from_array(crate::ID);

        let (vault, bump) = vault_pda(&vk, &program_id);
        let split = Pubkey::new_unique();
        let refund = Pubkey::new_unique();

        let amount = 200_000_000u64;
        let digest = split_digest(&vault, amount, &split, &refund);
        let signature = sign_digest(&sk, &digest, 300);

        let ix = Instruction::new_with_bytes(
            program_id,
            &[
                [VaultInstructions::SplitVault as u8].as_ref(),
                vk.as_bytes().as_ref(),
                signature.as_bytes().as_ref(),
                amount.to_le_bytes().as_ref(),
                [bump].as_ref(),
            ]
            .concat(),
            vec![
                AccountMeta::new(vault, false),
                AccountMeta::new(split, false),
                AccountMeta::new(refund, false),
            ],
        );

        let mollusk = Mollusk::new(&program_id, "target/deploy/solana_winternitz_vault");
        mollusk.process_and_validate_instruction(
            &ix,
            &[
                (
                    vault,
                    AccountSharedData::new(100_000_000u64, 0, &program_id),
                ),
                (split, AccountSharedData::new(0, 0, &program_id)),
                (refund, AccountSharedData::new(0, 0, &program_id)),
            ],
            &[Check::err(ProgramError::InsufficientFunds)],
        );
    }

    #[test]
    fn split_vault_rejects_duplicate_vault_account() {
        let sk = generate_key(7);
        let vk = sk.verifying_key();
        let program_id = Pubkey::new_from_array(crate::ID);

        let (vault, bump) = vault_pda(&vk, &program_id);
        let refund = Pubkey::new_unique();

        let amount = 1337u64;
        let digest = split_digest(&vault, amount, &vault, &refund);
        let signature = sign_digest(&sk, &digest, 400);

        let ix = Instruction::new_with_bytes(
            program_id,
            &[
                [VaultInstructions::SplitVault as u8].as_ref(),
                vk.as_bytes().as_ref(),
                signature.as_bytes().as_ref(),
                amount.to_le_bytes().as_ref(),
                [bump].as_ref(),
            ]
            .concat(),
            vec![
                AccountMeta::new(vault, false),
                AccountMeta::new(vault, false),
                AccountMeta::new(refund, false),
            ],
        );

        let mollusk = Mollusk::new(&program_id, "target/deploy/solana_winternitz_vault");
        mollusk.process_and_validate_instruction(
            &ix,
            &[
                (
                    vault,
                    AccountSharedData::new(100_000_000u64, 0, &program_id),
                ),
                (refund, AccountSharedData::new(0, 0, &program_id)),
            ],
            &[Check::err(ProgramError::InvalidAccountData)],
        );
    }

    #[test]
    fn close_vault_rejects_duplicate_vault_account() {
        let sk = generate_key(8);
        let vk = sk.verifying_key();
        let program_id = Pubkey::new_from_array(crate::ID);

        let (vault, bump) = vault_pda(&vk, &program_id);
        let digest = close_digest(&vault, &vault);
        let signature = sign_digest(&sk, &digest, 500);

        let ix = Instruction::new_with_bytes(
            program_id,
            &[
                [VaultInstructions::CloseVault as u8].as_ref(),
                vk.as_bytes().as_ref(),
                signature.as_bytes().as_ref(),
                [bump].as_ref(),
            ]
            .concat(),
            vec![AccountMeta::new(vault, false), AccountMeta::new(vault, false)],
        );

        let mollusk = Mollusk::new(&program_id, "target/deploy/solana_winternitz_vault");
        mollusk.process_and_validate_instruction(
            &ix,
            &[(
                vault,
                AccountSharedData::new(100_000_000u64, 0, &program_id),
            )],
            &[Check::err(ProgramError::InvalidAccountData)],
        );
    }

    #[test]
    fn split_vault_rejects_tampered_amount_and_signature() {
        let sk = generate_key(9);
        let vk = sk.verifying_key();
        let program_id = Pubkey::new_from_array(crate::ID);

        let (vault, bump) = vault_pda(&vk, &program_id);
        let split = Pubkey::new_unique();
        let refund = Pubkey::new_unique();

        let signed_amount = 1337u64;
        let digest = split_digest(&vault, signed_amount, &split, &refund);
        let signature = sign_digest(&sk, &digest, 600);

        // Tamper with amount after signing
        let tampered_amount = 50_000_000u64;
        let ix_tampered_amount = Instruction::new_with_bytes(
            program_id,
            &[
                [VaultInstructions::SplitVault as u8].as_ref(),
                vk.as_bytes().as_ref(),
                signature.as_bytes().as_ref(),
                tampered_amount.to_le_bytes().as_ref(),
                [bump].as_ref(),
            ]
            .concat(),
            vec![
                AccountMeta::new(vault, false),
                AccountMeta::new(split, false),
                AccountMeta::new(refund, false),
            ],
        );

        let mollusk = Mollusk::new(&program_id, "target/deploy/solana_winternitz_vault");
        mollusk.process_and_validate_instruction(
            &ix_tampered_amount,
            &[
                (
                    vault,
                    AccountSharedData::new(100_000_000u64, 0, &program_id),
                ),
                (split, AccountSharedData::new(0, 0, &program_id)),
                (refund, AccountSharedData::new(0, 0, &program_id)),
            ],
            &[Check::err(ProgramError::MissingRequiredSignature)],
        );

        // Tamper with signature bytes
        let mut bad_sig_bytes = signature.to_bytes();
        bad_sig_bytes[solana_winternitz::primitives::SALT_LEN] ^= 0x01;
        let ix_tampered_sig = Instruction::new_with_bytes(
            program_id,
            &[
                [VaultInstructions::SplitVault as u8].as_ref(),
                vk.as_bytes().as_ref(),
                bad_sig_bytes.as_ref(),
                signed_amount.to_le_bytes().as_ref(),
                [bump].as_ref(),
            ]
            .concat(),
            vec![
                AccountMeta::new(vault, false),
                AccountMeta::new(split, false),
                AccountMeta::new(refund, false),
            ],
        );

        mollusk.process_and_validate_instruction(
            &ix_tampered_sig,
            &[
                (
                    vault,
                    AccountSharedData::new(100_000_000u64, 0, &program_id),
                ),
                (split, AccountSharedData::new(0, 0, &program_id)),
                (refund, AccountSharedData::new(0, 0, &program_id)),
            ],
            &[Check::err(ProgramError::MissingRequiredSignature)],
        );
    }

    #[test]
    fn close_vault_rejects_wrong_vault_or_tampered_refund() {
        let sk = generate_key(10);
        let vk = sk.verifying_key();
        let program_id = Pubkey::new_from_array(crate::ID);

        let (vault, bump) = vault_pda(&vk, &program_id);
        let refund = Pubkey::new_unique();
        let attacker = Pubkey::new_unique();

        let digest = close_digest(&vault, &refund);
        let signature = sign_digest(&sk, &digest, 700);

        let ix = Instruction::new_with_bytes(
            program_id,
            &[
                [VaultInstructions::CloseVault as u8].as_ref(),
                vk.as_bytes().as_ref(),
                signature.as_bytes().as_ref(),
                [bump].as_ref(),
            ]
            .concat(),
            vec![
                AccountMeta::new(vault, false),
                AccountMeta::new(attacker, false),
            ],
        );

        let mollusk = Mollusk::new(&program_id, "target/deploy/solana_winternitz_vault");
        mollusk.process_and_validate_instruction(
            &ix,
            &[
                (
                    vault,
                    AccountSharedData::new(100_000_000u64, 0, &program_id),
                ),
                (attacker, AccountSharedData::new(0, 0, &program_id)),
            ],
            &[Check::err(ProgramError::MissingRequiredSignature)],
        );
    }
}
