use qraft_vault::{intent::Intent, slh};
use slh_dsa::{Sha2_128f, Signature, VerifyingKey};
fn fixture(index: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let load = |part: &str| std::fs::read(root.join(format!("{index}.{part}.bin"))).unwrap();
    (load("pk"), load("message"), load("signature"))
}
fn verify(pk: &[u8], message: &[u8], sig: &[u8]) -> bool {
    let mut work = [0u8; slh::WORK_BYTES];
    let pk = pk.try_into().unwrap();
    if slh::start(&mut work, &pk, sig, message).is_err() {
        return false;
    }
    for i in 0..55 {
        match slh::step(&mut work, &pk, sig) {
            Ok(done) => {
                assert_eq!(done, i == 54);
            }
            Err(_) => return false,
        }
    }
    true
}
#[test]
fn noble_rustcrypto_streaming_agree() {
    for i in 0..3 {
        let (pk, msg, sig) = fixture(i);
        let vk = VerifyingKey::<Sha2_128f>::try_from(pk.as_slice()).unwrap();
        let s = Signature::<Sha2_128f>::try_from(sig.as_slice()).unwrap();
        vk.try_verify_with_context(&msg, slh::CONTEXT, &s).unwrap();
        assert!(verify(&pk, &msg, &sig), "vector {i}");
        assert!(Intent::decode(&msg).is_ok());
    }
}
#[test]
fn rejects_changes_in_every_signature_region() {
    let (pk, msg, sig) = fixture(0);
    for offset in [
        0, 15, 16, 127, 3700, 3711, 3712, 4272, 4319, 4320, 8000, 16000, 17087,
    ] {
        let mut bad = sig.clone();
        bad[offset] ^= 1;
        assert!(!verify(&pk, &msg, &bad), "offset {offset}");
    }
}
#[test]
fn rejects_wrong_key_message_and_length() {
    let (pk, msg, sig) = fixture(0);
    let mut other = pk.clone();
    other[0] ^= 1;
    assert!(!verify(&other, &msg, &sig));
    other = pk.clone();
    other[31] ^= 1;
    assert!(!verify(&other, &msg, &sig));
    let mut changed = msg.clone();
    changed[120] ^= 1;
    assert!(!verify(&pk, &changed, &sig));
    assert!(!verify(&pk, &msg, &sig[..17087]));
}
#[test]
fn state_cannot_advance_past_completion() {
    let (pk, msg, sig) = fixture(0);
    let mut work = [0u8; slh::WORK_BYTES];
    let pk = pk.as_slice().try_into().unwrap();
    slh::start(&mut work, &pk, &sig, &msg).unwrap();
    for _ in 0..55 {
        slh::step(&mut work, &pk, &sig).unwrap();
    }
    assert!(slh::step(&mut work, &pk, &sig).is_err());
}
#[test]
fn intent_rejects_replay_domain_expiry_and_truncation() {
    let (_, msg, _) = fixture(0);
    let intent = Intent::decode(&msg).unwrap();
    assert!(intent
        .validate(&intent.program, &intent.vault, &intent.network, 0, 999999)
        .is_ok());
    assert!(intent
        .validate(&intent.program, &intent.vault, &intent.network, 1, 1)
        .is_err());
    assert!(intent
        .validate(&intent.program, &intent.vault, &intent.network, 0, 1000000)
        .is_err());
    assert!(intent
        .validate(&intent.vault, &intent.vault, &intent.network, 0, 1)
        .is_err());
    assert!(intent
        .validate(&intent.program, &intent.program, &intent.network, 0, 1)
        .is_err());
    assert!(intent
        .validate(&intent.program, &intent.vault, &[9; 32], 0, 1)
        .is_err());
    for end in 0..msg.len() {
        assert!(Intent::decode(&msg[..end]).is_err());
    }
    let mut trailing = msg.clone();
    trailing.push(0);
    assert!(Intent::decode(&trailing).is_err());
}
#[test]
fn direct_cpi_policy_rejects_classical_authority_escape() {
    use qraft_vault::validate_instruction_policy;
    use solana_program::{instruction::Instruction, pubkey::Pubkey, system_instruction};
    let funds = Pubkey::new_unique();
    let other = Pubkey::new_unique();
    assert!(
        validate_instruction_policy(&system_instruction::transfer(&funds, &other, 1), &funds)
            .is_ok()
    );
    assert!(
        validate_instruction_policy(&system_instruction::assign(&funds, &other), &funds).is_err()
    );
    assert!(
        validate_instruction_policy(&system_instruction::allocate(&funds, 100), &funds).is_err()
    );
    for target in [
        solana_program::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),
        solana_program::pubkey!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"),
    ] {
        for opcode in [2, 4, 6, 13, 19, 21, 26, 255] {
            let ix = Instruction {
                program_id: target,
                accounts: vec![],
                data: vec![opcode],
            };
            assert!(
                validate_instruction_policy(&ix, &funds).is_err(),
                "opcode {opcode}"
            );
        }
        for opcode in [3, 5, 12, 17] {
            let ix = Instruction {
                program_id: target,
                accounts: vec![],
                data: vec![opcode],
            };
            assert!(validate_instruction_policy(&ix, &funds).is_ok());
        }
    }
}
#[test]
fn verify_instruction_binds_expected_phase_and_owner() {
    use qraft_vault::{process_instruction, STAGE_HEADER};
    use solana_program::{account_info::AccountInfo, pubkey::Pubkey};
    let (pk, message, signature) = fixture(0);
    let owner = Pubkey::new_unique();
    let address = Pubkey::new_unique();
    let mut lamports = 1;
    let mut data = vec![0u8; STAGE_HEADER + signature.len() + message.len()];
    data[..8].copy_from_slice(b"QRAFTB01");
    data[72] = 1;
    data[77..81].copy_from_slice(&(message.len() as u32).to_le_bytes());
    data[81..113].copy_from_slice(&pk);
    let mut work = [0u8; slh::WORK_BYTES];
    slh::start(
        &mut work,
        &pk.as_slice().try_into().unwrap(),
        &signature,
        &message,
    )
    .unwrap();
    data[113..721].copy_from_slice(&work);
    data[STAGE_HEADER..STAGE_HEADER + signature.len()].copy_from_slice(&signature);
    data[STAGE_HEADER + signature.len()..].copy_from_slice(&message);
    let account = AccountInfo::new(
        &address,
        false,
        true,
        &mut lamports,
        &mut data,
        &owner,
        false,
        0,
    );
    assert!(process_instruction(&owner, &[account.clone()], &[4, 4, 0]).is_ok());
    assert_eq!(account.try_borrow_data().unwrap()[113], 4);
    assert!(process_instruction(&owner, &[account.clone()], &[4, 4, 0]).is_err());
    assert_eq!(account.try_borrow_data().unwrap()[113], 4);
    assert!(process_instruction(&owner, &[account.clone()], &[4, 4, 4]).is_ok());
    assert_eq!(account.try_borrow_data().unwrap()[113], 8);
    assert!(process_instruction(&Pubkey::new_unique(), &[account], &[4, 4, 8]).is_err());
}
