use qraft_vault::intent::Intent;
#[test]
fn bounded_malformed_intents_never_panic() {
    let mut state=0x1234_5678u32;
    for size in 0..=8200 {
        let mut bytes=vec![0u8;size];
        for byte in &mut bytes {state^=state<<13;state^=state>>17;state^=state<<5;*byte=state as u8;}
        if size>=8 {bytes[..8].copy_from_slice(b"QRAFTV01");}
        if size>120 {bytes[120]=(size%4) as u8;}
        // Invalid lengths, counts and flags must return an error rather than panic.
        let _=Intent::decode(&bytes);
    }
}
#[test]
fn unknown_instruction_tags_and_empty_accounts_fail_closed() {
    use solana_program::pubkey::Pubkey;
    for opcode in 0..=255 {
        assert!(qraft_vault::process_instruction(&Pubkey::new_unique(),&[],&[opcode]).is_err());
    }
}
#[test]
fn token_authority_policy_is_closed_for_all_other_opcodes() {
    use solana_program::{instruction::Instruction,pubkey::Pubkey};
    for id in [solana_program::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),solana_program::pubkey!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")] {
        for opcode in 0..=255u8 {
            if [0,1,3,5,7,8,9,10,11,12,14,15,16,17,18,20].contains(&opcode){continue;}
            assert!(qraft_vault::validate_instruction_policy(&Instruction{program_id:id,accounts:vec![],data:vec![opcode]},&Pubkey::new_unique()).is_err());
        }
    }
}
