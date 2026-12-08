#![allow(unexpected_cfgs)]
//! QRAFT experimental staged post-quantum authorization vault.
//! No Ed25519 bypass in the instruction logic. Upgrades go through the QRAFT PQ multisig: 2 of 3 SLH-DSA signatures and a 48-hour timelock (see README).
pub mod intent;
pub mod slh;
use intent::{Action, Intent, MAX_INTENT};
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    clock::Clock,
    entrypoint::ProgramResult,
    instruction::Instruction,
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction, system_program,
    sysvar::Sysvar,
};
#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);
pub const STATE_BYTES: usize = 114;
pub const STAGE_HEADER: usize = 736;
const STATE_MAGIC: &[u8; 8] = b"QRAFTS01";
const STAGE_MAGIC: &[u8; 8] = b"QRAFTB01";
fn writable(a: &AccountInfo) -> ProgramResult {
    if !a.is_writable {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}
fn owned(a: &AccountInfo, p: &Pubkey) -> ProgramResult {
    if a.owner != p {
        return Err(ProgramError::IncorrectProgramId);
    }
    Ok(())
}
fn state(a: &AccountInfo, p: &Pubkey) -> ProgramResult {
    owned(a, p)?;
    let d = a.try_borrow_data()?;
    if d.len() != STATE_BYTES || &d[..8] != STATE_MAGIC {
        return Err(ProgramError::InvalidAccountData);
    }
    let expected =
        Pubkey::create_program_address(&[b"qraft", &d[8..40], &d[72..104], &[d[112]]], p)?;
    if expected != *a.key {
        return Err(ProgramError::InvalidSeeds);
    }
    Ok(())
}
fn stage(a: &AccountInfo, p: &Pubkey) -> ProgramResult {
    owned(a, p)?;
    let d = a.try_borrow_data()?;
    if d.len() < STAGE_HEADER + slh::SIGNATURE_BYTES + intent::HEADER || &d[..8] != STAGE_MAGIC {
        return Err(ProgramError::InvalidAccountData);
    }
    let n = u32::from_le_bytes(d[77..81].try_into().unwrap()) as usize;
    if n > MAX_INTENT || d.len() != STAGE_HEADER + slh::SIGNATURE_BYTES + n {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}
fn validate_intent(intent: &Intent, vault: &AccountInfo, program: &Pubkey) -> ProgramResult {
    let d = vault.try_borrow_data()?;
    intent.validate(
        program,
        vault.key,
        &d[72..104],
        u64::from_le_bytes(d[104..112].try_into().unwrap()),
        Clock::get()?.slot,
    )
}
fn allowed(program: &Pubkey) -> bool {
    [
        system_program::ID,
        solana_program::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),
        solana_program::pubkey!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"),
        solana_program::pubkey!("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"),
        solana_program::pubkey!("dbcij3LWUppWqq96dh6gJWwBifmcGfLSB5D4DuSMaqN"),
        solana_program::pubkey!("cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG"),
    ]
    .contains(program)
}
pub fn process_instruction(
    program: &Pubkey,
    accounts: &[AccountInfo],
    input: &[u8],
) -> ProgramResult {
    let (&opcode, data) = input
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    match opcode {
        0 => initialize(program, accounts, data),
        1 => initialize_stage(program, accounts, data),
        2 => upload(program, accounts, data),
        3 => seal(program, accounts, data),
        4 => verify(program, accounts, data),
        5 => execute(program, accounts, data),
        6 => close_stage(program, accounts, data),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
// Accounts: payer signer writable, state writable, system program. Data: initial PK32, network domain32.
fn initialize(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != 64 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut it = accounts.iter();
    let payer = next_account_info(&mut it)?;
    let vault = next_account_info(&mut it)?;
    let system = next_account_info(&mut it)?;
    if !payer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    writable(payer)?;
    writable(vault)?;
    if *system.key != system_program::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (key, bump) = Pubkey::find_program_address(&[b"qraft", &data[..32], &data[32..]], program);
    if key != *vault.key || vault.owner != &system_program::ID || !vault.data_is_empty() {
        return Err(ProgramError::InvalidSeeds);
    }
    let seeds: &[&[u8]] = &[b"qraft", &data[..32], &data[32..], &[bump]];
    let rent = Rent::get()?.minimum_balance(STATE_BYTES);
    if vault.lamports() < rent {
        invoke(
            &system_instruction::transfer(payer.key, vault.key, rent - vault.lamports()),
            &[payer.clone(), vault.clone(), system.clone()],
        )?;
    }
    invoke_signed(
        &system_instruction::allocate(vault.key, STATE_BYTES as u64),
        &[vault.clone(), system.clone()],
        &[seeds],
    )?;
    invoke_signed(
        &system_instruction::assign(vault.key, program),
        &[vault.clone(), system.clone()],
        &[seeds],
    )?;
    let (_, funds_bump) = Pubkey::find_program_address(&[b"funds", vault.key.as_ref()], program);
    let mut d = vault.try_borrow_mut_data()?;
    d.fill(0);
    d[..8].copy_from_slice(STATE_MAGIC);
    d[8..40].copy_from_slice(&data[..32]);
    d[40..72].copy_from_slice(&data[..32]);
    d[72..104].copy_from_slice(&data[32..]);
    d[112] = bump;
    d[113] = funds_bump;
    Ok(())
}
// Buffer must be externally created, rent exempt, program-owned and signed in this transaction.
// Accounts: uploader signer, buffer signer writable, state. Data: message length u32LE.
fn initialize_stage(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != 4 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let n = u32::from_le_bytes(data.try_into().unwrap()) as usize;
    if n < intent::HEADER || n > MAX_INTENT {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut it = accounts.iter();
    let uploader = next_account_info(&mut it)?;
    let buffer = next_account_info(&mut it)?;
    let vault = next_account_info(&mut it)?;
    if !uploader.is_signer || !buffer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    owned(buffer, program)?;
    writable(buffer)?;
    state(vault, program)?;
    let mut d = buffer.try_borrow_mut_data()?;
    if d.len() != STAGE_HEADER + slh::SIGNATURE_BYTES + n
        || d.iter().any(|x| *x != 0)
        || !Rent::get()?.is_exempt(buffer.lamports(), d.len())
    {
        return Err(ProgramError::InvalidAccountData);
    }
    d[..8].copy_from_slice(STAGE_MAGIC);
    d[8..40].copy_from_slice(uploader.key.as_ref());
    d[40..72].copy_from_slice(vault.key.as_ref());
    d[77..81].copy_from_slice(data);
    Ok(())
}
// Accounts: uploader signer, buffer writable. Data: sequential offset u32LE, bytes (1..900).
fn upload(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() < 5 || data.len() > 904 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut it = accounts.iter();
    let uploader = next_account_info(&mut it)?;
    let buffer = next_account_info(&mut it)?;
    stage(buffer, program)?;
    writable(buffer)?;
    let mut d = buffer.try_borrow_mut_data()?;
    if !uploader.is_signer || d[8..40] != uploader.key.to_bytes() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let offset = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
    let written = u32::from_le_bytes(d[73..77].try_into().unwrap()) as usize;
    let end = offset
        .checked_add(data.len() - 4)
        .ok_or(ProgramError::InvalidInstructionData)?;
    if d[72] != 0 || offset != written || end > d.len() - STAGE_HEADER {
        return Err(ProgramError::InvalidInstructionData);
    }
    d[STAGE_HEADER + offset..STAGE_HEADER + end].copy_from_slice(&data[4..]);
    d[73..77].copy_from_slice(&(end as u32).to_le_bytes());
    Ok(())
}
// Accounts: buffer writable, state. No signer required: verification is deterministic and permissionless.
fn seal(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut it = accounts.iter();
    let buffer = next_account_info(&mut it)?;
    let vault = next_account_info(&mut it)?;
    stage(buffer, program)?;
    state(vault, program)?;
    writable(buffer)?;
    let mut d = buffer.try_borrow_mut_data()?;
    if d[72] != 0
        || d[40..72] != vault.key.to_bytes()
        || u32::from_le_bytes(d[73..77].try_into().unwrap()) as usize != d.len() - STAGE_HEADER
    {
        return Err(ProgramError::InvalidAccountData);
    }
    let message = &d[STAGE_HEADER + slh::SIGNATURE_BYTES..];
    let intent = Intent::decode(message)?;
    validate_intent(&intent, vault, program)?;
    let pk: [u8; 32] = vault.try_borrow_data()?[40..72].try_into().unwrap();
    let mut work = [0u8; slh::WORK_BYTES];
    slh::start(
        &mut work,
        &pk,
        &d[STAGE_HEADER..STAGE_HEADER + slh::SIGNATURE_BYTES],
        message,
    )
    .map_err(|_| ProgramError::InvalidInstructionData)?;
    d[81..113].copy_from_slice(&pk);
    d[113..721].copy_from_slice(&work);
    d[72] = 1;
    Ok(())
}
// Accounts: buffer writable. Data: number of verifier steps 1..4.
fn verify(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != 2 || data[0] == 0 || data[0] > 4 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let buffer = accounts.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    stage(buffer, program)?;
    writable(buffer)?;
    let mut d = buffer.try_borrow_mut_data()?;
    if d[72] != 1 || d[113] != data[1] {
        return Err(ProgramError::InvalidAccountData);
    }
    let pk = d[81..113].try_into().unwrap();
    let mut work: [u8; slh::WORK_BYTES] = d[113..721].try_into().unwrap();
    let mut done = false;
    for _ in 0..data[0] {
        done = slh::step(
            &mut work,
            &pk,
            &d[STAGE_HEADER..STAGE_HEADER + slh::SIGNATURE_BYTES],
        )
        .map_err(|_| ProgramError::Custom(11))?;
        if done {
            break;
        }
    }
    d[113..721].copy_from_slice(&work);
    if done {
        d[72] = 2
    }
    Ok(())
}
// Accounts: buffer writable, state writable, funds authority writable, then all CPI accounts/programs.
fn execute(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut it = accounts.iter();
    let buffer = next_account_info(&mut it)?;
    let vault = next_account_info(&mut it)?;
    let funds = next_account_info(&mut it)?;
    stage(buffer, program)?;
    state(vault, program)?;
    writable(buffer)?;
    writable(vault)?;
    writable(funds)?;
    let intent = {
        let d = buffer.try_borrow_data()?;
        let s = vault.try_borrow_data()?;
        if d[72] != 2
            || d[40..72] != vault.key.to_bytes()
            || d[81..113] != s[40..72]
            || d[113] != 55
        {
            return Err(ProgramError::Custom(12));
        }
        Intent::decode(&d[STAGE_HEADER + slh::SIGNATURE_BYTES..])?
    };
    validate_intent(&intent, vault, program)?;
    let bump = vault.try_borrow_data()?[113];
    let seeds: &[&[u8]] = &[b"funds", vault.key.as_ref(), &[bump]];
    let expected = Pubkey::create_program_address(seeds, program)?;
    if expected != *funds.key || funds.owner != &system_program::ID || !funds.data_is_empty() {
        return Err(ProgramError::InvalidSeeds);
    }
    // Validate the complete batch before any mutation. Runtime transaction atomicity rolls back
    // the nonce and consumed marker if any downstream CPI fails.
    let instructions = match &intent.action {
        Action::Transfer {
            recipient,
            lamports,
        } => vec![system_instruction::transfer(
            funds.key, recipient, *lamports,
        )],
        Action::Invoke { instructions } => instructions.clone(),
        Action::Rotate { .. } => vec![],
    };
    for ix in &instructions {
        validate_cpi(ix, accounts, program, vault.key, buffer.key, funds.key)?;
    }
    let next_nonce = intent
        .nonce
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    vault.try_borrow_mut_data()?[104..112].copy_from_slice(&next_nonce.to_le_bytes());
    buffer.try_borrow_mut_data()?[72] = 3;
    if let Action::Rotate { public_key } = intent.action {
        vault.try_borrow_mut_data()?[40..72].copy_from_slice(&public_key);
    }
    for ix in &instructions {
        let mut infos = Vec::with_capacity(ix.accounts.len() + 1);
        for meta in &ix.accounts {
            infos.push(
                accounts
                    .iter()
                    .find(|a| a.key == &meta.pubkey)
                    .ok_or(ProgramError::NotEnoughAccountKeys)?
                    .clone(),
            );
        }
        infos.push(
            accounts
                .iter()
                .find(|a| a.key == &ix.program_id)
                .ok_or(ProgramError::NotEnoughAccountKeys)?
                .clone(),
        );
        invoke_signed(ix, &infos, &[seeds])?;
    }
    Ok(())
}
fn validate_cpi(
    ix: &Instruction,
    accounts: &[AccountInfo],
    program: &Pubkey,
    vault: &Pubkey,
    buffer: &Pubkey,
    funds: &Pubkey,
) -> ProgramResult {
    if !allowed(&ix.program_id) || &ix.program_id == program {
        return Err(ProgramError::IncorrectProgramId);
    }
    validate_instruction_policy(ix, funds)?;
    let executable = accounts
        .iter()
        .find(|a| a.key == &ix.program_id)
        .ok_or(ProgramError::NotEnoughAccountKeys)?;
    if !executable.executable {
        return Err(ProgramError::IncorrectProgramId);
    }
    for meta in &ix.accounts {
        // Program state / verification buffers must never escape into a downstream CPI.
        if &meta.pubkey == vault || &meta.pubkey == buffer {
            return Err(ProgramError::InvalidAccountData);
        }
        let info = accounts
            .iter()
            .find(|a| a.key == &meta.pubkey)
            .ok_or(ProgramError::NotEnoughAccountKeys)?;
        if meta.is_writable && !info.is_writable {
            return Err(ProgramError::InvalidAccountData);
        }
        if meta.is_signer && &meta.pubkey != funds && !info.is_signer {
            return Err(ProgramError::MissingRequiredSignature);
        }
    }
    Ok(())
}
// Accounts: uploader signer writable, buffer writable. Returns only staging rent.
fn close_stage(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut it = accounts.iter();
    let uploader = next_account_info(&mut it)?;
    let buffer = next_account_info(&mut it)?;
    stage(buffer, program)?;
    writable(uploader)?;
    writable(buffer)?;
    if uploader.key == buffer.key
        || !uploader.is_signer
        || buffer.try_borrow_data()?[8..40] != uploader.key.to_bytes()
    {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let balance = uploader
        .lamports()
        .checked_add(buffer.lamports())
        .ok_or(ProgramError::ArithmeticOverflow)?;
    **uploader.try_borrow_mut_lamports()? = balance;
    **buffer.try_borrow_mut_lamports()? = 0;
    buffer.try_borrow_mut_data()?.fill(0);
    Ok(())
}

/// Restrict direct persistent authority escapes. Nested external-program behavior remains
/// an explicit dependency and must be reviewed for each supported Meteora operation.
pub fn validate_instruction_policy(ix: &Instruction, funds: &Pubkey) -> ProgramResult {
    if ix.program_id == system_program::ID {
        if ix.data.len() < 4 {
            return Err(ProgramError::InvalidInstructionData);
        }
        match u32::from_le_bytes(ix.data[..4].try_into().unwrap()) {
            0 => {
                if ix.data.len() != 52 || ix.accounts.len() != 2 || ix.accounts[1].pubkey == *funds
                {
                    return Err(ProgramError::Custom(13));
                }
            }
            2 => {
                if ix.data.len() != 12 || ix.accounts.len() != 2 {
                    return Err(ProgramError::Custom(13));
                }
            }
            _ => return Err(ProgramError::Custom(13)),
        }
    }
    let tokens = [
        solana_program::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),
        solana_program::pubkey!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"),
    ];
    if tokens.contains(&ix.program_id) {
        let opcode = *ix
            .data
            .first()
            .ok_or(ProgramError::InvalidInstructionData)?;
        // No Approve, ApproveChecked, SetAuthority, classical multisig initialization,
        // or unreviewed Token-2022 extension instructions. Revoke is intentionally allowed.
        if ![0, 1, 3, 5, 7, 8, 9, 10, 11, 12, 14, 15, 16, 17, 18, 20].contains(&opcode) {
            return Err(ProgramError::Custom(13));
        }
    }
    Ok(())
}
