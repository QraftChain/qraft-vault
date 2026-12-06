//! End-to-end tests of the vault instruction flow on the host:
//! initialize_stage -> upload -> seal -> verify (SLH-DSA, 55 steps) -> execute.
//! Sysvars and CPI are provided by test syscall stubs. The CPI stub checks that every
//! required signer is either a real signer or the funds PDA signed with the program seeds,
//! and applies System Program transfers so balances can be asserted.
use qraft_vault::{process_instruction, slh, STAGE_HEADER, STATE_BYTES};
use slh_dsa::{Sha2_128f, SigningKey};
use solana_program::{
    account_info::AccountInfo,
    clock::Clock,
    entrypoint::ProgramResult,
    instruction::Instruction,
    program_error::ProgramError,
    program_stubs::{set_syscall_stubs, SyscallStubs},
    pubkey::Pubkey,
    rent::Rent,
    system_instruction, system_program,
};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex, MutexGuard,
};

static SERIAL: Mutex<()> = Mutex::new(());
static SLOT: AtomicU64 = AtomicU64::new(10);
static PROGRAM: Mutex<Option<Pubkey>> = Mutex::new(None);
static CALLS: Mutex<Vec<Pubkey>> = Mutex::new(Vec::new());

struct Stubs;
impl SyscallStubs for Stubs {
    fn sol_log(&self, _message: &str) {}
    fn sol_get_clock_sysvar(&self, var_addr: *mut u8) -> u64 {
        let clock = Clock {
            slot: SLOT.load(Ordering::SeqCst),
            ..Clock::default()
        };
        unsafe { *(var_addr as *mut Clock) = clock };
        0
    }
    fn sol_get_rent_sysvar(&self, var_addr: *mut u8) -> u64 {
        unsafe { *(var_addr as *mut Rent) = Rent::default() };
        0
    }
    fn sol_invoke_signed(
        &self,
        ix: &Instruction,
        infos: &[AccountInfo],
        seeds: &[&[&[u8]]],
    ) -> ProgramResult {
        let program = PROGRAM.lock().unwrap().unwrap();
        let signed: Vec<Pubkey> = seeds
            .iter()
            .map(|s| Pubkey::create_program_address(s, &program).unwrap())
            .collect();
        for meta in &ix.accounts {
            let info = infos.iter().find(|a| a.key == &meta.pubkey).unwrap();
            if meta.is_signer && !info.is_signer && !signed.contains(&meta.pubkey) {
                return Err(ProgramError::MissingRequiredSignature);
            }
            if meta.is_writable && !info.is_writable {
                return Err(ProgramError::InvalidAccountData);
            }
        }
        CALLS.lock().unwrap().push(ix.program_id);
        if ix.program_id == system_program::ID && ix.data[..4] == 2u32.to_le_bytes() {
            let amount = u64::from_le_bytes(ix.data[4..12].try_into().unwrap());
            let from = infos.iter().find(|a| a.key == &ix.accounts[0].pubkey).unwrap();
            let to = infos.iter().find(|a| a.key == &ix.accounts[1].pubkey).unwrap();
            let balance = from.lamports();
            if balance < amount {
                return Err(ProgramError::InsufficientFunds);
            }
            **from.try_borrow_mut_lamports()? = balance - amount;
            **to.try_borrow_mut_lamports()? += amount;
        }
        Ok(())
    }
}

struct Acc {
    key: Pubkey,
    owner: Pubkey,
    lamports: u64,
    data: Vec<u8>,
    signer: bool,
    writable: bool,
    exec: bool,
}
const UPLOADER: usize = 0;
const BUFFER: usize = 1;
const VAULT: usize = 2;
const FUNDS: usize = 3;
const RECIPIENT: usize = 4;
const SYSTEM: usize = 5;
const ROGUE: usize = 6;
const VICTIM: usize = 7;
const NETWORK: [u8; 32] = [7; 32];
const FUNDED: u64 = 5_000_000_000;

struct World {
    program: Pubkey,
    accs: Vec<Acc>,
    _guard: MutexGuard<'static, ()>,
}

fn key(seed: u8) -> SigningKey<Sha2_128f> {
    SigningKey::<Sha2_128f>::slh_keygen_internal(&[seed; 16], &[seed ^ 0x55; 16], &[seed ^ 0xaa; 16])
}
fn public(k: &SigningKey<Sha2_128f>) -> [u8; 32] {
    let vk: &slh_dsa::VerifyingKey<Sha2_128f> = k.as_ref();
    vk.to_bytes().as_slice().try_into().unwrap()
}
fn sign(k: &SigningKey<Sha2_128f>, msg: &[u8]) -> Vec<u8> {
    k.try_sign_with_context(msg, slh::CONTEXT, None)
        .unwrap()
        .to_bytes()
        .as_slice()
        .to_vec()
}

impl World {
    fn new(initial: &[u8; 32]) -> Self {
        let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        set_syscall_stubs(Box::new(Stubs));
        SLOT.store(10, Ordering::SeqCst);
        CALLS.lock().unwrap().clear();
        let program = Pubkey::new_unique();
        *PROGRAM.lock().unwrap() = Some(program);
        let (vault, bump) = Pubkey::find_program_address(&[b"qraft", initial, &NETWORK], &program);
        let (funds, funds_bump) = Pubkey::find_program_address(&[b"funds", vault.as_ref()], &program);
        let mut state = vec![0u8; STATE_BYTES];
        state[..8].copy_from_slice(b"QRAFTS01");
        state[8..40].copy_from_slice(initial);
        state[40..72].copy_from_slice(initial);
        state[72..104].copy_from_slice(&NETWORK);
        state[112] = bump;
        state[113] = funds_bump;
        let acc = |key, owner, lamports, data, signer, writable, exec| Acc { key, owner, lamports, data, signer, writable, exec };
        let accs = vec![
            acc(Pubkey::new_unique(), system_program::ID, 1_000_000_000, vec![], true, true, false),
            acc(Pubkey::new_unique(), program, 0, vec![], true, true, false),
            acc(vault, program, 2_000_000, state, false, true, false),
            acc(funds, system_program::ID, FUNDED, vec![], false, true, false),
            acc(Pubkey::new_unique(), system_program::ID, 0, vec![], false, true, false),
            acc(system_program::ID, Pubkey::default(), 1, vec![], false, false, true),
            acc(Pubkey::new_unique(), Pubkey::default(), 1, vec![], false, false, true),
            acc(Pubkey::new_unique(), system_program::ID, 1_000_000_000, vec![], false, true, false),
        ];
        World { program, accs, _guard: guard }
    }
    fn vault(&self) -> Pubkey {
        self.accs[VAULT].key
    }
    fn nonce(&self) -> u64 {
        u64::from_le_bytes(self.accs[VAULT].data[104..112].try_into().unwrap())
    }
    fn call(&mut self, data: &[u8], idx: &[usize]) -> ProgramResult {
        let infos: Vec<AccountInfo> = self
            .accs
            .iter_mut()
            .map(|a| {
                let Acc { key, owner, lamports, data, signer, writable, exec } = a;
                AccountInfo::new(key, *signer, *writable, lamports, data, owner, *exec, 0)
            })
            .collect();
        let selected: Vec<AccountInfo> = idx.iter().map(|i| infos[*i].clone()).collect();
        process_instruction(&self.program, &selected, data)
    }
    fn intent(&self, nonce: u64, expiry: u64, action: &[u8]) -> Vec<u8> {
        intent_for(&self.program, &self.vault(), &NETWORK, nonce, expiry, action)
    }
    /// Stage, upload, seal and verify. `max_verify_calls` stops verification early.
    fn authorize(&mut self, msg: &[u8], sig: &[u8], max_verify_calls: usize) -> ProgramResult {
        let len = STAGE_HEADER + slh::SIGNATURE_BYTES + msg.len();
        self.accs[BUFFER].key = Pubkey::new_unique();
        self.accs[BUFFER].data = vec![0; len];
        self.accs[BUFFER].lamports = Rent::default().minimum_balance(len);
        let mut stage = vec![1];
        stage.extend_from_slice(&(msg.len() as u32).to_le_bytes());
        self.call(&stage, &[UPLOADER, BUFFER, VAULT])?;
        let payload = [sig, msg].concat();
        for (i, chunk) in payload.chunks(900).enumerate() {
            let mut d = vec![2];
            d.extend_from_slice(&((i * 900) as u32).to_le_bytes());
            d.extend_from_slice(chunk);
            self.call(&d, &[UPLOADER, BUFFER])?;
        }
        self.call(&[3], &[BUFFER, VAULT])?;
        for _ in 0..max_verify_calls {
            let phase = self.accs[BUFFER].data[113];
            if self.accs[BUFFER].data[72] == 2 {
                break;
            }
            self.call(&[4, (55 - phase).min(4), phase], &[BUFFER])?;
        }
        Ok(())
    }
    fn execute(&mut self, extra: &[usize]) -> ProgramResult {
        let mut idx = vec![BUFFER, VAULT, FUNDS];
        idx.extend_from_slice(extra);
        self.call(&[5], &idx)
    }
}

fn intent_for(program: &Pubkey, vault: &Pubkey, network: &[u8; 32], nonce: u64, expiry: u64, action: &[u8]) -> Vec<u8> {
    let mut m = b"QRAFTV01".to_vec();
    m.extend_from_slice(program.as_ref());
    m.extend_from_slice(vault.as_ref());
    m.extend_from_slice(network);
    m.extend_from_slice(&nonce.to_le_bytes());
    m.extend_from_slice(&expiry.to_le_bytes());
    m.extend_from_slice(action);
    m
}
fn transfer(to: &Pubkey, lamports: u64) -> Vec<u8> {
    let mut a = vec![0];
    a.extend_from_slice(to.as_ref());
    a.extend_from_slice(&lamports.to_le_bytes());
    a
}
fn rotate(pk: &[u8; 32]) -> Vec<u8> {
    let mut a = vec![1];
    a.extend_from_slice(pk);
    a
}
fn invoke(ixs: &[Instruction]) -> Vec<u8> {
    let mut a = vec![2, ixs.len() as u8];
    for ix in ixs {
        a.extend_from_slice(ix.program_id.as_ref());
        a.push(ix.accounts.len() as u8);
        for m in &ix.accounts {
            a.extend_from_slice(m.pubkey.as_ref());
            a.push(m.is_writable as u8 | (m.is_signer as u8) << 1);
        }
        a.extend_from_slice(&(ix.data.len() as u16).to_le_bytes());
        a.extend_from_slice(&ix.data);
    }
    a
}

#[test]
fn signed_transfer_executes_once_and_moves_funds() {
    let k = key(1);
    let mut w = World::new(&public(&k));
    let to = w.accs[RECIPIENT].key;
    let msg = w.intent(0, 1000, &transfer(&to, 1_000_000_000));
    w.authorize(&msg, &sign(&k, &msg), 99).unwrap();
    assert_eq!(w.accs[BUFFER].data[72], 2, "verified");
    w.execute(&[RECIPIENT, SYSTEM]).unwrap();
    assert_eq!(w.accs[FUNDS].lamports, FUNDED - 1_000_000_000);
    assert_eq!(w.accs[RECIPIENT].lamports, 1_000_000_000);
    assert_eq!(w.nonce(), 1);
    assert_eq!(w.accs[BUFFER].data[72], 3, "consumed");
    assert_eq!(*CALLS.lock().unwrap(), vec![system_program::ID]);
}

#[test]
fn nonce_replay_is_rejected() {
    let k = key(2);
    let mut w = World::new(&public(&k));
    let to = w.accs[RECIPIENT].key;
    let msg = w.intent(0, 1000, &transfer(&to, 1_000));
    let sig = sign(&k, &msg);
    w.authorize(&msg, &sig, 99).unwrap();
    w.execute(&[RECIPIENT, SYSTEM]).unwrap();
    // Same buffer again: already consumed.
    assert_eq!(w.execute(&[RECIPIENT, SYSTEM]), Err(ProgramError::Custom(12)));
    // Same signed intent in a fresh buffer: nonce moved on, sealing fails.
    assert_eq!(w.authorize(&msg, &sig, 99), Err(ProgramError::Custom(10)));
    assert_eq!(w.accs[RECIPIENT].lamports, 1_000);
    assert_eq!(w.nonce(), 1);
}

#[test]
fn expired_intent_is_rejected_at_seal_and_at_execute() {
    let k = key(3);
    let mut w = World::new(&public(&k));
    let to = w.accs[RECIPIENT].key;
    let msg = w.intent(0, 100, &transfer(&to, 1_000));
    let sig = sign(&k, &msg);
    SLOT.store(101, Ordering::SeqCst);
    assert_eq!(w.authorize(&msg, &sig, 99), Err(ProgramError::Custom(10)));
    SLOT.store(50, Ordering::SeqCst);
    w.authorize(&msg, &sig, 99).unwrap();
    SLOT.store(101, Ordering::SeqCst);
    assert_eq!(w.execute(&[RECIPIENT, SYSTEM]), Err(ProgramError::Custom(10)));
    assert_eq!(w.accs[RECIPIENT].lamports, 0);
    // Expiry 0 is never valid.
    SLOT.store(0, Ordering::SeqCst);
    let msg = w.intent(0, 0, &transfer(&to, 1_000));
    assert_eq!(w.authorize(&msg, &sign(&k, &msg), 99), Err(ProgramError::Custom(10)));
}

#[test]
fn wrong_key_and_unfinished_verification_cannot_execute() {
    let k = key(4);
    let other = key(5);
    let mut w = World::new(&public(&k));
    let to = w.accs[RECIPIENT].key;
    let msg = w.intent(0, 1000, &transfer(&to, 1_000));
    assert!(w.authorize(&msg, &sign(&other, &msg), 99).is_err());
    assert_eq!(w.execute(&[RECIPIENT, SYSTEM]), Err(ProgramError::Custom(12)));
    // Valid signature but verification stopped halfway.
    w.authorize(&msg, &sign(&k, &msg), 3).unwrap();
    assert_eq!(w.accs[BUFFER].data[72], 1);
    assert_eq!(w.execute(&[RECIPIENT, SYSTEM]), Err(ProgramError::Custom(12)));
    // A signature over a different message does not authorize this one.
    let other_msg = w.intent(0, 1000, &transfer(&to, 2_000));
    assert!(w.authorize(&msg, &sign(&k, &other_msg), 99).is_err());
    assert_eq!(w.accs[RECIPIENT].lamports, 0);
    assert_eq!(w.nonce(), 0);
}

#[test]
fn intent_bound_to_vault_program_and_network() {
    let k = key(6);
    let mut w = World::new(&public(&k));
    let to = w.accs[RECIPIENT].key;
    let program = w.program;
    let vault = w.vault();
    for msg in [
        intent_for(&program, &Pubkey::new_unique(), &NETWORK, 0, 1000, &transfer(&to, 1)),
        intent_for(&Pubkey::new_unique(), &vault, &NETWORK, 0, 1000, &transfer(&to, 1)),
        intent_for(&program, &vault, &[8; 32], 0, 1000, &transfer(&to, 1)),
        intent_for(&program, &vault, &NETWORK, 1, 1000, &transfer(&to, 1)),
    ] {
        assert_eq!(w.authorize(&msg, &sign(&k, &msg), 99), Err(ProgramError::Custom(10)));
    }
}

#[test]
fn key_rotation_retires_the_old_key() {
    let old = key(7);
    let new = key(8);
    let mut w = World::new(&public(&old));
    let msg = w.intent(0, 1000, &rotate(&public(&new)));
    w.authorize(&msg, &sign(&old, &msg), 99).unwrap();
    w.execute(&[]).unwrap();
    assert_eq!(w.accs[VAULT].data[40..72], public(&new));
    assert_eq!(w.accs[VAULT].data[8..40], public(&old), "initial key kept for the address");
    assert_eq!(w.nonce(), 1);
    let to = w.accs[RECIPIENT].key;
    let msg = w.intent(1, 1000, &transfer(&to, 1_000));
    assert!(w.authorize(&msg, &sign(&old, &msg), 99).is_err());
    w.authorize(&msg, &sign(&new, &msg), 99).unwrap();
    w.execute(&[RECIPIENT, SYSTEM]).unwrap();
    assert_eq!(w.accs[RECIPIENT].lamports, 1_000);
}

#[test]
fn cpi_allowlist_and_policy_hold_inside_execute() {
    let k = key(9);
    let mut w = World::new(&public(&k));
    let (funds, vault, to, victim) = (w.accs[FUNDS].key, w.vault(), w.accs[RECIPIENT].key, w.accs[VICTIM].key);
    let rogue = w.accs[ROGUE].key;
    let program = w.program;
    let cases: Vec<(Vec<Instruction>, Vec<usize>, ProgramError)> = vec![
        // Unknown program.
        (vec![Instruction::new_with_bytes(rogue, &[], vec![solana_program::instruction::AccountMeta::new(funds, true)])], vec![ROGUE], ProgramError::IncorrectProgramId),
        // The vault program itself.
        (vec![Instruction::new_with_bytes(program, &[5], vec![])], vec![ROGUE], ProgramError::IncorrectProgramId),
        // Handing the funds account to another owner.
        (vec![system_instruction::assign(&funds, &rogue)], vec![SYSTEM], ProgramError::Custom(13)),
        // Creating an account at the funds address.
        (vec![system_instruction::create_account(&victim, &funds, 1, 0, &rogue)], vec![VICTIM, SYSTEM], ProgramError::Custom(13)),
        // Spending someone else's wallet without their signature.
        (vec![system_instruction::transfer(&victim, &to, 1)], vec![VICTIM, RECIPIENT, SYSTEM], ProgramError::MissingRequiredSignature),
        // Passing vault state into a CPI.
        (vec![system_instruction::transfer(&funds, &vault, 1)], vec![SYSTEM], ProgramError::InvalidAccountData),
        // Token approvals and authority changes.
        (vec![Instruction::new_with_bytes(solana_program::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"), &[4], vec![])], vec![], ProgramError::Custom(13)),
    ];
    for (i, (ixs, extra, err)) in cases.into_iter().enumerate() {
        let msg = w.intent(0, 1000, &invoke(&ixs));
        w.authorize(&msg, &sign(&k, &msg), 99).unwrap();
        assert_eq!(w.execute(&extra), Err(err), "case {i}");
        assert_eq!(w.nonce(), 0, "case {i}: no state change before validation");
    }
    assert!(CALLS.lock().unwrap().is_empty());
    assert_eq!(w.accs[VICTIM].lamports, 1_000_000_000);
    // An allowed System transfer out of the vault does go through.
    let msg = w.intent(0, 1000, &invoke(&[system_instruction::transfer(&funds, &to, 500)]));
    w.authorize(&msg, &sign(&k, &msg), 99).unwrap();
    w.execute(&[RECIPIENT, SYSTEM]).unwrap();
    assert_eq!(w.accs[RECIPIENT].lamports, 500);
}

#[test]
fn execute_requires_the_vault_funds_account() {
    let k = key(10);
    let mut w = World::new(&public(&k));
    let to = w.accs[RECIPIENT].key;
    let msg = w.intent(0, 1000, &transfer(&to, 1_000));
    w.authorize(&msg, &sign(&k, &msg), 99).unwrap();
    assert_eq!(w.call(&[5], &[BUFFER, VAULT, VICTIM, RECIPIENT, SYSTEM]), Err(ProgramError::InvalidSeeds));
    assert_eq!(w.nonce(), 0);
}

#[test]
fn only_the_uploader_can_close_a_stage() {
    let k = key(11);
    let mut w = World::new(&public(&k));
    let to = w.accs[RECIPIENT].key;
    let msg = w.intent(0, 1000, &transfer(&to, 1_000));
    w.authorize(&msg, &sign(&k, &msg), 1).unwrap();
    let rent = w.accs[BUFFER].lamports;
    assert_eq!(w.call(&[6], &[VICTIM, BUFFER]), Err(ProgramError::MissingRequiredSignature));
    let before = w.accs[UPLOADER].lamports;
    w.call(&[6], &[UPLOADER, BUFFER]).unwrap();
    assert_eq!(w.accs[UPLOADER].lamports, before + rent);
    assert_eq!(w.accs[BUFFER].lamports, 0);
    assert!(w.accs[BUFFER].data.iter().all(|b| *b == 0));
}
