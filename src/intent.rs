use solana_program::{
    instruction::{AccountMeta, Instruction},
    program_error::ProgramError,
    pubkey::Pubkey,
};
pub const MAGIC: &[u8; 8] = b"QRAFTV01";
pub const MAX_INTENT: usize = 8192;
pub const HEADER: usize = 121;
#[derive(Debug, PartialEq)]
pub enum Action {
    Transfer { recipient: Pubkey, lamports: u64 },
    Rotate { public_key: [u8; 32] },
    Invoke { instructions: Vec<Instruction> },
}
#[derive(Debug, PartialEq)]
pub struct Intent {
    pub program: Pubkey,
    pub vault: Pubkey,
    pub network: [u8; 32],
    pub nonce: u64,
    pub expiry: u64,
    pub action: Action,
}
struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProgramError> {
        let end = self
            .p
            .checked_add(n)
            .ok_or(ProgramError::InvalidInstructionData)?;
        let v = self
            .b
            .get(self.p..end)
            .ok_or(ProgramError::InvalidInstructionData)?;
        self.p = end;
        Ok(v)
    }
    fn key(&mut self) -> Result<Pubkey, ProgramError> {
        Ok(Pubkey::new_from_array(self.take(32)?.try_into().unwrap()))
    }
    fn u8(&mut self) -> Result<u8, ProgramError> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> Result<u64, ProgramError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
}
impl Intent {
    pub fn decode(bytes: &[u8]) -> Result<Self, ProgramError> {
        if bytes.len() < HEADER || bytes.len() > MAX_INTENT {
            return Err(ProgramError::InvalidInstructionData);
        }
        let mut r = Reader { b: bytes, p: 0 };
        if r.take(8)? != MAGIC {
            return Err(ProgramError::InvalidInstructionData);
        }
        let program = r.key()?;
        let vault = r.key()?;
        let network = r.take(32)?.try_into().unwrap();
        let nonce = r.u64()?;
        let expiry = r.u64()?;
        let action = match r.u8()? {
            0 => {
                let recipient = r.key()?;
                let lamports = r.u64()?;
                if lamports == 0 {
                    return Err(ProgramError::InvalidArgument);
                }
                Action::Transfer {
                    recipient,
                    lamports,
                }
            }
            1 => Action::Rotate {
                public_key: r.take(32)?.try_into().unwrap(),
            },
            2 => {
                let count = r.u8()?;
                if count == 0 || count > 8 {
                    return Err(ProgramError::InvalidInstructionData);
                }
                let mut instructions = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let program_id = r.key()?;
                    let count = r.u8()?;
                    if count > 48 {
                        return Err(ProgramError::InvalidInstructionData);
                    }
                    let mut accounts = Vec::with_capacity(count as usize);
                    for _ in 0..count {
                        let pubkey = r.key()?;
                        let flags = r.u8()?;
                        if flags > 3 {
                            return Err(ProgramError::InvalidInstructionData);
                        }
                        accounts.push(AccountMeta {
                            pubkey,
                            is_writable: flags & 1 != 0,
                            is_signer: flags & 2 != 0,
                        });
                    }
                    let n = u16::from_le_bytes(r.take(2)?.try_into().unwrap()) as usize;
                    if n > 2048 {
                        return Err(ProgramError::InvalidInstructionData);
                    }
                    instructions.push(Instruction {
                        program_id,
                        accounts,
                        data: r.take(n)?.to_vec(),
                    });
                }
                Action::Invoke { instructions }
            }
            _ => return Err(ProgramError::InvalidInstructionData),
        };
        if r.p != bytes.len() {
            return Err(ProgramError::InvalidInstructionData);
        }
        Ok(Self {
            program,
            vault,
            network,
            nonce,
            expiry,
            action,
        })
    }
    pub fn validate(
        &self,
        program: &Pubkey,
        vault: &Pubkey,
        network: &[u8],
        nonce: u64,
        slot: u64,
    ) -> Result<(), ProgramError> {
        if &self.program != program
            || &self.vault != vault
            || self.network != network
            || self.nonce != nonce
            || self.expiry < slot
            || self.expiry == 0
        {
            return Err(ProgramError::Custom(10));
        }
        Ok(())
    }
}
