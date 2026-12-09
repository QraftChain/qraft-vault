# QRAFT PQ Vault — Technical Specification for External Security Review

| Item | Value |
|---|---|
| Program | `qraft-vault` (crate `qraft_vault`), native Solana program (no Anchor) |
| Source reviewed | public repository HEAD `dd12ea8` — `src/lib.rs` (459 lines), `src/intent.rs` (150), `src/slh.rs` (155), `tests/*.rs`, `fixtures/`, `Cargo.toml`, `Cargo.lock`, `.github/workflows/ci.yml`, `README.md` |
| Mainnet program ID | `HsvApobDn7iQQ9SAHZWLrXSfo1pDLx5sa4W9EZAtHtMR` |
| Dependency | `solana-program = "=2.3.0"` (only runtime dependency, `Cargo.toml`) |
| Release profile | `overflow-checks = true`, `lto = "fat"`, `codegen-units = 1` (`Cargo.toml`) |
| Audit status | **No third-party audit.** This document is a specification derived from source code, not an audit. |

All behavioural statements below cite `src/<file>.rs:LINE` at the reviewed commit. Where behaviour depends on the Solana runtime or on external programs rather than on this code, this is stated explicitly.

---

## 1. Overview and purpose

The program implements a post-quantum (PQ) authorization vault. A vault is controlled by a single **SLH-DSA-SHA2-128f** public key (FIPS 205, 32-byte public key, 17 088-byte signature) (`src/slh.rs:1`, `src/slh.rs:156`). The key holder signs an **intent** off-chain; the intent is uploaded into a program-owned staging buffer, verified on-chain incrementally over 55 bounded steps, and then executed exactly once. Execution either:

- transfers lamports out of the vault's **funds PDA** (`Action::Transfer`),
- rotates the vault's current public key (`Action::Rotate`), or
- performs up to 8 cross-program invocations (CPIs) to an allowlisted set of programs, signed with the funds PDA seeds (`Action::Invoke`)

(`src/intent.rs:10-14`, `src/lib.rs:313-354`).

There is no Ed25519 (classical) authorization path in the instruction logic: no instruction checks a classical signer for authority over vault assets (`src/lib.rs:2-3`, and see §4). Transaction-level signatures are only used for fee payment, rent payment for buffers, buffer ownership (uploader), and for third-party accounts referenced by an intent.

The program has 7 instructions (`src/lib.rs:91-100`):

| Opcode | Name | Purpose |
|---|---|---|
| 0 | `initialize` | Create a vault state PDA for `(initial_pk, network_domain)` |
| 1 | `initialize_stage` | Claim and initialize an externally created staging buffer |
| 2 | `upload` | Append signature/intent bytes to the buffer sequentially |
| 3 | `seal` | Decode + validate intent, start SLH-DSA verification |
| 4 | `verify` | Advance the SLH-DSA verifier by 1–4 steps |
| 5 | `execute` | Execute a fully verified intent, consume nonce |
| 6 | `close_stage` | Close a buffer and return its lamports to the uploader |

There is **no dedicated "escape hatch" instruction, flag or code path** in the source (a search for "escape", "hatch", "emergency", "recover" in `src/` only finds comments at `src/lib.rs:377` and `src/lib.rs:421`). The mechanism for moving funds out with the PQ key alone is the ordinary signed-intent flow, most directly `Action::Transfer` (lamports from the funds PDA, `src/lib.rs:314-319`) or `Action::Invoke` with SPL Token transfers.

---

## 2. Trust model and roles

| Role | Capabilities in code | Required signatures |
|---|---|---|
| **Vault key holder** (holder of the SLH-DSA secret key whose public key is at state `[40..72]`) | Sole authority over the funds PDA: every `execute` requires an intent whose SLH-DSA signature verified against the current key (`src/lib.rs:232`, `src/lib.rs:295-300`). Can rotate the key (`src/lib.rs:332-334`). | None on-chain (signature is data in the buffer). |
| **Initializer / payer** (`initialize`) | Pays rent to create a vault state for any `(pk, network)` pair. Permissionless; no check that the payer controls `pk` (`src/lib.rs:103-151`). | Payer signs the transaction (`src/lib.rs:111`). |
| **Uploader** (`initialize_stage`, `upload`, `close_stage`) | Creates a buffer, writes signature + intent bytes, may close the buffer at any status and receive its lamports (`src/lib.rs:395-419`). Cannot authorize anything without a valid SLH-DSA signature. | Uploader signs (`src/lib.rs:166`, `196`, `406`); buffer keypair also signs at `initialize_stage` (`src/lib.rs:166`). |
| **Anyone** (`seal`, `verify`, `execute`) | `seal`, `verify` and `execute` take **no signer** in program logic (`src/lib.rs:211`, `246`, `278`). Any party (relayer) can advance a buffer and trigger execution once verified. The relayer controls only timing (before expiry), transaction-level account privileges and the fee; CPI content is fixed by the signed intent. | Only the transaction fee payer (runtime). |
| **Fee payer / relayer** | Same as "anyone". Must supply all accounts referenced by the intent with sufficient writable/signer privileges or execution fails (`src/lib.rs:376-391`). Must provide transaction signatures for any non-funds account that the intent marks `is_signer` (`src/lib.rs:388`). | Fee payer. |
| **CPI target programs** | System, SPL Token, Token-2022, Associated Token Account, Meteora DBC, Meteora DAMM v2 (`src/lib.rs:72-82`). Receive the funds PDA as signer when the intent marks it so. Nested CPIs performed by these programs are **not** inspected by this program (`src/lib.rs:421-422`). | — |
| **Program upgrade authority** | Off-code trust assumption: can replace the program. See §11. | — |

Trust assumptions explicit in code comments:

- "Nested external-program behavior remains an explicit dependency and must be reviewed for each supported Meteora operation." (`src/lib.rs:421-422`)
- Runtime transaction atomicity is relied upon to roll back nonce/status changes if a CPI fails (`src/lib.rs:311-312`).

---

## 3. Accounts, PDAs and constants

### 3.1 Constants

| Constant | Value | Location |
|---|---|---|
| `STATE_BYTES` | 114 | `src/lib.rs:21` |
| `STAGE_HEADER` | 736 | `src/lib.rs:22` |
| `STATE_MAGIC` | `b"QRAFTS01"` | `src/lib.rs:23` |
| `STAGE_MAGIC` | `b"QRAFTB01"` | `src/lib.rs:24` |
| `intent::MAGIC` | `b"QRAFTV01"` | `src/intent.rs:6` |
| `intent::MAX_INTENT` | 8192 | `src/intent.rs:7` |
| `intent::HEADER` | 121 (minimum intent length) | `src/intent.rs:8` |
| `slh::SIGNATURE_BYTES` | 17 088 | `src/slh.rs:156` |
| `slh::CONTEXT` | `b"QRAFT_VAULT_V1"` (14 bytes) | `src/slh.rs:157` |
| `slh::WORK_BYTES` | 608 | `src/slh.rs:158` |
| `slh::N` | 16 | `src/slh.rs:159` |

### 3.2 PDAs

| Account | Seeds | Bump | Owner | Size |
|---|---|---|---|---|
| **Vault state** | `["qraft", initial_pk[32], network_domain[32]]` | canonical (`find_program_address`, `src/lib.rs:119`), stored at state `[112]` (`src/lib.rs:148`) | this program (after `assign`, `src/lib.rs:136-140`) | 114 bytes |
| **Funds authority** | `["funds", vault_state_pubkey]` | canonical (`src/lib.rs:141`), stored at state `[113]` (`src/lib.rs:149`) | must remain the System Program with empty data (`src/lib.rs:308`) | 0 bytes |

- The vault state address is re-derived on every use with `create_program_address` from stored `[8..40]`, `[72..104]` and bump `[112]` (`src/lib.rs:43-47`). Since `[8..40]` holds the *initial* key and is never modified after `initialize`, the vault address is stable across key rotations.
- The funds PDA is re-derived in `execute` from the stored bump (`src/lib.rs:305-310`).
- Staging buffers are **not** PDAs: they are arbitrary keypair accounts, created by the uploader (e.g. via System `CreateAccount` with owner = this program), which must sign `initialize_stage` (`src/lib.rs:152-153`, `166`).

### 3.3 Vault state layout (114 bytes)

| Offset | Size | Field | Written by |
|---|---|---|---|
| 0 | 8 | magic `QRAFTS01` | `initialize` (`src/lib.rs:144`) |
| 8 | 32 | `initial_pk` (PDA seed; immutable) | `initialize` (`src/lib.rs:145`) |
| 40 | 32 | `current_pk` (SLH-DSA public key: `PK.seed[16] ‖ PK.root[16]`) | `initialize` (`src/lib.rs:146`); `execute` Rotate (`src/lib.rs:333`) |
| 72 | 32 | `network_domain` (PDA seed; immutable) | `initialize` (`src/lib.rs:147`) |
| 104 | 8 | `nonce` u64 LE, starts at 0 | zero-fill (`src/lib.rs:143`); `execute` (`src/lib.rs:330`) |
| 112 | 1 | vault bump | `initialize` (`src/lib.rs:148`) |
| 113 | 1 | funds bump | `initialize` (`src/lib.rs:149`) |

Validation helper `state()` (`src/lib.rs:37-49`): owner == program, `len == 114`, magic matches, address == PDA(stored seeds, stored bump). It does **not** check writability (callers do where needed).

### 3.4 Staging buffer layout (`736 + 17088 + n` bytes, `121 ≤ n ≤ 8192`)

Total size range: 17 945 – 26 016 bytes.

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 8 | magic `QRAFTB01` | `src/lib.rs:179` |
| 8 | 32 | uploader pubkey | `src/lib.rs:180` |
| 40 | 32 | vault state pubkey | `src/lib.rs:181` |
| 72 | 1 | status: 0 = uploading, 1 = sealed, 2 = verified, 3 = consumed | `src/lib.rs:243`, `274`, `331` |
| 73 | 4 | `written` u32 LE (bytes uploaded into the payload area) | `src/lib.rs:208` |
| 77 | 4 | `n` u32 LE (intent length) | `src/lib.rs:182` |
| 81 | 32 | public key snapshot taken at `seal` | `src/lib.rs:241` |
| 113 | 608 | SLH-DSA verifier work state (see §5.4); byte 113 = verifier phase 0..55 | `src/lib.rs:242`, `272` |
| 721 | 15 | unused, remains zero | — |
| 736 | 17 088 | SLH-DSA signature | uploaded |
| 17 824 | n | intent message | uploaded |

Validation helper `stage()` (`src/lib.rs:50-61`): owner == program; `len ≥ 736 + 17088 + 121`; magic matches; `n ≤ 8192`; `len == 736 + 17088 + n`. It does **not** check status, uploader or vault binding (callers do).

Status state machine:

```
initialize_stage ──► 0 (uploading) ──seal──► 1 (sealed) ──verify×k──► 2 (verified) ──execute──► 3 (consumed)
         any status ──close_stage (uploader)──► lamports 0, data zeroed
```

There is no transition out of status 3 other than `close_stage`. A buffer whose final verification step fails stays at status 1, phase 54 (`src/lib.rs:262-267`, `src/slh.rs:299-301`) and can only be closed.

---

## 4. Instructions

Instruction data = `opcode u8 ‖ payload` (`src/lib.rs:88-90`). Unknown opcodes and empty input return `InvalidInstructionData` (`src/lib.rs:90`, `99`). Missing accounts return `NotEnoughAccountKeys` via `next_account_info`. Extra accounts are ignored except in `execute`, where all accounts are searched (§6).

### 4.0 `initialize` (opcode 0) — `src/lib.rs:102-151`

**Accounts**

| # | Account | Signer | Writable | Constraint |
|---|---|---|---|---|
| 0 | payer | yes (`:111`) | yes (`:114`) | — |
| 1 | vault state | no | yes (`:115`) | key == `find_program_address(["qraft", pk, network])`; owner == System; data empty (`:119-122`) |
| 2 | System Program | no | no | key == System Program ID (`:116-118`) |

**Data** (64 bytes exactly, `:104`): `initial_pk[32] ‖ network_domain[32]`.

**Checks / errors**

| Check | Error | Line |
|---|---|---|
| data length ≠ 64 | `InvalidInstructionData` | `:104-106` |
| payer not signer | `MissingRequiredSignature` | `:111-113` |
| payer or vault not writable | `InvalidAccountData` | `:114-115`, `:25-30` |
| account 2 ≠ System Program | `IncorrectProgramId` | `:116-118` |
| PDA mismatch / vault not System-owned / vault has data | `InvalidSeeds` | `:120-122` |

**Effects**

1. If vault lamports < rent-exempt minimum for 114 bytes, transfer the shortfall from payer (`:124-130`). Pre-existing lamports at the vault address are kept.
2. `allocate(vault, 114)` and `assign(vault, program)`, signed with vault PDA seeds (`:131-140`).
3. Zero-fill, write magic, `initial_pk` to both `[8..40]` and `[40..72]`, network to `[72..104]`, nonce 0, both bumps (`:142-149`).

No validation is performed on `initial_pk` or `network_domain` contents (any 32 bytes accepted). Initialization is permissionless and deterministic: any party can initialize the vault for any `(pk, network)`; the resulting state is identical regardless of who pays.

### 4.1 `initialize_stage` (opcode 1) — `src/lib.rs:152-184`

**Accounts**

| # | Account | Signer | Writable | Constraint |
|---|---|---|---|---|
| 0 | uploader | yes (`:166`) | not checked | — |
| 1 | buffer | yes (`:166`) | yes (`:170`) | owner == program (`:169`); len == 736+17088+n; all bytes zero; rent-exempt (`:173-178`) |
| 2 | vault state | no | not checked | `state()` (`:171`) |

**Data** (4 bytes exactly, `:155`): `n` u32 LE, `121 ≤ n ≤ 8192` (`:158-161`).

**Errors**: wrong data length or `n` out of range → `InvalidInstructionData` (`:155-161`); uploader or buffer not signer → `MissingRequiredSignature` (`:166-168`); buffer not program-owned → `IncorrectProgramId` (`:169`); buffer not writable, wrong size, non-zero byte, or not rent-exempt → `InvalidAccountData` (`:170`, `:173-178`); vault invalid → errors from `state()`.

**Effects**: writes magic, uploader key, vault key, `n` (`:179-182`). Status, `written` and phase remain 0.

The all-zero requirement (`:174`) prevents re-initializing a buffer that has already been staged. The buffer-signer requirement prevents a third party from claiming a buffer created by someone else.

### 4.2 `upload` (opcode 2) — `src/lib.rs:185-210`

**Accounts**

| # | Account | Signer | Writable | Constraint |
|---|---|---|---|---|
| 0 | uploader | yes | not checked | key == buffer `[8..40]` (`:196`) |
| 1 | buffer | no | yes (`:194`) | `stage()` (`:193`) |

**Data**: `offset u32 LE ‖ bytes`, total payload length 5..=904, i.e. 1..=900 content bytes (`:187-189`).

**Checks**

| Check | Error | Line |
|---|---|---|
| payload length < 5 or > 904 | `InvalidInstructionData` | `:187-189` |
| uploader not signer or ≠ stored uploader | `MissingRequiredSignature` | `:196-198` |
| `offset + len` overflow | `InvalidInstructionData` | `:201-203` |
| status ≠ 0 | `InvalidInstructionData` | `:204` |
| `offset ≠ written` (strictly sequential) | `InvalidInstructionData` | `:204` |
| `end > 17088 + n` | `InvalidInstructionData` | `:204` |

**Effects**: copies bytes into `[736 + offset .. 736 + end]`, sets `written = end` (`:207-208`). The payload area is signature followed by intent; uploads write into it as one contiguous region. With 900-byte chunks, at least 20 uploads are needed for the minimum buffer.

### 4.3 `seal` (opcode 3) — `src/lib.rs:211-245`

**Accounts**

| # | Account | Signer | Writable | Constraint |
|---|---|---|---|---|
| 0 | buffer | no | yes (`:221`) | `stage()` (`:219`); status 0; `[40..72]` == vault key; `written == 17088 + n` (`:223-228`) |
| 1 | vault state | no | not checked | `state()` (`:220`) |

**Data**: empty (`:213-215`).

**Checks / errors**: non-empty data → `InvalidInstructionData`; status ≠ 0, vault binding mismatch, or upload incomplete → `InvalidAccountData` (`:223-228`); intent decode failure → `InvalidInstructionData` / `InvalidArgument` (§5.5); intent validation failure → `Custom(10)` (`:231`, `src/intent.rs:139-147`); `slh::start` failure → `InvalidInstructionData` (`:240`, cannot occur given fixed sizes).

**Effects**

1. Decodes the intent from `[17824 ..]` (`:229-230`) and validates it against `(program_id, vault key, state.network, state.nonce, Clock.slot)` (`:231`, `:62-71`).
2. Reads `current_pk` from state `[40..72]` (`:232`) and initializes the verifier work state with `slh::start(pk, signature, message)` (`:233-240`).
3. Writes the public-key snapshot to buffer `[81..113]`, work state to `[113..721]`, status = 1 (`:241-243`).

Permissionless: no signer required (`:211`).

### 4.4 `verify` (opcode 4) — `src/lib.rs:246-277`

**Accounts**: `[0]` buffer — writable (`:253`), `stage()` (`:252`). Only the first account is used (`:251`).

**Data** (2 bytes exactly): `steps u8` in 1..=4, `expected_phase u8` (`:248-250`).

**Checks / errors**

| Check | Error | Line |
|---|---|---|
| data length ≠ 2, steps = 0 or > 4 | `InvalidInstructionData` | `:248-250` |
| no account | `NotEnoughAccountKeys` | `:251` |
| status ≠ 1 | `InvalidAccountData` | `:255` |
| current phase (`[113]`) ≠ `expected_phase` | `InvalidAccountData` | `:255` |
| `slh::step` error (final root mismatch, or phase ≥ 55) | `Custom(11)` | `:262-267` |

**Effects**: runs up to `steps` verifier steps using the snapshot key `[81..113]` and signature `[736..17824]`, writes back the work state; sets status = 2 when the 55th step succeeds (`:258-275`). Minimum 14 `verify` instructions are needed (55 / 4).

The `expected_phase` check makes a `verify` transaction non-replayable: a duplicate transaction landing twice fails at `:255` (tested in `tests/verification.rs:175-178`). `verify` does not read the vault state; the key binding is re-checked in `execute`.

### 4.5 `execute` (opcode 5) — `src/lib.rs:278-356`

**Accounts**

| # | Account | Signer | Writable | Constraint |
|---|---|---|---|---|
| 0 | buffer | no | yes (`:289`) | `stage()`; status == 2; `[40..72]` == vault key; `[81..113]` == state `current_pk`; phase `[113]` == 55 (`:295-301`) |
| 1 | vault state | no | yes (`:290`) | `state()` (`:288`) |
| 2 | funds PDA | no | yes (`:291`) | key == `create_program_address(["funds", vault, bump])`; owner == System; data empty (`:305-310`) |
| 3.. | every account and program referenced by the intent's instructions | as required by intent | as required by intent | see §6 |

**Data**: empty (`:280-282`).

**Checks (in order) / errors**

| Check | Error | Line |
|---|---|---|
| non-empty data | `InvalidInstructionData` | `:280-282` |
| buffer / vault structural checks | from `stage()` / `state()` | `:287-288` |
| buffer, vault, funds not writable | `InvalidAccountData` | `:289-291` |
| status ≠ 2, vault mismatch, key snapshot ≠ current key, phase ≠ 55 | `Custom(12)` | `:295-301` |
| intent decode | `InvalidInstructionData` / `InvalidArgument` | `:302` |
| intent validation (program, vault, network, nonce, expiry vs. current slot) | `Custom(10)` | `:304` |
| funds PDA mismatch / not System-owned / has data | `InvalidSeeds` (or error from `create_program_address`) | `:307-310` |
| per-CPI validation for **all** instructions before any mutation | see §6 | `:323-325` |
| `nonce + 1` overflow | `ArithmeticOverflow` | `:326-329` |

**Effects (only after all checks pass)**

1. `state.nonce = intent.nonce + 1` (`:330`).
2. `buffer.status = 3` (`:331`).
3. If `Rotate`: `state.current_pk = public_key` (`:332-334`).
4. For each instruction: build `AccountInfo` list from the intent's account metas (looked up by pubkey among all transaction accounts) plus the program account, and `invoke_signed` with the funds PDA seeds (`:335-354`).

Any CPI failure aborts the transaction; the runtime rolls back steps 1–3 (comment `:311-312`).

Action → CPI list (`:313-322`):

| Action | CPIs |
|---|---|
| `Transfer { recipient, lamports }` | one `system_instruction::transfer(funds, recipient, lamports)` |
| `Invoke { instructions }` | the 1–8 intent instructions verbatim |
| `Rotate { public_key }` | none |

Even for `Rotate`, the funds account must be supplied and pass the PDA checks (`:286`, `:305-310`).

### 4.6 `close_stage` (opcode 6) — `src/lib.rs:394-419`

**Accounts**

| # | Account | Signer | Writable | Constraint |
|---|---|---|---|---|
| 0 | uploader | yes (`:406`) | yes (`:403`) | key == buffer `[8..40]`; key ≠ buffer key (`:405-410`) |
| 1 | buffer | no | yes (`:404`) | `stage()` (`:402`) |

**Data**: empty (`:396-398`).

**Errors**: non-empty data → `InvalidInstructionData`; not writable → `InvalidAccountData`; uploader == buffer, not signer, or not stored uploader → `MissingRequiredSignature` (`:405-410`); lamport overflow → `ArithmeticOverflow` (`:411-414`).

**Effects**: moves all buffer lamports to uploader by direct lamport mutation, sets buffer lamports to 0 and zero-fills its data (`:415-417`). The account is not reassigned; with 0 lamports it is removed by the runtime at the end of the transaction (runtime behaviour). Works at any status (0–3), so it also cancels a sealed or verified but unexecuted intent.

---

## 5. SLH-DSA verification

### 5.1 Parameter set

`src/slh.rs:1` declares "Incremental FIPS 205 SLH-DSA-SHA2-128f verifier". Parameters as implemented:

| FIPS 205 parameter | Value | Evidence |
|---|---|---|
| n | 16 | `N = 16` (`src/slh.rs:159`) |
| k (FORS trees) | 33 | phases 0..32 (`src/slh.rs:228`, `253`) |
| a (FORS height) | 6 | 6-bit indices, 6 auth levels (`src/slh.rs:231`, `242`) |
| d (hypertree layers) | 22 | phases 33..54, `layer == 21` final (`src/slh.rs:258`, `299`) |
| h′ (XMSS height) | 3 | 3 auth levels, `tree & 7`, `tree >> 3` (`src/slh.rs:286`, `297-298`) |
| h | 66 | 22 × 3; idx_tree masked to 63 bits (`src/slh.rs:210`) |
| w / lg_w | 16 / 4 | nibble digits, chain length 15 (`src/slh.rs:264`, `275`) |
| len | 35 (32 + 3 checksum) | `src/slh.rs:261-271` |
| m | 34 bytes (25 md + 8 tree + 1 leaf) | `src/slh.rs:206-212` |
| Signature size | 16 + 33·7·16 + 22·(35+3)·16 = 17 088 | `src/slh.rs:156`; offsets `src/slh.rs:236`, `259` |
| Hash family | SHA-256 via `solana_program::hash::hashv` (`sol_sha256` syscall on SBF) | `src/slh.rs:152-154`, `161-163` |

Signature region offsets used by `step`: R = `[0..16]`; FORS tree *i* = `[16 + 112·i .. 16 + 112·(i+1)]` (secret leaf 16 B + 6 auth nodes); XMSS layer *L* = `[3712 + 608·L ..]` (35 WOTS chains × 16 B = 560, then 3 auth nodes × 16 B) (`src/slh.rs:236`, `259`, `274`, `287`).

### 5.2 Delivery: staged, multi-transaction

The signature is **not** passed in instruction data. It is uploaded together with the intent into a staging buffer over ≥ 20 `upload` transactions (§4.2), then `seal` performs `H_msg` (§5.3), then ≥ 14 `verify` transactions perform the 55 steps (1–4 steps per instruction, `src/lib.rs:248`). No native precompile or dedicated SLH-DSA syscall is used; only the SHA-256 syscall. Compute-unit consumption per step is not determinable from the source.

### 5.3 Message hashing (`slh::start`, `src/slh.rs:192-214`)

Pure SLH-DSA with context (FIPS 205 §10.2 external interface):

```
M'     = 0x00 ‖ len(ctx)=0x0E ‖ "QRAFT_VAULT_V1" ‖ intent_bytes             (src/slh.rs:202-203)
digest = SHA-256(R ‖ PK.seed ‖ PK.root ‖ M')                                 (src/slh.rs:203)
out    = SHA-256(R ‖ PK.seed ‖ digest ‖ 0x00000000)
       ‖ SHA-256(R ‖ PK.seed ‖ digest ‖ 0x00000001)[0..2]   (MGF1, 34 bytes)  (src/slh.rs:204-208)
md        = out[0..25]                                                       (src/slh.rs:209)
idx_tree  = BE64(out[25..33]) & 0x7FFF_FFFF_FFFF_FFFF                        (src/slh.rs:210)
idx_leaf  = out[33] & 7                                                      (src/slh.rs:212)
```

The intent bytes signed are exactly the `n` bytes at buffer `[17824..]`, i.e. the full encoded intent of §5.5. The tests cross-check this against the RustCrypto `slh-dsa` crate's `try_verify_with_context` / `try_sign_with_context` with `slh::CONTEXT` (`tests/verification.rs:25-34`, `tests/execute.rs:113-119`).

### 5.4 Incremental verification (`slh::step`, `src/slh.rs:216-305`)

Tweakable hash: `T(PK.seed, ADRSc, M) = SHA-256(PK.seed ‖ 0^48 ‖ ADRSc ‖ M)[0..16]` (`src/slh.rs:164-168`). `ADRSc` is the 22-byte compressed address `layer[1] ‖ tree[8 BE] ‖ type[1] ‖ keypair[4 BE] ‖ word2[4 BE] ‖ word3[4 BE]` (`src/slh.rs:169-178`). Address types used: 0 WOTS_HASH, 1 WOTS_PK, 2 TREE, 3 FORS_TREE, 4 FORS_ROOTS.

Work-state layout (608 bytes, `src/slh.rs:189-190`; stored at buffer `[113..721]`):

| Work offset | Buffer offset | Size | Field |
|---|---|---|---|
| 0 | 113 | 1 | phase 0..55 |
| 1 | 114 | 25 | md |
| 26 | 139 | 8 | current idx_tree (LE) |
| 34 | 147 | 4 | current idx_leaf (LE) |
| 38 | 151 | 16 | current root (FORS public key, then XMSS roots) |
| 54 | 167 | 528 | 33 FORS roots × 16 |
| 582 | 695 | 26 | reserved, zero |

Per phase:

- **Phases 0..32** (FORS tree *i* = phase): extract 6-bit index from md MSB-first (`:230-234`); leaf = `T(FORS_TREE, height 0, index i·64+idx)` on the revealed secret (`:235-241`); climb 6 levels with siblings (`:242-251`); store root (`:252`). At phase 32, compress all 33 roots with `T(FORS_ROOTS)` into current root (`:253-256`). No check fails in this range.
- **Phases 33..54** (XMSS layer L = phase − 33): base-16 digits of current root + checksum (`:261-271`); complete each WOTS chain from `digit` to 15 (`:273-283`); WOTS public key via `T(WOTS_PK)` (`:284`); climb 3 levels with `T(TREE)` (`:285-295`); store root; update `idx_leaf = tree & 7`, `idx_tree = tree >> 3` (`:296-298`). At L = 21, compare root with `PK.root = pk[16..32]`; mismatch → error (`:299-301`).
- Phase incremented after each successful step (`:303`); returns `true` exactly when phase reaches 55 (`:304`). Calling with phase ≥ 55 is an error (`:222-224`).

The only acceptance decision is the final comparison at `:299`. The program treats status 2 (set only when `step` returns `true`, `src/lib.rs:268-275`) as "signature valid".

Integrity of the work state relies on the buffer being program-owned and only mutated by `seal`/`verify` (comment `src/slh.rs:191`; `stage()` owner check `src/lib.rs:51`). `upload` cannot run after seal (status check `src/lib.rs:204`), so the signature and message bytes are frozen from `seal` onward.

### 5.5 Intent encoding (`src/intent.rs:52-130`)

All integers little-endian. Decoding requires `121 ≤ len ≤ 8192` (`:53-55`) and that **all bytes are consumed** (no trailing data, `:119-121`).

**Header (121 bytes including action tag)**

| Offset | Size | Field | Line |
|---|---|---|---|
| 0 | 8 | magic `QRAFTV01` | `:57-59` |
| 8 | 32 | `program` (vault program ID) | `:60` |
| 40 | 32 | `vault` (vault state pubkey) | `:61` |
| 72 | 32 | `network` domain | `:62` |
| 104 | 8 | `nonce` u64 | `:63` |
| 112 | 8 | `expiry` u64 (slot) | `:64` |
| 120 | 1 | action tag | `:65` |

**Action 0 — Transfer** (total 161 bytes): `recipient[32] ‖ lamports u64`; `lamports == 0` → `InvalidArgument` (`:66-76`).

**Action 1 — Rotate** (total 153 bytes): `public_key[32]`; any value accepted (`:77-79`).

**Action 2 — Invoke**: `count u8` (1..=8, `:81-84`), then per instruction:

| Field | Size | Constraint | Line |
|---|---|---|---|
| `program_id` | 32 | — (allowlist checked at execute) | `:87` |
| `account_count` | 1 | ≤ 48 | `:88-91` |
| per account: `pubkey` | 32 | — | `:94` |
| per account: `flags` | 1 | ≤ 3; bit0 = writable, bit1 = signer | `:95-103` |
| `data_len` | 2 (u16) | ≤ 2048 | `:105-108` |
| `data` | `data_len` | — | `:112` |

Any other tag → `InvalidInstructionData` (`:117`). All reads are bounds-checked with `checked_add` / `get` (`:29-40`).

### 5.6 Intent validation and binding (`Intent::validate`, `src/intent.rs:131-149`)

Called from `seal` (`src/lib.rs:231`) and again from `execute` (`src/lib.rs:304`) with values taken from the chain (`src/lib.rs:62-71`). Any failure → `Custom(10)`.

| Binding | Condition | Source of expected value |
|---|---|---|
| Program | `intent.program == program_id` | runtime program ID |
| Vault | `intent.vault == vault.key` | vault state account key |
| Network | `intent.network == state[72..104]` | vault state |
| Nonce | `intent.nonce == state[104..112]` | vault state |
| Expiry | `intent.expiry ≥ Clock.slot` and `intent.expiry != 0` | `Clock::get()` sysvar |

Notes derived from code:

- Expiry is **inclusive** (valid while `slot ≤ expiry`) and checked at both `seal` and `execute`, not during `verify`. There is no upper bound on `expiry` (e.g. `u64::MAX` is accepted).
- The `network` field is an arbitrary 32-byte value chosen at `initialize`; the program does not compare it with any cluster identifier (e.g. genesis hash). Its meaning as a cluster binding is an off-chain convention not determinable from this code.
- Domain separation: SLH-DSA context string `QRAFT_VAULT_V1` (`src/slh.rs:157`, `202-203`) plus intent magic `QRAFTV01` (`src/intent.rs:6`).

### 5.7 Replay protection

| Replay vector | Mechanism | Line |
|---|---|---|
| Re-execute same buffer | status must be 2; set to 3 on execute | `src/lib.rs:295`, `331` |
| Same signed intent in a new buffer | nonce must equal current; incremented on execute; checked at seal and execute | `src/intent.rs:142`, `src/lib.rs:231`, `304`, `330` |
| Two buffers with same nonce both verified | first execute increments nonce; second fails `Custom(10)` | `src/lib.rs:304`, `330` |
| Intent for another vault / program / network | bound fields | `src/intent.rs:139-141` |
| Signature by a rotated-out key | execute requires snapshot key == current key; old-key intents also fail nonce | `src/lib.rs:297` |
| Duplicate `verify` transaction | `expected_phase` must equal current phase | `src/lib.rs:255` |
| Late execution | expiry re-checked at execute | `src/lib.rs:304` |

---

## 6. CPI execution

### 6.1 Program allowlist (`allowed`, `src/lib.rs:72-82`)

| Program | ID |
|---|---|
| System Program | `11111111111111111111111111111111` (`system_program::ID`) |
| SPL Token | `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA` |
| Token-2022 | `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb` |
| Associated Token Account | `ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL` |
| Meteora Dynamic Bonding Curve | `dbcij3LWUppWqq96dh6gJWwBifmcGfLSB5D4DuSMaqN` |
| Meteora DAMM v2 | `cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG` |

This matches the stated allowlist. Enforced in `validate_cpi` (`src/lib.rs:365-367`), which also rejects the vault program itself; the passed program account must be present and `executable` (`src/lib.rs:369-375`).

### 6.2 Instruction policy (`validate_instruction_policy`, `src/lib.rs:423-459`)

Applied to each top-level CPI (including the synthesized Transfer). Failures → `Custom(13)` (or `InvalidInstructionData` for too-short data).

**System Program** (`:424-442`): instruction discriminant = first 4 bytes u32 LE (data < 4 bytes → `InvalidInstructionData`).

| Discriminant | System instruction | Allowed if |
|---|---|---|
| 0 | CreateAccount | data length 52, exactly 2 accounts, `accounts[1]` (new account) ≠ funds |
| 2 | Transfer | data length 12, exactly 2 accounts |
| any other (Assign, Allocate, CreateAccountWithSeed, TransferWithSeed, nonce ops, …) | — | rejected |

**SPL Token and Token-2022** (`:443-457`): first data byte must be in the allowed set; empty data → `InvalidInstructionData`.

| Allowed opcode | Instruction | | Rejected opcode | Instruction |
|---|---|---|---|---|
| 0 | InitializeMint | | 2 | InitializeMultisig |
| 1 | InitializeAccount | | 4 | Approve |
| 3 | Transfer | | 6 | SetAuthority |
| 5 | Revoke | | 13 | ApproveChecked |
| 7 | MintTo | | 19 | InitializeMultisig2 |
| 8 | Burn | | 21 | GetAccountDataSize |
| 9 | CloseAccount | | 22 | InitializeImmutableOwner |
| 10 | FreezeAccount | | 23 | AmountToUiAmount |
| 11 | ThawAccount | | 24 | UiAmountToAmount |
| 12 | TransferChecked | | ≥ 25 | all Token-2022 extension instructions |
| 14 | MintToChecked | | | |
| 15 | BurnChecked | | | |
| 16 | InitializeAccount2 | | | |
| 17 | SyncNative | | | |
| 18 | InitializeAccount3 | | | |
| 20 | InitializeMint2 | | | |

(Instruction names are the standard SPL Token discriminants; the code itself only lists the numbers, with the comment at `:452-453`.)

**Associated Token Account, Meteora DBC, Meteora DAMM v2**: no instruction-level policy; any instruction data is accepted (`src/lib.rs:421-422`).

### 6.3 Account constraints (`validate_cpi`, `src/lib.rs:376-391`)

For every account meta in every intent instruction:

| Check | Error | Line |
|---|---|---|
| pubkey == vault state or == buffer | `InvalidAccountData` | `:378-380` |
| pubkey not present among the `execute` transaction accounts | `NotEnoughAccountKeys` | `:381-384` |
| meta writable but transaction account not writable | `InvalidAccountData` | `:385-387` |
| meta signer, pubkey ≠ funds, and transaction account not signer | `MissingRequiredSignature` | `:388-390` |

All instructions are validated before any state mutation or CPI (`src/lib.rs:323-325`); tested by asserting the nonce is unchanged on every rejected case (`tests/execute.rs:373-378`).

### 6.4 How accounts and signer seeds are passed (`src/lib.rs:335-354`)

- The `Instruction` (program ID, account metas with flags, data) is taken **verbatim from the signed intent**; the program does not alter metas.
- The `AccountInfo` slice is built by looking up each meta's pubkey (first match) among all accounts passed to `execute`, then appending the program account.
- `invoke_signed` is called with exactly one seed set: `["funds", vault, funds_bump]` (`src/lib.rs:306`, `353`). No other PDA (in particular not the vault state PDA) is ever used as a CPI signer in `execute`.

### 6.5 What prevents an intent from touching uncommitted accounts

- CPI account metas come only from the signed intent; the relayer can only supply `AccountInfo`s whose keys match those metas. Extra accounts passed by the relayer are not forwarded to a CPI unless named in the intent (`src/lib.rs:337-352`).
- Privileges given to the callee are those in the intent's metas; the Solana runtime enforces that CPI privileges do not exceed the caller's (runtime behaviour). `validate_cpi` checks this up front (`src/lib.rs:385-390`).
- The vault state and the buffer can never appear in a CPI (`src/lib.rs:378-380`).
- The only PDA signature the program contributes is the funds PDA's.
- **Not covered**: accounts that allowlisted programs access in *nested* CPIs are whatever those programs pass on; the funds PDA signer privilege propagates to nested CPIs (runtime behaviour), and the policy of §6.2 is not applied to them.

### 6.6 Lamport and token flows

| Flow | Path |
|---|---|
| Into vault | Anyone can send lamports/tokens to the funds PDA (or to token accounts whose authority is the funds PDA). No program instruction is involved. |
| Out of vault (lamports) | `Transfer` action or `Invoke` with System Transfer / CreateAccount paid by funds; signed by funds PDA seeds. |
| Out of vault (tokens) | `Invoke` with Token Transfer/TransferChecked/CloseAccount/Burn etc. with funds as authority. |
| Meteora operations | `Invoke` with DBC/DAMM v2 instructions; funds may act as payer/owner/signer. Downstream flows determined by Meteora programs. |
| Vault state rent | Paid by `initialize` payer; there is **no instruction that debits the vault state account**. Lamports sent to the vault state address (instead of the funds PDA) cannot be withdrawn by this program. |
| Token accounts owned by the vault state PDA | Cannot be signed for (no `invoke_signed` with `"qraft"` seeds in `execute`); not recoverable through this program. |
| Buffer rent | Returned to uploader by `close_stage` only (`src/lib.rs:411-416`). |

Rent-exemption of the funds account after a transfer is enforced by the runtime, not by this program.

---

## 7. Error codes

The program uses only `ProgramError` built-ins and four custom codes.

| Code | Meaning | Raised at |
|---|---|---|
| `Custom(10)` | Intent validation failed (program, vault, network, nonce, expiry ≥ slot, expiry ≠ 0) | `src/intent.rs:146`, via `src/lib.rs:231`, `304` |
| `Custom(11)` | SLH-DSA step failed (final root mismatch or verifier already complete) | `src/lib.rs:267` (from `src/slh.rs:219`, `223`, `300`) |
| `Custom(12)` | `execute` buffer not verified / not bound to vault / key snapshot ≠ current key / phase ≠ 55 | `src/lib.rs:295-301` |
| `Custom(13)` | CPI instruction policy violation (System / Token opcode) | `src/lib.rs:432`, `437`, `440`, `455` |
| `InvalidInstructionData` | bad opcode, data length, decode error, upload sequencing/status/bounds, short System/Token data | `src/lib.rs:90`, `99`, `104`, `155-161`, `187`, `203-205`, `213`, `240`, `248`, `280`, `396`, `425`, `451`; `src/intent.rs:33`, `37`, `54`, `58`, `83`, `90`, `97`, `107`, `117`, `120` |
| `InvalidArgument` | Transfer intent with `lamports == 0` | `src/intent.rs:69-71` |
| `InvalidAccountData` | account not writable; bad state/stage layout; non-zero / wrong-size / non-rent-exempt buffer; seal preconditions; verify status/phase; CPI meta is vault/buffer; CPI writable escalation | `src/lib.rs:27`, `41`, `54`, `58`, `177`, `227`, `256`, `379`, `386` |
| `IncorrectProgramId` | wrong owner; wrong System Program account; CPI target not allowlisted, is self, or not executable | `src/lib.rs:33`, `117`, `366`, `374` |
| `InvalidSeeds` | vault PDA mismatch (state check or initialize preconditions); funds PDA mismatch / not System-owned / has data | `src/lib.rs:46`, `121`, `309` |
| `MissingRequiredSignature` | missing payer / uploader / buffer signer; wrong uploader; CPI signer not provided | `src/lib.rs:112`, `167`, `197`, `389`, `409` |
| `NotEnoughAccountKeys` | missing instruction accounts; CPI meta or program not among transaction accounts | `next_account_info`; `src/lib.rs:251`, `342`, `350`, `372` |
| `ArithmeticOverflow` | `nonce + 1` overflow; lamport sum overflow in `close_stage` | `src/lib.rs:329`, `414` |

---

## 8. Intended security invariants (properties to try to break)

1. **PQ-only authority.** No sequence of instructions moves lamports or tokens controlled by the funds PDA, or changes `current_pk`, without an SLH-DSA-SHA2-128f signature over the exact intent bytes, valid under the vault's `current_pk` at `seal` time and still equal to `current_pk` at `execute` time.
2. **Verifier soundness.** Buffer status reaches 2 only if the full FIPS 205 verification (context `QRAFT_VAULT_V1`) of `(pk_snapshot, intent, signature)` succeeds; the incremental verifier is equivalent to a one-shot FIPS 205 verifier for every input, including adversarial signatures.
3. **Work-state integrity.** Between `seal` and `execute`, the signature bytes, intent bytes, key snapshot and work state of a buffer cannot be modified except by the deterministic `verify` steps.
4. **Single execution.** Each nonce value is consumed at most once per vault; each buffer executes at most once.
5. **Binding.** An intent executes only on the vault, program and network domain it names, only at the current nonce, and only while `slot ≤ expiry`.
6. **Intent fidelity.** `execute` performs exactly the CPIs encoded in the intent (same programs, account metas, data, order), and nothing else is signed by the funds PDA.
7. **Allowlist.** No CPI is made to a program outside §6.1; no top-level System instruction other than Transfer/CreateAccount and no Token instruction outside the allowed opcode set is executed with the funds PDA's signature.
8. **Funds account persistence.** The funds PDA cannot be assigned, allocated, or created-into by a top-level CPI, so it remains System-owned with empty data (otherwise all future `execute` calls fail at `src/lib.rs:308`).
9. **Isolation of program accounts.** The vault state and the buffer of the current execution are never passed to a CPI.
10. **No privilege escalation by relayer.** A relayer/fee payer cannot alter which accounts, privileges or data a CPI uses, and cannot make the funds PDA sign anything not in the intent.
11. **Atomicity.** If any CPI fails, nonce, buffer status and key rotation are rolled back (runtime atomicity, `src/lib.rs:311-312`).
12. **Buffer ownership.** Only the recorded uploader can write to or close a buffer; nobody can hijack an uninitialized buffer (buffer signature required).
13. **Panic freedom.** No input (instruction data, intent bytes, account data of program-owned accounts) causes a panic or out-of-bounds access in `decode`, `stage`, `state`, `start` or `step`.
14. **Vault address stability.** Key rotation does not change the vault or funds addresses; a vault cannot be initialized twice.

---

## 9. Known limitations, design decisions, and points for review

Neutral observations from the code; none is asserted to be a vulnerability.

1. **Nested CPIs are not policed.** The System/Token policy applies only to top-level CPIs (`src/lib.rs:368`). ATA, Meteora DBC and DAMM v2 have no instruction-level policy (`src/lib.rs:421-422`). The funds PDA signer privilege propagates into whatever those programs invoke. In particular, review whether any DBC / DAMM v2 instruction, signed by the funds PDA, can (a) assign/allocate the funds PDA (bricking the vault, invariant 8), or (b) grant persistent authority (e.g. creator/partner/fee-claimer or position-related authorities) to a classical key, which the Token policy otherwise tries to prevent.
2. **Token-2022 hooks/extensions.** Allowed opcodes (e.g. `TransferChecked`, `CloseAccount`) on Token-2022 mints with extensions such as transfer hooks invoke further programs; how signer privileges reach them is determined by Token-2022 and the runtime.
3. **Funds PDA required for all executions.** `Rotate` requires a valid funds PDA account (`src/lib.rs:286`, `305-310`). If the funds PDA ever became non-System-owned or non-empty, no further intent (including rotation) could execute.
4. **Expiry has no upper bound** (`src/intent.rs:143-144`); `expiry = u64::MAX` effectively never expires until nonce consumption.
5. **Network domain is unchecked against the cluster.** Cross-cluster replay protection relies on the 32-byte domain (and program ID / vault address) differing between clusters; the program does not verify what the domain represents (§5.6).
6. **Rotation accepts any 32 bytes** (`src/intent.rs:77-79`), with no proof of possession of the new key; rotating to an unusable key permanently locks the vault (no recovery path in code).
7. **No recovery / escape instruction.** Loss of the SLH-DSA secret key means permanent loss of vault funds through this program. The only party that could change this is the program upgrade authority.
8. **Permissionless `seal`/`verify`/`execute`.** Anyone holding a verified buffer's address can execute it at any time up to expiry. Timing and transaction-level parameters are chosen by whoever submits it.
9. **Sequential nonce.** `seal` requires `intent.nonce == state.nonce` (`src/lib.rs:231`), so only intents for the current nonce can be staged; a pending verified buffer is invalidated by any other execution.
10. **Assets stuck at non-funds addresses.** Lamports at the vault state address and tokens owned by the vault state PDA cannot be moved by this program (§6.6).
11. **Initialization is permissionless** for arbitrary `(pk, network)` pairs; the vault state may be created by a third party. Lamports already at the address above the rent minimum stay locked in the state account (`src/lib.rs:124-130`).
12. **Account lookup by first match.** `execute` resolves metas by `iter().find` over all accounts (`src/lib.rs:339-341`, `381-384`). Since Solana deduplicates `AccountInfo` privileges per key, this is expected to be benign; please confirm.
13. **System CreateAccount** with funds as payer can create an account owned by any program, including this vault program (new account must be a transaction signer). Assess any interaction with buffer creation.
14. **Compute budget.** One `verify` instruction may run up to 4 XMSS layers (each up to 35·15 + 1 + 3 SHA-256 calls). Whether 4 steps fit in the compute limit in all cases is not determinable from source; failures are liveness-only (the step count is a parameter).
15. **Verifier failure leaves a stuck buffer** at status 1, phase 54; the uploader must `close_stage` (`src/lib.rs:262-267`).
16. **Correctness of the custom SLH-DSA implementation** (`src/slh.rs`) is the core assumption: address encoding (`:169-178`), FORS index extraction (`:229-235`), WOTS checksum (`:263-271`), tree/leaf updates (`:296-298`), and the fact that phases 0..53 never reject. Comparison against FIPS 205 Algorithms 17–20/24 and adversarial signature inputs is requested.
17. **`verify` does not check the vault** (`src/lib.rs:247-277`); key binding is enforced at `execute` (`src/lib.rs:297`). Confirm no path skips this.
18. **Writes before CPI.** Nonce/status/key are written before CPIs (`src/lib.rs:330-334`). Re-entrancy into this program from allowlisted programs is prevented by the Solana runtime (indirect re-entrancy is disallowed) and direct self-CPI by `src/lib.rs:365`; please confirm no allowlisted program can observe or exploit the intermediate state.

---

## 10. Internal testing (not an audit)

The following is a factual description of the repository's own tests. **It is not an audit and provides no independent assurance.** All tests run on the host (`cargo test --locked --release`, `README.md`), not in an SBF VM or validator; `tests/execute.rs` uses syscall stubs for Clock, Rent and `invoke_signed`.

### `tests/verification.rs`

| Test | Covers |
|---|---|
| `noble_rustcrypto_streaming_agree` (`:24-34`) | 3 fixture vectors (`fixtures/{0,1,2}.*.bin`: Transfer, Rotate, Invoke intents) verify with RustCrypto `slh-dsa` (`try_verify_with_context`, context `QRAFT_VAULT_V1`) and with the 55-step on-chain verifier; intents decode. README states the vectors also come from the "noble" implementation; the test file itself only invokes RustCrypto. |
| `rejects_changes_in_every_signature_region` (`:35-45`) | single-bit flips at 13 offsets spanning R, FORS and XMSS regions are rejected |
| `rejects_wrong_key_message_and_length` (`:46-59`) | modified PK.seed / PK.root, modified message byte, truncated signature are rejected |
| `state_cannot_advance_past_completion` (`:60-70`) | step 56 errors |
| `intent_rejects_replay_domain_expiry_and_truncation` (`:71-99`) | `validate` nonce/expiry/program/vault/network mismatches; every truncation and a trailing byte fail `decode` |
| `direct_cpi_policy_rejects_classical_authority_escape` (`:100-140`) | System assign/allocate rejected, transfer allowed; Token/Token-2022 opcodes 2,4,6,13,19,21,26,255 rejected; 3,5,12,17 allowed |
| `verify_instruction_binds_expected_phase_and_owner` (`:141-182`) | `verify` advances phase 0→4; replay with stale expected phase fails; wrong owner program fails |

### `tests/adversarial.rs`

| Test | Covers |
|---|---|
| `bounded_malformed_intents_never_panic` (`:3-14`) | pseudo-random intents of every size 0..=8200 with valid magic: `decode` returns without panicking |
| `unknown_instruction_tags_and_empty_accounts_fail_closed` (`:15-20`) | all 256 opcodes with no accounts return errors |
| `token_authority_policy_is_closed_for_all_other_opcodes` (`:21-29`) | every Token / Token-2022 opcode outside the allowed set is rejected |

### `tests/execute.rs` (end-to-end on host, real SLH-DSA signatures)

The CPI stub checks signer/writable privileges (PDA signatures via the provided seeds) and applies System transfers only (`:44-77`). The vault state is constructed directly in the test (`:131-137`); `initialize` itself is not exercised.

| Test | Covers |
|---|---|
| `signed_transfer_executes_once_and_moves_funds` | full flow stage → upload (900-byte chunks) → seal → 55 steps → execute; balances, nonce = 1, status 3, single System CPI |
| `nonce_replay_is_rejected` | re-execute same buffer → `Custom(12)`; same intent in new buffer → `Custom(10)` |
| `expired_intent_is_rejected_at_seal_and_at_execute` | expiry at seal and execute; expiry 0 rejected |
| `wrong_key_and_unfinished_verification_cannot_execute` | wrong signer key; partial verification → `Custom(12)`; signature over a different message |
| `intent_bound_to_vault_program_and_network` | wrong vault / program / network / nonce → `Custom(10)` |
| `key_rotation_retires_the_old_key` | rotation; initial key kept at `[8..40]`; old key rejected afterwards, new key works |
| `cpi_allowlist_and_policy_hold_inside_execute` | unknown program, self-CPI, System assign of funds, CreateAccount at funds address, unsigned third-party transfer, vault state in CPI, Token Approve — each rejected with nonce unchanged and no CPI issued; allowed System transfer succeeds |
| `execute_requires_the_vault_funds_account` | wrong funds account → `InvalidSeeds` |
| `only_the_uploader_can_close_a_stage` | non-uploader close rejected; uploader receives rent; data zeroed |

### Not covered by the repository's tests (from inspection)

`initialize` happy path and its preconditions; out-of-order / post-seal `upload`; `close_stage` with uploader == buffer; any CPI into Token, Token-2022, ATA, Meteora DBC or DAMM v2 (stubs only apply System transfers); nested CPI behaviour; compute-unit usage; execution in an SBF VM or on a validator.

### CI (`.github/workflows/ci.yml`)

Two jobs on every push / pull request: `test` runs `cargo test --locked --release`; `verifiable-build` builds with `solanafoundation/solana-verifiable-build:4.3.0` (`cargo build-sbf -- --locked`), strips trailing zero bytes from `target/deploy/qraft_vault.so`, and asserts SHA-256 = `ac3cbfb6051be1cc48ebb4d20514c26bdfd3a5813a17383f2bed3e65830a62a0`. The status of CI runs is not visible from the source files.

---

## 11. Deployment

| Item | Value | How established |
|---|---|---|
| Program ID | `HsvApobDn7iQQ9SAHZWLrXSfo1pDLx5sa4W9EZAtHtMR` | README; on-chain |
| Loader | `BPFLoaderUpgradeab1e11111111111111111111111` (upgradeable) | `getAccountInfo` (2026-12-09) |
| ProgramData account | `7bBuwQ4jWi5RRB5LQ6m6TzucBp73bSiLbNRAFnYGDEtP` | `getAccountInfo` jsonParsed of the program |
| Deployment slot (ProgramData `slot` field) | 454933448 | ProgramData header, read 2026-12-09; equals the README's deployment slot for 2026-10-09, consistent with no upgrade since |
| On-chain executable hash | `ac3cbfb6051be1cc48ebb4d20514c26bdfd3a5813a17383f2bed3e65830a62a0` (115 865 bytes after stripping trailing zeros) | computed independently on 2026-12-09 from the ProgramData account data (offset 45, trailing zeros removed, SHA-256); matches README |
| Upgrade authority | `9TWcJmryn7CxHTMnPwJoinLmooXE5E3UxrZU5hTAA2AW` | `getAccountInfo` jsonParsed of ProgramData on `https://api.mainnet-beta.solana.com`, slot ≈ 479 459 508 |
| Upgrade-authority description | README: authority PDA of the QRAFT PQ multisig (governance account `45PWtQLbbLKhAKhL5emdqxpsuGar9DhB4QWAKvXt3nhD`, program `SGJLUQV912tLsttFp4haSvqSEuJjk8qEVXVw1rZpj2x`), 2-of-3 SLH-DSA signatures + 48-hour timelock, since 2026-12-08 | README only. The authority address holds no account (`getAccountInfo` returns `null`), consistent with a signing-only PDA; its derivation from the governance program and the multisig rules were **not** verified here and are outside this program's source. |
| Independent build verification | OtterSec (`verify.osec.io`) against commit `7eca0c21c5e306594811faefe6aca431b89481da` | README |
| Source | `git clone https://qraftchain.com/source/qraft-vault.git` | README |
| Toolchain | `solanafoundation/solana-verifiable-build:4.3.0`, `--locked` (Agave 2.3 platform tools per README) | README, CI |

**Source-to-binary correspondence.** The reviewed snapshot carries no git metadata, so the relationship between HEAD `dd12ea8` and the verified commit `7eca0c2` could not be checked from the files. The README states that the first commit is the exact deployed source, that later changes are regular commits, and that tests do not affect the binary (test files are dev-only; `slh-dsa` and `signature` are `dev-dependencies` in `Cargo.toml`). The CI `verifiable-build` job asserts that this tree builds to `ac3cbfb6…`. A local reproducible build was **not** run for this document; auditors should run `solana-verify build` (README) on the audited commit and compare with the on-chain hash above.

The upgrade authority can replace the program; the guarantees in §8 hold only for the binary with hash `ac3cbfb6…`.
