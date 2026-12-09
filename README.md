# QRAFT Vault

Source of the QRAFT post-quantum vault program deployed on Solana mainnet.

- Program ID: `HsvApobDn7iQQ9SAHZWLrXSfo1pDLx5sa4W9EZAtHtMR`
- Authorization: SLH-DSA-SHA2-128f (NIST FIPS 205), verified onchain in 55 bounded steps
- Deployed once, on 2026-10-09 (slot 454933448). It has not been upgraded since.
- Program hash: `ac3cbfb6051be1cc48ebb4d20514c26bdfd3a5813a17383f2bed3e65830a62a0` (115865 bytes, trailing zero padding removed, as computed by `solana-verify get-program-hash`)
- Independent build verification: [verify.osec.io](https://verify.osec.io/status/HsvApobDn7iQQ9SAHZWLrXSfo1pDLx5sa4W9EZAtHtMR), commit `7eca0c21c5e306594811faefe6aca431b89481da`

Earlier versions of this README listed `d2122f7b…` as the expected hash. That value was wrong; the deployed program and the verified build have always been `ac3cbfb6…`.

## Upgrade authority

The program is upgradeable. Since 2026-12-08 its upgrade authority is `9TWcJmryn7CxHTMnPwJoinLmooXE5E3UxrZU5hTAA2AW`, the authority PDA of the QRAFT PQ multisig (governance account `45PWtQLbbLKhAKhL5emdqxpsuGar9DhB4QWAKvXt3nhD` on program `SGJLUQV912tLsttFp4haSvqSEuJjk8qEVXVw1rZpj2x`). Any upgrade needs 2 of 3 SLH-DSA signatures, each verified on-chain, then a public 48-hour timelock before it can run. No Ed25519 key can upgrade the vault. The three keys are currently held by the project founder. Check the current authority yourself:

```
solana program show HsvApobDn7iQQ9SAHZWLrXSfo1pDLx5sa4W9EZAtHtMR -um
```

## Reproduce the build

Toolchain: Docker image `solanafoundation/solana-verifiable-build:4.3.0` (Solana / Agave 2.3 platform tools), dependencies pinned by `Cargo.lock`.

```
git clone https://qraftchain.com/source/qraft-vault.git && cd qraft-vault
solana-verify build --library-name qraft_vault -b solanafoundation/solana-verifiable-build:4.3.0
solana-verify get-executable-hash target/deploy/qraft_vault.so
solana-verify get-program-hash -um HsvApobDn7iQQ9SAHZWLrXSfo1pDLx5sa4W9EZAtHtMR
```

Both hashes must be `ac3cbfb6…`. Without `solana-verify`:

```
docker run --rm -v "$PWD":/w -w /w solanafoundation/solana-verifiable-build:4.3.0 cargo build-sbf -- --locked
```

Or run the full check against the network:

```
solana-verify verify-from-repo -um --program-id HsvApobDn7iQQ9SAHZWLrXSfo1pDLx5sa4W9EZAtHtMR \
  https://qraftchain.com/source/qraft-vault.git --library-name qraft_vault \
  -b solanafoundation/solana-verifiable-build:4.3.0
```

## Tests

```
cargo test --locked --release
```

- `tests/verification.rs`: SLH-DSA verifier against independent vectors (noble and RustCrypto), bit flips across every signature region, wrong key, wrong message, truncation, intent domain, expiry and replay checks, CPI policy.
- `tests/adversarial.rs`: random malformed intents never panic, unknown instructions fail closed, token authority opcodes stay blocked.
- `tests/execute.rs`: full instruction flow on the host (stage, upload, seal, 55 verification steps, execute) with real SLH-DSA signatures. Covers a signed transfer, nonce replay, expired intents, wrong key and unfinished verification, binding to vault, program and network, key rotation, the CPI allowlist inside `execute`, the funds account check and stage closing.

Tests are host-only and do not change the deployed binary: the build uses the same `Cargo.lock` and produces the same hash.

## History

The first commit is a snapshot of the exact source deployed on 2026-10-09 and verified by OtterSec. Development before that snapshot happened in a private repository and is not reproduced here. Every change since is a regular commit in this repository.

## Status

Not independently audited. Use at your own risk.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

Copyright 2026 QRAFT.
