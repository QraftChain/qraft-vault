# QRAFT Vault

Source of the QRAFT post-quantum vault program deployed on Solana mainnet.

- Program ID: `HsvApobDn7iQQ9SAHZWLrXSfo1pDLx5sa4W9EZAtHtMR`
- Authorization: SLH-DSA-SHA2-128f (NIST FIPS 205), verified onchain
- Build: `solanafoundation/solana-verifiable-build:4.3.0`, `cargo build-sbf -- --locked`
- Expected program hash: `d2122f7ba9089347b266ee4dff8ccb1cb70a3a1923e98cda119875e4fbe70e93` (115880 bytes)

## Verify it yourself

```
solana-verify get-program-hash -um HsvApobDn7iQQ9SAHZWLrXSfo1pDLx5sa4W9EZAtHtMR
solana-verify verify-from-repo -um --program-id HsvApobDn7iQQ9SAHZWLrXSfo1pDLx5sa4W9EZAtHtMR \
  https://qraftchain.com/source/qraft-vault.git --library-name qraft_vault
```

Not independently audited. Use at your own risk.
