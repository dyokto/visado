# asor vectors

`vectors/` holds the test vector set for [draft-asor-wimse-agent-delegation-chain-04](https://datatracker.ietf.org/doc/draft-asor-wimse-agent-delegation-chain/04/), copied unchanged.

| | |
| --- | --- |
| Source | [`src/attenu_guard/vectors/draft02/`](https://github.com/attenu-io/attenu-guard/tree/cbc2115077da3c384127f7abd5a101c287c45319/src/attenu_guard/vectors/draft02) in [attenu-io/attenu-guard](https://github.com/attenu-io/attenu-guard), tag `v0.23.0` |
| Commit | `cbc2115077da3c384127f7abd5a101c287c45319` |
| SHA-256 | Per file in [SHA256SUMS](SHA256SUMS) |
| Vectors | 39 (6 accept, 33 reject) |
| License | Apache-2.0, Copyright 2026 Attenu. See [NOTICE](../../NOTICE). |

The files say `"draft": "02"`: they are the set the -02 introduced, which the -03 extended to 36 files and the -04 to 39 (its appendix "Reference Implementation and Test Vectors"): three vectors at the `exp` bound of step 5, and a `steps` member in every file naming the steps it exercises. The older -01 set (20 files in `src/attenu_guard/vectors/`) is not vendored: its tokens carry no `cnf` or `client_id` and a null `aud`, so every one of them is malformed under the -03.

Each file gives a chain (`tokens`, root first), the verification time `now`, the test signer, and the verifier's accepted algorithms and audience. A valid chain has `"expect": "accept"`; a rejected one names the outcome of the draft's Table 2 in `expect_reject_reason`. The chains are signed with a test-only HS256 key, published in each file; the draft requires Ed25519 for real deployments.

`crates/chain-asor/tests/vectors.rs` runs the parse rules, steps 1 to 5 and the audience half of step 8 on every vector, and checks the verdict and the outcome name. Result: 39/39, every rejection with the expected outcome.

To update, copy the directory at a new commit, regenerate `SHA256SUMS` with `shasum -a 256 *.json > ../SHA256SUMS` inside `vectors/`, update the commit above, and run `cargo test -p visado-chain-asor`.
