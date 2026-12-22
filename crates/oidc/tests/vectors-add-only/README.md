# Vectors

Files here are only ever added, never changed.

## `tokens-1.json`

Our own: made by `../make-vectors.py`, signed by python3-cryptography.

## `wycheproof-jws.json`

A subset, reformatted, of a file of Project Wycheproof, under the Apache License 2.0
([LICENSE-wycheproof](LICENSE-wycheproof)). This file only is under that licence.

- Repository: `https://github.com/C2SP/wycheproof`
- Path: `testvectors_v1/json_web_signature_test.json`
- Commit: `cb2308fa39a7451e03405ef4796d62dc9924d82d`, the head of `main` as read on 2026-12-22 just
  before the file was fetched. The fetch itself took the default branch and named no commit.

What was changed: each group keeps its public key only, and each test is one line: its `tcId`, its
comment, the token, its result. The keys, tokens and results are as upstream has them.

What was selected, 195 of 401 tests:

| Upstream group | Tests taken |
|---|---|
| `es256` | all 15 |
| `SpecialCaseEs256` | all 24 |
| `rs256`, key id `kid-rsa-sign` | 150 of 226: the first of each comment |
| `rfc7520` and `rfc7520WithKeyOps`, the RS256 ones | both |
| `rsa_encryption` and `ec_key_for_encryption` | all 4 |

Left out: the other algorithms, the `base64` group (HS256), and the `rs256` group of key id
`RS256_2048`, whose payloads are empty, which this crate refuses by rule.
