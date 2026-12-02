# algovoi-rfc9421-verifier-go

[![ci](https://github.com/chopmob-cloud/algovoi-rfc9421-verifier-go/actions/workflows/ci.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-verifier-go/actions/workflows/ci.yml) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE) [![algovoi-rfc9421-conformance](https://img.shields.io/badge/algovoi--rfc9421--conformance-8A2BE2)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance)

A Go implementation of the AlgoVoi RFC 9421 (HTTP Message Signatures) plus
RFC 9530 (Content-Digest) verifier, laid out as TWO independent packages that
mirror the Python / TypeScript "pure add-on" architecture:

- `verifier/` (package `verifier`) is the core: Ed25519 verification, the
  public-key trust-boundary gate, signing-base construction, Signature-Input /
  Signature parsing, Content-Digest verification, and freshness / replay checks.
  It depends on nothing outside the Go standard library.
- `ecdsa/` (package `ecdsa`) is a SEPARATE add-on providing the RFC 9421
  `ecdsa-p256-sha256` and `ecdsa-p384-sha384` verifiers. It imports the core for
  the shared `VerifyError` family. The core NEVER imports the add-on.

This is a port of `algovoi-rfc9421-verifier` and `algovoi-rfc9421-ecdsa`. It
reproduces the reference signing-base bytes, the Ed25519 key gate decisions, and
the Ed25519 verification results byte-for-byte, validated against the frozen
cross-language reference vectors.

## Behaviour parity points

- Signing base (`verifier.BuildSigningBase`): per covered component emit
  `"<lowercased-name>": <value>`, newline-joined. `algovoi-v0` mode lowercases
  `@method` and appends no `@signature-params` line; `rfc9421` mode preserves
  `@method` as supplied and appends `"@signature-params": <params-block>`.
  `@authority` / `@scheme` are lowercased; `@path` / `@target-uri` are verbatim;
  `@status` is the integer as a string; unknown `@`-components error; headers are
  looked up case-insensitively.
- Parse (`verifier.ParseSignatureInput` / `ParseSignatureValue`): labelled and
  unlabelled forms; the Signature value must be canonical base64 (re-encoding must
  round-trip exactly), rejecting the pad-bit malleability class.
- Key gate (`verifier.CheckEd25519PublicKey`): rejects non-canonical (y >= p),
  off-curve, and small-order (`[8]P == identity`) Ed25519 public keys, fail-closed
  and before verification.
- ECDSA add-on: raw fixed-width `r||s` signatures (P-256 64 bytes, P-384 96
  bytes), point-on-curve validation, `r, s` in `[1, n-1]`, and optional strict
  low-s enforcement (off by default via `ecdsa.SetStrictLowS`).

## Cross-language conformance battery

This verifier is one implementation in the twelve-way
[algovoi-rfc9421-conformance](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance)
consensus. The `ecdsa/negative_v1_test.go` runner reads that repo's one frozen,
signed corpus (`rfc9421_negative_v3`, 96 cases across seven sections) and must
reproduce the reference verdict byte-for-byte per case: signing-base
construction (both modes), `Signature-Input` / `Signature` parsing, the Ed25519
small-order key gate, Ed25519 verify, ECDSA P-256/P-384 verify, and (v3)
**RSA-PSS-SHA512 / RSA-PKCS1v1.5-SHA256** verify from an SPKI key via the Go
standard library. It exits 0 iff every case matches.

CI (`.github/workflows/ci.yml`) gates every push and pull request on this
battery against the signed v3 corpus, so a divergence from the shared oracle,
including the RSA cases, fails the build.

## Build and test

```
go build ./...
go test ./...
```

To run the conformance battery against the signed corpus, check out
`algovoi-rfc9421-conformance` and point `ALGOVOI_NEGATIVE_V1` at
`corpus/rfc9421_negative_v3/rfc9421_negative_v3.json`:

```
ALGOVOI_NEGATIVE_V1=/path/to/algovoi-rfc9421-conformance/corpus/rfc9421_negative_v3/rfc9421_negative_v3.json \
  go test ./ecdsa -run TestNegativeV1
```

The frozen-vector and shared-ECDSA-vector suites read reference vectors from
[`algovoi-rfc9421-conformance`](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance)
(`vectors/`), defaulting to a checkout alongside this one; override with
`ALGOVOI_REFERENCE_VECTORS` / `ALGOVOI_REFERENCE_ECDSA_VECTORS`. CI checks that
repo out as a sibling, so the suites run against the real vectors instead of
skipping.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.

## Related

<!-- related:begin -->
Part of the AlgoVoi **identity** category — [browse the identity category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Aidentity).

- [`algovoi-rfc9421-verifier`](https://github.com/chopmob-cloud/algovoi-rfc9421-verifier): the Python and TypeScript reference this port is byte-compared against
- [`algovoi-rfc9421-verifier-rs`](https://github.com/chopmob-cloud/algovoi-rfc9421-verifier-rs): the Rust RFC 9421 verifier, byte-parity with Python and TypeScript
- [`algovoi-rfc9421-conformance`](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance): the cross-language RFC 9421 conformance battery
- [`algovoi-delegation-ref`](https://github.com/chopmob-cloud/algovoi-delegation-ref): Open, content-addressed delegation references for AlgoVoi Keystone
- [`algovoi-jcs-conformance-vectors`](https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors): Conformance vector sets for JCS RFC 8785 canonicalisation across x402, AP2, A2A, MPP receipt anchor sets
- [`algovoi-journey-ref`](https://github.com/chopmob-cloud/algovoi-journey-ref): Open, content-addressed journey references for AlgoVoi Keystone
- [`algovoi-key-credential-binding`](https://github.com/chopmob-cloud/algovoi-key-credential-binding): RFC 9421 key-to-credential binding: reference verifier and conformance vectors (Python + TypeScript)
- [`algovoi-keystone-alias`](https://github.com/chopmob-cloud/algovoi-keystone-alias): Keystone L2 alias layering over the RFC 8785 JCS substrate: resolve @aliases to concrete refs, then canonicalize
<!-- related:end -->
