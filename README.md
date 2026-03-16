# Paillier Homomorphic Encryption Demo

This project contains a compact Python implementation of the Paillier
cryptosystem with a terminal demo for additive homomorphic encryption.

## What it shows

- Key generation
- Encryption and decryption
- Homomorphic sum of encrypted participant values
- Homomorphic scalar multiplication for weighted sums
- Privacy-preserving analytics examples:
  - total salary
  - average salary
  - total yes-votes
- Unit tests for the core cryptographic behavior and helper utilities

## Run

```bash
python3 paillier_demo.py
```

## Test

```bash
python3 -m unittest -v
```

The test suite checks:

- key generation support code such as `lcm` and primality checks
- encryption/decryption round trips
- randomized encryption and deterministic encryption with a fixed `r`
- homomorphic addition of ciphertexts
- homomorphic scalar multiplication
- validation for invalid plaintexts, invalid randomizers, and negative scalars

## Demo flow

1. Ten participants encrypt their private values locally.
2. A server receives only ciphertexts and aggregates them blindly.
3. Only the secret-key holder decrypts the final result.

## Files

- `paillier.py`: reusable Paillier primitives
- `paillier_demo.py`: terminal demo for private aggregation and analytics
- `test_paillier.py`: unit tests

## Notes

- This is a demo and not a production-hardened cryptography library.
- Inputs in this demo are non-negative integers smaller than `n`.
