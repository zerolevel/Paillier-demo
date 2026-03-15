# Paillier Homomorphic Encryption Demo

This project contains a compact Python demo of the Paillier cryptosystem for
additive homomorphic encryption.

## What it shows

- Key generation
- Encryption and decryption
- Homomorphic sum of encrypted participant values
- Homomorphic scalar multiplication for weighted sums
- Privacy-preserving analytics examples:
  - total salary
  - average salary
  - total yes-votes

## Run

```bash
python3 paillier_demo.py
```

## Demo flow

1. Ten participants encrypt their private values locally.
2. A server receives only ciphertexts and aggregates them blindly.
3. Only the secret-key holder decrypts the final result.

## Notes

- This is a demo and not a production-hardened cryptography library.
- Inputs in this demo are non-negative integers smaller than `n`.
