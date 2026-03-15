"""Simple Paillier demo for additive homomorphic aggregation."""

from __future__ import annotations

from typing import Sequence

from paillier import (
    PrivateKey,
    PublicKey,
    add_ciphertexts,
    decrypt,
    encrypt,
    generate_keypair,
    scalar_multiply,
)


def average_from_total(total: int, count: int) -> float:
    return total / count if count else 0.0


def print_section(title: str) -> None:
    print(f"\n{title}")
    print("-" * len(title))


def run_salary_demo(pub: PublicKey, priv: PrivateKey, salaries: Sequence[int]) -> None:
    print_section("Private salary analytics")
    encrypted_salaries = [encrypt(pub, salary) for salary in salaries]

    for index, ciphertext in enumerate(encrypted_salaries, start=1):
        print(f"Participant {index:02d} salary encrypted as: {ciphertext}")

    encrypted_total = add_ciphertexts(pub, encrypted_salaries)
    total_salary = decrypt(pub, priv, encrypted_total)
    average_salary = average_from_total(total_salary, len(salaries))

    print("\nServer only sees ciphertexts and multiplies them together.")
    print(f"Encrypted total salary: {encrypted_total}")
    print(f"Decrypted total salary: {total_salary}")
    print(f"Average salary: {average_salary:.2f}")


def run_vote_demo(pub: PublicKey, priv: PrivateKey, votes: Sequence[int]) -> None:
    print_section("Private vote counting")
    encrypted_votes = [encrypt(pub, vote) for vote in votes]
    encrypted_total_votes = add_ciphertexts(pub, encrypted_votes)
    total_votes = decrypt(pub, priv, encrypted_total_votes)

    print(f"Encrypted yes-vote total: {encrypted_total_votes}")
    print(f"Decrypted yes-vote total: {total_votes} out of {len(votes)}")


def run_weighted_demo(pub: PublicKey, priv: PrivateKey, value: int, weight: int) -> None:
    print_section("Weighted sum via scalar multiplication")
    encrypted_value = encrypt(pub, value)
    encrypted_weighted_value = scalar_multiply(pub, encrypted_value, weight)
    weighted_value = decrypt(pub, priv, encrypted_weighted_value)

    print(f"Original value: {value}")
    print(f"Weight: {weight}")
    print(f"Encrypted value: {encrypted_value}")
    print(f"Encrypted weighted value: {encrypted_weighted_value}")
    print(f"Decrypted weighted value: {weighted_value}")


def main() -> None:
    print("Generating Paillier keypair...")
    pub, priv = generate_keypair(bits=256)
    print(f"Public modulus n: {pub.n}")

    salaries = [52000, 61000, 57500, 68000, 72000, 49500, 53000, 64000, 70000, 58500]
    votes = [1, 0, 1, 1, 0, 1, 1, 1, 0, 1]

    run_salary_demo(pub, priv, salaries)
    run_vote_demo(pub, priv, votes)
    run_weighted_demo(pub, priv, value=125, weight=4)

    print_section("Explanation")
    print("Paillier supports:")
    print("1. Ciphertext multiplication -> plaintext addition")
    print("2. Ciphertext exponentiation -> plaintext scalar multiplication")
    print("\nThe server never decrypts individual inputs; only the key holder decrypts the final aggregate.")


if __name__ == "__main__":
    main()
