import math
import unittest

from paillier import (
    add_ciphertexts,
    decrypt,
    encrypt,
    generate_keypair,
    is_probable_prime,
    lcm,
    scalar_multiply,
)
from paillier_demo import average_from_total


class PaillierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Smaller key size keeps tests fast while still exercising the full flow.
        cls.public_key, cls.private_key = generate_keypair(bits=128)

    def test_lcm(self) -> None:
        self.assertEqual(lcm(12, 18), 36)
        self.assertEqual(lcm(21, 6), 42)

    def test_is_probable_prime(self) -> None:
        self.assertTrue(is_probable_prime(101))
        self.assertFalse(is_probable_prime(221))

    def test_encrypt_decrypt_round_trip(self) -> None:
        plaintext = 42
        ciphertext = encrypt(self.public_key, plaintext)
        decrypted = decrypt(self.public_key, self.private_key, ciphertext)
        self.assertEqual(decrypted, plaintext)

    def test_encrypt_same_plaintext_is_randomized(self) -> None:
        plaintext = 77
        ciphertext_a = encrypt(self.public_key, plaintext)
        ciphertext_b = encrypt(self.public_key, plaintext)
        self.assertNotEqual(ciphertext_a, ciphertext_b)
        self.assertEqual(decrypt(self.public_key, self.private_key, ciphertext_a), plaintext)
        self.assertEqual(decrypt(self.public_key, self.private_key, ciphertext_b), plaintext)

    def test_encrypt_with_fixed_r_is_deterministic(self) -> None:
        plaintext = 99
        r = 2
        while math.gcd(r, self.public_key.n) != 1:
            r += 1

        ciphertext_a = encrypt(self.public_key, plaintext, r=r)
        ciphertext_b = encrypt(self.public_key, plaintext, r=r)
        self.assertEqual(ciphertext_a, ciphertext_b)

    def test_encrypt_rejects_out_of_range_plaintext(self) -> None:
        with self.assertRaises(ValueError):
            encrypt(self.public_key, -1)
        with self.assertRaises(ValueError):
            encrypt(self.public_key, self.public_key.n)

    def test_encrypt_rejects_non_coprime_randomizer(self) -> None:
        with self.assertRaises(ValueError):
            encrypt(self.public_key, 10, r=self.public_key.n)

    def test_homomorphic_sum(self) -> None:
        values = [12, 7, 30, 5]
        ciphertexts = [encrypt(self.public_key, value) for value in values]
        encrypted_sum = add_ciphertexts(self.public_key, ciphertexts)
        decrypted_sum = decrypt(self.public_key, self.private_key, encrypted_sum)
        self.assertEqual(decrypted_sum, sum(values))

    def test_empty_homomorphic_sum_is_zero_after_decrypt(self) -> None:
        encrypted_sum = add_ciphertexts(self.public_key, [])
        decrypted_sum = decrypt(self.public_key, self.private_key, encrypted_sum)
        self.assertEqual(decrypted_sum, 0)

    def test_scalar_multiplication(self) -> None:
        value = 15
        weight = 6
        ciphertext = encrypt(self.public_key, value)
        encrypted_weighted_value = scalar_multiply(self.public_key, ciphertext, weight)
        decrypted_weighted_value = decrypt(
            self.public_key, self.private_key, encrypted_weighted_value
        )
        self.assertEqual(decrypted_weighted_value, value * weight)

    def test_scalar_multiplication_by_zero(self) -> None:
        ciphertext = encrypt(self.public_key, 25)
        encrypted_zero = scalar_multiply(self.public_key, ciphertext, 0)
        self.assertEqual(decrypt(self.public_key, self.private_key, encrypted_zero), 0)

    def test_scalar_multiplication_rejects_negative_scalar(self) -> None:
        ciphertext = encrypt(self.public_key, 25)
        with self.assertRaises(ValueError):
            scalar_multiply(self.public_key, ciphertext, -3)

    def test_average_from_total(self) -> None:
        self.assertEqual(average_from_total(120, 4), 30.0)
        self.assertEqual(average_from_total(10, 0), 0.0)


if __name__ == "__main__":
    unittest.main()
