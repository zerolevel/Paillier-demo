"""Compact Paillier cryptosystem primitives for teaching demos."""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Iterable


_RNG = random.SystemRandom()


def lcm(a: int, b: int) -> int:
    return abs(a * b) // math.gcd(a, b)


def is_probable_prime(n: int, rounds: int = 10) -> bool:
    if n < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29)
    for prime in small_primes:
        if n == prime:
            return True
        if n % prime == 0:
            return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        s += 1
        d //= 2

    for _ in range(rounds):
        a = _RNG.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    while True:
        candidate = _RNG.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


@dataclass(frozen=True)
class PublicKey:
    n: int
    g: int

    @property
    def n_sq(self) -> int:
        return self.n * self.n


@dataclass(frozen=True)
class PrivateKey:
    lam: int
    mu: int


def generate_keypair(bits: int = 256) -> tuple[PublicKey, PrivateKey]:
    half_bits = bits // 2
    while True:
        p = generate_prime(half_bits)
        q = generate_prime(half_bits)
        if p != q:
            break

    n = p * q
    g = n + 1
    lam = lcm(p - 1, q - 1)
    n_sq = n * n
    x = pow(g, lam, n_sq)
    l_value = (x - 1) // n
    mu = pow(l_value, -1, n)
    return PublicKey(n=n, g=g), PrivateKey(lam=lam, mu=mu)


def encrypt(pub: PublicKey, plaintext: int, r: int | None = None) -> int:
    if not 0 <= plaintext < pub.n:
        raise ValueError(f"Plaintext must be in [0, n). Got {plaintext}.")

    if r is None:
        while True:
            r = _RNG.randrange(1, pub.n)
            if math.gcd(r, pub.n) == 1:
                break
    elif math.gcd(r, pub.n) != 1:
        raise ValueError("Random blinding value r must be coprime with n.")

    return (pow(pub.g, plaintext, pub.n_sq) * pow(r, pub.n, pub.n_sq)) % pub.n_sq


def decrypt(pub: PublicKey, priv: PrivateKey, ciphertext: int) -> int:
    x = pow(ciphertext, priv.lam, pub.n_sq)
    l_value = (x - 1) // pub.n
    return (l_value * priv.mu) % pub.n


def add_ciphertexts(pub: PublicKey, ciphertexts: Iterable[int]) -> int:
    result = 1
    for ciphertext in ciphertexts:
        result = (result * ciphertext) % pub.n_sq
    return result


def scalar_multiply(pub: PublicKey, ciphertext: int, scalar: int) -> int:
    if scalar < 0:
        raise ValueError("Scalar must be non-negative for this demo.")
    return pow(ciphertext, scalar, pub.n_sq)
