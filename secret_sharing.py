"""
Provides functions to split a secret integer into multiple shares
and reconstruct the secret from a subset of shares using Lagrange
interpolation. This module is used to distribute the election
decryption key among talliers.

This code does not depend on any external cryptographic library
because the cryptography library does not implement Shamir's
secret sharing.
"""

import random
from typing import List, Tuple

# A share is represented as a tuple (index, value)
Share = Tuple[int, int]


def eval_polynomial(coeffs: List[int], x: int, p: int) -> int:
    # Evaluate polynomial with coefficients coeffs at x modulo p.
    result = 0
    power = 1
    x_mod = x % p
    
    for c in coeffs:
        result = (result + (c % p) * power) % p
        power = (power * x_mod) % p
        
    return result % p


def generate_shares(secret: int, n: int, t: int, p: int) -> List[Share]:
    # Split secret into n shares with threshold t using modulus p.
    coeffs: List[int] = [secret % p]
    
    for _ in range(1, t):
        coeffs.append(random.randrange(0, p))
        
    shares: List[Share] = []
    
    for i in range(1, n + 1):
        y = eval_polynomial(coeffs, i, p)
        shares.append((i, y))
        
    return shares


def lagrange_interpolate_at_zero(x_s: List[int], y_s: List[int], prime: int) -> int:
    # Compute f(0) via Lagrange interpolation given points (x_s, y_s).
    assert len(x_s) == len(y_s)
    k = len(x_s)
    total = 0
    
    for j in range(k):
        xj, yj = x_s[j], y_s[j]
        num = 1
        den = 1
        
        for m in range(k):
            if m == j:
                continue
            
            xm = x_s[m]
            num = (num * (-xm)) % prime
            den = (den * (xj - xm)) % prime
            
        inv_den = pow(den, -1, prime)
        lj = (num * inv_den) % prime
        total = (total + yj * lj) % prime
        
    return total


def reconstruct(shares: List[Share], p: int) -> int:
    # Reconstruct the secret from a subset of shares.
    x_s = [x for x, _ in shares]
    y_s = [y for _, y in shares]
    
    return lagrange_interpolate_at_zero(x_s, y_s, p)