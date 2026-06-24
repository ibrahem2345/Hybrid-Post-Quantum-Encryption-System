import math
import random

def classical_shor(n, max_attempts=5):
    """Classical Shor's algorithm with brute-force period finding."""
    if n % 2 == 0:
        return 2, n // 2
    if math.isqrt(n) ** 2 == n:
        return math.isqrt(n), math.isqrt(n)

    for _ in range(max_attempts):
        a = random.randint(2, n - 1)
        print(f"Classical Shor: Trying a = {a}...")

        if (d := math.gcd(a, n)) != 1:
            print(f"Classical factor found: {d}")
            return d, n // d

        r = find_period_classically(a, n)
        print(f"Classical Shor: Period r = {r}")

        if r == -1 or r % 2 != 0:
            continue

        x = pow(a, r // 2, n)
        if x == 1 or x == n - 1:
            continue

        p = math.gcd(x + 1, n)
        q = math.gcd(x - 1, n)
        if p != 1 and q != 1 and p * q == n:
            return p, q

    raise ValueError(f"Failed to factor {n} classically after {max_attempts} attempts.")

def find_period_classically(a, n):
    """Brute-force period finding for a^x mod n."""
    if math.gcd(a, n) != 1:
        return -1
    for r in range(1, n):
        if pow(a, r, n) == 1:
            return r
    return -1
