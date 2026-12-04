"""Tests for Algorithms/classical_shor.py.

classical_shor() performs the classical reduction used by Shor's algorithm
(pick a random base, find its period, take two gcds) and finds the period by
brute force.  It is therefore only practical for small moduli such as the
4 to 16-bit ones produced by rsa_module.

The base is chosen with random.randint, and a single base fails for a sizeable
fraction of choices.  To keep the tests deterministic they either script the
bases or allow so many attempts that failure is impossible in practice.
"""
import math
from types import SimpleNamespace

import pytest

from Algorithms import classical_shor as cs
from Algorithms.classical_shor import classical_shor, find_period_classically

# (n, p, q) with p < q prime
SEMIPRIMES = [
    (15, 3, 5), (21, 3, 7), (33, 3, 11), (35, 5, 7), (77, 7, 11), (143, 11, 13),
    (221, 13, 17), (3233, 53, 61), (60491, 241, 251),
]


class ScriptedBases:
    """Stand-in for random.randint that hands out a prepared list of bases."""

    def __init__(self, bases):
        self.bases = list(bases)
        self.calls = []

    def __call__(self, low, high):
        self.calls.append((low, high))
        return self.bases[len(self.calls) - 1]


def script_bases(monkeypatch, bases):
    scripted = ScriptedBases(bases)
    monkeypatch.setattr(cs, "random", SimpleNamespace(randint=scripted))
    return scripted


def prime_factors(n):
    factors, p = set(), 2
    while p * p <= n:
        while n % p == 0:
            factors.add(p)
            n //= p
        p += 1
    if n > 1:
        factors.add(n)
    return factors


# ---------------------------------------------------------------- period finding

@pytest.mark.parametrize("a, n, period", [
    (2, 15, 4), (4, 15, 2), (7, 15, 4), (14, 15, 2),
    (2, 21, 6), (4, 21, 3), (8, 21, 2),
    (2, 77, 30), (3, 3233, 260),
])
def test_find_period_known_values(a, n, period):
    assert find_period_classically(a, n) == period


@pytest.mark.parametrize("a, n", [(3, 15), (5, 15), (6, 15), (7, 21), (14, 21)])
def test_find_period_returns_minus_one_when_base_shares_a_factor(a, n):
    assert find_period_classically(a, n) == -1


@pytest.mark.parametrize("n, p, q", SEMIPRIMES[:7])
def test_find_period_is_the_multiplicative_order(n, p, q):
    group_exponent = math.lcm(p - 1, q - 1)
    for a in range(2, n):
        if math.gcd(a, n) != 1:
            continue
        r = find_period_classically(a, n)
        assert r > 0 and pow(a, r, n) == 1
        assert group_exponent % r == 0
        # Minimal: no proper divisor r / f of r is a period.
        assert all(pow(a, r // f, n) != 1 for f in prime_factors(r))


# ---------------------------------------------------------------- shortcuts

@pytest.mark.parametrize("n, expected", [(22, (2, 11)), (36, (2, 18)), (2**15, (2, 2**14))])
def test_even_numbers_are_split_without_any_search(monkeypatch, n, expected):
    scripted = script_bases(monkeypatch, [])
    assert classical_shor(n) == expected
    assert scripted.calls == []


@pytest.mark.parametrize("n, expected", [(9, (3, 3)), (49, (7, 7)), (121, (11, 11)), (81, (9, 9))])
def test_perfect_squares_return_the_integer_square_root(monkeypatch, n, expected):
    # Note the last case: the root is returned as it is, even if it is not prime.
    scripted = script_bases(monkeypatch, [])
    assert classical_shor(n) == expected
    assert scripted.calls == []


# ---------------------------------------------------------------- factoring

@pytest.mark.parametrize("n, p, q", SEMIPRIMES)
def test_factors_odd_semiprimes_with_real_randomness(n, p, q):
    # Each attempt succeeds with probability of at least 1/2, so 200 attempts
    # fail with probability below 2^-200.
    assert sorted(classical_shor(n, max_attempts=200)) == [p, q]


@pytest.mark.parametrize("n, p, q", SEMIPRIMES[:6])
def test_every_base_gives_the_correct_factors_or_no_answer(monkeypatch, n, p, q):
    successes = 0
    for base in range(2, n):
        script_bases(monkeypatch, [base])
        try:
            result = classical_shor(n, max_attempts=1)
        except ValueError:
            continue
        assert sorted(result) == [p, q], base
        successes += 1
    # The reduction works for at least half of all bases of an odd semiprime.
    assert 2 * successes >= n - 2


def test_base_sharing_a_factor_gives_the_answer_immediately(monkeypatch):
    def unexpected(*args):
        raise AssertionError("period finding should not be needed")

    scripted = script_bases(monkeypatch, [5])
    monkeypatch.setattr(cs, "find_period_classically", unexpected)
    assert classical_shor(15) == (5, 3)
    assert scripted.calls == [(2, 14)]


def test_base_with_trivial_square_root_is_retried(monkeypatch):
    # 14 = -1 (mod 15) has period 2 and 14^(2/2) = n - 1, which reveals nothing.
    scripted = script_bases(monkeypatch, [14, 7])
    assert sorted(classical_shor(15)) == [3, 5]
    assert scripted.calls == [(2, 14), (2, 14)]


def test_base_with_odd_period_is_retried(monkeypatch):
    # 4 has the odd period 3 modulo 21; 2 has period 6 and 2^3 = 8 works.
    scripted = script_bases(monkeypatch, [4, 2])
    assert classical_shor(21) == (3, 7)
    assert len(scripted.calls) == 2


@pytest.mark.parametrize("max_attempts", [1, 3])
def test_gives_up_after_max_attempts(monkeypatch, max_attempts):
    scripted = script_bases(monkeypatch, [14] * 10)
    with pytest.raises(ValueError, match=f"Failed to factor 15 classically after {max_attempts} attempts"):
        classical_shor(15, max_attempts=max_attempts)
    assert len(scripted.calls) == max_attempts


def test_default_is_five_attempts(monkeypatch):
    scripted = script_bases(monkeypatch, [14] * 10)
    with pytest.raises(ValueError, match="after 5 attempts"):
        classical_shor(15)
    assert len(scripted.calls) == 5


@pytest.mark.parametrize("prime", [13, 97, 251])
def test_prime_input_cannot_be_factored(prime):
    # Modulo a prime the only square roots of 1 are 1 and -1, so every base fails.
    with pytest.raises(ValueError, match=f"Failed to factor {prime}"):
        classical_shor(prime)
