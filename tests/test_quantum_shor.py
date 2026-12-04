"""Tests for Algorithms/quantum_shor.py, run on the local Aer simulator.

The module is a simplified demonstration of Shor's algorithm rather than a
complete implementation, and the tests are written to make that explicit:

* the controlled "modular multiplication" is a controlled XOR of a constant
  (see ``test_known_simplification_*``);
* every candidate period read from the measurement is checked classically,
  together with its small multiples, before it is used.

End-to-end factoring of 15 and 21 is nevertheless asserted, because it was
measured to succeed in every one of 130 runs each and the dominant
measurement outcomes are separated from the others by a wide margin.  No test
contacts IBM Quantum.
"""
import math
from types import SimpleNamespace

import pytest

pytest.importorskip("qiskit")
pytest.importorskip("qiskit_aer")
pytest.importorskip("qiskit_ibm_runtime")

import numpy as np
from qiskit import QuantumCircuit
from qiskit.quantum_info import Operator, Statevector

from Algorithms import quantum_shor as qs


def bits(value, width):
    return format(value, f"0{width}b")


def pick_last(monkeypatch):
    """Make quantum_shor try the candidate bases from the largest downwards."""
    chosen = []

    def choice(candidates):
        chosen.append(candidates[-1])
        return candidates[-1]

    monkeypatch.setattr(qs, "random", SimpleNamespace(choice=choice))
    return chosen


@pytest.fixture
def ibm_unreachable(monkeypatch):
    """Guarantee that no test opens a connection to IBM Quantum.

    The service class is replaced by a stand-in that fails like a missing
    network connection, and the connection cached by the module is cleared.
    """
    def unreachable(*args, **kwargs):
        raise RuntimeError("no network access in the test suite")

    monkeypatch.setattr(qs, "QiskitRuntimeService", unreachable)
    monkeypatch.setattr(qs, "_ibm_service", None)
    monkeypatch.setattr(qs, "_ibm_backend", None)
    monkeypatch.delenv("IBM_QUANTUM_TOKEN", raising=False)


# ---------------------------------------------------------------- inverse QFT

@pytest.mark.parametrize("num_qubits", [1, 2, 3, 4, 5])
def test_inverse_qft_is_the_inverse_dft_with_first_qubit_most_significant(num_qubits):
    """|x> -> 2^(-n/2) * sum_y exp(-2*pi*i*x*y / 2^n) |y>, textbook qubit order."""
    circuit = QuantumCircuit(num_qubits)
    qs.inverse_qft(circuit, list(range(num_qubits)))
    # Operator indexes basis states with qubit 0 as the least significant bit;
    # reverse_qargs() re-indexes them with qubit 0 as the most significant one.
    unitary = Operator(circuit).reverse_qargs().data

    size = 2**num_qubits
    index = np.arange(size)
    expected = np.exp(-2j * np.pi * np.outer(index, index) / size) / np.sqrt(size)
    assert np.allclose(unitary, expected)


def test_inverse_qft_only_touches_the_listed_qubits():
    circuit = QuantumCircuit(5)
    qs.inverse_qft(circuit, [3, 1])
    used = {circuit.find_bit(qubit).index for instruction in circuit.data for qubit in instruction.qubits}
    assert used == {1, 3}
    assert dict(circuit.count_ops()) == {"h": 2, "cp": 1, "swap": 1}


@pytest.mark.slow
@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="inverse_qft treats qubits[0] as the most significant bit, while "
                          "find_period_quantum pairs counting qubit i with the exponent 2^i and "
                          "reads the measurement with qubit 0 as the least significant bit, so "
                          "the transform is applied with the bit order reversed")
def test_counting_register_recovers_an_exact_eigenphase(monkeypatch):
    """Phase estimation of an exact phase k / 2^m must measure k in every shot.

    The controlled powers U^(2^i) are replaced by the phase kick-back they
    produce for an eigenvalue exp(2*pi*i*k / 2^m).  Everything else in
    find_period_quantum is left as it is: the Hadamard gates, the pairing of
    counting qubit i with the exponent 2^i, the inverse QFT and the way the
    measured bit strings are read.
    """
    counting_qubits, k = 8, 64          # n = 15 uses 8 counting qubits; 64 / 256 = 1/4
    measured = {}

    def phase_kickback(circuit, control_qubit, target_qubits, base, exponent, modulus):
        circuit.p(2 * math.pi * k * exponent / 2**counting_qubits, control_qubit)

    def capture(counts, *args):
        measured.update(counts)
        return -1

    monkeypatch.setattr(qs, "controlled_modular_exp", phase_kickback)
    monkeypatch.setattr(qs, "analyze_period_results", capture)
    qs.find_period_quantum(7, 15)
    assert list(measured) == [bits(k, counting_qubits)]


# ---------------------------------------------------------------- "modular multiplication"

@pytest.mark.parametrize("constant", [1, 4, 7, 13])
def test_known_simplification_controlled_multiplier_is_a_controlled_xor(constant):
    """controlled_multiply_mod XORs the constant into the work register.

    A real modular multiplier would map |y> to |constant * y mod N>.  This
    one maps |y> to |y XOR constant> when the control qubit is set, which is
    not multiplication (for example y = 1, constant = 7 gives 6, not 7).
    """
    circuit = QuantumCircuit(5)                       # qubit 0: control, qubits 1-4: work
    qs.controlled_multiply_mod(circuit, 0, [1, 2, 3, 4], constant)
    assert set(circuit.count_ops()) == {"cx"}
    assert circuit.count_ops()["cx"] == bin(constant).count("1")

    for control in (0, 1):
        for work in range(16):
            state = Statevector.from_int(control | (work << 1), 2**5).evolve(circuit)
            (outcome, probability), = state.probabilities_dict().items()
            assert probability == pytest.approx(1.0)
            result = int(outcome, 2)
            assert result & 1 == control
            assert result >> 1 == (work ^ constant if control else work)


def test_known_simplification_controlled_power_xors_the_classically_computed_power():
    # a^exponent mod N is computed classically; the circuit only XORs its bits in.
    circuit = QuantumCircuit(5)
    qs.controlled_modular_exp(circuit, 0, [1, 2, 3, 4], 7, 2, 15)      # 7^2 mod 15 = 4
    reference = QuantumCircuit(5)
    reference.cx(0, 3)                                                 # bit 2 of the work register
    assert Operator(circuit).equiv(Operator(reference))


# ---------------------------------------------------------------- classical post-processing

def test_analyze_reads_the_period_from_an_exact_phase():
    # 64 / 256 = 1/4, so the candidate is 4, and 7^4 = 1 (mod 15).
    assert qs.analyze_period_results({bits(64, 8): 1000}, 8, 7, 15) == 4
    # 341 / 1024 is close to 1/3; continued fractions recover the denominator 3.
    assert qs.analyze_period_results({bits(341, 10): 1000}, 10, 4, 21) == 3


def test_analyze_tries_small_multiples_of_a_candidate():
    # 128 / 256 = 1/2, but 7 has period 4 modulo 15: the multiple 2 * 2 is found.
    assert qs.analyze_period_results({bits(128, 8): 1000}, 8, 7, 15) == 4
    # For the base 4, which really has period 2, the same outcome gives 2.
    assert qs.analyze_period_results({bits(128, 8): 1000}, 8, 4, 15) == 2


def test_analyze_returns_minus_one_without_a_usable_outcome():
    assert qs.analyze_period_results({}, 8, 7, 15) == -1
    assert qs.analyze_period_results({bits(0, 8): 1000}, 8, 7, 15) == -1


def test_analyze_examines_outcomes_in_order_of_frequency():
    quarter, half = bits(64, 8), bits(128, 8)
    # Base 4 modulo 15 (period 2): 1/2 gives 2, 1/4 gives the multiple 4.
    assert qs.analyze_period_results({quarter: 1, half: 99}, 8, 4, 15) == 2
    assert qs.analyze_period_results({quarter: 99, half: 1}, 8, 4, 15) == 4


def test_analyze_only_examines_the_ten_most_frequent_outcomes():
    # Outcomes 25..34 of 1024 approximate 1/21, which leads nowhere for base 2
    # modulo 21; the outcome 512 (phase 1/2) leads to the period 6.
    useless = {bits(value, 10): 100 - i for i, value in enumerate(range(25, 35))}
    assert qs.analyze_period_results(dict(useless), 10, 2, 21) == -1
    assert qs.analyze_period_results({**useless, bits(512, 10): 5}, 10, 2, 21) == -1
    assert qs.analyze_period_results({**useless, bits(512, 10): 95}, 10, 2, 21) == 6


@pytest.mark.parametrize("a, n, counting_qubits", [(7, 15, 8), (4, 15, 8), (2, 21, 10)])
def test_analyze_only_returns_classically_verified_periods(a, n, counting_qubits):
    """Whatever is measured, the result is -1 or satisfies a^r = 1 (mod n).

    This classical check, not the precision of the measured phase, is what
    makes the demonstration reliable: a large share of all possible outcomes
    leads to a valid period.
    """
    results = [qs.analyze_period_results({bits(value, counting_qubits): 1}, counting_qubits, a, n)
               for value in range(1, 2**counting_qubits)]
    valid = [r for r in results if r != -1]
    assert all(0 < r < n and pow(a, r, n) == 1 for r in valid)
    assert len(valid) > len(results) / 5


# ---------------------------------------------------------------- argument handling

@pytest.mark.parametrize("n, expected", [(22, (2, 11)), (4, (2, 2)), (9, (3, 3)), (49, (7, 7))])
def test_even_numbers_and_perfect_squares_need_no_circuit(monkeypatch, n, expected):
    def unexpected(*args, **kwargs):
        raise AssertionError("no circuit should be run")

    monkeypatch.setattr(qs, "find_period_quantum", unexpected)
    assert qs.quantum_shor(n) == expected


def test_rejects_numbers_that_need_more_than_50_simulator_qubits():
    # The circuit uses 3 * ceil(log2(n)) qubits: 17 bits need 51.
    with pytest.raises(ValueError, match=r"Total qubits \(51\) exceed max allowed \(50\)"):
        qs.quantum_shor(2**16 + 1)


def test_rejects_numbers_that_need_more_than_29_hardware_qubits(ibm_unreachable):
    # Raised before any connection to IBM Quantum is attempted.
    with pytest.raises(ValueError, match=r"Total qubits \(30\) exceed max allowed \(29\)"):
        qs.quantum_shor(513, use_ibm_hardware=True)


def test_ibm_hardware_requires_a_token(ibm_unreachable):
    with pytest.raises(ValueError, match="token"):
        qs.quantum_shor(15, use_ibm_hardware=True)


# ---------------------------------------------------------------- simulation

@pytest.mark.slow
@pytest.mark.parametrize("a, n, period", [
    (2, 15, 4), (7, 15, 4), (4, 15, 2), (11, 15, 2),
    (2, 21, 6), (8, 21, 2),
])
def test_find_period_quantum_returns_the_multiplicative_order(a, n, period):
    assert qs.find_period_quantum(a, n) == period


@pytest.mark.slow
@pytest.mark.parametrize("n, factors", [(15, [3, 5]), (21, [3, 7])])
def test_quantum_shor_factors_small_semiprimes(n, factors):
    assert sorted(qs.quantum_shor(n)) == factors


@pytest.mark.slow
def test_quantum_shor_moves_on_to_another_base_when_one_is_unusable(monkeypatch):
    # 14 = -1 (mod 15) has period 2 but 14^(2/2) = n - 1; the next base, 13, works.
    chosen = pick_last(monkeypatch)
    assert sorted(qs.quantum_shor(15)) == [3, 5]
    assert chosen == [14, 13]


@pytest.mark.slow
def test_quantum_shor_gives_up_after_max_attempts(monkeypatch):
    chosen = pick_last(monkeypatch)
    with pytest.raises(ValueError, match="Failed to factor 15 after 1 attempts"):
        qs.quantum_shor(15, max_attempts=1)
    assert chosen == [14]


@pytest.mark.slow
def test_quantum_shor_falls_back_to_the_simulator_when_ibm_is_unreachable(ibm_unreachable, capsys):
    assert sorted(qs.quantum_shor(15, use_ibm_hardware=True, ibm_token="placeholder")) == [3, 5]
    assert "Fallback to simulator" in capsys.readouterr().out
