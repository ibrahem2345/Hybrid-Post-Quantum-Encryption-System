import math
import os
import random
from fractions import Fraction
from qiskit import QuantumCircuit, transpile
from qiskit_aer import AerSimulator
from qiskit_ibm_runtime import QiskitRuntimeService, SamplerV2 as Sampler

_ibm_service = None
_ibm_backend = None

def quantum_shor(n=None, max_attempts=20, use_ibm_hardware=False, ibm_token=None):
    global _ibm_service, _ibm_backend

    n_bits = math.ceil(math.log2(n))
    counting_qubits = 2 * n_bits
    work_qubits = n_bits
    total_qubits = counting_qubits + work_qubits
    max_qubits = 29 if use_ibm_hardware else 50
    if total_qubits > max_qubits:
        raise ValueError(f"Total qubits ({total_qubits}) exceed max allowed ({max_qubits})")

    if n % 2 == 0:
        print(f"{n} is even, trivial factorization: 2 x {n//2}")
        return 2, n // 2
    sqrt_n = math.isqrt(n)
    if sqrt_n * sqrt_n == n:
        print(f"{n} is a perfect square: {sqrt_n}^2")
        return sqrt_n, sqrt_n

    # Connect to IBM Quantum if needed
    if use_ibm_hardware and _ibm_service is None:
        if ibm_token is None:
            raise ValueError("IBM Quantum API token required")
        try:
            _ibm_service = QiskitRuntimeService(channel="ibm_quantum_platform",
                                                token=ibm_token, instance=os.environ.get("IBM_QUANTUM_INSTANCE", "college"))
            _ibm_backend = _ibm_service.least_busy(operational=True, simulator=False)
            print(f"Connected to IBM Quantum backend: {_ibm_backend.name}")
        except Exception:
            _ibm_service = None
            _ibm_backend = None
            use_ibm_hardware = False
            print("Fallback to simulator")

    tested_a = set()
    for attempt in range(max_attempts):
        available_a = [i for i in range(2, n) if math.gcd(i, n) == 1 and i not in tested_a]
        if not available_a:
            break
        a = random.choice(available_a)
        tested_a.add(a)

        print(f"Attempt {attempt+1}: trying a = {a}")
        r = find_period_quantum(a, n, use_ibm_hardware)
        if r == -1:
            print("  Failed to find period")
            continue
        if r % 2 != 0:
            print(f"  Period r = {r} is odd, skip")
            continue

        x = pow(a, r // 2, n)
        if x in (1, n-1):
            print(f"  x = {x}, cannot factor")
            continue

        p = math.gcd(x + 1, n)
        q = math.gcd(x - 1, n)
        if p > 1 and q > 1 and p * q == n:
            print(f"Success: {n} = {p} x {q}")
            return p, q

    raise ValueError(f"Failed to factor {n} after {max_attempts} attempts")


def find_period_quantum(a, n, use_ibm_hardware=False):
    global _ibm_service, _ibm_backend
    
    n_bits = math.ceil(math.log2(n))
    counting_qubits = 2 * n_bits
    work_qubits = n_bits

    qc = QuantumCircuit(counting_qubits + work_qubits, counting_qubits)
    qc.x(counting_qubits)
    for i in range(counting_qubits):
        qc.h(i)

    for i in range(counting_qubits):
        exponent = 2**i
        controlled_modular_exp(qc, i, list(range(counting_qubits, counting_qubits + work_qubits)), a, exponent, n)

    # Counting qubit i controls a^(2^i), so qubit 0 is the least significant bit
    # of the phase. inverse_qft() expects the most significant qubit first.
    inverse_qft(qc, list(reversed(range(counting_qubits))))
    qc.measure(range(counting_qubits), range(counting_qubits))

    shots = 4096 if use_ibm_hardware else 8192
    if use_ibm_hardware and _ibm_service and _ibm_backend:
        try:
            sampler = Sampler(mode=_ibm_backend)
            transpiled_qc = transpile(qc, _ibm_backend, optimization_level=3)
            job = sampler.run([transpiled_qc], shots=shots)
            result = job.result()
            counts = result[0].data.c.get_counts()
        except Exception:
            return -1
    else:
        backend = AerSimulator()
        transpiled_qc = transpile(qc, backend, optimization_level=3)
        result = backend.run(transpiled_qc, shots=shots).result()
        counts = result.get_counts()

    return analyze_period_results(counts, counting_qubits, a, n)


def controlled_modular_exp(qc, control_qubit, target_qubits, base, exponent, modulus):
    result = pow(base, exponent, modulus)
    controlled_multiply_mod(qc, control_qubit, target_qubits, result)


def controlled_multiply_mod(qc, control_qubit, target_qubits, multiplier):
    n_bits = len(target_qubits)
    for i in range(n_bits):
        if (multiplier >> i) & 1:
            qc.cx(control_qubit, target_qubits[i])


def inverse_qft(qc, qubits):
    n = len(qubits)
    for j in range(n):
        qc.h(qubits[j])
        for k in range(j+1, n):
            qc.cp(-math.pi/2**(k-j), qubits[k], qubits[j])
    for i in range(n//2):
        qc.swap(qubits[i], qubits[n-1-i])


def analyze_period_results(counts, counting_qubits, a, n):
    sorted_counts = sorted(counts.items(), key=lambda x: x[1], reverse=True)
    for bitstring, _ in sorted_counts[:10]:
        measured_value = int(bitstring, 2)
        if measured_value == 0:
            continue
        phase = measured_value / (2**counting_qubits)
        r_candidate = Fraction(phase).limit_denominator(n).denominator
        if r_candidate > 1 and pow(a, r_candidate, n) == 1:
            print(f"  Found period r = {r_candidate}")
            return r_candidate
        for factor in range(1, min(10, n//r_candidate + 1)):
            r_test = r_candidate * factor
            if r_test < n and pow(a, r_test, n) == 1:
                print(f"  Found period r (factor) = {r_test}")
                return r_test
    return -1
