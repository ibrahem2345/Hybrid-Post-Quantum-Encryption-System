# Tests

Run from the repository root:

    pip install -r requirements-dev.txt
    pytest                  # whole suite, about 10 seconds
    pytest -m "not slow"    # without the 12 tests that run a quantum circuit on the Aer simulator

The suite has 588 tests. It needs neither a display nor Tkinter, no test contacts IBM Quantum, and
tests that touch the file system work in pytest's temporary directories. Nothing is skipped on
Linux; one test in `test_transfer.py` is skipped where symbolic links cannot be created.

| Test module | Tests | What it checks |
| --- | ---: | --- |
| `test_aes_text.py` | 51 | FIPS 197 and SP 800-38A vectors, agreement with the `cryptography` library, handling of keys, IVs and errors |
| `test_aes_file.py` | 36 | FIPS 197 example, agreement with the `cryptography` library, round trips over file sizes with and without Base64 padding, file handling |
| `test_sha256.py` | 28 | NIST example digests and comparison with `hashlib` across the padding boundaries |
| `test_rsa_toy.py` | 51 | Key generation for every size from 4 to 16 bits, round trips |
| `test_rsa_textbook.py` | 25 | Sign, verify and key wrap with RSA-2048 keys; the consequences of missing padding |
| `test_kyber.py` | 59 | Round trips for the three parameter sets, sizes, implicit rejection of modified and re-encoded ciphertexts, the main deviations from FIPS 203 |
| `test_hybrid_pipeline.py` | 21 | RSA + AES end to end, output files opened with independent code, rejection of modified files and wrong keys |
| `test_kyber_pipeline.py` | 13 | Kyber + AES end to end, independent decryption, the missing authentication |
| `test_classical_shor.py` | 52 | Factoring of semiprimes up to 16 bits, every possible base for small moduli |
| `test_quantum_shor.py` | 38 | Inverse QFT against the DFT matrix, read-out of an exact phase, the XOR "multiplier", period post-processing, factoring 15 and 21 on Aer, qubit limits |
| `test_transfer.py` | 85 | Wire format, hostile headers and file names, path traversal, truncated streams, ZIP validation, refusal of a transfer into an existing folder |
| `test_static_checks.py` | 129 | Every source file compiles, no hard-coded credentials, the logic of the Shor and transfer windows without a display |

Some tests document a weakness instead of a guarantee. They are named `test_known_limitation_*`
(missing authentication, textbook RSA), `test_known_deviation_*` (differences between the
Kyber-style KEM and FIPS 203) and `test_known_simplification_*` (the XOR "multiplier" of the Shor
circuit). The complete list of limitations is in the
[README](../README.md#security-notes-and-known-limitations).
