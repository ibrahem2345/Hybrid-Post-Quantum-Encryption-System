# Tests

Run from the repository root:

    pip install -r requirements-dev.txt
    pytest                  # whole suite, about 10 seconds
    pytest -m "not slow"    # without the 12 tests that run a quantum circuit on the Aer simulator

The suite has 918 tests. It needs neither a display nor Tkinter, no test contacts IBM Quantum, and
tests that touch the file system work in pytest's temporary directories. Nothing is skipped on
Linux; one test in `test_transfer.py` is skipped where symbolic links cannot be created, and the
tests that use OpenSSL's ML-KEM as an oracle are skipped with `cryptography` older than 47.

| Test module | Tests | What it checks |
| --- | ---: | --- |
| `test_ml_kem.py` | 301 | NIST ACVP vectors for FIPS 203 (key generation, encapsulation, decapsulation of valid and modified ciphertexts, both input checks) for all three parameter sets; interoperability with OpenSSL's ML-KEM in both directions; NTT against schoolbook multiplication modulo `X^256 + 1`, encodings, compression bound, rejection sampling, CBD |
| `test_x25519.py` | 18 | RFC 7748 vectors including 1000 iterations, agreement with the `cryptography` library, low-order points |
| `test_hybrid_kem.py` | 13 | X-Wing test vectors, sizes, dependence on both component secrets, modified ciphertexts |
| `test_hybrid_pipeline.py` | 26 | RSA-OAEP + RSA-PSS + AES-256-GCM end to end, container opened with independent code, every modified byte rejected, wrong keys, signature forwarding prevented, v1.0 files refused |
| `test_kyber_pipeline.py` | 30 | ML-KEM-1024 and hybrid pipelines end to end, independent decryption, a file encrypted with OpenSSL's ML-KEM, modifications of every field rejected, wrong keys |
| `test_kyber.py` | 7 | The v1.0 names in `Kyber_module.py` and its file helpers |
| `test_key_files.py` | 6 | The three key types of "Generate Keys", no overwriting |
| `test_aes_text.py` | 51 | FIPS 197 and SP 800-38A vectors, agreement with the `cryptography` library, handling of keys, IVs and errors |
| `test_aes_file.py` | 36 | FIPS 197 example, agreement with the `cryptography` library, round trips over file sizes with and without Base64 padding, file handling |
| `test_sha256.py` | 28 | NIST example digests and comparison with `hashlib` across the padding boundaries |
| `test_rsa_toy.py` | 51 | Key generation for every size from 4 to 16 bits, round trips |
| `test_rsa_textbook.py` | 25 | The textbook RSA of v1.0 (no longer used by the application) and the consequences of missing padding |
| `test_classical_shor.py` | 52 | Factoring of semiprimes up to 16 bits, every possible base for small moduli |
| `test_quantum_shor.py` | 38 | Inverse QFT against the DFT matrix, read-out of an exact phase, the XOR "multiplier", period post-processing, factoring 15 and 21 on Aer, qubit limits |
| `test_transfer.py` | 85 | Wire format, hostile headers and file names, path traversal, truncated streams, ZIP validation, refusal of a transfer into an existing folder |
| `test_static_checks.py` | 151 | Every source file compiles, no hard-coded credentials, the logic of the Shor and transfer windows without a display |

The vectors in [vectors/](vectors/) come from NIST's ACVP server (`ML-KEM-*.json.gz`: all 240 tests
of the FIPS 203 vector set, values unchanged) and from the X-Wing draft (`xwing.json`, complete).

Some tests document a weakness instead of a guarantee. They are named `test_known_limitation_*`
(textbook RSA, no sender authentication in the KEM modes) and
`test_known_simplification_*` (the XOR "multiplier" of the Shor circuit). The complete list of limitations is in the
[README](../README.md#security-notes-and-known-limitations).
