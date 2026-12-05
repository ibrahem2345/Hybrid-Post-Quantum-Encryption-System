# Hybrid Post-Quantum Encryption System

[![tests](https://github.com/ibrahem2345/Hybrid-Post-Quantum-Encryption-System/actions/workflows/tests.yml/badge.svg)](https://github.com/ibrahem2345/Hybrid-Post-Quantum-Encryption-System/actions/workflows/tests.yml)
![Python 3.11 | 3.12 | 3.13](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A Python desktop application (Tkinter) for studying how classical and post-quantum cryptography fit
together in a file-protection tool. It encrypts files for a receiver with RSA, with **ML-KEM
(FIPS 203), implemented from scratch and validated against NIST's test vectors**, or with a
**hybrid X25519 + ML-KEM-768 KEM**, always followed by AES-256-GCM; it sends the files over TCP;
and it shows why the move to post-quantum algorithms matters by factoring small RSA moduli with a
demonstration of Shor's algorithm: classically, on a quantum-circuit simulator and, optionally, on
IBM Quantum hardware.

The project began as a bachelor's graduation project (tag [`v1.0`](#project-history)) and was
developed further after graduation; the [project history](#project-history) separates the two.
A six-page [technical report](docs/technical-report.pdf) describes the current design, its
validation and its measurements.

**This is an educational project and must not be used to protect real data.** The from-scratch
code is tested against published vectors but is neither audited nor constant time; see
[Security notes and known limitations](#security-notes-and-known-limitations).

## At a glance

- **ML-KEM from scratch.** ML-KEM-512, -768 and -1024 written in plain Python following FIPS 203:
  negacyclic NTT, rejection sampling, the standard's encodings and compression, the
  Fujisaki-Okamoto transform with implicit rejection, and the input checks of section 7. It
  reproduces NIST's ACVP vectors for key generation, encapsulation, decapsulation and both key
  checks, and interoperates with OpenSSL's ML-KEM in both directions.
- **Hybrid KEM.** X25519 (RFC 7748, also from scratch) combined with ML-KEM-768 following
  X-Wing, the IETF draft for a general-purpose hybrid KEM built from the same pair as the TLS 1.3
  group X25519MLKEM768. It reproduces the draft's test vectors. A file stays confidential as long
  as either component is unbroken.
- **Authenticated file encryption.** One container format for all public-key modes: AES-256-GCM
  with the header as associated data, HKDF-SHA256 key derivation for the KEMs, RSA-OAEP key wrap
  and an RSA-PSS signature for the RSA mode. Every modified byte is detected.
- **Measured.** A benchmark compares RSA, X25519, ML-KEM and the hybrid KEM in time and bytes,
  both in OpenSSL and in this project's Python, with [charts](#benchmarks).
- **Shor demonstration:** toy RSA keys are factored by classical period finding (up to 16 bits), or
  with a simplified Qiskit circuit (Aer simulator up to 8 bits, or IBM Quantum hardware) whose
  measurements are post-processed and verified classically.
- **Also from scratch:** AES-128-CBC (key schedule, rounds, PKCS#7, Base64) and SHA-256, both
  checked against FIPS vectors.
- **Tested:** 920 pytest tests, all passing, which a CI workflow runs on Python 3.11, 3.12 and
  3.13.

## Academic context

| | |
| --- | --- |
| Type | Graduation project for the bachelor's degree (Ijazah, B.Sc. level) in Informatics Engineering |
| Institution | Latakia University, Faculty of Informatics Engineering |
| Department | Software and Information Systems |
| Academic year | 2024/2025 |
| Team | Three students |
| Final grade | 96/100 |
| Report | 65 pages, in Arabic; not included in this repository, summarised in English in [docs/report-summary.md](docs/report-summary.md) |

## Project history

- **[v1.0](https://github.com/ibrahem2345/Hybrid-Post-Quantum-Encryption-System/releases/tag/v1.0), the graduation submission.**
  The project as it was submitted and graded is kept as this GitHub release and as the tag `v1.0`;
  `git checkout v1.0` shows that code unchanged. It used a Kyber-style KEM of its own design (not
  compatible with the standard), textbook RSA and AES-CBC without authentication, in two
  alternative pipelines.
- **Post-graduation improvements, part 1 (December 2026).** Repository cleanup, the test suite and
  the CI workflow, a benchmark and this documentation; IBM Quantum credentials read from the
  environment; a hardened file-transfer receiver; keys of 4 to 16 bits in the Shor window; and
  fixes for four defects that the new tests exposed (file-mode AES round keys, file-mode Base64
  decoding, Kyber decapsulation, inverse-QFT bit order).
- **Post-graduation improvements, part 2: cryptographic upgrade (December 2026).** The
  limitations that part 1 had documented were then removed:
  1. The Kyber-style KEM was replaced by **ML-KEM (FIPS 203), written from scratch** and verified
     against NIST's test vectors.
  2. A **hybrid X25519 + ML-KEM-768 KEM** (X-Wing) was added as a new, recommended mode.
  3. Textbook RSA was replaced by **RSA-OAEP and RSA-PSS**, and AES-CBC by **AES-256-GCM** in all
     public-key modes, with one authenticated container file instead of three loose files.
  4. A **benchmark with charts** and a **technical report** were added.

Files and Kyber keys produced by v1.0 in the public-key modes cannot be read by the current
version (RSA PEM keys still work); the [errata](docs/errata.md#compatibility-with-v10) explain how to
convert them. Every change since v1.0 is listed in
[docs/errata.md](docs/errata.md#changes-since-the-graduation-submission-v10).

## Screenshots

| Main menu | The hybrid mode in the current version |
| :---: | :---: |
| ![Main menu with the buttons Encryption, Decryption, Send/Receive Encrypted Data, Shor Attack and Close](docs/images/main-menu.png) | ![Encryption window in the mode X25519 + ML-KEM-768 + AES-GCM: file and receiver key selected, the log shows the suite, the output file and the 1120-byte hybrid ciphertext](docs/images/hybrid-kem-encryption.png) |
| **File transfer and key generation** | **Toy RSA and the three Shor attacks** |
| ![File-transfer window with file list, host and port, Send Files, Start Server, Generate Keys, progress bar and log](docs/images/file-transfer-window.png) | ![Shor attack window: toy RSA key generation and encryption on the left, the three attacks and their results on the right](docs/images/shor-attack-window.png) |

Three screenshots are figures of the project report (v1.0, Windows); the hybrid mode was captured
on Linux. All screenshots are listed in [docs/README.md](docs/README.md).

## What is implemented

| Component | Files | Implementation | Used by |
| --- | --- | --- | --- |
| ML-KEM (FIPS 203) | `Algorithms/ml_kem.py` | From scratch: NTT, sampling, encodings, K-PKE, FO transform, input checks; SHA-3 and SHAKE from `hashlib`. Passes NIST's ACVP vectors | ML-KEM and hybrid modes |
| X25519 | `Algorithms/x25519.py` | From scratch: Montgomery ladder of RFC 7748. Passes the RFC vectors | Hybrid mode |
| Hybrid KEM | `Algorithms/hybrid_kem.py` | Own code following X-Wing: X25519 + ML-KEM-768, SHA3-256 combiner. Passes the draft's vectors | Hybrid mode |
| Container and AEAD | `Algorithms/envelope.py` | Own format; AES-256-GCM and HKDF-SHA256 from the `cryptography` library | All public-key modes |
| RSA pipeline | `Algorithms/AES_Hybrid_enc.py`, `AES_Hybrid_dec.py` | Own pipeline; RSA-OAEP and RSA-PSS from the `cryptography` library | Mode `RSA-OAEP + AES-GCM (signed)` |
| ML-KEM pipeline | `Algorithms/AES_Kyber_enc.py`, `AES_Kyber_dec.py` | Own pipeline over `ml_kem.py` (ML-KEM-1024) | Mode `ML-KEM-1024 + AES-GCM` |
| Hybrid pipeline | `Algorithms/AES_XWing_enc.py`, `AES_XWing_dec.py` | Own pipeline over `hybrid_kem.py` | Mode `X25519 + ML-KEM-768 + AES-GCM (hybrid)` |
| AES-128-CBC for text | `Algorithms/AES.py`, `AESdec.py` | From scratch: key expansion, rounds, CBC, PKCS#7, Base64. Reproduces the FIPS 197 and SP 800-38A vectors | Mode `AES CBC` |
| AES-128-CBC for files | `Algorithms/AES_file.py`, `AESdec_file.py` | From scratch, a second implementation that works on files | Mode `AES CBC FILE` |
| SHA-256 | `Algorithms/sha256.py` | From scratch; equal to `hashlib` in the tests | Standalone study module |
| Textbook RSA | `Algorithms/rsa_function.py` | From scratch, no padding; the v1.0 RSA pipeline | Tests only, to show why padding is needed |
| Toy RSA | `Algorithms/rsa_module.py` | From scratch, moduli of 4 to 16 bits | Shor window |
| Classical factoring | `Algorithms/classical_shor.py` | From scratch: the classical reduction of Shor's algorithm | Shor window |
| Quantum circuit | `Algorithms/quantum_shor.py` | Own circuit built with Qiskit; runs on `qiskit-aer` or IBM Quantum | Shor window |
| Key generation | `Windows/key_files.py` | RSA-2048 from the `cryptography` library; ML-KEM-1024 and hybrid keys from the modules above | Button "Generate Keys" |
| File transfer | `Windows/send_recive.py`, `transfer_utils.py` | Own length-prefixed protocol on Python sockets | File-transfer window |
| User interface | `main.py`, `Windows/` | Tkinter, one window per task | |

## How the file encryption works

```mermaid
flowchart LR
    subgraph kem["Hybrid mode (recommended): X25519 + ML-KEM-768"]
        pk["Receiver public key<br/>ML-KEM-768 ek + X25519 pk"] --> encaps["Encapsulate<br/>ML-KEM-768 and X25519"]
        encaps --> comb["SHA3-256 combiner<br/>(X-Wing)"]
        comb --> hkdf["HKDF-SHA256<br/>suite label"]
        encaps --> ct["Hybrid ciphertext<br/>1120 bytes"]
        hkdf --> gcm["AES-256-GCM<br/>random 96-bit nonce"]
        file["Input file"] --> gcm
        ct --> hdr["Header = associated data"]
        hdr --> gcm
        gcm --> out["name.enc<br/>one container"]
    end
```

- **Hybrid KEM (X25519 + ML-KEM-768).** The sender runs both key encapsulations, combines the two
  shared secrets with SHA3-256 (binding in the X25519 ciphertext and public key, as X-Wing
  specifies) and derives the file key with HKDF. To read the file an attacker must break both
  X25519 and ML-KEM-768.
- **ML-KEM-1024.** The same, with post-quantum ML-KEM alone at its highest security category.
- **RSA (signed).** The sender signs the file with RSA-PSS, over a message that also contains the
  fingerprint of the receiver's key (so the receiver cannot forward the signed file to someone
  else under the sender's name), encrypts signature and file with AES-256-GCM, and wraps the key
  with RSA-OAEP. It is the only mode that authenticates the sender, and the only one that a
  quantum computer would break.

All three write one container: magic, version, suite, the wrapped key or KEM ciphertext, the
nonce, then the GCM ciphertext and tag. The whole header is authenticated, so a modified file,
including a modified KEM ciphertext, is rejected and nothing is written. The format and every
step are in [docs/architecture.md](docs/architecture.md#6-modes-inputs-and-output-files).

## Why post-quantum

Shor's algorithm factors integers in polynomial time on a sufficiently large fault-tolerant quantum
computer, which would break RSA. In August 2024 NIST published its first post-quantum standards:
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM, derived from CRYSTALS-Kyber),
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA) and
[FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA). NIST IR 8547,
[*Transition to Post-Quantum Cryptography Standards*](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf),
sets out a timeline in which quantum-vulnerable public-key algorithms such as RSA are deprecated
after 2030 and disallowed after 2035. This project studies both sides of that transition at the
scale of a student project: an RSA-based design of the kind that is to be replaced, a lattice KEM
of the kind that replaces it, and the attack that motivates the change. The transition in practice
is hybrid: TLS 1.3 clients and servers such as current browsers and Cloudflare negotiate the group
X25519MLKEM768, which pairs X25519 with ML-KEM-768 so that a flaw in either one alone does not
expose the traffic. The hybrid mode of this project uses the same pair.

## Getting started

**Prerequisites**

- Python 3.13 to run the application. The tests and the benchmark also run on Python 3.11 and
  3.12, but the windows did not work with the CPython 3.11 and 3.12 builds that were tried (last
  item of [Security notes and known limitations](#security-notes-and-known-limitations)). The
  changes made after v1.0 were tested on Linux only, not on Windows, where the screenshots were
  taken.
- Tkinter. It is included in the python.org installers for Windows and macOS; on Debian or Ubuntu
  install it with `sudo apt install python3-tk`. The test suite and the benchmark run without it.
- Optional: the [Cairo](https://fonts.google.com/specimen/Cairo) font, which `CONFIG.py` requests.
  Without it Tk falls back to a default font.

**Install and run**

```bash
git clone https://github.com/ibrahem2345/Hybrid-Post-Quantum-Encryption-System.git
cd Hybrid-Post-Quantum-Encryption-System
python -m venv .venv               # python3 if your system has no "python" command
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

The application creates its folders `Keys/`, `Encrypted Files/`, `Decrypted Files/` and
`Received Files/` in the directory it is started from. All four are listed in `.gitignore`.

**Walkthrough: the hybrid mode between a sender and a receiver**

The main menu keeps one window open at a time: close the current window before choosing another
entry, otherwise the menu button only brings the open window to the front.

1. The receiver opens *Send/Receive Encrypted Data*, clicks *Generate Keys* and chooses
   *X25519 + ML-KEM-768*. This writes `Keys/Hybrid/hybrid_private.key` (keep it secret) and
   `Keys/Hybrid/hybrid_public.key`, which the receiver gives to the sender. The receiver then
   clicks *Start Server* and keeps this window open until the file has arrived; a transfer that
   arrives after it was closed is lost without a message.
2. The sender opens *Encryption*, selects `X25519 + ML-KEM-768 + AES-GCM (hybrid)`, chooses the
   file and the receiver's `hybrid_public.key`, and clicks *Encrypt*. For `report.pdf` the result
   is the single file `Encrypted Files/report_Hybrid/report.pdf.enc`.
3. The sender opens *Send/Receive Encrypted Data* again, adds the `.enc` file, enters the
   receiver's host and port (default 5001) and clicks *Send Files*. The file arrives in
   `Received Files/transfer_<date>_<time>/`.
4. The receiver opens *Decryption*, selects the same mode, chooses the received `.enc` file and
   their `hybrid_private.key`, and clicks *Decrypt*. The plaintext is written to
   `Decrypted Files/report.pdf` only if the file is authentic.

**The other public-key modes** work the same way. `ML-KEM-1024 + AES-GCM` uses the keys
`Keys/ML-KEM/ml_kem_1024_*.key`. `RSA-OAEP + AES-GCM (signed)` needs an RSA key pair on *both*
sides (`Keys/Rsa/private_key.pem` and `public_key.pem`): the sender chooses the receiver's public
key and their own private key, the receiver their own private key and the sender's public key, and
decryption succeeds only if the sender's signature is valid.

To try both roles on one computer, start the application from two working directories (existing
key files are never overwritten), or use one instance and one key pair for both roles; *Start
Server* and *Send Files* then run in the same file-transfer window.

**Without the GUI.** The algorithm modules can be called directly, for example:

```python
from Algorithms import hybrid_kem, ml_kem
from Algorithms.classical_shor import classical_shor

ek, dk = ml_kem.keygen(ml_kem.ML_KEM_768)              # FIPS 203 key pair (1184, 2400 bytes)
shared, ciphertext = ml_kem.encaps(ek, ml_kem.ML_KEM_768)
assert ml_kem.decaps(dk, ciphertext, ml_kem.ML_KEM_768) == shared

seed, public = hybrid_kem.keygen()                    # X25519 + ML-KEM-768 (X-Wing)
shared, ciphertext = hybrid_kem.encaps(public)        # 1120-byte ciphertext
assert hybrid_kem.decaps(seed, ciphertext) == shared

print(classical_shor(3233))   # 3233 = 53 x 61, classical period finding with random bases
```

## The Shor demonstration

The *Shor Attack* window generates a toy RSA key of 4 to 16 bits, encrypts a short message with it
and then recovers the two prime factors of the modulus in one of three ways.

| Attack | What runs | Largest key the window accepts |
| --- | --- | --- |
| Classical Shor Attack | Random base, period of `a^x mod n` found by trying every exponent, factors from two gcds; at most five bases | 16 bits |
| Simulated Shor Attack | Qiskit circuit of `3 * ceil(log2 n)` qubits on the local Aer simulator, 8192 shots | 8 bits (24 qubits) |
| IBM Hardware Shor | The same circuit on the least busy IBM Quantum backend, 4096 shots | 9 bits (27 qubits; the limit is 29) |

- **What the circuit is.** It is a simplified demonstration, as the report itself states. The
  controlled modular multiplication of Shor's algorithm is replaced by CNOT gates that XOR the bits
  of `a^(2^i) mod n` into the work register, so it is not the order-finding circuit of Shor's
  algorithm; the correction of the inverse QFT, which v1.0 applied in reversed bit order, does not
  change that. Every candidate period read from the measurements is checked classically before it
  is used, so a returned factorisation is always correct.
- **What a successful simulated attack shows.** On the simulator the current code factored 15, 21,
  35, 77 and 143 in all 262 runs. This reflects the classical post-processing (the ten most
  frequent outcomes, small multiples of each candidate, up to 20 bases) rather than the circuit:
  with the measured bit strings replaced by uniformly random ones, the same code factored these
  moduli in 999 of 1000 runs
  ([details](docs/errata.md#defect-4-the-inverse-qft-was-applied-in-reversed-bit-order)).
- **The classical attack can give up.** It tries at most five random bases; in a measurement this
  was not enough for 19 of 3000 random 16-bit keys. The attack can simply be started again.
- **Why the simulator stops at 8 bits.** Every further key bit multiplies the size of the state
  vector by eight; the measurements behind the limit are in
  [docs/architecture.md](docs/architecture.md#9-shor-attack-window). Larger keys get a message that
  points to the classical attack.
- **IBM Quantum credentials** are read from the environment, not from the source code:

  ```bash
  export IBM_QUANTUM_TOKEN="<your API key>"        # PowerShell: $env:IBM_QUANTUM_TOKEN = "<your API key>"
  export IBM_QUANTUM_INSTANCE="<instance name>"    # optional, the default is "college"
  python main.py
  ```

  If the connection to IBM Quantum fails, `quantum_shor` prints `Fallback to simulator` on the
  console and continues on the local simulator, while the window still labels the outcome
  "IBM Quantum result". Check the console before reading a result as a hardware result.

## Tests and continuous integration

```bash
pip install -r requirements-dev.txt
pytest                  # whole suite, about 15 seconds
pytest -m "not slow"    # skips the 12 tests that simulate quantum circuits
```

The suite has 920 tests. All of them pass, and nothing is skipped on Linux with current
dependencies. It needs neither a display nor Tkinter, and no test contacts IBM Quantum. The
[CI workflow](.github/workflows/tests.yml) runs it on Python 3.11, 3.12 and 3.13.

Reference points:

- **ML-KEM:** NIST's ACVP vectors for FIPS 203, all 240 test cases over the three parameter sets,
  including modified ciphertexts and invalid keys; OpenSSL's ML-KEM as an independent oracle in
  both directions; the NTT against schoolbook multiplication modulo `X^256 + 1`.
- **X25519 and the hybrid KEM:** the vectors of RFC 7748 and of the X-Wing draft.
- **File pipelines:** containers opened with independent code, and a modification of every field
  rejected.
- **AES and SHA-256:** FIPS 197, SP 800-38A and NIST's example digests.
- **File transfer:** hostile headers, path traversal, truncated streams and crafted ZIP archives.

The three public-key modes and the key dialog were also driven end to end in the real windows under
Xvfb. [tests/README.md](tests/README.md) describes each of the 16 test modules.

## Verification results

`python benchmarks/verify_conformance.py` reruns every correctness check and writes a report with
the environment it ran in; the recorded run is [benchmarks/VERIFICATION.md](benchmarks/VERIFICATION.md)
(5 December 2026, CPython 3.13.18, OpenSSL 4.0.2, Linux x86_64, Intel Xeon at 2.10 GHz).

| Check | Passed | Failed |
| --- | ---: | ---: |
| pytest suite, 16 test modules | 920 | 0 |
| NIST ACVP vectors for ML-KEM (FIPS 203): key generation 75, encapsulation 75, decapsulation 30 (15 with modified ciphertexts), key checks 60 | 240 | 0 |
| X-Wing vectors of the hybrid KEM | 3 | 0 |
| RFC 7748 vectors of X25519, including 1000 iterations | 3 | 0 |
| ML-KEM-768 and ML-KEM-1024 against OpenSSL, 500 random trials of 4 checks each: same public key from the same seed, decapsulation in both directions, same rejection key | 4000 | 0 |
| ML-KEM-512, -768 and -1024 against kyber-py, an independent Python implementation: same keys and ciphertexts, 100 trials of 2 checks each | 600 | 0 |
| X25519 against OpenSSL, 500 random key pairs | 500 | 0 |
| Hybrid KEM, 100 random round trips | 100 | 0 |

The three public-key modes and the key dialog were also run end to end in the real windows (Linux,
Tk 9.0), and the CI workflow runs the test suite on Python 3.11, 3.12 and 3.13 for every change.

## Benchmarks

`python benchmarks/bench_kem.py` measures key establishment for RSA, X25519, ML-KEM and the hybrid
KEM, in OpenSSL's compiled code (through the `cryptography` library) and in this project's Python
([what it measures](benchmarks/README.md), [full results](benchmarks/RESULTS.md),
[raw data](benchmarks/results.json)). One run on 5 December 2026: CPython 3.13.18, `cryptography`
50.0.1 with OpenSSL 4.0.2, Linux x86_64, Intel Xeon at 2.10 GHz with 4 logical CPUs, median of 21
runs per operation:

![Time per operation for each scheme on a log scale. In OpenSSL, ML-KEM-768 takes about 0.1 ms for key generation and 0.02 to 0.04 ms to encapsulate and decapsulate, while RSA-2048 needs 36 ms to generate a key and 0.4 ms to unwrap. This project's Python ML-KEM takes 3 to 10 ms per operation.](docs/images/bench-time.png)

![Public key and ciphertext size in bytes: RSA-2048 294 and 256, RSA-3072 422 and 384, X25519 32 and 32, ML-KEM-512 800 and 768, ML-KEM-768 1184 and 1088, ML-KEM-1024 1568 and 1568, hybrid X25519 + ML-KEM-768 1216 and 1120.](docs/images/bench-sizes.png)

| Scheme (OpenSSL) | Key generation | Encapsulate / wrap | Decapsulate / unwrap | Public key | Ciphertext |
| --- | ---: | ---: | ---: | ---: | ---: |
| RSA-2048 (OAEP) | 36.0 ms | 0.028 ms | 0.41 ms | 294 B | 256 B |
| RSA-3072 (OAEP) | 222 ms | 0.057 ms | 0.98 ms | 422 B | 384 B |
| X25519 | 0.041 ms | 0.090 ms | 0.039 ms | 32 B | 32 B |
| ML-KEM-768 | 0.098 ms | 0.035 ms | 0.035 ms | 1184 B | 1088 B |
| ML-KEM-1024 | 0.222 ms | 0.048 ms | 0.045 ms | 1568 B | 1568 B |

| This project (pure Python) | Key generation | Encapsulate | Decapsulate |
| --- | ---: | ---: | ---: |
| ML-KEM-768 | 3.7 ms | 4.8 ms | 6.0 ms |
| ML-KEM-1024 | 5.4 ms | 6.5 ms | 7.6 ms |
| X25519 + ML-KEM-768 (hybrid) | 4.8 ms | 7.4 ms | 11.8 ms |

**What the numbers show.** ML-KEM is not slower than RSA: in OpenSSL it generates keys about 370
times faster than RSA-2048 and decapsulates about 12 times faster than RSA-2048 unwraps, at a
higher security level (RSA-2048 is about 112-bit classical security and broken by a large quantum
computer). The price of post-quantum security is **size**: an ML-KEM-768 public key plus
ciphertext is about 2.3 KB against 550 bytes for RSA-2048 and 64 bytes for X25519. The hybrid KEM
adds only 64 bytes and one X25519 operation to ML-KEM-768. This project's readable Python is 25 to
170 times slower than OpenSSL, which is still fast enough for the application: encrypting a 1 MiB
file takes about 10 ms in the hybrid mode and 45 ms in the RSA mode, most of which is the
`cryptography` library loading and checking the RSA private key (about 40 ms).

## Security notes and known limitations

This software was written to learn and to demonstrate. It has not been audited, it is not constant
time, and it must not be used to protect real data. Specifically:

**Side channels.** The from-scratch ML-KEM, X25519 and AES use Python integers, table lookups and
data-dependent branches. Timing leaks secrets; real implementations of FIPS 203 must be constant
time. Conformance to the test vectors says nothing about side-channel resistance.

**The KEM modes do not authenticate the sender.** Anyone who has the receiver's public key can
produce a file that decrypts correctly (`test_known_limitation_kem_modes_do_not_authenticate_the_sender`).
Only the RSA mode signs, and RSA signatures are not quantum-safe; a post-quantum signature
(ML-DSA, FIPS 204) is the natural next step.

**The hybrid mode follows X-Wing, an Internet-Draft.** Its test vectors are reproduced, but the
draft may still change. The ML-KEM-1024 mode uses ML-KEM alone.

**Keys are handled openly.** Private keys, including the hybrid seed, are written to `Keys/` without
password protection. The logs show digests and sizes but no longer any key.

**The Shor circuit is not Shor's order-finding circuit**, and the success rate of the simulated
attack reflects classical post-processing; see [The Shor demonstration](#the-shor-demonstration).

**The stand-alone AES modes.** `AES CBC` and `AES CBC FILE` demonstrate the project's own AES-128-CBC
and are unauthenticated, with a user-supplied IV; use the public-key modes to protect files.

**The file-transfer channel is plain TCP.**

- There is no peer authentication and the stream is not encrypted, so confidentiality depends
  entirely on the files having been encrypted beforehand (they are authenticated, so tampering in
  transit is detected on decryption). The server listens on all network interfaces, handles one
  connection at a time without a timeout, and cannot be stopped from the window.
- The receiver validates what it is sent (plain archive name, sizes of at most 4 GiB, no transfer
  into a folder that already exists, every archive member inside the destination folder; see
  [docs/architecture.md](docs/architecture.md#4-file-transfer-over-tcp)).

**Implementation.** Files are read into memory as a whole. The windows were last checked on Linux
with CPython 3.13 and Tk 9.0; the changes made after v1.0 were not tested on Windows.

## Project structure

```text
.
├── main.py                 Main menu; opens the four windows
├── CONFIG.py               Window size, fonts, network defaults
├── Algorithms/
│   ├── ml_kem.py, x25519.py, hybrid_kem.py     From-scratch ML-KEM, X25519 and the hybrid KEM
│   ├── envelope.py                             Container format, AES-256-GCM, HKDF
│   ├── AES_Hybrid_*.py, AES_Kyber_*.py, AES_XWing_*.py   RSA, ML-KEM and hybrid file pipelines
│   ├── AES*.py, sha256.py                      From-scratch AES-128-CBC and SHA-256
│   ├── Kyber_module.py, rsa_function.py        v1.0 names over ML-KEM; textbook RSA for the tests
│   └── rsa_module.py, classical_shor.py, quantum_shor.py   Shor demonstration
├── Windows/
│   ├── encryption.py, encryption_forms.py      Encryption window and its five forms
│   ├── decryption.py, decryption_forms.py      Decryption window and its five forms
│   ├── send_recive.py, key_files.py            File-transfer window and key generation
│   ├── transfer_utils.py                       Transfer protocol and validation, no Tkinter
│   └── attack_gui.py                           Shor attack window
├── tests/                  pytest suite (16 test modules) and the NIST / X-Wing test vectors
├── benchmarks/             bench_kem.py, verify_conformance.py and their recorded results
├── docs/                   Technical report, architecture, report summary, errata, images
├── .github/workflows/      CI: pytest on Python 3.11, 3.12 and 3.13
└── requirements.txt, requirements-dev.txt, pytest.ini, LICENSE
```

## Roadmap

- Sender authentication with a post-quantum signature (ML-DSA, FIPS 204), ideally hybrid with
  Ed25519, so that no mode depends on RSA.
- Constant-time arithmetic for the from-scratch ML-KEM, or a clear split between the study code and
  a vetted implementation (for example OpenSSL's ML-KEM) for actual use.
- Authenticate and encrypt the transfer channel, and make it possible to stop the server.
- Streaming encryption for large files instead of reading them into memory.
- Implement real modular multiplication in the Shor circuit and add a noise model.

## Licence

Released under the [MIT License](LICENSE).
