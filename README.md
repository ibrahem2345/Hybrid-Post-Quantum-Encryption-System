# Hybrid Post-Quantum Encryption System

[![tests](https://github.com/ibrahem2345/Hybrid-Post-Quantum-Encryption-System/actions/workflows/tests.yml/badge.svg)](https://github.com/ibrahem2345/Hybrid-Post-Quantum-Encryption-System/actions/workflows/tests.yml)
![Python 3.11 | 3.12 | 3.13](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A Python desktop application (Tkinter) for studying how classical and post-quantum cryptography fit
together in a file-protection tool. It encrypts files with two hybrid schemes, RSA + AES (with an
RSA signature of the file) and a Kyber-style KEM + AES (no signature), sends them over TCP, and
shows why the move to post-quantum algorithms matters by factoring small RSA moduli with a
demonstration of Shor's algorithm: classically, on a quantum-circuit simulator and, optionally, on
IBM Quantum hardware.

"Hybrid" means *hybrid encryption* here: an asymmetric mechanism (an RSA key wrap or a KEM) protects
the key of a symmetric cipher, which encrypts the data. The two pipelines are alternatives; they
are not combined into a classical plus post-quantum key exchange in which both would have to be
broken.

**This is an educational project and must not be used to protect real data.** Several primitives
were written from scratch in order to learn how they work. Where the code claims to follow a
standard it is tested against published vectors, and where it does not follow one, the difference
is listed under [Security notes and known limitations](#security-notes-and-known-limitations).

## At a glance

- **Written from scratch:** AES-128-CBC (key schedule, rounds, PKCS#7, Base64), SHA-256, a
  Kyber-style lattice KEM (kyber512, kyber768 and kyber1024 parameters), textbook RSA signing and
  key wrapping, a toy RSA with 4 to 16-bit keys, and both parts of the Shor demonstration.
- **Two file pipelines:** sign-then-encrypt with RSA-2048 and AES-128-CBC, and key encapsulation
  with the Kyber-style KEM followed by AES-256-CBC.
- **Shor demonstration:** toy RSA keys are factored by classical period finding (up to 16 bits), or
  with a simplified Qiskit circuit (Aer simulator up to 8 bits, or IBM Quantum hardware) whose
  measurements are post-processed and verified classically.
- **File transfer** over TCP between two instances, with a receiver that validates what it is sent.
- **Tested:** 588 pytest tests, all passing, which a CI workflow runs on Python 3.11, 3.12 and
  3.13. They include the FIPS 197 and SP 800-38A vectors for AES and NIST's example digests for
  SHA-256. Writing them exposed four defects in the original code, which have been fixed.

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
  `git checkout v1.0` shows that code unchanged.
- **After graduation (December 2026).** The authors continued the work: repository cleanup, the
  test suite and the CI workflow, the benchmark and this documentation; IBM Quantum credentials
  read from the environment instead of the source code; a hardened file-transfer receiver; keys of
  4 to 16 bits in the Shor window (v1.0 stopped at 12); and fixes for four defects that the new
  tests exposed in the algorithm code:
  1. The file-mode cipher added its round keys in transposed order, so its output was not AES-128.
  2. The file-mode Base64 decoder failed without `=` padding, which hit one third of all file sizes.
  3. Kyber decapsulation accepted re-encoded variants of a ciphertext as the original.
  4. The inverse QFT of the Shor circuit was applied in reversed bit order.

The code in `Algorithms/` therefore differs from the submitted version in four of its fourteen
modules: by these fixes, one removed function that was never called, the IBM Quantum instance
name read from an environment variable, and corrected comments in `Kyber_module.py`. Because of
the first fix, files encrypted in the mode `AES CBC FILE` by v1.0 cannot be decrypted by the
current version. Every change is described in
[docs/errata.md](docs/errata.md#changes-since-the-graduation-submission-v10).

## Screenshots

| Main menu | RSA + AES encryption of a file (mode `AES CBC HYBRID`) |
| :---: | :---: |
| ![Main menu with the buttons Encryption, Decryption, Send/Receive Encrypted Data, Shor Attack and Close](docs/images/main-menu.png) | ![Encryption window after an RSA + AES run: the log shows the output folder, the AES key, the SHA-256 digest and the signature](docs/images/hybrid-encryption-result.png) |
| **File transfer and key generation** | **Toy RSA and the three Shor attacks** |
| ![File-transfer window with file list, host and port, Send Files, Start Server, Generate Keys, progress bar and log](docs/images/file-transfer-window.png) | ![Shor attack window: toy RSA key generation and encryption on the left, the three attacks and their results on the right](docs/images/shor-attack-window.png) |

The screenshots are figures of the project report and were taken on Windows. All seven are listed
in [docs/README.md](docs/README.md).

## What is implemented

| Component | Files | Implementation | Used by |
| --- | --- | --- | --- |
| AES-128-CBC for text | `Algorithms/AES.py`, `AESdec.py` | From scratch: key expansion, rounds, CBC, PKCS#7, Base64. Reproduces the FIPS 197 and SP 800-38A vectors | Mode `AES CBC` |
| AES-128-CBC for files | `Algorithms/AES_file.py`, `AESdec_file.py` | From scratch, a second implementation of the same cipher that works on files. Reproduces the FIPS 197 example and matches the `cryptography` library | Mode `AES CBC FILE` |
| RSA + AES pipeline | `Algorithms/AES_Hybrid_enc.py`, `AES_Hybrid_dec.py` | Own pipeline logic; AES-128-CBC, PKCS#7, SHA-256 and PEM parsing from the `cryptography` library | Mode `AES CBC HYBRID` |
| Textbook RSA | `Algorithms/rsa_function.py` | From scratch: sign, verify, wrap and unwrap as bare modular exponentiation, no padding | RSA + AES pipeline |
| Kyber-style KEM | `Algorithms/Kyber_module.py` | From scratch on numpy arrays, with SHA-3 and SHAKE from `hashlib`. Not compatible with ML-KEM | Kyber + AES pipeline, key generation |
| Kyber + AES pipeline | `Algorithms/AES_Kyber_enc.py`, `AES_Kyber_dec.py` | Own pipeline logic; AES-256-CBC and PKCS#7 from the `cryptography` library | Mode `AES CBC KYBER` |
| SHA-256 | `Algorithms/sha256.py` | From scratch; equal to `hashlib` in the tests | Standalone study module, not imported by the application |
| Toy RSA | `Algorithms/rsa_module.py` | From scratch, moduli of 4 to 16 bits, one integer per character | Shor window |
| Classical factoring | `Algorithms/classical_shor.py` | From scratch: the classical reduction of Shor's algorithm with brute-force period finding | Shor window |
| Quantum circuit | `Algorithms/quantum_shor.py` | Own circuit built with Qiskit; runs on `qiskit-aer` or on IBM Quantum through `qiskit-ibm-runtime` | Shor window |
| Key generation | `Windows/send_recive.py` | RSA-2048 key pair from the `cryptography` library; Kyber-style key pair (kyber1024 parameters) from `Kyber_module.py` | Button "Generate Keys" |
| File transfer | `Windows/send_recive.py`, `transfer_utils.py` | Own length-prefixed protocol on Python sockets, files packed as one ZIP archive | File-transfer window |
| User interface | `main.py`, `Windows/` | Tkinter, one window per task | |

## How the two pipelines work

```mermaid
flowchart LR
    subgraph rsa["AES CBC HYBRID - RSA + AES-128-CBC, sign then encrypt"]
        r_file["Input file"] --> r_hash["SHA-256 digest"]
        r_hash --> r_sign["RSA signature<br/>sender private key"]
        r_sign --> r_pack["Signature length,<br/>signature, file"]
        r_file --> r_pack
        r_pack --> r_aes["AES-128-CBC<br/>PKCS7 padding"]
        r_key["16-byte AES key"] --> r_aes
        r_key --> r_wrap["RSA key wrap<br/>receiver public key"]
        r_aes --> r_enc["name.enc"]
        r_wrap --> r_kenc["name.key.enc"]
    end
    subgraph kyber["AES CBC KYBER - Kyber-style KEM + AES-256-CBC"]
        k_pk["Receiver public key"] --> k_encap["Encapsulate<br/>kyber1024 parameters"]
        k_encap --> k_ss["32-byte shared secret"]
        k_encap --> k_ct["name.ct"]
        k_file["Input file"] --> k_aes["AES-256-CBC<br/>PKCS7 padding"]
        k_ss --> k_aes
        k_aes --> k_enc["name.enc"]
    end
```

- **RSA + AES.** The sender signs the SHA-256 digest of the file with their RSA private key,
  encrypts signature and file together under an AES key, and wraps that key with the receiver's RSA
  public key. The receiver unwraps the key, decrypts, and verifies the signature with the sender's
  public key; if verification fails, an error is raised and no file is written.
- **Kyber + AES.** The sender encapsulates to the receiver's public key. The resulting 32-byte
  shared secret is used directly as the AES-256 key, and the KEM ciphertext travels with the file.
  The receiver decapsulates and decrypts. There is no signature in this pipeline.

Both pipelines also store the IV (`name.iv`), and every output file is Base64 text. Step-by-step
descriptions and sequence diagrams are in [docs/architecture.md](docs/architecture.md).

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
of the kind that replaces it, and the attack that motivates the change.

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

**Walkthrough: RSA + AES between a sender and a receiver**

The main menu keeps one window open at a time: close the current window before choosing another
entry, otherwise the menu button only brings the open window to the front.

1. Both parties open *Send/Receive Encrypted Data*, click *Generate Keys* and answer *Yes* (RSA).
   This writes `Keys/Rsa/private_key.pem` and `Keys/Rsa/public_key.pem`. They exchange the public
   key files. The receiver then clicks *Start Server* and keeps this window open until the files
   have arrived; a transfer that arrives after it was closed is lost without a message.
2. The sender opens *Encryption*, selects `AES CBC HYBRID`, chooses the file, the receiver's
   `public_key.pem` and their own `private_key.pem`, clicks *Generate* for the key and for the IV,
   then *Encrypt*. For `report.pdf` the result is the folder `Encrypted Files/report/` with
   `report.pdf.enc`, `report.pdf.key.enc` and `report.pdf.iv`.
3. The sender opens *Send/Receive Encrypted Data* again, adds the three files, enters the
   receiver's host and port (default 5001) and clicks *Send Files*. The files arrive in
   `Received Files/transfer_<date>_<time>/`.
4. The receiver opens *Decryption*, selects `AES CBC HYBRID`, chooses the received `.enc` file,
   their own `private_key.pem` and the sender's `public_key.pem`, and clicks *Decrypt*. The
   plaintext is written to `Decrypted Files/report.pdf` after the signature has been verified.

**Walkthrough: Kyber + AES.** Only the receiver needs a key pair: *Generate Keys*, answer *No*
(Kyber), which writes `Keys/Kyber/kyber_private.key` and `Keys/Kyber/kyber_public.key`. The sender
selects `AES CBC KYBER`, chooses the file and the receiver's `kyber_public.key`, generates an IV
and clicks *Encrypt*; the result is `Encrypted Files/report_Kyber/` with `report.pdf.enc`,
`report.pdf.ct` and `report.pdf.iv`. After the transfer the receiver selects `AES CBC KYBER` in the
*Decryption* window, chooses the `.enc` file and their `kyber_private.key`, and gets
`Decrypted Files/report.pdf`.

To try both roles on one computer, start the application from two working directories (existing
key files are never overwritten), or use one instance and one key pair for both roles, as in the
screenshots; *Start Server* and *Send Files* then run in the same file-transfer window.

**Without the GUI.** The algorithm modules can be called directly, for example:

```python
from Algorithms.AES import aes_encrypt
from Algorithms.AESdec import aes_decrypt
from Algorithms.classical_shor import classical_shor
from Algorithms.quantum_shor import quantum_shor

key, iv = "0123456789abcdef", "fedcba9876543210"      # 16 characters each
ciphertext = aes_encrypt("attack at dawn", key, iv)   # Base64 of AES-128-CBC
print(ciphertext, "->", aes_decrypt(ciphertext, key, iv))
print(classical_shor(3233))   # 3233 = 53 x 61, classical period finding with random bases
print(quantum_shor(15))       # 15 = 3 x 5, Qiskit circuit on the local Aer simulator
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
pytest                  # whole suite, about 10 seconds
pytest -m "not slow"    # skips the 12 tests that simulate quantum circuits
```

The suite has 588 tests at the time of writing. All of them pass, there are no expected failures,
and nothing is skipped on Linux (one test is skipped where symbolic links cannot be created). It
needs neither a display nor Tkinter, so it does not open the windows, and no test contacts IBM
Quantum. The [CI workflow](.github/workflows/tests.yml) runs it on Python 3.11, 3.12 and 3.13.

Reference points are the FIPS 197 and SP 800-38A vectors, NIST's example digests for SHA-256, the
`cryptography` library and `hashlib`; the file transfer is tested with hostile headers, path
traversal, truncated streams and crafted ZIP archives. Tests named `test_known_limitation_*`,
`test_known_deviation_*` and `test_known_simplification_*` pin down the weaknesses listed below.
[tests/README.md](tests/README.md) describes each of the 12 test modules.

## Benchmarks

`python benchmarks/bench_kem.py` times the building blocks and prints a Markdown report
([what it measures](benchmarks/README.md)); the full output of one run is in
[benchmarks/RESULTS.md](benchmarks/RESULTS.md). Medians from that run (CPython 3.13, 4 virtual CPUs
at 2.3 GHz; 30 runs per scheme, 5 per AES implementation):

| Scheme | Key generation | Encapsulate / wrap | Decapsulate / unwrap | Public key | Ciphertext / wrapped key |
| --- | ---: | ---: | ---: | ---: | ---: |
| RSA-2048: library key generation, textbook wrap and unwrap | 33.5 ms | 0.098 ms | 19.5 ms | 294 bytes (DER) | 256 bytes |
| Kyber-style KEM, kyber512 parameters | 7.45 ms | 10.6 ms | 14.0 ms | 800 bytes | 1152 bytes |
| Kyber-style KEM, kyber768 parameters | 15.2 ms | 20.0 ms | 24.7 ms | 1184 bytes | 1536 bytes |
| Kyber-style KEM, kyber1024 parameters (used by the application) | 26.7 ms | 33.0 ms | 39.3 ms | 1568 bytes | 1920 bytes |

| AES-128-CBC on a 32 KiB buffer | Encrypt | Decrypt | Same ciphertext as the library |
| --- | ---: | ---: | --- |
| This project, text mode | 0.066 MB/s | 0.036 MB/s | yes |
| This project, file mode | 0.067 MB/s | 0.036 MB/s | yes |
| `cryptography` library | 1394 MB/s | 3715 MB/s | reference |

**How to read these numbers.** They describe this repository's educational code on one machine.
The Kyber-style KEM and the project's AES run as interpreted Python loops written for readability,
while the RSA row runs compiled code (OpenSSL key generation and CPython's built-in `pow`). The
tables are therefore not a comparison of RSA, ML-KEM or AES as algorithms, and the RSA key
generation time varies noticeably from run to run.

## Security notes and known limitations

This software was written to learn and to demonstrate. It has not been audited, it is not constant
time, and it must not be used to protect real data. Specifically:

**The Kyber-style KEM is not ML-KEM (FIPS 203).**

- Polynomials are multiplied with a plain 256-point NTT, that is, modulo `X^256 - 1`; FIPS 203
  works modulo `X^256 + 1`. This is more than an incompatibility: because `X^256 - 1` is divisible
  by `X - 1` and `X + 1`, the public key yields low-noise equations for the coefficient sums of the
  secret polynomials
  ([errata, item 5](docs/errata.md#5-kyber-status-of-the-standard-and-deviations-from-it)).
- The public matrix is sampled by reducing 16-bit values modulo `q = 3329`, which is slightly
  biased; FIPS 203 uses rejection sampling.
- Ciphertext coefficients are compressed but stored in 12 bits each: 1920 bytes at the kyber1024
  parameters against 1568 bytes for ML-KEM-1024.
- Seeds and the shared secret are derived with SHA3-256 and SHAKE-256 in an arrangement of the
  module's own, and the lengths and coefficient ranges of keys and ciphertexts are not validated.
- It therefore cannot interoperate with ML-KEM, known-answer tests against the standard are not
  possible, and no security level is claimed for it. The tests show only that key generation,
  encapsulation and decapsulation agree for all three parameter sets and that a modified
  ciphertext (flipped bit, truncation, appended bytes, a coefficient stored as its value plus
  `q`) yields a different secret (implicit rejection).

**RSA is textbook RSA.** `rsa_function.py` signs and wraps with bare modular exponentiation,
without OAEP or PSS. The key wrap is deterministic and multiplicatively homomorphic, and two
signatures multiply into a valid signature of the product of their digests; the tests named
`test_known_limitation_*` demonstrate each property. The toy RSA of the Shor window (4 to 16 bits,
one character at a time) is only a factoring target.

**Symmetric encryption is unauthenticated.**

- All modes use AES-CBC without a MAC; no AEAD mode is offered. In the RSA pipeline integrity
  rests on the signature inside the ciphertext, which is checked only after decryption.
- The Kyber pipeline has no sender authentication and no integrity protection. A modified `.enc`
  file decrypts without an error unless the change happens to break the padding, and a wrong
  private key is noticed only through the padding check, which a random key passes about once in
  256 attempts.
- The IV is supplied by the user or by a *Generate* button; reuse is not prevented.

**Keys are handled openly.** Private keys are written to `Keys/` without password protection.
After every encryption and decryption the log panel shows the AES key (RSA pipeline) or the session
key derived by the KEM (Kyber pipeline) in hexadecimal, as in the screenshot above. That suits a
teaching tool that visualises each step, and nothing else.

**The Shor circuit is not Shor's order-finding circuit**, and the success rate of the simulated
attack reflects classical post-processing; see [The Shor demonstration](#the-shor-demonstration).

**The file-transfer channel is plain TCP.**

- There is no peer authentication and the stream is not encrypted, so confidentiality depends
  entirely on the files having been encrypted beforehand. The server listens on all network
  interfaces, handles one connection at a time without a timeout, and cannot be stopped from the
  window.
- The receiver validates what it is sent (plain archive name, sizes of at most 4 GiB, no transfer
  into a folder that already exists, every archive member inside the destination folder; see
  [docs/architecture.md](docs/architecture.md#4-file-transfer-over-tcp)), but any peer that can
  reach the port can still deliver files within those limits.

**Implementation.**

- Nothing is constant time: the from-scratch code uses table lookups, Python integers and
  data-dependent branches, and there are no side-channel countermeasures.
- Files are read into memory as a whole, and the from-scratch AES processes 0.04 to 0.07 MB/s.
- The windows update their widgets from worker threads, as in v1.0. On Linux this worked with
  CPython 3.13 and Tk 9.0 in a complete walkthrough of all four windows. With standalone CPython
  3.11 and 3.12 builds that bundle Tcl/Tk 9.0 (as installed by `uv`), *Encrypt* and the Shor
  attacks showed no result, and *Decrypt* and *Start Server* ended the application with a
  segmentation fault. Tcl/Tk 8.6 was not tested.

## Project structure

```text
.
├── main.py                 Main menu; opens the four windows
├── CONFIG.py               Window size, fonts, network defaults
├── Algorithms/             The 14 modules of the table "What is implemented"
├── Windows/
│   ├── encryption.py, encryption_forms.py      Encryption window and its four forms
│   ├── decryption.py, decryption_forms.py      Decryption window and its four forms
│   ├── send_recive.py                          File-transfer window and key generation
│   ├── transfer_utils.py                       Transfer protocol and validation, no Tkinter
│   └── attack_gui.py                           Shor attack window
├── tests/                  pytest suite (12 test modules)
├── benchmarks/             bench_kem.py and the results of one run
├── docs/                   Architecture, report summary, errata and changes, screenshots
├── .github/workflows/      CI: pytest on Python 3.11, 3.12 and 3.13
└── requirements.txt, requirements-dev.txt, pytest.ini, LICENSE
```

## Roadmap

Next steps that follow from the limitations above (the recommendations of the project report are
listed in [docs/report-summary.md](docs/report-summary.md)):

- Bring the KEM to FIPS 203 conformance (negacyclic NTT, rejection sampling, `du`/`dv`-bit
  encoding, the standard's hashing and input checks) and verify it with known-answer tests.
- Replace the textbook RSA signature with ML-DSA (FIPS 204), and use OAEP and PSS where RSA stays.
- Replace CBC with an AEAD mode such as AES-GCM, and authenticate the sender in the Kyber pipeline.
- Authenticate and encrypt the transfer channel, and make it possible to stop the server.
- Hand all widget updates to the main thread, so that the windows do not depend on the Python and
  Tk versions.
- Implement real modular multiplication in the Shor circuit and add a noise model.

## Licence

Released under the [MIT License](LICENSE).
