# Errata: report versus code, and changes since v1.0

This document has two parts:

- [Differences between the report and the code](#differences-between-the-report-and-the-code)
  compares the project report (summarised in [report-summary.md](report-summary.md))
  with the code as it is now.
- [Changes since the graduation submission (v1.0)](#changes-since-the-graduation-submission-v10)
  lists what was changed in the code after the project was submitted,
  including four defects that the test suite exposed and that were then fixed.

Every entry was checked against the source code. Files, functions and line
numbers are given so that each entry can be checked again; line numbers refer
to the current code unless v1.0 is named. Figures described as measured come
from running the code: on the Aer simulator, on test files and on freshly
generated keys.

## Differences between the report and the code

The report describes the system as designed and as it stood when the report
was written. Preparing tests and documentation for this repository brought out
some places where report and code do not match. Differences of this kind are
normal between a report and living code; the code is the reference for what
the software does. Section numbers refer to the report.

Status values:

- **Differs**: the code does something other than what the report describes.
  The code is left as it is and the difference is documented.
- **Aligned**: the code was changed after the report and now matches it.
- **Outdated**: the report's statement about external facts does not reflect
  their current state.
- **Clarification**: not a contradiction, but the report can be read as saying
  more than the code does.

### Overview

| # | Topic | Report section | Status |
| --- | --- | --- | --- |
| 1 | AES key size in the Kyber mode | 3.24 | Differs |
| 2 | Handling of a received archive | 3.23 | Differs |
| 3 | Own AES and SHA-256 modules versus the hybrid pipelines | 3.2, 3.3, 3.8, 3.10, 3.11, 3.15, 3.19 | Clarification |
| 4 | The AES implementation of the file mode | 3.2, 3.3, 3.10, 3.11 | Aligned |
| 5 | Kyber: status of the standard and deviations from it | 1.9, 3.7, 3.17, 3.18 | Outdated, Differs |
| 6 | RSA key sizes in the Shor window | 4.1 | Aligned |
| 7 | Toy RSA: text encryption and prime generation | 3.13 | Differs |
| 8 | Shor circuit and post-processing | 3.6, 3.22 | Differs, Clarification |
| 9 | Design figures | 2.4 | Differs |
| 10 | Reading and writing on the TCP socket | 3.23 | Aligned |
| 11 | Choice of the IV | 3.2 | Clarification |
| 12 | RSA padding and key management | 2.2, 3.12, 3.20 | Clarification |

### 1. AES key size in the Kyber mode

- **Report (3.24):** the mode `AES CBC KYBER` encrypts files with AES 128.
- **Code:** `kyber_aes_encrypt_file` (`Algorithms/AES_Kyber_enc.py`, lines 20
  and 33) requires a 32-byte key and passes the whole 32-byte Kyber shared
  secret to AES; `kyber_aes_decrypt_file` (`Algorithms/AES_Kyber_dec.py`, line
  31) does the same. The RSA pipeline and the stand-alone modes use 16-byte
  keys.
- **Status:** Differs. The Kyber mode is AES-256-CBC.

### 2. Handling of a received archive

- **Report (3.23):** the received ZIP archive is stored without automatic
  extraction (the report notes that extraction is commented out in the code).
- **Code:** the receiver extracts the archive into
  `Received Files/<archive name without .zip>/` and then deletes it
  (`receive_and_extract` in `Windows/transfer_utils.py`, called from
  `receive_files` in `Windows/send_recive.py`). Version 1.0 already did so.
  The current version first validates the archive name taken from the network
  header (`safe_filename`), refuses the transfer if that folder already
  exists, and checks the paths and total size of the archive members
  (`safe_extract`).
- **Status:** Differs.

### 3. Own AES and SHA-256 modules versus the hybrid pipelines

- **Report (3.2, 3.3, 3.8, 3.10, 3.11):** presents AES-128 and SHA-256 modules
  written for the project. The pipeline descriptions (3.15, 3.19) speak of
  AES-CBC and SHA-256 without naming an implementation.
- **Code:** both hybrid pipelines take AES-CBC and PKCS#7 padding, and the RSA
  pipeline also SHA-256, from the `cryptography` library (lines 4 to 6 of
  `AES_Hybrid_enc.py`, `AES_Hybrid_dec.py`, `AES_Kyber_enc.py` and
  `AES_Kyber_dec.py` in `Algorithms/`). The project's own AES code serves the
  stand-alone modes: `AES.py` and `AESdec.py` for `AES CBC`, `AES_file.py` and
  `AESdec_file.py` for `AES CBC FILE`. `sha256.py` is not imported by any
  module; the test suite compares it with published example digests and, for
  every message length from 0 to 129 bytes, with `hashlib.sha256`.
- **Status:** Clarification.

### 4. The AES implementation of the file mode

- **Report (3.2, 3.3, 3.10, 3.11):** describes the encryption and decryption
  modules as AES-128. The function names quoted in 3.10 (`aes_cbc_encrypt`,
  `b64encode`) are those of `AES_file.py`; those quoted in 3.11
  (`aes_decrypt_cbc`, `base64_decode`) are those of the text-mode module
  `AESdec.py`.
- **Code:** there are two from-scratch implementations, `AES.py` and
  `AESdec.py` for the text mode and `AES_file.py` and `AESdec_file.py` for the
  file mode. Both are now standard AES-128-CBC with PKCS#7 padding: each block
  function reproduces the example of FIPS 197, Appendix C.1, and the CBC
  output equals that of the `cryptography` library.
- **Version 1.0:** the text mode was already standard AES-128. The file mode
  was not: it added every round key in transposed byte order, and its Base64
  decoder failed for one third of all file sizes. Both defects were fixed
  after v1.0; see [defect 1](#defect-1-round-keys-of-the-file-mode-cipher-were-applied-transposed)
  and [defect 2](#defect-2-base64-decoding-failed-for-one-third-of-all-file-sizes)
  below.
- **Status:** Aligned. Files encrypted in the mode `AES CBC FILE` by v1.0
  cannot be decrypted by the current version; see
  [Compatibility with v1.0](#compatibility-with-v10).

### 5. Kyber: status of the standard and deviations from it

> **Status after graduation: resolved by replacement.** The Kyber-style KEM
> described below was replaced by `Algorithms/ml_kem.py`, a from-scratch
> implementation of ML-KEM (FIPS 203) that reproduces NIST's ACVP test
> vectors; see [Cryptographic upgrade](#cryptographic-upgrade-ml-kem-hybrid-kem-and-authenticated-encryption).
> The text below documents v1.0 and the line numbers refer to the v1.0 module.

- **Report (1.9, 3.7, 3.17, 3.18):** Kyber is being adopted by NIST as a new
  standard; the module implements the Kyber KEM.
- **Standard:** NIST published the standard derived from Kyber on 13 August
  2024 as FIPS 203, under the name ML-KEM, with the parameter sets
  ML-KEM-512, ML-KEM-768 and ML-KEM-1024. The standard had therefore already
  been published when the report was submitted (academic year 2024/2025).
- **Code:** `Algorithms/Kyber_module.py` follows the structure of Kyber, and
  section 3.18 describes its steps accurately, but it is not an implementation
  of FIPS 203 and cannot interoperate with one:
  - *Ring.* `Polynomial.__mul__` (lines 81 to 98) multiplies with a plain
    256-point NTT (`ntt`, lines 168 to 207). This is multiplication modulo
    `X^256 - 1`: the product `X^255 * X` evaluates to `1`. FIPS 203 works
    modulo `X^256 + 1`, and the security analysis of Kyber refers to that
    ring. The difference is not only a matter of interoperability.
    `X^256 - 1` is divisible by `X - 1` and
    `X + 1`, whereas `X^256 + 1` has no linear factor modulo 3329, so the
    public-key equation `t = A s + e` can be evaluated at `x = 1` and
    `x = -1`. There the error is a sum of 256 small coefficients and stays
    small: measured for 40 key pairs of each parameter set,
    `t_i(x) - sum_j A_ij(x) s_j(x) mod q` never exceeded 65 in absolute value
    at these two points, whereas at the control points `x = 2` and `x = 3` it
    was spread over the whole range up to 1664 (median above 800). The public
    key thus gives low-noise linear equations for the sums and the
    alternating sums of the coefficients of the secret polynomials, a
    structure that Kyber's ring does not have.
  - *Matrix sampling.* `gen_matrix` (lines 301 to 333) reduces 16-bit values
    modulo `q` (line 327), which is slightly biased because 65536 is not a
    multiple of 3329. FIPS 203 uses rejection sampling.
  - *Ciphertext encoding.* The coefficients are compressed to `du` and `dv`
    bits, but `Polynomial.to_bytes` (lines 127 to 143) always writes 12 bits
    per coefficient. A kyber1024 ciphertext is therefore 5 x 384 = 1920 bytes;
    writing `du` and `dv` bits would give 32 x (11 x 4 + 5) = 1568 bytes, the
    size in the standard. Section 3.18 (step 10) says that compression reduces
    the transmitted size; in the code it does not. The public key is 1568
    bytes and the secret key 3168 bytes.
  - *Hashing.* Seeds, the shared secret and the rejection value are derived
    with SHA3-256 and SHAKE-256 in an arrangement of the module's own (lines
    418, 419, 486 to 488, 521, 522, 632 and 634). FIPS 203 prescribes
    SHA3-512 for seed expansion and the shared secret and SHAKE256 for the
    rejection value.
  - *Input checking and timing.* There are no explicit checks of the lengths
    and coefficient ranges of keys and ciphertexts, which FIPS 203 requires,
    and the code is not constant time (Python integers, data-dependent
    branches, an ordinary `==` comparison of ciphertexts at line 631). Since
    the fix described as [defect 3](#defect-3-kyber-decapsulation-accepted-other-encodings-of-a-ciphertext),
    a ciphertext whose bytes differ from those produced by encapsulation is
    not refused with an error but takes the implicit-rejection path. This
    holds for the decoded bytes: the `.ct` file is Base64 text and is decoded
    leniently (`base64.b64decode` without validation, line 545), so
    characters outside the Base64 alphabet in that file are ignored.
  - *Parameter sets.* The module defines kyber512, kyber768 and kyber1024 with
    the standard values of `k`, `eta1`, `eta2`, `du` and `dv`; the application
    uses only kyber1024.
  - *Further differences.* The list above is not exhaustive. For example, a
    message bit is encoded as `floor(q/2) = 1664` (lines 512 and 621) where
    FIPS 203 uses 1665, and the key polynomials are stored in the coefficient
    domain where FIPS 203 stores them in the NTT domain.
  - *Comments in the module.* In v1.0 the header comment of `Kyber_module.py`
    listed "Proper polynomial arithmetic with NTT", "Correct matrix generation
    from seeds" and "Proper compression/decompression" as features and
    assigned the three parameter sets security levels equivalent to AES-128,
    AES-192 and AES-256, and the class docstring named the ring
    `Z_q[X]/(X^n + 1)`. Because of the points above these statements did not
    hold for the module. The comments (lines 13 to 23 and 63) now state the
    differences instead: the parameter-set names only identify `k`, `eta1`,
    `eta2`, `du` and `dv`, and no security level is claimed.

  Key generation, encapsulation and decapsulation agree with each other:
  measured with the current code, 5 of 5 round trips for each of the three
  parameter sets returned the same 32-byte secret on both sides, and a
  ciphertext with one flipped bit returned a different secret. Because of the
  deviations, known-answer tests against the standard are not possible.
- **Status:** Outdated for the status of the standard, already at the time
  of submission; Differs for the implementation, which is an educational
  Kyber-style KEM.

### 6. RSA key sizes in the Shor window

- **Report (4.1):** RSA keys of 4 to 16 bits were used.
- **Code:** `generate_rsa_keys` (`Algorithms/rsa_module.py`, lines 52 to 56)
  accepts 4 to 16 bits. In v1.0 the Shor window refused anything above 12
  bits; it now accepts 4 to 16 (`MAX_KEY_BITS` in `Windows/attack_gui.py`).
  The quantum circuit needs `3 * ceil(log2 n)` qubits (24 for an 8-bit key, 48
  for a 16-bit key), so the window declines the simulated attack above 24
  qubits (keys of up to 8 bits) and the IBM hardware attack above 29 qubits
  (keys of up to 9 bits, a limit `quantum_shor` itself enforces) and says why.
  The classical attack accepts every size. It tries at most five random bases
  and occasionally gives up: measured with the current code, for 19 of 3000
  random 16-bit keys and in 7 of 20000 runs on the 8-bit modulus 143. The
  attack can then be started again.
- **Note:** an 8-bit key from this generator is always `n = 143 = 11 x 13`,
  because 11 and 13 are the only 4-bit primes.
- **Status:** Aligned.

### 7. Toy RSA: text encryption and prime generation

- **Report (3.13):** the two primes are chosen from a prepared list of small
  primes (step 1); the plaintext is converted to bytes and split into parts
  that fit the size of `n`, and each part is encrypted as one integer (step
  4).
- **Code:** `generate_prime_number` (`Algorithms/rsa_module.py`, lines 30 to
  49) draws random candidates of the required bit length and tests them by
  trial division; the list of small primes is only a fallback, and a 4-bit key
  is always `n = 15` (lines 58 to 60). `rsa_encrypt` (lines 93 to 102)
  encrypts every character separately as its Unicode code point and raises an
  error if the code point is not smaller than `n`. With a 4-bit key, for
  example, the letter `A` (code point 65) cannot be encrypted. Equal
  characters give equal ciphertext integers.
- **Status:** Differs.

### 8. Shor circuit and post-processing

- **Report (3.6, 3.22):** lists modular exponentiation and the QFT as
  components and adds that the modular exponentiation is a simplified
  placeholder built from CX gates; mentions a "semi-classical/inverse QFT";
  states that 8192 shots are used and that the most frequent measurement
  result is converted to a phase; names a comparison of an ideal simulator
  with a noisy simulator or a real device, with success probabilities, as an
  aim.
- **Code (`Algorithms/quantum_shor.py`):**
  - `controlled_multiply_mod` applies a CNOT from one counting qubit to each
    work qubit where `a^(2^i) mod n` has a 1 bit. This XORs a constant into
    the work register; it is not a multiplication modulo `n`, so the circuit
    is not the order-finding circuit of Shor's algorithm. A returned
    factorisation is nevertheless correct, because `analyze_period_results`
    accepts a candidate `r` only if `a^r mod n = 1` and `quantum_shor` checks
    that the two factors multiply to `n`. This agrees with the report's own
    caveat; it is repeated here because it determines how the "quantum"
    result should be read.
  - `find_period_quantum` uses 8192 shots on the simulator and 4096 on IBM
    hardware.
  - `analyze_period_results` examines the ten most frequent results, not only
    the first, and also tries small multiples of each candidate. Together
    with the up to 20 bases that `quantum_shor` tries, this post-processing
    factors the moduli used here even from random measurement data (see the
    control run under
    [defect 4](#defect-4-the-inverse-qft-was-applied-in-reversed-bit-order)),
    so a successful simulated attack is not evidence that the circuit found
    the period.
  - `inverse_qft` is an ordinary inverse QFT (Hadamard, controlled-phase and
    swap gates) followed by measurement of all counting qubits; there is no
    semi-classical variant. In v1.0 it was applied to the counting register
    in reversed bit order, which was corrected afterwards; see
    [defect 4](#defect-4-the-inverse-qft-was-applied-in-reversed-bit-order).
    The correction does not change the first point of this list.
  - The simulator is `AerSimulator()` without a noise model, and nothing in
    the code measures success probabilities. The report contains no such
    figures either.
  - If the connection to IBM Quantum cannot be established, `quantum_shor`
    prints "Fallback to simulator" on the console and continues on the local
    simulator.
- **Status:** Differs in the details listed; Clarification for the simplified
  circuit.

### 9. Design figures

- **Report (2.4, Figures 2-2 to 2-4):** the encryption and decryption windows
  read the input file and save the result, and the user always enters a key
  and an IV; the transfer window encrypts the files before packing them, and
  the receiver decrypts them after unpacking.
- **Code:** the algorithm functions read and write the files themselves and
  the windows only pass on the form values; key and IV are typed in only in
  the two stand-alone AES modes; the transfer window packs and sends the
  selected files as they are (`send_files` in `Windows/send_recive.py`).
- **Status:** Differs. [architecture.md](architecture.md) has diagrams that
  follow the code.

### 10. Reading and writing on the TCP socket

- **Report (3.23):** the archive is read as a stream and sent in pieces of
  `BUFFER_SIZE` to limit memory use, a broken connection is detected through
  `sent == 0`, and the receiver should use a reliable read helper such as
  `recv_all`.
- **Code:** v1.0 read the whole archive into memory before sending, collected
  it in memory on the receiving side, and read the header with single `recv`
  calls. The current helpers in `Windows/transfer_utils.py` send and receive
  chunk by chunk (`send_archive`, `receive_archive`) and read exact lengths
  (`recv_exact`). The explicit `sent == 0` test is gone; `sendall` raises an
  error on a broken connection instead.
- **Status:** Aligned.

### 11. Choice of the IV

- **Report (3.2):** the IV is 16 bytes long, unique and random for every
  operation.
- **Code:** the IV is always supplied by the user. The forms of the two
  stand-alone modes have a plain entry field (`aes_form` and `aes_form_file`
  in `Windows/encryption_forms.py`). The forms of the two hybrid modes add a
  "Generate" button that fills in 16 random bytes from `os.urandom`, but any
  value of the right length is accepted and reuse is not prevented.
- **Status:** Clarification.

### 12. RSA padding and key management

- **Report (3.12, 3.20):** RSA signatures give authentication, integrity and
  non-repudiation, and encrypting the session key with the public key
  distributes it confidentially.
- **Code:** `Algorithms/rsa_function.py` performs the bare modular
  exponentiations (`rsa_sign` line 9, `rsa_verify` line 15, `rsa_encrypt` line
  21, `rsa_decrypt` line 27) without a padding scheme such as PSS or OAEP,
  which standard RSA signatures and RSA encryption include. The pipeline
  demonstrates the principle rather than a standard scheme.
- **Report (2.2):** secure key management is a secondary objective.
- **Code:** key management consists of generating key pairs into `Keys/Rsa/`
  and `Keys/Kyber/` (`generate_keys` in `Windows/send_recive.py`). The private
  keys are written unencrypted, and existing key files are never overwritten.
  The report's recommendations (4.2) name hardware security modules, a
  public-key infrastructure and key rotation as future work.
- **Status:** Clarification.

## Changes since the graduation submission (v1.0)

Version 1.0 is the project as it was submitted and graded in the academic year
2024/2025. It is kept as the tag `v1.0` and as a
[release on GitHub](https://github.com/ibrahem2345/Hybrid-Post-Quantum-Encryption-System/releases/tag/v1.0);
`git checkout v1.0` shows that code unchanged. Everything below was done by
the authors afterwards, in December 2026. The complete difference in the
algorithm code can be displayed with `git diff v1.0 -- "Algorithms/*.py"`.

### Summary of changes

| Area | Change | Files |
| --- | --- | --- |
| Repository | Committed bytecode removed; `.gitignore`, requirements files and the MIT licence added | `.gitignore`, `requirements.txt`, `requirements-dev.txt`, `LICENSE` |
| Tests and CI | A pytest suite of 588 tests and a workflow that runs it on Python 3.11, 3.12 and 3.13 | `tests/`, `pytest.ini`, `.github/workflows/tests.yml` |
| Benchmark and documentation | A benchmark script with recorded results, the README and the documents in this folder | `benchmarks/`, `README.md`, `docs/` |
| Credentials | The IBM Quantum API token is read from the environment variable `IBM_QUANTUM_TOKEN` and the instance name from `IBM_QUANTUM_INSTANCE` (default `college`) instead of the source code | `Windows/attack_gui.py`, `Algorithms/quantum_shor.py` |
| Shor window | Keys of 4 to 16 bits are accepted (v1.0: 4 to 12); a key that needs more qubits than the simulator or the hardware attack allows gets a message that says so | `Windows/attack_gui.py` |
| File transfer | The socket protocol moved into a module without Tkinter and the receiver was hardened (details below) | `Windows/transfer_utils.py`, `Windows/send_recive.py` |
| File-mode AES | Defects 1 and 2 fixed | `Algorithms/AES_file.py`, `Algorithms/AESdec_file.py` |
| Kyber-style KEM | Defect 3 fixed; the header comment and the ring named in the `Polynomial` docstring corrected (comments only) | `Algorithms/Kyber_module.py` |
| Shor circuit | Defect 4 fixed | `Algorithms/quantum_shor.py` |
| Cleanup | A duplicate `b64decode` definition that was never called and a leftover placeholder comment removed; no change in behaviour | `Algorithms/AESdec_file.py`, `Windows/send_recive.py` |

The other algorithm modules (`AES.py`, `AESdec.py`, `AES_Hybrid_enc.py`,
`AES_Hybrid_dec.py`, `AES_Kyber_enc.py`, `AES_Kyber_dec.py`, `rsa_function.py`,
`rsa_module.py`, `classical_shor.py`, `sha256.py`) are identical to v1.0.

File-transfer receiver, compared with v1.0: the header is read with
exact-length reads instead of single `recv` calls; the archive name from the
header must be a plain file name (v1.0 joined it to the save directory
unchecked, so a name containing a path could place the file elsewhere); the
announced size is limited to 4 GiB; the archive is written to disk chunk by
chunk instead of being collected in memory; a transfer is refused, before its
body is read, if the folder it would be extracted into already exists, so
files received earlier are not overwritten (v1.0 extracted over them); before
extraction every archive member must resolve inside the destination folder
and the declared uncompressed size must not exceed 4 GiB; a transfer that
fails leaves neither a partial archive nor a partial folder behind. The wire
format is unchanged. The channel itself is still plain TCP without
authentication or encryption.

### Cryptographic upgrade: ML-KEM, hybrid KEM and authenticated encryption

A second round of post-graduation work replaced the cryptography of the three
public-key file modes. The aim was to turn the known limitations of v1.0
(items 5, 11 and 12 above) into a design that follows current standards,
while keeping the from-scratch character of the project where it matters most.

| Area | v1.0 | Now | Files |
| --- | --- | --- | --- |
| Lattice KEM | Kyber-style KEM, cyclic NTT modulo `X^256 - 1`, biased sampling, own encodings; not interoperable | ML-KEM-512/768/1024 written from scratch according to FIPS 203: negacyclic NTT, rejection sampling, the standard's encodings and compression, input checks of section 7. Passes NIST's ACVP vectors and interoperates with OpenSSL | `Algorithms/ml_kem.py`, `Algorithms/Kyber_module.py` |
| Hybrid KEM | none (the two pipelines were alternatives) | X25519 + ML-KEM-768 following X-Wing, with X25519 also written from scratch (RFC 7748). Reproduces the X-Wing test vectors | `Algorithms/hybrid_kem.py`, `Algorithms/x25519.py` |
| RSA | Textbook RSA: unpadded signature and key wrap | RSA-OAEP (SHA-256) key wrap and RSA-PSS (SHA-256) signature that also covers the receiver's key; keys below 2048 bits refused | `Algorithms/AES_Hybrid_enc.py`, `AES_Hybrid_dec.py` |
| Symmetric layer | AES-128-CBC (RSA mode) and AES-256-CBC (Kyber mode), no MAC, IV typed by the user | AES-256-GCM with the container header as associated data, key and nonce generated per file, KEM secrets passed through HKDF-SHA256 | `Algorithms/envelope.py` and the pipelines |
| Output | Three Base64 files per encryption (`.enc`, `.key.enc` or `.ct`, `.iv`) | One binary container `.enc` | `Algorithms/envelope.py` |
| GUI | Four modes; key and IV fields; RSA or Kyber keys | Five modes (new hybrid mode); no key or IV fields in the public-key modes; RSA, ML-KEM-1024 or hybrid keys; widgets touched only by the main thread | `Windows/` |
| Tests | 588 | Rewritten tests for the changed modules, new tests for ML-KEM (NIST vectors, OpenSSL as oracle), X25519, the hybrid KEM, the container and key generation | `tests/` |
| Benchmark | Kyber-style KEM next to textbook RSA | RSA-2048/3072, X25519, ML-KEM and the hybrid KEM, in OpenSSL and in this project's code, with charts | `benchmarks/`, `docs/images/bench-*.png` |

The modes `AES CBC` and `AES CBC FILE`, which demonstrate the project's own
AES-128-CBC, are unchanged. `rsa_function.py` is unchanged as well but no
longer used by the application; its tests still demonstrate why textbook RSA
is insecure. The design is described in [architecture.md](architecture.md#6-modes-inputs-and-output-files)
and analysed in the [technical report](technical-report.pdf).

### Defects found by the test suite and fixed

The test suite was written while the algorithm code was still as in v1.0.
Four groups of tests failed for reasons that turned out to be defects in the
code rather than in the tests. Each defect was first recorded as an expected
failure and then fixed; the suite now passes without expected failures.

#### Defect 1: round keys of the file-mode cipher were applied transposed

- **What was wrong.** `add_round_key` in `AES_file.py` (v1.0 line 57) and
  `AESdec_file.py` (v1.0 line 76) read the round key as `k[4*r + c]`, while
  the state matrix is filled column by column (`state[r][c] = block[r + 4*c]`).
  Every round key was therefore added in transposed byte order. Encryption
  and decryption shared the mistake, so files round-tripped inside the
  application, but the output was not AES-128: for the example of FIPS 197,
  Appendix C.1 (key `000102...0f`, plaintext `001122...ff`),
  `aes_encrypt_block` returned `37f0d10c...` instead of `69c4e0d8...`. The
  text-mode cipher in `AES.py` and `AESdec.py` was not affected.
- **How it was found.** By tests that compare the block function with the
  FIPS 197 example and the CBC output with the `cryptography` library
  (`test_encrypt_block_matches_fips197_appendix_c1`,
  `test_decrypt_block_matches_fips197_appendix_c1` and
  `test_cbc_encryption_matches_cryptography_library` in
  `tests/test_aes_file.py`).
- **Fix.** The index is now `k[4*c + r]` in both modules.
- **Result.** The block functions reproduce the FIPS 197 example in both
  directions, and for every file size from 0 to 199 bytes that was probed the
  CBC output equals that of the `cryptography` library. The fix changes the
  ciphertext format of the file mode; see
  [Compatibility with v1.0](#compatibility-with-v10).

#### Defect 2: Base64 decoding failed for one third of all file sizes

- **What was wrong.** `b64decode` in `AESdec_file.py` computed the number of
  missing padding characters as `4 - (len % 4)` (v1.0 line 153), which is 4
  rather than 0 for Base64 text without `=` padding. It then appended `AAAA`
  and returned three extra zero bytes, and decryption stopped with
  `IndexError: list index out of range`. Base64 text has no padding when the
  ciphertext length, always a multiple of 16 bytes, is also a multiple of 3,
  that is, when the size of the original file modulo 48 lies between 32 and
  47. With the v1.0 code, 64 of the file sizes from 0 to 199 bytes failed in
  this way and 136 round-tripped.
- **How it was found.** By round-trip tests over a range of file sizes and a
  comparison of the decoder with the standard library
  (`test_round_trip_when_base64_has_no_padding` and
  `test_b64decode_of_unpadded_input_matches_standard_library` in
  `tests/test_aes_file.py`).
- **Fix.** The count is now `-len % 4` (`AESdec_file.py`, line 137).
- **Result.** With the current code all 200 file sizes from 0 to 199 bytes
  round-trip.

#### Defect 3: Kyber decapsulation accepted other encodings of a ciphertext

- **What was wrong.** `decapsulate` in `Kyber_module.py` parsed the received
  ciphertext, serialised the parsed object again and used those re-serialised
  bytes both for the re-encryption check and for the hash that enters the
  shared secret (v1.0 lines 628 to 632). Parsing reduces every coefficient
  modulo `q` and ignores surplus bytes. Two kinds of modified byte strings
  were therefore treated as the original ciphertext and returned the original
  shared secret: one in which a stored 12-bit coefficient is increased by
  `q = 3329`, and one with extra bytes appended.
- **How it was found.** By a test that decapsulates such re-encoded
  ciphertexts (`test_non_canonical_ciphertext_encodings_are_rejected` in
  `tests/test_kyber.py`).
- **Fix.** The comparison and the hash now use the ciphertext bytes as they
  come out of the Base64 decoding of the `.ct` file, without re-serialising
  them (lines 631 to 634).
- **Result.** Both kinds of modified ciphertext now take the
  implicit-rejection path and return `SHA3-256(z || SHA3-256(ciphertext))`,
  measured for all three parameter sets. Valid ciphertexts are unaffected:
  keys and ciphertexts produced by v1.0 decapsulate to the same secret with
  the current code, and the reverse. The fix does not remove any of the
  deviations from FIPS 203 listed in item 5 above.
- **What the fix does not cover.** The Base64 text of the `.ct` file is
  still decoded leniently. A file with characters outside the Base64 alphabet
  inserted or appended (a line break, `!!**`, `@@@@`) decodes to the same
  ciphertext bytes and returned the original secret in a check with all
  three parameter sets.

#### Defect 4: the inverse QFT was applied in reversed bit order

- **What was wrong.** `find_period_quantum` in `quantum_shor.py` lets
  counting qubit `i` control the power `a^(2^i)` and reads the measured bit
  strings with qubit 0 as the least significant bit. `inverse_qft` treats the
  first qubit of the list it is given as the most significant one, and v1.0
  passed the counting qubits in ascending order (v1.0 line 92). The transform
  was therefore applied with the bit order reversed. When the controlled
  powers are replaced by the phase kick-back of an exact phase `k/256`, a
  correct circuit measures `k` in every shot; the v1.0 circuit, for `k = 64`,
  returned 64 in about one fifth of 8192 shots and spread the rest over more
  than a hundred other outcomes.
- **How it was found.** By exactly that test
  (`test_counting_register_recovers_an_exact_eigenphase` in
  `tests/test_quantum_shor.py`).
- **Fix.** The counting qubits are passed most significant first (line 95).
- **Result.** The current code measured the phases `3/256`, `64/256` and
  `96/256` as 3, 64 and 96 in all 8192 shots. Factoring results did not
  change visibly: on the Aer simulator the v1.0 code factored 15 and 21 in
  50 of 50 runs each, and the current code factored 15 and 21 in 100 of 100
  runs each, 35 in 30 of 30, 77 in 20 of 20 and 143 in 12 of 12.
- **What these counts mean.** They reflect the classical post-processing
  rather than the circuit. In a control run, the measured bit strings were
  replaced by 8192 uniformly random ones and everything else was left
  unchanged: the same code factored 15, 21, 35 and 143 in 200 of 200 runs
  each and 77 in 199 of 200. Examining the ten most frequent outcomes, trying
  the multiples 1 to 9 of each candidate, accepting only a verified period
  and moving on to up to 20 bases is enough to find a period from arbitrary
  data at these sizes.
- **What the fix does not do.** It does not turn the circuit into an
  implementation of Shor's order finding. The controlled multiplier is still
  a controlled XOR of a constant (item 8 above).

### Compatibility with v1.0

- **Mode `AES CBC FILE`.** Files encrypted in this mode by v1.0 cannot be
  decrypted by the current version, because v1.0 did not produce AES-128
  ciphertext (defect 1). In a check with 200 files of 0 to 199 bytes that
  were encrypted by the v1.0 code, the current code recovered none: 198
  attempts stopped with `Invalid padding`, and in 2 the padding check passed
  by chance and a file with wrong content was written. To keep such a file,
  decrypt it with v1.0 (`git checkout v1.0`) and encrypt it again with the
  current version. Files whose size modulo 48 lies between 32 and 47 could
  not be decrypted by v1.0 either (defect 2); their ciphertext is intact and
  was recovered in a check by combining the v1.0 block cipher with a standard
  Base64 decoder.
- **Mode `AES CBC`.** Unchanged; output written by v1.0 is read by the
  current version.
- **RSA and Kyber modes (breaking change).** Files encrypted by v1.0 in the
  modes `AES CBC HYBRID` and `AES CBC KYBER` cannot be decrypted by the
  current version: the container format, the RSA padding, the KEM and the AES
  mode all changed (see the cryptographic upgrade above). The current version
  refuses such files with a message that mentions v1.0. Decrypt them with
  `git checkout v1.0` and encrypt them again.
- **Key files.** RSA key files (PEM) are unchanged and still usable. Kyber key
  files of v1.0 (`Keys/Kyber/`) cannot be used with ML-KEM; generate new keys.
- **File transfer.** The wire format is unchanged, and the test suite replays
  the v1.0 sender against the current receiver. The current receiver rejects
  some input that v1.0 accepted: an archive name that contains a path, a
  transfer whose extraction folder already exists in `Received Files/` (v1.0
  extracted over the existing files; the sender names archives by date and
  time to the second, so of two transfers started in the same second the
  later one is now refused), and an archive with a member name that points
  outside the destination folder (v1.0 handed such archives to
  `zipfile.extractall`).
- **Shor window.** Keys of 13 to 16 bits can now be generated and attacked
  classically. The simulated attack declines keys of more than 8 bits with a
  message; v1.0 started the simulation for every key up to its 12-bit limit.
