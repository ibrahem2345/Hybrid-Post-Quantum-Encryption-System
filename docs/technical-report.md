---
title: "From a Kyber-Style Prototype to Standard-Conformant Hybrid Post-Quantum File Encryption"
subtitle: "Technical report on the post-graduation development of the Hybrid Post-Quantum Encryption System"
date: "December 2026"
---

# Abstract

This report describes how a bachelor's graduation project, a Python desktop application for
file encryption with a lattice-based key-encapsulation mechanism (KEM), was brought from an
educational prototype to a design that follows current standards. The original version used a
"Kyber-style" KEM of its own design, textbook RSA and unauthenticated AES-CBC. We replaced the
KEM with a from-scratch implementation of ML-KEM (FIPS 203) in about 300 lines of Python,
added a hybrid KEM that combines X25519 with ML-KEM-768 following the X-Wing construction, and
rebuilt the file format around AES-256-GCM, HKDF, RSA-OAEP and RSA-PSS. The ML-KEM
implementation reproduces all 240 test cases of NIST's ACVP vector set for FIPS 203 and
interoperates with OpenSSL in both directions; the hybrid KEM reproduces the X-Wing test
vectors. Measurements show that ML-KEM-768 is faster than RSA-2048 in every operation in
OpenSSL, generating keys about 370 times faster, while its public key and ciphertext are about
four times larger. We discuss why the original cyclic ring was a security flaw rather than a
mere incompatibility, what the tests can and cannot establish, and the remaining limitations.

# 1. Introduction

A cryptographically relevant quantum computer would break RSA and elliptic-curve
Diffie-Hellman with Shor's algorithm. Because encrypted data can be recorded today and
decrypted later ("harvest now, decrypt later"), key establishment is the first part of a system
that has to move to post-quantum algorithms. NIST standardised ML-KEM, derived from
CRYSTALS-Kyber, as FIPS 203 in August 2024 [1], and NIST IR 8547 plans to deprecate
quantum-vulnerable public-key algorithms after 2030 [2]. In deployed protocols the move is
*hybrid*: TLS 1.3 negotiates X25519MLKEM768, which keeps X25519 as a safety net in case the
younger lattice scheme or its implementation fails.

The project studied here was submitted in 2025 as a B.Sc. graduation project (Informatics
Engineering, Latakia University). It encrypts files with either RSA or a lattice KEM, sends them
over TCP, and demonstrates Shor's algorithm on toy RSA keys with Qiskit. The graded version,
tagged `v1.0`, had a test-free code base. A first round of post-graduation work added a test suite
of about 600 tests, which exposed four defects in the original code, and documented the
remaining deviations from the standards. This report covers the second round, which removed
those deviations. Its contributions are:

1. an implementation of ML-KEM-512/768/1024 written from the text of FIPS 203, validated against
   NIST's complete ACVP vector set and against OpenSSL (Section 3 and 4);
2. a hybrid KEM, X25519 + ML-KEM-768, following the X-Wing construction [4], with X25519 also
   implemented from RFC 7748 [3] (Section 5);
3. an authenticated container format that replaces textbook RSA and AES-CBC (Section 5);
4. measurements that compare RSA with ML-KEM in time and in bytes (Section 6).

# 2. Background

**Module-LWE.** ML-KEM works in the ring $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$ with $q = 3329$. A
public key is a matrix $\mathbf{A} \in R_q^{k \times k}$, generated from a 32-byte seed, and
$\mathbf{t} = \mathbf{A}\mathbf{s} + \mathbf{e}$, where $\mathbf{s}$ and $\mathbf{e}$ have small
coefficients drawn from a centred binomial distribution. Recovering $\mathbf{s}$ from
$(\mathbf{A}, \mathbf{t})$ is an instance of Module Learning With Errors. The rank
$k \in \{2, 3, 4\}$ selects ML-KEM-512, -768 or -1024 (NIST security categories 1, 3 and 5).

**The NTT.** Because $q - 1 = 2^8 \cdot 13$, $\mathbb{Z}_q$ contains a primitive 256th root of
unity $\zeta = 17$, but not a 512th one. $X^{256}+1$ therefore splits into 128 quadratic factors
$X^2 - \zeta^{2\,\mathrm{BitRev}_7(i)+1}$. The number-theoretic transform maps a polynomial to its
128 residues, where multiplication costs 128 small products instead of a 256 × 256 convolution.

**From PKE to KEM.** ML-KEM applies a variant of the Fujisaki-Okamoto transform to an
IND-CPA-secure encryption scheme, K-PKE. Decapsulation decrypts, re-encrypts the result with
the derived randomness and compares the ciphertexts. If they differ, it returns the
pseudorandom key $J(z \,\|\, c)$ instead of an error ("implicit rejection"), which gives IND-CCA2
security without revealing which check failed.

**Hybrid KEMs.** A hybrid KEM runs a classical and a post-quantum KEM and combines both shared
secrets. The combiner must keep the result secure if either component is secure. X-Wing [4]
fixes the components (X25519 and ML-KEM-768) and uses
$ss = \mathrm{SHA3\text{-}256}(ss_M \,\|\, ss_X \,\|\, ct_X \,\|\, pk_X \,\|\, \mathit{label})$.
The X25519 ciphertext and public key are hashed in because X25519 alone is not
ciphertext-binding; ML-KEM's ciphertext is not needed, because ML-KEM already binds its key to
its ciphertext.

# 3. Implementing ML-KEM from the standard

## 3.1 What was wrong with the prototype

The `v1.0` KEM followed Kyber's structure but differed in four ways: it multiplied polynomials
with a plain 256-point cyclic NTT, that is modulo $X^{256}-1$; it sampled $\mathbf{A}$ by reducing
16-bit values modulo $q$ (a biased distribution) instead of rejection sampling; it stored
ciphertext coefficients in 12 bits after compression, which made ciphertexts 22% larger than
ML-KEM's; and it derived seeds and keys in its own arrangement of SHA-3 calls.

The ring is the important difference. $X^{256}-1$ is divisible by $X-1$, so evaluating at
$X = 1$ is a ring homomorphism to $\mathbb{Z}_q$:
$\mathbf{t}(1) = \mathbf{A}(1)\,\mathbf{s}(1) + \mathbf{e}(1)$. Unlike evaluations at other roots
of unity, this one keeps secret and error small: $\mathbf{s}(1)$ and $\mathbf{e}(1)$ are sums of
256 small coefficients, typically a few tens in absolute value. Every public key thus contains a
$k$-dimensional LWE instance over $\mathbb{Z}_q$, with $k \le 4$ instead of $256k$, whose secret is
the vector of coefficient sums of the secret polynomials; the same holds at $X = -1$. This is a
far easier problem than the intended one and leaks information about the secret key. Kyber and
ML-KEM avoid it with $X^{256}+1$: since $\mathbb{Z}_q$ has no 512th root of unity, the polynomial
has no root in $\mathbb{Z}_q$, and no such projection to $\mathbb{Z}_q$ exists.

## 3.2 The new implementation

`Algorithms/ml_kem.py` follows FIPS 203 algorithm by algorithm, numbered as in the standard.
Polynomials are Python lists of integers, which turned out to be faster than the NumPy arrays of
the prototype because the inner loops are scalar. The main parts are:

- **NTT and multiplication (Alg. 9-12).** Precomputed tables $\zeta^{\mathrm{BitRev}_7(i)}$ and
  $\zeta^{2\mathrm{BitRev}_7(i)+1}$; seven layers of Cooley-Tukey butterflies forward and
  Gentleman-Sande butterflies backward, scaled by $128^{-1} = 3303$; products of degree-one
  residues modulo $X^2 - \gamma_i$.
- **Sampling (Alg. 7-8).** `SampleNTT` reads SHAKE-128 output three bytes at a time, splits them
  into two 12-bit candidates and keeps those below $q$. Python's `hashlib` cannot squeeze
  incrementally, so the output is requested in a length that suffices in practice and doubled in
  the rare case that it does not; a SHAKE output is a prefix of every longer output, so the stream
  is the same. `SamplePolyCBD` sums bits of SHAKE-256 output.
- **Encodings (Alg. 5-6).** `ByteEncode`/`ByteDecode` pack 256 values of $d$ bits through a single
  Python big integer; for $d = 12$, decoding reduces modulo $q$, which is what makes the modulus
  check of the encapsulation key meaningful.
- **K-PKE and ML-KEM (Alg. 13-21)**, including the input checks of Section 7: the length and
  modulus check of encapsulation keys, and the length and hash check of decapsulation keys.

Deterministic entry points (`keygen_internal`, `encaps_internal`) expose the seeds $d$, $z$ and
the message $m$ so that the code can be tested against known answers. The public functions draw
these values from `os.urandom`.

# 4. Validation

Writing cryptography from a specification is easy to get almost right. The tests are therefore
ordered by the independence of their reference.

**NIST's ACVP vectors.** The repository contains NIST's complete FIPS 203 vector set from the
ACVP server [5]: 75 key generations, 75 encapsulations, 30 decapsulations, half of them of
modified ciphertexts whose expected output is the implicit-rejection key, and 60 key checks with
valid and deliberately invalid keys (coefficients not reduced modulo $q$, wrong hash). All 240
pass for all three parameter sets. Because ML-KEM is deterministic given $d$, $z$ and $m$, a
matching output means every intermediate step matches the standard bit for bit.

**OpenSSL as an oracle.** The `cryptography` library exposes OpenSSL's ML-KEM-768 and -1024 and
accepts the 64-byte seed $d \,\|\, z$. The tests generate keys from random seeds on both sides and
check that the public keys are identical, that OpenSSL decapsulates our ciphertexts, that we
decapsulate OpenSSL's, and that both agree on the rejection key of a modified ciphertext. The recorded
verification run (`benchmarks/VERIFICATION.md`) performed 4000 such checks with random inputs,
plus 600 against kyber-py, a separate Python implementation that also covers ML-KEM-512, with no
difference.

**Properties.** The NTT-based product is compared with a schoolbook negacyclic product, and a
dedicated test checks $X^{128} \cdot X^{128} = -1$, the property the prototype violated. Further
tests cover the compression error bound of FIPS 203 for every $x \in \mathbb{Z}_q$, round trips of
the encodings and the rejection sampler against an independent reading of the SHAKE stream.

X25519 is tested with the vectors of RFC 7748 including the 1000-fold iteration, and against
OpenSSL; the hybrid KEM with the published X-Wing vectors. The file pipelines are tested with
independent decryption code, with a modification of every field of the container, with wrong
keys, and with a signature-forwarding attack. In total the suite has 920 tests, which a CI
workflow runs on Python 3.11 to 3.13. Finally, the three encryption modes were driven through
the real Tkinter windows under a virtual display.

# 5. Hybrid KEM and file-encryption design

**Hybrid KEM.** `Algorithms/hybrid_kem.py` implements X-Wing: a 32-byte private seed is expanded
with SHAKE-256 into the ML-KEM seeds $d$, $z$ and the X25519 private key; the public key is the
ML-KEM-768 encapsulation key followed by the X25519 public key (1216 bytes), the ciphertext the
ML-KEM ciphertext followed by an ephemeral X25519 public key (1120 bytes). X-Wing was chosen over
the plain concatenation of TLS's X25519MLKEM768 because a file has no handshake transcript to bind
the secrets to: the combiner itself has to provide that binding.

**Container.** All public-key modes write one file:

| Field | Size (bytes) |
| --- | --- |
| magic `HPQE`, version, suite, length $L$ | 8 |
| RSA-OAEP wrapped key or KEM ciphertext | $L$ = 256, 1568 or 1120 |
| AES-GCM nonce | 12 |
| AES-256-GCM ciphertext and tag | file size + 16 |

The first $20 + L$ bytes are the associated data of AES-GCM, so the suite identifier and the KEM
ciphertext are authenticated together with the content. For the KEM modes the AES key is
$\mathrm{HKDF\text{-}SHA256}(ss, \mathit{info} = \text{suite name})$, which separates the keys of
different suites even if a shared secret were reused. Key and nonce are fresh for every file;
the prototype let the user type them.

**RSA mode.** RSA keeps the role of the classical, sender-authenticated option. The file key is
wrapped with RSA-OAEP (SHA-256), and the sender signs with RSA-PSS. The prototype used
sign-then-encrypt with textbook RSA, which is malleable and deterministic. Sign-then-encrypt with
correct padding still allows *surreptitious forwarding* [6]: the receiver can decrypt and
re-encrypt the signed file to a third party, who believes the sender wrote to them. The
signature therefore covers the SHA-256 fingerprint of the receiver's public key, and a test
performs the forwarding attack and checks that it fails.

**Compatibility.** The new format is a deliberate break: `v1.0` files are refused with a message
that names the version, RSA PEM keys remain valid, and the documentation explains how to
convert old files with the tagged version.

# 6. Evaluation

All measurements are medians over 21 runs on CPython 3.13 with OpenSSL 4.0 on an Intel Xeon
(2.1 GHz, four logical CPUs);
the script and the raw results are in the repository. Table 1 compares the algorithms in OpenSSL's
compiled implementations, where the comparison is meaningful.

| Scheme | KeyGen | Encaps | Decaps | Public key | Ciphertext |
| --- | ---: | ---: | ---: | ---: | ---: |
| RSA-2048 (OAEP) | 36.0 ms | 0.028 ms | 0.412 ms | 294 B | 256 B |
| RSA-3072 (OAEP) | 222 ms | 0.057 ms | 0.977 ms | 422 B | 384 B |
| X25519 | 0.041 ms | 0.090 ms | 0.039 ms | 32 B | 32 B |
| ML-KEM-768 | 0.098 ms | 0.035 ms | 0.035 ms | 1184 B | 1088 B |
| ML-KEM-1024 | 0.222 ms | 0.048 ms | 0.045 ms | 1568 B | 1568 B |

: Table 1. Key establishment in OpenSSL (via `cryptography` 50).

ML-KEM-768 is faster than RSA-2048 in every operation: key generation by a factor of about 370,
decapsulation by about 12, while offering NIST category 3 against roughly 112-bit classical
security for RSA-2048 and no security against a quantum adversary. The cost of post-quantum
security is bandwidth: public key plus ciphertext take 2272 bytes for ML-KEM-768, against 550 for
RSA-2048 and 64 for X25519. The hybrid KEM adds only 64 bytes and one X25519 operation to
ML-KEM-768, which is why hybrids are the default choice during the transition.

![Figure 1. Time per operation, log scale. OpenSSL rows compare algorithms; "this project" rows show the cost of readable Python.](images/bench-time.png){width=88%}

The from-scratch Python code is 25 to 170 times slower than OpenSSL (ML-KEM-768: 3.7 ms key
generation, 4.8 ms encapsulation, 6.0 ms decapsulation; hybrid decapsulation 11.8 ms), still
about four times faster than the NumPy-based prototype at the same parameters. For the application
this is negligible: encrypting a 1 MiB file takes about 10 ms in the hybrid mode and 45 ms in
the RSA mode, where about 40 ms are spent loading and validating the RSA private key.

# 7. Security discussion and limitations

**What the tests show.** Agreement with the ACVP vectors and with OpenSSL establishes functional
correctness for the tested inputs, including the rejection paths. It says nothing about
side channels: Python's integers, list indexing and branches are not constant time, so the
implementation leaks timing information about secrets and must not protect real data. The
appropriate use of the code is as a readable reference; production code would call a vetted,
constant-time implementation.

**Sender authentication.** The KEM modes provide confidentiality and integrity, but anyone with
the receiver's public key can create a valid file; only the RSA mode authenticates the sender,
and RSA signatures are not quantum-safe. A post-quantum signature (ML-DSA, FIPS 204), possibly
hybrid with Ed25519, is the natural next step.

**Standards status.** X-Wing is an Internet-Draft and may change; ML-KEM-1024 alone is offered
for users who prefer a finalised standard. Private keys are stored without password protection,
and the transfer channel is plain TCP; the authenticated container makes tampering in transit
detectable but does not hide metadata.

# 8. Conclusion

Bringing a working prototype to standard conformance was less a matter of new features than of
removing silent differences. The prototype's KEM round-tripped correctly, which is exactly why
its cyclic ring went unnoticed; only known-answer tests against an external reference expose
such errors. With NIST's vectors and an independent oracle available, a from-scratch
implementation of ML-KEM became both feasible and verifiable in a few hundred lines. The
measurements confirm the general picture of the post-quantum transition: lattice KEMs are fast,
and their cost lies in size. A hybrid construction adds almost nothing to that cost and protects
against the failure of either component, which makes it the sensible default.

# References

[1] NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, August 2024.

[2] NIST, *IR 8547: Transition to Post-Quantum Cryptography Standards*, 2026.

[3] A. Langley, M. Hamburg, S. Turner, *RFC 7748: Elliptic Curves for Security*, IETF, 2016.

[4] D. Connolly, P. Schwabe, B. Westerbaan, *X-Wing: general-purpose hybrid post-quantum KEM*,
IETF Internet-Draft draft-connolly-cfrg-xwing-kem, 2024-2026; M. Barbosa et al., "X-Wing: The
Hybrid KEM You've Been Looking For", *IACR Communications in Cryptology* 1(1), 2024.

[5] NIST, Automated Cryptographic Validation Protocol (ACVP) server, FIPS 203 test vectors,
github.com/usnistgov/ACVP-Server.

[6] D. Davis, "Defective Sign & Encrypt in S/MIME, PKCS#7, MOSS, PEM, PGP, and XML",
*USENIX Annual Technical Conference*, 2001.
