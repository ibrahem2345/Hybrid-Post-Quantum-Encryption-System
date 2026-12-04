# Report summary

This is an English summary of the project report that was submitted with the
code. The report itself is not included in this repository. It is written in
Arabic (65 pages) under the title
"نظام تشفير هجين مقاوم للحوسبة الكمومية" (Hybrid Post-Quantum Encryption
System). The summary restates what the report says and adds nothing to it;
section numbers refer to the report. Where the code in this repository differs
from the report, see [errata.md](errata.md); the same document lists what was
changed in the code after the report was submitted.

## Academic context

| | |
| --- | --- |
| Country | Syrian Arab Republic, Ministry of Higher Education and Scientific Research |
| Institution | Latakia University, Faculty of Informatics Engineering |
| Department | Software and Information Systems |
| Document | Graduation project prepared for the degree of Bachelor (Ijazah) in Informatics Engineering |
| Academic year | 2024/2025 |

The names of the authors and of the supervisor are omitted here. The report
has an introduction, four chapters (theory; requirements and design;
implementation; challenges and recommendations), a conclusion and a reference
list.

## Context and motivation

Most communication is now digital, so information has to be protected against
theft, tampering and eavesdropping. The project sets out to build a program
with a graphical interface that lets a user encrypt files with either
conventional or quantum-resistant techniques, sign them digitally and check
their integrity with a hash. Sending the encrypted files over TCP is meant to
bring it closer to an application two parties could use. As a research
element, a simplified experiment with Shor's algorithm on the IBM platform
explores what quantum computing means for the future of cryptography.

Chapter 1 reviews the background: symmetric encryption (AES), asymmetric
encryption (RSA), hybrid encryption, hash functions, digital signatures,
quantum computing, Shor's algorithm and its threat to RSA, post-quantum
cryptography (CRYSTALS-Kyber for key exchange, FALCON for signatures; Kyber is
described as being adopted by NIST as a new standard), and TCP.

## Objectives and requirements (chapter 2)

Main objectives:

- encrypt and decrypt files;
- support digital signatures and verification of files;
- send and receive files over TCP;
- experiment with Shor's algorithm using Qiskit.

Secondary objectives: an easy-to-use graphical interface, several algorithms
(AES, RSA, Kyber) and secure key management. Intended users: an individual
protecting personal files, a researcher or student experimenting with Shor's
algorithm, and an organisation sending sensitive data.

Functional requirements: encryption and decryption; creating and saving keys;
generating and verifying signatures; file transfer over TCP; the Shor
experiment. Non-functional requirements: performance, security, compatibility
with different systems, scalability and ease of use.

## Design (section 2.4)

The system is divided into independent units for encryption, decryption, key
exchange and file transfer, to ease later development and maintenance. The
design is shown in a use-case diagram (Figure 2-1) and three sequence diagrams
for encryption, decryption and sending files over TCP (Figures 2-2 to 2-4).
English versions are in [architecture.md](architecture.md).

## Implemented modules (chapter 3)

| Section | Module | Description in the report |
| --- | --- | --- |
| 3.2, 3.3, 3.10, 3.11 | AES-128 encryption and decryption | Key expansion and the four round operations over 10 rounds, CBC mode, PKCS#7 padding, 16-byte key and IV, Base64-encoded output in the `Encrypted Files` folder |
| 3.4, 3.13, 3.14 | RSA | An educational implementation with small keys, for teaching and simulation; the ciphertext is a list of integers |
| 3.5 | Classical Shor | Finds the period of `a^x mod n` by classical search and derives the factors; a teaching tool, not a method for large numbers |
| 3.6 | Quantum Shor | An experimental implementation of the quantum algorithm, run on the local Aer simulator or through IBM Qiskit Runtime |
| 3.7, 3.18 | Kyber KEM | Key generation, encapsulation and decapsulation giving a 32-byte shared key; parameter sets kyber512, kyber768 and kyber1024; NTT-based polynomial arithmetic, sampling with SHAKE, implicit rejection |
| 3.8 | SHA-256 | The hash function, producing a 256-bit digest |

The report justifies the choices: AES (3.9) is a NIST standard that balances
security and performance; RSA (3.12) is mature and serves for signatures and
for wrapping the session key, but is too slow for bulk data, hence the hybrid
design; Kyber (3.17) rests on the Module-LWE problem, has a simple
encapsulate/decapsulate interface and is part of the post-quantum
standardisation effort.

## The two hybrid pipelines

**RSA + AES (3.15, 3.16).** The sender computes the SHA-256 hash of the file,
signs it with the RSA private key, and joins a 4-byte signature length, the
signature and the file contents into one block. The block is padded with
PKCS#7 and encrypted with AES in CBC mode under a 16-byte session key, which
is itself encrypted with the receiver's RSA public key. The ciphertext, the
encrypted key and the IV are Base64-encoded and written as three files. The
receiver decrypts the session key, decrypts the block, separates the
signature, recomputes the hash and verifies the signature with the sender's
public key. If verification fails the file is rejected; otherwise the
plaintext is saved in the `Decrypted Files` folder.

**Kyber + AES (3.19).** With a chosen parameter set (kyber1024 is the example
given), the sender encapsulates to the receiver's public key. This yields a
KEM ciphertext to send and a session key that encrypts the padded file in CBC
mode. The ciphertext, the KEM ciphertext and the IV are written to three
files. The receiver decapsulates with the private key and decrypts.

## Signature scheme (3.20, 3.21)

The signature is the SHA-256 digest of the file signed with the sender's RSA
private key. It travels inside the encrypted package and is checked after
decryption with the sender's public key; a match is taken to mean that the
content is authentic and unmodified.

## The Shor experiment (3.22)

The experiment implements the order-finding part of Shor's algorithm as a
quantum circuit. Its stated aims are to run the structure for small problems
(N = 15, 21, 35), to compare an ideal simulator with a noisy simulator or a
real device where possible while measuring success probabilities, and to
document the workflow and the limits that follow from the simplifications and
from noise.

For a random base `a`, the circuit uses a counting register of about
`2 * ceil(log2 N)` qubits and a work register of `ceil(log2 N)` qubits:
Hadamard gates, controlled modular exponentiation, inverse quantum Fourier
transform, measurement. The report states that the modular exponentiation is
a simplified placeholder that maps the results onto the work register with
controlled-NOT gates. The circuit runs on a local simulator, or on IBM
hardware when a token is available, with 8192 shots. The most frequent result
is converted to a phase, continued fractions give a candidate period `r`, the
candidate is checked classically, and the factors follow from
`gcd(a^(r/2) +/- 1, N)`.

On key sizes and timing, section 4.1 says that RSA keys of 4 to 16 bits were
used, not only for teaching but because of what running Shor's algorithm on
real devices such as IBM Quantum requires: noise, the limited number of qubits
and high error rates restrict what can be executed. It reports that, in the
authors' practical experiment, breaking an 8-bit RSA key took about one
minute. No further measurements (device, number of runs, success rates) are
given.

## File transfer over TCP (3.23)

The selected files are packed into a temporary ZIP archive. The sender
transmits a fixed-width field with the length of a JSON header, the header
(file name and size) and then the archive in chunks, updating a progress bar.
The receiver listens on a port, reads the header, receives the announced
number of bytes and stores the archive, according to the report without
extracting it automatically. Network operations run in separate threads so
that the interface stays responsive.

## Practical walk-through (3.24)

Figures 3-1 to 3-5 show the main menu and the encryption, decryption,
file-transfer and Shor-attack windows. The encryption window offers four
modes, `AES CBC` (text), `AES CBC FILE`, `AES CBC Hybrid` (with RSA) and
`AES CBC KYBER`, all described as using AES-128. Figures 3-6 and 3-7 show a
complete RSA + AES run on a text file: both parties generate RSA key pairs and
exchange public keys, the sender encrypts and sends the result, and the
receiver unpacks and decrypts it. The screenshots are in [images/](images/).

## Challenges (4.1)

- RSA key sizes were limited to 4 to 16 bits (see above).
- The mathematics of post-quantum schemes such as CRYSTALS-Kyber made them
  hard to understand and implement.
- Large files consumed much memory and were slow to encrypt and decrypt.
- The Tkinter interface offers only basic functions.
- Sufficient protection against side-channel attacks such as timing attacks
  was not implemented.
- The system is limited to individual use, and relying on Python alone limits
  portability.

## Recommendations and future work (4.2, conclusion)

- Support AES and Kyber with suitable sizes in a hybrid system for large data.
- Adopt post-quantum signatures such as Falcon or Dilithium.
- Improve performance with multithreading.
- Build a more professional interface (PyQt or Kivy) with drag and drop and
  several languages.
- Strengthen key management (hardware security modules, a public-key
  infrastructure, key rotation), implement constant-time operations and
  side-channel countermeasures, and have the system audited and certified.
- Add database support, a REST API with multi-factor authentication,
  packaging for several platforms, Docker support and a command-line
  interface.
- Use more advanced quantum simulators to attack larger keys, and improve
  partial error correction and noise reduction.

The conclusion describes the project as an educational and research platform
that combines classical and post-quantum algorithms, a simulation of quantum
attacks and a simple interface. Lessons learned: plan before developing,
balance security against performance, document well. Future extensions: a
better interface, more algorithms including post-quantum signatures, better
performance and security, commercial versions, and running on real quantum
devices.

## References cited in the report

1. IBM Quantum, *IBM Quantum Documentation*. https://quantum.cloud.ibm.com/docs
2. J. Katz, Y. Lindell, *Introduction to Modern Cryptography*, 2nd edition.
   CRC Press, 2014.
3. NIST, *Post-Quantum Cryptography Project*.
   https://csrc.nist.gov/projects/post-quantum-cryptography
4. J. Postel, *Transmission Control Protocol*, RFC 793, IETF, 1981.
   https://tools.ietf.org/html/rfc793
5. J. Daemen, V. Rijmen, *AES Proposal: Rijndael*. Proceedings of the First
   AES Conference, NIST, 1998.
6. R. Rivest, A. Shamir, L. Adleman, "A Method for Obtaining Digital
   Signatures and Public-Key Cryptosystems". *Communications of the ACM*,
   vol. 21, no. 2, 1978, pp. 120-126.
7. P. Shor, "Algorithms for Quantum Computation: Discrete Logarithms and
   Factoring". *Proceedings of the 35th Annual Symposium on Foundations of
   Computer Science*, IEEE, 1994, pp. 124-134.
8. R. Avanzi et al., *CRYSTALS-Kyber: Algorithm Specifications and Supporting
   Documentation*. NIST Post-Quantum Cryptography Standardization, 2017.
9. NIST, *SHA-3 Standard: Permutation-Based Hash and Extendable-Output
   Functions*. FIPS PUB 202, 2015.
