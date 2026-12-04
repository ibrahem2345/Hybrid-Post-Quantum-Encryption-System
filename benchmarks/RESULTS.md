# Benchmark results

Date: 2026-12-04

Command, run from the repository root:

    python benchmarks/bench_kem.py --out benchmarks/RESULTS.md

**Read this first.** These numbers describe the educational code of this repository on one machine.
The Kyber-style KEM and the project's AES spend most of their time in interpreted Python loops
written for readability, without optimisation and without constant-time behaviour, whereas the RSA
row runs compiled code (OpenSSL for key generation, CPython's built-in big-integer `pow` for wrap
and unwrap). The timings therefore say nothing about optimised production implementations of RSA,
ML-KEM or AES and must not be read as a comparison of the algorithms themselves. The Kyber-style KEM
is not ML-KEM (FIPS 203): it deviates from the standard and is not interoperable with it, and the
names kyber512, kyber768 and kyber1024 only identify the parameters it uses. No security level is
claimed for it, so the rows are not matched in strength. The RSA wrap and unwrap are textbook RSA
without padding.

## Environment

| Item      | Value                                                                 |
| --------- | --------------------------------------------------------------------- |
| Python    | CPython 3.13.18                                                       |
| Platform  | Linux-6.18.44-fc-v1252-x86_64-with-glibc2.39                          |
| CPU       | Intel(R) Xeon(R) Processor @ 2.30GHz, 4 logical CPUs, virtual machine |
| Memory    | 15.7 GiB                                                              |
| Libraries | numpy 2.5.3, cryptography 50.0.1 (OpenSSL 4.0.2 25 Aug 2026)          |

Timer: `time.perf_counter`, one process, one operation at a time. Every figure is the median or the
minimum over the stated number of runs, after one untimed warm-up run. A call that takes well under
a millisecond is repeated inside each run and averaged. The whole benchmark took 27 s.

## 1. Key establishment

Time per operation, 30 runs, a new key pair in every run.

| Scheme                                                      | Key generation median (ms) | min (ms) | Encapsulate / wrap median (ms) | min (ms) | Decapsulate / unwrap median (ms) | min (ms) |
| ----------------------------------------------------------- | -------------------------: | -------: | -----------------------------: | -------: | -------------------------------: | -------: |
| RSA-2048 (library key generation, textbook wrap and unwrap) |                       33.5 |     6.64 |                         0.0975 |   0.0928 |                             19.5 |     18.6 |
| Kyber-style KEM, kyber512 parameters (this project)         |                       7.45 |     7.08 |                           10.6 |     10.5 |                             14.0 |     13.6 |
| Kyber-style KEM, kyber768 parameters (this project)         |                       15.2 |     14.7 |                           20.0 |     19.6 |                             24.7 |     24.2 |
| Kyber-style KEM, kyber1024 parameters (this project)        |                       26.7 |     25.9 |                           33.0 |     32.4 |                             39.3 |     38.5 |

What is timed:

- RSA-2048 key generation is `rsa.generate_private_key(public_exponent=65537, key_size=2048)` of the
  `cryptography` library, the call the application's key-generation dialog makes. Its time varies
  from run to run because it searches for random primes.
- RSA wrap and unwrap are this project's `rsa_function.rsa_encrypt` and `rsa_decrypt` of a random
  16-byte AES key, as in the RSA + AES pipeline: one modular exponentiation with Python's built-in
  `pow`, with the full private exponent for the unwrap (no CRT). The wrap was called 197 times per
  run and averaged.
- Loading the PEM key files, which the RSA + AES pipeline does before each of these operations, is
  not included. Measured separately in the same runs, it took a median of 0.0507 ms for the public
  key and 31.1 ms for the private key.
- The Kyber-style rows are `Kyber_module.keygen`, `encapsulate` and `decapsulate`. The module only
  offers a file-based API, so these figures include writing or reading the key and ciphertext files
  in a temporary directory. The application uses the kyber1024 parameters.
- In every run both sides were compared: 120 of 120 runs ended with the same secret on both sides.

Sizes:

| Scheme                                                  | Public key (bytes) | Private key (bytes) | Ciphertext / wrapped key (bytes) | Secret carried (bytes) |
| ------------------------------------------------------- | -----------------: | ------------------: | -------------------------------: | ---------------------: |
| RSA-2048 (keys in DER encoding)                         |                294 |           1188-1193 |                              256 |                     16 |
| Kyber-style KEM, kyber512 parameters (this project)     |                800 |                1632 |                             1152 |                     32 |
| *ML-KEM-512, FIPS 203 (reference value, not measured)*  |              *800* |              *1632* |                            *768* |                   *32* |
| Kyber-style KEM, kyber768 parameters (this project)     |               1184 |                2400 |                             1536 |                     32 |
| *ML-KEM-768, FIPS 203 (reference value, not measured)*  |             *1184* |              *2400* |                           *1088* |                   *32* |
| Kyber-style KEM, kyber1024 parameters (this project)    |               1568 |                3168 |                             1920 |                     32 |
| *ML-KEM-1024, FIPS 203 (reference value, not measured)* |             *1568* |              *3168* |                           *1568* |                   *32* |

- The rows in italics are the sizes that FIPS 203 specifies for ML-KEM (encapsulation key,
  decapsulation key, ciphertext, shared secret). They are quoted for comparison and were not
  measured; nothing in this repository implements ML-KEM.
- The Kyber-style sizes are those of the key files written by `keygen` and of the ciphertext
  returned by `encapsulate`. The ciphertext is larger than an ML-KEM ciphertext because
  `KyberCiphertext.to_bytes` stores every coefficient in 12 bits, although the coefficients were
  compressed to du or dv bits; ML-KEM packs them into du and dv bits.
- The RSA key sizes are DER encodings (SubjectPublicKeyInfo and PKCS#1 RSAPrivateKey); a range means
  that the length differed between key pairs. The application stores the same keys as PEM text files
  of 451 and 1671-1679 bytes.
- The RSA row carries a 16-byte AES-128 key chosen by the sender; the KEM rows produce a 32-byte
  shared secret, which the Kyber pipeline uses as an AES-256 key.

## 2. Symmetric throughput

AES-128-CBC with PKCS#7 padding on one buffer of 32768 random bytes (32 KiB), 5 runs. Throughput is
the buffer size divided by the median time (1 MB = 10^6 bytes).

| Implementation                                            | Encrypt median (ms) | min (ms) |   MB/s | Decrypt median (ms) | min (ms) |   MB/s | Same ciphertext as library |
| --------------------------------------------------------- | ------------------: | -------: | -----: | ------------------: | -------: | -----: | -------------------------: |
| This project, text mode (`AES.py`, `AESdec.py`)           |                 500 |      494 | 0.0656 |                 909 |      898 | 0.0360 |                        yes |
| This project, file mode (`AES_file.py`, `AESdec_file.py`) |                 488 |      485 | 0.0672 |                 901 |      897 | 0.0364 |                        yes |
| `cryptography` library                                    |              0.0235 |   0.0234 |   1394 |             0.00882 |  0.00880 |   3715 |                  reference |

- The same key, IV and buffer are used for every row. Padding is included; the Base64 encoding that
  the application applies to its output is not.
- Text mode is timed through `AES.aes_encrypt1` (after `AES.pkcs7_pad`) and
  `AESdec.aes_decrypt_cbc`, file mode through `AES_file.aes_cbc_encrypt` and
  `AESdec_file.aes_cbc_decrypt`. Both expand the key again for every block and multiply in GF(2^8)
  bit by bit.
- Each from-scratch implementation produced exactly the library's ciphertext for this key, IV and
  buffer, and its own decryption restored the buffer.
- The library call was repeated 782 times per run and averaged.
