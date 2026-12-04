# Architecture

This document describes how the application is put together and what each
pipeline does, as implemented in the current code. The first four diagrams are
English re-drawings of Figures 2-1 to 2-4 of the project report (see
[report-summary.md](report-summary.md)), checked against the source code. Where
the code differs from the report's figure, the diagram follows the code and a
line below it says what changed. All such differences, and the changes made to
the code since the graduation submission (v1.0), are collected in
[errata.md](errata.md).

Contents:

1. [Use cases](#1-use-cases)
2. [Encryption sequence](#2-encryption-sequence)
3. [Decryption sequence](#3-decryption-sequence)
4. [File transfer over TCP](#4-file-transfer-over-tcp)
5. [Module structure](#5-module-structure)
6. [Modes, inputs and output files](#6-modes-inputs-and-output-files)
7. [RSA + AES pipeline, step by step](#7-rsa--aes-pipeline-aes-cbc-hybrid)
8. [Kyber + AES pipeline, step by step](#8-kyber--aes-pipeline-aes-cbc-kyber)
9. [Shor attack window](#9-shor-attack-window)

## 1. Use cases

```mermaid
flowchart LR
    user(["User"])

    subgraph system["Encryption application"]
        uc_text(["Encrypt text"])
        uc_file(["Encrypt files"])
        uc_dec(["Decrypt"])
        uc_algo(["Choose algorithm"])
        uc_keys(["Generate key pairs"])
        uc_send(["Send files"])
        uc_recv(["Receive files"])
        uc_shor(["Simulate Shor attack"])
    end

    user --> uc_text
    user --> uc_file
    user --> uc_dec
    user --> uc_keys
    user --> uc_send
    user --> uc_recv
    user --> uc_shor

    uc_text -. include .-> uc_algo
    uc_file -. include .-> uc_algo
    uc_dec -. include .-> uc_algo
```

Difference from Figure 2-1: "Generate key pairs" is added. The report lists key
generation as a functional requirement but does not draw it; in the code it is
the "Generate Keys" button of the file-transfer window.

How the use cases map to the code:

| Use case | Where | Notes |
| --- | --- | --- |
| Encrypt text | Encryption window, mode `AES CBC` | Text in, Base64 text out, nothing is written to disk |
| Encrypt files | Encryption window, modes `AES CBC FILE`, `AES CBC HYBRID`, `AES CBC KYBER` | Signing is part of the `AES CBC HYBRID` mode, not a separate action |
| Decrypt | Decryption window, the same four modes | Signature verification is part of the `AES CBC HYBRID` mode |
| Choose algorithm | Drop-down list at the top of both windows | The form below the list is rebuilt for the selected mode |
| Generate key pairs | File-transfer window, "Generate Keys" | RSA-2048 key pair or Kyber-style key pair (kyber1024 parameters), chosen in a dialog |
| Send files, Receive files | File-transfer window | One ZIP archive per TCP connection |
| Simulate Shor attack | Shor attack window | Toy RSA keys of 4 to 16 bits |

## 2. Encryption sequence

```mermaid
sequenceDiagram
    actor U as User
    participant W as Encryption window
    participant A as Algorithm module
    participant FS as File system

    U->>W: Choose the algorithm in the drop-down list
    W->>W: Build the input form for that algorithm
    U->>W: Select the input file and key files
    U->>W: Enter or generate the key and the IV
    U->>W: Click Encrypt
    W->>A: Call the encryption function in a worker thread
    A->>FS: Read the input file and the key files
    FS-->>A: File contents
    A->>A: Encrypt
    A->>FS: Write the output files under Encrypted Files
    FS-->>A: Done
    A-->>W: Result text
    W-->>U: Show the result in the Logger Output panel
```

Difference from Figure 2-2: in the report the window reads the input file and
saves the encrypted file. In the code the window only collects the form values
(`Windows/encryption.py`, `encrypt_data`) and the algorithm function does all
file access itself. In the text mode `AES CBC` no file is involved.

## 3. Decryption sequence

```mermaid
sequenceDiagram
    actor U as User
    participant W as Decryption window
    participant A as Algorithm module
    participant FS as File system

    U->>W: Choose the algorithm in the drop-down list
    W->>W: Build the input form for that algorithm
    U->>W: Select the encrypted file
    alt AES CBC and AES CBC FILE
        U->>W: Enter the key and the IV
    else AES CBC HYBRID and AES CBC KYBER
        U->>W: Select the key files
    end
    U->>W: Click Decrypt
    W->>A: Call the decryption function in a worker thread
    A->>FS: Read the encrypted file and the files stored next to it
    FS-->>A: File contents
    A->>A: Decrypt, and in the HYBRID mode verify the signature
    A->>FS: Write the plaintext under Decrypted Files
    FS-->>A: Done
    A-->>W: Result text or error message
    W-->>U: Show the result in the Logger Output panel
```

Difference from Figure 2-3: the report shows the user entering the key and the
IV in every case. In the code that is true only for `AES CBC` and
`AES CBC FILE`; in the two hybrid modes the IV is read from the `.iv` file and
the AES key is recovered from the `.key.enc` file (RSA) or the `.ct` file
(Kyber) stored next to the selected `.enc` file. As in section 2, the algorithm
function, not the window, reads and writes the files.

## 4. File transfer over TCP

```mermaid
sequenceDiagram
    actor S as Sender
    participant SW as Transfer window of the sender
    participant RW as Transfer window of the receiver
    actor R as Receiver

    Note over S,SW: The files were encrypted beforehand in the Encryption window
    R->>RW: Click Start Server
    RW->>RW: Listen on the chosen port in a background thread
    S->>SW: Add files, set host and port, click Send Files
    SW->>SW: Pack the files into a temporary ZIP archive
    SW->>RW: Open a TCP connection
    SW->>RW: Header length as 10 ASCII characters
    SW->>RW: JSON header with archive name and size
    RW->>RW: Validate the header and the archive name
    loop Chunks of up to 65536 bytes
        SW->>RW: Archive bytes
        RW->>RW: Append to the archive file in Received Files
    end
    SW->>SW: Delete the temporary ZIP archive
    RW->>RW: Check every archive member, then extract
    RW->>RW: Delete the received ZIP archive
    RW-->>R: Message box naming the Received Files folder
    Note over RW,R: Decryption is a separate step in the Decryption window
```

Differences from Figure 2-4: the report draws "encrypt files" inside the
transfer window and "decrypt" at the receiver as steps of the transfer. In the
code the transfer window neither encrypts nor decrypts; it sends whatever files
are selected. The receiver extracts the archive automatically.

Details (`Windows/send_recive.py`, `Windows/transfer_utils.py`, `CONFIG.py`):

- The archive is named `transfer_YYYYMMDD_HHMMSS.zip`, is created next to the
  first selected file, stores every file under its base name, and is deleted
  after a successful send.
- Wire format, one archive per connection: a 10-character decimal length field,
  a JSON header `{"filename": ..., "filesize": ...}`, then the raw archive
  bytes. Nothing is sent back to the sender.
- The receiver accepts a header of at most 4096 bytes, a plain file name (no
  path separators, no `:`, no control characters; not `.` or `..`; at most 255
  characters) and a size of at most 4 GiB.
- The files end up in the new folder
  `Received Files/<archive name without .zip>/`. If that folder already
  exists, the transfer is refused before the archive body is read, so files
  received earlier are never overwritten; the same holds if a file with the
  name of the archive exists.
- The archive is written to disk chunk by chunk. Before extraction every
  archive member must resolve inside the destination folder and the declared
  uncompressed size must not exceed 4 GiB.
- A transfer that fails (connection closed early, invalid archive, failed
  check) leaves neither the archive nor the folder behind. The sender is not
  told: the protocol has no reply, and the receiver only writes the reason to
  its log.
- The window has to stay open while the server is used: the receiving thread
  writes to the log of the window, and a transfer that arrives after the
  window was closed is lost.
- Defaults: host `127.0.0.1`, port `5001`, chunk size 65536 bytes. The server
  socket is bound to all network interfaces.
- The connection is plain TCP. The peer is not authenticated and the stream is
  not encrypted, so confidentiality depends entirely on the files having been
  encrypted before they are sent.

## 5. Module structure

```mermaid
flowchart LR
    main["main.py<br/>main menu"]

    subgraph gui["Windows - Tkinter GUI"]
        enc["encryption.py<br/>encryption_forms.py"]
        dec["decryption.py<br/>decryption_forms.py"]
        transfer["send_recive.py<br/>file transfer and key generation"]
        tutil["transfer_utils.py<br/>socket protocol, no Tkinter"]
        atk["attack_gui.py<br/>Shor attack window"]
    end

    subgraph algo["Algorithms"]
        aes_text["AES.py, AESdec.py<br/>from-scratch AES-128-CBC for text"]
        aes_file["AES_file.py, AESdec_file.py<br/>from-scratch AES-128-CBC for files"]
        hybrid["AES_Hybrid_enc.py, AES_Hybrid_dec.py<br/>RSA + AES pipeline"]
        rsa_fn["rsa_function.py<br/>textbook RSA on integers"]
        kyber_pipe["AES_Kyber_enc.py, AES_Kyber_dec.py<br/>Kyber + AES pipeline"]
        kyber["Kyber_module.py<br/>educational Kyber-style KEM"]
        rsa_toy["rsa_module.py<br/>toy RSA, 4 to 16 bit moduli"]
        shor_c["classical_shor.py<br/>classical period finding"]
        shor_q["quantum_shor.py<br/>Qiskit circuit"]
        sha["sha256.py<br/>from-scratch SHA-256, not imported"]
    end

    subgraph libs["Libraries"]
        lib_crypto["cryptography<br/>AES-CBC, SHA-256, PKCS7 padding,<br/>PEM parsing, RSA-2048 key generation"]
        lib_numpy["numpy"]
        lib_hashlib["hashlib<br/>SHA3-256, SHAKE-128, SHAKE-256"]
        lib_qiskit["qiskit, qiskit-aer,<br/>qiskit-ibm-runtime"]
    end

    main --> enc
    main --> dec
    main --> transfer
    main --> atk

    enc --> aes_text
    enc --> aes_file
    enc --> hybrid
    enc --> kyber_pipe
    dec --> aes_text
    dec --> aes_file
    dec --> hybrid
    dec --> kyber_pipe

    transfer --> tutil
    transfer --> kyber
    transfer --> lib_crypto

    atk --> rsa_toy
    atk --> shor_c
    atk --> shor_q

    hybrid --> rsa_fn
    hybrid --> lib_crypto
    kyber_pipe --> kyber
    kyber_pipe --> lib_crypto
    kyber --> lib_numpy
    kyber --> lib_hashlib
    shor_q --> lib_qiskit
```

Reading the diagram:

- `main.py` opens one of four windows; each window is a `tkinter.Toplevel`.
  Only one of them is open at a time: while a window exists, every menu
  button brings it to the front instead of opening another one. `CONFIG.py`
  (not drawn) holds the window size, the fonts and the network defaults.
- The two stand-alone AES modes use the project's own cipher code, in two
  separate implementations of AES-128-CBC with PKCS#7 padding: `AES.py` and
  `AESdec.py` for text, `AES_file.py` and `AESdec_file.py` for files. Both
  reproduce the FIPS 197 example and give the same ciphertext as the
  `cryptography` library. The file-mode pair did not do so in v1.0; see
  [errata.md](errata.md), item 4.
- The two hybrid pipelines do not use the project's own AES or SHA-256 code.
  They take AES-CBC, PKCS#7 padding and SHA-256 from the `cryptography`
  library. The asymmetric part is the project's own code: `rsa_function.py` for
  the RSA pipeline and `Kyber_module.py` for the Kyber pipeline.
- `sha256.py` is a self-contained SHA-256 implementation that no other module
  imports.
- The file-transfer window is the only place where key pairs are generated:
  RSA-2048 with the `cryptography` library, the Kyber-style KEM with the
  kyber1024 parameters with `Kyber_module.py`.

## 6. Modes, inputs and output files

All output folders are created relative to the directory the application is
started from.

Encryption window (`Windows/encryption_forms.py`, `FORM_MAPPINGS`):

| Mode | Function | Inputs | Output |
| --- | --- | --- | --- |
| `AES CBC` | `Algorithms/AES.py`, `aes_encrypt` | Text, key of 16 characters, IV of 16 characters | Base64 ciphertext shown in the log |
| `AES CBC FILE` | `Algorithms/AES_file.py`, `process_and_save` | File, key of 16 ASCII characters, IV of 16 ASCII characters | `Encrypted Files/<name>.enc` (Base64 text) |
| `AES CBC HYBRID` | `Algorithms/AES_Hybrid_enc.py`, `hybrid_encrypt_file` | File, receiver's `public_key.pem`, sender's `private_key.pem`, key and IV as 32 hexadecimal digits each | `Encrypted Files/<stem>/` with `<name>.enc`, `<name>.key.enc`, `<name>.iv` |
| `AES CBC KYBER` | `Algorithms/AES_Kyber_enc.py`, `kyber_aes_encrypt_file` | File, receiver's `kyber_public.key`, IV as 32 hexadecimal digits | `Encrypted Files/<stem>_Kyber/` with `<name>.enc`, `<name>.ct`, `<name>.iv` |

Decryption window (`Windows/decryption_forms.py`, `FORM_MAPPINGS`):

| Mode | Function | Inputs | Output |
| --- | --- | --- | --- |
| `AES CBC` | `Algorithms/AESdec.py`, `aes_decrypt` | Base64 ciphertext, key, IV | Plaintext shown in the log |
| `AES CBC FILE` | `Algorithms/AESdec_file.py`, `process_and_restore` | `.enc` file, key, IV | `Decrypted Files/<name>` |
| `AES CBC HYBRID` | `Algorithms/AES_Hybrid_dec.py`, `decrypt_hybrid_file` | `.enc` file, receiver's `private_key.pem`, sender's `public_key.pem` | `Decrypted Files/<name>` |
| `AES CBC KYBER` | `Algorithms/AES_Kyber_dec.py`, `kyber_aes_decrypt_file` | `.enc` file, receiver's `kyber_private.key` | `Decrypted Files/<name>` |

`<name>` is the input file name including its extension (for example
`notes.txt`) and `<stem>` is the name without the last extension (`notes`).
In the `AES CBC FILE` mode the key and IV fields also accept the path of a text
file that contains the value. Files encrypted in that mode by v1.0 cannot be
decrypted by the current version, because the cipher was corrected afterwards;
see [Compatibility with v1.0](errata.md#compatibility-with-v10).

The form labels read "Enter Key (16 bytes)" and "Enter IV (16 bytes)" in every
mode, but the expected notation differs: the two stand-alone AES modes take the
16 bytes as 16 typed characters, the two hybrid modes take them as 32
hexadecimal digits and offer a "Generate" button that fills in random values.

Key files written by "Generate Keys" in the file-transfer window:

| File | Content |
| --- | --- |
| `Keys/Rsa/private_key.pem` | RSA-2048 private key, PEM, not password protected |
| `Keys/Rsa/public_key.pem` | RSA-2048 public key, PEM (SubjectPublicKeyInfo), public exponent 65537 |
| `Keys/Kyber/kyber_private.key` | Secret key of the Kyber-style KEM (kyber1024 parameters), raw bytes, 3168 bytes |
| `Keys/Kyber/kyber_public.key` | Public key of the Kyber-style KEM (kyber1024 parameters), raw bytes, 1568 bytes |

Existing key files are never overwritten: if either file of a pair exists, the
window shows a warning and generates nothing.

## 7. RSA + AES pipeline (`AES CBC HYBRID`)

The scheme is sign-then-encrypt. Two RSA key pairs are involved: the sender
signs with the sender's private key, and the AES key is wrapped with the
receiver's public key.

Encryption, `hybrid_encrypt_file` in `Algorithms/AES_Hybrid_enc.py`:

1. Load the receiver's public key and the sender's private key from PEM files
   and take the integers `n`, `e` and `d` from them.
2. Decode the AES key and the IV from hexadecimal; both must be 16 bytes.
3. Read the whole input file into memory.
4. Compute the SHA-256 digest of the file.
5. Sign: `signature = digest^d mod n` with the sender's private key
   (`rsa_sign`), written as a byte string as long as the modulus (256 bytes for
   RSA-2048).
6. Build `4-byte big-endian signature length || signature || file contents`.
7. Apply PKCS#7 padding and encrypt with AES-128-CBC.
8. Wrap the AES key: `key^e mod n` with the receiver's public key
   (`rsa_encrypt`).
9. Write three Base64 text files to `Encrypted Files/<stem>/`:
   `<name>.enc` (ciphertext), `<name>.key.enc` (wrapped AES key) and
   `<name>.iv` (IV).
10. Return a text with the output folder, the AES key, the SHA-256 digest and
    the signature in hexadecimal; the window shows it in the log.

Decryption, `decrypt_hybrid_file` in `Algorithms/AES_Hybrid_dec.py`:

1. Load the receiver's private key and the sender's public key from PEM files.
2. Take the selected `<name>.enc` and read `<name>.key.enc` and `<name>.iv`
   from the same folder; Base64-decode all three.
3. Unwrap the AES key: `c^d mod n` with the receiver's private key
   (`rsa_decrypt`), keeping the last 16 bytes.
4. Decrypt with AES-128-CBC and remove the PKCS#7 padding.
5. Split the result into signature length, signature and file contents.
6. Compute the SHA-256 digest of the file contents and check
   `signature^e mod n == digest` with the sender's public key (`rsa_verify`).
   If the check fails, an error is raised and nothing is written.
7. Write the file contents to `Decrypted Files/<name>`.
8. Return a text with the output path, the AES key, the digest and the
   signature in hexadecimal.

Properties of this pipeline, as implemented:

- RSA is used without a padding scheme (no OAEP for the key wrap, no PSS or
  PKCS#1 v1.5 for the signature). The key wrap is deterministic: the same AES
  key and public key always give the same `.key.enc`.
- AES-CBC is used without a MAC. Integrity rests on the RSA signature inside
  the ciphertext, which is checked only after decryption.
- AES, SHA-256, padding and PEM parsing come from the `cryptography` library;
  the RSA arithmetic is Python's built-in `pow`.

## 8. Kyber + AES pipeline (`AES CBC KYBER`)

Only the receiver has a key pair. The sender encapsulates a fresh 32-byte
secret to the receiver's public key and uses that secret directly as the AES
key. Both sides use the `kyber1024` parameter set (`k=4, eta1=2, eta2=2,
du=11, dv=5`).

Encryption, `kyber_aes_encrypt_file` in `Algorithms/AES_Kyber_enc.py`:

1. Call `encapsulate` from `Kyber_module.py` with the receiver's
   `kyber_public.key`. It returns the KEM ciphertext (1920 bytes) and a 32-byte
   shared secret.
2. Decode the IV from hexadecimal; it must be 16 bytes, and the shared secret
   must be 32 bytes.
3. Read the whole input file into memory.
4. Apply PKCS#7 padding and encrypt with AES-256-CBC, using the shared secret
   as the key.
5. Write three Base64 text files to `Encrypted Files/<stem>_Kyber/`:
   `<name>.enc` (ciphertext), `<name>.ct` (KEM ciphertext) and `<name>.iv`
   (IV).
6. Return a text with the output folder, the AES key and the IV in
   hexadecimal.

Decryption, `kyber_aes_decrypt_file` in `Algorithms/AES_Kyber_dec.py`:

1. Take the selected `<name>.enc` and locate `<name>.ct` and `<name>.iv` in the
   same folder.
2. Call `decapsulate` with the receiver's `kyber_private.key` and the `.ct`
   file to recover the 32-byte shared secret. If the KEM ciphertext, compared
   byte for byte after Base64 decoding, does not pass the re-encryption
   check, `decapsulate` returns a different secret derived from a random
   value stored in the secret key (implicit rejection) instead of raising an
   error. The Base64 text itself is decoded leniently: characters outside
   the Base64 alphabet in the `.ct` file are ignored.
3. Base64-decode the IV and the ciphertext.
4. Decrypt with AES-256-CBC and remove the PKCS#7 padding.
5. Write the result to `Decrypted Files/<name>`.
6. Return a text with the output path, the AES key and the IV in hexadecimal.

Properties of this pipeline, as implemented:

- There is no signature and no MAC, so the sender is not authenticated and a
  modified `.enc` file is not detected unless the modification happens to break
  the padding.
- `Kyber_module.py` is an educational, Kyber-style KEM written from scratch. It
  round-trips correctly, but it differs from the ML-KEM standard (FIPS 203) in
  several ways and is not interoperable with it; see [errata.md](errata.md),
  item 5.
- AES-CBC and the padding come from the `cryptography` library.

## 9. Shor attack window

`Windows/attack_gui.py` combines three modules:

- `rsa_module.py` generates a toy RSA key whose modulus has exactly the
  requested number of bits (4 to 16) and encrypts a message one character at a
  time.
- `classical_shor.py` factors the modulus with the classical part of Shor's
  algorithm: it picks a random base `a`, finds the period of `a^x mod n` by
  trying every exponent, and derives the factors from
  `gcd(a^(r/2) +/- 1, n)`. A base whose period is odd or gives only a trivial
  root is discarded. After five such bases the attack gives up and can be
  started again (measured: for 19 of 3000 random 16-bit keys).
- `quantum_shor.py` builds a Qiskit circuit with `2 * ceil(log2 n)` counting
  qubits and `ceil(log2 n)` work qubits, runs it on the local Aer simulator
  (8192 shots) or on IBM Quantum hardware (4096 shots), and validates every
  candidate period classically before using it.

The circuit is a simplified demonstration, as the report also states: the
controlled modular multiplication of Shor's algorithm is replaced by CNOT gates
that XOR the bits of `a^(2^i) mod n` into the work register. For `n = 15` the
circuit consists only of X, Hadamard, CNOT, controlled-phase and SWAP gates
plus the final measurements. The inverse QFT acts on the counting register
with qubit 0 as the least significant bit; v1.0 applied it in reversed bit
order ([errata.md](errata.md), defect 4). That correction does not make the
circuit an implementation of Shor's order finding, because the multiplier is
still a controlled XOR. A successful simulated attack therefore shows little
about the circuit: the post-processing examines the ten most frequent
outcomes, tries small multiples of each candidate and moves on to up to 20
bases, and in a control run with uniformly random measurement outcomes it
factored 15, 21, 35, 77 and 143 in 999 of 1000 runs.

Limits enforced by the window:

| Attack | Limit | Largest key |
| --- | --- | --- |
| Classical | none beyond the 16-bit key size | 16 bits |
| Local simulator | 24 qubits | 8 bits |
| IBM hardware | 29 qubits | 9 bits |

The circuit has `3 * ceil(log2 n)` qubits, and the simulator keeps a state
vector of up to `16 * 2^qubits` bytes, eight times more for every further key
bit. Measured with qiskit-aer 0.18 on a machine with 4 CPU cores and 15 GB of
memory: 12 attacks on the 8-bit modulus 143 (24 qubits) took 19 s in total;
one period-finding attempt for the 9-bit modulus 299 (27 qubits) took 26 s
and 2.3 GB, and an attack makes up to 20 such attempts; a circuit of 30
qubits (10-bit key) was rejected, because the simulator accepted at most 29
qubits on that machine. The window therefore stops the simulated attack at 8
bits; v1.0 started it for every key up to its 12-bit limit.

The IBM hardware attack reads the API token from the `IBM_QUANTUM_TOKEN`
environment variable and the instance name from `IBM_QUANTUM_INSTANCE`
(default `college`).
