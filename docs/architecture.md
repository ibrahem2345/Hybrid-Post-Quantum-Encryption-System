# Architecture

This document describes how the application is put together and what each
pipeline does, as implemented in the current code. The first four diagrams are
English re-drawings of Figures 2-1 to 2-4 of the project report (see
[report-summary.md](report-summary.md)), checked against the source code. Where
the code differs from the report's figure, the diagram follows the code and a
line below it says what changed. All such differences, and the changes made to
the code since the graduation submission (v1.0), are collected in
[errata.md](errata.md).

The file pipelines described in sections 6 to 8 were redesigned after
graduation (ML-KEM according to FIPS 203, the hybrid X25519 + ML-KEM-768 mode,
RSA-OAEP and RSA-PSS, AES-256-GCM). The report describes the v1.0 pipelines
(textbook RSA, a Kyber-style KEM, AES-CBC); they are kept in the tag `v1.0`.

Contents:

1. [Use cases](#1-use-cases)
2. [Encryption sequence](#2-encryption-sequence)
3. [Decryption sequence](#3-decryption-sequence)
4. [File transfer over TCP](#4-file-transfer-over-tcp)
5. [Module structure](#5-module-structure)
6. [Modes, inputs and output files](#6-modes-inputs-and-output-files)
7. [RSA pipeline, step by step](#7-rsa-pipeline-rsa-oaep--aes-gcm-signed)
8. [ML-KEM and hybrid pipelines, step by step](#8-ml-kem-and-hybrid-pipelines)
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
| Encrypt files | Encryption window, modes `AES CBC FILE`, `RSA-OAEP + AES-GCM (signed)`, `ML-KEM-1024 + AES-GCM`, `X25519 + ML-KEM-768 + AES-GCM (hybrid)` | Signing is part of the RSA mode, not a separate action |
| Decrypt | Decryption window, the same five modes | Signature verification is part of the RSA mode |
| Choose algorithm | Drop-down list at the top of both windows | The form below the list is rebuilt for the selected mode |
| Generate key pairs | File-transfer window, "Generate Keys" | RSA-2048, ML-KEM-1024 or hybrid X25519 + ML-KEM-768 key pair, chosen in a dialog |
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
    U->>W: In the two AES CBC modes, enter the key and the IV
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
file access itself. In the text mode `AES CBC` no file is involved. In the
three public-key modes the symmetric key and the nonce are generated inside
the pipeline for every file; the user no longer types them.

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
    else RSA, ML-KEM and hybrid modes
        U->>W: Select the key files
    end
    U->>W: Click Decrypt
    W->>A: Call the decryption function in a worker thread
    A->>FS: Read the encrypted file and the files stored next to it
    FS-->>A: File contents
    A->>A: Decrypt and authenticate, and in the RSA mode verify the signature
    A->>FS: Write the plaintext under Decrypted Files
    FS-->>A: Done
    A-->>W: Result text or error message
    W-->>U: Show the result in the Logger Output panel
```

Difference from Figure 2-3: the report shows the user entering the key and the
IV in every case. In the code that is true only for `AES CBC` and
`AES CBC FILE`; in the public-key modes the wrapped key or KEM ciphertext and
the nonce are read from the header of the `.enc` container. As in section 2,
the algorithm function, not the window, reads and writes the files.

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
        transfer["send_recive.py<br/>file transfer"]
        keys["key_files.py<br/>key generation, no Tkinter"]
        tutil["transfer_utils.py<br/>socket protocol, no Tkinter"]
        atk["attack_gui.py<br/>Shor attack window"]
    end

    subgraph algo["Algorithms"]
        aes_text["AES.py, AESdec.py<br/>from-scratch AES-128-CBC for text"]
        aes_file["AES_file.py, AESdec_file.py<br/>from-scratch AES-128-CBC for files"]
        rsa_pipe["AES_Hybrid_enc.py, AES_Hybrid_dec.py<br/>RSA-OAEP + RSA-PSS pipeline"]
        mlkem_pipe["AES_Kyber_enc.py, AES_Kyber_dec.py<br/>ML-KEM-1024 pipeline"]
        xwing_pipe["AES_XWing_enc.py, AES_XWing_dec.py<br/>hybrid KEM pipeline"]
        envelope["envelope.py<br/>container, AES-256-GCM, HKDF"]
        hybrid["hybrid_kem.py<br/>X25519 + ML-KEM-768 (X-Wing)"]
        mlkem["ml_kem.py<br/>from-scratch ML-KEM, FIPS 203"]
        x25519["x25519.py<br/>from-scratch X25519, RFC 7748"]
        kyber["Kyber_module.py<br/>v1.0 names, file helpers"]
        rsa_toy["rsa_module.py<br/>toy RSA, 4 to 16 bit moduli"]
        shor_c["classical_shor.py<br/>classical period finding"]
        shor_q["quantum_shor.py<br/>Qiskit circuit"]
    end

    subgraph libs["Libraries"]
        lib_crypto["cryptography<br/>AES-GCM, HKDF, RSA-OAEP, RSA-PSS,<br/>PEM, RSA key generation"]
        lib_hashlib["hashlib<br/>SHA3-256/512, SHAKE-128/256"]
        lib_qiskit["qiskit, qiskit-aer,<br/>qiskit-ibm-runtime"]
    end

    main --> enc
    main --> dec
    main --> transfer
    main --> atk

    enc --> aes_text
    enc --> aes_file
    enc --> rsa_pipe
    enc --> mlkem_pipe
    enc --> xwing_pipe
    dec --> aes_text
    dec --> aes_file
    dec --> rsa_pipe
    dec --> mlkem_pipe
    dec --> xwing_pipe

    transfer --> tutil
    transfer --> keys
    keys --> mlkem
    keys --> hybrid
    keys --> lib_crypto

    atk --> rsa_toy
    atk --> shor_c
    atk --> shor_q

    rsa_pipe --> envelope
    mlkem_pipe --> envelope
    xwing_pipe --> envelope
    rsa_pipe --> lib_crypto
    mlkem_pipe --> mlkem
    xwing_pipe --> hybrid
    hybrid --> mlkem
    hybrid --> x25519
    kyber --> mlkem
    envelope --> lib_crypto
    mlkem --> lib_hashlib
    hybrid --> lib_hashlib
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
- The three public-key pipelines share `envelope.py`: one container file,
  AES-256-GCM over the content with the header as associated data, and HKDF
  for the KEM modes. AES-GCM, HKDF and the RSA padding schemes come from the
  `cryptography` library. The post-quantum and elliptic-curve parts are the
  project's own code: `ml_kem.py` (FIPS 203), `x25519.py` (RFC 7748) and
  `hybrid_kem.py` (X-Wing), with SHA-3 and SHAKE from `hashlib`.
- `Kyber_module.py` keeps the function names of v1.0 as a thin layer over
  `ml_kem.py`. `rsa_function.py` (textbook RSA) and `sha256.py` are no longer
  imported by the application; the tests use them.
- The file-transfer window is the only place where key pairs are generated,
  through `key_files.py`.
- The encryption and decryption windows run the pipeline in a worker thread;
  the form values are read before the thread starts and the result comes back
  through a queue that the main loop polls, so only the main thread touches Tk
  widgets.

## 6. Modes, inputs and output files

All output folders are created relative to the directory the application is
started from.

Encryption window (`Windows/encryption_forms.py`, `FORM_MAPPINGS`):

| Mode | Function | Inputs | Output |
| --- | --- | --- | --- |
| `AES CBC` | `Algorithms/AES.py`, `aes_encrypt` | Text, key of 16 characters, IV of 16 characters | Base64 ciphertext shown in the log |
| `AES CBC FILE` | `Algorithms/AES_file.py`, `process_and_save` | File, key of 16 ASCII characters, IV of 16 ASCII characters | `Encrypted Files/<name>.enc` (Base64 text) |
| `RSA-OAEP + AES-GCM (signed)` | `Algorithms/AES_Hybrid_enc.py`, `hybrid_encrypt_file` | File, receiver's `public_key.pem`, sender's `private_key.pem` | `Encrypted Files/<stem>/<name>.enc` |
| `ML-KEM-1024 + AES-GCM` | `Algorithms/AES_Kyber_enc.py`, `kyber_aes_encrypt_file` | File, receiver's `ml_kem_1024_public.key` | `Encrypted Files/<stem>_MLKEM/<name>.enc` |
| `X25519 + ML-KEM-768 + AES-GCM (hybrid)` | `Algorithms/AES_XWing_enc.py`, `xwing_encrypt_file` | File, receiver's `hybrid_public.key` | `Encrypted Files/<stem>_Hybrid/<name>.enc` |

Decryption window (`Windows/decryption_forms.py`, `FORM_MAPPINGS`):

| Mode | Function | Inputs | Output |
| --- | --- | --- | --- |
| `AES CBC` | `Algorithms/AESdec.py`, `aes_decrypt` | Base64 ciphertext, key, IV | Plaintext shown in the log |
| `AES CBC FILE` | `Algorithms/AESdec_file.py`, `process_and_restore` | `.enc` file, key, IV | `Decrypted Files/<name>` |
| `RSA-OAEP + AES-GCM (signed)` | `Algorithms/AES_Hybrid_dec.py`, `decrypt_hybrid_file` | `.enc` file, receiver's `private_key.pem`, sender's `public_key.pem` | `Decrypted Files/<name>` |
| `ML-KEM-1024 + AES-GCM` | `Algorithms/AES_Kyber_dec.py`, `kyber_aes_decrypt_file` | `.enc` file, receiver's `ml_kem_1024_private.key` | `Decrypted Files/<name>` |
| `X25519 + ML-KEM-768 + AES-GCM (hybrid)` | `Algorithms/AES_XWing_dec.py`, `xwing_decrypt_file` | `.enc` file, receiver's `hybrid_private.key` | `Decrypted Files/<name>` |

`<name>` is the input file name including its extension (for example
`notes.txt`) and `<stem>` is the name without the last extension (`notes`).
In the `AES CBC FILE` mode the key and IV fields also accept the path of a text
file that contains the value.

The container written by the three public-key modes (`Algorithms/envelope.py`):

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | Magic `HPQE` |
| 4 | 1 | Format version, 2 |
| 5 | 1 | Suite: 1 RSA, 2 ML-KEM-1024, 3 X25519 + ML-KEM-768 |
| 6 | 2 | Length L of the next field, big endian |
| 8 | L | RSA-OAEP wrapped key (256 bytes for RSA-2048) or KEM ciphertext (1568 or 1120 bytes) |
| 8 + L | 12 | AES-GCM nonce |
| 20 + L | rest | AES-256-GCM ciphertext and 16-byte tag |

Bytes 0 to 20 + L are the associated data of AES-GCM, so a change anywhere in
the file is detected. A file of another mode is refused with a message that
names the right mode, and a file written by v1.0 is refused because it lacks
the magic bytes.

Key files written by "Generate Keys" in the file-transfer window
(`Windows/key_files.py`):

| File | Content |
| --- | --- |
| `Keys/Rsa/private_key.pem` | RSA-2048 private key, PEM, not password protected |
| `Keys/Rsa/public_key.pem` | RSA-2048 public key, PEM (SubjectPublicKeyInfo), public exponent 65537 |
| `Keys/ML-KEM/ml_kem_1024_private.key` | ML-KEM-1024 decapsulation key as in FIPS 203, 3168 bytes |
| `Keys/ML-KEM/ml_kem_1024_public.key` | ML-KEM-1024 encapsulation key as in FIPS 203, 1568 bytes |
| `Keys/Hybrid/hybrid_private.key` | X-Wing private seed, 32 bytes; both component keys are derived from it |
| `Keys/Hybrid/hybrid_public.key` | ML-KEM-768 encapsulation key followed by the X25519 public key, 1216 bytes |

Existing key files are never overwritten: if either file of a pair exists, the
window shows a warning and generates nothing.

## 7. RSA pipeline (`RSA-OAEP + AES-GCM (signed)`)

The scheme is sign-then-encrypt. Two RSA key pairs are involved: the sender
signs with the sender's private key, and the file key is wrapped with the
receiver's public key. Both keys must have at least 2048 bits.

Encryption, `hybrid_encrypt_file` in `Algorithms/AES_Hybrid_enc.py`:

1. Load the receiver's public key and the sender's private key from PEM files.
2. Read the whole input file into memory.
3. Sign with RSA-PSS (SHA-256, MGF1-SHA-256, 32-byte salt) the message
   `"HPQE v2 RSA-PSS signature" || SHA-256(receiver's public key, DER) || file`.
   Binding the receiver's key into the signature stops the receiver from
   re-encrypting a signed file to a third party under the sender's name.
4. Build `4-byte big-endian signature length || signature || file contents`.
5. Generate a random 32-byte AES key and wrap it with RSA-OAEP (SHA-256).
6. Encrypt step 4 with AES-256-GCM under a random 12-byte nonce, with the
   container header as associated data, and write the container.
7. Return a text with the output file, the SHA-256 digest of the file and the
   signature; the AES key is not shown.

Decryption, `decrypt_hybrid_file` in `Algorithms/AES_Hybrid_dec.py`:

1. Load the receiver's private key and the sender's public key.
2. Parse the container; refuse it if the magic, version or suite is wrong.
3. Unwrap the key with RSA-OAEP. A wrong private key or a modified wrapped key
   raises an error.
4. Decrypt and authenticate with AES-256-GCM. Any modified byte raises an error.
5. Verify the RSA-PSS signature against the sender's public key and the
   receiver's own public key. If it fails, an error is raised.
6. Only then write the file contents to `Decrypted Files/<name>`.

## 8. ML-KEM and hybrid pipelines

Only the receiver has a key pair. The sender encapsulates to the receiver's
public key, derives the file key from the shared secret and encrypts.

Encryption, `kyber_aes_encrypt_file` (`AES_Kyber_enc.py`) and
`xwing_encrypt_file` (`AES_XWing_enc.py`):

1. Read the receiver's public key and check its length; ML-KEM additionally
   applies the modulus check of FIPS 203, section 7.2.
2. Encapsulate: `ml_kem.encaps` with ML-KEM-1024 (ciphertext 1568 bytes), or
   `hybrid_kem.encaps` with X25519 + ML-KEM-768 (ciphertext 1088 + 32 = 1120
   bytes). Both return a 32-byte shared secret.
3. Derive the AES-256 key with HKDF-SHA256 from the shared secret, with an
   `info` string that names the suite.
4. Encrypt the file with AES-256-GCM, with the header (which contains the KEM
   ciphertext) as associated data, and write the container.

Decryption, `kyber_aes_decrypt_file` (`AES_Kyber_dec.py`) and
`xwing_decrypt_file` (`AES_XWing_dec.py`):

1. Read the private key and check its length (ML-KEM: also the hash check of
   FIPS 203, section 7.3).
2. Parse the container and decapsulate the KEM ciphertext. A modified KEM
   ciphertext is not an error at this point: ML-KEM's implicit rejection
   returns a pseudorandom secret.
3. Derive the AES key with HKDF and decrypt with AES-256-GCM. A wrong private
   key or any modification, including one of the KEM ciphertext, makes the
   GCM tag check fail, and nothing is written.

The hybrid KEM (`Algorithms/hybrid_kem.py`) follows X-Wing
(draft-connolly-cfrg-xwing-kem): the 32-byte private seed is expanded with
SHAKE-256 into the ML-KEM-768 seeds `d`, `z` and the X25519 private key; the
shared secret is `SHA3-256(ss_ML-KEM || ss_X25519 || ct_X25519 || pk_X25519 ||
label)`. It is the general-purpose counterpart of the TLS 1.3 group
X25519MLKEM768, which uses the same two algorithms but feeds the concatenated
secrets into the TLS key schedule.

Properties of these pipelines: confidentiality and integrity, but no sender
authentication. Anyone who has the receiver's public key can produce a file
that decrypts correctly; the test
`test_known_limitation_kem_modes_do_not_authenticate_the_sender` shows it.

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
