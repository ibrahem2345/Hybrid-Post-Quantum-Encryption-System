# Documentation

| Document | Content |
| --- | --- |
| [architecture.md](architecture.md) | How the application is built: use cases, sequence diagrams, module structure, the inputs and output files of every mode, and both hybrid pipelines step by step |
| [report-summary.md](report-summary.md) | English summary of the Arabic project report |
| [errata.md](errata.md) | Differences between the report and the current code, each with its status, and the changes made since the graduation submission (v1.0), including four defects that were found by the tests and fixed |

## Screenshots

The screenshots in [images/](images/) are the figures of section 3.24 of the
project report, unmodified.

| File | Report figure | Shows |
| --- | --- | --- |
| [main-menu.png](images/main-menu.png) | 3-1 | Main menu with the buttons Encryption, Decryption, Send/Receive Encrypted Data, Shor Attack and Close |
| [encryption-window.png](images/encryption-window.png) | 3-2 | Encryption window with the empty form of the `AES CBC HYBRID` mode |
| [decryption-window.png](images/decryption-window.png) | 3-3 | Decryption window with the empty form of the `AES CBC HYBRID` mode |
| [file-transfer-window.png](images/file-transfer-window.png) | 3-4 | File-transfer window: file list, host and port, Send Files, Start Server, Generate Keys, progress bar and log |
| [shor-attack-window.png](images/shor-attack-window.png) | 3-5 | Shor attack window: toy RSA key generation, encryption and decryption on the left, the three attacks and their results on the right |
| [hybrid-encryption-result.png](images/hybrid-encryption-result.png) | 3-6 | Result of encrypting a text file in the `AES CBC HYBRID` mode: output folder, AES key, SHA-256 digest and signature in the log |
| [hybrid-decryption-result.png](images/hybrid-decryption-result.png) | 3-7 | Result of decrypting the same file after the signature check: output path, AES key, digest and signature in the log |
