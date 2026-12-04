# Benchmarks

`bench_kem.py` times the building blocks of this project and prints a Markdown report in two parts:

1. Key establishment: RSA-2048 (key generation by the `cryptography` library, then the project's
   textbook wrap and unwrap of a 16-byte AES key) next to the project's Kyber-style KEM with the
   kyber512, kyber768 and kyber1024 parameters. Median and minimum time per operation, key and
   ciphertext sizes, and the ML-KEM sizes of FIPS 203 as a reference.
2. Symmetric throughput: the project's two from-scratch AES-128-CBC implementations (text mode in
   `AES.py` and `AESdec.py`, file mode in `AES_file.py` and `AESdec_file.py`) next to the library's
   AES-128-CBC on the same buffer. Every run also checks that each implementation produces exactly
   the library's ciphertext and decrypts it again.

Run it from the repository root; it needs only the packages in `requirements.txt` and keeps its key
files in a temporary directory:

    python benchmarks/bench_kem.py                               # print the report
    python benchmarks/bench_kem.py --out benchmarks/RESULTS.md   # also save it
    python benchmarks/bench_kem.py --help                        # --runs, --aes-runs, --aes-kib

[RESULTS.md](RESULTS.md) is the unedited output of one run, which took about half a minute. The
script exits with status 1 if a key-establishment or decryption round trip fails. The code under
test is educational: the figures say nothing about optimised implementations, and the Kyber-style
KEM is not ML-KEM (FIPS 203).
