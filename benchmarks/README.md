# Benchmarks and verification

Two scripts, each of which records its environment (date, commit, Python, CPU, `cryptography` and
OpenSSL versions) in its report:

- `verify_conformance.py` checks correctness: the pytest suite per module, every NIST ACVP vector
  for ML-KEM, the X-Wing and RFC 7748 vectors, and random cross-checks against OpenSSL and kyber-py.
  Recorded run: [VERIFICATION.md](VERIFICATION.md). Exit status 1 if any check fails.

      python benchmarks/verify_conformance.py --out benchmarks/VERIFICATION.md   # about a minute

- `bench_kem.py` measures speed and size, described below. Recorded run: [RESULTS.md](RESULTS.md).

## bench_kem.py

`bench_kem.py` compares RSA with ML-KEM and with the hybrid X25519 + ML-KEM-768, in time and in
bytes, and prints a Markdown report in three parts:

1. **Key establishment**: key generation, encapsulation (RSA: OAEP key wrap of a 32-byte secret)
   and decapsulation, for RSA-2048, RSA-3072, X25519, ML-KEM-512/768/1024 and the hybrid KEM, with
   the sizes of public keys, ciphertexts and private keys. Each algorithm is measured in OpenSSL's
   compiled implementation (through the `cryptography` library) where one exists, and the
   from-scratch Python implementations of this project are measured alongside.
2. **File pipelines**: the three modes of the application on a 1 MiB file, and the bytes each one
   adds to the file.
3. **Symmetric encryption**: the project's from-scratch AES-128-CBC next to the library's AES-GCM.

```bash
python benchmarks/bench_kem.py                    # print the report (about two minutes)
python benchmarks/bench_kem.py --quick            # 3 runs, small inputs
python benchmarks/bench_kem.py --out benchmarks/RESULTS.md --json benchmarks/results.json \
                               --charts docs/images   # what produced the committed files
```

The charts need `matplotlib` (in `requirements-dev.txt`). Every run checks the round trip of each
scheme and pipeline before it is timed. [RESULTS.md](RESULTS.md) and [results.json](results.json)
are the output of one run; the charts are `docs/images/bench-time.png` and
`docs/images/bench-sizes.png`.

**How to read the numbers.** Only the OpenSSL rows compare *algorithms*. The rows marked "this
project" are readable, unoptimised Python and show what such code costs; they are 25 to 170 times
slower than OpenSSL. The sizes do not depend on the implementation. Timings vary from machine to
machine and, for RSA key generation, from run to run.
