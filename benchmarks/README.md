# Benchmarks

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
project" are readable, unoptimised Python and show what such code costs; they are 30 to 220 times
slower than OpenSSL. The sizes do not depend on the implementation. Timings vary from machine to
machine and, for RSA key generation, from run to run.
