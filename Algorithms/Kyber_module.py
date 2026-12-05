"""
File-based helpers around ML-KEM, kept under the module name of v1.0.

Up to v1.0 this module held the project's own "Kyber-style" KEM, which differed
from the standard in several ways (a cyclic NTT modulo X^256 - 1, biased matrix
sampling, uncompressed ciphertext encoding; see docs/errata.md, item 5). It was
replaced after graduation by Algorithms/ml_kem.py, a from-scratch
implementation of ML-KEM (FIPS 203) that reproduces NIST's test vectors. This
module keeps the names that the rest of the application used (KyberParams,
keygen, encapsulate, decapsulate) and maps them to ML-KEM.

Key files are the raw byte strings of FIPS 203: the public file holds the
encapsulation key (384k + 32 bytes), the private file the decapsulation key
(768k + 96 bytes). Keys written by v1.0 cannot be read.
"""
import base64
from typing import Tuple

from Algorithms import ml_kem
from Algorithms.ml_kem import MLKEMParams


class KyberParams:
    """The v1.0 names of the three parameter sets, now the FIPS 203 parameter sets."""

    @staticmethod
    def kyber512() -> MLKEMParams:
        return ml_kem.ML_KEM_512

    @staticmethod
    def kyber768() -> MLKEMParams:
        return ml_kem.ML_KEM_768

    @staticmethod
    def kyber1024() -> MLKEMParams:
        return ml_kem.ML_KEM_1024


def keygen(public_path: str, private_path: str,
           params: MLKEMParams = ml_kem.ML_KEM_768) -> Tuple[bytes, bytes]:
    """Generate an ML-KEM key pair, write both key files and return (ek, dk)."""
    ek, dk = ml_kem.keygen(params)
    with open(public_path, "wb") as f:
        f.write(ek)
    with open(private_path, "wb") as f:
        f.write(dk)
    return ek, dk


def encapsulate(public_key_path: str, params: MLKEMParams = ml_kem.ML_KEM_768) -> Tuple[bytes, bytes]:
    """Encapsulate to the key in public_key_path; return (ciphertext, shared secret)."""
    with open(public_key_path, "rb") as f:
        ek = f.read()
    shared_secret, ct = ml_kem.encaps(ek, params)
    return ct, shared_secret


def decapsulate(secret_key_path: str, ct_path: str, params: MLKEMParams = ml_kem.ML_KEM_768) -> bytes:
    """Decapsulate the Base64-encoded ciphertext in ct_path with the key in secret_key_path."""
    with open(secret_key_path, "rb") as f:
        dk = f.read()
    with open(ct_path, "rb") as f:
        ct = base64.b64decode(f.read())
    return ml_kem.decaps(dk, ct, params)
