#!/usr/bin/env python3
"""Build draft-04 dns-persist ``accountdigest`` values for CI.

Usage:
  dns_persist_accountdigest.py --account-url URL --key-file PEM --domain NAME
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from typing import Dict

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def _b64url_uint(value: int, length: int) -> str:
    return (
        base64.urlsafe_b64encode(value.to_bytes(length, "big"))
        .rstrip(b"=")
        .decode("ascii")
    )


def _jwk_from_pem(pem_path: str) -> Dict[str, str]:
    with open(pem_path, "rb") as handle:
        key = serialization.load_pem_private_key(handle.read(), password=None)
    public = key.public_key()
    if isinstance(public, ec.EllipticCurvePublicKey):
        numbers = public.public_numbers()
        curve = public.curve
        if isinstance(curve, ec.SECP256R1):
            crv, size = "P-256", 32
        elif isinstance(curve, ec.SECP384R1):
            crv, size = "P-384", 48
        elif isinstance(curve, ec.SECP521R1):
            crv, size = "P-521", 66
        else:
            raise ValueError(f"unsupported EC curve: {curve.name}")
        return {
            "crv": crv,
            "kty": "EC",
            "x": _b64url_uint(numbers.x, size),
            "y": _b64url_uint(numbers.y, size),
        }
    if isinstance(public, rsa.RSAPublicKey):
        numbers = public.public_numbers()
        n_len = (numbers.n.bit_length() + 7) // 8
        e_len = (numbers.e.bit_length() + 7) // 8
        return {
            "e": _b64url_uint(numbers.e, e_len),
            "kty": "RSA",
            "n": _b64url_uint(numbers.n, n_len),
        }
    raise ValueError(f"unsupported key type: {type(public)!r}")


def jwk_thumbprint(jwk: Dict[str, str]) -> str:
    """RFC 7638 thumbprint (unpadded base64url SHA-256)."""
    digest = hashlib.sha256(
        json.dumps(jwk, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def accountdigest(domain_name: str, key_thumbprint: str, account_url: str) -> str:
    domain_octets = domain_name.encode("ascii")
    if len(domain_octets) > 255:
        raise ValueError("domain_name exceeds 255 octets")
    preimage = (
        bytes([len(domain_octets)])
        + domain_octets
        + key_thumbprint.encode("ascii")
        + account_url.encode("ascii")
    )
    digest_b64 = (
        base64.urlsafe_b64encode(hashlib.sha256(preimage).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return f"sha-256/{digest_b64}"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--account-url", required=True)
    parser.add_argument("--key-file", required=True)
    parser.add_argument("--domain", required=True, help="domain_name input (R or *)")
    args = parser.parse_args()
    thumb = jwk_thumbprint(_jwk_from_pem(args.key_file))
    print(accountdigest(args.domain, thumb, args.account_url))
    return 0


if __name__ == "__main__":
    sys.exit(main())
