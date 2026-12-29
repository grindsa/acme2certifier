"""Generate a PKCS#7 response with the issuer before the requested leaf."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7


def issuer_first_fixture() -> tuple[str, str, str, str]:
    """Return a CSR, response token, expected PEM bundle and raw leaf."""
    signer = ec.generate_private_key(ec.SECP256R1())
    key = ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "CA")])
    subject = x509.Name(
        [
            x509.NameAttribute(
                x509.NameOID.COMMON_NAME, "issued.certificate.example.test"
            )
        ]
    )
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .issuer_name(issuer)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
    )
    ca = (
        builder.subject_name(issuer)
        .serial_number(1)
        .public_key(signer.public_key())
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(signer, hashes.SHA256())
    )
    leaf = (
        builder.subject_name(subject)
        .serial_number(2)
        .public_key(key.public_key())
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(signer, hashes.SHA256())
    )
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(key, hashes.SHA256())
    )
    der = serialization.Encoding.DER
    token = pkcs7.serialize_certificates([ca, leaf], der)
    assert pkcs7.load_der_pkcs7_certificates(token) == [ca, leaf]
    return (
        base64.urlsafe_b64encode(csr.public_bytes(der)).decode().rstrip("="),
        base64.b64encode(token).decode(),
        (
            leaf.public_bytes(serialization.Encoding.PEM)
            + ca.public_bytes(serialization.Encoding.PEM)
        ).decode(),
        base64.b64encode(leaf.public_bytes(der)).decode(),
    )
