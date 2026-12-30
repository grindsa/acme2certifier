"""Generate signed CI requests using the server image's ASN.1 dependencies."""

import base64
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pyasn1.codec.der import decoder, encoder
from pyasn1_modules import rfc2986

OIDS = {"pkcs9": "1.2.840.113549.1.9.14", "ms": "1.3.6.1.4.1.311.2.1.14"}


def make_csr(domain, attributes, custom):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, domain)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), False)
    )
    if custom:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4"), b"\x05\x00"),
            False,
        )
    original = builder.sign(key, hashes.SHA256())
    request, _ = decoder.decode(
        original.public_bytes(serialization.Encoding.DER),
        asn1Spec=rfc2986.CertificationRequest(),
    )
    info = request["certificationRequestInfo"]
    attrs = info["attributes"]
    # Preserve the complete Extensions sequence under each requested OID.
    for index, name in enumerate(attributes):
        attrs[index] = attrs[0].clone(cloneValueFlag=True)
        attrs[index]["type"] = OIDS[name]
    signature = key.sign(encoder.encode(info), padding.PKCS1v15(), hashes.SHA256())
    request["signature"] = request["signature"].fromOctetString(signature)
    der = encoder.encode(request)

    # Check the wire representation independently of the server's extension reader.
    decoded, rest = decoder.decode(der, asn1Spec=rfc2986.CertificationRequest())
    encoded_attrs = decoded["certificationRequestInfo"]["attributes"]
    expected = sorted(OIDS[name] for name in attributes)
    if rest or sorted(str(attr["type"]) for attr in encoded_attrs) != expected:
        raise ValueError("Unexpected extension request OIDs")
    if any(len(attr["values"]) != 1 for attr in encoded_attrs):
        raise ValueError("Expected one Extensions sequence per attribute")
    if not x509.load_der_x509_csr(der).is_signature_valid:
        raise ValueError("Invalid CSR signature")
    return base64.urlsafe_b64encode(der).decode().rstrip("=")


if __name__ == "__main__":
    print(make_csr(sys.argv[1], sys.argv[2].split("+"), sys.argv[3] == "custom"))
