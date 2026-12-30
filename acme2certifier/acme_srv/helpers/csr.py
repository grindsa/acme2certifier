# -*- coding: utf-8 -*-
"""CSR utilities for acme2certifier"""

import base64
import ipaddress
import logging
from contextlib import contextmanager
from typing import Dict, Iterator, List, Optional, Set, Tuple
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from .encoding import (
    convert_string_to_byte,
    convert_byte_to_string,
    build_pem_file,
    b64_url_recode,
    b64_encode,
)

# SAN GeneralName types covered by ACME identifier binding (dns / ip / email).
_ACME_BOUND_SAN_TYPES = (x509.DNSName, x509.IPAddress, x509.RFC822Name)

# Subject DN attributes whose value is an e-mail address: PKCS #9 emailAddress
# and the RFC 4524 mail (rfc822Mailbox) attribute, which has no NameOID alias.
_SUBJECT_EMAIL_OIDS = (
    x509.NameOID.EMAIL_ADDRESS,
    x509.ObjectIdentifier("0.9.2342.19200300.100.1.3"),
)

# PKCS#10 attributes and extensions a CSR may hold at finalize besides its
# subject. An order authorizes names; subjectAltName is compared with the
# order. The remaining entries are what common ACME clients send. They name
# no identity, and their values are not checked here. Everything else (AD
# account SID, certificate template, policies, "SAN:dns=..." attributes)
# lies outside ACME binding.
_CSR_EXTENSION_REQUEST_OIDS = (
    "1.2.840.113549.1.9.14",  # extensionRequest
    "1.3.6.1.4.1.311.2.1.14",  # szOID_CERT_EXTENSIONS
)
_CSR_BOUND_ATTRIBUTE_OIDS = (
    "1.2.840.113549.1.9.7",  # challengePassword
    "1.3.6.1.4.1.311.13.2.2",  # szOID_ENROLLMENT_CSP_PROVIDER
    "1.3.6.1.4.1.311.13.2.3",  # szOID_OS_VERSION
    "1.3.6.1.4.1.311.21.20",  # szOID_REQUEST_CLIENT_INFO
)
_CSR_BOUND_EXTENSION_OIDS = (
    "2.5.29.17",  # subjectAltName
    "2.5.29.14",  # subjectKeyIdentifier
    "2.5.29.15",  # keyUsage
    "2.5.29.19",  # basicConstraints
    "2.5.29.37",  # extendedKeyUsage
    "1.3.6.1.5.5.7.1.24",  # TLS feature (OCSP must-staple)
    "1.2.840.113549.1.9.15",  # S/MIME capabilities
)
_CSR_TNAUTHLIST_EXTENSION_OID = "1.3.6.1.5.5.7.1.26"

# Extended key usages no ACME order can grant: a delegated OCSP responder
# answers in the name of the issuing CA, and "any" includes that usage.
_CA_EXTENDED_KEY_USAGES = {
    x509.ExtendedKeyUsageOID.OCSP_SIGNING: "OCSPSigning",
    x509.ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE: "anyExtendedKeyUsage",
}


def san_general_names_acme_bound(
    san_extension: x509.SubjectAlternativeName,
) -> List[x509.GeneralName]:
    """Return SAN GeneralNames that ACME identifier binding understands."""
    return [name for name in san_extension if isinstance(name, _ACME_BOUND_SAN_TYPES)]


def csr_unbound_san_types(logger: logging.Logger, csr: str) -> List[str]:
    """Class names of CSR SAN GeneralNames outside ACME DNS/IP/email binding."""
    logger.debug("Helper.csr_unbound_san_types()")
    unbound: List[str] = []
    if not csr:
        logger.debug("Helper.csr_unbound_san_types() ended with: %s", unbound)
        return unbound

    try:
        csr_obj = csr_load(logger, csr)
        ext = csr_obj.extensions.get_extension_for_oid(
            x509.OID_SUBJECT_ALTERNATIVE_NAME
        )
        for name in ext.value:
            if not isinstance(name, _ACME_BOUND_SAN_TYPES):
                unbound.append(type(name).__name__)
    except x509.ExtensionNotFound:
        pass
    except Exception as err:
        logger.error("Error while checking unbound SAN types: %s", err)

    logger.debug("Helper.csr_unbound_san_types() ended with: %s", unbound)
    return unbound


def csr_unbound_content_get(
    logger: logging.Logger, csr: str, tnauthlist: bool = False
) -> List[str]:
    """OIDs of PKCS#10 attributes and extensions outside ACME binding.

    Only the subject and the subjectAltName extension are compared with the
    order, yet a CA handler that forwards the CSR unchanged passes everything
    else to the CA too. The TNAuthList extension counts as bound for
    TNAuthList orders only (tnauthlist=True). A single extension request is
    read, so any further one is reported as well.
    Raises when the CSR, its attributes or its extensions cannot be parsed.
    """
    logger.debug("Helper.csr_unbound_content_get()")

    csr_obj = csr_load(logger, csr)
    unbound: List[str] = []
    extension_request_found = False
    for attribute in csr_obj.attributes:
        oid = attribute.oid.dotted_string
        if oid in _CSR_EXTENSION_REQUEST_OIDS and not extension_request_found:
            extension_request_found = True
        elif oid not in _CSR_BOUND_ATTRIBUTE_OIDS:
            unbound.append(f"attribute:{oid}")
    for extension in csr_obj.extensions:
        oid = extension.oid.dotted_string
        if oid in _CSR_BOUND_EXTENSION_OIDS:
            continue
        if tnauthlist and oid == _CSR_TNAUTHLIST_EXTENSION_OID:
            continue
        unbound.append(f"extension:{oid}")

    logger.debug("Helper.csr_unbound_content_get() ended with: %s", unbound)
    return unbound


class CSRParserPanic(ValueError):
    """The native CSR parser panicked on untrusted input."""


@contextmanager
def guard_csr_parser() -> Iterator[None]:
    """PyO3 exposes its panic outside Exception without a stable import path."""
    try:
        yield
    except BaseException as err:
        if (type(err).__module__, type(err).__name__) != (
            "pyo3_runtime",
            "PanicException",
        ):
            raise
        raise CSRParserPanic("CSR parsing failed") from err


def warn_p256_csr_public_key(logger: logging.Logger, csr: str, order_name: str) -> None:
    """Warn when a CSR public key is P-256. Issuance is unchanged."""
    logger.debug("Helper.warn_p256_csr_public_key(%s)", order_name)
    if not csr:
        return
    try:
        with guard_csr_parser():
            public_key = csr_load(logger, csr).public_key()
    except CSRParserPanic:
        raise
    except Exception as err:
        logger.debug("Helper.warn_p256_csr_public_key() skipped: %s", err)
        return
    curve = getattr(public_key, "curve", None)
    if isinstance(curve, ec.SECP256R1):
        logger.warning("CSR public key is P-256 order=%s", order_name)


def csr_load(logger: logging.Logger, csr: str) -> x509.CertificateSigningRequest:
    """load certificate object from pem _Format"""
    logger.debug("Helper.cert_load()")

    pem_data = convert_string_to_byte(
        build_pem_file(logger, None, b64_url_recode(logger, csr), True, True)
    )
    with guard_csr_parser():
        return x509.load_pem_x509_csr(pem_data)


def csr_cn_get(logger: logging.Logger, csr_pem: str) -> str:
    """get cn from certificate request"""
    logger.debug("Helper.csr_cn_get()")

    csr = csr_load(logger, csr_pem)
    # Extract the subject's common name
    common_name = None
    for attribute in csr.subject:
        if attribute.oid == x509.NameOID.COMMON_NAME:
            common_name = attribute.value
            break

    logger.debug("Helper.csr_cn_get() ended with: %s", common_name)
    return common_name


def csr_extra_cn_get(logger: logging.Logger, csr: str) -> List[str]:
    """Subject Common Names of a CSR beyond the first one.

    csr_cn_get() returns the first CN only, and binding, allow-lists and
    handler routing rely on it. Any further CN would pass them unchecked and
    reach every CA handler that forwards the CSR as it is.
    Raises if the CSR or its subject cannot be parsed.
    """
    logger.debug("Helper.csr_extra_cn_get()")

    csr_obj = csr_load(logger, csr)
    cn_list = [
        attribute.value
        for attribute in csr_obj.subject
        if attribute.oid == x509.NameOID.COMMON_NAME
    ]
    extra_cn_list = cn_list[1:]

    logger.debug("Helper.csr_extra_cn_get() ended with: %s", extra_cn_list)
    return extra_cn_list


def csr_subject_email_get(logger: logging.Logger, csr: str) -> List[str]:
    """Every e-mail address carried in a CSR subject (emailAddress and mail).

    Identifier binding looks at the SANs and the first subject CN. These
    attributes are outside both, yet relying parties treat them as an identity
    and handlers that pass the CSR on unchanged hand them to the CA.
    Raises if the CSR or its subject cannot be parsed.
    """
    logger.debug("Helper.csr_subject_email_get()")

    csr_obj = csr_load(logger, csr)
    email_list = [
        attribute.value
        for attribute in csr_obj.subject
        if attribute.oid in _SUBJECT_EMAIL_OIDS
    ]

    logger.debug("Helper.csr_subject_email_get() ended with: %s", email_list)
    return email_list


def csr_unbound_subject_get(logger: logging.Logger, csr: str) -> List[str]:
    """Subject attribute OIDs of a CSR outside ACME identifier binding.

    Binding compares the SANs, the first subject CN and subject e-mail
    attributes with the order. Every other subject attribute (O, OU, C,
    DC, serialNumber, userID, title and so on) is not authorized by the
    order, yet handlers that pass the CSR on unchanged hand it to the CA,
    which may copy it into the certificate subject.
    Raises if the CSR or its subject cannot be parsed.
    """
    logger.debug("Helper.csr_unbound_subject_get()")

    csr_obj = csr_load(logger, csr)
    bound_oids = (x509.NameOID.COMMON_NAME, *_SUBJECT_EMAIL_OIDS)
    unbound_list = [
        attribute.oid.dotted_string
        for attribute in csr_obj.subject
        if attribute.oid not in bound_oids
    ]

    logger.debug("Helper.csr_unbound_subject_get() ended with: %s", unbound_list)
    return unbound_list


def csr_subject_cn_only(subject: x509.Name) -> x509.Name:
    """Return a Name with at most the first Common Name from CSR subject.

    Extra CNs and non-CN RDNs (O/OU/…) are dropped so openssl/xca issuance
    cannot copy unbound subject attributes into the certificate.
    """
    for attribute in subject:
        if attribute.oid == x509.NameOID.COMMON_NAME:
            return x509.Name(
                [x509.NameAttribute(x509.NameOID.COMMON_NAME, attribute.value)]
            )
    return x509.Name([])


def csr_dn_get(logger: logging.Logger, csr: str) -> str:
    """get subject from certificate request in openssl notation"""
    logger.debug("Helper.csr_dn_get()")

    csr_obj = csr_load(logger, csr)
    subject = csr_obj.subject.rfc4514_string()

    logger.debug("Helper.csr_dn_get() ended with: %s", subject)
    return subject


def csr_pubkey_get(logger: logging.Logger, csr, encoding="pem"):
    """get public key from certificate request"""
    logger.debug("Helper.csr_pubkey_get()")
    csr_obj = csr_load(logger, csr)
    public_key = csr_obj.public_key()
    if encoding == "pem":
        pubkey_str = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        pubkey = convert_byte_to_string(pubkey_str)
    elif encoding == "base64der":
        pubkey_str = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        pubkey = b64_encode(logger, pubkey_str)

    elif encoding == "der":
        pubkey = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    else:
        pubkey = None
    logger.debug("Helper.cert_pubkey_get() ended with: %s", pubkey)
    return pubkey


def csr_san_get(logger: logging.Logger, csr: str) -> List[str]:
    """get subject alternate names from certificate"""
    logger.debug("Helper.cert_san_get()")
    sans = []
    if csr:

        csr_obj = csr_load(logger, csr)
        sans = []
        try:
            ext = csr_obj.extensions.get_extension_for_oid(
                x509.OID_SUBJECT_ALTERNATIVE_NAME
            )

            sans_list = ext.value.get_values_for_type(x509.DNSName)
            for san in sans_list:
                sans.append(f"DNS:{san}")
            sans_list = ext.value.get_values_for_type(x509.IPAddress)
            for san in sans_list:
                sans.append(f"IP:{san}")
            sans_list = ext.value.get_values_for_type(x509.RFC822Name)
            for san in sans_list:
                sans.append(f"EMAIL:{san}")

        except Exception as err:
            logger.error("Error while getting SANs from CSR: %s", err)

    logger.debug("Helper.csr_san_get() ended with: %s", str(sans))
    return sans


def _normalize_bound_name(
    name_type: str,
    name_value: str,
    email_identifier_rewrite: bool = False,
) -> Optional[Tuple[str, str]]:
    """Normalize a (type, value) pair for CSR/order binding comparison.

    When email_identifier_rewrite is True (Order.email_identifier_rewrite),
    values containing '@' are typed as email so dns:user@host and EMAIL SANs
    for the same address compare equal (acme_email / RFC 8823 rewrite path).
    """
    if not name_type or name_value is None or name_value == "":
        return None
    normalized_type = name_type.lower()
    normalized_value = name_value.lower()
    if email_identifier_rewrite and "@" in normalized_value:
        normalized_type = "email"
    elif normalized_type == "ip":
        try:
            normalized_value = str(ipaddress.ip_address(name_value.strip()))
        except ValueError:
            pass
    return (normalized_type, normalized_value)


def _cn_bound_type(cn: str) -> str:
    """Infer ACME identifier type for a CSR Common Name."""
    if "@" in cn:
        return "email"
    try:
        ipaddress.ip_address(cn)
        return "ip"
    except ValueError:
        return "dns"


def san_list_to_bound_names(
    logger: logging.Logger,
    san_list: List[str],
    email_identifier_rewrite: bool = False,
) -> Set[Tuple[str, str]]:
    """Convert DNS:/IP:/EMAIL: SAN strings to normalized bound-name pairs."""
    names: Set[Tuple[str, str]] = set()
    for san in san_list:
        try:
            san_type, san_value = san.split(":", 1)
        except ValueError as err:
            logger.error("Error while splitting SAN %s: %s", san, err)
            continue
        normalized = _normalize_bound_name(
            san_type, san_value, email_identifier_rewrite=email_identifier_rewrite
        )
        if normalized:
            names.add(normalized)
    return names


def csr_bound_names_get(
    logger: logging.Logger,
    csr: str,
    email_identifier_rewrite: bool = False,
) -> Set[Tuple[str, str]]:
    """
    Return normalized (type, value) pairs from CSR SANs and subject CN.

    SAN types map DNS/IP/EMAIL → dns/ip/email. A subject CN is included when
    present (email if it contains '@', else ip if parseable, else dns) and
    deduplicated against SANs. With email_identifier_rewrite, DNS SANs that
    look like email addresses are typed as email.
    """
    logger.debug(
        "Helper.csr_bound_names_get(email_identifier_rewrite=%s)",
        email_identifier_rewrite,
    )
    names: Set[Tuple[str, str]] = set()
    if not csr:
        logger.debug("Helper.csr_bound_names_get() ended with: %s", names)
        return names

    for san in csr_san_get(logger, csr):
        try:
            san_type, san_value = san.split(":", 1)
        except ValueError as err:
            logger.error("Error while splitting SAN %s: %s", san, err)
            continue
        normalized = _normalize_bound_name(
            san_type, san_value, email_identifier_rewrite=email_identifier_rewrite
        )
        if normalized:
            names.add(normalized)

    cn = csr_cn_get(logger, csr)
    if cn:
        normalized = _normalize_bound_name(
            _cn_bound_type(cn),
            cn,
            email_identifier_rewrite=email_identifier_rewrite,
        )
        if normalized:
            names.add(normalized)

    logger.debug("Helper.csr_bound_names_get() ended with: %s", names)
    return names


def csr_san_byte_get(logger: logging.Logger, csr: str) -> bytes:
    """get sans from CSR as base64 encoded byte squence"""
    # Load the CSR
    logger.debug("Helper.csr_san_byte_get()")

    csr = csr_load(logger, csr)

    # Get the SAN extension
    san_extension = csr.extensions.get_extension_for_oid(
        x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
    )

    # Get the SANs
    sans = san_extension.value

    # Serialize the SANs to a byte sequence
    sans_bytes = sans.public_bytes()

    # Encode the byte sequence as base64
    sans_base64 = b64_encode(logger, sans_bytes)

    logger.debug("Helper.csr_san_byte_get() ended")
    return sans_base64


def csr_extensions_get(logger: logging.Logger, csr: str) -> List[str]:
    """get extensions from certificate"""
    logger.debug("Helper.csr_extensions_get()")

    csr_obj = csr_load(logger, csr)

    extension_list = []
    for extension in csr_obj.extensions:
        extension_list.append(
            convert_byte_to_string(base64.b64encode(extension.value.public_bytes()))
        )

    logger.debug("Helper.csr_extensions_get() ended with: %s", extension_list)
    return extension_list


def csr_tnauthlist_extension_get(logger: logging.Logger, csr: str) -> Optional[str]:
    """Base64 value of the TNAuthList extension, or None if the CSR has none.

    Matching a TNAuthList identifier against every extension would let a SAN
    or keyUsage blob stand in for the telephone-number authorization list.
    Raises when the CSR cannot be parsed.
    """
    logger.debug("Helper.csr_tnauthlist_extension_get()")

    csr_obj = csr_load(logger, csr)
    try:
        extension = csr_obj.extensions.get_extension_for_oid(
            x509.ObjectIdentifier(_CSR_TNAUTHLIST_EXTENSION_OID)
        )
    except x509.ExtensionNotFound:
        logger.debug("Helper.csr_tnauthlist_extension_get() ended with: None")
        return None

    value = convert_byte_to_string(base64.b64encode(extension.value.public_bytes()))
    logger.debug("Helper.csr_tnauthlist_extension_get() ended with: %s", value)
    return value


def _ca_basic_constraints_flags(value: x509.BasicConstraints) -> List[str]:
    """CA flag requested by a basicConstraints extension."""
    if value.ca:
        return ["basicConstraints:CA"]
    return []


def _ca_key_usage_flags(value: x509.KeyUsage) -> List[str]:
    """CA-related flags requested by a keyUsage extension."""
    flags: List[str] = []
    if value.key_cert_sign:
        flags.append("keyUsage:keyCertSign")
    if value.crl_sign:
        flags.append("keyUsage:cRLSign")
    return flags


def _ca_extended_key_usage_flags(value: x509.ExtendedKeyUsage) -> List[str]:
    """OCSP/any EKU flags requested by an extendedKeyUsage extension."""
    return [
        f"extendedKeyUsage:{_CA_EXTENDED_KEY_USAGES[usage]}"
        for usage in value
        if usage in _CA_EXTENDED_KEY_USAGES
    ]


def csr_ca_extensions_get(logger: logging.Logger, csr: str) -> List[str]:
    """CSR extensions that request CA or OCSP responder signing authority.

    Finalize binds the names of a CSR to the order. Handlers which pass the
    CSR on untouched can end up at a CA that takes basicConstraints, keyUsage
    and extendedKeyUsage over from the request. Raises if the CSR or its
    extensions cannot be parsed.
    """
    logger.debug("Helper.csr_ca_extensions_get()")

    ca_extensions: List[str] = []
    for extension in csr_load(logger, csr).extensions:
        value = extension.value
        if isinstance(value, x509.BasicConstraints):
            ca_extensions.extend(_ca_basic_constraints_flags(value))
        elif isinstance(value, x509.KeyUsage):
            ca_extensions.extend(_ca_key_usage_flags(value))
        elif isinstance(value, x509.ExtendedKeyUsage):
            ca_extensions.extend(_ca_extended_key_usage_flags(value))

    logger.debug("Helper.csr_ca_extensions_get() ended with: %s", ca_extensions)
    return ca_extensions


def csr_subject_get(logger: logging.Logger, csr: str) -> Dict[str, List[str]]:
    """Return every subject attribute value, keyed by RFC 4514 attribute name.
    Repeated attributes are all kept, in subject order.
    """
    logger.debug("Helper.csr_subject_get()")
    # pylint: disable=w0212

    # extend OID library from cryptography module
    oid_name_map = {
        "2.5.4.97": "organizationIdentifier",
    }

    csr_obj = csr_load(logger, csr)
    subject_dic: Dict[str, List[str]] = {}
    for attr in csr_obj.subject:
        # use mapping table as primiary source, otherwise oid names from library
        name = oid_name_map.get(attr.oid.dotted_string, attr.oid._name)
        subject_dic.setdefault(name, []).append(attr.value)

    logger.debug("Helper.csr_subject_get() ended")
    return subject_dic


def csr_cn_lookup(logger: logging.Logger, csr: str) -> str:
    """lookup  CN/ 1st san from CSR"""
    logger.debug("Heloer._csr_cn_lookup()")

    csr_cn = csr_cn_get(logger, csr)
    if not csr_cn:
        # lookup first san
        san_list = csr_san_get(logger, csr)
        if san_list and len(san_list) > 0:
            for san in san_list:
                try:
                    csr_cn = san.split(":", 1)[1]
                    break
                except Exception as err:
                    logger.error("SAN split failed: %s", err)
        else:
            logger.error("No SANs found in CSR")

    logger.debug("Helper._csr_cn_lookup() ended with: %s", csr_cn)
    return csr_cn
