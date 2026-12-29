# -*- coding: utf-8 -*-
"""Cryptographic operations for acme2certifier"""

import hashlib
import json
import logging
import re
import secrets
from string import digits, ascii_letters
from typing import Any, Dict, Optional, Tuple
from jwcrypto import jwk, jws
from .encoding import B64_DECODE_ERROR, b64decode_pad, b64_encode
from .validation import dkeys_lower

# Cached once per process: whether jwcrypto can load kty=AKP (RFC 9964).
_AKP_SUPPORTED: Optional[bool] = None

# MAC-based JWS algorithms. RFC 8555 section 6.2 forbids them for ACME requests;
# only the external account binding (section 7.3.4) is signed with one of them.
JWS_MAC_ALGORITHMS = ("HS256", "HS384", "HS512")


def akp_jwk_supported(logger) -> bool:
    """Return True if jwcrypto accepts JWK key type AKP on this stack."""
    logger.debug("Helper.akp_jwk_supported()")
    global _AKP_SUPPORTED
    if _AKP_SUPPORTED is None:
        try:
            _AKP_SUPPORTED = "AKP" in jwk.JWKTypesRegistry
        except Exception:
            _AKP_SUPPORTED = False
    logger.debug("Helper.akp_jwk_supported() ended with: %s", _AKP_SUPPORTED)
    return _AKP_SUPPORTED


def unsupported_jwk_detail(logger, pub_key: Any) -> Optional[str]:
    """Return a client-facing detail if this JWK cannot be used on this server.

    Only rejects kty=AKP when the local jwcrypto build has no AKP support
    (typical legacy cryptography/jwcrypto without ML-DSA).
    """
    logger.debug("Helper.unsupported_jwk_detail()")
    if not isinstance(pub_key, dict):
        logger.debug("Helper.unsupported_jwk_detail(): pub_key is not a dict")
        return None
    if pub_key.get("kty") != "AKP":
        logger.debug("Helper.unsupported_jwk_detail(): pub_key.get('kty') != 'AKP'")
        return None
    if akp_jwk_supported(logger):
        logger.debug("Helper.unsupported_jwk_detail(): akp_jwk_supported()")
        return None
    alg = pub_key.get("alg", "unknown")
    logger.debug("Helper.unsupported_jwk_detail(): alg = %s", alg)
    return f'JWK key type "AKP" (alg "{alg}") is not supported by this ACME server'


def decode_deserialize(logger: logging.Logger, string: str) -> Dict:
    """decode and deserialize string"""
    logger.debug("Helper.decode_deserialize()")
    # b64 decode
    string_decode = b64decode_pad(logger, string)
    # deserialize if b64 decoding was successful
    if string_decode and string_decode != B64_DECODE_ERROR:
        try:
            string_decode = json.loads(string_decode)
        except ValueError:
            string_decode = "ERR: Json decoding error"

    return string_decode


def decode_message(
    logger: logging.Logger, message: str
) -> Tuple[str, str, Dict[str, str], Dict[str, str], str]:
    """decode jwstoken and return header, payload and signature"""
    logger.debug("Helper.decode_message()")
    jwstoken = jws.JWS()
    result = False
    error = None
    try:
        jwstoken.deserialize(message)
        protected = json.loads(jwstoken.objects["protected"])
        if bool(jwstoken.objects["payload"]):
            payload = json.loads(jwstoken.objects["payload"])
        else:
            payload = {}
        signature = jwstoken.objects["signature"]
        if payload:
            payload = dkeys_lower(payload)
        result = True
    except Exception as err:
        logger.error("Error during message decoding %s", err)
        error = str(err)
        protected = {}
        payload = {}
        signature = None

    return (result, error, protected, payload, signature)


def generate_random_string(logger: logging.Logger, length: int) -> str:
    """generate cryptographically secure random string to be used as name"""
    logger.debug("Helper.generate_random_string()")
    char_set = digits + ascii_letters
    return "".join(secrets.choice(char_set) for _ in range(length))


def jwk_thumbprint_get(logger: logging.Logger, pub_key: Dict[str, str]) -> str:
    """get thumbprint"""
    logger.debug("Helper.jwk_thumbprint_get()")
    if pub_key:
        try:
            # load the key only
            jwkey = jwk.JWK()
            jwkey.import_key(**pub_key)
            thumbprint = jwkey.thumbprint()
        except Exception as err:
            logger.error("Could not get the JWKEY thumbprint from public key: %s", err)
            thumbprint = None
    else:
        thumbprint = None

    logger.debug("Helper.jwk_thumbprint_get() ended with: %s", thumbprint)
    return thumbprint


def sha256_hash(logger: logging.Logger, string: str) -> str:
    """hash string"""
    logger.debug("Helper.sha256_hash()")
    result = hashlib.sha256(string.encode("utf-8")).digest()
    logger.debug(
        "Helper.sha256_hash() ended with %s (base64-encoded)",
        b64_encode(logger, result),
    )
    return result


def sha256_hash_hex(logger: logging.Logger, string: str) -> str:
    """hash string"""
    logger.debug("Helper.sha256_hash_hex()")
    result = hashlib.sha256(string.encode("utf-8")).hexdigest()
    logger.debug("Helper.sha256_hash_hex() ended with %s", result)
    return result


P256_ACCOUNT_KEY_LOG = "P-256 account key signed request account=%s crv=P-256"


def is_ecc_account_jwk(pub_key: Any) -> bool:
    """Return True when pub_key is an EC JWK (any curve)."""
    return isinstance(pub_key, dict) and pub_key.get("kty") == "EC"


def is_p256_account_jwk(pub_key: Any) -> bool:
    """Return True when pub_key is an EC JWK on curve P-256."""
    return is_ecc_account_jwk(pub_key) and pub_key.get("crv") == "P-256"


def warn_p256_account_key(
    logger: logging.Logger, pub_key: Any, account_name: Optional[str]
) -> None:
    """Warn when an account JWK is P-256. The ACME response is unchanged."""
    logger.debug("Helper.warn_p256_account_key()")
    if is_p256_account_jwk(pub_key):
        logger.warning(P256_ACCOUNT_KEY_LOG, account_name or "")


def _jwk_from_pubkey(
    logger: logging.Logger, pub_key: Any, json_: bool
) -> Tuple[Optional[Any], Optional[str]]:
    """Load a JWK from *pub_key*. Returns ``(key, error)``."""
    try:
        if json_:
            logger.debug("Helper.signature_check(): load key from json")
            return jwk.JWK.from_json(pub_key), None
        logger.debug("Helper.signature_check(): load plain json")
        # load the key only - JWK(**pub_key) creates a new one if the
        # jwk sent by the client has a "generate" member
        jwkey = jwk.JWK()
        jwkey.import_key(**pub_key)
        return jwkey, None
    except Exception as err:
        logger.error("Loading of public key failed %s", err)
        return None, str(err)


def _verify_jws_with_key(
    logger: logging.Logger, message: str, jwkey: Any, allow_mac: bool = False
) -> Tuple[bool, Optional[str]]:
    """Verify *message* with *jwkey*. Returns ``(ok, error)``.

    Account and CLI keys are public keys. MAC algorithms stay allowed only
    when *allow_mac* is set, which is the EAB path.
    """
    jwstoken = jws.JWS()
    if not allow_mac:
        jwstoken.allowed_algs = [
            alg for alg in jwstoken.allowed_algs if alg not in JWS_MAC_ALGORITHMS
        ]
    try:
        jwstoken.deserialize(message)
        jwstoken.verify(jwkey)
        return True, None
    except Exception as err:
        logger.error("Message verification failed %s", err)
        return False, str(err)


SIGNATURE_CHECK_ENDED_LOG = "Helper.signature_check() ended with: %s, %s"


def signature_check(
    logger: logging.Logger, message: str, pub_key: Any, json_: bool = False
) -> Tuple[bool, Optional[str]]:
    """check JWS"""
    logger.debug("Helper.signature_check(%s)", json_)

    if not pub_key:
        logger.error("No pubkey specified.")
        result, error = False, "No key specified."
        logger.debug(SIGNATURE_CHECK_ENDED_LOG, result, error)
        return (result, error)

    # Reject unsupported AKP before jwcrypto raises Unknown type "AKP".
    # Skip EAB (json_=True): that path uses an oct MAC key, not an account JWK.
    if not json_:
        detail = unsupported_jwk_detail(logger, pub_key)
        if detail:
            logger.error("%s", detail)
            return (False, detail)

    jwkey, error = _jwk_from_pubkey(logger, pub_key, json_)
    if not jwkey:
        logger.error("No jwkey extracted")
        result = False
        logger.debug(SIGNATURE_CHECK_ENDED_LOG, result, error)
        return (result, error)

    result, error = _verify_jws_with_key(logger, message, jwkey, allow_mac=json_)
    logger.debug(SIGNATURE_CHECK_ENDED_LOG, result, error)
    return (result, error)


def string_sanitize(logger: logging.Logger, unsafe_str: str) -> str:
    """sanitize string"""
    logger.debug("Helper.string_sanitize()")
    allowed_range = set(range(32, 127))
    safe_str = ""
    for char in unsafe_str:
        cp_ = ord(char)
        if cp_ in allowed_range:
            safe_str += char
        elif cp_ == 9:
            safe_str += " " * 4
    return re.sub(r"\s+", " ", safe_str)
