# -*- coding: utf-8 -*-
"""Validation utilities for acme2certifier"""

import re
import logging
import ipaddress
from email.utils import parseaddr
from typing import List, Dict, Tuple, Optional
import idna

# Only one mailbox is ever wanted from a From header or an email identifier, so
# the input is capped at the RFC 5322 line length limit: parseaddr() visits each
# member of an address list and is quadratic for a group ("g:a,a,a,...;").
EMAIL_ADDRESS_HEADER_MAX_LEN = 998


def dkeys_lower(tree: Dict[str, str]) -> Dict[str, str]:
    """lower characters in payload string"""
    if isinstance(tree, dict):
        result = {k.lower(): dkeys_lower(v) for k, v in tree.items()}
    elif isinstance(tree, list):
        result = [dkeys_lower(ele) for ele in tree]
    else:
        result = tree
    return result


def fqdn_in_san_check(logger: logging.Logger, san_list: List[str], fqdn: str) -> bool:
    """check if fqdn is in a list of sans"""
    logger.debug("Helper.fqdn_in_san_check([%s], %s)", san_list, fqdn)

    result = False
    if fqdn and san_list:
        for san in san_list:
            try:
                _type, value = san.lower().split(":", 1)
                if fqdn == value:
                    result = True
                    break
            except Exception:
                logger.error("Error during SAN check. SAN split failed: %s", san)

    logger.debug("Helper.fqdn_in_san_check() ended with: %s", result)
    return result


def validate_csr(logger: logging.Logger, order_dic: Dict[str, str], _csr) -> bool:
    """validate certificate signing request against order"""
    logger.debug("Helper.validate_csr(%s)", order_dic)
    return True


def normalize_email_address(logger: logging.Logger, raw: str) -> Optional[str]:
    """Parse and normalize an email address for identity comparison.

    Returns a canonical form with a lowercased local part and an A-label domain,
    or None if the address is overlong, cannot be parsed or the domain is not
    valid IDNA.
    """
    logger.debug("Helper.normalize_email_address()")
    if not raw or not isinstance(raw, str):
        return None

    if len(raw) > EMAIL_ADDRESS_HEADER_MAX_LEN:
        # refuse here, before the costly parse is started
        logger.debug("Helper.normalize_email_address(): input too long: %d", len(raw))
        return None

    _display, addr = parseaddr(raw.strip())
    if not addr or "@" not in addr:
        logger.debug("Helper.normalize_email_address(): unparseable From header")
        return None

    local, _, domain = addr.rpartition("@")
    local = local.strip()
    domain = domain.strip()
    if not local or not domain:
        return None

    try:
        domain_ascii = idna.encode(domain).decode("ascii").lower()
    except idna.IDNAError as err:
        logger.debug(
            "Helper.normalize_email_address(): invalid domain %s: %s", domain, err
        )
        return None

    result = f"{local.lower()}@{domain_ascii}"
    logger.debug("Helper.normalize_email_address() ended with: %s", result)
    return result


def validate_email(logger: logging.Logger, contact_list: List[str]) -> bool:
    """validate contact against RFC608"""
    logger.debug("Helper.validate_email()")
    result = True
    # dots belong to the domain class, which takes all labels but the last one;
    # a further repeated ".label" group would overlap with it and cause ReDoS
    pattern = (
        r"^[A-Za-z0-9.+_-]+@[A-Za-z][A-Za-z0-9._-]+[A-Za-z0-9]"
        r"\.[A-Za-z]+$"
    )
    # an address is at most 254 octets long (RFC 5321 4.5.3.1.3, path of 256
    # including "<" and ">"); anything longer is refused without matching it
    # check if we got a list or single address
    if isinstance(contact_list, list):
        for contact in contact_list:
            contact = contact.replace("mailto:", "")
            contact = contact.lstrip()
            tmp_result = len(contact) <= 254 and bool(re.search(pattern, contact))
            logger.debug("# validate: %s result: %s", contact, tmp_result)
            if not tmp_result:
                result = tmp_result
    else:
        logger.debug("Helper.validate_email(): %s is not a list", contact_list)
        contact_list = contact_list.replace("mailto:", "")
        contact_list = contact_list.lstrip()
        result = len(contact_list) <= 254 and bool(re.search(pattern, contact_list))
    logger.debug(
        "Helper.validate_email() of: %s ended with result: %s", contact_list, result
    )
    return result


def validate_identifier(
    logger: logging.Logger,
    id_type: str,
    identifier: str,
    tnauthlist_support: bool = False,
) -> bool:
    """validate identifier format"""
    logger.debug("Helper.validate_identifier()")

    result = False
    if identifier:
        if id_type == "dns":
            result = validate_fqdn(logger, identifier)
        elif id_type == "ip":
            result = validate_ip(logger, identifier)
        elif id_type == "email":
            result = validate_email(logger, [identifier])
        elif id_type == "tnauthlist" and tnauthlist_support:
            result = True

    logger.debug("Helper.validate_identifier() ended with: %s", result)
    return result


def validate_ip(logger: logging.Logger, ip: str, raw=False) -> ipaddress._BaseAddress:
    """validate ip address"""
    logger.debug("Helper.validate_ip()")
    if raw:
        return ipaddress.ip_address(ip)
    result = False
    try:
        parsed = ipaddress.ip_address(ip)
        # RFC 8738 identifiers never carry an IPv6 zone id; Python accepts
        # almost any text after the first "%".
        if getattr(parsed, "scope_id", None):
            result = False
        else:
            result = True
    except ValueError:
        result = False
    logger.debug("Helper.validate_ip() ended with: %s", result)
    return result


def _dns_label_valid(label: str) -> bool:
    """Return True if label is a lowercase LDH DNS label (1..63 octets)."""
    if not label or len(label) > 63:
        return False
    if label[0] == "-" or label[-1] == "-":
        return False
    return all(
        ("a" <= char <= "z") or ("0" <= char <= "9") or char == "-" for char in label
    )


def _dns_name_valid(name: str) -> bool:
    """Return True if name is a DNS hostname (no wildcard), length-capped."""
    if not name or len(name) > 253:
        return False
    return all(_dns_label_valid(label) for label in name.split("."))


def validate_fqdn(logger: logging.Logger, fqdn: str) -> bool:
    """validate fqdn"""
    logger.debug("Helper.validate_fqdn()")

    result = False
    if fqdn:
        # Optional trailing root dot; reject before any expensive parse.
        name = fqdn[:-1] if fqdn.endswith(".") else fqdn
        if name.startswith("*."):
            logger.debug(
                "Helper.validate_fqdn(): invalid fqdn. Check for wildcard : %s", fqdn
            )
            # Trailing dot is not accepted on wildcards (previous behavior).
            if not fqdn.endswith("."):
                result = _dns_name_valid(name[2:])
        else:
            result = _dns_name_valid(name)

    logger.debug("Helper.validate_fqdn() ended with: %s", result)
    return result


def validate_network(logger: logging.Logger, ip_network: str) -> ipaddress._BaseNetwork:
    """check if an ip address is in a list of ip networks"""
    logger.debug("Helper.validate_network(%s)", ip_network)
    return ipaddress.ip_network(ip_network, strict=False)


def ip_validate(logger: logging.Logger, ip_addr: str) -> Tuple[str, bool]:
    """validate ip address"""
    logger.debug("Helper.ip_validate(%s)", ip_addr)

    try:
        reverse_pointer = ipaddress.ip_address(ip_addr).reverse_pointer
        invalid = False
    except ValueError:
        reverse_pointer = None
        invalid = True
    logger.debug("Helper.ip_validate() ended with: %s:%s", reverse_pointer, invalid)
    return (reverse_pointer, invalid)


def ipv6_chk(logger: logging.Logger, address: str) -> bool:
    """check if an address is ipv6"""
    logger.debug("Helper.ipv6_chk(%s)", address)

    try:
        # we need to set a host header and braces for ipv6 headers and
        if isinstance(ipaddress.ip_address(address), ipaddress.IPv6Address):
            logger.debug("Helper.v6_adjust(}): ipv6 address detected")
            result = True
        else:
            result = False
    except Exception:
        result = False

    logger.debug("Helper.ipv6_chk() ended with %s", result)
    return result


def cn_validate(logger: logging.Logger, cn: str) -> bool:
    """validate common name"""
    logger.debug("Helper.cn_validate(%s)", cn)

    error = False
    if cn:
        # check if CN is a valid IP address
        result = validate_ip(logger, cn)
        if not result:
            # check if CN is a valid fqdn
            result = validate_fqdn(logger, cn)
        if not result:
            error = "Profile subject check failed: CN validation failed"
    else:
        error = "Profile subject check failed: commonName missing"

    logger.debug("Helper.cn_validate() ended with: %s", error)
    return error
