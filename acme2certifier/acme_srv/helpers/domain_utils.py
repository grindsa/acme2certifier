# -*- coding: utf-8 -*-
"""Domain utilities for acme2certifier"""

import logging
from typing import List, Optional, Tuple
import idna
from .csr import csr_san_get, csr_cn_get
from .validation import _dns_name_valid, validate_ip, validate_network


def encode_domain(logger, domain: str) -> bytes:
    """encode domain"""
    logger.debug("Helper.encode_domain(%s)", domain)

    # Handle wildcard input *before* IDNA decoding.
    if domain.startswith("*."):
        domain = domain[2:]

    encoded_domain = None
    try:
        encoded_domain = idna.encode(domain)
    except Exception as err:
        if _dns_name_valid(domain):
            # a plain letter-digit-hyphen hostname needs no IDNA conversion; keep
            # it as it is when IDNA2008 refuses it (e.g. eu--west.example.com)
            encoded_domain = domain.encode("ascii")
        else:
            logger.error(f"Invalid domain format in csr: {err}")

    return encoded_domain


def wildcard_domain_check(
    logger: logging.Logger, domain: str, encoded_domain: str, encoded_pattern_base: str
) -> bool:
    """compare domain to whitelist returns false if not matching"""
    logger.debug("Helper.domain_check(%s)", domain)

    result = False
    if domain.startswith("*."):
        # Both input and pattern are wildcards. Require exact base match or a label
        # boundary so *.attackerexample.com does not match *.example.com.
        if encoded_domain == encoded_pattern_base or encoded_domain.endswith(
            b"." + encoded_pattern_base
        ):
            result = True
    else:
        # Input is not a wildcard, pattern is. Check endswith. Add '.' to pattern base so it's not approving the base domain
        # for example domain foo.bar shouldn't match with pattern *.foo.bar
        if encoded_domain.endswith(b"." + encoded_pattern_base):
            result = True
    logger.debug("Helper.domain_check() ended with %s", result)
    return result


def pattern_check(logger, domain, pattern):
    """compare domain to whitelist returns false if not matching"""
    logger.debug("Helper.pattern_check(%s, %s)", domain, pattern)

    # a trailing DNS root dot names the same host: host.foo.bar. equals host.foo.bar
    if isinstance(domain, str):
        domain = domain.strip().rstrip(".")
    pattern = pattern.lower().strip().rstrip(".")
    encoded_pattern = encode_domain(logger, pattern)
    encoded_domain = encode_domain(logger, domain)

    result = False
    if encoded_pattern:
        if not encoded_domain:
            # idna could not encode the domain - such a name is on no list
            logger.debug("Helper.pattern_check(): domain cannot be encoded")
        elif pattern.startswith("*."):
            result = wildcard_domain_check(
                logger, domain, encoded_domain, encoded_pattern
            )
        else:
            if not domain.startswith("*.") and encoded_domain == encoded_pattern:
                result = True
    else:
        logger.error(f"Invalid pattern configured in allowed_domainlist: {pattern}")

    logger.debug("Helper.pattern_check() ended with %s", result)
    return result


def is_ip_whitelisted(logger, ip_address, ip_network_list):
    """check if an ip address is in a list of ip networks"""
    logger.debug("Helper.is_ip_whitelisted(%s, %s)", ip_address, ip_network_list)
    try:
        ip = validate_ip(logger, ip_address, raw=True)
    except ValueError:
        return False

    for net_str in ip_network_list:
        try:
            network = validate_network(logger, net_str)
        except ValueError:
            logger.error(f"Invalid network entry in allowed_iplist: {net_str}")
            continue  # Ignore invalid network entries
        if ip in network:
            return True

    return False


def is_email_whitelisted(logger, email_address, email_list):
    """Check if an email address is in a list of allowed email addresses or wildcard patterns.

    Supports exact matches and wildcard patterns like *@example.com.
    """
    logger.debug("Helper.is_email_whitelisted(%s, %s)", email_address, email_list)
    email_address = email_address.lower().strip()
    for pattern in email_list:
        pattern = pattern.lower().strip()
        if pattern == email_address:
            return True
        # Support wildcard pattern: *@example.com
        if pattern.startswith("*@"):
            domain_part = pattern[2:]
            if email_address.endswith("@" + domain_part):
                return True
    return False


def is_domain_whitelisted(
    logger: logging.Logger, domain: str, whitelist: List[str]
) -> bool:
    """compare domain to whitelist returns false if not matching"""
    logger.debug("Helper.is_domain_whitelisted(%s)", domain)

    result = False
    if domain:
        # a trailing DNS root dot names the same host: host.foo.bar. equals host.foo.bar
        domain = domain.lower().strip().rstrip(".")
        for pattern in whitelist:
            # corner-case blank entry
            if not pattern:
                logger.error(
                    "Invalid pattern configured in allowed_domainlist: empty string"
                )
                continue
            result = pattern_check(logger, domain, pattern)
            if result:
                break

    logger.debug("Helper.is_domain_whitelisted() ended with %s", result)
    return result


def is_single_label_name(logger: logging.Logger, name: str) -> bool:
    """Return True if name is a single DNS label (no dots, no wildcards)."""
    logger.debug("Helper.is_single_label_name(%s)", name)
    result = False
    if name:
        normalized = name.lower().strip()
        if normalized and "." not in normalized and "*" not in normalized:
            result = True
    logger.debug("Helper.is_single_label_name() ended with %s", result)
    return result


def is_shortname_denied(
    logger: logging.Logger, name: str, shortname_denylist: List[str]
) -> bool:
    """Return True if name matches an entry on the shortname denylist (case-insensitive)."""
    logger.debug("Helper.is_shortname_denied(%s)", name)
    result = False
    if name and shortname_denylist:
        normalized = name.lower().strip()
        for entry in shortname_denylist:
            if entry and entry.lower().strip() == normalized:
                result = True
                break
    logger.debug("Helper.is_shortname_denied() ended with %s", result)
    return result


def _is_covering_fqdn_sibling(logger: logging.Logger, sibling: str) -> bool:
    """True if sibling is a multi-label non-wildcard DNS name (not an IP)."""
    logger.debug("Helper._is_covering_fqdn_sibling(%s)", sibling)
    result = False
    if sibling:
        normalized = sibling.lower().strip()
        if (
            normalized
            and not normalized.startswith("*.")
            and "*" not in normalized
            and "." in normalized
        ):
            try:
                validate_ip(logger, normalized, raw=True)
                result = False
            except ValueError:
                result = True
    logger.debug("Helper._is_covering_fqdn_sibling() ended with %s", result)
    return result


def shortname_covered_by_siblings(
    logger: logging.Logger,
    shortname: str,
    sibling_names: List[str],
    allowed_domainlist: List[str],
) -> bool:
    """True if an allowed multi-label sibling FQDN has first label equal to shortname."""
    logger.debug(
        "Helper.shortname_covered_by_siblings(%s, siblings=%s)",
        shortname,
        sibling_names,
    )
    if not is_single_label_name(logger, shortname):
        logger.debug("Helper.shortname_covered_by_siblings() ended with False")
        return False

    short = shortname.lower().strip()
    for sibling in sibling_names or []:
        if not _is_covering_fqdn_sibling(logger, sibling):
            continue
        sibling_norm = sibling.lower().strip()
        if sibling_norm.split(".", 1)[0] != short:
            continue
        if is_domain_whitelisted(logger, sibling_norm, allowed_domainlist):
            logger.debug(
                "Helper.shortname_covered_by_siblings() ended with True (sibling=%s)",
                sibling_norm,
            )
            return True

    logger.debug("Helper.shortname_covered_by_siblings() ended with False")
    return False


def _san_email_domains_normalize(san_list: List[str]) -> List[str]:
    """Replace email SANs with their domain part for allowlist checks."""
    normalized: List[str] = []
    for san in san_list:
        if "@" in san:
            _email_name, email_domain = san.split("@", 1)
            normalized.append(email_domain)
        else:
            normalized.append(san)
    return normalized


def _san_allowed_by_domainlist(
    logger: logging.Logger,
    san: str,
    san_list: List[str],
    allowed_domain_list: List[str],
    allow_shortname_from_fqdn: bool,
    shortname_denylist: List[str],
) -> bool:
    """True if SAN is whitelisted or covered by the shortname-from-FQDN rule."""
    if is_domain_whitelisted(logger, san, allowed_domain_list):
        return True
    if not allow_shortname_from_fqdn:
        return False
    if not is_single_label_name(logger, san):
        return False
    if is_shortname_denied(logger, san, shortname_denylist):
        return False
    return shortname_covered_by_siblings(logger, san, san_list, allowed_domain_list)


def allowed_domainlist_check(
    logger: logging.Logger,
    csr,
    allowed_domain_list: List[str],
    allow_shortname_from_fqdn: bool = False,
    shortname_denylist: Optional[List[str]] = None,
    dns_only: bool = False,
) -> Optional[str]:
    """check if domain is in allowed domain list"""
    logger.debug(
        "Helper.allowed_domainlist_check(allow_shortname_from_fqdn=%s)",
        allow_shortname_from_fqdn,
    )

    if not allowed_domain_list:
        return None

    san_list, check_list = sancheck_lists_create(logger, csr, dns_only=dns_only)
    san_list = _san_email_domains_normalize(san_list)
    denylist = shortname_denylist or []
    invalid_domains = [
        san
        for san in san_list
        if not _san_allowed_by_domainlist(
            logger,
            san,
            san_list,
            allowed_domain_list,
            allow_shortname_from_fqdn,
            denylist,
        )
    ]

    error = None
    if invalid_domains:
        error = "Either CN or SANs are not allowed by configuration"
    if check_list:
        error = f"SAN list parsing failed {check_list}"

    logger.debug(
        f'Helper.allowed_domainlist_check() ended with {error} for {",".join(invalid_domains)}'
    )
    return error


def _san_entry_value(san: str, dns_only: bool) -> Optional[str]:
    """Return the SAN value, or None if the entry is skipped."""
    lowered = san.lower()
    if dns_only:
        # maxsplit=1 keeps IPv6 values intact (IP:2001:db8::1)
        san_type, san_value = lowered.split(":", 1)
        if san_type == "ip":
            return None
        return san_value
    # split without maxsplit: IPv6 values fail unpacking and land on check_list
    _san_type, san_value = lowered.split(":")
    return san_value


def _san_entries_collect(
    logger: logging.Logger, csr: str, dns_only: bool
) -> Tuple[List[str], List[str]]:
    """Build SAN value list and parse-failure list from a CSR."""
    san_list: List[str] = []
    check_list: List[str] = []
    for san in csr_san_get(logger, csr) or []:
        try:
            san_value = _san_entry_value(san, dns_only)
            if san_value is not None:
                san_list.append(san_value)
        except Exception:
            # force check to fail as something went wrong during parsing
            check_list.append(san)
            logger.debug(
                "Helper.sancheck_lists_create(): san_list parsing failed at entry: %s",
                san,
            )
    return san_list, check_list


def _cn_append_to_san_list(
    logger: logging.Logger, csr: str, san_list: List[str], dns_only: bool
) -> None:
    """Append the CSR common name to san_list when it is not already present."""
    cn = csr_cn_get(logger, csr)
    if not cn:
        return
    cn = cn.lower()
    if dns_only and validate_ip(logger, cn):
        return
    if cn not in san_list:
        logger.debug("Helper.sancheck_lists_create()): append cn to san_list")
        san_list.append(cn)


def sancheck_lists_create(
    logger, csr: str, include_cn: bool = True, dns_only: bool = False
) -> Tuple[List[str], List[str]]:
    """create lists for san check"""
    logger.debug("Helper.sancheck_lists_create()")

    san_list, check_list = _san_entries_collect(logger, csr, dns_only)
    if include_cn:
        _cn_append_to_san_list(logger, csr, san_list, dns_only)

    return (san_list, check_list)
