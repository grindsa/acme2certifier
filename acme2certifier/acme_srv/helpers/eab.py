# -*- coding: utf-8 -*-
"""EAB (External Account Binding) utilities for acme2certifier"""

import logging
from typing import Any, List, Optional, Tuple
from .csr import csr_subject_get
from .encoding import b64_url_recode
from .config import (
    CERT_CHAIN_PROFILE_KEYS,
    client_parameter_validate,
    config_cert_chain_profile_load,
    profile_lookup,
    header_info_lookup,
    header_value_allowlist_resolve,
)
from .security_gate import (
    client_header_parameter_decide,
    eab_profile_path_resolve,
    eab_profile_path_under_base,
    eab_profile_warn_if_denied,
)
from .validation import cn_validate
from .domain_utils import allowed_domainlist_check
from .eab_profile import EabProfileLookupError
from .utils import parameter_name_is_secret


def eab_profile_value_for_log(key: str, value: Any) -> Any:
    """Return *value* for debug logs, redacting credential-like profile keys."""
    if parameter_name_is_secret(key):
        return "<redacted>"
    return value


def eab_profile_as_bool(value: Any, default: bool = False) -> bool:
    """Normalize EAB profile boolean values (bool or 'True'/'False' strings)."""
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    raw = str(value).strip().lower()
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    return default


def eab_profile_attr_cast(cahandler: Any, key: str, value: Any) -> Any:
    """Return a profile string as bool when the handler attribute holds a bool.

    Boolean options are read with getboolean() and tested with a plain "if",
    so a stored string "False" would switch the option on. A string that is
    no boolean spelling is kept: header_info_field is False until configured.
    """
    if isinstance(value, str) and isinstance(getattr(cahandler, key, None), bool):
        return eab_profile_as_bool(value, default=value)
    return value


def _handle_eab_profiling(
    logger: logging.Logger, cahandler, csr: str, handler_hifield: str
) -> Optional[str]:
    """Handle EAB profiling logic"""
    logger.debug("Helper._handle_eab_profiling()")

    if not (hasattr(cahandler, "eab_handler") and cahandler.eab_handler):
        logger.error("EAB profiling enabled but no handler defined")
        return "Eab_profiling enabled but no handler defined"

    # profiling enabled - check profile
    return eab_profile_check(logger, cahandler, csr, handler_hifield)


def _handle_acme_profiling(
    logger: logging.Logger, cahandler, csr: str, handler_hifield: str
) -> None:
    """Handle ACME profiling logic"""
    logger.debug("Helper._handle_acme_profiling()")

    profile = profile_lookup(logger, csr)
    if not profile:
        return

    # Multi-handler routing keys (profile_cahandler identity maps such as
    # {"harica": "harica"}) must not overwrite handler parameters
    # (HARICA transaction_type, XCA template_name, ...).
    registry_name = getattr(cahandler, "cahandler_registry_name", None)
    if registry_name and profile == registry_name:
        logger.debug(
            "Helper._handle_acme_profiling(): skipping %s overwrite; "
            "profile %r selects handler %r",
            handler_hifield,
            profile,
            registry_name,
        )
        return

    logger.debug(
        "Helper.profile_lookup(): setting %s to %s",
        handler_hifield,
        profile,
    )
    setattr(cahandler, handler_hifield, profile)


def _handle_header_info_profiling(
    logger: logging.Logger, cahandler, csr: str, handler_hifield: str
) -> None:
    """Handle header info profiling logic"""
    logger.debug("Helper._handle_header_info_profiling()")

    hil_value = header_info_lookup(
        logger, csr, cahandler.header_info_field, handler_hifield
    )
    if hil_value:
        default_value = getattr(cahandler, handler_hifield, None)
        allowlist = header_value_allowlist_resolve(logger, cahandler)
        value_to_set = client_header_parameter_decide(
            logger,
            handler_hifield,
            hil_value,
            allowlist,
            default_value,
        )
        if value_to_set == hil_value:
            logger.debug(
                "Helper.eab_profile_header_info_check(): setting %s to %s",
                handler_hifield,
                hil_value,
            )
            logger.info(
                "Received enrollment parameter: %s value: %s via headerinfo field",
                handler_hifield,
                hil_value,
            )
            setattr(cahandler, handler_hifield, hil_value)
        else:
            logger.debug(
                "Helper._handle_header_info_profiling(): kept default %s=%s",
                handler_hifield,
                default_value,
            )
    else:
        logger.debug("eab_profile_header_info_check(): no header_info field found")


def eab_profile_header_info_check(
    logger: logging.Logger,
    cahandler,
    csr: str,
    handler_hifield: str = "profile_name",
) -> Optional[str]:
    """check profile"""
    logger.debug("Helper.eab_profile_header_info_check()")

    # Priority 1: EAB profiling - returns error string or None
    if hasattr(cahandler, "eab_profiling") and cahandler.eab_profiling:
        error = _handle_eab_profiling(logger, cahandler, csr, handler_hifield)

    # Priority 2: ACME profiling (preferred over header info) - no errors
    elif hasattr(cahandler, "profiles") and cahandler.profiles:
        _handle_acme_profiling(logger, cahandler, csr, handler_hifield)
        error = None

    # Priority 3: Header info profiling - no errors
    elif hasattr(cahandler, "header_info_field") and cahandler.header_info_field:
        _handle_header_info_profiling(logger, cahandler, csr, handler_hifield)
        error = None

    # Priority 4: No profiling
    else:
        error = None

    logger.debug("Helper.eab_profile_header_info_check() ended with %s", error)
    return error


def _subject_attr_values(value: Any) -> List[str]:
    """One subject attribute value, or every value when the attribute repeats."""
    if isinstance(value, list):
        return value
    return [value]


def _profile_subject_entry_matches(
    logger: logging.Logger,
    profile_subject_dic: dict,
    key: str,
    value: str,
    consume: bool,
) -> bool:
    """True if *value* matches the profile entry for *key*; optionally delete it."""
    expected = profile_subject_dic[key]
    if isinstance(expected, str) and (value == expected or expected == "*"):
        logger.debug(
            "Helper.eab_profile_subject_check() successul for string : %s", key
        )
        if consume:
            del profile_subject_dic[key]
        return True
    if isinstance(expected, list) and value in expected:
        logger.debug("Helper.eab_profile_subject_check() successul for list : %s", key)
        if consume:
            del profile_subject_dic[key]
        return True
    return False


def eab_profile_subject_string_check(
    logger: logging.Logger,
    profile_subject_dic,
    key: str,
    value: str,
    consume: bool = True,
) -> str:
    """check if a for a string value taken from profile if its a variable inside a class and apply value"""
    logger.debug(
        "Helper.eab_profile_subject_string_check(): string: key: %s, value: %s",
        key,
        value,
    )

    error = False
    if key == "commonName":
        # check if CN is a valid IP address or fqdn
        error = cn_validate(logger, value)
    elif key not in profile_subject_dic:
        logger.error("EAB profile subject failed for: %s", key)
        error = f"Profile subject check failed for {key}"
    elif not _profile_subject_entry_matches(
        logger, profile_subject_dic, key, value, consume
    ):
        logger.error(
            "EAB profile subject check failed for: %s: value: %s expected: %s",
            key,
            value,
            profile_subject_dic[key],
        )
        error = f"Profile subject check failed for {key}"

    logger.debug("Helper.eab_profile_subject_string_check() ended")
    return error


def eab_profile_subject_check(
    logger: logging.Logger, csr: str, profile_subject_dic: str
) -> str:
    """check subject against profile information"""
    logger.debug("Helper.eab_profile_subject_check()")
    error = None

    # get subject from csr
    subject_dic = csr_subject_get(logger, csr)

    # Every value of a repeated attribute must match the same whitelist entry.
    # The entry is removed only after all of those values have passed.
    for key, raw_value in subject_dic.items():
        for value in _subject_attr_values(raw_value):
            error = eab_profile_subject_string_check(
                logger, profile_subject_dic, key, value, consume=False
            )
            if error:
                break
        if error:
            break
        if key != "commonName" and key in profile_subject_dic:
            del profile_subject_dic[key]

    # check if we have any entries left in the profile_subject_dic
    if not error and profile_subject_dic:
        logger.error(
            "EAB profile subject check failed for: %s",
            list(profile_subject_dic.keys()),
        )
        error = "Profile subject check failed"

    logger.debug("Helper.eab_profile_subject_check() ended with: %s", error)
    return error


def _eab_profile_items(eab_profile_dic: dict) -> List[Tuple[str, Any]]:
    """List the profile entries in the order in which they must be applied.

    Stored order is kept, except that acme_keyfile is moved to the end. The
    generic ACME handler resets its account key file to the per-host default
    whenever an acme_url list is applied, and an acme_keyfile list is paired
    by index with the acme_url chosen earlier. Applying acme_keyfile last
    makes the outcome independent of how the profile store orders its keys.
    """
    return sorted(eab_profile_dic.items(), key=lambda item: item[0] == "acme_keyfile")


def eab_profile_revocation_check(
    logger: logging.Logger, cahandler, certificate_raw: str
):
    """check eab profile for revocation"""
    logger.debug("Helper.eab_profile_revocation_check()")
    cert_raw = b64_url_recode(logger, certificate_raw)
    with cahandler.eab_handler(logger) as eab_handler:
        eab_profile_dic = eab_handler.eab_profile_get(cert_raw, revocation=True)
        for key, value in _eab_profile_items(eab_profile_dic):
            if key in (
                "subject",
                "allowed_domainlist",
                "cahandler_name",
                *CERT_CHAIN_PROFILE_KEYS,
            ):
                continue
            if isinstance(value, (bool, int, float)):
                _eab_profile_scalar_apply(logger, cahandler, key, value)
            elif isinstance(value, str):
                eab_profile_string_check(logger, cahandler, key, value)
            elif isinstance(value, list):
                # cert_raw is the key to the list entry picked during enrollment
                if "eab_profile_list_check" in dir(cahandler):
                    result = cahandler.eab_profile_list_check(
                        eab_handler, cert_raw, key, value, field_name="cert_raw"
                    )
                else:
                    result = eab_profile_list_check(
                        logger,
                        cahandler,
                        eab_handler,
                        cert_raw,
                        key,
                        value,
                        field_name="cert_raw",
                    )
                if result:
                    logger.error(
                        "EAB profile revocation check failed for %s: %s", key, result
                    )
            else:
                _eab_profile_unsupported_warn(logger, key, value)

    logger.debug("Helper.eab_profile_revocation_check() ended")


def _eab_profile_scalar_apply(
    logger: logging.Logger, cahandler: Any, key: str, value: Any
) -> None:
    """Set a bool, int or float profile value on *cahandler*, type unchanged."""
    if hasattr(cahandler, key) and not eab_profile_warn_if_denied(logger, key):
        logger.debug(
            "Helper.eab_profile_entry_check(): setting attribute: %s to %s",
            key,
            eab_profile_value_for_log(key, value),
        )
        setattr(cahandler, key, value)


def _eab_profile_unsupported_warn(
    logger: logging.Logger, key: str, value: Any
) -> None:
    """Warn about a profile entry of a type that no handler attribute can take."""
    logger.warning(
        "EAB profile: ignoring %s value of attribute: key: %s",
        type(value).__name__,
        key,
    )


def _eab_profile_list_dispatch(
    logger: logging.Logger,
    cahandler: Any,
    eab_handler: Any,
    csr: str,
    key: str,
    value: Any,
) -> Optional[str]:
    """Run handler-specific list check when present, else the helper default."""
    if "eab_profile_list_check" in dir(cahandler):
        return cahandler.eab_profile_list_check(eab_handler, csr, key, value)
    return eab_profile_list_check(logger, cahandler, eab_handler, csr, key, value)


def _eab_profile_entry_check(
    logger: logging.Logger,
    cahandler: Any,
    eab_handler: Any,
    csr: str,
    key: str,
    value: Any,
) -> Optional[str]:
    """Validate one EAB profile entry. Skip routing-only keys."""
    if key == "cahandler_name":
        return None
    if key in CERT_CHAIN_PROFILE_KEYS:
        error, _loaded = config_cert_chain_profile_load(logger, key, value)
        return error
    if key == "subject":
        return eab_profile_subject_check(logger, csr, value)
    if isinstance(value, (bool, int, float)):
        _eab_profile_scalar_apply(logger, cahandler, key, value)
        return None
    if isinstance(value, str):
        eab_profile_string_check(logger, cahandler, key, value)
        return None
    if isinstance(value, list):
        return _eab_profile_list_dispatch(
            logger, cahandler, eab_handler, csr, key, value
        )
    _eab_profile_unsupported_warn(logger, key, value)
    return None


def _eab_profile_entries_check(
    logger: logging.Logger,
    cahandler: Any,
    eab_handler: Any,
    csr: str,
    eab_profile_dic: dict,
) -> Optional[str]:
    """Return the first profile-entry error, if any."""
    for key, value in _eab_profile_items(eab_profile_dic):
        result = _eab_profile_entry_check(
            logger, cahandler, eab_handler, csr, key, value
        )
        if result:
            return result
    return None


def _eab_header_info_not_allowed(
    logger: logging.Logger,
    cahandler: Any,
    csr: str,
    handler_hifield: str,
    eab_profile_dic: dict,
) -> Optional[str]:
    """Reject header_info values that the EAB profile does not allow."""
    if not cahandler.header_info_field or handler_hifield in eab_profile_dic:
        return None
    hil_value = header_info_lookup(
        logger, csr, cahandler.header_info_field, handler_hifield
    )
    if not hil_value:
        return None
    return f'header_info field "{handler_hifield}" is not allowed by profile'


def eab_profile_check(
    logger: logging.Logger, cahandler, csr: str, handler_hifield: str
) -> Optional[str]:
    """check eab profile"""
    logger.debug("Helper.eab_profile_check()")

    result = None
    with cahandler.eab_handler(logger) as eab_handler:
        try:
            eab_profile_dic = eab_handler.eab_profile_get(csr)
        except EabProfileLookupError as err:
            # without a profile the handler would enroll with its global settings
            logger.error("EAB profile check failed: %s", err)
            return "EAB profile lookup failed"
        result = _eab_profile_entries_check(
            logger, cahandler, eab_handler, csr, eab_profile_dic
        )
        denied = _eab_header_info_not_allowed(
            logger, cahandler, csr, handler_hifield, eab_profile_dic
        )
        if denied:
            result = denied

    logger.debug("Helper.eab_profile_check() ended with: %s", result)
    return result


def _eab_profile_list_allowed_domainlist(
    logger, eab_handler, csr, value, cahandler=None
):
    """Validate CSR against an EAB allowed_domainlist profile value."""
    if "allowed_domains_check" in dir(eab_handler):
        logger.info("Execute allowed_domains_check() from eab handler")
        return eab_handler.allowed_domains_check(csr, value)
    logger.debug(
        "Helper.eab_profile_list_check(): execute default allowed_domainlist_check()"
    )
    return allowed_domainlist_check(
        logger,
        csr,
        value,
        allow_shortname_from_fqdn=bool(
            getattr(cahandler, "allow_shortname_from_fqdn", False)
        ),
        shortname_denylist=getattr(cahandler, "shortname_denylist", None) or [],
    )


def _eab_profile_list_apply_attr(
    logger, cahandler, csr, key, value, field_name: str = "csr"
):
    """Validate and apply a list profile attribute onto *cahandler*."""
    if eab_profile_warn_if_denied(logger, key):
        return None
    new_value, error = client_parameter_validate(
        logger, csr, cahandler, key, value, field_name
    )
    if not new_value:
        return error
    if key == "acme_keyfile":
        acme_keypath = getattr(cahandler, "acme_keypath", None)
        if not eab_profile_path_under_base(logger, key, new_value, acme_keypath):
            return None
        new_value = eab_profile_path_resolve(new_value, acme_keypath)
    new_value = eab_profile_attr_cast(cahandler, key, new_value)
    logger.debug(
        "Helper.eab_profile_list_check(): setting attribute: %s to %s",
        key,
        eab_profile_value_for_log(key, new_value),
    )
    setattr(cahandler, key, new_value)
    return None


def eab_profile_list_check(
    logger, cahandler, eab_handler, csr, key, value, field_name: str = "csr"
):
    """check if a for a list value taken from profile if its a variable inside a class and apply value"""
    logger.debug(
        "Helper.eab_profile_list_check(): list: key: %s, value: %s",
        key,
        eab_profile_value_for_log(key, value),
    )

    result = None
    if key == "allowed_domainlist":
        result = _eab_profile_list_allowed_domainlist(
            logger, eab_handler, csr, value, cahandler
        )
    elif key == "shortname_denylist" and hasattr(cahandler, key):
        if isinstance(value, list):
            logger.debug(
                "Helper.eab_profile_list_check(): setting attribute: %s to %s",
                key,
                value,
            )
            setattr(cahandler, key, value)
        else:
            logger.warning(
                "EAP profile list checking: shortname_denylist must be a list, got %s",
                type(value).__name__,
            )
    elif hasattr(cahandler, key):
        result = _eab_profile_list_apply_attr(
            logger, cahandler, csr, key, value, field_name
        )
    else:
        logger.warning(
            "EAP profile list checking: ignoring unrecognized list attribute: key: %s",
            key,
        )

    logger.debug("Helper.eab_profile_list_check() ended with: %s", result)
    return result


def eab_profile_string_check(logger, cahandler, key, value):
    """check if a for a string value taken from profile if its a variable inside a class and apply value"""
    logger.debug(
        "Helper.eab_profile_string_check(): string: key: %s, value: %s",
        key,
        eab_profile_value_for_log(key, value),
    )

    if key == "cahandler_name":
        logger.debug("Helper.eab_profile_string_check() skipping cahandler_name")
        return

    if hasattr(cahandler, key):
        if not eab_profile_warn_if_denied(logger, key):
            if key == "acme_keyfile":
                acme_keypath = getattr(cahandler, "acme_keypath", None)
                if not eab_profile_path_under_base(logger, key, value, acme_keypath):
                    logger.debug("Helper.eab_profile_string_check() ended")
                    return
                value = eab_profile_path_resolve(value, acme_keypath)
            value = eab_profile_attr_cast(cahandler, key, value)
            logger.debug(
                "Helper.eab_profile_string_check(): setting attribute: %s to %s",
                key,
                eab_profile_value_for_log(key, value),
            )
            setattr(cahandler, key, value)
    else:
        logger.warning(
            "EAB profile string checking: ignoring unrecognized string attribute: key: %s",
            key,
        )

    logger.debug("Helper.eab_profile_string_check() ended")
