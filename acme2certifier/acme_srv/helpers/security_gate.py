# -*- coding: utf-8 -*-
"""Break-glass gate for options that disable security controls.

Kept free of DB/message imports so low-level modules (challenge validators,
registry setup) can import it without pulling in those layers.
"""

import logging
import os
from typing import Any, List, Optional, Sequence

# Break-glass acknowledgment for options that disable security checks (testing only).
SECURITY_DISABLE_ACK_ENV = "ACME2CERTIFIER_I_KNOW_THE_RISK"
_SECURITY_DISABLE_ACK_VALUES = frozenset({"1", "true", "yes", "on"})

# Order loads config per request; emit the ignore error once per process.
_SHORTNAME_WITHOUT_CHAL_IGNORED_LOGGED = False

# EAB profile cahandler keys that must not be overridden from kid_profiles (exact match).
# acme_url is intentionally allowed: acme_ca_handler EAB profiling selects upstream.
# Credentials/endpoints (api_*, passwords, hosts) remain overridable by design;
# profile-store integrity is the control (see docs/eab_profiling.md).
_EAB_PROFILE_DENY_EXACT = frozenset(
    {
        "acme_keypath",
        "ca_bundle",
        "config_dic",
        "dbstore",
        "debug",
        "dns_update_script_variables",
        "error",
        "handler_module",
        "logger",
        "openssl_bin",
        "rpc_path",
        "ssl_verify",
        "verify",
        "eab_handler",
        "eab_profiling",
        "err_msg_dic",
        "krb5_kinit_path",
    }
)

# Handler implementation attrs (suffix match); not network endpoint patterns.
# _script / _shell block DNS-update and acme.sh execution paths (RCE via profile).
_EAB_PROFILE_DENY_SUFFIXES = (
    "_handler",
    "_module",
    "_bin",
    "_dic",
    "_store",
    "_script",
    "_shell",
)


def eab_profile_attr_denied(key: str) -> bool:
    """Return True if *key* must not be set from an EAB cahandler profile."""
    if key in _EAB_PROFILE_DENY_EXACT:
        return True
    return any(key.endswith(suffix) for suffix in _EAB_PROFILE_DENY_SUFFIXES)


def eab_profile_warn_if_denied(logger: logging.Logger, key: str) -> bool:
    """Log and return True when profile application of *key* is blocked."""
    if not eab_profile_attr_denied(key):
        return False
    logger.warning(
        "EAB profile: ignoring denied attribute: key: %s",
        key,
    )
    return True


def eab_profile_path_resolve(path: str, base: str) -> str:
    """Return the file an EAB profile *path* denotes for directory *base*.

    An absolute *path* is returned unchanged. A relative *path* keeps the
    process-cwd reading when that file resolves under *base*, so profiles that
    already spell a cwd-relative path under ``acme_keypath`` keep working.
    Otherwise the relative value is joined to *base*. Callers store this path
    once :func:`eab_profile_path_under_base` has approved it.
    """
    if os.path.isabs(path):
        return path
    cwd_candidate = os.path.abspath(path)
    try:
        real_base = os.path.realpath(base)
        real_cwd = os.path.realpath(cwd_candidate)
        if os.path.commonpath([real_base, real_cwd]) == real_base:
            return cwd_candidate
    except (OSError, ValueError):
        pass
    return os.path.join(base, path)


def eab_profile_path_under_base(
    logger: logging.Logger,
    key: str,
    path: Any,
    base: Optional[str],
) -> bool:
    """Return True if *path* resolves under *base*; otherwise log and return False.

    Relative *path* values use :func:`eab_profile_path_resolve`.
    Used to constrain EAB ``acme_keyfile`` overrides to configured ``acme_keypath``.
    """
    logger.debug("eab_profile_path_under_base()")
    if not isinstance(path, str) or not path.strip():
        logger.warning(
            "EAB profile: ignoring %s; empty or non-string path",
            key,
        )
        logger.debug(
            "eab_profile_path_under_base() returning False because base is not configured"
        )
        return False
    if not isinstance(base, str) or not base.strip():
        logger.warning(
            "EAB profile: ignoring %s; base directory is not configured",
            key,
        )
        logger.debug(
            "eab_profile_path_under_base() returning False because base is not configured"
        )
        return False

    try:
        real_base = os.path.realpath(base)
        real_path = os.path.realpath(eab_profile_path_resolve(path, base))
        if os.path.commonpath([real_base, real_path]) != real_base:
            logger.warning(
                "EAB profile: ignoring %s; path %s is outside base %s",
                key,
                path,
                base,
            )
            logger.debug(
                "eab_profile_path_under_base() returning False because path is outside base"
            )
            return False
    except (OSError, ValueError) as err:
        logger.warning(
            "EAB profile: ignoring %s; path check failed for %s under %s: %s",
            key,
            path,
            base,
            err,
        )
        logger.debug(
            "eab_profile_path_under_base() returning False because path check failed"
        )
        return False
    logger.debug(
        "eab_profile_path_under_base() returning True because path is under base"
    )
    return True


def security_disable_acknowledged() -> bool:
    """Return True when the break-glass env var acknowledges security-disable flags."""
    return (
        os.environ.get(SECURITY_DISABLE_ACK_ENV, "").strip().lower()
        in _SECURITY_DISABLE_ACK_VALUES
    )


def shortname_without_challenge_validation_decide(
    logger: logging.Logger,
    requested: bool,
    source: str = "[Order]",
) -> bool:
    """Return True only when allow_shortname_without_challenge_validation may take effect.

    Requires ``ACME2CERTIFIER_I_KNOW_THE_RISK``. When requested without the gate,
    the flag is ignored and an error is logged once per process. Active use is
    warned at shortname approval time in Order, not here.
    """
    global _SHORTNAME_WITHOUT_CHAL_IGNORED_LOGGED

    logger.debug("shortname_without_challenge_validation_decide()")
    if not requested:
        return False

    if security_disable_acknowledged():
        logger.debug("shortname_without_challenge_validation_decide() returning True")
        return True

    if not _SHORTNAME_WITHOUT_CHAL_IGNORED_LOGGED:
        logger.error(
            "Ignoring %s allow_shortname_without_challenge_validation; shortname "
            "challenge validation remains required. Set %s=1 to acknowledge the risk.",
            source,
            SECURITY_DISABLE_ACK_ENV,
        )
        _SHORTNAME_WITHOUT_CHAL_IGNORED_LOGGED = True
    logger.debug("shortname_without_challenge_validation_decide() returning False")
    return False


def challenge_validation_disable_decide(
    logger: logging.Logger,
    requested: bool,
    *,
    forward_address_check: bool,
    reverse_address_check: bool,
    source: str = "[Challenge]",
) -> bool:
    """Return True only when challenge_validation_disable may take effect.

    Allowed without break-glass when combined with forward or reverse address
    checks (enterprise client-IP binding mode). Naked disable requires
    ``ACME2CERTIFIER_I_KNOW_THE_RISK``.
    """
    logger.debug("challenge_validation_disable_decide()")
    if not requested:
        return False

    if forward_address_check or reverse_address_check:
        logger.warning(
            "%s challenge_validation_disable is active with address checks "
            "(forward=%s, reverse=%s); ACME challenge proof is skipped",
            source,
            forward_address_check,
            reverse_address_check,
        )
        logger.debug("challenge_validation_disable_decide() returning True")
        return True

    if security_disable_acknowledged():
        logger.critical(
            "**** SECURITY DISABLE ACKNOWLEDGED via %s: %s "
            "challenge_validation_disable without address checks ****",
            SECURITY_DISABLE_ACK_ENV,
            source,
        )
        logger.debug("challenge_validation_disable_decide() returning True")
        return True

    logger.warning(
        "Ignoring %s challenge_validation_disable; challenge validation "
        "remains enabled. Combine with forward_address_check or "
        "reverse_address_check, or set %s=1 only for testing.",
        source,
        SECURITY_DISABLE_ACK_ENV,
    )
    logger.debug("challenge_validation_disable_decide() returning False")
    return False


def sectigo_sim_decide(logger: logging.Logger, requested: bool) -> bool:
    """Return True only when [Challenge] sectigo_sim is allowed to be active.

    With the simulation on, each new authorization is written as ``valid`` and
    comes with a pre-validated ``sectigo-email-01`` challenge: control of the
    identifier is never checked. Needs ``ACME2CERTIFIER_I_KNOW_THE_RISK``.
    """
    logger.debug("sectigo_sim_decide()")
    if not requested:
        return False

    if security_disable_acknowledged():
        logger.critical(
            "**** SECURITY DISABLE ACKNOWLEDGED via %s: [Challenge] sectigo_sim; "
            "new authorizations are valid without challenge validation ****",
            SECURITY_DISABLE_ACK_ENV,
        )
        logger.debug("sectigo_sim_decide() returning True")
        return True

    logger.warning(
        "Ignoring [Challenge] sectigo_sim; challenge validation remains "
        "enabled. Set %s=1 only for testing.",
        SECURITY_DISABLE_ACK_ENV,
    )
    logger.debug("sectigo_sim_decide() returning False")
    return False


def client_header_parameter_decide(
    logger: logging.Logger,
    field: str,
    client_value: Optional[str],
    allowlist: Optional[Sequence[str]],
    default_value: Any,
) -> Any:
    """Decide whether a client-supplied header enrollment parameter may be applied.

    - No client value → keep ``default_value``.
    - Non-empty ``allowlist`` → apply ``client_value`` only if listed; otherwise
      ignore and keep ``default_value``.
    - Empty / missing allowlist → apply only when ``ACME2CERTIFIER_I_KNOW_THE_RISK``
      is set; otherwise ignore and keep ``default_value``.
    """
    if not client_value:
        return default_value

    allowlist_list: List[str] = [str(item) for item in allowlist] if allowlist else []
    if allowlist_list:
        if client_value in allowlist_list:
            return client_value
        logger.warning(
            "Ignoring client-selected %s=%s; value is not in the allowlist",
            field,
            client_value,
        )
        return default_value

    if security_disable_acknowledged():
        logger.critical(
            "Client-selected %s=%s permitted with empty allowlist because %s is set",
            field,
            client_value,
            SECURITY_DISABLE_ACK_ENV,
        )
        return client_value

    logger.warning(
        "Ignoring client-selected %s=%s; empty allowlist requires %s "
        "or a non-empty [Order] allowed_header_values list",
        field,
        client_value,
        SECURITY_DISABLE_ACK_ENV,
    )
    return default_value
