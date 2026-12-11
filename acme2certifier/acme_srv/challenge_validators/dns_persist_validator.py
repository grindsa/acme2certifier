"""
DNS Persist Challenge Validator.

Implements validation logic for dns-persist-01 challenges according to
draft-ietf-acme-dns-persist-04 (``accountdigest``) with optional draft-01
plaintext ``accounturi`` fallback.
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .base import ChallengeValidator, ChallengeContext, ValidationResult

_HASH_ALG_SHA256 = "sha-256"
_PERSIST_UNTIL_MAX = 2**63 - 1


def _dns_persist_account_digest(
    domain_name: str,
    key_thumbprint: str,
    account_url: str,
) -> bytes:
    """SHA-256 digest over length_of_domain || domain_name || key || account_URL."""
    domain_octets = domain_name.encode("ascii")
    if len(domain_octets) > 255:
        raise ValueError("domain_name exceeds 255 octets")
    preimage = (
        bytes([len(domain_octets)])
        + domain_octets
        + key_thumbprint.encode("ascii")
        + account_url.encode("ascii")
    )
    return hashlib.sha256(preimage).digest()


def _dns_persist_accountdigest_build(
    domain_name: str,
    key_thumbprint: str,
    account_url: str,
    *,
    hash_alg: str = _HASH_ALG_SHA256,
) -> str:
    """Build ``{hash_alg}/{unpadded_b64url(digest)}`` for TXT ``accountdigest``."""
    digest = _dns_persist_account_digest(domain_name, key_thumbprint, account_url)
    digest_b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"{hash_alg}/{digest_b64}"


def _dns_persist_expected_accountdigests(
    domain_r: str,
    key_thumbprint: str,
    account_url: str,
) -> Set[str]:
    """Expected ``accountdigest`` values for domain ``R`` and the ``*`` opt-out."""
    return {
        _dns_persist_accountdigest_build(domain_r, key_thumbprint, account_url),
        _dns_persist_accountdigest_build("*", key_thumbprint, account_url),
    }


def _dns_persist_accountdigest_validate(value: str) -> Tuple[str, Optional[str]]:
    """Validate TXT ``accountdigest`` value.

    Returns ``(kind, detail)`` where kind is ``digest`` or ``malformed_digest``.
    """
    if not value or "/" not in value:
        return "malformed_digest", "missing hash-alg separator"
    hash_alg, digest = value.split("/", 1)
    if hash_alg != _HASH_ALG_SHA256:
        return "malformed_digest", f"unsupported hash-alg: {hash_alg}"
    if not digest or "=" in digest or any(c in digest for c in " \t\r\n"):
        return "malformed_digest", "invalid digest"
    return "digest", hash_alg


def _dns_persist_dns_name_ok(name: str) -> bool:
    """True when ``name`` is a valid lowercase A-label presentation DNS name."""
    if not name or len(name) > 253:
        return False
    labels = name.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return False
    return bool(re.fullmatch(r"[a-z0-9.-]+", name))


def _dns_persist_validation_domain_ok(domain_r: str) -> bool:
    """True when ``_validation-persist.<domain_r>`` fits DNS label/length limits."""
    if not domain_r:
        return False
    name = f"_validation-persist.{domain_r}"
    if len(name) > 253:
        return False
    return all(label and len(label) <= 63 for label in name.split("."))


def _dns_persist_is_proper_ancestor(ancestor: str, child: str) -> bool:
    """True when ``ancestor`` is a proper whole-label DNS suffix of ``child``."""
    if not ancestor or not child or ancestor == child:
        return False
    return child.endswith("." + ancestor)


def _dns_persist_normalize_identifier(authorization_value: str) -> str:
    """Normalize authorization identifier A (strip ``*.``, lowercase, no trailing dot)."""
    child = str(authorization_value or "").strip().rstrip(".").lower()
    if child.startswith("*."):
        child = child[2:]
    return child


def _dns_persist_parse_persist_until(
    raw: Optional[str],
) -> Tuple[Optional[int], bool]:
    """Parse TXT ``persistUntil``.

    Returns ``(timestamp, malformed)``. Absent/empty → ``(None, False)``.
    """
    if raw is None or raw == "":
        return None, False
    if not re.fullmatch(r"\d+", raw):
        return None, True
    value = int(raw)
    if value > _PERSIST_UNTIL_MAX:
        return None, True
    return value, False


def _dns_persist_candidate_expiry_rank(
    persist_until: Optional[int],
) -> Tuple[int, int]:
    """Sort key for matching RRs: unbounded (no persistUntil) beats any timestamp."""
    if persist_until is None:
        return (1, 0)
    return (0, persist_until)


def _dns_persist_select_best_match(
    matches: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Pick the matching RR that permits the latest authorization expiry."""
    if not matches:
        return None
    return max(
        matches,
        key=lambda candidate: _dns_persist_candidate_expiry_rank(
            candidate.get("persist_until")
        ),
    )


def _dns_persist_public_suffix_blocked(
    domain_r: str,
    identifier_a: str,
    public_suffixes: Optional[Set[str]],
) -> bool:
    """True when ``domain_r`` crosses a configured public-suffix boundary for ``A``.

    Draft-04 §6.2 item 4/7 (SHOULD): reject R that is a public suffix, or an
    ancestor of a public suffix that equals A or is an ancestor of A.
    """
    if not domain_r or not public_suffixes:
        return False
    suffixes = {
        str(suffix).strip().rstrip(".").lower()
        for suffix in public_suffixes
        if str(suffix).strip()
    }
    if not suffixes:
        return False

    if domain_r in suffixes:
        return True

    relevant = {
        suffix
        for suffix in suffixes
        if suffix == identifier_a
        or _dns_persist_is_proper_ancestor(suffix, identifier_a)
    }
    for suffix in relevant:
        if domain_r == suffix or _dns_persist_is_proper_ancestor(domain_r, suffix):
            return True
    return False


def _dns_persist_ancestor_domain_raw(
    challenge_response: Optional[Dict[str, Any]],
) -> Tuple[bool, Any]:
    """Return ``(present, value)`` for ``ancestorDomain`` in a challenge response.

    ``decode_message`` lowercases payload keys via ``dkeys_lower``, so wire-format
    ``ancestorDomain`` arrives as ``ancestordomain``. Accept both spellings.
    """
    response = challenge_response or {}
    if "ancestorDomain" in response:
        return True, response.get("ancestorDomain")
    if "ancestordomain" in response:
        return True, response.get("ancestordomain")
    return False, None


def _dns_persist_resolve_domain_r(
    authorization_value: str,
    challenge_response: Optional[Dict[str, Any]],
) -> Tuple[Optional[str], Optional[str]]:
    """Resolve lookup domain ``R`` from identifier ``A`` and optional ``ancestorDomain``.

    Returns ``(domain_r, error_detail)``. On success ``error_detail`` is ``None``.
    On failure ``domain_r`` is ``None`` and ``error_detail`` explains the reject.
    """
    child = _dns_persist_normalize_identifier(authorization_value)
    if not _dns_persist_dns_name_ok(child):
        return None, "Invalid DNS authorization value"

    present, raw = _dns_persist_ancestor_domain_raw(challenge_response)
    if not present:
        return child, None

    if not isinstance(raw, str):
        return None, "ancestorDomain must be a string"
    ancestor = raw.strip().rstrip(".").lower()
    if not ancestor:
        return None, "ancestorDomain must be non-empty"
    if "*" in ancestor or ancestor.startswith("*."):
        return None, "ancestorDomain must not contain a wildcard label"
    if not _dns_persist_dns_name_ok(ancestor):
        return None, "ancestorDomain is not a valid DNS name"
    if not _dns_persist_is_proper_ancestor(ancestor, child):
        return None, "ancestorDomain must be a proper DNS suffix of the identifier"
    if not _dns_persist_validation_domain_ok(ancestor):
        return None, "ancestorDomain validation domain name exceeds DNS limits"
    return ancestor, None


class DnsPersistChallengeValidator(ChallengeValidator):
    """Validator for dns-persist-01 challenges."""

    _DNS_RECORD_LABEL = "_validation-persist"

    _MALFORMED_ERROR = (
        '{"status": 400, "type": "urn:ietf:params:acme:error:malformed", '
        '"detail": "Malformed dns-persist-01 DNS TXT record"}'
    )
    _MALFORMED_ANCESTOR_ERROR = (
        '{"status": 400, "type": "urn:ietf:params:acme:error:malformed", '
        '"detail": "Invalid ancestorDomain in dns-persist-01 challenge response"}'
    )
    _UNAUTHORIZED_ERROR = (
        '{"status": 403, "type": "urn:ietf:params:acme:error:unauthorized", '
        '"detail": "dns-persist-01 DNS TXT record did not authorize this request"}'
    )
    _UNAUTHORIZED_POLICY_ERROR = (
        '{"status": 403, "type": "urn:ietf:params:acme:error:unauthorized", '
        '"detail": "dns-persist-01 policy=wildcard / ancestorDomain not permitted"}'
    )
    _INTERNAL_ERROR = (
        '{"status": 500, "type": "urn:ietf:params:acme:error:serverInternal", '
        '"detail": "dns-persist-01 validation temporarily unavailable"}'
    )

    def get_challenge_type(self) -> str:
        return "dns-persist-01"

    def perform_validation(self, context: ChallengeContext) -> ValidationResult:
        """Perform dns-persist-01 challenge validation."""
        self.logger.debug("DnsPersistChallengeValidator.perform_validation()")

        try:
            from acme2certifier.acme_srv.helper import txt_get, uts_now
        except ImportError as err:
            self.logger.error(
                "DnsPersistChallengeValidator dependencies unavailable: %s", err
            )
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=self._INTERNAL_ERROR,
                details={"reason": "validator_dependency_missing"},
            )

        context_check = self._validate_context(context)
        if context_check:
            return context_check

        options = context.options or {}
        accounturi = options.get("accounturi")
        draft01_fallback = bool(options.get("draft01_fallback", True))
        allowed_issuers = self._allowed_issuer_names(context)
        allow_policy_wildcard = bool(options.get("allow_policy_wildcard", False))
        wildcard_request = bool(options.get("wildcard_request", False)) or bool(
            context.authorization_value and context.authorization_value.startswith("*.")
        )
        challenge_response = options.get("challenge_response") or {}
        ancestor_requested, _ = _dns_persist_ancestor_domain_raw(challenge_response)

        domain_r, ancestor_error = _dns_persist_resolve_domain_r(
            context.authorization_value,
            challenge_response,
        )
        if ancestor_error or not domain_r:
            error_message = (
                self._MALFORMED_ANCESTOR_ERROR
                if ancestor_requested
                else self._MALFORMED_ERROR
            )
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=error_message,
                details={"reason": ancestor_error or "Invalid DNS authorization value"},
            )

        if ancestor_requested and not allow_policy_wildcard:
            self.logger.warning(
                "dns-persist-01 ancestorDomain rejected: challenge=%s "
                "reason=allow_policy_wildcard_disabled",
                context.challenge_name,
            )
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=self._UNAUTHORIZED_POLICY_ERROR,
                details={
                    "reason": "ancestorDomain requires dns_persist_allow_policy_wildcard",
                    "ancestorDomain": domain_r,
                },
            )

        require_policy_wildcard = wildcard_request or ancestor_requested
        dns_record_name = f"{self._DNS_RECORD_LABEL}.{domain_r}"

        expected_digests: Set[str] = set()
        if context.jwk_thumbprint and accounturi:
            expected_digests = _dns_persist_expected_accountdigests(
                domain_r,
                context.jwk_thumbprint,
                accounturi,
            )

        txt_records = txt_get(self.logger, dns_record_name, context.dns_servers)

        digest_candidates: List[Dict[str, Any]] = []
        plaintext_candidates: List[Dict[str, Any]] = []
        malformed_any = False

        for record in txt_records:
            candidate, record_malformed = self._prepare_candidate(
                record,
                allowed_issuers,
                require_policy_wildcard,
                allow_policy_wildcard,
                uts_now,
            )
            malformed_any = malformed_any or record_malformed
            if not candidate:
                continue
            if candidate["kind"] == "digest":
                digest_candidates.append(candidate)
            else:
                plaintext_candidates.append(candidate)

        digest_matches = [
            candidate
            for candidate in digest_candidates
            if candidate.get("accountdigest") in expected_digests
        ]
        best = _dns_persist_select_best_match(digest_matches)
        if best:
            details = self._success_details(
                dns_record_name,
                domain_r,
                best,
                accounturi_mode="digest",
                ancestor_requested=ancestor_requested,
            )
            return ValidationResult(success=True, invalid=False, details=details)

        if draft01_fallback:
            plaintext_matches = [
                candidate
                for candidate in plaintext_candidates
                if candidate.get("accounturi") == accounturi
            ]
            best = _dns_persist_select_best_match(plaintext_matches)
            if best:
                details = self._success_details(
                    dns_record_name,
                    domain_r,
                    best,
                    accounturi_mode="plaintext",
                    ancestor_requested=ancestor_requested,
                )
                return ValidationResult(success=True, invalid=False, details=details)

        if malformed_any:
            self.logger.warning(
                "dns-persist-01 validation failed: challenge=%s host=%s "
                "dns_record=%s reason=malformed_records found_records=%s",
                context.challenge_name,
                context.authorization_value,
                dns_record_name,
                txt_records,
            )
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=self._MALFORMED_ERROR,
                details={"dns_record": dns_record_name, "found_records": txt_records},
            )

        self.logger.warning(
            "dns-persist-01 validation failed: challenge=%s host=%s "
            "dns_record=%s reason=no_matching_record found_records=%s",
            context.challenge_name,
            context.authorization_value,
            dns_record_name,
            txt_records,
        )
        return ValidationResult(
            success=False,
            invalid=True,
            error_message=self._UNAUTHORIZED_ERROR,
            details={"dns_record": dns_record_name, "found_records": txt_records},
        )

    def _validate_context(
        self, context: ChallengeContext
    ) -> Optional[ValidationResult]:
        """Validate challenge context preconditions."""
        if context.authorization_type and context.authorization_type.lower() != "dns":
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=self._UNAUTHORIZED_ERROR,
                details={"reason": "dns-persist-01 only supports DNS identifiers"},
            )

        options = context.options or {}
        if not options.get("accounturi") or not self._allowed_issuer_names(context):
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=self._MALFORMED_ERROR,
                details={
                    "reason": "Missing accounturi or issuer_domain_names in challenge context"
                },
            )

        return None

    def _allowed_issuer_names(self, context: ChallengeContext) -> Set[str]:
        """Issuer names from challenge context (Simple String Comparison set)."""
        self.logger.debug("DnsPersistChallengeValidator._allowed_issuer_names()")
        issuer_domain_names = (context.options or {}).get("issuer_domain_names") or []
        return {str(issuer).strip() for issuer in issuer_domain_names if str(issuer).strip()}

    def _prepare_candidate(
        self,
        record: Any,
        allowed_issuers: Set[str],
        require_policy_wildcard: bool,
        allow_policy_wildcard: bool,
        uts_now,
    ) -> Tuple[Optional[Dict[str, Any]], bool]:
        """Parse/gate one TXT RR; return candidate dict or malformed flag."""
        self.logger.debug(
            "DnsPersistChallengeValidator._prepare_candidate() for record: %s", record
        )
        parsed = self._parse_issue_value(record)
        if parsed.get("malformed"):
            self.logger.warning(
                "dns-persist-01 record malformed: record=%s",
                record,
            )
            return None, True

        # Draft-04: Simple String Comparison (no case-fold) on parsed issuer.
        issuer = parsed.get("issuer_domain_name", "")
        if issuer not in allowed_issuers:
            self.logger.warning(
                "dns-persist-01 issuer not allowed: issuer=%s allowed=%s",
                issuer,
                allowed_issuers,
            )
            return None, False

        params = parsed.get("params", {})
        has_digest = "accountdigest" in params
        has_accounturi = "accounturi" in params
        if not has_digest and not has_accounturi:
            self.logger.warning(
                "dns-persist-01 missing accountdigest/accounturi: record=%s",
                record,
            )
            return None, True

        kind = "plaintext"
        accountdigest_value: Optional[str] = None
        accounturi_value: Optional[str] = None

        if has_digest:
            kind, detail = _dns_persist_accountdigest_validate(params["accountdigest"])
            if kind == "malformed_digest":
                self.logger.warning(
                    "dns-persist-01 accountdigest malformed: record=%s detail=%s",
                    record,
                    detail,
                )
                return None, True
            accountdigest_value = params["accountdigest"]
        else:
            # Plaintext draft-01 path only. Hashed draft-03 accounturi forms are
            # not accepted as digests; they only succeed via exact URL match.
            accounturi_value = params["accounturi"]

        persist_until_raw = params.get("persistuntil")
        persist_until, persist_malformed = _dns_persist_parse_persist_until(
            persist_until_raw
        )
        if persist_malformed:
            self.logger.warning(
                "dns-persist-01 invalid persistuntil: value=%s",
                persist_until_raw,
            )
            return None, True
        if persist_until is not None and persist_until < uts_now():
            self.logger.warning(
                "dns-persist-01 persistuntil expired: value=%s",
                persist_until,
            )
            return None, False

        if require_policy_wildcard:
            if not allow_policy_wildcard:
                self.logger.error(
                    "Wildcard/ancestor authorization requested but policy "
                    "wildcard support is disabled",
                )
                return None, False

            policy = params.get("policy", "")
            if policy.lower() != "wildcard":
                self.logger.warning(
                    "dns-persist-01 wildcard policy mismatch: policy=%s",
                    policy,
                )
                return None, False

        return (
            {
                "issuer": issuer,
                "kind": kind,
                "accountdigest": accountdigest_value,
                "accounturi": accounturi_value,
                "persist_until": persist_until,
            },
            False,
        )

    def _success_details(
        self,
        dns_record_name: str,
        domain_r: str,
        candidate: Dict[str, Any],
        *,
        accounturi_mode: str,
        ancestor_requested: bool,
    ) -> Dict[str, Any]:
        """Build ValidationResult.details for a successful match."""
        details: Dict[str, Any] = {
            "dns_record": dns_record_name,
            "matched_issuer": candidate["issuer"],
            "accounturi_mode": accounturi_mode,
            "domain_r": domain_r,
        }
        if accounturi_mode == "digest":
            details["matched_accountdigest"] = candidate.get("accountdigest")
        else:
            details["matched_accounturi"] = candidate.get("accounturi")
        if candidate.get("persist_until") is not None:
            details["persist_until"] = candidate["persist_until"]
        if ancestor_requested:
            details["ancestorDomain"] = domain_r
        return details

    def _parse_issue_value(self, record):
        """Parse issue-value style TXT record content."""
        self.logger.debug(
            "DnsPersistChallengeValidator._parse_issue_value() for record: %s", record
        )

        # dnspython TXT records are often returned as bytes.
        if isinstance(record, bytes):
            value = record.decode("utf-8", errors="replace")
        elif record is None:
            value = ""
        else:
            value = str(record)

        value = value.strip().strip('"')
        if not value:
            return {"malformed": True}

        parts = [part.strip() for part in value.split(";")]
        issuer = parts[0]
        if not issuer or "=" in issuer:
            self.logger.debug(
                "DnsPersistChallengeValidator._parse_issue_value(): Missing or invalid issuer in record: %s",
                record,
            )
            return {"malformed": True}

        params = {}
        for part in parts[1:]:
            if not part:
                continue
            if "=" not in part:
                self.logger.debug(
                    "DnsPersistChallengeValidator._parse_issue_value(): Missing '=' in parameter part: %s",
                    part,
                )
                return {"malformed": True}
            key, val = part.split("=", 1)
            key = key.strip().lower()
            val = val.strip()
            if not key:
                self.logger.debug(
                    "DnsPersistChallengeValidator._parse_issue_value(): Missing key in parameter part: %s",
                    part,
                )
                return {"malformed": True}
            if key in params:
                self.logger.debug(
                    "DnsPersistChallengeValidator._parse_issue_value(): Duplicate key in parameter part: %s",
                    part,
                )
                return {"malformed": True}
            params[key] = val

        self.logger.debug(
            "DnsPersistChallengeValidator._parse_issue_value(): Parsed record with issuer: %s and params: %s",
            issuer,
            params,
        )
        return {
            "malformed": False,
            "issuer_domain_name": issuer,
            "params": params,
        }

    def _handle_wildcard_domain(self, fqdn: str) -> str:
        """Handle wildcard domain by removing the '*.' prefix."""
        self.logger.debug(
            "DnsPersistChallengeValidator._handle_wildcard_domain() for fqdn: %s", fqdn
        )
        if fqdn.startswith("*."):
            self.logger.debug(
                "DnsPersistChallengeValidator._handle_wildcard_domain(): Detected wildcard domain, stripping '*.' prefix"
            )
            return fqdn[2:]
        return fqdn

    def _normalize_fqdn_for_dns_query(self, fqdn: str) -> str:
        """Normalize and minimally validate DNS name used in TXT queries."""
        if fqdn is None:
            return ""
        normalized = str(fqdn).strip().rstrip(".").lower()
        if (
            not normalized
            or " " in normalized
            or normalized.startswith(".")
            or ".." in normalized
            or not re.fullmatch(r"[a-z0-9.-]+", normalized)
        ):
            return ""
        return normalized
