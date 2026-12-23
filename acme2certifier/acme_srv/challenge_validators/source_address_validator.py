"""
Source Address Validator.

Implements source address validation for challenges, including forward and reverse
address checking capabilities.
"""

from typing import Any, Callable, Dict, List, Optional
import json
from .base import ChallengeValidator, ChallengeContext, ValidationResult

ACME_ERROR_UNAUTHORIZED = "urn:ietf:params:acme:error:unauthorized"


class SourceAddressValidator(ChallengeValidator):
    """Validator for source address checks across all challenge types."""

    def __init__(
        self,
        logger,
        forward_check: bool = False,
        reverse_check: bool = False,
        fcrdns_check_disable: bool = False,
    ):
        super().__init__(logger)
        self.forward_check = forward_check
        self.reverse_check = reverse_check
        self.fcrdns_check_disable = fcrdns_check_disable

    def get_challenge_type(self) -> str:
        return "source-address"

    def perform_validation(self, context: ChallengeContext) -> ValidationResult:
        """Perform source address validation."""
        self.logger.debug("SourceAddressValidator.perform_validation() called")
        # Import here to avoid circular imports
        try:
            from acme2certifier.acme_srv.helper import (
                fqdn_resolve,
                ip_validate,
                ptr_resolve,
                validate_fqdn,
            )
        except ImportError as e:
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=f"Required dependencies not available: {e}",
                details={"import_error": str(e)},
            )

        # Update check settings from context options if available
        if context.options:
            self.forward_check = context.options.get(
                "forward_address_check", self.forward_check
            )
            self.reverse_check = context.options.get(
                "reverse_address_check", self.reverse_check
            )
            self.fcrdns_check_disable = context.options.get(
                "fcrdns_check_disable", self.fcrdns_check_disable
            )

        self.logger.debug(
            "SourceAddressValidator.perform_validation(): source address validation "
            "for %s (forward: %s, reverse: %s, fcrdns_check_disable: %s)",
            context.authorization_value,
            self.forward_check,
            self.reverse_check,
            self.fcrdns_check_disable,
        )

        # Get source address from context
        source_address = getattr(context, "source_address", None)
        missing_source = self._missing_source_result(source_address)
        if missing_source is not None:
            return missing_source

        validation_details = {
            "source_address": source_address,
            "authorization_value": context.authorization_value,
            "forward_check": self.forward_check,
            "reverse_check": self.reverse_check,
        }

        identifier_error = self._unsupported_identifier_result(
            context, validation_details, validate_fqdn
        )
        if identifier_error is not None:
            return identifier_error

        check_error = self._run_address_checks(
            context, source_address, validation_details
        )
        if check_error is not None:
            return check_error

        return ValidationResult(success=True, invalid=False, details=validation_details)

    def _missing_source_result(
        self, source_address: Optional[str]
    ) -> Optional[ValidationResult]:
        """Return a result when the request has no source address."""
        if source_address:
            return None
        if self.forward_check or self.reverse_check:
            self.logger.debug(
                "SourceAddressValidator.perform_validation(): "
                "No source address provided with address checks enabled"
            )
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=json.dumps(
                    {
                        "status": 400,
                        "type": ACME_ERROR_UNAUTHORIZED,
                        "detail": "Source address check failed: no source address provided",
                    }
                ),
                details={"message": "No source address provided"},
            )
        return ValidationResult(
            success=True,
            invalid=False,
            details={"message": "No source address provided, skipping validation"},
        )

    def _unsupported_identifier_result(
        self,
        context: ChallengeContext,
        validation_details: Dict[str, Any],
        validate_fqdn: Callable[..., bool],
    ) -> Optional[ValidationResult]:
        """Refuse identifiers that address checks cannot vouch for."""
        # An address identifies one host; a wildcard certificate covers every
        # name one label below the domain, including names whose own records
        # point elsewhere. Refuse wildcards whenever an address check is on.
        if (
            context.authorization_value
            and context.authorization_value.startswith("*.")
            and (self.forward_check or self.reverse_check)
        ):
            self.logger.debug(
                "SourceAddressValidator.perform_validation(): "
                "Wildcard identifier refused, address checks cannot validate it"
            )
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=json.dumps(
                    {
                        "status": 400,
                        "type": ACME_ERROR_UNAUTHORIZED,
                        "detail": "Source address check failed: wildcard identifiers are not supported",
                    }
                ),
                details=validation_details,
            )

        # Address checks vouch for a host name. A rewritten mailbox stays type
        # dns with '@' in the value and would be answered by a DNS wildcard.
        if (
            (self.forward_check or self.reverse_check)
            and (context.authorization_type or "").lower() == "dns"
            and not validate_fqdn(
                self.logger, str(context.authorization_value or "").lower()
            )
        ):
            self.logger.debug(
                "SourceAddressValidator.perform_validation(): "
                "identifier value %s is not a host name",
                context.authorization_value,
            )
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=json.dumps(
                    {
                        "status": 400,
                        "type": ACME_ERROR_UNAUTHORIZED,
                        "detail": "Source address check failed: identifier value is not a host name",
                    }
                ),
                details=validation_details,
            )
        return None

    def _run_address_checks(
        self,
        context: ChallengeContext,
        source_address: str,
        validation_details: Dict[str, Any],
    ) -> Optional[ValidationResult]:
        """Run enabled forward and reverse checks; return a failure result."""
        if self.forward_check:
            self.logger.debug(
                "SourceAddressValidator.perform_validation(): Performing forward address check"
            )
            forward_result = self._perform_forward_check(
                context.authorization_value, source_address, context.dns_servers
            )
            validation_details.update(forward_result)
            if not forward_result.get("forward_check_passed", False):
                self.logger.debug(
                    "SourceAddressValidator.perform_validation(): Forward address check failed"
                )
                return ValidationResult(
                    success=False,
                    invalid=True,
                    error_message=json.dumps(
                        {
                            "status": 400,
                            "type": ACME_ERROR_UNAUTHORIZED,
                            "detail": f"Forward check failed: {forward_result.get('error', 'Forward address check failed')}",
                        }
                    ),
                    details=validation_details,
                )

        if self.reverse_check:
            self.logger.debug(
                "SourceAddressValidator.perform_validation(): Performing reverse address check"
            )
            reverse_result = self._perform_reverse_check(
                context.authorization_value, source_address, context.dns_servers
            )
            validation_details.update(reverse_result)

            if not reverse_result.get("reverse_check_passed", False):
                self.logger.debug(
                    "SourceAddressValidator.perform_validation(): Reverse address check failed"
                )
                return ValidationResult(
                    success=False,
                    invalid=True,
                    error_message=json.dumps(
                        {
                            "status": 400,
                            "type": ACME_ERROR_UNAUTHORIZED,
                            "detail": f"Reverse check failed: {reverse_result.get('error', 'Reverse address check failed')}",
                        }
                    ),
                    details=validation_details,
                )
        return None

    def _perform_forward_check(
        self, domain: str, source_address: str, dns_servers: List[str]
    ) -> Dict[str, Any]:
        """Perform forward DNS lookup to verify source address."""
        self.logger.debug(
            "SourceAddressValidator._perform_forward_check(): Performing forward address check: %s -> %s",
            domain,
            source_address,
        )

        try:
            from acme2certifier.acme_srv.helper import fqdn_resolve

            # Resolve the domain to IP addresses
            resolved_ips, _invalid, error_message = fqdn_resolve(
                logger=self.logger, host=domain, dnssrv=dns_servers, catch_all=True
            )

            if error_message:
                self.logger.error(
                    "Forward address check DNS resolution failed: %s", error_message
                )
                return {
                    "forward_check_passed": False,
                    "error": error_message,
                    "domain": domain,
                }
            else:
                self.logger.debug(
                    "SourceAddressValidator._perform_forward_check(): Resolved IPs for %s: %s",
                    domain,
                    resolved_ips,
                )
                # Check if source address matches any resolved IP
                forward_check_passed = source_address in resolved_ips
                self.logger.debug(
                    "SourceAddressValidator._perform_forward_check(): Forward check %s for %s",
                    "passed" if forward_check_passed else "failed",
                    domain,
                )
                result = {
                    "forward_check_passed": forward_check_passed,
                    "resolved_ips": resolved_ips,
                    "domain": domain,
                }
                if not forward_check_passed:
                    self.logger.debug(
                        "SourceAddressValidator._perform_forward_check(): Source address not found in resolved IPs"
                    )
                    result["error"] = "Source address not found in resolved IPs"
                return result

        except Exception as e:
            self.logger.error("Forward address check failed: %s", str(e))
            return {"forward_check_passed": False, "error": str(e), "domain": domain}

    def _perform_reverse_check(
        self, domain: str, source_address: str, dns_servers: List[str]
    ) -> Dict[str, Any]:
        """Perform reverse DNS lookup with FCrDNS confirmation.

        Requires an exact PTR match for ``domain``, then verifies that the PTR
        hostname's A/AAAA records include ``source_address``.
        """
        self.logger.debug(
            "SourceAddressValidator._perform_reverse_check(): Performing reverse address check: %s -> %s",
            source_address,
            domain,
        )
        try:
            from acme2certifier.acme_srv.helper import ptr_resolve

            # ptr_resolve returns (hostname, invalid)
            reverse_hostname, invalid = ptr_resolve(
                self.logger, source_address, dnssrv=dns_servers
            )
            reverse_domains = [reverse_hostname] if reverse_hostname else []

            if invalid or not reverse_hostname:
                self.logger.debug(
                    "SourceAddressValidator._perform_reverse_check(): PTR resolution failed for %s",
                    source_address,
                )
                return {
                    "reverse_check_passed": False,
                    "reverse_domains": reverse_domains,
                    "source_address": source_address,
                    "error": "PTR resolution failed",
                }

            if not self._domain_matches(domain, reverse_hostname):
                self.logger.debug(
                    "SourceAddressValidator._perform_reverse_check(): "
                    "No matching reverse domains found: %s",
                    reverse_domains,
                )
                return {
                    "reverse_check_passed": False,
                    "reverse_domains": reverse_domains,
                    "source_address": source_address,
                    "error": "No matching domains found",
                }

            result = {
                "reverse_domains": reverse_domains,
                "source_address": source_address,
            }

            if self.fcrdns_check_disable:
                self.logger.debug(
                    "SourceAddressValidator._perform_reverse_check(): "
                    "FCrDNS skipped (fcrdns_check_disable=True) for %s",
                    domain,
                )
                result["reverse_check_passed"] = True
                result["fcrdns_skipped"] = True
                return result

            # Forward-confirm the PTR hostname (FCrDNS): A/AAAA must include source IP
            fcrdns = self._perform_forward_check(
                reverse_hostname, source_address, dns_servers
            )
            result["fcrdns_resolved_ips"] = fcrdns.get("resolved_ips")
            if not fcrdns.get("forward_check_passed", False):
                self.logger.debug(
                    "SourceAddressValidator._perform_reverse_check(): "
                    "FCrDNS failed for PTR %s / source %s",
                    reverse_hostname,
                    source_address,
                )
                result["reverse_check_passed"] = False
                result["error"] = (
                    "FCrDNS failed: "
                    f"{fcrdns.get('error', 'PTR hostname does not resolve to source address')}"
                )
                return result

            self.logger.debug(
                "SourceAddressValidator._perform_reverse_check(): "
                "Reverse check passed for %s (exact PTR + FCrDNS)",
                domain,
            )
            result["reverse_check_passed"] = True
            return result

        except Exception as e:
            self.logger.error("Reverse address check failed: %s", str(e))
            return {
                "reverse_check_passed": False,
                "error": str(e),
                "source_address": source_address,
            }

    def _domain_matches(self, requested_domain: str, resolved_domain: str) -> bool:
        """Check if domains match exactly (case-insensitive; trailing dots ignored).

        Subdomain PTR matches (e.g. ``x.foo.com`` for authz ``foo.com``) are
        rejected so reverse-address checks cannot validate a parent name from a
        child PTR.
        """
        if requested_domain:
            requested_domain = requested_domain.lower().rstrip(".")
        if resolved_domain:
            resolved_domain = resolved_domain.lower().rstrip(".")

        if not requested_domain or not resolved_domain:
            return False
        return requested_domain == resolved_domain
