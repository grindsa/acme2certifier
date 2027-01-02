"""
DNS-01 Challenge Validator.

Implements validation logic for DNS-01 challenges according to RFC 8555.
"""

import json

from .base import ChallengeValidator, ChallengeContext, ValidationResult


class DnsChallengeValidator(ChallengeValidator):
    """Validator for DNS-01 challenges."""

    def get_challenge_type(self) -> str:
        return "dns-01"

    def perform_validation(self, context: ChallengeContext) -> ValidationResult:
        """Perform DNS-01 challenge validation."""
        self.logger.debug("DnsChallengeValidator.perform_validation()")
        try:
            from acme2certifier.acme_srv.helper import (
                b64_url_encode,
                sha256_hash,
                txt_get,
            )
        except ImportError as e:
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=f"Required dependencies not available: {e}",
                details={"import_error": str(e)},
            )

        if (context.authorization_type or "").lower() != "dns":
            # dns-01 is defined for DNS names only (RFC 8555 section 8.4)
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=json.dumps(
                    {
                        "status": 400,
                        "type": "urn:ietf:params:acme:error:unsupported",
                        "detail": (
                            f"Unsupported authorization type: {context.authorization_type}"
                        ),
                    }
                ),
                details={"type": context.authorization_type},
            )

        if "@" in (context.authorization_value or ""):
            # rewritten mailboxes are stored as type dns; host challenges cannot
            # prove control of a mailbox
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=json.dumps(
                    {
                        "status": 400,
                        "type": "urn:ietf:params:acme:error:malformed",
                        "detail": "DNS-01 identifier is not a DNS name",
                    }
                ),
                details={"identifier": context.authorization_value},
            )

        # Handle wildcard domain
        fqdn = self._handle_wildcard_domain(context.authorization_value)

        # Construct the DNS record name
        dns_record_name = f"_acme-challenge.{fqdn}"

        # Compute expected hash
        expected_hash = b64_url_encode(
            self.logger,
            sha256_hash(self.logger, f"{context.token}.{context.jwk_thumbprint}"),
        )

        # Query DNS
        txt_records = txt_get(self.logger, dns_record_name, context.dns_servers)

        if expected_hash in txt_records:
            success = True
        else:
            success = False
            self.logger.warning(
                "dns-01 validation failed: challenge=%s host=%s dns_record=%s expected_hash=%s found_records=%s",
                context.challenge_name,
                fqdn,
                dns_record_name,
                expected_hash,
                txt_records,
            )

        self.logger.debug(
            "DnsChallengeValidator.perform_validation() ended with: %s", success
        )
        return ValidationResult(
            success=success,
            invalid=not success,
            error_message=(
                None
                if success
                else '{"status": 403, "type": "urn:ietf:params:acme:error:incorrectResponse", "detail": "DNS record not found or incorrect"}'
            ),
            details={
                "dns_record": dns_record_name,
                "expected_hash": expected_hash,
                "found_records": txt_records,
            },
        )

    def _handle_wildcard_domain(self, fqdn: str) -> str:
        """Handle wildcard domain by removing the '*.' prefix."""
        self.logger.debug(
            "DnsChallengeValidator._handle_wildcard_domain() called with: %s", fqdn
        )
        if fqdn.startswith("*."):
            fqdn = fqdn[2:]
            self.logger.debug(
                "DnsChallengeValidator._handle_wildcard_domain(): Wildcard domain detected, updated FQDN: %s",
                fqdn,
            )
        self.logger.debug(
            "DnsChallengeValidator._handle_wildcard_domain() returning: %s", fqdn
        )
        return fqdn
