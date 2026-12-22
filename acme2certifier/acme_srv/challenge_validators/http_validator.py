"""
HTTP-01 Challenge Validator.

Implements validation logic for HTTP-01 challenges according to RFC 8555.
"""

import json
from typing import List, Optional, Tuple
from .base import ChallengeValidator, ChallengeContext, ValidationResult


def http01_url_for_log(url: str) -> str:
    """Return an HTTP-01 URL with the challenge token removed."""
    marker = "/.well-known/acme-challenge/"
    if marker not in url:
        return url
    return url.split(marker, 1)[0] + marker + "***"


class HttpChallengeValidator(ChallengeValidator):
    """Validator for HTTP-01 challenges."""

    # Every failed fetch yields this one error. Redirects are followed, so the
    # last hop may be a host the client cannot reach: its status and the failing
    # step must not show in the challenge (the log keeps the specifics).
    _VALIDATION_ERROR = json.dumps(
        {
            "status": 403,
            "type": "urn:ietf:params:acme:error:incorrectResponse",
            "detail": "Key authorization not found or incorrect",
        }
    )

    def get_challenge_type(self) -> str:
        return "http-01"

    def perform_validation(self, context: ChallengeContext) -> ValidationResult:
        """Perform HTTP-01 challenge validation."""
        # Import here to avoid circular imports and missing dependencies
        try:
            from acme2certifier.acme_srv.helper import (
                fqdn_resolve,
                ip_validate,
                proxy_check,
                url_get,
                normalize_resolved_ips,
                filter_http01_target_ips,
                url_get_dns_pinned,
            )
        except ImportError as e:
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=f"Required dependencies not available: {e}",
                details={"import_error": str(e)},
            )

        options = context.options or {}
        block_private = bool(options.get("http01_block_private_ips", False))
        try:
            max_redirects = max(0, int(options.get("http01_max_redirects", 5)))
        except (TypeError, ValueError):
            max_redirects = 5
        allow_ip_redirect = bool(options.get("http01_redirect_allow_ip", False))
        challenge_path = f"/.well-known/acme-challenge/{context.token}"
        logical_url = f"http://{context.authorization_value}{challenge_path}"

        target_ips, resolve_error = self._resolve_http01_targets(
            context,
            fqdn_resolve,
            ip_validate,
            normalize_resolved_ips,
        )
        if resolve_error is not None:
            return resolve_error

        allowed_ips, filter_error = filter_http01_target_ips(
            self.logger, target_ips, block_private=block_private
        )
        if filter_error or not allowed_ips:
            return ValidationResult(
                success=False,
                invalid=True,
                error_message=json.dumps(
                    {
                        "status": 400,
                        "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                        "detail": filter_error
                        or "No allowed address for HTTP-01 validation",
                    }
                ),
                details={
                    "identifier": context.authorization_value,
                    "resolved_ips": target_ips,
                    "http01_block_private_ips": block_private,
                },
            )

        proxy_server = None
        if context.proxy_servers:
            proxy_server = proxy_check(
                self.logger, context.authorization_value, context.proxy_servers
            )

        if proxy_server:
            # Proxy must resolve the hostname; IP policy still applied above.
            # DNS pinning cannot bind the TCP peer when traffic goes via proxy.
            self.logger.debug(
                "HttpChallengeValidator: proxy in use; skipping DNS-pinned connect"
            )
            req, status_code, error_msg = url_get(
                self.logger,
                logical_url,
                dns_server_list=context.dns_servers,
                proxy_server=proxy_server,
                verify=False,
                timeout=context.timeout,
                http01_restrict_redirects=True,
                max_redirects=max_redirects,
                allow_ip_redirect=allow_ip_redirect,
                block_private=block_private,
            )
        else:
            req, status_code, error_msg = url_get_dns_pinned(
                self.logger,
                host=context.authorization_value,
                path=challenge_path,
                pinned_ips=allowed_ips,
                verify=False,
                timeout=context.timeout,
                max_redirects=max_redirects,
                allow_ip_redirect=allow_ip_redirect,
                block_private=block_private,
                dns_server_list=context.dns_servers,
            )

        if not req or status_code != 200:
            self.logger.warning(
                "http-01 fetch failed: challenge=%s status=%s",
                context.challenge_name,
                status_code,
            )
            self.logger.debug(
                "http-01 fetch failed: challenge=%s host=%s url=%s status=%s error=%s",
                context.challenge_name,
                context.authorization_value,
                logical_url,
                status_code,
                error_msg,
            )
            return ValidationResult(
                success=False,
                invalid=False,
                error_message=self._VALIDATION_ERROR,
                details={
                    "url": logical_url,
                    "pinned_ips": allowed_ips,
                },
            )

        response_got = req.splitlines()[0]
        response_expected = f"{context.token}.{context.jwk_thumbprint}"

        success = response_got == response_expected
        if not success:
            self.logger.warning(
                "http-01 keyauthorization mismatch: challenge=%s",
                context.challenge_name,
            )
            self.logger.debug(
                "http-01 keyauthorization mismatch: challenge=%s host=%s url=%s status=%s expected=%r received=%r",
                context.challenge_name,
                context.authorization_value,
                logical_url,
                status_code,
                response_expected,
                response_got,
            )
        return ValidationResult(
            success=success,
            invalid=not success,
            error_message=None if success else self._VALIDATION_ERROR,
            details={
                "expected": response_expected,
                "received": response_got,
                "url": logical_url,
                "pinned_ips": allowed_ips,
            },
        )

    def _resolve_http01_targets(
        self,
        context: ChallengeContext,
        fqdn_resolve,
        ip_validate,
        normalize_resolved_ips,
    ) -> Tuple[List[str], Optional[ValidationResult]]:
        """Resolve authorization identifier to candidate IP addresses."""
        if context.authorization_type == "dns":
            if "@" in (context.authorization_value or ""):
                return [], ValidationResult(
                    success=False,
                    invalid=True,
                    error_message=json.dumps(
                        {
                            "status": 400,
                            "type": "urn:ietf:params:acme:error:malformed",
                            "detail": "HTTP-01 identifier is not a DNS name",
                        }
                    ),
                    details={"fqdn": context.authorization_value},
                )
            resolved, invalid, error_msg = fqdn_resolve(
                self.logger,
                context.authorization_value,
                context.dns_servers,
                catch_all=True,
            )
            if invalid:
                return [], ValidationResult(
                    success=False,
                    invalid=True,
                    error_message=json.dumps(
                        {
                            "status": 400,
                            "type": "urn:ietf:params:acme:error:dns",
                            "detail": (
                                f"DNS resolution failed: {error_msg}"
                                if error_msg
                                else "DNS resolution failed"
                            ),
                        }
                    ),
                    details={"fqdn": context.authorization_value},
                )
            return normalize_resolved_ips(resolved), None

        if context.authorization_type == "ip":
            _, invalid = ip_validate(self.logger, context.authorization_value)
            if invalid:
                return [], ValidationResult(
                    success=False,
                    invalid=True,
                    error_message=json.dumps(
                        {
                            "status": 400,
                            "type": "urn:ietf:params:acme:error:malformed",
                            "detail": (
                                f"Invalid IP address: {context.authorization_value}"
                            ),
                        }
                    ),
                    details={"ip": context.authorization_value},
                )
            return [context.authorization_value], None

        return [], ValidationResult(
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
