"""
Separation of challenge validation logic and database/state management
operations for challenge processing.

"""

from typing import Dict, List, Optional, Any
from dataclasses import dataclass
import logging
import json
from abc import ABC, abstractmethod


@dataclass
class ChallengeInfo:
    """Information about a challenge."""

    name: str
    type: str
    token: str
    status: str
    authorization_name: str
    authorization_type: str
    authorization_value: str
    url: str
    validated: Optional[str] = None
    validation_error: Optional[str] = None


@dataclass
class ChallengeCreationRequest:
    """Request for creating a new challenge."""

    authorization_name: str
    challenge_type: str
    token: str
    value: Optional[str] = None
    expiry: int = 3600


@dataclass
class ChallengeUpdateRequest:
    """Request for updating a challenge."""

    name: str
    status: Optional[str] = None
    source: Optional[str] = None
    validated: Optional[int] = None
    keyauthorization: Optional[str] = None
    validation_error: Optional[str] = None
    challenge_message_id: Optional[str] = None


class ChallengeRepository(ABC):
    """Abstract repository for challenge data operations."""

    # pylint: disable=unnecessary-pass
    @abstractmethod
    def find_challenges_by_authorization(
        self, authorization_name: str
    ) -> List[ChallengeInfo]:
        """Find all challenges for a given authorization."""
        pass  # pragma: no cover

    @abstractmethod
    def get_challenge_by_name(self, name: str) -> Optional[ChallengeInfo]:
        """Get challenge information by name."""
        pass  # pragma: no cover

    @abstractmethod
    def get_challengeinfo_by_challengename(self, name: str) -> Optional[ChallengeInfo]:
        """Get challenge information by challenge name."""
        pass  # pragma: no cover

    @abstractmethod
    def create_challenge(self, request: ChallengeCreationRequest) -> Optional[str]:
        """Create a new challenge and return its name."""
        pass  # pragma: no cover

    @abstractmethod
    def update_challenge(self, request: ChallengeUpdateRequest) -> bool:
        """Update an existing challenge."""
        pass  # pragma: no cover

    @abstractmethod
    def update_challenge_if_status(
        self, name: str, new_status: str, expected_status: str
    ) -> bool:
        """Conditionally update challenge status; True if a row changed."""
        pass  # pragma: no cover

    @abstractmethod
    def update_authorization_status(self, challenge_name: str, status: str) -> bool:
        """Update authorization status based on challenge."""
        pass  # pragma: no cover

    @abstractmethod
    def update_authorization_status_if(
        self, challenge_name: str, status: str, expected_status: str
    ) -> bool:
        """Conditionally update authorization status; True if a row changed."""
        pass  # pragma: no cover

    @abstractmethod
    def get_account_jwk(self, challenge_name: str) -> Optional[Dict[str, Any]]:
        """Get JWK for the account associated with the challenge."""
        pass  # pragma: no cover

    @abstractmethod
    def get_authorization_account_name(self, authorization_name: str) -> Optional[str]:
        """Get account name for an authorization."""
        pass  # pragma: no cover

    @abstractmethod
    def get_authorization_status(self, authorization_name: str) -> Optional[str]:
        """Get current authorization status name."""
        pass  # pragma: no cover


class ChallengeStateManager:
    """Manages challenge state transitions and business rules."""

    def __init__(self, repository: ChallengeRepository, logger: logging.Logger):
        self.repository = repository
        self.logger = logger

    def transition_to_processing(self, challenge_name: str) -> bool:
        """CAS transition challenge pending → processing."""
        self.logger.debug(
            "ChallengeStateManager.transition_to_processing(%s)", challenge_name
        )

        result = self.repository.update_challenge_if_status(
            challenge_name, "processing", "pending"
        )
        self.logger.debug(
            "ChallengeStateManager.transition_to_processing() updated challenge %s to processing/%s",
            challenge_name,
            result,
        )
        return result

    def transition_to_valid(
        self,
        challenge_name: str,
        source_address: Optional[str] = None,
        validated_timestamp: Optional[int] = None,
    ) -> bool:
        """CAS transition challenge processing → valid; authz only if still pending."""
        self.logger.debug(
            "ChallengeStateManager.transition_to_valid(%s)", challenge_name
        )

        success = self.repository.update_challenge_if_status(
            challenge_name, "valid", "processing"
        )
        if not success:
            self.logger.warning(
                "Challenge not processing; refusing valid transition for challenge=%s",
                challenge_name,
            )
            return False

        if source_address is not None or validated_timestamp is not None:
            self.repository.update_challenge(
                ChallengeUpdateRequest(
                    name=challenge_name,
                    source=source_address,
                    validated=validated_timestamp,
                )
            )

        success = self.repository.update_authorization_status_if(
            challenge_name, "valid", "pending"
        )
        if not success:
            self.logger.warning(
                "Authorization not pending; refusing valid transition for challenge=%s",
                challenge_name,
            )
            self.repository.update_challenge(
                ChallengeUpdateRequest(
                    name=challenge_name,
                    status="invalid",
                    source=source_address,
                    validation_error="authorization not pending",
                )
            )

        self.logger.debug(
            "Challenge state transition: challenge=%s status=valid success=%s",
            challenge_name,
            success,
        )
        return success

    def transition_to_invalid(
        self,
        challenge_name: str,
        source_address: Optional[str] = None,
        validation_error: Optional[str] = None,
    ) -> bool:
        """CAS transition challenge processing → invalid; authz only if pending."""
        self.logger.debug(
            "ChallengeStateManager.transition_to_invalid(%s)", challenge_name
        )

        success = self.repository.update_challenge_if_status(
            challenge_name, "invalid", "processing"
        )
        if not success:
            self.logger.warning(
                "Challenge not processing; refusing invalid transition for challenge=%s",
                challenge_name,
            )
            return False

        if source_address is not None or validation_error is not None:
            self.repository.update_challenge(
                ChallengeUpdateRequest(
                    name=challenge_name,
                    source=source_address,
                    validation_error=validation_error,
                )
            )

        # RFC 8555 §7.1.6: only a pending authz is invalidated by a failed challenge
        success = self.repository.update_authorization_status_if(
            challenge_name, "invalid", "pending"
        )
        if not success:
            self.logger.warning(
                "Authorization not pending; keeping its status for challenge=%s",
                challenge_name,
            )

        self.logger.warning(
            "Challenge state transition: challenge=%s status=invalid success=%s reason=%s",
            challenge_name,
            success,
            validation_error if validation_error else "none",
        )
        return success

    def update_key_authorization(
        self, challenge_name: str, key_authorization: str
    ) -> bool:
        """Update challenge with key authorization."""
        self.logger.debug(
            "ChallengeStateManager.update_key_authorization(%s)", challenge_name
        )

        update_request = ChallengeUpdateRequest(
            name=challenge_name, keyauthorization=key_authorization
        )
        self.logger.debug(
            "ChallengeStateManager.update_key_authorization() ended: updating challenge %s with key authorization",
            challenge_name,
        )
        return self.repository.update_challenge(update_request)


class ChallengeFactory:
    """Factory for creating different types of challenges."""

    def __init__(
        self,
        repository: ChallengeRepository,
        logger: logging.Logger,
        server_name: str,
        challenge_path: str,
        email_address: Optional[str] = None,
        dns_persist_01_support: bool = False,
        issuer_domain_names: Optional[List[str]] = None,
        account_path: str = "/acme/acct/",
        http_01_support: bool = True,
        dns_01_support: bool = True,
        tls_alpn_01_support: bool = True,
    ):
        self.repository = repository
        self.logger = logger
        self.server_name = server_name
        self.challenge_path = challenge_path
        self.email_address = email_address
        self.dns_persist_01_support = dns_persist_01_support
        self.issuer_domain_names = issuer_domain_names or []
        self.account_path = account_path
        self.http_01_support = http_01_support
        self.dns_01_support = dns_01_support
        self.tls_alpn_01_support = tls_alpn_01_support

    def _enabled_standard_challenge_types(self) -> List[str]:
        """Return RFC 8555 challenge types enabled via configuration."""
        challenge_types: List[str] = []
        if self.http_01_support:
            challenge_types.append("http-01")
        if self.dns_01_support:
            challenge_types.append("dns-01")
        if self.tls_alpn_01_support:
            challenge_types.append("tls-alpn-01")
        return challenge_types

    @staticmethod
    def _normalized_id_type(id_type: Optional[str]) -> str:
        """Return lower-cased identifier type, or empty string if unset."""
        return id_type.lower() if id_type else ""

    def _supports_standard_challenges(self, id_type: str, value: str) -> bool:
        """True only for DNS names and IP addresses.

        A mailbox is never eligible, neither as type ``email`` nor as type
        ``dns`` with an ``@`` in the value (``email_identifier_rewrite``).
        """
        return self._normalized_id_type(id_type) in ("dns", "ip") and "@" not in (
            value or ""
        )

    def _is_wildcard_identifier(
        self, id_type: str, value: str, is_wildcard: bool
    ) -> bool:
        """True when the identifier is a DNS wildcard (flag or ``*.`` prefix)."""
        self.logger.debug(
            "ChallengeFactory._is_wildcard_identifier(%s, %s, %s)",
            id_type,
            value,
            is_wildcard,
        )
        return self._normalized_id_type(id_type) == "dns" and (
            is_wildcard or bool(value and value.startswith("*."))
        )

    def _challenge_types_for_wildcard(self) -> List[str]:
        """RFC 8555: wildcards only support dns-01."""
        self.logger.debug("ChallengeFactory._challenge_types_for_wildcard()")
        if self.dns_01_support:
            self.logger.debug(
                "ChallengeFactory._challenge_types_for_wildcard(): "
                "Detected wildcard identifier, only creating dns-01 challenge"
            )
            return ["dns-01"]
        self.logger.debug(
            "ChallengeFactory._challenge_types_for_wildcard(): "
            "Wildcard identifier but dns_01_support is disabled; "
            "no standard challenges will be created"
        )
        return []

    def _challenge_types_for_identifier(self, id_type: str) -> List[str]:
        """Enabled standard challenges, excluding dns-01 for IP identifiers."""
        self.logger.debug(
            "ChallengeFactory._challenge_types_for_identifier(%s)", id_type
        )
        challenge_types = self._enabled_standard_challenge_types()
        if self._normalized_id_type(id_type) == "ip" and "dns-01" in challenge_types:
            self.logger.debug(
                "ChallengeFactory._challenge_types_for_identifier(): "
                "Skipping dns-01 challenge for IP identifier"
            )
            challenge_types.remove("dns-01")
        return challenge_types

    def _resolve_standard_challenge_types(
        self,
        id_type: str,
        value: str,
        is_wildcard: bool,
    ) -> List[str]:
        """Select challenge types for an identifier (incl. optional dns-persist-01)."""
        self.logger.debug(
            "ChallengeFactory._resolve_standard_challenge_types(%s, %s, %s)",
            id_type,
            value,
            is_wildcard,
        )
        if not self._supports_standard_challenges(id_type, value):
            # fail closed: host challenges cannot prove control of this identifier
            self.logger.error(
                "No standard challenge available for identifier %s:%s",
                id_type,
                value,
            )
            return []
        if self._is_wildcard_identifier(id_type, value, is_wildcard):
            challenge_types = self._challenge_types_for_wildcard()
        else:
            challenge_types = self._challenge_types_for_identifier(id_type)

        if self.dns_persist_01_support and self._normalized_id_type(id_type) == "dns":
            challenge_types.append("dns-persist-01")
        return challenge_types

    def create_standard_challenge_set(
        self,
        authorization_name: str,
        token: str,
        id_type: str,
        value: str,
        is_wildcard: bool = False,
    ) -> List[Dict[str, Any]]:
        """Create standard ACME challenge set (http-01, dns-01, tls-alpn-01)."""
        self.logger.debug(
            "ChallengeFactory.create_standard_challenge_set(%s)", authorization_name
        )

        challenge_types = self._resolve_standard_challenge_types(
            id_type, value, is_wildcard
        )
        challenges: List[Dict[str, Any]] = []
        for challenge_type in challenge_types:
            challenge_dict = self.create_single_challenge(
                authorization_name, challenge_type, token, value
            )
            if challenge_dict:
                challenges.append(challenge_dict)
        self.logger.debug(
            "ChallengeFactory.create_standard_challenge_set() ended: Created %d challenges",
            len(challenges),
        )
        return challenges

    def create_email_reply_challenge(
        self,
        authorization_name: str,
        token: str,
        email_address: str,
        sender_address: str,
    ) -> Optional[Dict[str, Any]]:
        """Create email-reply-00 challenge."""
        self.logger.debug(
            "ChallengeFactory.create_email_reply_challenge(%s)", email_address
        )
        if sender_address:
            self.email_address = sender_address

        result = self.create_single_challenge(
            authorization_name, "email-reply-00", token, email_address
        )
        self.logger.debug(
            "ChallengeFactory.create_email_reply_challenge() ended: %s", result
        )
        return result

    def create_tkauth_challenge(
        self, authorization_name: str, token: str
    ) -> Optional[Dict[str, Any]]:
        """Create tkauth-01 challenge."""
        self.logger.debug(
            "ChallengeFactory.create_tkauth_challenge(%s)", authorization_name
        )

        result = self.create_single_challenge(authorization_name, "tkauth-01", token)
        self.logger.debug(
            "ChallengeFactory.create_tkauth_challenge() ended: %s", result
        )
        return result

    def create_single_challenge(
        self,
        authorization_name: str,
        challenge_type: str,
        token: str,
        value: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Create a single challenge of the specified type."""
        self.logger.debug(
            "ChallengeFactory.create_single_challenge(): Creating %s challenge for authorization: %s",
            challenge_type,
            authorization_name,
        )
        request = ChallengeCreationRequest(
            authorization_name=authorization_name,
            challenge_type=challenge_type,
            token=token,
            value=value,
        )
        challenge_name = self.repository.create_challenge(request)
        if not challenge_name:
            self.logger.error("Failed to create %s challenge", challenge_type)
            return None

        challenge_dict = {
            "type": challenge_type,
            "url": f"{self.server_name}{self.challenge_path}{challenge_name}",
            "token": token,
            "status": "pending",
        }

        # Add type-specific properties
        if challenge_type == "email-reply-00" and self.email_address:
            challenge_dict["from"] = self.email_address
            result = self.repository.get_challengeinfo_by_challengename(
                challenge_name,
                vlist=("name", "keyauthorization", "authorization__value"),
            )
            if (
                result
                and "keyauthorization" in result
                and "authorization__value" in result
            ):
                # send challange email
                # pylint: disable=import-outside-toplevel
                from acme2certifier.acme_srv.email_handler import EmailHandler

                with EmailHandler(logger=self.logger) as email_handler:
                    message_id = email_handler.send_email_challenge(
                        to_address=result["authorization__value"],
                        token1=result["keyauthorization"],
                    )
                    if message_id:
                        self.repository.update_challenge(
                            ChallengeUpdateRequest(
                                name=challenge_name,
                                challenge_message_id=message_id,
                            )
                        )
                    else:
                        self.logger.warning(
                            "Failed to send email-reply challenge or obtain Message-ID for %s",
                            challenge_name,
                        )

        elif challenge_type == "tkauth-01":
            challenge_dict["tkauth-type"] = "atc"
        elif challenge_type == "dns-persist-01":
            account_name = self.repository.get_authorization_account_name(
                authorization_name
            )
            if account_name:
                challenge_dict["accounturi"] = (
                    f"{self.server_name}{self.account_path}{account_name}"
                )
            challenge_dict["issuer-domain-names"] = self.issuer_domain_names
            challenge_dict.pop("token", None)
        elif challenge_type == "sectigo-email-01":
            challenge_dict["status"] = "valid"
            challenge_dict.pop("token", None)

        self.logger.debug(
            "ChallengeFactory.create_single_challenge() ended: created challenge %s/%s",
            challenge_type,
            challenge_name,
        )
        return challenge_dict


class ChallengeService:
    """High-level service for challenge operations."""

    def __init__(
        self,
        repository: ChallengeRepository,
        state_manager: ChallengeStateManager,
        factory: ChallengeFactory,
        logger: logging.Logger,
    ):
        self.repository = repository
        self.state_manager = state_manager
        self.factory = factory
        self.logger = logger

    def get_challenge_set_for_authorization(
        self,
        authorization_name: str,
        token: str,
        id_type: str,
        id_value: str,
        config: Dict[str, Any],
        is_wildcard: bool = False,
        url: str = "",
        read_only: bool = False,
    ) -> List[Dict[str, Any]]:
        """Get challenge set for an authorization."""
        self.logger.debug(
            "ChallengeService.get_challenge_set_for_authorization(%s)",
            authorization_name,
        )

        # Check for existing challenges
        existing_challenges = self.repository.find_challenges_by_authorization(
            authorization_name
        )

        if existing_challenges:
            self.logger.debug(
                "ChallengeService.get_challenge_set_for_authorization(): Found existing challenges"
            )
            return self._format_existing_challenges(
                challenges=existing_challenges, url=url, config=config
            )

        if read_only:
            self.logger.debug(
                "ChallengeService.get_challenge_set_for_authorization(%s): "
                "read-only, no challenge set created",
                authorization_name,
            )
            return []

        # Create new challenge set
        self.logger.debug(
            "ChallengeService.get_challenge_set_for_authorization(%s): Creating new challenge set",
            authorization_name,
        )

        return self._create_new_challenge_set(
            authorization_name,
            token,
            id_type,
            id_value,
            config,
            is_wildcard,
        )

    def _format_existing_challenges(
        self,
        challenges: List[ChallengeInfo],
        url: str = "",
        config: Dict[str, Any] = None,
    ) -> List[Dict[str, Any]]:
        """Format existing challenges for response."""
        self.logger.debug(
            "ChallengeService._format_existing_challenges(%s)", len(challenges)
        )
        challenge_list = []
        for challenge in challenges:
            challenge_dict = {
                "type": challenge.type,
                "url": f"{url}{challenge.name}",
                "token": challenge.token,
                "status": challenge.status,
            }

            if challenge.validation_error:
                # add error message if present
                try:
                    challenge_dict["error"] = json.loads(challenge.validation_error)
                except Exception:
                    challenge_dict["error"] = {
                        "status": 400,
                        "type": "urn:ietf:params:acme:error:unknown",
                        "detail": challenge.validation_error,
                    }

            if challenge.type == "email-reply-00" and config.email_address:
                challenge_dict["from"] = config.email_address

            if challenge.type == "dns-persist-01":
                account_name = self.repository.get_authorization_account_name(
                    challenge.authorization_name
                )
                if account_name:
                    challenge_dict["accounturi"] = (
                        f"{self.factory.server_name}{self.factory.account_path}{account_name}"
                    )
                challenge_dict["issuer-domain-names"] = self.factory.issuer_domain_names
                challenge_dict.pop("token", None)

            challenge_list.append(challenge_dict)

        self.logger.debug(
            "ChallengeService._format_existing_challenges() ended with %s challenges",
            len(challenge_list),
        )
        return challenge_list

    def _create_new_challenge_set(
        self,
        authorization_name: str,
        token: str,
        id_type: str,
        id_value: str,
        config: Dict[str, Any],
        is_wildcard: bool = False,
    ) -> List[Dict[str, Any]]:
        """Create a new challenge set based on configuration."""
        self.logger.debug(
            "ChallengeService._create_new_challenge_set(%s)", authorization_name
        )

        challenge_list = []

        # the identifier type decides on email-reply-00, not an "@" in the value:
        # type email, or type dns while email_identifier_rewrite is enabled
        id_type_lc = id_type.lower() if id_type else ""
        if (
            config.email_identifier_support
            and config.email_address
            and (
                id_type_lc == "email"
                or (
                    id_type_lc == "dns"
                    and getattr(config, "email_identifier_rewrite", False)
                )
            )
            and "@" in id_value
        ):
            # in case of an email identifier we return only one challenge
            self.logger.debug(
                "ChallengeService._create_new_challenge_set(): Creating email-reply-00 challenge for email identifier"
            )
            challenge = self.factory.create_email_reply_challenge(
                authorization_name, token, id_value, config.email_address
            )
            return [challenge] if challenge else []

        if config.tnauthlist_support and id_type.lower() == "tnauthlist":
            # in case of an tnauthlist identifier we return only one challenge
            self.logger.debug(
                "ChallengeService._create_new_challenge_set(): Creating tkauth-01 challenge for tnauthlist identifier"
            )
            challenge = self.factory.create_tkauth_challenge(authorization_name, token)
            return [challenge] if challenge else []

        if config.sectigo_sim:

            challenge = self.factory.create_single_challenge(
                authorization_name, "sectigo-email-01", token
            )
            challenge_list.append(challenge) if challenge else None

        challenge_list.extend(
            self.factory.create_standard_challenge_set(
                authorization_name,
                token,
                id_type,
                id_value,
                is_wildcard,
            )
        )

        self.logger.debug(
            "ChallengeService._create_new_challenge_set() ended with %s challenges",
            len(challenge_list),
        )
        return challenge_list
