# -*- coding: utf-8 -*-
# pylint: disable=r0902, r0912, r0913, r0915, r1705
"""Challenge class - refactored version"""

import json
import time
from configparser import ConfigParser
from typing import List, Tuple, Dict, Optional, Any
from dataclasses import dataclass
from acme2certifier.acme_srv.threadwithreturnvalue import ThreadWithReturnValue
from acme2certifier.acme_srv.helper import (
    generate_random_string,
    jwk_thumbprint_get,
    parse_url,
    uts_now,
    uts_to_date_utc,
    load_config,
    error_dic_get,
    config_eab_profile_load,
    config_async_mode_load,
    config_dns_server_list_load,
    config_dnspersist_load,
    dns_persist_issuer_domain_names_resolve,
    domain_identity_names_normalize,
    eab_profile_as_bool,
)
from acme2certifier.acme_srv.helpers.global_variables import DB_ERROR_MSG
from acme2certifier.acme_srv.helpers.security_gate import (
    challenge_validation_disable_decide,
)
from acme2certifier.acme_srv.helpers.resource_ownership import (
    ResourceOwnershipLookupError,
    ownership_lookup_failed,
    ownership_unauthorized,
    resolve_resource_ownership,
)
from acme2certifier.acme_srv.helpers.otel import (
    ATTR_CHALLENGE_TYPE,
    ATTR_OUTCOME,
    counter_add,
    set_span_outcome,
    span,
)
from acme2certifier.acme_srv.db_handler import DBstore
from acme2certifier.acme_srv.message import Message, finish_response

# Import our modules
from acme2certifier.acme_srv.challenge_validators import (
    ChallengeContext,
    ValidationResult,
)
from acme2certifier.acme_srv.challenge_validators.http_validator import (
    http01_url_for_log,
)
from acme2certifier.acme_srv.challenge_registry_setup import (
    create_challenge_validator_registry,
)

from acme2certifier.acme_srv.challenge_business_logic import (
    ChallengeRepository,
    ChallengeStateManager,
    ChallengeFactory,
    ChallengeService,
    ChallengeInfo,
    ChallengeCreationRequest,
    ChallengeUpdateRequest,
    dns_persist_challenge_fields_apply,
)
from acme2certifier.acme_srv.challenge_error_handling import (
    ErrorHandler,
    ValidationError,
    DatabaseError,
    UnsupportedChallengeTypeError,
)

ACCOUNT_URI_PREFIX = "/acme/acct/"

CHALLENGE_TYPE_SUPPORT_KEYS = (
    "http_01_support",
    "dns_01_support",
    "tls_alpn_01_support",
)


@dataclass
class ChallengeConfiguration:
    """Configuration for challenge processing."""

    validation_disabled: bool = False
    validation_timeout: int = 10
    dns_server_list: Optional[List[str]] = None
    dns_validation_pause_timer: float = 0.5
    proxy_server_list: Optional[Dict[str, str]] = None
    sectigo_sim: bool = False
    tnauthlist_support: bool = False
    email_identifier_support: bool = False
    email_address: Optional[str] = None
    http_01_support: bool = True
    dns_01_support: bool = True
    tls_alpn_01_support: bool = True
    dns_persist_01_support: bool = False
    dns_persist_allow_policy_wildcard: bool = False
    dns_persist_draft01_fallback: bool = True
    dns_persist_ancestor_public_suffix_check: bool = False
    dns_persist_public_suffixes: Optional[List[str]] = None
    dns_persist_jit_validation: bool = False
    caaidentities: Optional[List[str]] = None
    issuer_domain_names: Optional[List[str]] = None
    url_prefix: str = ""
    forward_address_check: bool = False
    reverse_address_check: bool = False
    fcrdns_check_disable: bool = False
    http01_block_private_ips: bool = False
    http01_max_redirects: int = 5
    http01_redirect_allow_ip: bool = False
    source_address: Optional[str] = None
    eab_profiling: bool = False
    eab_handler: Optional[Any] = None
    async_mode: bool = False


class DatabaseChallengeRepository(ChallengeRepository):
    """Database implementation of challenge repository."""

    def __init__(self, dbstore: DBstore, logger, expiry: float = 3600):
        self.dbstore = dbstore
        self.logger = logger
        self.expiry = expiry

    def find_challenges_by_authorization(
        self, authorization_name: str
    ) -> List[ChallengeInfo]:
        """Find all challenges for a given authorization."""
        self.logger.debug(
            "DatabaseChallengeRepository.find_challenges_by_authorization(%s)",
            authorization_name,
        )
        try:
            challenge_list = self.dbstore.challenges_search(
                "authorization__name",
                authorization_name,
                ("name", "type", "status__name", "token", "validation_error"),
            )

            result = []
            for challenge in challenge_list:
                challenge_info = ChallengeInfo(
                    name=challenge["name"],
                    type=challenge["type"],
                    token=challenge["token"],
                    status=challenge.get("status__name", "pending"),
                    authorization_name=authorization_name,
                    authorization_type="",  # Would need additional query
                    authorization_value="",  # Would need additional query
                    url="",  # Will be constructed later
                    validation_error=challenge.get("validation_error", None),
                )
                result.append(challenge_info)

            self.logger.debug(
                "DatabaseChallengeRepository.find_challenges_by_authorization() ended: found %d challenges",
                len(result),
            )
            return result
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to search for challenges: %s", err
            )
            raise DatabaseError(f"Failed to search challenges: {err}") from err

    def get_challengeinfo_by_challengename(
        self, name: str, vlist: Optional[List[str]] = ("name", "type", "status__name")
    ) -> Optional[str]:
        """Get challenge information challenge name."""
        self.logger.debug(
            "DatabaseChallengeRepository.get_challengeinfo_by_challengename(%s)", name
        )
        try:
            challenge_dic = self.dbstore.challenge_lookup(
                "name",
                name,
                vlist=vlist,
            )

            self.logger.debug(
                "DatabaseChallengeRepository.get_challengeinfo_by_challengename() ended: found challenge %s",
                challenge_dic,
            )
            if not challenge_dic:
                return None
            return challenge_dic

        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to lookup challenge keyauthorization: %s", err
            )
            raise DatabaseError(
                f"Failed to lookup challenge keyauthorization: {err}"
            ) from err

    def get_challenge_by_name(
        self, name: str, vlist: Optional[List[str]] = None
    ) -> Optional[ChallengeInfo]:
        """Get challenge information by name."""
        self.logger.debug("DatabaseChallengeRepository.get_challenge_by_name(%s)", name)
        try:
            challenge_dic = self.dbstore.challenge_lookup(
                "name",
                name,
                vlist=(
                    "type",
                    "token",
                    "status__name",
                    "authorization__name",
                    "authorization__type",
                    "authorization__value",
                    "validated",
                    "validation_error",
                    "persist_domain_r",
                ),
            )

            self.logger.debug(
                "DatabaseChallengeRepository.get_challenge_by_name() ended: found challenge %s",
                challenge_dic,
            )

            if not challenge_dic:
                return None
            return ChallengeInfo(
                name=name,
                type=challenge_dic.get("type", ""),
                token=challenge_dic.get("token", ""),
                status=challenge_dic.get("status", "pending"),
                authorization_name=challenge_dic.get("authorization", ""),
                authorization_type=challenge_dic.get("authorization__type", ""),
                authorization_value=challenge_dic.get("authorization__value", ""),
                url="",  # Will be constructed later
                validated=(
                    uts_to_date_utc(challenge_dic.get("validated"))
                    if challenge_dic.get("status") == "valid"
                    else None
                ),
                validation_error=(
                    challenge_dic.get("validation_error", None)
                    if "validation_error" in challenge_dic
                    else None
                ),
                persist_domain_r=challenge_dic.get("persist_domain_r"),
            )
        except Exception as err:
            self.logger.critical(f"{DB_ERROR_MSG}: failed to lookup challenge: %s", err)
            raise DatabaseError(f"Failed to lookup challenge: {err}") from err

    def create_challenge(self, request: ChallengeCreationRequest) -> Optional[str]:
        """Create a new challenge and return its name."""
        self.logger.debug("DatabaseChallengeRepository.create_challenge(%s)", request)
        chall_attrs = {ATTR_CHALLENGE_TYPE: request.challenge_type or ""}
        with span("acme.challenge.create", attributes=chall_attrs) as chall_span:
            try:
                challenge_name = generate_random_string(self.logger, 12)
                data_dic = {
                    "name": challenge_name,
                    "expires": uts_now() + self.expiry,
                    # "expires": request.expires if request.expires else uts_now() + self.expiry,
                    "type": request.challenge_type,
                    "token": request.token,
                    "authorization": request.authorization_name,
                    "status": 2,  # pending
                }

                # Handle special challenge types
                if request.challenge_type == "email-reply-00":
                    token1 = generate_random_string(self.logger, 32)
                    data_dic["keyauthorization"] = token1
                    # Email sending would be handled elsewhere
                elif request.challenge_type == "sectigo-email-01":
                    data_dic["status"] = 5  # valid

                chid = self.dbstore.challenge_add(
                    request.value, request.challenge_type, data_dic
                )
                self.logger.debug(
                    "DatabaseChallengeRepository.create_challenge() ended: created challenge %s/%s",
                    challenge_name,
                    chid,
                )
                outcome = "success" if chid else "failure"
                set_span_outcome(chall_span, outcome)
                return challenge_name if chid else None

            except Exception as err:
                set_span_outcome(chall_span, "error", err)
                self.logger.critical(
                    f"{DB_ERROR_MSG}: failed to add new challenge: %s", err
                )
                raise DatabaseError(f"Failed to create challenge: {err}") from err

    def update_challenge(self, request: ChallengeUpdateRequest) -> bool:
        """Update an existing challenge."""
        self.logger.debug(
            "DatabaseChallengeRepository.update_challenge(%s)", request.name
        )
        try:
            data_dic = {"name": request.name}

            if request.status:
                data_dic["status"] = request.status
            if request.source:
                data_dic["source"] = request.source
            if request.validated:
                data_dic["validated"] = request.validated
            if request.keyauthorization:
                data_dic["keyauthorization"] = request.keyauthorization
            if request.validation_error:
                data_dic["validation_error"] = request.validation_error
            if request.challenge_message_id:
                data_dic["challenge_message_id"] = request.challenge_message_id
            self.dbstore.challenge_update(data_dic)
            self.logger.debug(
                "DatabaseChallengeRepository.update_challenge() ended: updated challenge %s",
                request.name,
            )
            return True
        except Exception as err:
            self.logger.critical(f"{DB_ERROR_MSG}: failed to update challenge: %s", err)
            raise DatabaseError(f"Failed to update challenge: {err}") from err

    def update_challenge_if_status(
        self, name: str, new_status: str, expected_status: str
    ) -> bool:
        """Conditionally update challenge status; True if a row changed."""
        self.logger.debug(
            "DatabaseChallengeRepository.update_challenge_if_status(%s, %s -> %s)",
            name,
            expected_status,
            new_status,
        )
        try:
            updated = self.dbstore.challenge_update_if_status(
                name, new_status, expected_status
            )
            result = updated > 0
            self.logger.debug(
                "DatabaseChallengeRepository.update_challenge_if_status() ended: %s",
                result,
            )
            return result
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed conditional challenge status update: %s", err
            )
            raise DatabaseError(
                f"Failed conditional challenge status update: {err}"
            ) from err

    def _authorization_name_for_challenge(self, challenge_name: str) -> Optional[str]:
        """Resolve authorization name for a challenge."""
        authz_info = self.dbstore.challenge_lookup(
            "name", challenge_name, ["authorization__name"]
        )
        if authz_info and "authorization" in authz_info:
            return authz_info["authorization"]
        return None

    def update_authorization_status(self, challenge_name: str, status: str) -> bool:
        """Update authorization status based on challenge."""
        self.logger.debug(
            "DatabaseChallengeRepository.update_authorization_status(%s, %s)",
            challenge_name,
            status,
        )
        try:
            result = False
            authz_name = self._authorization_name_for_challenge(challenge_name)

            if authz_name:
                data_dic = {"name": authz_name, "status": status}
                self.dbstore.authorization_update(data_dic)
                result = True

            self.logger.debug(
                "DatabaseChallengeRepository.update_authorization_status() ended: updated authorization for challenge %s/%s",
                challenge_name,
                result,
            )
            return result

        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to update authorization: %s", err
            )
            raise DatabaseError(f"Failed to update authorization: {err}") from err

    def update_authorization_status_if(
        self, challenge_name: str, status: str, expected_status: str
    ) -> bool:
        """Conditionally update authorization status; True if a row changed."""
        self.logger.debug(
            "DatabaseChallengeRepository.update_authorization_status_if(%s, %s -> %s)",
            challenge_name,
            expected_status,
            status,
        )
        try:
            result = False
            authz_name = self._authorization_name_for_challenge(challenge_name)
            if authz_name:
                updated = self.dbstore.authorization_update_if_status(
                    authz_name, status, expected_status
                )
                result = updated > 0
            self.logger.debug(
                "DatabaseChallengeRepository.update_authorization_status_if() ended: %s",
                result,
            )
            return result
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed conditional authorization status update: %s",
                err,
            )
            raise DatabaseError(
                f"Failed conditional authorization status update: {err}"
            ) from err

    def get_account_jwk(self, challenge_name: str) -> Optional[Dict[str, Any]]:
        """Get JWK for the account associated with the challenge."""
        self.logger.debug(
            "DatabaseChallengeRepository.get_account_jwk(%s)", challenge_name
        )
        try:
            challenge_dic = self.dbstore.challenge_lookup(
                "name", challenge_name, ["authorization__order__account__name"]
            )
            result = None
            if challenge_dic and "authorization__order__account__name" in challenge_dic:
                result = self.dbstore.jwk_load(
                    challenge_dic["authorization__order__account__name"]
                )
            self.logger.debug(
                "DatabaseChallengeRepository.get_account_jwk() ended: retrieved JWK for challenge %s/%s",
                challenge_name,
                result,
            )
            return result
        except Exception as err:
            self.logger.critical(f"{DB_ERROR_MSG}: failed to get account JWK: %s", err)
            raise DatabaseError(f"Failed to get account JWK: {err}") from err

    def get_challenge_owner_account_name(self, challenge_name: str) -> Optional[str]:
        """Get account name for the order that owns a challenge."""
        self.logger.debug(
            "DatabaseChallengeRepository.get_challenge_owner_account_name(%s)",
            challenge_name,
        )
        try:
            challenge_dic = self.dbstore.challenge_lookup(
                "name",
                challenge_name,
                ["authorization__order__account__name"],
            )
            if challenge_dic and "authorization__order__account__name" in challenge_dic:
                return challenge_dic["authorization__order__account__name"]
            return None
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to get challenge owner account: %s", err
            )
            raise DatabaseError(
                f"Failed to get challenge owner account: {err}"
            ) from err

    def get_authorization_account_name(self, authorization_name: str) -> Optional[str]:
        """Get account name for an authorization."""
        self.logger.debug(
            "DatabaseChallengeRepository.get_authorization_account_name(%s)",
            authorization_name,
        )
        try:
            authorization_list = self.dbstore.authorization_lookup(
                "name", authorization_name, ["order__account__name"]
            )
            if (
                authorization_list
                and isinstance(authorization_list, list)
                and "order__account__name" in authorization_list[0]
            ):
                return authorization_list[0]["order__account__name"]
            return None
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to get authorization account name: %s", err
            )
            raise DatabaseError(
                f"Failed to get authorization account name: {err}"
            ) from err

    def get_authorization_status(self, authorization_name: str) -> Optional[str]:
        """Get current authorization status name."""
        self.logger.debug(
            "DatabaseChallengeRepository.get_authorization_status(%s)",
            authorization_name,
        )
        try:
            authorization_list = self.dbstore.authorization_lookup(
                "name", authorization_name, ["status__name"]
            )
            if authorization_list and isinstance(authorization_list, list):
                entry = authorization_list[0]
                return entry.get("status") or entry.get("status__name")
            return None
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to get authorization status: %s", err
            )
            raise DatabaseError(f"Failed to get authorization status: {err}") from err

    def bind_persist_domain_r_if_unbound(
        self, challenge_name: str, persist_domain_r: str
    ) -> bool:
        """Bind dns-persist domain R on first accept; True if this call stored it."""
        self.logger.debug(
            "DatabaseChallengeRepository.bind_persist_domain_r_if_unbound(%s, %s)",
            challenge_name,
            persist_domain_r,
        )
        try:
            updated = self.dbstore.challenge_bind_persist_domain_r_if_unbound(
                challenge_name, persist_domain_r
            )
            return updated > 0
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to bind persist_domain_r: %s", err
            )
            raise DatabaseError(f"Failed to bind persist_domain_r: {err}") from err

    def clamp_authorization_expires(
        self, challenge_name: str, persist_until: int
    ) -> bool:
        """Clamp authz expires to ≤ persist_until when the matched TXT requires it."""
        self.logger.debug(
            "DatabaseChallengeRepository.clamp_authorization_expires(%s, %s)",
            challenge_name,
            persist_until,
        )
        try:
            authz_name = self._authorization_name_for_challenge(challenge_name)
            if not authz_name:
                return False
            authz = self.dbstore.authorization_lookup(
                "name", authz_name, ["name", "token", "expires"]
            )
            if not authz:
                return False
            entry = authz[0] if isinstance(authz, list) else authz
            current = entry.get("expires")
            try:
                current_uts = int(current) if current is not None else None
            except (TypeError, ValueError):
                current_uts = None
            if current_uts is not None and current_uts <= persist_until:
                return True
            self.dbstore.authorization_update(
                {
                    "name": authz_name,
                    "token": entry.get("token"),
                    "expires": persist_until,
                }
            )
            self.logger.info(
                "Clamped authorization expires for challenge=%s authz=%s "
                "from=%s to persistUntil=%s",
                challenge_name,
                authz_name,
                current_uts,
                persist_until,
            )
            return True
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to clamp authorization expires: %s", err
            )
            raise DatabaseError(f"Failed to clamp authorization expires: {err}") from err


class Challenge:
    """Challenge Class"""

    def __init__(
        self,
        debug: bool = False,
        srv_name: str = None,
        logger=None,
        source: str = None,
        expiry: int = 3600,
        config_dic=None,
    ):
        """Initialize the challenge handler."""
        self.logger = logger
        self.config_dic = config_dic
        self.config = ChallengeConfiguration()
        self.expiry = expiry
        self.server_name = srv_name
        self.path_dic = {
            "chall_path": "/acme/chall/",
            "authz_path": "/acme/authz/",
            "acct_path": ACCOUNT_URI_PREFIX,
        }
        self.source_address = source

        # Initialize core components
        self.dbstore = DBstore(debug, self.logger)
        self.message = Message(
            debug, self.server_name, self.logger, config_dic=config_dic
        )

        # Initialize error message dictionary for error responses
        self.err_msg_dic = error_dic_get(self.logger)
        # Initialize error handler
        self.error_handler = ErrorHandler(self.logger)

        # class containing all database operations
        self.repository = DatabaseChallengeRepository(self.dbstore, self.logger)
        # class managing challenge state transitions
        self.state_manager = ChallengeStateManager(self.repository, self.logger)

        # These will be initialized after configuration is loaded
        self.factory = None
        self.service = None

        # Initialize validation components
        self.validator_registry = None

        self.proxy_server_list = None

    def __enter__(self):
        """Context manager entry."""
        self._load_configuration()
        return self

    def __exit__(self, *args):
        """Context manager exit."""
        # pylint: disable=unnecessary-pass
        pass

    def _create_error_response(
        self,
        code: int,
        message: str,
        detail: str,
        account_name: Optional[str] = None,
    ) -> Dict[str, str]:
        """Create standardized error response."""
        self.logger.debug("Challenge._create_error_response() called")
        return finish_response(
            self.message, {}, code, message, detail, account_name=account_name
        )

    def _check_challenge_ownership(
        self, challenge_name: str, account_name: Optional[str]
    ) -> Tuple[int, str, str]:
        """Verify the requester owns the challenge."""

        def lookup() -> Optional[str]:
            try:
                return self.repository.get_challenge_owner_account_name(challenge_name)
            except DatabaseError as err:
                raise ResourceOwnershipLookupError(str(err)) from err

        return resolve_resource_ownership(
            self.logger, account_name, "challenge", challenge_name, lookup
        )

    def _create_success_response(self, response_dic: Dict[str, Any]) -> Dict[str, str]:
        """Create standardized success response."""
        self.logger.debug("Challenge._create_success_response() called")
        return finish_response(self.message, response_dic, 200, None, None)

    def _execute_challenge_validation(
        self,
        challenge_name: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> ValidationResult:
        """Execute challenge validation using registry."""
        self.logger.debug("Challenge._execute_challenge_validation(%s)", challenge_name)

        # Get challenge details for validation
        challenge_details = self._get_challenge_validation_details(challenge_name)
        if not challenge_details:
            raise ValidationError("Could not retrieve challenge details for validation")

        challenge_type = challenge_details["type"]
        span_attrs = {ATTR_CHALLENGE_TYPE: challenge_type}

        with span("acme.challenge.validate", attributes=span_attrs) as active:
            try:
                if not self.validator_registry.is_supported(challenge_type):
                    raise UnsupportedChallengeTypeError(
                        challenge_type,
                        self.validator_registry.get_supported_types(),
                    )

                context = ChallengeContext(
                    challenge_name=challenge_name,
                    token=challenge_details["token"],
                    jwk_thumbprint=challenge_details["jwk_thumbprint"],
                    keyauthorization=challenge_details["keyauthorization"],
                    authorization_type=challenge_details["authorization_type"],
                    authorization_value=challenge_details["authorization_value"],
                    dns_servers=self.config.dns_server_list,
                    proxy_servers=self.config.proxy_server_list,
                    timeout=self.config.validation_timeout,
                    options={
                        "accounturi": challenge_details.get("accounturi"),
                        "issuer_domain_names": self.config.issuer_domain_names or [],
                        "draft01_fallback": self.config.dns_persist_draft01_fallback,
                        "allow_policy_wildcard": (
                            self.config.dns_persist_allow_policy_wildcard
                        ),
                        "wildcard_request": bool(
                            challenge_details.get("wildcard_request")
                        ),
                        "challenge_response": payload or {},
                        "http01_block_private_ips": (
                            self.config.http01_block_private_ips
                        ),
                        "http01_max_redirects": self.config.http01_max_redirects,
                        "http01_redirect_allow_ip": (
                            self.config.http01_redirect_allow_ip
                        ),
                        "challenge_message_id": challenge_details.get(
                            "challenge_message_id"
                        ),
                    },
                )

                result = self._perform_validation_with_retry(challenge_type, context)
                outcome = "success" if result.success else "failure"
                set_span_outcome(active, outcome)
                counter_add(
                    "acme.challenge.validation",
                    attributes={
                        ATTR_CHALLENGE_TYPE: challenge_type,
                        ATTR_OUTCOME: outcome,
                    },
                )
                return result
            except Exception as err:
                set_span_outcome(active, "error", err)
                counter_add(
                    "acme.challenge.validation",
                    attributes={
                        ATTR_CHALLENGE_TYPE: challenge_type,
                        ATTR_OUTCOME: "error",
                    },
                )
                raise

    def _extract_challenge_name_from_url(self, url: str) -> str:
        """Extract challenge name from URL."""
        self.logger.debug("Challenge._extract_challenge_name_from_url(%s)", url)
        url_dic = parse_url(self.logger, url)
        challenge_name = url_dic["path"].replace(self.path_dic["chall_path"], "")
        if "/" in challenge_name:
            challenge_name, _suffix = challenge_name.split("/", 1)
        return challenge_name

    def _get_challenge_validation_details(
        self, challenge_name: str
    ) -> Optional[Dict[str, str]]:
        """Get all details needed for challenge validation."""
        self.logger.debug(
            "Challenge._get_challenge_validation_details(%s)", challenge_name
        )
        try:
            challenge_dic = self.dbstore.challenge_lookup(
                "name",
                challenge_name,
                [
                    "type",
                    "status__name",
                    "token",
                    "keyauthorization",
                    "authorization__name",
                    "authorization__type",
                    "authorization__value",
                    "authorization__wildcard",
                    "authorization__token",
                    "authorization__order__account__name",
                    "challenge_message_id",
                ],
            )

            if not challenge_dic:
                return None

            # Get JWK for thumbprint calculation
            pub_key = self.repository.get_account_jwk(challenge_name)
            if not pub_key:
                return None

            required_fields = (
                "type",
                "token",
                "authorization__type",
                "authorization__value",
                "keyauthorization",
            )
            missing_fields = [
                field for field in required_fields if field not in challenge_dic
            ]
            if missing_fields:
                self.logger.error(
                    "Challenge data incomplete for validation (%s), missing fields: %s",
                    challenge_name,
                    ", ".join(missing_fields),
                )
                return None

            jwk_thumbprint = jwk_thumbprint_get(self.logger, pub_key)
            acct_path = self.path_dic.get("acct_path", ACCOUNT_URI_PREFIX)
            account_name = challenge_dic.get("authorization__order__account__name")
            accounturi = (
                f"{self.server_name}{acct_path}{account_name}" if account_name else None
            )
            self.logger.debug("Challenge._get_challenge_validation_details() ended")
            return {
                "type": challenge_dic["type"],
                "token": challenge_dic["token"],
                "authorization_type": challenge_dic["authorization__type"],
                "authorization_value": challenge_dic["authorization__value"],
                "wildcard_request": bool(
                    challenge_dic.get("authorization__wildcard")
                ),
                "jwk_thumbprint": jwk_thumbprint,
                "keyauthorization": challenge_dic["keyauthorization"],
                "accounturi": accounturi,
                "challenge_message_id": challenge_dic.get("challenge_message_id"),
            }

        except Exception as err:
            self.logger.error("Failed to get challenge validation details: %s", err)
            self.logger.debug(
                "Challenge._get_challenge_validation_details() ended with error"
            )
            return None

    def _handle_challenge_validation_request(
        self,
        _code: int,
        payload: Dict[str, str],
        protected: Dict[str, str],
        challenge_name: str,
        challenge_info: ChallengeInfo,
    ) -> Dict[str, str]:
        """Handle challenge validation request with improved flow."""
        self.logger.debug(
            "Challenge._handle_challenge_validation_request(%s)", challenge_name
        )
        # Check tnauthlist payload if needed
        if self.config.tnauthlist_support:
            tnauthlist_result = self._validate_tnauthlist_payload(
                payload, challenge_info
            )
            if tnauthlist_result["code"] != 200:
                return tnauthlist_result

        binding_error = self._enforce_dns_persist_domain_r_binding(
            challenge_name, challenge_info, payload or {}
        )
        if binding_error:
            return binding_error

        # RFC 8555 §7.1.6: only pending may start validation; invalid is final
        if challenge_info.status == "pending":
            authz_status = self.repository.get_authorization_status(
                challenge_info.authorization_name
            )
            if authz_status == "pending":
                self._start_async_validation(challenge_name, payload)
            else:
                self.logger.info(
                    "Skipping challenge validation: challenge=%s authz_status=%s",
                    challenge_name,
                    authz_status,
                )

        # Get updated challenge info
        updated_challenge_info = self.repository.get_challenge_by_name(challenge_name)

        response_dic = self._build_challenge_validation_response(
            updated_challenge_info, protected
        )

        self.logger.debug("Challenge._handle_challenge_validation_request() ended")
        return self._create_success_response(response_dic)

    def _enforce_dns_persist_domain_r_binding(
        self,
        challenge_name: str,
        challenge_info: ChallengeInfo,
        payload: Dict[str, Any],
    ) -> Optional[Dict[str, str]]:
        """Bind or compare dns-persist domain R; return ACME error response or None."""
        if challenge_info.type != "dns-persist-01":
            return None

        from acme2certifier.acme_srv.challenge_validators.dns_persist_validator import (
            _dns_persist_normalize_identifier,
            _dns_persist_public_suffix_blocked,
            _dns_persist_resolve_domain_r,
        )

        domain_r, resolve_error = _dns_persist_resolve_domain_r(
            challenge_info.authorization_value,
            payload,
        )
        if resolve_error or not domain_r:
            detail = resolve_error or "Invalid dns-persist-01 domain binding"
            self.logger.warning(
                "dns-persist-01 domain R rejected: challenge=%s detail=%s",
                challenge_name,
                detail,
            )
            return self._create_error_response(
                400,
                self.err_msg_dic["malformed"],
                detail,
            )

        if self.config.dns_persist_ancestor_public_suffix_check:
            identifier_a = _dns_persist_normalize_identifier(
                challenge_info.authorization_value
            )
            if _dns_persist_public_suffix_blocked(
                domain_r,
                identifier_a,
                set(self.config.dns_persist_public_suffixes or []),
            ):
                self.logger.warning(
                    "dns-persist-01 public-suffix policy rejected: challenge=%s "
                    "domain_r=%s identifier_a=%s",
                    challenge_name,
                    domain_r,
                    identifier_a,
                )
                return self._create_error_response(
                    403,
                    self.err_msg_dic["unauthorized"],
                    "ancestorDomain / validation domain crosses a public-suffix boundary",
                )

        stored = challenge_info.persist_domain_r
        if stored is None and challenge_info.status == "pending":
            bound = self.repository.bind_persist_domain_r_if_unbound(
                challenge_name, domain_r
            )
            if bound:
                challenge_info.persist_domain_r = domain_r
                return None
            refreshed = self.repository.get_challenge_by_name(challenge_name)
            stored = refreshed.persist_domain_r if refreshed else None

        if stored is None:
            # Legacy / already in-flight before binding existed: treat as R = A.
            stored, _legacy_err = _dns_persist_resolve_domain_r(
                challenge_info.authorization_value,
                {},
            )

        if stored != domain_r:
            self.logger.warning(
                "dns-persist-01 domain R mismatch: challenge=%s stored=%s requested=%s",
                challenge_name,
                stored,
                domain_r,
            )
            return self._create_error_response(
                400,
                self.err_msg_dic["malformed"],
                "ancestorDomain cannot be changed for this challenge attempt",
            )
        return None

    def _build_challenge_validation_response(
        self, challenge_info: ChallengeInfo, protected: Dict[str, str]
    ) -> Dict[str, Any]:
        """Build response payload for challenge validation requests."""
        response_dic = {
            "data": {
                "type": challenge_info.type,
                "status": challenge_info.status,
                "token": challenge_info.token,
                "url": protected["url"],
            },
            "header": {
                "Link": f'<{self.server_name}{self.path_dic["authz_path"]}{challenge_info.authorization_name}>;rel="up"'
            },
        }

        self._append_challenge_validation_error(response_dic, challenge_info)
        self._append_email_reply_from(response_dic, challenge_info)
        self._append_dns_persist_fields(response_dic, challenge_info)
        self._append_validated_timestamp(response_dic, challenge_info)
        return response_dic

    def _append_challenge_validation_error(
        self, response_dic: Dict[str, Any], challenge_info: ChallengeInfo
    ):
        """Append validation error details for failed challenges."""
        if not challenge_info.validation_error:
            return

        try:
            response_dic["data"]["error"] = json.loads(challenge_info.validation_error)
        except Exception:
            response_dic["data"]["error"] = {
                "status": 400,
                "type": "urn:ietf:params:acme:error:unknown",
                "detail": challenge_info.validation_error,
            }

    def _append_email_reply_from(
        self, response_dic: Dict[str, Any], challenge_info: ChallengeInfo
    ):
        """Append sender address for email-reply challenges."""
        if challenge_info.type == "email-reply-00" and self.config.email_address:
            response_dic["data"]["from"] = self.config.email_address

    def _append_dns_persist_fields(
        self, response_dic: Dict[str, Any], challenge_info: ChallengeInfo
    ):
        """Append dns-persist-01 specific response fields."""
        if challenge_info.type != "dns-persist-01":
            return

        try:
            account_name = self.repository.get_authorization_account_name(
                challenge_info.authorization_name
            )
        except DatabaseError:
            account_name = None

        accounturi = (
            f"{self.server_name}{self.path_dic['acct_path']}{account_name}"
            if account_name
            else None
        )
        dns_persist_challenge_fields_apply(
            response_dic["data"],
            issuer_domain_names=self.config.issuer_domain_names or [],
            accounturi=accounturi,
            draft01_fallback=self.config.dns_persist_draft01_fallback,
        )

    def _append_validated_timestamp(
        self, response_dic: Dict[str, Any], challenge_info: ChallengeInfo
    ):
        """Append validated timestamp for valid challenges."""
        if challenge_info.validated and challenge_info.status == "valid":
            response_dic["data"]["validated"] = challenge_info.validated

    def _handle_validation_disabled(self, challenge_name: str) -> bool:
        """Handle validation when it's disabled."""
        self.logger.debug("Challenge._handle_validation_disabled(%s)", challenge_name)
        if self.config.forward_address_check or self.config.reverse_address_check:
            # Perform source address checks even when validation is disabled
            (
                challenge_check,
                invalid,
                error_message,
            ) = self._perform_source_address_validation(challenge_name)
        else:
            self.logger.warning(
                "Source address checks are disabled. Setting challenge status to valid. "
                "This is not recommended as this is a severe security risk!"
            )
            challenge_check = True
            invalid = False
            error_message = None

        if invalid:
            self.state_manager.transition_to_invalid(
                challenge_name, self.source_address, validation_error=error_message
            )
        elif challenge_check:
            self.state_manager.transition_to_valid(
                challenge_name, self.source_address, uts_now()
            )
        self.logger.debug(
            "Challenge._handle_validation_disabled() ended with: %s", challenge_check
        )
        return challenge_check

    def _load_address_check_configuration(self, config_dic: ConfigParser):
        """Load address check configuration."""
        self.logger.debug("Challenge._load_address_check_configuration()")

        if config_dic.getboolean("Challenge", "source_address_check", fallback=False):
            self.logger.warning(
                "source_address_check is deprecated, please use forward_address_check instead"
            )
            self.config.forward_address_check = True
        else:
            self.config.forward_address_check = config_dic.getboolean(
                "Challenge", "forward_address_check", fallback=False
            )
        self.config.reverse_address_check = config_dic.getboolean(
            "Challenge", "reverse_address_check", fallback=False
        )
        self.config.fcrdns_check_disable = config_dic.getboolean(
            "Challenge", "fcrdns_check_disable", fallback=False
        )
        if self.config.fcrdns_check_disable:
            self.logger.warning(
                "fcrdns_check_disable is enabled: reverse_address_check will trust "
                "exact PTR matches without forward confirmation (A/AAAA). "
                "Use only when a2c cannot resolve PTR hostnames (split DNS)."
            )
        requested_disable = config_dic.getboolean(
            "Challenge", "challenge_validation_disable", fallback=False
        )
        self.config.validation_disabled = challenge_validation_disable_decide(
            self.logger,
            requested_disable,
            forward_address_check=self.config.forward_address_check,
            reverse_address_check=self.config.reverse_address_check,
            source="[Challenge]",
        )
        self.config.http01_block_private_ips = config_dic.getboolean(
            "Challenge", "http01_block_private_ips", fallback=False
        )
        if self.config.http01_block_private_ips:
            self.logger.info(
                "HTTP-01 private/non-global IP blocking is enabled "
                "(http01_block_private_ips=True)."
            )
        try:
            self.config.http01_max_redirects = max(
                0,
                int(
                    config_dic.get(
                        "Challenge",
                        "http01_max_redirects",
                        fallback=self.config.http01_max_redirects,
                    )
                ),
            )
        except Exception as err_:
            self.logger.warning(
                "Failed to parse http01_max_redirects from configuration: %s",
                err_,
            )
        self.config.http01_redirect_allow_ip = config_dic.getboolean(
            "Challenge", "http01_redirect_allow_ip", fallback=False
        )
        if self.config.http01_redirect_allow_ip:
            self.logger.info(
                "HTTP-01 redirects to IP literals are allowed "
                "(http01_redirect_allow_ip=True)."
            )
        self.logger.debug("Challenge._load_address_check_configuration() ended")

    def _load_dns_configuration(self, config_dic: ConfigParser):
        """Load DNS challenge configuration."""
        self.logger.debug("Challenge._load_dns_configuration()")

        self.config.dns_server_list, self.config.dns_validation_pause_timer = (
            config_dns_server_list_load(self.logger, config_dic)
        )

        self.logger.debug("Challenge._load_dns_configuration() ended")

    def _load_proxy_configuration(self, config_dic: ConfigParser):
        """load proxy config"""
        self.logger.debug("Challenge._load_proxy_configuration()")

        if "DEFAULT" in config_dic and "proxy_server_list" in config_dic["DEFAULT"]:
            try:
                self.proxy_server_list = json.loads(
                    config_dic["DEFAULT"]["proxy_server_list"]
                )
            except Exception as err_:
                self.logger.warning(
                    "Failed to load proxy_server_list from configuration: %s",
                    err_,
                )

        self.logger.debug("Challenge._load_proxy_configuration() ended")

    def _load_dns_persist_configuration(self, config_dic: ConfigParser):
        """Load dns-persist challenge configuration."""
        tmp_config = config_dnspersist_load(self.logger, config_dic)
        self.config.dns_persist_01_support = tmp_config.get(
            "dns_persist_01_support", False
        )
        self.config.dns_persist_allow_policy_wildcard = tmp_config.get(
            "dns_persist_allow_policy_wildcard", False
        )
        self.config.dns_persist_draft01_fallback = tmp_config.get(
            "dns_persist_draft01_fallback", True
        )
        self.config.dns_persist_ancestor_public_suffix_check = tmp_config.get(
            "dns_persist_ancestor_public_suffix_check", False
        )
        self.config.dns_persist_public_suffixes = tmp_config.get(
            "dns_persist_public_suffixes", []
        )
        self.config.dns_persist_jit_validation = config_dic.getboolean(
            "Challenge", "dns_persist_jit_validation", fallback=False
        )

        self.config.caaidentities = self._load_directory_caa_identities(config_dic)
        names, support = dns_persist_issuer_domain_names_resolve(
            self.logger,
            dns_persist_01_support=self.config.dns_persist_01_support,
            issuer_domain_names=tmp_config.get("issuer_domain_names", []),
            caaidentities=self.config.caaidentities or [],
        )
        self.config.issuer_domain_names = names
        self.config.dns_persist_01_support = support

    def _load_directory_caa_identities(self, config_dic: ConfigParser) -> List[str]:
        """Load and normalize caaIdentities from Directory section."""
        tmp_caaidentities = config_dic.get("Directory", "caaidentities", fallback=None)
        if not tmp_caaidentities:
            return []

        try:
            parsed = json.loads(tmp_caaidentities)
        except Exception:
            self.logger.warning(
                "Failed to parse caaidentities from configuration, expected JSON array. Got: %s",
                tmp_caaidentities,
            )
            parsed = [tmp_caaidentities]

        if isinstance(parsed, str):
            parsed = [parsed]
        if not isinstance(parsed, list):
            self.logger.warning(
                "Failed to parse caaidentities from configuration, expected JSON array. Got: %s",
                tmp_caaidentities,
            )
            return []

        normalized, err = domain_identity_names_normalize(
            parsed,
            max_entries=0,
            allow_empty=True,
            field_name="caaidentities",
        )
        if err:
            self.logger.warning(
                "Failed to normalize caaidentities from configuration: %s",
                err,
            )
            return []
        return normalized

    def _load_configuration(self):
        """Load configuration from file."""
        self.logger.debug("Challenge._load_configuration()")

        config_dic = (
            self.config_dic
            if self.config_dic is not None
            else load_config(self.logger, "Challenge")
        )
        if config_dic:

            try:
                self.config.validation_timeout = int(
                    config_dic.get(
                        "Challenge",
                        "challenge_validation_timeout",
                        fallback=self.config.validation_timeout,
                    )
                )
            except Exception as err_:
                self.logger.warning(
                    "Failed to parse challenge_validation_timeout from configuration: %s",
                    err_,
                )

            self._load_dns_configuration(config_dic)
            self._load_proxy_configuration(config_dic)
            self._load_address_check_configuration(config_dic)
            self.config.async_mode = config_async_mode_load(
                self.logger, config_dic, self.dbstore.type
            )

            self.config.sectigo_sim = config_dic.getboolean(
                "Challenge", "sectigo_sim", fallback=False
            )
            self._load_dns_persist_configuration(config_dic)
            self.config.http_01_support = config_dic.getboolean(
                "Challenge", "http_01_support", fallback=True
            )
            self.config.dns_01_support = config_dic.getboolean(
                "Challenge", "dns_01_support", fallback=True
            )
            self.config.tls_alpn_01_support = config_dic.getboolean(
                "Challenge", "tls_alpn_01_support", fallback=True
            )

            self.config.tnauthlist_support = config_dic.getboolean(
                "Order", "tnauthlist_support", fallback=False
            )
            self.config.email_identifier_support = config_dic.getboolean(
                "Order", "email_identifier_support", fallback=False
            )
            if self.config.email_identifier_support:
                if "DEFAULT" in config_dic and "email_address" in config_dic["DEFAULT"]:
                    self.config.email_address = config_dic["DEFAULT"].get(
                        "email_address"
                    )
                else:
                    self.logger.warning(
                        "Email identifier support is enabled but no email address is configured. Disabling email identifier support."
                    )
                    self.config.email_identifier_support = False

            if "Directory" in config_dic and "url_prefix" in config_dic["Directory"]:
                self.config.url_prefix = config_dic["Directory"]["url_prefix"]
                self.path_dic = {
                    k: self.config.url_prefix + v for k, v in self.path_dic.items()
                }

            # load profiling
            (
                self.config.eab_profiling,
                self.config.eab_handler,
            ) = config_eab_profile_load(self.logger, config_dic)
            # create validator registry
            self.validator_registry = create_challenge_validator_registry(
                self.logger, self.config
            )

            # Initialize factory and service after configuration is loaded
            self._initialize_business_logic_components()

        self.logger.debug("Challenge._load_configuration() ended")

    def _initialize_business_logic_components(self):
        """Initialize factory and service components that depend on configuration."""
        self.logger.debug("Challenge._initialize_business_logic_components()")
        acct_path = self.path_dic.get("acct_path", ACCOUNT_URI_PREFIX)

        # class creating and managing the different challenges
        self.factory = ChallengeFactory(
            self.repository,
            self.logger,
            self.server_name,
            self.path_dic["chall_path"],
            self.config.email_address,
            self.config.dns_persist_01_support,
            self.config.issuer_domain_names or [],
            acct_path,
            http_01_support=self.config.http_01_support,
            dns_01_support=self.config.dns_01_support,
            tls_alpn_01_support=self.config.tls_alpn_01_support,
            dns_persist_draft01_fallback=self.config.dns_persist_draft01_fallback,
        )
        self.service = ChallengeService(
            self.repository, self.state_manager, self.factory, self.logger
        )

        self.logger.debug("Challenge._initialize_business_logic_components() ended")

    def _refresh_challenge_type_components(self) -> None:
        """Rebuild validator registry and factory after challenge-type cfg changes."""
        self.logger.debug("Challenge._refresh_challenge_type_components()")
        self.validator_registry = create_challenge_validator_registry(
            self.logger, self.config
        )
        if self.factory is not None:
            self.factory.http_01_support = self.config.http_01_support
            self.factory.dns_01_support = self.config.dns_01_support
            self.factory.tls_alpn_01_support = self.config.tls_alpn_01_support

    def _ensure_components_initialized(self):
        """Ensure factory and service components are initialized."""
        if self.factory is None or self.service is None:
            raise RuntimeError(
                "Challenge components not initialized. Call _load_configuration() first or use as context manager."
            )

    def _get_eab_kid_from_challenge(self, challenge_name: str) -> Optional[str]:
        """Extract EAB kid from challenge information."""
        self.logger.debug("Challenge._get_eab_kid_from_challenge(%s)", challenge_name)

        try:
            challenge_dic = self.repository.get_challengeinfo_by_challengename(
                challenge_name,
                vlist=(
                    "name",
                    "status__name",
                    "authorization__order__account__name",
                    "authorization__order__account__eab_kid",
                ),
            )

            eab_kid = challenge_dic.get("authorization__order__account__eab_kid")
            if eab_kid:
                self.logger.debug(
                    "Challenge._get_eab_kid_from_challenge(): found eab kid: %s",
                    eab_kid,
                )
                return eab_kid

            return None

        except Exception as err:
            self.logger.error(
                "Failed to get EAB kid from challenge %s: %s", challenge_name, err
            )
            return None

    def _get_challenge_profile_settings(
        self, profile_dic: Dict[str, Any], eab_kid: str
    ) -> Dict[str, bool]:
        """Extract challenge-related settings from EAB profile."""
        self.logger.debug(
            "Challenge._get_challenge_profile_settings() for kid: %s", eab_kid
        )

        from acme2certifier.acme_srv.helpers.eab_profile import (  # pylint: disable=C0415
            eab_profile_kid_entry_get,
        )

        entry = eab_profile_kid_entry_get(profile_dic, eab_kid)
        if not entry:
            return {}

        challenge_profile = entry.get("challenge", {})
        if not isinstance(challenge_profile, dict):
            challenge_profile = {}

        settings = {
            "challenge_validation_disable": eab_profile_as_bool(
                challenge_profile.get("challenge_validation_disable"), False
            ),
            "forward_address_check": eab_profile_as_bool(
                challenge_profile.get("forward_address_check"), False
            ),
            "reverse_address_check": eab_profile_as_bool(
                challenge_profile.get("reverse_address_check"), False
            ),
            "fcrdns_check_disable": eab_profile_as_bool(
                challenge_profile.get("fcrdns_check_disable"), False
            ),
        }
        for key in CHALLENGE_TYPE_SUPPORT_KEYS:
            if key in challenge_profile:
                settings[key] = eab_profile_as_bool(challenge_profile[key])

        self.logger.debug(
            "Challenge._get_challenge_profile_settings(): extracted settings for kid %s: %s",
            eab_kid,
            settings,
        )

        self.logger.debug("Challenge._get_challenge_profile_settings() ended")
        return settings

    def _apply_eab_profile_settings(self, settings: Dict[str, bool], eab_kid: str):
        """Apply EAB profile settings to challenge configuration."""
        self.logger.debug(
            "Challenge._apply_eab_profile_settings() for kid: %s", eab_kid
        )

        if settings.get("forward_address_check"):
            self.logger.info(
                "Forward address check is enabled via EAB profiling (eab_kid: %s).",
                eab_kid,
            )
            self.config.forward_address_check = True

        if settings.get("reverse_address_check"):
            self.logger.info(
                "Reverse address check is enabled via EAB profiling (eab_kid: %s).",
                eab_kid,
            )
            self.config.reverse_address_check = True

        if settings.get("fcrdns_check_disable"):
            self.logger.warning(
                "fcrdns_check_disable is enabled via EAB profiling (eab_kid: %s): "
                "reverse_address_check will trust exact PTR matches without "
                "forward confirmation (A/AAAA).",
                eab_kid,
            )
            self.config.fcrdns_check_disable = True

        # Decide after address-check overlay so global forward/reverse combine
        # with a profile that only sets challenge_validation_disable.
        if settings.get("challenge_validation_disable"):
            self.config.validation_disabled = challenge_validation_disable_decide(
                self.logger,
                True,
                forward_address_check=self.config.forward_address_check,
                reverse_address_check=self.config.reverse_address_check,
                source=f"EAB profile (eab_kid: {eab_kid})",
            )

        challenge_types_changed = False
        for key in CHALLENGE_TYPE_SUPPORT_KEYS:
            if key not in settings:
                continue
            if getattr(self.config, key) != settings[key]:
                self.logger.info(
                    "%s is set to %s via EAB profiling (eab_kid: %s).",
                    key,
                    settings[key],
                    eab_kid,
                )
                setattr(self.config, key, settings[key])
                challenge_types_changed = True
        if challenge_types_changed:
            self._refresh_challenge_type_components()

    def _apply_eab_challenge_profile(self, eab_kid: Optional[str]) -> None:
        """Apply per-account challenge settings from EAB profiling."""
        self.logger.debug(
            "Challenge._apply_eab_challenge_profile() for kid: %s", eab_kid
        )
        if not eab_kid or not (self.config.eab_profiling and self.config.eab_handler):
            return

        try:
            with self.config.eab_handler(self.logger) as eab_handler:
                from acme2certifier.acme_srv.helpers.eab_profile import (  # pylint: disable=C0415
                    eab_profile_kid_entry_get,
                )

                profile_dic = eab_handler.key_file_load()
                if "challenge" not in eab_profile_kid_entry_get(profile_dic, eab_kid):
                    return
                settings = self._get_challenge_profile_settings(profile_dic, eab_kid)
                self._apply_eab_profile_settings(settings, eab_kid)
        except Exception as err:
            self.logger.error(
                "Failed to process EAB challenge profile (kid: %s): %s",
                eab_kid,
                err,
            )

    def _check_challenge_validation_eabprofile(self, challenge_name: str):
        """Check and apply challenge validation settings from EAB profiling."""
        self.logger.debug(
            "Challenge._check_challenge_validation_eabprofile(%s)", challenge_name
        )

        # Early return if EAB profiling is not enabled
        if not (self.config.eab_profiling and self.config.eab_handler):
            return

        # Get EAB kid from challenge
        eab_kid = self._get_eab_kid_from_challenge(challenge_name)
        if not eab_kid:
            return

        # Load and apply EAB profile settings
        try:
            with self.config.eab_handler(self.logger) as eab_handler:
                from acme2certifier.acme_srv.helpers.eab_profile import (  # pylint: disable=C0415
                    eab_profile_kid_entry_get,
                )

                profile_dic = eab_handler.key_file_load()

                # Check if profile contains challenge settings
                if "challenge" in eab_profile_kid_entry_get(profile_dic, eab_kid):
                    settings = self._get_challenge_profile_settings(
                        profile_dic, eab_kid
                    )
                    self._apply_eab_profile_settings(settings, eab_kid)

        except Exception as err:
            self.logger.error(
                "Failed to process EAB profile for challenge %s (kid: %s): %s",
                challenge_name,
                eab_kid,
                err,
            )

    def _perform_challenge_validation(
        self, challenge_name: str, payload: Optional[Dict[str, Any]] = None
    ) -> bool:
        """Perform complete challenge validation process."""
        self.logger.debug("Challenge._perform_challenge_validation(%s)", challenge_name)
        try:
            # CAS pending → processing; lose the race → abort (no second validation)
            if not self.state_manager.transition_to_processing(challenge_name):
                self.logger.info(
                    "Challenge validation aborted (not pending or already claimed): "
                    "challenge=%s",
                    challenge_name,
                )
                return False

            # check if challenge validation/source address checking got configured via eab profiling
            self._check_challenge_validation_eabprofile(challenge_name)
            # Check if validation is disabled
            if self.config.validation_disabled:
                return self._handle_validation_disabled(challenge_name)

            # Perform actual validation (payload carries dns-persist ancestorDomain etc.)
            validation_result = self._execute_challenge_validation(
                challenge_name, payload or {}
            )
            result = self._update_challenge_state_from_validation(
                challenge_name, validation_result
            )

        except Exception as err:
            error_detail = self.error_handler.handle_error(
                err, context={"challenge_name": challenge_name}
            )
            self.logger.error(
                "Challenge validation error for %s: %s", challenge_name, error_detail
            )

            # Mark challenge as invalid on error
            self.state_manager.transition_to_invalid(
                challenge_name, self.source_address
            )
            self.logger.debug(
                "Challenge._perform_challenge_validation() ended with error"
            )
            result = False

        # Update challenge state based on result
        self.logger.debug(
            "Challenge._perform_challenge_validation() ended with: %s", result
        )
        return result

    def _perform_source_address_validation(
        self, challenge_name: str
    ) -> Tuple[bool, bool, Optional[str]]:
        """Perform source address validation checks using the validator registry."""
        self.logger.debug(
            "Challenge._perform_source_address_validation(%s)", challenge_name
        )

        # If no address checking is configured, skip validation
        if not (self.config.forward_address_check or self.config.reverse_address_check):
            self.logger.debug("Source address validation disabled")
            return True, False, None

        challenge_info = self.repository.get_challenge_by_name(challenge_name)
        self.logger.debug(
            "Challenge._perform_source_address_validation() found: %s", challenge_info
        )

        if not challenge_info:
            self.logger.error("Challenge not found: %s", challenge_name)
            return False, True, "Challenge not found"

        # Create challenge context for source address validation
        try:
            context = ChallengeContext(
                challenge_name=challenge_name,
                token=challenge_info.token,
                jwk_thumbprint="",  # Not needed for source validation
                authorization_type="dns",  # Default, will be determined from challenge
                authorization_value=challenge_info.authorization_value,
                source_address=self.source_address,
                dns_servers=self.config.dns_server_list,
                timeout=self.config.validation_timeout,
                options={
                    "forward_address_check": self.config.forward_address_check,
                    "reverse_address_check": self.config.reverse_address_check,
                    "fcrdns_check_disable": self.config.fcrdns_check_disable,
                },
            )

            # Use the source address validator from registry
            if self.validator_registry.is_supported("source-address"):
                result = self.validator_registry.validate_challenge(
                    "source-address", context
                )
                if result.success:
                    self.logger.debug(
                        "Source address validation passed for %s", challenge_name
                    )
                    return True, False, None
                else:
                    self.logger.warning(
                        "Source address validation failed for %s: %s",
                        challenge_name,
                        result.error_message,
                    )
                    return False, result.invalid, result.error_message
            else:
                self.logger.warning("Source address validator not available")
                return True, False, None  # Don't fail if validator not available

        except Exception as e:
            self.logger.error(
                "Source address validation error for %s: %s", challenge_name, str(e)
            )
            return (
                False,
                True,
                f"Source address validation error for {challenge_name}: {str(e)}",
            )

    def _perform_validation_with_retry(
        self, challenge_type: str, context: ChallengeContext
    ) -> ValidationResult:
        """Perform validation with retry logic for certain challenge types."""

        retry_challenge_types = ["dns-01", "dns-persist-01", "email-reply-00"]
        max_attempts = 5 if challenge_type in retry_challenge_types else 1

        for attempt in range(max_attempts):
            result = self.validator_registry.validate_challenge(challenge_type, context)

            # Break if successful or definitely invalid
            if result.success or result.invalid:
                break

            # Sleep before retry for certain challenge types
            if challenge_type in retry_challenge_types and attempt < max_attempts - 1:
                time.sleep(self.config.dns_validation_pause_timer)
            else:
                if not result.success:
                    self.logger.error(
                        "No more retries left for challenge type %s. Invalidating challenge.",
                        challenge_type,
                    )
                    result.invalid = True
        return result

    def _start_async_validation(self, challenge_name: str, payload: Dict[str, str]):
        """Start asynchronous challenge validation."""
        self.logger.debug("Challenge._start_async_validation(%s)", challenge_name)
        # ThreadWithReturnValue propagates OTEL context so challenge.validate
        # nests under the enrollment-session http.request (plain Thread does not).
        twrv = ThreadWithReturnValue(
            target=self._perform_challenge_validation, args=(challenge_name, payload)
        )
        twrv.start()
        if self.config.async_mode:
            # full async mode - do not wait for result; POST may still show processing
            self.logger.debug(
                "Challenge validation started asynchronously: challenge=%s "
                "(POST response may still be processing)",
                challenge_name,
            )
        else:
            self.logger.debug(
                "Waiting for challenge validation result: challenge=%s timeout=%s",
                challenge_name,
                self.config.validation_timeout,
            )
            twrv.join(timeout=self.config.validation_timeout)
            if twrv.is_alive():
                timeout_reason = (
                    f"challenge validation timed out after "
                    f"{self.config.validation_timeout}s"
                )
                self.logger.warning(
                    "Challenge validation still processing after timeout: "
                    "challenge=%s timeout=%s (marking invalid)",
                    challenge_name,
                    self.config.validation_timeout,
                )
                # CAS processing → invalid so a late worker success cannot revive it.
                self.state_manager.transition_to_invalid(
                    challenge_name, self.source_address, timeout_reason
                )
            else:
                self.logger.debug(
                    "Challenge validation finished: challenge=%s",
                    challenge_name,
                )

    def _format_challenge_validation_reason(
        self, validation_result: ValidationResult
    ) -> str:
        """Build a concise operator-facing reason from a ValidationResult."""
        reason = self._reason_from_error_message(validation_result.error_message)
        details = validation_result.details or {}
        extras = self._validation_detail_extras(details)
        return self._compose_validation_reason(reason, extras)

    def _reason_from_error_message(self, error_message: Optional[str]) -> Optional[str]:
        """Extract a readable reason from the validator error message payload."""
        if not error_message:
            return None

        try:
            parsed = json.loads(error_message)
        except (TypeError, ValueError):
            return str(error_message)

        if isinstance(parsed, dict):
            return parsed.get("detail") or parsed.get("type") or str(error_message)
        return str(error_message)

    def _validation_detail_extras(self, details: Dict[str, Any]) -> List[str]:
        """Extract structured validation metadata fragments for operator logs."""
        extras: List[str] = []

        if "expected" in details or "received" in details:
            return extras

        if "expected_hash" in details:
            extras.append(f"expected_hash={details.get('expected_hash')}")
            if details.get("dns_record") is not None:
                extras.append(f"dns_record={details.get('dns_record')}")
            if "found_records" in details:
                extras.append(f"found_records={details.get('found_records')}")
            return extras

        if details.get("url") is not None:
            extras.append(f"url={http01_url_for_log(str(details.get('url')))}")

        return extras

    def _compose_validation_reason(
        self, reason: Optional[str], extras: List[str]
    ) -> str:
        """Combine base reason and metadata into the final operator-facing string."""
        if extras:
            extra_s = " ".join(extras)
            reason = f"{reason}; {extra_s}" if reason else extra_s
        return reason or "validation failed"

    def _update_challenge_state_from_validation(
        self, challenge_name: str, validation_result: ValidationResult
    ) -> bool:
        """Update challenge state based on validation result."""

        if validation_result.invalid:
            challenge_info = self.repository.get_challenge_by_name(challenge_name)
            challenge_type = (
                challenge_info.type if challenge_info is not None else "unknown"
            )
            host = (
                challenge_info.authorization_value
                if challenge_info is not None
                else "unknown"
            )
            reason = self._format_challenge_validation_reason(validation_result)
            # Soft-invalid path: route through ErrorHandler (WARNING for MEDIUM)
            self.error_handler.handle_error(
                ValidationError(
                    (
                        "Challenge validation failed: "
                        f"challenge={challenge_name} type={challenge_type} "
                        f"host={host} reason={reason}"
                    ),
                    details={
                        "challenge_name": challenge_name,
                        "type": challenge_type,
                        "host": host,
                        "reason": reason,
                    },
                )
            )
            self.state_manager.transition_to_invalid(
                challenge_name, self.source_address, validation_result.error_message
            )
            return False
        elif validation_result.success:
            self.state_manager.transition_to_valid(
                challenge_name, self.source_address, uts_now()
            )
            persist_until = (validation_result.details or {}).get("persist_until")
            if persist_until is not None:
                try:
                    self.repository.clamp_authorization_expires(
                        challenge_name, int(persist_until)
                    )
                except Exception as err:
                    self.logger.error(
                        "Failed to clamp authorization expires after dns-persist "
                        "success: challenge=%s err=%s",
                        challenge_name,
                        err,
                    )
            return True
        else:
            # Validation inconclusive - keep in processing state
            self.logger.info(
                "Challenge validation inconclusive: challenge=%s (status remains processing)",
                challenge_name,
            )
            return False

    def _validate_tnauthlist_payload(
        self, payload: Dict[str, str], challenge_info: ChallengeInfo
    ) -> Dict[str, str]:
        """Validate tnauthlist payload."""
        self.logger.debug("Challenge._validate_tnauthlist_payload()")
        if challenge_info.type == "tkauth-01":
            if "atc" not in payload:
                self.logger.error(
                    "TNauthlist payload validation failed. atc claim is missing"
                )
                return self._create_error_response(
                    400, self.err_msg_dic["malformed"], "atc claim is missing"
                )
            if not payload["atc"]:
                self.logger.error(
                    "TNauthlist payload validation failed. SPC token is missing"
                )
                return self._create_error_response(
                    400, self.err_msg_dic["malformed"], "SPC token is missing"
                )

        return {"code": 200}

    # === Public Implementation Methods ===

    def get_challenge_details(self, url: str) -> Dict[str, str]:
        """Get challenge details from URL (replaces get)."""
        challenge_name = self._extract_challenge_name_from_url(url)
        self.logger.debug("Challenge.get_challenge_details(%s)", challenge_name)

        try:
            challenge_info = self.repository.get_challenge_by_name(challenge_name)
            if not challenge_info:
                return {"code": 404, "data": {}}

            return {
                "code": 200,
                "data": {
                    "type": challenge_info.type,
                    "status": challenge_info.status,
                    "token": challenge_info.token,
                    "validated": challenge_info.validated,
                },
            }
        except Exception as err:
            error_detail = self.error_handler.handle_error(err)
            return self.error_handler.create_acme_error_response(error_detail, 500)

    def process_challenge_request(self, content: str) -> Dict[str, str]:
        """Process challenge request (replaces parse)."""
        self.logger.debug("Challenge.process_challenge_request()")

        self._ensure_components_initialized()

        try:
            # Check message format
            (
                code,
                message,
                detail,
                protected,
                payload,
                account_name,
            ) = self.message.check(content)

            if code != 200:
                return self._create_error_response(
                    code, message, detail, account_name=account_name
                )

            if "url" not in protected:
                return self._create_error_response(
                    400,
                    self.err_msg_dic["malformed"],
                    "url missing in protected header",
                    account_name=account_name,
                )

            challenge_name = self._extract_challenge_name_from_url(protected["url"])
            if not challenge_name:
                return self._create_error_response(
                    400,
                    self.err_msg_dic["malformed"],
                    "could not get challenge",
                    account_name=account_name,
                )

            try:
                own_code, own_message, own_detail = self._check_challenge_ownership(
                    challenge_name, account_name
                )
            except ResourceOwnershipLookupError:
                own_code, own_message, own_detail = ownership_lookup_failed()
            if own_code != 200:
                return self._create_error_response(
                    own_code,
                    own_message,
                    own_detail,
                    account_name=account_name,
                )

            challenge_info = self.repository.get_challenge_by_name(challenge_name)
            if not challenge_info:
                # Same client error as ownership denial (no existence oracle).
                self.logger.warning(
                    "Challenge not found after ownership check: %s", challenge_name
                )
                own_code, own_message, own_detail = ownership_unauthorized()
                return self._create_error_response(
                    own_code,
                    own_message,
                    own_detail,
                    account_name=account_name,
                )

            return self._handle_challenge_validation_request(
                code, payload, protected, challenge_name, challenge_info
            )

        except Exception as err:
            error_detail = self.error_handler.handle_error(err)
            return self.error_handler.create_acme_error_response(error_detail, 500)

    def retrieve_challenge_set(
        self,
        authz_name: str,
        _auth_status: str,
        token: str,
        _tnauth: bool,
        id_type: str = "dns",
        id_value: str = None,
        is_wildcard: bool = False,
        eab_kid: Optional[str] = None,
    ) -> List[Dict[str, str]]:
        """Retrieve existing or create new challenge set (replaces challengeset_get)."""
        self.logger.debug(
            "Challenge.retrieve_challenge_set() for auth: %s:%s", authz_name, id_value
        )

        self._ensure_components_initialized()
        self._apply_eab_challenge_profile(eab_kid)

        result = []
        try:
            result = self.service.get_challenge_set_for_authorization(
                authorization_name=authz_name,
                token=token,
                id_type=id_type,
                id_value=id_value,
                is_wildcard=is_wildcard,
                config=self.config,
                url=f"{self.server_name}{self.path_dic['chall_path']}",
            )
        except Exception as err:
            error_detail = self.error_handler.handle_error(err)
            self.logger.error(
                "Failed to retrieve challenge set: %s", error_detail.message
            )

        self.logger.debug(
            "Challenge.retrieve_challenge_set() ended with %d challenges", len(result)
        )

        return result

    # === Legacy API Compatibility ===

    def get(self, url: str) -> Dict[str, str]:
        """Legacy API compatibility - use get_challenge_details instead."""
        self.logger.debug("Challenge.get() called - legacy API")
        return self.get_challenge_details(url)

    def challengeset_get(self, *args, **kwargs) -> List[Dict[str, str]]:
        """Legacy API compatibility - use retrieve_challenge_set instead."""
        self.logger.debug("Challenge.challengeset_get() called - legacy API")
        return self.retrieve_challenge_set(*args, **kwargs)

    def parse(self, content: str) -> Dict[str, str]:
        """Legacy API compatibility - use process_challenge_request instead."""
        self.logger.debug("Challenge.parse() called - legacy API")
        return self.process_challenge_request(content)
