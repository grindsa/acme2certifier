# -*- coding: utf-8 -*-
"""Security hardening regression tests."""

from __future__ import annotations

import base64
import configparser
import ipaddress
import json
import logging
import os
import sys
from typing import Iterable, List, Optional
from unittest.mock import MagicMock, Mock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from acme2certifier.acme_srv.authorization import Authorization, AuthorizationError
from acme2certifier.acme_srv.challenge import Challenge, ChallengeInfo
from acme2certifier.acme_srv.challenge_validators.base import ChallengeContext
from acme2certifier.acme_srv.challenge_validators.tkauth_validator import (
    NOT_IMPLEMENTED_MSG,
    TkauthChallengeValidator,
)
from acme2certifier.acme_srv.helpers.resource_ownership import (
    OWNERSHIP_DENIED_DETAIL,
    UNAUTHORIZED_TYPE,
    ownership_lookup_failed,
    ownership_unauthorized,
    resource_owner_matches,
)
from acme2certifier.acme_srv.helpers import security_gate as security_gate_mod
from acme2certifier.acme_srv.helpers.security_gate import (
    SECURITY_DISABLE_ACK_ENV,
    challenge_validation_disable_decide,
    client_header_parameter_decide,
    sectigo_sim_decide,
    shortname_without_challenge_validation_decide,
)
from acme2certifier.acme_srv.renewalinfo import Renewalinfo


def _build_csr_b64(
    cn: Optional[str] = None,
    dns_sans: Optional[Iterable[str]] = None,
    email_sans: Optional[Iterable[str]] = None,
    extra_sans: Optional[Iterable[x509.GeneralName]] = None,
    extra_cns: Optional[Iterable[str]] = None,
    extensions: Optional[Iterable[x509.ExtensionType]] = None,
    attributes: Optional[Iterable[tuple[str, bytes]]] = None,
    extensions_critical: bool = False,
    subject_emails: Optional[Iterable[str]] = None,
    subject_email_oid: x509.ObjectIdentifier = NameOID.EMAIL_ADDRESS,
    extra_subject: Optional[Iterable[tuple[x509.ObjectIdentifier, str]]] = None,
) -> str:
    """Build a base64 DER CSR for binding regression tests."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject_attrs: List[x509.NameAttribute] = []
    if cn is not None:
        subject_attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    for extra_cn in extra_cns or ():
        subject_attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, extra_cn))
    for subject_email in subject_emails or ():
        subject_attrs.append(x509.NameAttribute(subject_email_oid, subject_email))
    for oid, value in extra_subject or ():
        subject_attrs.append(x509.NameAttribute(oid, value))
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name(subject_attrs)
    )
    san_entries: List[x509.GeneralName] = []
    for dns in dns_sans or ():
        san_entries.append(x509.DNSName(dns))
    for email in email_sans or ():
        san_entries.append(x509.RFC822Name(email))
    for extra in extra_sans or ():
        san_entries.append(extra)
    if san_entries:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san_entries),
            critical=False,
        )
    for extension in extensions or ():
        builder = builder.add_extension(extension, critical=extensions_critical)
    for oid, value in attributes or ():
        builder = builder.add_attribute(x509.ObjectIdentifier(oid), value)
    csr_obj = builder.sign(key, hashes.SHA256())
    return base64.b64encode(csr_obj.public_bytes(serialization.Encoding.DER)).decode()


def _csr_spki_der(csr_b64: str) -> bytes:
    """Return the DER SubjectPublicKeyInfo carried by a base64 DER CSR."""
    csr_obj = x509.load_der_x509_csr(base64.b64decode(csr_b64))
    return csr_obj.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _identifiers_json(*pairs: tuple[str, str]) -> str:
    return json.dumps([{"type": t, "value": v} for t, v in pairs])


def _key_usage(**usages: bool) -> x509.KeyUsage:
    """KeyUsage with digitalSignature set, and whichever other bits are named."""
    bits = dict.fromkeys(
        (
            "content_commitment",
            "key_encipherment",
            "data_encipherment",
            "key_agreement",
            "key_cert_sign",
            "crl_sign",
            "encipher_only",
            "decipher_only",
        ),
        False,
    )
    bits.update(usages)
    return x509.KeyUsage(digital_signature=True, **bits)


class TestResourceOwnershipHelper:
    def test_001_owner_matches_equal_accounts(self) -> None:
        assert resource_owner_matches("acct-a", "acct-a") is True

    def test_002_owner_matches_different_accounts(self) -> None:
        assert resource_owner_matches("acct-a", "acct-b") is False

    def test_003_owner_matches_missing_requester(self) -> None:
        assert resource_owner_matches(None, "acct-a") is False
        assert resource_owner_matches("", "acct-a") is False

    def test_004_owner_matches_missing_owner(self) -> None:
        assert resource_owner_matches("acct-a", None) is False
        assert resource_owner_matches("acct-a", "") is False

    def test_005_unauthorized_tuple(self) -> None:
        assert ownership_unauthorized() == (
            403,
            UNAUTHORIZED_TYPE,
            OWNERSHIP_DENIED_DETAIL,
        )

    def test_006_lookup_failed_tuple(self) -> None:
        code, msg, _detail = ownership_lookup_failed()
        assert code == 500
        assert msg == "urn:ietf:params:acme:error:serverInternal"

    def test_007_check_resource_ownership_match(self) -> None:
        from acme2certifier.acme_srv.helpers.resource_ownership import (
            check_resource_ownership,
        )

        logger = Mock(spec=logging.Logger)
        assert check_resource_ownership(
            logger, "acct-a", "order", "ord1", "acct-a"
        ) == (
            200,
            None,
            None,
        )
        logger.warning.assert_not_called()

    def test_008_check_resource_ownership_denied(self) -> None:
        from acme2certifier.acme_srv.helpers.resource_ownership import (
            check_resource_ownership,
        )

        logger = Mock(spec=logging.Logger)
        assert (
            check_resource_ownership(logger, "acct-a", "order", "ord1", "acct-b")
            == ownership_unauthorized()
        )
        logger.warning.assert_called_once()

    def test_009_resolve_resource_ownership_lookup_error(self) -> None:
        from acme2certifier.acme_srv.helpers.resource_ownership import (
            ResourceOwnershipLookupError,
            resolve_resource_ownership,
        )

        logger = Mock(spec=logging.Logger)

        def lookup() -> Optional[str]:
            raise ResourceOwnershipLookupError("db")

        assert (
            resolve_resource_ownership(logger, "acct-a", "order", "ord1", lookup)
            == ownership_lookup_failed()
        )


class TestTkauthFailClosed:
    def test_010_validation_fails_closed_without_ack(self) -> None:
        logger = Mock(spec=logging.Logger)
        validator = TkauthChallengeValidator(logger)
        context = ChallengeContext(
            challenge_name="c1",
            token="tok",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )
        with patch.dict(os.environ, {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            result = validator.perform_validation(context)
        assert result.success is False
        assert result.invalid is True
        assert result.error_message == NOT_IMPLEMENTED_MSG

    def test_011_validation_succeeds_when_acknowledged(self) -> None:
        logger = logging.getLogger("test_hardening_tkauth")
        validator = TkauthChallengeValidator(logger)
        context = ChallengeContext(
            challenge_name="c1",
            token="tok",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )
        with patch.dict(os.environ, {SECURITY_DISABLE_ACK_ENV: "1"}, clear=False):
            result = validator.perform_validation(context)
        assert result.success is True
        assert result.invalid is False


class TestChallengeValidationDisableDecide:
    """challenge_validation_disable requires address checks or break-glass."""

    def test_012_not_requested(self) -> None:
        logger = logging.getLogger("test_hardening_chal_disable")
        assert (
            challenge_validation_disable_decide(
                logger,
                False,
                forward_address_check=False,
                reverse_address_check=False,
            )
            is False
        )

    def test_013_combined_with_forward(self) -> None:
        logger = logging.getLogger("test_hardening_chal_disable")
        with patch.dict(os.environ, {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            assert (
                challenge_validation_disable_decide(
                    logger,
                    True,
                    forward_address_check=True,
                    reverse_address_check=False,
                )
                is True
            )

    def test_014_combined_with_reverse(self) -> None:
        logger = logging.getLogger("test_hardening_chal_disable")
        with patch.dict(os.environ, {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            assert (
                challenge_validation_disable_decide(
                    logger,
                    True,
                    forward_address_check=False,
                    reverse_address_check=True,
                )
                is True
            )

    def test_015_naked_ignored_without_ack(self) -> None:
        logger = logging.getLogger("test_hardening_chal_disable")
        with patch.dict(os.environ, {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            assert (
                challenge_validation_disable_decide(
                    logger,
                    True,
                    forward_address_check=False,
                    reverse_address_check=False,
                )
                is False
            )

    def test_016_naked_allowed_with_ack(self) -> None:
        logger = logging.getLogger("test_hardening_chal_disable")
        with patch.dict(os.environ, {SECURITY_DISABLE_ACK_ENV: "1"}, clear=False):
            assert (
                challenge_validation_disable_decide(
                    logger,
                    True,
                    forward_address_check=False,
                    reverse_address_check=False,
                )
                is True
            )


class TestShortnameWithoutChallengeValidationDecide:
    """allow_shortname_without_challenge_validation requires break-glass."""

    @pytest.fixture(autouse=True)
    def _reset_gate_log_once(self) -> None:
        security_gate_mod._SHORTNAME_WITHOUT_CHAL_IGNORED_LOGGED = False
        yield
        security_gate_mod._SHORTNAME_WITHOUT_CHAL_IGNORED_LOGGED = False

    def test_017_not_requested(self) -> None:
        logger = logging.getLogger("test_hardening_sn_chal")
        assert shortname_without_challenge_validation_decide(logger, False) is False

    def test_018_ignored_without_ack(self, caplog: pytest.LogCaptureFixture) -> None:
        logger = logging.getLogger("test_hardening_sn_chal")
        with patch.dict(os.environ, {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            with caplog.at_level(logging.ERROR):
                assert (
                    shortname_without_challenge_validation_decide(logger, True) is False
                )
        assert any(
            "Ignoring" in r.message
            and "allow_shortname_without_challenge_validation" in r.message
            for r in caplog.records
        )

    def test_019_allowed_with_ack_silent(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        logger = logging.getLogger("test_hardening_sn_chal")
        with patch.dict(os.environ, {SECURITY_DISABLE_ACK_ENV: "1"}, clear=False):
            with caplog.at_level(logging.WARNING):
                assert (
                    shortname_without_challenge_validation_decide(logger, True) is True
                )
        assert not any(
            "allow_shortname_without_challenge_validation" in r.message
            for r in caplog.records
        )


class TestSectigoSimDecide:
    """sectigo_sim makes new authorizations valid, so it needs break-glass."""

    def test_020_not_requested(self) -> None:
        logger = logging.getLogger("test_hardening_sectigo_sim")
        assert sectigo_sim_decide(logger, False) is False

    def test_021_ignored_without_ack(self, caplog: pytest.LogCaptureFixture) -> None:
        logger = logging.getLogger("test_hardening_sectigo_sim")
        with patch.dict(os.environ, {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            with caplog.at_level(logging.WARNING):
                assert sectigo_sim_decide(logger, True) is False
        assert any(
            "Ignoring" in r.message and "sectigo_sim" in r.message
            for r in caplog.records
        )

    def test_022_allowed_with_ack(self, caplog: pytest.LogCaptureFixture) -> None:
        logger = logging.getLogger("test_hardening_sectigo_sim")
        with patch.dict(os.environ, {SECURITY_DISABLE_ACK_ENV: "1"}, clear=False):
            with caplog.at_level(logging.CRITICAL):
                assert sectigo_sim_decide(logger, True) is True
        assert any(
            "SECURITY DISABLE ACKNOWLEDGED" in r.message and "sectigo_sim" in r.message
            for r in caplog.records
        )


class TestOrderResourceOwnership:
    @pytest.fixture
    def order(self):
        models_mock = MagicMock()
        with patch.dict(
            "sys.modules", {"acme2certifier.acme_srv.db_handler": models_mock}
        ):
            logging.basicConfig(level=logging.CRITICAL)
            logger = logging.getLogger("test_hardening_order")
            from acme2certifier.acme_srv.order import Order

            order_obj = Order(debug=True, server_name="http://srv", logger=logger)
            order_obj.message = MagicMock()
            order_obj.repository = MagicMock()
            order_obj.error_msg_dic = {
                "malformed": "urn:ietf:params:acme:error:malformed",
                "ordernotready": "urn:ietf:params:acme:error:orderNotReady",
                "serverinternal": "urn:ietf:params:acme:error:serverInternal",
                "unauthorized": UNAUTHORIZED_TYPE,
            }
            yield order_obj

    def test_017_account_order_request_denied(self, order) -> None:
        order.message.check.return_value = (
            200,
            None,
            None,
            {"url": "http://srv/acme/order/victim"},
            {},
            "attacker",
        )
        with (
            patch.object(order, "_name_get", return_value="victim"),
            patch.object(order, "get_order_details", return_value={"status": "ready"}),
            patch.object(order, "_get_order_account_name", return_value="victim-acct"),
            patch.object(order, "_process_order_request") as mock_process,
        ):
            order.message.prepare_response.side_effect = lambda resp, status, **_: {
                **resp,
                **status,
            }
            result = order.parse_order_content("content")
        mock_process.assert_not_called()
        assert result["code"] == 403
        assert result["type"] == UNAUTHORIZED_TYPE

    def test_018_account_order_request_allowed(self, order) -> None:
        order.message.check.return_value = (
            200,
            None,
            None,
            {"url": "http://srv/acme/order/owner"},
            {},
            "owner-acct",
        )
        order.message.prepare_response.side_effect = lambda resp, status, **_: {
            **resp,
            **status,
        }
        with (
            patch.object(order, "_name_get", return_value="owner"),
            patch.object(order, "get_order_details", return_value={"status": "ready"}),
            patch.object(order, "_get_order_account_name", return_value="owner-acct"),
            patch.object(
                order,
                "_process_order_request",
                return_value=(200, None, None, None),
            ),
            patch.object(order, "get_order_details", return_value={"status": "ready"}),
        ):
            result = order.parse_order_content("content")
        assert result["code"] == 200

    def test_019_owner_lookup_unavailable_denied(self, order) -> None:
        order.message.check.return_value = (
            200,
            None,
            None,
            {"url": "http://srv/acme/order/victim"},
            {},
            "attacker",
        )
        order.message.prepare_response.side_effect = lambda resp, status, **_: {
            **resp,
            **status,
        }
        with (
            patch.object(order, "_name_get", return_value="victim"),
            patch.object(order, "get_order_details", return_value={"status": "ready"}),
            patch.object(order, "_get_order_account_name", return_value=None),
        ):
            result = order.parse_order_content("content")
        assert result["code"] == 403
        assert result["type"] == UNAUTHORIZED_TYPE


class TestCertificateResourceOwnership:
    @pytest.fixture
    def certificate(self):
        logging.basicConfig(level=logging.CRITICAL)
        logger = logging.getLogger("test_hardening_cert")
        from acme2certifier.acme_srv.certificate import Certificate

        cert = Certificate(debug=True, srv_name="http://srv", logger=logger)
        cert.message = MagicMock()
        cert.repository = MagicMock()
        cert.path_dic = {"cert_path": "/acme/cert/"}
        cert.err_msg_dic = {
            "malformed": "urn:ietf:params:acme:error:malformed",
            "serverinternal": "urn:ietf:params:acme:error:serverInternal",
            "unauthorized": UNAUTHORIZED_TYPE,
        }
        cert._prepare_certificate_response = MagicMock(
            side_effect=lambda resp, code, msg, detail, **_: {
                "code": code,
                "type": msg,
                "detail": detail,
                "data": resp,
            }
        )
        yield cert

    def test_020_account_certificate_download_denied(self, certificate) -> None:
        certificate._validate_certificate_request_message = MagicMock(
            return_value=(
                200,
                None,
                None,
                {"url": "http://srv/acme/cert/cert1"},
                {},
                "attacker",
            )
        )
        with (
            patch.object(
                certificate, "_lookup_certificate_owner_account", return_value="victim"
            ),
            patch.object(certificate, "get_certificate_details") as mock_get,
        ):
            result = certificate.process_certificate_request("content")
        mock_get.assert_not_called()
        assert result["code"] == 403
        assert result["type"] == UNAUTHORIZED_TYPE

    def test_021_account_certificate_download_allowed(self, certificate) -> None:
        certificate._validate_certificate_request_message = MagicMock(
            return_value=(
                200,
                None,
                None,
                {"url": "http://srv/acme/cert/cert1"},
                {},
                "owner",
            )
        )
        with (
            patch.object(
                certificate, "_lookup_certificate_owner_account", return_value="owner"
            ),
            patch.object(
                certificate,
                "get_certificate_details",
                return_value={"code": 200, "data": "pem"},
            ),
        ):
            result = certificate.process_certificate_request("content")
        assert result["code"] == 200


class TestChallengeResourceOwnership:
    @pytest.fixture
    def challenge(self):
        logging.basicConfig(level=logging.CRITICAL)
        logger = logging.getLogger("test_hardening_challenge")
        from acme2certifier.acme_srv.challenge import Challenge

        ch = Challenge(debug=True, srv_name="http://srv", logger=logger)
        ch.message = MagicMock()
        ch.repository = MagicMock()
        ch.err_msg_dic = {"malformed": "urn:ietf:params:acme:error:malformed"}
        ch._ensure_components_initialized = Mock()
        ch._extract_challenge_name_from_url = Mock(return_value="chal1")
        ch._create_error_response = MagicMock(
            side_effect=lambda code, msg, detail, **_: {
                "code": code,
                "type": msg,
                "detail": detail,
            }
        )
        ch.repository.get_challenge_by_name.return_value = ChallengeInfo(
            "chal1", "dns-01", "tok", "pending", "authz1", "dns", "example.com", "url"
        )
        yield ch

    def test_022_account_challenge_post_denied(self, challenge) -> None:
        challenge.message.check.return_value = (
            200,
            None,
            None,
            {"url": "http://srv/acme/chall/chal1"},
            {},
            "attacker",
        )
        challenge.repository.get_challenge_owner_account_name.return_value = "victim"
        with patch.object(
            challenge, "_handle_challenge_validation_request"
        ) as mock_handle:
            result = challenge.process_challenge_request("content")
        mock_handle.assert_not_called()
        assert result["code"] == 403

    def test_023_account_challenge_post_allowed(self, challenge) -> None:
        challenge.message.check.return_value = (
            200,
            None,
            None,
            {"url": "http://srv/acme/chall/chal1"},
            {},
            "owner",
        )
        challenge.repository.get_challenge_owner_account_name.return_value = "owner"
        with patch.object(
            challenge,
            "_handle_challenge_validation_request",
            return_value={"code": 200},
        ):
            result = challenge.process_challenge_request("content")
        assert result["code"] == 200


class TestAuthorizationResourceOwnership:
    @pytest.fixture
    def authorization(self):
        auth = Authorization(debug=True, srv_name="http://srv", logger=MagicMock())
        auth.config.expiry_check_disable = True
        auth.message = MagicMock()
        auth.repository = MagicMock()
        auth.business_logic = MagicMock()
        auth.business_logic.extract_authorization_name_from_url.return_value = "authz1"
        yield auth

    def test_024_account_authorization_post_denied(self, authorization) -> None:
        authorization.message.check.return_value = (
            200,
            "ok",
            "",
            {"url": "http://srv/acme/authz/authz1"},
            {},
            "attacker",
        )
        authorization.repository.find_authorization_by_name.return_value = {
            "order__account__name": "victim"
        }
        authorization.message.prepare_response.side_effect = lambda resp, status, **_: {
            **resp,
            **status,
        }
        with patch.object(authorization, "get_authorization_details") as mock_get:
            result = authorization.handle_post_request("content")
        mock_get.assert_not_called()
        assert result["code"] == 403
        assert result["type"] == UNAUTHORIZED_TYPE

    def test_025_account_authorization_post_allowed(self, authorization) -> None:
        authorization.message.check.return_value = (
            200,
            "ok",
            "",
            {"url": "http://srv/acme/authz/authz1"},
            {},
            "owner",
        )
        authorization.repository.find_authorization_by_name.return_value = {
            "order__account__name": "owner"
        }
        authorization.get_authorization_details = MagicMock(
            return_value={"status": "valid"}
        )
        authorization.message.prepare_response.side_effect = lambda resp, status, **_: {
            **resp,
            **status,
        }
        result = authorization.handle_post_request("content")
        assert result["code"] == 200

    def test_026_owner_lookup_db_error_returns_500(self, authorization) -> None:
        authorization.message.check.return_value = (
            200,
            "ok",
            "",
            {"url": "http://srv/acme/authz/authz1"},
            {},
            "owner",
        )
        authorization.repository.find_authorization_by_name.side_effect = (
            AuthorizationError("db")
        )
        authorization.message.prepare_response.side_effect = lambda resp, status, **_: {
            **resp,
            **status,
        }
        result = authorization.handle_post_request("content")
        assert result["code"] == 500


class TestAuthorizationLegacyGetReadOnly:
    """legacy_acme_get: an unauthenticated GET has to leave all state untouched."""

    @pytest.fixture
    def authorization(self):
        auth = Authorization(debug=True, srv_name="http://srv", logger=MagicMock())
        auth.config.dns_persist_01_support = True
        auth.config.dns_persist_jit_validation = True
        auth.config.prevalidated_domainlist = ["intranet.example.com"]
        auth.repository = MagicMock()
        auth.challenge_manager = MagicMock()
        auth.challenge_manager.get_challenge_set_for_authorization.return_value = []
        yield auth

    @staticmethod
    def _authz_rows(token: Optional[str], account: str) -> List[dict]:
        expires = 1796918240 if token else None
        return [
            {"name": "authz1", "token": token, "expires": expires},
            {
                "status__name": "pending",
                "type": "dns",
                "value": "intranet.example.com",
                "order__name": "order1",
                "order__account__name": account,
                "order__account__eab_kid": None,
            },
        ]

    @staticmethod
    def _assert_no_state_change(authorization) -> None:
        authorization.repository.update_authorization_expiry.assert_not_called()
        authorization.repository.mark_authorization_as_valid.assert_not_called()
        authorization.repository.mark_order_as_ready.assert_not_called()

    def test_001_get_on_uninitialized_authorization(self, authorization) -> None:
        find_authz = authorization.repository.find_authorization_by_name
        find_authz.side_effect = self._authz_rows(None, "victim")
        with patch.object(authorization, "_run_jit_dns_validation") as mock_jit:
            result = authorization.handle_get_request("http://srv/acme/authz/authz1")
        assert result["code"] == 404
        mock_jit.assert_not_called()
        self._assert_no_state_change(authorization)
        authorization.challenge_manager.get_challenge_set_for_authorization.assert_not_called()

    def test_002_get_skips_jit_and_prevalidation(self, authorization) -> None:
        find_authz = authorization.repository.find_authorization_by_name
        find_authz.side_effect = self._authz_rows("token", "victim")
        with patch.object(authorization, "_run_jit_dns_validation") as mock_jit:
            result = authorization.handle_get_request("http://srv/acme/authz/authz1")
        assert result["code"] == 200
        assert result["data"]["status"] == "pending"
        assert result["data"]["challenges"] == []
        mock_jit.assert_not_called()
        self._assert_no_state_change(authorization)
        get_challenge_set = (
            authorization.challenge_manager.get_challenge_set_for_authorization
        )
        assert get_challenge_set.call_args.kwargs["read_only"] is True

    def test_003_owner_post_still_sets_up_authorization(self, authorization) -> None:
        find_authz = authorization.repository.find_authorization_by_name
        find_authz.side_effect = self._authz_rows(None, "owner")
        with patch.object(
            authorization, "_run_jit_dns_validation", return_value=False
        ) as mock_jit:
            result = authorization.get_authorization_details(
                "http://srv/acme/authz/authz1"
            )
        assert result["status"] == "valid"
        mock_jit.assert_called_once()
        authorization.repository.update_authorization_expiry.assert_called_once()
        authorization.repository.mark_authorization_as_valid.assert_called_once_with(
            "authz1"
        )
        authorization.repository.mark_order_as_ready.assert_called_once_with("order1")
        get_challenge_set = (
            authorization.challenge_manager.get_challenge_set_for_authorization
        )
        assert get_challenge_set.call_args.kwargs["read_only"] is False


class TestRenewalinfoResourceOwnership:
    @pytest.fixture
    def renewalinfo(self):
        info = Renewalinfo(debug=True, srv_name="http://srv", logger=MagicMock())
        info.message = MagicMock()
        info.repository = MagicMock()
        yield info

    def test_027_account_replaced_update_denied(self, renewalinfo) -> None:
        renewalinfo.message.check.return_value = (
            200,
            None,
            None,
            None,
            {"certid": "cid", "replaced": True},
            "attacker",
        )
        renewalinfo.message.prepare_response.side_effect = lambda resp, status, **_: {
            **resp,
            "code": status["code"],
            "data": {
                "status": status["code"],
                "type": status.get("type"),
                "detail": status.get("detail"),
            },
            "header": {},
        }
        renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value={"name": "cert1", "order__account__name": "victim"}
        )
        result = renewalinfo.update("content")
        renewalinfo.repository.mark_certificate_replaced.assert_not_called()
        assert result["code"] == 403

    def test_028_account_replaced_update_allowed(self, renewalinfo) -> None:
        renewalinfo.message.check.return_value = (
            200,
            None,
            None,
            None,
            {"certid": "cid", "replaced": True},
            "owner",
        )
        renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value={"name": "cert1", "order__account__name": "owner"}
        )
        renewalinfo.repository.mark_certificate_replaced.return_value = True
        result = renewalinfo.update("content")
        assert result["code"] == 200
        renewalinfo.repository.mark_certificate_replaced.assert_called_once_with(
            "cert1"
        )


class TestCsrBinding:
    """CSR-to-order strict binding (security review medium finding)."""

    @pytest.fixture
    def certificate(self):
        logging.basicConfig(level=logging.CRITICAL)
        logger = logging.getLogger("test_hardening_csr_binding")
        from acme2certifier.acme_srv.certificate import Certificate

        cert = Certificate(debug=True, srv_name="http://srv", logger=logger)
        cert.config.csr_binding_strict = True
        cert.repository = MagicMock()
        cert.err_msg_dic = {
            "badcsr": "urn:ietf:params:acme:error:badCSR",
            "serverinternal": "urn:ietf:params:acme:error:serverInternal",
        }
        yield cert

    def test_029_strict_exact_match_allows_enrollment(self, certificate) -> None:
        csr = _build_csr_b64(
            cn="example.com",
            dns_sans=["example.com"],
        )
        identifiers = _identifiers_json(("dns", "example.com"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True
            with (
                patch.object(
                    certificate, "_validate_input_parameters", return_value={}
                ),
                patch.object(
                    certificate,
                    "_handle_enrollment_thread_execution",
                    return_value=(None, ""),
                ),
            ):
                error, detail = certificate.process_certificate_enrollment_request(
                    "cert1", csr, "order1"
                )
        assert error is None
        assert detail == ""

    def test_030_strict_extra_email_san_rejected(self, certificate) -> None:
        csr = _build_csr_b64(
            cn="user@example.com",
            email_sans=["user@example.com", "attacker@evil.com"],
        )
        identifiers = _identifiers_json(("email", "user@example.com"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False
            with patch.object(
                certificate, "_validate_input_parameters", return_value={}
            ):
                error, detail = certificate.process_certificate_enrollment_request(
                    "cert1", csr, "order1"
                )
        assert error == "urn:ietf:params:acme:error:badCSR"
        assert detail == "CSR validation failed"

    def test_031_strict_missing_order_identifier_rejected(self, certificate) -> None:
        csr = _build_csr_b64(dns_sans=["a.example.com"])
        identifiers = _identifiers_json(
            ("dns", "a.example.com"),
            ("dns", "b.example.com"),
        )
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_032_strict_cn_mismatch_rejected(self, certificate) -> None:
        csr = _build_csr_b64(
            cn="evil.example.com",
            dns_sans=["example.com"],
        )
        identifiers = _identifiers_json(("dns", "example.com"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_033_strict_cn_only_email_allowed(self, certificate) -> None:
        csr = _build_csr_b64(cn="user@example.com")
        identifiers = _identifiers_json(("email", "user@example.com"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True

    def test_034_legacy_non_strict_allows_subset(self, certificate) -> None:
        certificate.config.csr_binding_strict = False
        csr = _build_csr_b64(dns_sans=["a.example.com"])
        identifiers = _identifiers_json(
            ("dns", "a.example.com"),
            ("dns", "b.example.com"),
        )
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True

    def test_035_unbound_uri_san_rejected(self, certificate) -> None:
        """H4: URI SAN ignored by binding must still fail finalize."""
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extra_sans=[x509.UniformResourceIdentifier("spiffe://corp/admin")],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_036_unbound_othername_upn_rejected(self, certificate) -> None:
        """H4: otherName (UPN) ignored by binding must still fail finalize."""
        # UTF8String encoding of administrator@corp.local
        upn_value = b"\x0c\x18administrator@corp.local"
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extra_sans=[
                x509.OtherName(
                    x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"),
                    upn_value,
                )
            ],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_037_legacy_non_strict_still_rejects_unbound_uri(self, certificate) -> None:
        """Unbound SAN reject applies even when csr_binding_strict is False."""
        certificate.config.csr_binding_strict = False
        csr = _build_csr_b64(
            dns_sans=["ok.example"],
            extra_sans=[x509.UniformResourceIdentifier("spiffe://corp/admin")],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_038_unbound_uri_othername_san_rejected(self, certificate) -> None:
        """H4: URI/otherName SANs invisible to binding must fail finalize."""
        from cryptography.x509.oid import ObjectIdentifier

        upn = "administrator@corp.local"
        upn_der = bytes([0x0C, len(upn)]) + upn.encode()
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extra_sans=[
                x509.UniformResourceIdentifier("spiffe://corp/admin"),
                x509.OtherName(
                    ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"),
                    upn_der,
                ),
            ],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            # Without unbound-SAN reject, bound names would equal the order.
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_039_legacy_non_strict_still_rejects_unbound_san(self, certificate) -> None:
        """Unbound SAN types are rejected even when csr_binding_strict is False."""
        certificate.config.csr_binding_strict = False
        csr = _build_csr_b64(
            dns_sans=["ok.example"],
            extra_sans=[
                x509.UniformResourceIdentifier("spiffe://corp/admin"),
            ],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_040_rewrite_collapses_dns_and_email_sans(self, certificate) -> None:
        """email_identifier_rewrite: dns:user@host order matches CSR DNS+EMAIL SANs."""
        certificate.config.email_identifier_rewrite = True
        csr = _build_csr_b64(
            cn="jum@mailserver.acme",
            dns_sans=["jum@mailserver.acme"],
            email_sans=["jum@mailserver.acme"],
        )
        identifiers = _identifiers_json(("dns", "jum@mailserver.acme"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True

    def test_041_rewrite_still_rejects_extra_email(self, certificate) -> None:
        certificate.config.email_identifier_rewrite = True
        csr = _build_csr_b64(
            cn="jum@mailserver.acme",
            dns_sans=["jum@mailserver.acme"],
            email_sans=["jum@mailserver.acme", "attacker@evil.com"],
        )
        identifiers = _identifiers_json(("dns", "jum@mailserver.acme"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_042_strict_second_cn_rejected(self, certificate) -> None:
        """A second subject CN is invisible to binding and must fail finalize."""
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extra_cns=["unbound.example"],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            # Without the extra-CN reject, bound names would equal the order.
            assert certificate._validate_csr_against_order("cert1", csr) is False
            with (
                patch.object(
                    certificate, "_validate_input_parameters", return_value={}
                ),
                patch.object(
                    certificate,
                    "_handle_enrollment_thread_execution",
                    return_value=(None, ""),
                ) as mock_enroll,
            ):
                error, detail = certificate.process_certificate_enrollment_request(
                    "cert1", csr, "order1"
                )
        assert error == "urn:ietf:params:acme:error:badCSR"
        assert detail == "CSR validation failed"
        mock_enroll.assert_not_called()

    def test_043_strict_second_cn_rejected_for_ip_identifier(self, certificate) -> None:
        """Extra CN beside an IP identifier (no DNS SAN) must fail finalize."""
        import ipaddress

        csr = _build_csr_b64(
            cn="192.0.2.10",
            extra_sans=[x509.IPAddress(ipaddress.ip_address("192.0.2.10"))],
            extra_cns=["unbound.example"],
        )
        identifiers = _identifiers_json(("ip", "192.0.2.10"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_044_legacy_non_strict_still_rejects_second_cn(self, certificate) -> None:
        """Extra-CN reject applies even when csr_binding_strict is False."""
        certificate.config.csr_binding_strict = False
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extra_cns=["unbound.example"],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_045_single_cn_ip_identifier_still_allowed(self, certificate) -> None:
        """Control for test_043: the same CSR with one CN passes binding."""
        import ipaddress

        csr = _build_csr_b64(
            cn="192.0.2.10",
            extra_sans=[x509.IPAddress(ipaddress.ip_address("192.0.2.10"))],
        )
        identifiers = _identifiers_json(("ip", "192.0.2.10"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True

    def test_046_tnauthlist_order_still_rejects_second_cn(self, certificate) -> None:
        """Extra-CN reject also covers the TNAuthList branch."""
        from acme2certifier.acme_srv.helpers.csr import csr_tnauthlist_extension_get

        certificate.config.tnauthlist_support = True
        tnauthlist = x509.UnrecognizedExtension(
            x509.ObjectIdentifier("1.3.6.1.5.5.7.1.26"),
            b"\x30\x08\xa0\x06\x16\x04\x31\x32\x33\x34",
        )
        csr_one_cn = _build_csr_b64(
            cn="ok.example", dns_sans=["ok.example"], extensions=[tnauthlist]
        )
        csr_two_cn = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extra_cns=["unbound.example"],
            extensions=[tnauthlist],
        )
        ext_value = csr_tnauthlist_extension_get(certificate.logger, csr_one_cn)
        identifiers = json.dumps(
            [
                {"type": "dns", "value": "ok.example"},
                {"type": "TNAuthList", "value": ext_value},
            ]
        )
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr_one_cn) is True
            assert certificate._validate_csr_against_order("cert1", csr_two_cn) is False

    @pytest.mark.parametrize("strict", [True, False])
    def test_047_unreadable_subject_rejected(
        self, certificate, strict, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A CSR that loads but whose subject cannot be parsed fails closed."""
        certificate.config.csr_binding_strict = strict
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extra_cns=["placeholder12"],
        )
        der = base64.b64decode(csr)
        utf8_cn = b"\x0c\x0dplaceholder12"
        assert der.count(utf8_cn) == 1
        # same bytes, but tagged GeneralString: the CSR still loads and its
        # extensions stay readable, only the subject raises on access
        csr_bad = base64.b64encode(
            der.replace(utf8_cn, b"\x1b\x0dplaceholder12")
        ).decode()
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            with caplog.at_level(logging.WARNING, logger=certificate.logger.name):
                assert (
                    certificate._validate_csr_against_order("cert1", csr_bad) is False
                )
        assert "Error while reading CSR subject Common Names" in caplog.text

    @pytest.mark.parametrize("strict", [True, False])
    @pytest.mark.parametrize("dns_sans", [["ok.example", "unbound.example"], []])
    def test_048_unreadable_extensions_rejected(
        self, certificate, strict, dns_sans, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A CSR whose extension list cannot be parsed fails closed.

        The binding check cannot see the SANs of such a CSR, yet a CA handler
        passing the CSR on unchanged still submits them to the CA.
        """
        certificate.config.csr_binding_strict = strict
        # what "openssl req -addext keyUsage=encipherOnly" encodes: cryptography
        # rejects encipherOnly without keyAgreement, which makes the whole
        # extension list (SAN included) unreadable
        csr_bad = _build_csr_b64(
            cn="ok.example",
            dns_sans=dns_sans,
            extensions=[
                x509.UnrecognizedExtension(
                    x509.ExtensionOID.KEY_USAGE, b"\x03\x02\x00\x01"
                )
            ],
        )
        with pytest.raises(ValueError):
            _ = x509.load_der_x509_csr(base64.b64decode(csr_bad)).extensions
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            with caplog.at_level(logging.WARNING, logger=certificate.logger.name):
                assert (
                    certificate._validate_csr_against_order("cert1", csr_bad) is False
                )
        assert "Error while reading CSR extensions" in caplog.text

    def test_049_readable_key_usage_still_allowed(self, certificate) -> None:
        """Counterpart of test_057: a well-formed keyUsage does not block the CSR."""
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extensions=[
                x509.UnrecognizedExtension(
                    x509.ExtensionOID.KEY_USAGE, b"\x03\x02\x05\xa0"
                )
            ],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True

    def test_050_csr_with_foreign_public_key_not_stored(self, certificate) -> None:
        """A CSR not signed by the key it carries is neither stored nor named."""
        csr = _build_csr_b64(cn="example.com", dns_sans=["example.com"])
        der = base64.b64decode(csr)
        own_spki = _csr_spki_der(csr)
        foreign_spki = _csr_spki_der(_build_csr_b64(cn="victim.example"))
        assert der.count(own_spki) == 1 and len(own_spki) == len(foreign_spki)
        # swap in another party's public key; the signature is still our key's
        csr_forged = base64.b64encode(der.replace(own_spki, foreign_spki)).decode()

        certificate.certificate_manager.repository = MagicMock()
        repository = certificate.certificate_manager.repository
        assert certificate.store_csr("order1", csr_forged, None) == ""
        repository.add_certificate.assert_not_called()

        assert certificate.store_csr("order1", csr, None)
        repository.add_certificate.assert_called_once()

    @pytest.mark.parametrize(
        "subject_email_oid",
        [
            NameOID.EMAIL_ADDRESS,
            x509.ObjectIdentifier("0.9.2342.19200300.100.1.3"),
        ],
        ids=["emailAddress", "mail"],
    )
    def test_051_strict_subject_email_rejected(
        self, certificate, subject_email_oid
    ) -> None:
        """An unordered e-mail address in the subject must fail finalize."""
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            subject_emails=["ceo@victim.example"],
            subject_email_oid=subject_email_oid,
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            # SAN and CN match the order, so only the subject e-mail gate can refuse.
            assert certificate._validate_csr_against_order("cert1", csr) is False
            with (
                patch.object(
                    certificate, "_validate_input_parameters", return_value={}
                ),
                patch.object(
                    certificate,
                    "_handle_enrollment_thread_execution",
                    return_value=(None, ""),
                ) as mock_enroll,
            ):
                error, detail = certificate.process_certificate_enrollment_request(
                    "cert1", csr, "order1"
                )
        assert error == "urn:ietf:params:acme:error:badCSR"
        assert detail == "CSR validation failed"
        mock_enroll.assert_not_called()

    def test_052_strict_subject_email_without_cn_rejected(self, certificate) -> None:
        """The subject e-mail reject works for a subject without a CN too."""
        csr = _build_csr_b64(
            dns_sans=["ok.example"],
            subject_emails=["ceo@victim.example"],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_053_legacy_non_strict_still_rejects_subject_email(
        self, certificate
    ) -> None:
        """Subject e-mail reject is independent of csr_binding_strict."""
        certificate.config.csr_binding_strict = False
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            subject_emails=["ceo@victim.example"],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_054_tnauthlist_order_still_rejects_subject_email(
        self, certificate
    ) -> None:
        """Subject e-mail reject also covers the TNAuthList branch."""
        from acme2certifier.acme_srv.helpers.csr import csr_tnauthlist_extension_get

        certificate.config.tnauthlist_support = True
        tnauthlist = x509.UnrecognizedExtension(
            x509.ObjectIdentifier("1.3.6.1.5.5.7.1.26"),
            b"\x30\x08\xa0\x06\x16\x04\x31\x32\x33\x34",
        )
        csr_no_email = _build_csr_b64(
            cn="ok.example", dns_sans=["ok.example"], extensions=[tnauthlist]
        )
        csr_email = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            subject_emails=["ceo@victim.example"],
            extensions=[tnauthlist],
        )
        ext_value = csr_tnauthlist_extension_get(certificate.logger, csr_no_email)
        identifiers = json.dumps(
            [
                {"type": "dns", "value": "ok.example"},
                {"type": "TNAuthList", "value": ext_value},
            ]
        )
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert (
                certificate._validate_csr_against_order("cert1", csr_no_email) is True
            )
            assert certificate._validate_csr_against_order("cert1", csr_email) is False

    @pytest.mark.parametrize("strict", [True, False])
    def test_055_subject_email_of_order_allowed(self, certificate, strict) -> None:
        """A subject e-mail address the order has as email identifier passes."""
        certificate.config.csr_binding_strict = strict
        csr = _build_csr_b64(
            email_sans=["user@example.com"],
            subject_emails=["User@Example.com"],
        )
        csr_other = _build_csr_b64(
            email_sans=["user@example.com"],
            subject_emails=["user@example.com", "ceo@victim.example"],
        )
        identifiers = _identifiers_json(("email", "user@example.com"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True
            assert certificate._validate_csr_against_order("cert1", csr_other) is False

    def test_056_rewrite_subject_email_of_order_allowed(self, certificate) -> None:
        """email_identifier_rewrite: a dns:user@host order covers that address."""
        certificate.config.email_identifier_rewrite = True
        csr = _build_csr_b64(
            cn="jum@mailserver.acme",
            dns_sans=["jum@mailserver.acme"],
            email_sans=["jum@mailserver.acme"],
            subject_emails=["jum@mailserver.acme"],
        )
        csr_other = _build_csr_b64(
            cn="jum@mailserver.acme",
            dns_sans=["jum@mailserver.acme"],
            email_sans=["jum@mailserver.acme"],
            subject_emails=["attacker@evil.com"],
        )
        identifiers = _identifiers_json(("dns", "jum@mailserver.acme"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True
            assert certificate._validate_csr_against_order("cert1", csr_other) is False

    def test_057_subject_email_read_error_rejected(
        self, certificate, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Subject e-mail addresses that cannot be read fail closed."""
        csr = _build_csr_b64(cn="ok.example", dns_sans=["ok.example"])
        identifiers = _identifiers_json(("dns", "ok.example"))
        with (
            patch.object(
                certificate,
                "_get_certificate_info",
                return_value={"order": "order1"},
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_subject_email_get",
                side_effect=Exception("fail"),
            ),
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            with caplog.at_level(logging.WARNING, logger=certificate.logger.name):
                assert certificate._validate_csr_against_order("cert1", csr) is False
        assert "Error while reading CSR subject e-mail addresses" in caplog.text

    @pytest.mark.parametrize("strict", [True, False])
    @pytest.mark.parametrize(
        "content",
        [
            {"extensions": [("1.3.6.1.4.1.311.25.2", b"\x30\x00")]},
            {"extensions": [("1.3.6.1.4.1.311.20.2", b"\x1e\x02\x00\x41")]},
            {"extensions": [("1.3.6.1.4.1.311.21.10", b"\x30\x00")]},
            {"extensions": [("2.5.29.32", b"\x30\x06\x30\x04\x06\x02\x2a\x03")]},
            {"extensions": [("1.3.6.1.5.5.7.1.26", b"\x30\x00")]},
            {"attributes": [("1.3.6.1.4.1.311.13.2.1", b"SAN:dns=foo")]},
            {"attributes": [("1.3.6.1.4.1.311.2.1.14", b"foo")]},
        ],
    )
    def test_058_unbound_content_rejected(self, certificate, strict, content) -> None:
        """A CSR with extensions or attributes outside binding fails finalize."""
        certificate.config.csr_binding_strict = strict
        certificate.config.tnauthlist_support = True
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extensions=[
                x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), value)
                for oid, value in content.get("extensions", ())
            ],
            attributes=content.get("attributes"),
        )
        self._assert_csr_rejected(certificate, csr)

    @staticmethod
    def _assert_csr_rejected(certificate, csr: str) -> None:
        """Check the order outcome and ensure the CA never receives the CSR."""
        certificate.repository.order_lookup.return_value = {
            "identifiers": _identifiers_json(("dns", "ok.example"))
        }
        with (
            patch.object(
                certificate, "_get_certificate_info", return_value={"order": "order1"}
            ),
            patch.object(certificate, "_handle_enrollment_thread_execution") as enroll,
            patch.object(certificate, "_update_order_status") as update,
        ):
            error, detail = certificate.process_certificate_enrollment_request(
                "cert1", csr, "order1"
            )
        assert error == certificate.err_msg_dic["badcsr"]
        assert detail == "CSR validation failed"
        enroll.assert_not_called()
        update.assert_called_once_with({"name": "order1", "status": "invalid"})

    @pytest.mark.parametrize("strict", [True, False])
    def test_059_bound_content_allowed(self, certificate, strict) -> None:
        """Extensions and attributes of ordinary ACME clients still pass finalize."""
        certificate.config.csr_binding_strict = strict
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extensions=[
                x509.BasicConstraints(ca=False, path_length=None),
                x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]),
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                x509.TLSFeature([x509.TLSFeatureType.status_request]),
            ],
            attributes=[("1.2.840.113549.1.9.7", b"challenge")],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True

    def test_060_tnauthlist_extension_bound_in_tnauthlist_order_only(
        self, certificate
    ) -> None:
        """A TNAuthList order accepts the TNAuthList extension, but no other content."""
        from acme2certifier.acme_srv.helpers.csr import csr_tnauthlist_extension_get

        certificate.config.tnauthlist_support = True
        tnauthlist = x509.UnrecognizedExtension(
            x509.ObjectIdentifier("1.3.6.1.5.5.7.1.26"),
            b"\x30\x08\xa0\x06\x16\x04\x31\x32\x33\x34",
        )
        csr = _build_csr_b64(extensions=[tnauthlist])
        csr_sid = _build_csr_b64(
            extensions=[
                tnauthlist,
                x509.UnrecognizedExtension(
                    x509.ObjectIdentifier("1.3.6.1.4.1.311.25.2"), b"\x30\x00"
                ),
            ],
        )
        ext_value = csr_tnauthlist_extension_get(certificate.logger, csr)
        identifiers = json.dumps([{"type": "TNAuthList", "value": ext_value}])
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True
            assert certificate._validate_csr_against_order("cert1", csr_sid) is False

    @pytest.mark.parametrize("strict", [True, False])
    def test_061_unreadable_csr_content_rejected(
        self, certificate, strict, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Unreadable CSR attributes or extensions fail closed in the content check."""
        certificate.config.csr_binding_strict = strict
        csr = _build_csr_b64(
            cn="ok.example",
            extensions=[
                x509.UnrecognizedExtension(
                    x509.ObjectIdentifier("2.5.29.15"), b"\x05\x00"
                )
            ],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with (
            patch.object(
                certificate,
                "_get_certificate_info",
                return_value={"order": "order1"},
            ),
            patch.object(certificate, "_csr_extensions_unreadable", return_value=False),
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            with caplog.at_level(logging.WARNING, logger=certificate.logger.name):
                assert certificate._validate_csr_against_order("cert1", csr) is False
        assert "Error while reading CSR attributes and extensions" in caplog.text

    def test_062_legacy_non_strict_rejects_unbound_cn(self, certificate) -> None:
        """Legacy mode accepts a subset, but not a subject CN the order lacks."""
        certificate.config.csr_binding_strict = False
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            for cn in ("unbound.example", "192.0.2.10", "user@unbound.example"):
                csr = _build_csr_b64(cn=cn, dns_sans=["ok.example"])
                assert certificate._validate_csr_against_order("cert1", csr) is False
            csr = _build_csr_b64(cn="ok.example", dns_sans=["unbound.example"])
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_063_legacy_non_strict_allows_bound_cn(self, certificate) -> None:
        """Legacy mode: subset CSR enrolls when its CN is any order identifier."""
        certificate.config.csr_binding_strict = False
        identifiers = _identifiers_json(
            ("dns", "a.example.com"),
            ("dns", "b.example.com"),
            ("dns", "c.example.com"),
        )
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            for cn in ("a.example.com", "B.example.com", None):
                csr = _build_csr_b64(cn=cn, dns_sans=["a.example.com"])
                assert certificate._validate_csr_against_order("cert1", csr) is True

    def test_064_legacy_non_strict_rejects_unbound_cn_for_ip_identifier(
        self, certificate
    ) -> None:
        """Legacy mode: a host name in the CN is not covered by an IP order."""
        import ipaddress

        certificate.config.csr_binding_strict = False
        ip_san = [x509.IPAddress(ipaddress.ip_address("192.0.2.10"))]
        identifiers = _identifiers_json(("ip", "192.0.2.10"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            csr = _build_csr_b64(cn="www.victim.example", extra_sans=ip_san)
            assert certificate._validate_csr_against_order("cert1", csr) is False
            csr = _build_csr_b64(cn="192.0.2.10", extra_sans=ip_san)
            assert certificate._validate_csr_against_order("cert1", csr) is True

    @pytest.mark.parametrize("address", ["2001:db8:10::40", "::1", "192.0.2.10"])
    def test_065_cn_lookup_matches_bound_ip_san(self, certificate, address) -> None:
        """With no CN in the CSR, the CN lookup yields the IP SAN bound at finalize."""
        import ipaddress

        from acme2certifier.acme_srv.helpers.csr import (
            csr_bound_names_get,
            csr_cn_lookup,
        )

        csr = _build_csr_b64(
            extra_sans=[x509.IPAddress(ipaddress.ip_address(address))],
        )
        identifiers = _identifiers_json(("ip", address))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True
        assert csr_cn_lookup(certificate.logger, csr) == address
        assert csr_bound_names_get(certificate.logger, csr) == {("ip", address)}

    @pytest.mark.parametrize("strict", [True, False])
    def test_066_mixed_tnauthlist_and_dns_order_binds_names(
        self, certificate, strict
    ) -> None:
        """A mixed TNAuthList+dns order binds the FQDN and the TNAuthList extension."""
        from acme2certifier.acme_srv.helpers.csr import csr_tnauthlist_extension_get

        certificate.config.tnauthlist_support = True
        certificate.config.csr_binding_strict = strict
        tnauthlist = x509.UnrecognizedExtension(
            x509.ObjectIdentifier("1.3.6.1.5.5.7.1.26"),
            b"\x30\x08\xa0\x06\x16\x04\x31\x32\x33\x34",
        )
        csr = _build_csr_b64(
            cn="ok.example", dns_sans=["ok.example"], extensions=[tnauthlist]
        )
        csr_foreign = _build_csr_b64(
            cn="payroll.corp.test",
            dns_sans=["payroll.corp.test"],
            extensions=[tnauthlist],
        )
        ext_value = csr_tnauthlist_extension_get(certificate.logger, csr)
        identifiers = json.dumps(
            [
                {"type": "dns", "value": "ok.example"},
                {"type": "TNAuthList", "value": ext_value},
            ]
        )
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True
            assert (
                certificate._validate_csr_against_order("cert1", csr_foreign) is False
            )

    @pytest.mark.parametrize("strict", [True, False])
    def test_067_tnauthlist_only_order_rejects_unbound_names(
        self, certificate, strict
    ) -> None:
        """A TNAuthList-only order cannot carry names that the order does not list."""
        from acme2certifier.acme_srv.helpers.csr import csr_tnauthlist_extension_get

        certificate.config.tnauthlist_support = True
        certificate.config.csr_binding_strict = strict
        tnauthlist = x509.UnrecognizedExtension(
            x509.ObjectIdentifier("1.3.6.1.5.5.7.1.26"),
            b"\x30\x08\xa0\x06\x16\x04\x31\x32\x33\x34",
        )
        csr_named = _build_csr_b64(
            cn="payroll.corp.test",
            dns_sans=["payroll.corp.test"],
            extensions=[tnauthlist],
        )
        csr_nameless = _build_csr_b64(extensions=[tnauthlist])
        ext_value = csr_tnauthlist_extension_get(certificate.logger, csr_named)
        identifiers = json.dumps([{"type": "TNAuthList", "value": ext_value}])
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr_named) is False
            assert (
                certificate._validate_csr_against_order("cert1", csr_nameless) is True
            )

    def test_068_tnauthlist_identifier_matches_only_tnauthlist_oid(
        self, certificate
    ) -> None:
        """A TNAuthList identifier matches extension 1.3.6.1.5.5.7.1.26 only."""
        from acme2certifier.acme_srv.helpers.csr import csr_extensions_get

        certificate.config.tnauthlist_support = True
        csr = _build_csr_b64(cn="ok.example", dns_sans=["ok.example"])
        san_value = csr_extensions_get(certificate.logger, csr)[0]
        identifiers = json.dumps(
            [
                {"type": "dns", "value": "ok.example"},
                {"type": "TNAuthList", "value": san_value},
            ]
        )
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_069_ca_basic_constraints_rejected(self, certificate) -> None:
        """A CSR asking for CA:TRUE fails finalize although its names match."""
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extensions=[
                x509.BasicConstraints(ca=True, path_length=None),
                _key_usage(key_cert_sign=True, crl_sign=True),
            ],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False
            with (
                patch.object(
                    certificate, "_validate_input_parameters", return_value={}
                ),
                patch.object(
                    certificate,
                    "_handle_enrollment_thread_execution",
                    return_value=(None, ""),
                ) as mock_enroll,
            ):
                error, detail = certificate.process_certificate_enrollment_request(
                    "cert1", csr, "order1"
                )
        assert error == "urn:ietf:params:acme:error:badCSR"
        assert detail == "CSR validation failed"
        mock_enroll.assert_not_called()

    @pytest.mark.parametrize("strict", [True, False])
    @pytest.mark.parametrize(
        "extension",
        [
            x509.BasicConstraints(ca=True, path_length=0),
            _key_usage(key_cert_sign=True),
            _key_usage(crl_sign=True),
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.OCSP_SIGNING]),
            x509.ExtendedKeyUsage(
                [
                    x509.ExtendedKeyUsageOID.SERVER_AUTH,
                    x509.ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE,
                ]
            ),
        ],
    )
    @pytest.mark.parametrize("critical", [True, False])
    def test_070_ca_extension_rejected(
        self, certificate, extension, strict, critical, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Every CA / OCSP responder extension alone fails finalize, in both modes."""
        certificate.config.csr_binding_strict = strict
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extensions=[extension],
            extensions_critical=critical,
        )
        with caplog.at_level(logging.WARNING, logger=certificate.logger.name):
            self._assert_csr_rejected(certificate, csr)
        assert "CSR requests extensions not covered by an ACME order" in caplog.text

    @pytest.mark.parametrize("strict", [True, False])
    def test_071_end_entity_extensions_still_allowed(self, certificate, strict) -> None:
        """Ordinary end-entity extensions still pass finalize."""
        certificate.config.csr_binding_strict = strict
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extensions=[
                x509.BasicConstraints(ca=False, path_length=None),
                _key_usage(key_encipherment=True),
                x509.ExtendedKeyUsage(
                    [
                        x509.ExtendedKeyUsageOID.SERVER_AUTH,
                        x509.ExtendedKeyUsageOID.CLIENT_AUTH,
                    ]
                ),
                x509.TLSFeature([x509.TLSFeatureType.status_request]),
            ],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True

    def test_072_tnauthlist_order_still_rejects_ca_extension(self, certificate) -> None:
        """The CA-extension reject is reached for TNAuthList orders too."""
        from acme2certifier.acme_srv.helpers.csr import csr_tnauthlist_extension_get

        certificate.config.tnauthlist_support = True
        tnauthlist = x509.UnrecognizedExtension(
            x509.ObjectIdentifier("1.3.6.1.5.5.7.1.26"),
            b"\x30\x08\xa0\x06\x16\x04\x31\x32\x33\x34",
        )
        csr_plain = _build_csr_b64(extensions=[tnauthlist])
        csr_ca = _build_csr_b64(
            extensions=[
                tnauthlist,
                x509.BasicConstraints(ca=True, path_length=None),
            ],
        )
        ext_value = csr_tnauthlist_extension_get(certificate.logger, csr_plain)
        identifiers = json.dumps([{"type": "TNAuthList", "value": ext_value}])
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr_plain) is True
            assert certificate._validate_csr_against_order("cert1", csr_ca) is False

    def test_073_extra_subject_attribute_rejected(self, certificate) -> None:
        """A subject O the order never authorized fails finalize."""
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extra_subject=[(NameOID.ORGANIZATION_NAME, "Victim Org")],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False
            with (
                patch.object(
                    certificate, "_validate_input_parameters", return_value={}
                ),
                patch.object(
                    certificate,
                    "_handle_enrollment_thread_execution",
                    return_value=(None, ""),
                ) as mock_enroll,
            ):
                error, detail = certificate.process_certificate_enrollment_request(
                    "cert1", csr, "order1"
                )
        assert error == "urn:ietf:params:acme:error:badCSR"
        assert detail == "CSR validation failed"
        mock_enroll.assert_not_called()

    def test_074_extra_subject_attribute_allowed_when_not_strict(
        self, certificate
    ) -> None:
        """csr_subject_strict False lets extra subject attributes through."""
        certificate.config.csr_subject_strict = False
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extra_subject=[(NameOID.ORGANIZATION_NAME, "Victim Org")],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True

    @pytest.mark.parametrize("subject_strict", [True, False])
    def test_075_extra_cn_still_rejected_when_subject_not_strict(
        self, certificate, subject_strict
    ) -> None:
        """The extra-CN reject does not depend on csr_subject_strict."""
        certificate.config.csr_subject_strict = subject_strict
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extra_cns=["evil.example"],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    @pytest.mark.parametrize("subject_strict", [True, False])
    def test_076_subject_email_still_rejected_when_subject_not_strict(
        self, certificate, subject_strict
    ) -> None:
        """The subject e-mail reject does not depend on csr_subject_strict."""
        certificate.config.csr_subject_strict = subject_strict
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            subject_emails=["ceo@victim.example"],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_077_eab_subject_profile_allows_extra_attribute(self, certificate) -> None:
        """An EAB subject whitelist skips the strict subject-attribute reject."""
        certificate.eab_profiling = True
        handler = MagicMock()
        handler.__enter__.return_value = handler
        handler.__exit__.return_value = False
        handler.eab_profile_get.return_value = {
            "subject": {"organizationName": "Victim Org"}
        }
        certificate.eab_handler_class = MagicMock(return_value=handler)
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extra_subject=[(NameOID.ORGANIZATION_NAME, "Victim Org")],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is True

    def test_078_eab_subject_profile_lookup_failure_rejects_extra_attribute(
        self, certificate
    ) -> None:
        """A failed EAB subject-profile lookup keeps the strict reject."""
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        certificate.eab_profiling = True
        certificate.eab_handler_class = MagicMock()
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extra_subject=[(NameOID.ORGANIZATION_NAME, "Victim Org")],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with (
            patch.object(
                certificate,
                "_get_certificate_info",
                return_value={"order": "order1"},
            ),
            patch.object(
                certificate,
                "_eab_cahandler_profile",
                side_effect=EabProfileLookupError("missing kid"),
            ),
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    def test_079_legacy_non_strict_still_rejects_extra_subject_attribute(
        self, certificate
    ) -> None:
        """The extra subject-attribute reject is independent of csr_binding_strict."""
        certificate.config.csr_binding_strict = False
        csr = _build_csr_b64(
            cn="ok.example",
            dns_sans=["ok.example"],
            extra_subject=[(NameOID.ORGANIZATION_NAME, "Victim Org")],
        )
        identifiers = _identifiers_json(("dns", "ok.example"))
        with patch.object(
            certificate,
            "_get_certificate_info",
            return_value={"order": "order1"},
        ):
            certificate.repository.order_lookup.return_value = {
                "identifiers": identifiers,
            }
            assert certificate._validate_csr_against_order("cert1", csr) is False

    @pytest.mark.parametrize("value", [None, b"\x05\x00"], ids=["empty-set", "null"])
    def test_080_invalid_extension_request(self, certificate, value) -> None:
        """A signed request with an empty or non-Extensions value fails closed."""
        from cryptography.hazmat.primitives.asymmetric import padding
        from pyasn1.codec.der import decoder, encoder
        from pyasn1_modules import rfc2986

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        valid = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ok.example")])
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("ok.example")]), False
            )
            .sign(key, hashes.SHA256())
        )
        request, _ = decoder.decode(
            valid.public_bytes(serialization.Encoding.DER),
            asn1Spec=rfc2986.CertificationRequest(),
        )
        info = request["certificationRequestInfo"]
        attribute = info["attributes"][0]
        assert str(attribute["type"]) == "1.2.840.113549.1.9.14"
        attribute["values"].clear()
        if value is not None:
            attribute["values"][0] = value
        signature = key.sign(encoder.encode(info), padding.PKCS1v15(), hashes.SHA256())
        request["signature"] = request["signature"].fromOctetString(signature)
        csr = base64.b64encode(encoder.encode(request)).decode()

        self._assert_csr_rejected(certificate, csr)

    def test_081_lazy_extension_parser_panic(self, certificate) -> None:
        """Simulate PyO3 panicking on first access to the loaded CSR extensions."""
        from unittest.mock import PropertyMock

        panic = type("PanicException", (BaseException,), {"__module__": "pyo3_runtime"})
        parsed = MagicMock()
        type(parsed).extensions = PropertyMock(side_effect=panic)
        with patch("acme2certifier.acme_srv.helpers.csr.csr_load", return_value=parsed):
            self._assert_csr_rejected(certificate, "Y3Ny")


class TestClientHeaderParameterGate:
    """Client-selected CA template/profile via header_info without allowlist."""

    def test_037_empty_allowlist_ignored_without_ack(self) -> None:
        logger = logging.getLogger("test_hardening_header_param")
        with patch.dict(os.environ, {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            with patch.object(logger, "warning") as mock_warn:
                result = client_header_parameter_decide(
                    logger, "template", "Privileged", [], "WebServer"
                )
        assert result == "WebServer"
        mock_warn.assert_called_once()

    def test_038_empty_allowlist_permitted_with_ack(self) -> None:
        logger = logging.getLogger("test_hardening_header_param")
        with patch.dict(os.environ, {SECURITY_DISABLE_ACK_ENV: "1"}, clear=False):
            with patch.object(logger, "critical") as mock_crit:
                result = client_header_parameter_decide(
                    logger, "template", "Privileged", [], "WebServer"
                )
        assert result == "Privileged"
        mock_crit.assert_called_once()

    def test_039_nonempty_allowlist_applies_listed_value(self) -> None:
        logger = logging.getLogger("test_hardening_header_param")
        result = client_header_parameter_decide(
            logger, "template", "WebServer", ["WebServer", "User"], "User"
        )
        assert result == "WebServer"

    def test_040_nonempty_allowlist_ignores_unlisted_value(self) -> None:
        logger = logging.getLogger("test_hardening_header_param")
        with patch.object(logger, "warning") as mock_warn:
            result = client_header_parameter_decide(
                logger, "template", "Privileged", ["WebServer", "User"], "User"
            )
        assert result == "User"
        mock_warn.assert_called_once()

    def test_041_header_info_path_ignores_without_ack(self) -> None:
        from acme2certifier.acme_srv.helpers.eab import eab_profile_header_info_check

        cahandler = MagicMock()
        cahandler.eab_profiling = False
        cahandler.profiles = None
        cahandler.header_info_field = "HTTP_X_TEMPLATE"
        cahandler.allowed_templates = []
        cahandler.template = "WebServer"
        logger = logging.getLogger("test_hardening_header_param")
        with patch.dict(os.environ, {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            with patch(
                "acme2certifier.acme_srv.helpers.eab.header_value_allowlist_resolve",
                return_value=[],
            ):
                with patch(
                    "acme2certifier.acme_srv.helpers.eab.header_info_lookup",
                    return_value="Privileged",
                ):
                    err = eab_profile_header_info_check(
                        logger, cahandler, "csr", "template"
                    )
        assert err is None
        assert cahandler.template == "WebServer"

    def test_042_empty_client_value_keeps_default(self) -> None:
        logger = logging.getLogger("test_hardening_header_param")
        result = client_header_parameter_decide(
            logger, "template", None, ["WebServer"], "WebServer"
        )
        assert result == "WebServer"
        result_empty = client_header_parameter_decide(
            logger, "template", "", ["WebServer"], "WebServer"
        )
        assert result_empty == "WebServer"


class TestEabProfileDenylist:
    def test_043_exact_and_suffix_denied(self) -> None:
        from acme2certifier.acme_srv.helpers.security_gate import (
            eab_profile_attr_denied,
        )

        assert eab_profile_attr_denied("ca_bundle") is True
        assert eab_profile_attr_denied("acme_url") is False
        assert eab_profile_attr_denied("acme_keypath") is True
        assert eab_profile_attr_denied("acme_keyfile") is False
        assert eab_profile_attr_denied("eab_handler") is True
        assert eab_profile_attr_denied("config_dic") is True
        assert eab_profile_attr_denied("api_host") is False
        assert eab_profile_attr_denied("api_user") is False
        assert eab_profile_attr_denied("vault_path") is False
        assert eab_profile_attr_denied("profile_id") is False
        assert eab_profile_attr_denied("dns_update_script") is True
        assert eab_profile_attr_denied("acme_sh_script") is True
        assert eab_profile_attr_denied("acme_sh_shell") is True
        assert eab_profile_attr_denied("dns_update_script_variables") is True
        assert eab_profile_attr_denied("krb5_kinit_path") is True

    def test_044_path_under_base(self) -> None:
        from acme2certifier.acme_srv.helpers.security_gate import (
            eab_profile_path_under_base,
        )

        logger = logging.getLogger("test_hardening_eab_path")
        base = "/var/www/acme2certifier/volume/acme"
        assert (
            eab_profile_path_under_base(
                logger, "acme_keyfile", f"{base}/host.json", base
            )
            is True
        )
        assert (
            eab_profile_path_under_base(logger, "acme_keyfile", "rel/host.json", base)
            is True
        )
        assert (
            eab_profile_path_under_base(logger, "acme_keyfile", "/etc/passwd", base)
            is False
        )
        assert (
            eab_profile_path_under_base(
                logger, "acme_keyfile", f"{base}/../outside.json", base
            )
            is False
        )
        assert (
            eab_profile_path_under_base(logger, "acme_keyfile", f"{base}/x", None)
            is False
        )
        assert eab_profile_path_under_base(logger, "acme_keyfile", "", base) is False

    def test_045_path_under_base_oserror(self) -> None:
        """eab_profile_path_under_base returns False when realpath raises"""
        from acme2certifier.acme_srv.helpers.security_gate import (
            eab_profile_path_under_base,
        )

        logger = logging.getLogger("test_a2c")
        with patch(
            "acme2certifier.acme_srv.helpers.security_gate.os.path.realpath",
            side_effect=OSError("boom"),
        ):
            with patch.object(logger, "warning") as mock_warn:
                result = eab_profile_path_under_base(
                    logger,
                    "acme_keyfile",
                    "/var/www/acme2certifier/volume/acme/x.json",
                    "/var/www/acme2certifier/volume/acme",
                )
        assert result is False
        mock_warn.assert_called()
        assert "path check failed" in mock_warn.call_args[0][0]

    def test_046_string_check_skips_denied_attr(self) -> None:
        from acme2certifier.acme_srv.helpers.eab import eab_profile_string_check

        class _Handler:
            ca_bundle = True
            api_user = "default"
            dns_update_script = "/opt/update.sh"
            acme_keyfile = "default.json"
            acme_keypath = "/var/www/acme2certifier/volume/acme"

        cahandler = _Handler()
        logger = logging.getLogger("test_hardening_eab_deny")
        with patch.object(logger, "warning") as mock_warn:
            eab_profile_string_check(logger, cahandler, "ca_bundle", "False")
            eab_profile_string_check(logger, cahandler, "api_user", "kid_user")
            eab_profile_string_check(
                logger, cahandler, "dns_update_script", "/tmp/evil.sh"
            )
            eab_profile_string_check(
                logger,
                cahandler,
                "acme_keyfile",
                "/etc/passwd",
            )
            eab_profile_string_check(
                logger,
                cahandler,
                "acme_keyfile",
                "/var/www/acme2certifier/volume/acme/ok.json",
            )
        assert cahandler.ca_bundle is True
        assert cahandler.api_user == "kid_user"
        assert cahandler.dns_update_script == "/opt/update.sh"
        assert cahandler.acme_keyfile == ("/var/www/acme2certifier/volume/acme/ok.json")
        assert mock_warn.call_count >= 3

    def test_047_bool_entry_skips_denied_attr(self) -> None:
        """JSON bool profile values must honor eab_profile_attr_denied()."""
        from acme2certifier.acme_srv.helpers.eab import _eab_profile_entry_check

        class _Handler:
            ca_bundle = True
            verify = True
            ssl_verify = True
            eab_profiling = True
            allow_shortname_from_fqdn = False

        cahandler = _Handler()
        logger = logging.getLogger("test_hardening_eab_deny_bool")
        eab_handler = MagicMock()
        with patch.object(logger, "warning") as mock_warn:
            for key in ("ca_bundle", "verify", "ssl_verify", "eab_profiling"):
                assert (
                    _eab_profile_entry_check(
                        logger, cahandler, eab_handler, "csr", key, False
                    )
                    is None
                )
            assert (
                _eab_profile_entry_check(
                    logger,
                    cahandler,
                    eab_handler,
                    "csr",
                    "allow_shortname_from_fqdn",
                    True,
                )
                is None
            )
        assert cahandler.ca_bundle is True
        assert cahandler.verify is True
        assert cahandler.ssl_verify is True
        assert cahandler.eab_profiling is True
        assert cahandler.allow_shortname_from_fqdn is True
        assert mock_warn.call_count == 4

    def test_048_list_check_skips_denied_attr(self) -> None:
        from acme2certifier.acme_srv.helpers.eab import eab_profile_list_check

        class _Handler:
            verify = True
            profile_id = "default"

        cahandler = _Handler()
        logger = logging.getLogger("test_hardening_eab_deny_list")
        eab_handler = MagicMock()
        with patch(
            "acme2certifier.acme_srv.helpers.eab.client_parameter_validate",
            return_value=("p1", None),
        ) as mock_validate:
            with patch.object(logger, "warning") as mock_warn:
                assert (
                    eab_profile_list_check(
                        logger,
                        cahandler,
                        eab_handler,
                        "csr",
                        "verify",
                        ["False"],
                    )
                    is None
                )
                assert (
                    eab_profile_list_check(
                        logger,
                        cahandler,
                        eab_handler,
                        "csr",
                        "profile_id",
                        ["p1", "p2"],
                    )
                    is None
                )
        assert cahandler.verify is True
        assert cahandler.profile_id == "p1"
        mock_warn.assert_called_once()
        mock_validate.assert_called_once()

    def test_049_list_check_acme_keyfile_outside_keypath(self) -> None:
        """eab_profile_list_check ignores acme_keyfile outside acme_keypath"""
        from acme2certifier.acme_srv.helpers.eab import eab_profile_list_check

        class _Handler:
            acme_keyfile = "default.json"
            acme_keypath = "/var/www/acme2certifier/volume/acme"

        cahandler = _Handler()
        logger = logging.getLogger("test_a2c")
        with patch(
            "acme2certifier.acme_srv.helpers.eab.client_parameter_validate",
            return_value=("/etc/passwd", None),
        ):
            result = eab_profile_list_check(
                logger,
                cahandler,
                MagicMock(),
                "csr",
                "acme_keyfile",
                ["/etc/passwd"],
            )
        assert result is None
        assert cahandler.acme_keyfile == "default.json"

    def test_050_path_resolve(self, tmp_path, monkeypatch) -> None:
        """Relative values keep a cwd path under base, otherwise join to base."""
        from acme2certifier.acme_srv.helpers.security_gate import (
            eab_profile_path_resolve,
        )

        base = tmp_path / "keys"
        base.mkdir()
        monkeypatch.chdir(tmp_path)
        assert eab_profile_path_resolve("partner.json", str(base)) == str(
            base / "partner.json"
        )
        assert eab_profile_path_resolve(
            "keys/partner.json", str(base)
        ) == os.path.abspath("keys/partner.json")
        abs_path = str(base / "abs.json")
        assert eab_profile_path_resolve(abs_path, str(base)) == abs_path

    def test_051_string_check_acme_keyfile_relative(
        self, tmp_path, monkeypatch
    ) -> None:
        """eab_profile_string_check stores the acme_keyfile path that was checked."""
        from acme2certifier.acme_srv.helpers.eab import eab_profile_string_check

        base = tmp_path / "keys"
        base.mkdir()
        monkeypatch.chdir(tmp_path)

        class _Handler:
            acme_keyfile = "default.json"
            acme_keypath = str(base)

        cahandler = _Handler()
        logger = logging.getLogger("test_a2c")
        eab_profile_string_check(logger, cahandler, "acme_keyfile", "partner.json")
        assert cahandler.acme_keyfile == str(base / "partner.json")
        eab_profile_string_check(logger, cahandler, "acme_keyfile", "keys/partner.json")
        assert cahandler.acme_keyfile == os.path.abspath("keys/partner.json")
        eab_profile_string_check(logger, cahandler, "acme_keyfile", "outside/hq.json")
        assert cahandler.acme_keyfile == str(base / "outside" / "hq.json")

    def test_052_list_check_acme_keyfile_relative(self, tmp_path, monkeypatch) -> None:
        """eab_profile_list_check stores a relative acme_keyfile under acme_keypath."""
        from acme2certifier.acme_srv.helpers.eab import eab_profile_list_check

        base = tmp_path / "keys"
        base.mkdir()
        monkeypatch.chdir(tmp_path)

        class _Handler:
            acme_keyfile = "default.json"
            acme_keypath = str(base)

        cahandler = _Handler()
        logger = logging.getLogger("test_a2c")
        with patch(
            "acme2certifier.acme_srv.helpers.eab.client_parameter_validate",
            return_value=("partner.json", None),
        ):
            result = eab_profile_list_check(
                logger,
                cahandler,
                MagicMock(),
                "csr",
                "acme_keyfile",
                ["partner.json"],
            )
        assert result is None
        assert cahandler.acme_keyfile == str(base / "partner.json")

    def test_053_path_resolve_falls_back_when_realpath_fails(
        self, tmp_path, monkeypatch
    ) -> None:
        """A realpath/commonpath failure joins the relative path to base."""
        from acme2certifier.acme_srv.helpers.security_gate import (
            eab_profile_path_resolve,
        )

        base = tmp_path / "keys"
        base.mkdir()
        monkeypatch.chdir(tmp_path)
        with patch(
            "acme2certifier.acme_srv.helpers.security_gate.os.path.commonpath",
            side_effect=ValueError("mixed"),
        ):
            assert eab_profile_path_resolve("partner.json", str(base)) == str(
                base / "partner.json"
            )


# BasicConstraints with cA omitted (FALSE) but pathLenConstraint 0 - invalid per
# RFC 5280, rejected by cryptography, but sent by e.g. FortiGate in tls-alpn-01
_ILLEGAL_BASIC_CONSTRAINTS_DER = b"\x30\x03\x02\x01\x00"


def _tls_alpn_test_cert_pem(
    digest: bytes, *, critical: bool = True, illegal_basic_constraints: bool = False
) -> str:
    """Build a short-lived self-signed cert with id-pe-acmeIdentifier."""
    from datetime import datetime, timedelta, timezone

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    oid = x509.ObjectIdentifier("1.3.6.1.5.5.7.1.31")
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("example.com")]),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(oid, b"\x04\x20" + digest),
            critical=critical,
        )
    )
    if illegal_basic_constraints:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier("2.5.29.19"), _ILLEGAL_BASIC_CONSTRAINTS_DER
            ),
            critical=True,
        )
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class TestTlsAlpnExtensionCheck:
    def test_049_critical_oid_match(self) -> None:
        from acme2certifier.acme_srv.helpers.certificates import (
            cert_acme_tls_alpn_extension_ok,
        )

        digest = b"\xab" * 32
        pem = _tls_alpn_test_cert_pem(digest, critical=True)
        logger = logging.getLogger("test_hardening_tls_alpn")
        assert (
            cert_acme_tls_alpn_extension_ok(logger, pem, digest.hex(), recode=False)
            is True
        )

    def test_050_non_critical_rejected(self) -> None:
        from acme2certifier.acme_srv.helpers.certificates import (
            cert_acme_tls_alpn_extension_ok,
        )

        digest = b"\xcd" * 32
        pem = _tls_alpn_test_cert_pem(digest, critical=False)
        logger = logging.getLogger("test_hardening_tls_alpn")
        assert (
            cert_acme_tls_alpn_extension_ok(logger, pem, digest.hex(), recode=False)
            is False
        )

    def test_051_wrong_digest_rejected(self) -> None:
        from acme2certifier.acme_srv.helpers.certificates import (
            cert_acme_tls_alpn_extension_ok,
        )

        digest = b"\x11" * 32
        pem = _tls_alpn_test_cert_pem(digest, critical=True)
        logger = logging.getLogger("test_hardening_tls_alpn")
        assert (
            cert_acme_tls_alpn_extension_ok(logger, pem, ("22" * 32), recode=False)
            is False
        )

    def test_052_illegal_basic_constraints_match(self) -> None:
        """ASN.1 fallback accepts cert with CA:FALSE + pathlen (FortiGate)"""
        from acme2certifier.acme_srv.helpers.certificates import (
            cert_acme_tls_alpn_extension_ok,
        )

        digest = b"\x33" * 32
        pem = _tls_alpn_test_cert_pem(
            digest, critical=True, illegal_basic_constraints=True
        )
        logger = logging.getLogger("test_hardening_tls_alpn")
        assert (
            cert_acme_tls_alpn_extension_ok(logger, pem, digest.hex(), recode=False)
            is True
        )

    def test_053_illegal_basic_constraints_wrong_digest(self) -> None:
        """ASN.1 fallback still rejects a wrong digest"""
        from acme2certifier.acme_srv.helpers.certificates import (
            cert_acme_tls_alpn_extension_ok,
        )

        digest = b"\x44" * 32
        pem = _tls_alpn_test_cert_pem(
            digest, critical=True, illegal_basic_constraints=True
        )
        logger = logging.getLogger("test_hardening_tls_alpn")
        assert (
            cert_acme_tls_alpn_extension_ok(logger, pem, "55" * 32, recode=False)
            is False
        )

    def test_054_illegal_basic_constraints_non_critical(self) -> None:
        """ASN.1 fallback still rejects a non-critical acmeIdentifier"""
        from acme2certifier.acme_srv.helpers.certificates import (
            cert_acme_tls_alpn_extension_ok,
        )

        digest = b"\x66" * 32
        pem = _tls_alpn_test_cert_pem(
            digest, critical=False, illegal_basic_constraints=True
        )
        logger = logging.getLogger("test_hardening_tls_alpn")
        assert (
            cert_acme_tls_alpn_extension_ok(logger, pem, digest.hex(), recode=False)
            is False
        )

    def test_055_illegal_basic_constraints_san(self) -> None:
        """cert_san_get falls back to ASN.1 for CA:FALSE + pathlen"""
        from acme2certifier.acme_srv.helpers.certificates import cert_san_get

        pem = _tls_alpn_test_cert_pem(
            b"\x77" * 32, critical=True, illegal_basic_constraints=True
        )
        logger = logging.getLogger("test_hardening_tls_alpn")
        assert cert_san_get(logger, pem, recode=False) == ["DNS:example.com"]

    def test_056_extension_missing(self) -> None:
        from acme2certifier.acme_srv.helpers.certificates import (
            cert_acme_tls_alpn_extension_ok,
        )
        from datetime import datetime, timedelta, timezone

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")])
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
        )
        pem = (
            builder.sign(key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
            .decode()
        )
        logger = logging.getLogger("test_a2c")
        with patch.object(logger, "warning") as mock_warn:
            assert (
                cert_acme_tls_alpn_extension_ok(logger, pem, "ab" * 32, recode=False)
                is False
            )
        assert any(
            "id-pe-acmeIdentifier extension not found" in str(c)
            for c in mock_warn.call_args_list
        )

    def test_057_extension_parse_error(self) -> None:
        from acme2certifier.acme_srv.helpers.certificates import (
            cert_acme_tls_alpn_extension_ok,
        )

        logger = logging.getLogger("test_a2c")
        with patch(
            "acme2certifier.acme_srv.helpers.certificates.cert_load",
            side_effect=ValueError("bad cert"),
        ):
            with patch.object(logger, "warning") as mock_warn:
                assert (
                    cert_acme_tls_alpn_extension_ok(
                        logger, "pem", "ab" * 32, recode=False
                    )
                    is False
                )
        assert any(
            "failed to parse ACME identifier extension" in str(c)
            for c in mock_warn.call_args_list
        )

    def test_058_invalid_digest_hex(self) -> None:
        from acme2certifier.acme_srv.helpers.certificates import (
            cert_acme_tls_alpn_extension_ok,
        )

        digest = b"\xab" * 32
        pem = _tls_alpn_test_cert_pem(digest, critical=True)
        logger = logging.getLogger("test_a2c")
        with patch.object(logger, "warning") as mock_warn:
            assert (
                cert_acme_tls_alpn_extension_ok(logger, pem, "not-hex", recode=False)
                is False
            )
        assert any(
            "invalid expected digest hex" in str(c) for c in mock_warn.call_args_list
        )

    def test_059_digest_wrong_length(self) -> None:
        from acme2certifier.acme_srv.helpers.certificates import (
            cert_acme_tls_alpn_extension_ok,
        )

        digest = b"\xab" * 32
        pem = _tls_alpn_test_cert_pem(digest, critical=True)
        logger = logging.getLogger("test_a2c")
        with patch.object(logger, "warning") as mock_warn:
            assert (
                cert_acme_tls_alpn_extension_ok(logger, pem, "ab" * 16, recode=False)
                is False
            )
        assert any(
            "expected digest must be 32 bytes" in str(c)
            for c in mock_warn.call_args_list
        )

    def test_060_extension_value_unreadable(self) -> None:
        from acme2certifier.acme_srv.helpers.certificates import (
            cert_acme_tls_alpn_extension_ok,
            ACME_TLS_ALPN_OID,
        )

        class _BadValue:
            def public_bytes(self):
                raise RuntimeError("no bytes")

        class _Ext:
            critical = True
            value = _BadValue()

        class _Cert:
            class extensions:
                @staticmethod
                def get_extension_for_oid(oid):
                    assert oid == ACME_TLS_ALPN_OID
                    return _Ext()

        logger = logging.getLogger("test_a2c")
        with patch(
            "acme2certifier.acme_srv.helpers.certificates.cert_load",
            return_value=_Cert(),
        ):
            with patch.object(logger, "warning") as mock_warn:
                assert (
                    cert_acme_tls_alpn_extension_ok(
                        logger, "pem", "ab" * 32, recode=False
                    )
                    is False
                )
        assert any(
            "cannot read ACME identifier extension value" in str(c)
            for c in mock_warn.call_args_list
        )


class TestEnrollmentCertificateBinding:
    """CSR keyed lookups resolve to the certificate that is being enrolled."""

    CSR = "shared_csr"

    @pytest.fixture
    def shared_csr_logger(self, tmp_path) -> Iterable[logging.Logger]:
        """One CSR stored by two EAB kids; the foreign kid's row is the older one."""
        from acme2certifier.dbhandlers.wsgi_handler import DBstore

        logger = logging.getLogger("test_hardening_enrollment_binding")
        db_name = str(tmp_path / "acme_test.db")
        dbstore = DBstore(False, logger, db_name)
        for owner in ("foreign", "own"):
            dbstore.account_add(
                {
                    "name": f"{owner}_account",
                    "alg": "alg",
                    "jwk": json.dumps({"key": owner}),
                    "contact": "contact",
                    "eab_kid": f"{owner}_kid",
                }
            )
            dbstore.order_add(
                {
                    "name": f"{owner}_order",
                    "identifiers": "identifiers",
                    "account": f"{owner}_account",
                    "status": 4,
                    "expires": "25",
                    "profile": f"{owner}_profile",
                }
            )
            dbstore.order_update({"name": f"{owner}_order", "cahandler": f"{owner}_ca"})
            dbstore.certificate_add(
                {
                    "name": f"{owner}_cert",
                    "csr": self.CSR,
                    "order": f"{owner}_order",
                    "header_info": json.dumps({"owner": owner}),
                }
            )
        db_module = MagicMock()
        db_module.DBstore.side_effect = lambda *_args, **_kwargs: DBstore(
            False, logger, db_name
        )
        with patch.dict(
            "sys.modules", {"acme2certifier.acme_srv.db_handler": db_module}
        ):
            yield logger

    @staticmethod
    def _eab_handler(logger: logging.Logger):
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileMixin

        class _EabHandler(EabProfileMixin):
            def key_file_load(self):
                return {
                    "foreign_kid": {"cahandler_name": "foreign_ca"},
                    "own_kid": {
                        "cahandler_name": "own_ca",
                        "cahandler": {"subject": {"organizationName": "Own"}},
                    },
                }

        handler = _EabHandler()
        handler.logger = logger
        return handler

    def test_061_eab_kid_of_enrolled_certificate(self, shared_csr_logger) -> None:
        """the enrolling account's kid profile is used, not the first CSR match"""
        from acme2certifier.acme_srv.helpers.config import (
            enrollment_certificate_reset,
            enrollment_certificate_set,
        )

        eab_handler = self._eab_handler(shared_csr_logger)
        # unbound, the CSR leads to the older row of the other kid
        assert eab_handler.eab_kid_get(self.CSR) == "foreign_kid"

        token = enrollment_certificate_set("own_cert", shared_csr_logger)
        try:
            assert eab_handler.eab_kid_get(self.CSR) == "own_kid"
            assert eab_handler.eab_profile_get(self.CSR) == {
                "subject": {"organizationName": "Own"}
            }
            assert eab_handler.cahandler_name_get(self.CSR) == "own_ca"
        finally:
            enrollment_certificate_reset(token, shared_csr_logger)

    def test_062_order_hints_of_enrolled_certificate(self, shared_csr_logger) -> None:
        """ACME profile, stored CA handler and header_info are the own order's"""
        from acme2certifier.acme_srv.helpers.config import (
            cahandler_lookup,
            enrollment_certificate_reset,
            enrollment_certificate_set,
            profile_lookup,
        )
        from acme2certifier.acme_srv.helpers.network import header_info_get

        token = enrollment_certificate_set("own_cert", shared_csr_logger)
        try:
            assert profile_lookup(shared_csr_logger, self.CSR) == "own_profile"
            assert cahandler_lookup(shared_csr_logger, csr=self.CSR) == "own_ca"
            assert header_info_get(shared_csr_logger, self.CSR) == [
                {"id": 2, "name": "own_cert", "header_info": '{"owner": "own"}'}
            ]
        finally:
            enrollment_certificate_reset(token, shared_csr_logger)

    def test_063_unknown_enrolled_certificate_is_not_guessed(
        self, shared_csr_logger
    ) -> None:
        """a bound certificate without a row is not replaced by a CSR match"""
        from acme2certifier.acme_srv.helpers.config import (
            cahandler_lookup,
            enrollment_certificate_reset,
            enrollment_certificate_set,
            profile_lookup,
        )
        from acme2certifier.acme_srv.helpers.network import header_info_get

        token = enrollment_certificate_set("unknown_cert", shared_csr_logger)
        try:
            eab_handler = self._eab_handler(shared_csr_logger)
            from acme2certifier.acme_srv.helpers.eab_profile import (
                EabProfileLookupError,
            )

            with pytest.raises(EabProfileLookupError):
                eab_handler.eab_kid_get(self.CSR)
            assert profile_lookup(shared_csr_logger, self.CSR) is None
            assert cahandler_lookup(shared_csr_logger, csr=self.CSR) is None
            assert header_info_get(shared_csr_logger, self.CSR) == []
        finally:
            enrollment_certificate_reset(token, shared_csr_logger)


class TestEabStoreLookupFailure:
    """An unreachable EAB store must not trigger invalid_eabkid_deactivate."""

    @pytest.fixture
    def message(self):
        config_dic = configparser.ConfigParser(interpolation=None)
        config_dic["EABhandler"] = {
            "eab_handler_module": "acme2certifier.eabhandlers.hashicorp_vault_handler",
            "invalid_eabkid_deactivate": "True",
            "vault_url": "http://vault:8200",
            "vault_token": "token",
            "request_retries": "0",
            "cache_ttl": "0",
        }
        from acme2certifier.acme_srv.message import Message

        logger = logging.getLogger("test_hardening_eab_store")
        with (
            patch("acme2certifier.acme_srv.message.DBstore"),
            patch("acme2certifier.acme_srv.message.Nonce"),
            patch(
                "acme2certifier.eabhandlers.hashicorp_vault_handler.load_config",
                return_value=config_dic,
            ),
        ):
            message = Message(False, "http://srv", logger, config_dic=config_dic)
            message.repo = MagicMock()
            message.repo.account_lookup.return_value = {"eab_kid": "keyid_00"}
            yield message

    @pytest.mark.parametrize(
        "vault_response",
        [
            (503, {"errors": ["Vault is sealed"]}),
            (403, {"errors": ["permission denied"]}),
            (429, {"errors": ["rate limit quota exceeded"]}),
            (404, {"errors": ["no handler for route"]}),
            (404, "no json"),
            (500, "connection refused"),
        ],
    )
    def test_064_store_failure_rejects_without_deactivation(
        self, message, vault_response
    ) -> None:
        assert message.config.invalid_eabkid_deactivate is True
        with patch(
            "acme2certifier.eabhandlers.hashicorp_vault_handler.ca_api_request",
            return_value=vault_response,
        ):
            assert message._check_and_handle_invalid_eab_credentials("acct") is None
        message.repo.account_update.assert_not_called()

    def test_065_removed_kid_still_deactivates(self, message) -> None:
        with patch(
            "acme2certifier.eabhandlers.hashicorp_vault_handler.ca_api_request",
            return_value=(404, {"errors": []}),
        ):
            assert message._check_and_handle_invalid_eab_credentials("acct") is None
        message.repo.account_update.assert_called_once()
        data_dic = message.repo.account_update.call_args.args[0]
        assert data_dic["name"] == "acct"
        assert data_dic["status_id"] == 7

    def test_066_known_kid_is_accepted(self, message) -> None:
        with patch(
            "acme2certifier.eabhandlers.hashicorp_vault_handler.ca_api_request",
            return_value=(200, {"data": {"data": {"value": "bWFjXzAw"}}}),
        ):
            assert message._check_and_handle_invalid_eab_credentials("acct") == "acct"
        message.repo.account_update.assert_not_called()


class TestStoredCahandlerLookup:
    """Revocation reaches the CA handler stored for the certificate, or no handler."""

    @pytest.fixture
    def certificate(self):
        logging.basicConfig(level=logging.CRITICAL)
        logger = logging.getLogger("test_hardening_cahandler_lookup")
        from acme2certifier.acme_srv.certificate import Certificate

        cert = Certificate(debug=True, srv_name="http://srv", logger=logger)
        cert.repository = MagicMock()
        cert.cahandler_registry = MagicMock()
        cert.cahandler = MagicMock()
        cert.err_msg_dic = {
            "serverinternal": "urn:ietf:params:acme:error:serverInternal",
        }
        yield cert

    def test_067_revocation_lookup_failure_uses_no_handler(self, certificate) -> None:
        certificate._validate_revocation_request = MagicMock(return_value=(200, None))
        models_mock = MagicMock()
        models_mock.DBstore.return_value.certificates_search.side_effect = Exception(
            "db fail"
        )
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        with patch.dict("sys.modules", modules):
            result = certificate._process_certificate_revocation(
                "account1", {"certificate": "certraw"}
            )
        assert result == (500, "urn:ietf:params:acme:error:serverInternal", None)
        certificate.cahandler_registry.resolve.assert_not_called()
        certificate.cahandler.assert_not_called()

    def test_068_wsgi_large_certificate_stored_handler_found(self, tmp_path) -> None:
        from acme2certifier.acme_srv.helpers.config import cahandler_lookup
        from acme2certifier.dbhandlers.wsgi_handler import DBstore

        logger = logging.getLogger("test_hardening_cahandler_lookup")
        dbstore = DBstore(False, logger, str(tmp_path / "acme_test.db"))
        dbstore.account_add(
            {"alg": "alg1", "jwk": '{"key": "val"}', "contact": "c1", "name": "acc1"}
        )
        dbstore.order_add(
            {
                "name": "order1",
                "identifiers": "identifiers",
                "account": "acc1",
                "status": 1,
                "expires": "25",
            }
        )
        dbstore.order_update({"name": "order1", "cahandler": "lab"})
        # longer than the LIKE pattern SQLite is willing to evaluate
        cert_raw = "A" * 50004
        dbstore.certificate_add({"name": "cert1", "csr": "csr1", "order": "order1"})
        dbstore.certificate_add({"name": "cert1", "cert": "cert", "cert_raw": cert_raw})

        models_mock = MagicMock()
        models_mock.DBstore.return_value = dbstore
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        with patch.dict("sys.modules", modules):
            assert cahandler_lookup(logger, cert_raw=cert_raw) == "lab"
            assert cahandler_lookup(logger, csr="csr1") == "lab"
            assert cahandler_lookup(logger, csr="CSR_") is None


class _NamedListHandler:
    """CA handler without its own allowed_domainlist."""

    last_enroll_csr = None

    def __init__(self, debug: bool, logger: logging.Logger) -> None:
        self.debug = debug
        self.logger = logger

    def __enter__(self) -> "_NamedListHandler":
        return self

    def __exit__(self, *args: object) -> bool:
        return False

    def enroll(self, csr: str):
        type(self).last_enroll_csr = csr
        return (None, "cert", "raw", None)


class _OwnListHandler(_NamedListHandler):
    """Handler that already applies allowed_domainlist itself."""

    def __init__(self, debug: bool, logger: logging.Logger) -> None:
        super().__init__(debug, logger)
        self.allowed_domainlist = []


class TestNamedCahandlerAllowedDomainlist:
    """Named [CAhandler:<name>] allowed_domainlist is enforced at enrollment."""

    SECTION = "CAhandler:corp-est"
    ALLOWED = '["*.corp.example"]'

    @pytest.fixture
    def certificate(self):
        logging.basicConfig(level=logging.CRITICAL)
        logger = logging.getLogger("test_hardening_named_domainlist")
        from acme2certifier.acme_srv.certificate import Certificate

        models_mock = MagicMock()
        with patch.dict(
            "sys.modules", {"acme2certifier.acme_srv.db_handler": models_mock}
        ):
            cert = Certificate(debug=True, srv_name="http://srv", logger=logger)

        def _passthrough_rewrite(
            error, certificate, certificate_raw, handler_factory=None, csr=None
        ):
            return error, certificate, certificate_raw

        cert._cert_bundle_rewrite = _passthrough_rewrite
        _NamedListHandler.last_enroll_csr = None
        yield cert

    def _config(
        self,
        allowed_domainlist: Optional[str] = ALLOWED,
        section: str = SECTION,
        extra: Optional[dict] = None,
    ) -> configparser.ConfigParser:
        parser = configparser.ConfigParser()
        if allowed_domainlist is not None:
            parser[section] = {"allowed_domainlist": allowed_domainlist}
        else:
            parser[section] = {}
        if extra:
            for name, values in extra.items():
                parser[name] = values
        return parser

    def _enroll(self, certificate, csr: str, handler_cls, section: str, name: str):
        from acme2certifier.acme_srv.helpers.cahandler_registry import BoundCAHandler

        factory = BoundCAHandler(handler_cls, section, name)
        return certificate._enroll_via_cahandler(factory, name, csr, "order1")

    def test_001_name_outside_list_is_refused(self, certificate) -> None:
        certificate.config_dic = self._config()
        csr = _build_csr_b64(
            cn="www.attacker.example", dns_sans=["www.attacker.example"]
        )
        error, cert, raw, poll = self._enroll(
            certificate, csr, _NamedListHandler, self.SECTION, "corp-est"
        )
        assert error == "Either CN or SANs are not allowed by configuration"
        assert (cert, raw, poll) == (None, None, None)
        assert _NamedListHandler.last_enroll_csr is None

    def test_002_extra_san_outside_list_is_refused(self, certificate) -> None:
        certificate.config_dic = self._config()
        csr = _build_csr_b64(
            cn="host.corp.example",
            dns_sans=["host.corp.example", "www.attacker.example"],
        )
        error, cert, raw, poll = self._enroll(
            certificate, csr, _NamedListHandler, self.SECTION, "corp-est"
        )
        assert error == "Either CN or SANs are not allowed by configuration"
        assert (cert, raw, poll) == (None, None, None)
        assert _NamedListHandler.last_enroll_csr is None

    def test_003_allowed_name_is_enrolled(self, certificate) -> None:
        certificate.config_dic = self._config()
        csr = _build_csr_b64(cn="host.corp.example", dns_sans=["host.corp.example"])
        error, cert, raw, poll = self._enroll(
            certificate, csr, _NamedListHandler, self.SECTION, "corp-est"
        )
        assert (error, cert, raw, poll) == (None, "cert", "raw", None)
        assert _NamedListHandler.last_enroll_csr == csr

    def test_004_unparsable_list_fails_closed(self, certificate) -> None:
        certificate.config_dic = self._config(allowed_domainlist="not-json")
        csr = _build_csr_b64(cn="host.corp.example", dns_sans=["host.corp.example"])
        error, cert, raw, poll = self._enroll(
            certificate, csr, _NamedListHandler, self.SECTION, "corp-est"
        )
        assert error is not None
        assert "allowed_domainlist" in error
        assert (cert, raw, poll) == (None, None, None)
        assert _NamedListHandler.last_enroll_csr is None

    def test_005_section_without_list_is_enrolled(self, certificate) -> None:
        certificate.config_dic = self._config(allowed_domainlist=None)
        csr = _build_csr_b64(
            cn="www.attacker.example", dns_sans=["www.attacker.example"]
        )
        error, cert, raw, poll = self._enroll(
            certificate, csr, _NamedListHandler, self.SECTION, "corp-est"
        )
        assert (error, cert, raw, poll) == (None, "cert", "raw", None)
        assert _NamedListHandler.last_enroll_csr == csr

    def test_006_handler_owning_list_is_not_checked_twice(self, certificate) -> None:
        certificate.config_dic = self._config()
        csr = _build_csr_b64(
            cn="www.attacker.example", dns_sans=["www.attacker.example"]
        )
        error, cert, raw, poll = self._enroll(
            certificate, csr, _OwnListHandler, self.SECTION, "corp-est"
        )
        assert (error, cert, raw, poll) == (None, "cert", "raw", None)
        assert _OwnListHandler.last_enroll_csr == csr

    def test_007_classical_section_is_left_to_order(self, certificate) -> None:
        certificate.config_dic = self._config(section="CAhandler")
        csr = _build_csr_b64(
            cn="www.attacker.example", dns_sans=["www.attacker.example"]
        )
        error, cert, raw, poll = self._enroll(
            certificate, csr, _NamedListHandler, "CAhandler", "default"
        )
        assert (error, cert, raw, poll) == (None, "cert", "raw", None)
        assert _NamedListHandler.last_enroll_csr == csr

    def test_008_shortname_from_fqdn_is_honored(self, certificate) -> None:
        certificate.config_dic = self._config(
            extra={"Order": {"allow_shortname_from_fqdn": "True"}}
        )
        csr = _build_csr_b64(cn="host", dns_sans=["host", "host.corp.example"])
        error, cert, raw, poll = self._enroll(
            certificate, csr, _NamedListHandler, self.SECTION, "corp-est"
        )
        assert (error, cert, raw, poll) == (None, "cert", "raw", None)
        assert _NamedListHandler.last_enroll_csr == csr

    def test_009_ipv6_san_with_allowed_dns_is_enrolled(self, certificate) -> None:
        certificate.config_dic = self._config()
        csr = _build_csr_b64(
            cn="host.corp.example",
            dns_sans=["host.corp.example"],
            extra_sans=[x509.IPAddress(ipaddress.IPv6Address("2001:db8::1"))],
        )
        error, cert, raw, poll = self._enroll(
            certificate, csr, _NamedListHandler, self.SECTION, "corp-est"
        )
        assert (error, cert, raw, poll) == (None, "cert", "raw", None)
        assert _NamedListHandler.last_enroll_csr == csr

    def test_010_ipv4_san_with_allowed_dns_is_enrolled(self, certificate) -> None:
        certificate.config_dic = self._config()
        csr = _build_csr_b64(
            cn="host.corp.example",
            dns_sans=["host.corp.example"],
            extra_sans=[x509.IPAddress(ipaddress.IPv4Address("192.0.2.10"))],
        )
        error, cert, raw, poll = self._enroll(
            certificate, csr, _NamedListHandler, self.SECTION, "corp-est"
        )
        assert (error, cert, raw, poll) == (None, "cert", "raw", None)
        assert _NamedListHandler.last_enroll_csr == csr

    def test_011_mock_factory_still_enrolls(self, certificate) -> None:
        certificate.config_dic = self._config()
        handler_factory = MagicMock()
        handler_factory.return_value.__enter__.return_value.enroll.return_value = (
            None,
            "cert",
            "raw",
            None,
        )
        handler_factory.return_value.__exit__.return_value = False
        csr = _build_csr_b64(
            cn="www.attacker.example", dns_sans=["www.attacker.example"]
        )
        error, cert, raw, poll = certificate._enroll_via_cahandler(
            handler_factory, "testhandler", csr, "order1"
        )
        assert (error, cert, raw, poll) == (None, "cert", "raw", None)
        enroll = handler_factory.return_value.__enter__.return_value.enroll
        enroll.assert_called_once_with(csr)

    def test_012_missing_config_dic_loads_config(self, certificate) -> None:
        certificate.config_dic = None
        csr = _build_csr_b64(
            cn="www.attacker.example", dns_sans=["www.attacker.example"]
        )
        with patch(
            "acme2certifier.acme_srv.certificate.load_config",
            return_value=self._config(),
        ):
            error, cert, raw, poll = self._enroll(
                certificate, csr, _NamedListHandler, self.SECTION, "corp-est"
            )
        assert error == "Either CN or SANs are not allowed by configuration"
        assert (cert, raw, poll) == (None, None, None)
        assert _NamedListHandler.last_enroll_csr is None

    def test_013_shortname_denylist_parse_error_is_ignored(self, certificate) -> None:
        certificate.config_dic = self._config(
            extra={
                "Order": {
                    "allow_shortname_from_fqdn": "True",
                    "shortname_denylist": "not-json",
                }
            }
        )
        csr = _build_csr_b64(cn="host", dns_sans=["host", "host.corp.example"])
        error, cert, raw, poll = self._enroll(
            certificate, csr, _NamedListHandler, self.SECTION, "corp-est"
        )
        assert (error, cert, raw, poll) == (None, "cert", "raw", None)
        assert _NamedListHandler.last_enroll_csr == csr

    def test_014_ip_cn_is_left_to_allowed_iplist(self, certificate) -> None:
        certificate.config_dic = self._config()
        csr = _build_csr_b64(
            cn="192.0.2.10",
            dns_sans=["host.corp.example"],
            extra_sans=[x509.IPAddress(ipaddress.IPv4Address("192.0.2.10"))],
        )
        error, cert, raw, poll = self._enroll(
            certificate, csr, _NamedListHandler, self.SECTION, "corp-est"
        )
        assert (error, cert, raw, poll) == (None, "cert", "raw", None)
        assert _NamedListHandler.last_enroll_csr == csr


class TestEmailIdentifierHostChallenges:
    """A mail address must not be offered or pass host challenges."""

    @staticmethod
    def _offered_challenge_types(id_type: str, id_value: str) -> List[str]:
        from acme2certifier.acme_srv.challenge_business_logic import (
            ChallengeFactory,
            ChallengeService,
        )

        logger = logging.getLogger("test_hardening_email_fallback")
        repository = MagicMock()
        repository.find_challenges_by_authorization.return_value = []
        repository.create_challenge.return_value = "chal1"
        factory = ChallengeFactory(
            repository,
            logger,
            "http://srv",
            "/acme/chall/",
            dns_persist_01_support=True,
        )
        service = ChallengeService(repository, MagicMock(), factory, logger)
        # the state Challenge._load_configuration() ends up in when
        # [Order] email_identifier_support is on and [DEFAULT] email_address is unset
        config = Mock(
            email_identifier_support=False,
            email_address=None,
            tnauthlist_support=False,
            sectigo_sim=False,
        )
        challenges = service.get_challenge_set_for_authorization(
            "authz1", "token", id_type, id_value, config
        )
        return [challenge["type"] for challenge in challenges]

    @pytest.mark.parametrize("id_type", ["email", "dns"])
    def test_001_mail_address_gets_no_standard_challenge(self, id_type: str) -> None:
        assert self._offered_challenge_types(id_type, "ceo@mail.example.com") == []

    def test_002_dns_name_keeps_standard_challenges(self) -> None:
        assert self._offered_challenge_types("dns", "mail.example.com") == [
            "http-01",
            "dns-01",
            "tls-alpn-01",
            "dns-persist-01",
        ]

    def test_003_dns_01_validator_rejects_email_authorization(self) -> None:
        from acme2certifier.acme_srv.challenge_validators.dns_validator import (
            DnsChallengeValidator,
        )

        context = ChallengeContext(
            challenge_name="chal1",
            token="token",
            jwk_thumbprint="thumbprint",
            authorization_type="email",
            authorization_value="ceo@mail.example.com",
        )
        validator = DnsChallengeValidator(
            logging.getLogger("test_hardening_email_fallback")
        )
        with patch("acme2certifier.acme_srv.helper.txt_get") as mock_txt_get:
            result = validator.perform_validation(context)
        mock_txt_get.assert_not_called()
        assert result.success is False
        assert result.invalid is True

    def test_004_dns_01_validator_rejects_rewritten_mailbox(self) -> None:
        from acme2certifier.acme_srv.challenge_validators.dns_validator import (
            DnsChallengeValidator,
        )

        context = ChallengeContext(
            challenge_name="chal1",
            token="token",
            jwk_thumbprint="thumbprint",
            authorization_type="dns",
            authorization_value="ceo@mail.example.com",
        )
        validator = DnsChallengeValidator(
            logging.getLogger("test_hardening_email_fallback")
        )
        with patch("acme2certifier.acme_srv.helper.txt_get") as mock_txt_get:
            result = validator.perform_validation(context)
        mock_txt_get.assert_not_called()
        assert result.success is False
        assert result.invalid is True

    def test_005_http_01_validator_rejects_rewritten_mailbox(self) -> None:
        from acme2certifier.acme_srv.challenge_validators.http_validator import (
            HttpChallengeValidator,
        )

        context = ChallengeContext(
            challenge_name="chal1",
            token="token",
            jwk_thumbprint="thumbprint",
            authorization_type="dns",
            authorization_value="ceo@mail.example.com",
        )
        validator = HttpChallengeValidator(
            logging.getLogger("test_hardening_email_fallback")
        )
        with patch("acme2certifier.acme_srv.helper.fqdn_resolve") as mock_resolve:
            result = validator.perform_validation(context)
        mock_resolve.assert_not_called()
        assert result.success is False
        assert result.invalid is True

    def test_006_ip_identifier_with_at_does_not_get_email_reply(self) -> None:
        from acme2certifier.acme_srv.challenge_business_logic import (
            ChallengeFactory,
            ChallengeService,
        )

        logger = logging.getLogger("test_hardening_email_fallback")
        repository = MagicMock()
        repository.find_challenges_by_authorization.return_value = []
        repository.create_challenge.return_value = "chal1"
        factory = ChallengeFactory(
            repository,
            logger,
            "http://srv",
            "/acme/chall/",
            email_address="ca@example.com",
        )
        factory.create_email_reply_challenge = MagicMock(
            return_value={"type": "email-reply-00", "status": "pending"}
        )
        service = ChallengeService(repository, MagicMock(), factory, logger)
        config = Mock(
            email_identifier_support=True,
            email_identifier_rewrite=False,
            email_address="ca@example.com",
            tnauthlist_support=True,
            sectigo_sim=False,
        )
        offered = service.get_challenge_set_for_authorization(
            "authz1",
            "token",
            "ip",
            "::1%<alice@corp.example>",
            config,
        )
        factory.create_email_reply_challenge.assert_not_called()
        assert [challenge["type"] for challenge in offered] == []

    def test_007_tnauthlist_with_at_gets_tkauth_not_email_reply(self) -> None:
        from acme2certifier.acme_srv.challenge_business_logic import (
            ChallengeFactory,
            ChallengeService,
        )

        logger = logging.getLogger("test_hardening_email_fallback")
        repository = MagicMock()
        repository.find_challenges_by_authorization.return_value = []
        repository.create_challenge.return_value = "chal1"
        factory = ChallengeFactory(
            repository,
            logger,
            "http://srv",
            "/acme/chall/",
            email_address="ca@example.com",
        )
        factory.create_email_reply_challenge = MagicMock()
        service = ChallengeService(repository, MagicMock(), factory, logger)
        config = Mock(
            email_identifier_support=True,
            email_identifier_rewrite=False,
            email_address="ca@example.com",
            tnauthlist_support=True,
            sectigo_sim=False,
        )
        offered = service.get_challenge_set_for_authorization(
            "authz1",
            "token",
            "TNAuthList",
            "mallory@evil.test",
            config,
        )
        factory.create_email_reply_challenge.assert_not_called()
        assert [challenge["type"] for challenge in offered] == ["tkauth-01"]


class TestDomainListTrailingRootDot:
    """Domain lists treat host.foo.bar. (trailing DNS root dot) as host.foo.bar."""

    @pytest.fixture
    def cahandler(self):
        from acme2certifier.cahandlers.openssl_ca_handler import CAhandler

        return CAhandler(False, logging.getLogger("test_a2c"))

    @pytest.mark.parametrize("name", ["vault.secret.foo.bar", "host.foo.bar"])
    def test_001_blocked_domainlist_not_evaded(self, cahandler, name) -> None:
        cahandler.blocked_domainlist = ["*.secret.foo.bar", "host\\.foo\\.bar$"]
        for csr_name in (name, f"{name}."):
            csr = _build_csr_b64(cn=csr_name, dns_sans=[csr_name])
            assert cahandler._csr_check(csr)[0] is False
            csr = _build_csr_b64(dns_sans=["www.foo.bar", csr_name])
            assert cahandler._csr_check(csr)[0] is False

    def test_002_unblocked_name_still_allowed(self, cahandler) -> None:
        cahandler.blocked_domainlist = ["*.secret.foo.bar", "host\\.foo\\.bar$"]
        for csr_name in ("www.foo.bar", "www.foo.bar."):
            csr = _build_csr_b64(cn=csr_name, dns_sans=[csr_name])
            assert cahandler._csr_check(csr)[0] is True

    def test_003_allowed_domainlist_same_result_with_root_dot(self, cahandler) -> None:
        cahandler.allowed_domainlist = ["*.foo.bar", "host\\.bar\\.local$"]
        for csr_name in ("www.foo.bar.", "host.bar.local."):
            csr = _build_csr_b64(cn=csr_name, dns_sans=[csr_name])
            assert cahandler._csr_check(csr)[0] is True
        for csr_name in ("foo.bar.", "www.bar.local.", "www.foo.bar.evil.example."):
            csr = _build_csr_b64(cn=csr_name, dns_sans=[csr_name])
            assert cahandler._csr_check(csr)[0] is False


class TestOpensslBlocklistWildcard:
    """openssl blocked_domainlist must also stop a wildcard covering a blocked host."""

    @pytest.fixture
    def cahandler(self):
        from acme2certifier.cahandlers.openssl_ca_handler import CAhandler

        handler = CAhandler(False, logging.getLogger("test_a2c"))
        handler.allowed_domainlist = ["*.foo.bar", "*.bar.local"]
        handler.blocked_domainlist = [
            "*.google.com.foo.bar",
            r"host\.foo\.bar$",
            r"www\.foo\.bar$",
        ]
        yield handler

    def test_001_blocked_host_rejected(self, cahandler) -> None:
        csr = _build_csr_b64(dns_sans=["www.foo.bar"])
        assert cahandler._csr_check(csr)[0] is False

    def test_002_wildcard_covering_blocked_host_rejected(self, cahandler) -> None:
        csr = _build_csr_b64(dns_sans=["*.foo.bar"])
        assert cahandler._csr_check(csr)[0] is False
        csr = _build_csr_b64(cn="*.foo.bar", dns_sans=["app.foo.bar"])
        assert cahandler._csr_check(csr)[0] is False

    def test_003_wildcard_without_blocked_host_allowed(self, cahandler) -> None:
        csr = _build_csr_b64(dns_sans=["app.foo.bar", "*.bar.local", "*.sub.foo.bar"])
        assert cahandler._csr_check(csr)[0] is True

    def test_004_wildcard_rejected_for_unlistable_regex(self, cahandler) -> None:
        cahandler.blocked_domainlist = [r"(host|www)\.foo\.bar$"]
        csr = _build_csr_b64(dns_sans=["*.foo.bar"])
        assert cahandler._csr_check(csr)[0] is False
        csr = _build_csr_b64(dns_sans=["app.foo.bar"])
        assert cahandler._csr_check(csr)[0] is True


class TestFinalizeIdentifierPolicy:
    """The identifier policy valid at finalize time decides about enrollment."""

    REJECTED_TYPE = "urn:ietf:params:acme:error:rejectedIdentifier"

    @pytest.fixture
    def order(self):
        models_mock = MagicMock()
        with patch.dict(
            "sys.modules", {"acme2certifier.acme_srv.db_handler": models_mock}
        ):
            logging.basicConfig(level=logging.CRITICAL)
            logger = logging.getLogger("test_hardening_finalize")
            from acme2certifier.acme_srv.order import Order

            order_obj = Order(debug=True, server_name="http://srv", logger=logger)
            order_obj.repository = MagicMock()
            order_obj.repository.account_lookup.return_value = {"eab_kid": "kid1"}
            yield order_obj

    @staticmethod
    def _stored_order(order, *pairs: tuple[str, str]) -> None:
        order.repository.order_lookup.return_value = {
            "name": "order1",
            "account__name": "acct1",
            "identifiers": _identifiers_json(*pairs),
        }

    @staticmethod
    def _eab_profile(order, section: str, profile: dict) -> None:
        eab_handler = MagicMock()
        eab_handler.__enter__.return_value.key_file_load.return_value = {
            "kid1": {section: profile}
        }
        order.config.eab_profiling = True
        order.config.eab_handler = MagicMock(return_value=eab_handler)

    @staticmethod
    def _process_csr(order) -> tuple:
        cert_mock = MagicMock()
        cert_mock.store_csr.return_value = "cert1"
        cert_mock.enroll_and_store.return_value = (None, None)
        with (
            patch("acme2certifier.acme_srv.order.warn_p256_csr_public_key"),
            patch("acme2certifier.acme_srv.order.Certificate") as cert_class,
        ):
            cert_class.return_value.__enter__.return_value = cert_mock
            result = order._process_csr("order1", "csr", None)
        return result, cert_mock

    @pytest.mark.parametrize("section", ["order", "cahandler"])
    @pytest.mark.parametrize(
        "identifier, profile, detail",
        [
            (
                ("dns", "www.sold.example"),
                {"allowed_domainlist": ["*.team.example"]},
                "FQDN/SAN www.sold.example not allowed by configuration",
            ),
            (
                ("ip", "10.0.0.1"),
                {"allowed_iplist": ["192.168.0.0/24"]},
                "IP address 10.0.0.1 not allowed by configuration",
            ),
        ],
    )
    def test_001_identifier_removed_from_eab_profile_rejected(
        self, order, section: str, identifier: tuple, profile: dict, detail: str
    ) -> None:
        self._stored_order(order, identifier)
        self._eab_profile(order, section, profile)

        result, cert_mock = self._process_csr(order)

        assert result == (401, self.REJECTED_TYPE, detail)
        cert_mock.store_csr.assert_not_called()
        cert_mock.enroll_and_store.assert_not_called()
        order.repository.order_update.assert_called_once_with(
            {"name": "order1", "status": "invalid"}
        )

    def test_002_identifier_removed_from_order_config_rejected(self, order) -> None:
        self._stored_order(order, ("dns", "www.team.example"), ("dns", "sold.example"))
        order.config.allowed_domainlist = ["*.team.example"]

        result, cert_mock = self._process_csr(order)

        assert result == (
            401,
            self.REJECTED_TYPE,
            "FQDN/SAN sold.example not allowed by configuration",
        )
        cert_mock.enroll_and_store.assert_not_called()
        order.repository.order_update.assert_called_once_with(
            {"name": "order1", "status": "invalid"}
        )

    def test_003_identifier_in_eab_profile_still_enrolled(self, order) -> None:
        self._stored_order(order, ("dns", "www.team.example"), ("ip", "192.168.0.7"))
        self._eab_profile(
            order,
            "order",
            {
                "allowed_domainlist": ["*.team.example"],
                "allowed_iplist": ["192.168.0.0/24"],
            },
        )

        result, cert_mock = self._process_csr(order)

        assert result == (200, "cert1", None)
        cert_mock.enroll_and_store.assert_called_once()
        order.repository.order_update.assert_not_called()


class TestExpirySweepAfterMessageCheck:
    """A POST refused by message.check must not start the all-accounts expiry sweep."""

    REFUSED = (400, "urn:ietf:params:acme:error:malformed", "detail", {}, {}, None)

    @pytest.fixture
    def authorization(self):
        auth = Authorization(debug=True, srv_name="http://srv", logger=MagicMock())
        auth.message = MagicMock()
        auth.message.prepare_response.side_effect = lambda resp, status, **_: {
            **resp,
            **status,
        }
        auth.repository = MagicMock()
        auth.business_logic = MagicMock()
        auth.business_logic.extract_authorization_name_from_url.return_value = "authz1"
        yield auth

    @pytest.fixture
    def order(self):
        models_mock = MagicMock()
        with patch.dict(
            "sys.modules", {"acme2certifier.acme_srv.db_handler": models_mock}
        ):
            from acme2certifier.acme_srv.order import Order

            order_obj = Order(debug=True, server_name="http://srv", logger=MagicMock())
            order_obj.message = MagicMock()
            order_obj.message.prepare_response.side_effect = lambda resp, status, **_: {
                **resp,
                **status,
            }
            order_obj.repository = MagicMock()
            yield order_obj

    def test_001_authorization_post_refused_no_sweep(self, authorization) -> None:
        assert authorization.config.expiry_check_disable is False
        authorization.message.check.return_value = self.REFUSED
        result = authorization.handle_post_request("{}")
        assert result["code"] == 400
        authorization.repository.search_expired_authorizations.assert_not_called()
        authorization.repository.mark_authorization_as_expired.assert_not_called()

    def test_002_authorization_post_sweeps_after_check(self, authorization) -> None:
        calls = MagicMock()
        calls.check.return_value = (
            200,
            "ok",
            "",
            {"url": "http://srv/acme/authz/authz1"},
            {},
            "owner",
        )
        calls.details.return_value = {"status": "valid"}
        authorization.message.check = calls.check
        authorization.repository.find_authorization_by_name.return_value = {
            "order__account__name": "owner"
        }
        with (
            patch.object(authorization, "invalidate", calls.sweep),
            patch.object(authorization, "get_authorization_details", calls.details),
        ):
            result = authorization.handle_post_request("content")
        assert result["code"] == 200
        assert [call[0] for call in calls.mock_calls] == ["check", "sweep", "details"]

    def test_003_order_post_refused_no_sweep(self, order) -> None:
        assert order.config.expiry_check_disable is False
        order.message.check.return_value = self.REFUSED
        result = order.parse_order_content("{}")
        assert result["code"] == 400
        order.repository.orders_invalid_search.assert_not_called()
        order.repository.order_update.assert_not_called()

    def test_004_order_post_sweeps_after_check(self, order) -> None:
        calls = MagicMock()
        calls.check.return_value = (
            200,
            None,
            None,
            {"url": "http://srv/acme/order/order1"},
            {},
            "owner",
        )
        calls.parse.return_value = (403, UNAUTHORIZED_TYPE, "detail", None, "order1")
        order.message.check = calls.check
        with (
            patch.object(order, "invalidate_expired_orders", calls.sweep),
            patch.object(order, "_parse_order_message", calls.parse),
        ):
            result = order.parse_order_content("content")
        assert result["code"] == 403
        assert [call[0] for call in calls.mock_calls] == ["check", "sweep", "parse"]


class TestEabProfilingMalformedFailsClosed:
    """A set but non-boolean eab_profiling must not switch kid profiles off."""

    def _order(self, config_dic: configparser.ConfigParser):
        models_mock = MagicMock()
        with patch.dict(
            "sys.modules", {"acme2certifier.acme_srv.db_handler": models_mock}
        ):
            from acme2certifier.acme_srv.order import Order

            return Order(
                debug=False,
                server_name="http://srv",
                logger=logging.getLogger("test_hardening_eab_profiling"),
                config_dic=config_dic,
            )

    def _config(self, section: str, value: str) -> configparser.ConfigParser:
        config_dic = configparser.ConfigParser(interpolation=None)
        config_dic.read_string(
            "[EABhandler]\n"
            "eab_handler_module: acme2certifier.eabhandlers.kid_profile_handler\n"
            "[CAhandler]\n"
            "handler_module: acme2certifier.cahandlers.openssl_ca_handler\n"
        )
        config_dic[section]["eab_profiling"] = value
        return config_dic

    @pytest.mark.parametrize("section", ["EABhandler", "CAhandler"])
    def test_001_true_inline_comment_keeps_profiling_on(self, section: str) -> None:
        order_obj = self._order(self._config(section, "True  # per-tenant policy"))
        order_obj._load_configuration()
        assert order_obj.config.eab_profiling is True

    @pytest.mark.parametrize("section", ["EABhandler", "CAhandler"])
    def test_002_false_inline_comment_keeps_profiling_off(self, section: str) -> None:
        order_obj = self._order(self._config(section, "False  # disabled for now"))
        order_obj._load_configuration()
        assert order_obj.config.eab_profiling is False

    @pytest.mark.parametrize("section", ["EABhandler", "CAhandler"])
    @pytest.mark.parametrize("value", ['"True"', "enabled", ""])
    def test_003_non_boolean_refused(self, section: str, value: str) -> None:
        order_obj = self._order(self._config(section, value))
        with pytest.raises(ValueError, match="Not a boolean"):
            order_obj._load_configuration()


class TestRevokedCertificateReuse:
    """A revoked certificate is never delivered via cert_reusage_timeframe."""

    @pytest.fixture
    def certificate(self, tmp_path):
        logging.basicConfig(level=logging.CRITICAL)
        logger = logging.getLogger("test_hardening_cert_reuse")
        from acme2certifier.acme_srv.certificate import Certificate
        from acme2certifier.acme_srv.certificate_repository import (
            DatabaseCertificateRepository,
        )
        from acme2certifier.dbhandlers.wsgi_handler import DBstore

        dbstore = DBstore(False, logger, str(tmp_path / "acme_test.db"))
        dbstore.account_add(
            {"alg": "alg", "jwk": '{"key": "val"}', "contact": "contact", "name": "acc"}
        )
        for order_name, cert_name in (("order1", "cert1"), ("order2", "cert2")):
            dbstore.order_add(
                {
                    "name": order_name,
                    "identifiers": "identifiers",
                    "account": "acc",
                    "status": 1,
                    "expires": "25",
                }
            )
            dbstore.certificate_add(
                {"name": cert_name, "csr": "csr", "order": order_name}
            )
            dbstore.certificate_add(
                {
                    "name": cert_name,
                    "cert": "cert",
                    "cert_raw": "Y2VydF9yYXc=",
                    "issue_uts": 1,
                    "expire_uts": 9999999999,
                }
            )

        cert = Certificate(debug=True, srv_name="http://srv", logger=logger)
        cert.repository = DatabaseCertificateRepository(dbstore, logger)
        cert.config.cert_reusage_timeframe = 86400
        yield cert

    def test_001_certificate_reused_before_revocation(self, certificate) -> None:
        _, cert, cert_raw, message = certificate._check_certificate_reusability(
            "csr", "acc"
        )
        assert cert == "cert"
        assert cert_raw == "Y2VydF9yYXc="
        assert "reused certificate from id" in message

    def test_002_revoked_certificate_not_reused(self, certificate) -> None:
        certificate._store_certificate_revocation("Y2VydF9yYXc")
        assert certificate._check_certificate_reusability("csr", "acc") == (
            None,
            None,
            None,
            None,
        )
        cert_list = certificate.repository.search_certificates(
            "csr", "csr", ("error", "cert_raw", "issue_uts", "expire_uts")
        )
        assert (
            cert_list
            == [
                {
                    "error": "revoked",
                    "cert_raw": "Y2VydF9yYXc=",
                    "issue_uts": 1,
                    "expire_uts": 9999999999,
                }
            ]
            * 2
        )

    def test_003_revocation_stored_after_ca_revoke(self, certificate) -> None:
        ca_handler = MagicMock()
        ca_handler.revoke.return_value = (200, None, None)
        handler_factory = MagicMock()
        handler_factory.return_value.__enter__.return_value = ca_handler
        with (
            patch.object(
                certificate,
                "_validate_revocation_request",
                return_value=(200, "unspecified"),
            ),
            patch.object(
                certificate, "_resolve_cahandler", return_value=handler_factory
            ),
        ):
            assert certificate._process_certificate_revocation(
                "acc", {"certificate": "Y2VydF9yYXc"}
            ) == (200, None, None)
        _, cert, cert_raw, _ = certificate._check_certificate_reusability("csr", "acc")
        assert cert is None
        assert cert_raw is None

    def test_004_failed_revocation_keeps_certificate_reusable(
        self, certificate
    ) -> None:
        ca_handler = MagicMock()
        ca_handler.revoke.return_value = (
            500,
            "urn:ietf:params:acme:error:serverInternal",
            "revocation failed",
        )
        handler_factory = MagicMock()
        handler_factory.return_value.__enter__.return_value = ca_handler
        with (
            patch.object(
                certificate,
                "_validate_revocation_request",
                return_value=(200, "unspecified"),
            ),
            patch.object(
                certificate, "_resolve_cahandler", return_value=handler_factory
            ),
        ):
            code, _, _ = certificate._process_certificate_revocation(
                "acc", {"certificate": "Y2VydF9yYXc"}
            )
        assert code == 500
        _, cert, cert_raw, _ = certificate._check_certificate_reusability("csr", "acc")
        assert cert == "cert"
        assert cert_raw == "Y2VydF9yYXc="
