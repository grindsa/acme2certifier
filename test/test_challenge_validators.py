#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Comprehensive unit tests for challenge_validators package"""

# pylint: disable=C0302, C0415, R0904, R0913, R0914, R0915, W0212
import json
import unittest
import sys
import logging
import time
from unittest.mock import Mock, patch

sys.path.insert(0, ".")
sys.path.insert(1, "..")

# Import the modules under test
from acme2certifier.acme_srv.challenge_validators.base import (
    ValidationResult,
    ChallengeContext,
    ChallengeValidator,
    ChallengeValidationError,
    ValidationTimeoutError,
    InvalidChallengeTypeError,
)
from acme2certifier.acme_srv.challenge_validators.registry import (
    ChallengeValidatorRegistry,
)
from acme2certifier.acme_srv.challenge_validators.http_validator import (
    HttpChallengeValidator,
)
from acme2certifier.acme_srv.challenge_validators.dns_validator import (
    DnsChallengeValidator,
)
from acme2certifier.acme_srv.challenge_validators.dns_persist_validator import (
    DnsPersistChallengeValidator,
)
from acme2certifier.acme_srv.challenge_validators.tls_alpn_validator import (
    TlsAlpnChallengeValidator,
)
from acme2certifier.acme_srv.challenge_validators.email_reply_validator import (
    EmailReplyChallengeValidator,
)
from acme2certifier.acme_srv.challenge_validators.tkauth_validator import (
    NOT_IMPLEMENTED_MSG,
    TkauthChallengeValidator,
)
from acme2certifier.acme_srv.helpers.security_gate import SECURITY_DISABLE_ACK_ENV
from acme2certifier.acme_srv.challenge_validators.source_address_validator import (
    SourceAddressValidator,
)


class TestValidationResult(unittest.TestCase):
    """Test cases for ValidationResult dataclass"""

    def test_001_validation_result_creation_minimal(self):
        """Test ValidationResult creation with minimal parameters"""
        result = ValidationResult(success=True, invalid=False)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)
        self.assertIsNone(result.error_message)
        self.assertIsNone(result.details)

    def test_002_validation_result_creation_full(self):
        """Test ValidationResult creation with all parameters"""
        details = {"key": "value", "count": 42}
        result = ValidationResult(
            success=False, invalid=True, error_message="Test error", details=details
        )

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(result.error_message, "Test error")
        self.assertEqual(result.details, details)

    def test_003_validation_result_dataclass_behavior(self):
        """Test ValidationResult dataclass behavior"""
        result1 = ValidationResult(success=True, invalid=False)
        result2 = ValidationResult(success=True, invalid=False)
        result3 = ValidationResult(success=False, invalid=True)

        # Test equality
        self.assertEqual(result1, result2)
        self.assertNotEqual(result1, result3)

        # Test string representation
        self.assertIn("ValidationResult", str(result1))


class TestChallengeContext(unittest.TestCase):
    """Test cases for ChallengeContext dataclass"""

    def test_004_challenge_context_creation_minimal(self):
        """Test ChallengeContext creation with required parameters"""
        context = ChallengeContext(
            challenge_name="test_challenge",
            token="test_token",
            jwk_thumbprint="test_thumbprint",
            authorization_type="dns",
            authorization_value="example.com",
        )

        self.assertEqual(context.challenge_name, "test_challenge")
        self.assertEqual(context.token, "test_token")
        self.assertEqual(context.jwk_thumbprint, "test_thumbprint")
        self.assertEqual(context.authorization_type, "dns")
        self.assertEqual(context.authorization_value, "example.com")
        # Test default values
        self.assertIsNone(context.keyauthorization)
        self.assertIsNone(context.dns_servers)
        self.assertIsNone(context.proxy_servers)
        self.assertEqual(context.timeout, 10)
        self.assertIsNone(context.source_address)

    def test_005_challenge_context_creation_full(self):
        """Test ChallengeContext creation with all parameters"""
        dns_servers = ["8.8.8.8", "1.1.1.1"]
        proxy_servers = {"http": "http://proxy.example.com:8080"}

        context = ChallengeContext(
            challenge_name="full_challenge",
            token="full_token",
            jwk_thumbprint="full_thumbprint",
            authorization_type="ip",
            authorization_value="192.168.1.1",
            keyauthorization="test_keyauth",
            dns_servers=dns_servers,
            proxy_servers=proxy_servers,
            timeout=30,
            source_address="192.168.1.100",
        )

        self.assertEqual(context.challenge_name, "full_challenge")
        self.assertEqual(context.token, "full_token")
        self.assertEqual(context.jwk_thumbprint, "full_thumbprint")
        self.assertEqual(context.authorization_type, "ip")
        self.assertEqual(context.authorization_value, "192.168.1.1")
        self.assertEqual(context.keyauthorization, "test_keyauth")
        self.assertEqual(context.dns_servers, dns_servers)
        self.assertEqual(context.proxy_servers, proxy_servers)
        self.assertEqual(context.timeout, 30)
        self.assertEqual(context.source_address, "192.168.1.100")

    def test_006_challenge_context_dataclass_behavior(self):
        """Test ChallengeContext dataclass behavior"""
        context1 = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )
        context2 = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )
        context3 = ChallengeContext(
            challenge_name="different",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        # Test equality
        self.assertEqual(context1, context2)
        self.assertNotEqual(context1, context3)

        # Test string representation
        self.assertIn("ChallengeContext", str(context1))


class TestChallengeValidationExceptions(unittest.TestCase):
    """Test cases for challenge validation exceptions"""

    def test_007_challenge_validation_error(self):
        """Test ChallengeValidationError exception"""
        error = ChallengeValidationError("Test validation error")

        self.assertIsInstance(error, Exception)
        self.assertEqual(str(error), "Test validation error")

        # Test it can be raised and caught
        with self.assertRaises(ChallengeValidationError) as context:
            raise error
        self.assertEqual(str(context.exception), "Test validation error")

    def test_008_validation_timeout_error(self):
        """Test ValidationTimeoutError exception"""
        error = ValidationTimeoutError("Timeout occurred")

        self.assertIsInstance(error, ChallengeValidationError)
        self.assertIsInstance(error, Exception)
        self.assertEqual(str(error), "Timeout occurred")

    def test_009_invalid_challenge_type_error(self):
        """Test InvalidChallengeTypeError exception"""
        error = InvalidChallengeTypeError("Unsupported challenge type")

        self.assertIsInstance(error, ChallengeValidationError)
        self.assertIsInstance(error, Exception)
        self.assertEqual(str(error), "Unsupported challenge type")


class TestChallengeValidator(unittest.TestCase):
    """Test cases for ChallengeValidator abstract base class"""

    def setUp(self):
        """Setup for ChallengeValidator tests"""
        self.logger = Mock(spec=logging.Logger)

    def test_010_challenge_validator_abstract(self):
        """Test ChallengeValidator is abstract and cannot be instantiated"""
        with self.assertRaises(TypeError):
            ChallengeValidator(self.logger)

    def test_011_challenge_validator_validate_challenge_success(self):
        """Test validate_challenge method with successful validation"""

        # Create a concrete implementation for testing
        class TestValidator(ChallengeValidator):
            def get_challenge_type(self):
                return "test-01"

            def perform_validation(self, context):
                return ValidationResult(success=True, invalid=False)

        validator = TestValidator(self.logger)
        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        result = validator.validate_challenge(context)

        self.assertIsInstance(result, ValidationResult)
        self.assertTrue(result.success)
        self.assertFalse(result.invalid)

        # Verify logging calls (start + success DEBUG)
        self.logger.debug.assert_called()

    def test_012_challenge_validator_validate_challenge_exception(self):
        """Test validate_challenge method with exception handling"""

        # Create a concrete implementation that raises an exception
        class FailingValidator(ChallengeValidator):
            def get_challenge_type(self):
                return "failing-01"

            def perform_validation(self, context):
                raise ValueError("Test validation error")

        validator = FailingValidator(self.logger)
        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        result = validator.validate_challenge(context)

        self.assertIsInstance(result, ValidationResult)
        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(result.error_message, "Test validation error")
        self.assertEqual(result.details["exception_type"], "ValueError")

        # Verify error logging
        self.logger.error.assert_called()

    def test_013_challenge_validator_validate_challenge_soft_fail(self):
        """validate_challenge logs WARNING on soft validation failure"""

        class SoftFailValidator(ChallengeValidator):
            def get_challenge_type(self):
                return "soft-01"

            def perform_validation(self, context):
                return ValidationResult(
                    success=False,
                    invalid=True,
                    error_message="incorrect response",
                )

        validator = SoftFailValidator(self.logger)
        context = ChallengeContext(
            challenge_name="c1",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        result = validator.validate_challenge(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.logger.warning.assert_called_with(
            "%s validation failed for challenge=%s host=%s success=%s invalid=%s error=%s",
            "soft-01",
            "c1",
            "example.com",
            False,
            True,
            "incorrect response",
        )

    def test_014_challenge_validator_validate_challenge_inconclusive(self):
        """validate_challenge logs WARNING when success=False and invalid=False"""

        class InconclusiveValidator(ChallengeValidator):
            def get_challenge_type(self):
                return "retry-01"

            def perform_validation(self, context):
                return ValidationResult(
                    success=False, invalid=False, error_message=None
                )

        validator = InconclusiveValidator(self.logger)
        context = ChallengeContext(
            challenge_name="c2",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="foo.bar",
        )

        result = validator.validate_challenge(context)

        self.assertFalse(result.success)
        self.assertFalse(result.invalid)
        self.logger.warning.assert_called_with(
            "%s validation failed for challenge=%s host=%s success=%s invalid=%s error=%s",
            "retry-01",
            "c2",
            "foo.bar",
            False,
            False,
            "None",
        )


class TestChallengeValidatorRegistry(unittest.TestCase):
    """Test cases for ChallengeValidatorRegistry"""

    def setUp(self):
        """Setup for registry tests"""
        self.logger = Mock(spec=logging.Logger)
        self.registry = ChallengeValidatorRegistry(self.logger)

    def test_015_registry_initialization(self):
        """Test registry initialization"""
        self.assertEqual(self.registry.logger, self.logger)
        self.assertEqual(self.registry._validators, {})

    def test_016_register_validator(self):
        """Test registering a validator"""
        # Create a mock validator
        mock_validator = Mock(spec=ChallengeValidator)
        mock_validator.get_challenge_type.return_value = "test-01"

        self.registry.register_validator(mock_validator)

        # Check validator was registered
        self.assertIn("test-01", self.registry._validators)
        self.assertEqual(self.registry._validators["test-01"], mock_validator)

        # Verify logging
        self.logger.debug.assert_called()

    def test_017_get_validator_existing(self):
        """Test getting an existing validator"""
        # Create and register a mock validator
        mock_validator = Mock(spec=ChallengeValidator)
        mock_validator.get_challenge_type.return_value = "test-01"
        self.registry.register_validator(mock_validator)

        # Get the validator
        result = self.registry.get_validator("test-01")

        self.assertEqual(result, mock_validator)
        self.logger.debug.assert_called()

    def test_018_get_validator_non_existing(self):
        """Test getting a non-existing validator"""
        result = self.registry.get_validator("non-existent")

        self.assertIsNone(result)
        self.logger.debug.assert_called()

    def test_019_get_supported_types_empty(self):
        """Test getting supported types from empty registry"""
        result = self.registry.get_supported_types()

        self.assertEqual(result, [])
        self.logger.debug.assert_called()

    def test_020_get_supported_types_with_validators(self):
        """Test getting supported types with registered validators"""
        # Register multiple validators
        for challenge_type in ["http-01", "dns-01", "tls-alpn-01"]:
            mock_validator = Mock(spec=ChallengeValidator)
            mock_validator.get_challenge_type.return_value = challenge_type
            self.registry.register_validator(mock_validator)

        result = self.registry.get_supported_types()

        self.assertEqual(set(result), {"http-01", "dns-01", "tls-alpn-01"})
        self.logger.debug.assert_called()

    def test_021_is_supported_true(self):
        """Test is_supported with supported challenge type"""
        # Register a validator
        mock_validator = Mock(spec=ChallengeValidator)
        mock_validator.get_challenge_type.return_value = "test-01"
        self.registry.register_validator(mock_validator)

        result = self.registry.is_supported("test-01")

        self.assertTrue(result)
        self.logger.debug.assert_called()

    def test_022_is_supported_false(self):
        """Test is_supported with unsupported challenge type"""
        result = self.registry.is_supported("non-existent")

        self.assertFalse(result)
        self.logger.debug.assert_called()

    def test_023_validate_challenge_success(self):
        """Test validate_challenge with supported challenge type"""
        # Create a mock validator with validation result
        mock_validator = Mock(spec=ChallengeValidator)
        mock_validator.get_challenge_type.return_value = "test-01"
        validation_result = ValidationResult(success=True, invalid=False)
        mock_validator.validate_challenge.return_value = validation_result

        self.registry.register_validator(mock_validator)

        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        result = self.registry.validate_challenge("test-01", context)

        self.assertEqual(result, validation_result)
        mock_validator.validate_challenge.assert_called_once_with(context)
        self.logger.debug.assert_called()

    def test_024_validate_challenge_unsupported_type(self):
        """Test validate_challenge with unsupported challenge type"""
        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        with self.assertRaises(InvalidChallengeTypeError) as cm:
            self.registry.validate_challenge("unsupported", context)

        self.assertIn("Unsupported challenge type: unsupported", str(cm.exception))
        self.logger.debug.assert_called()

    def test_025_register_multiple_validators_same_type(self):
        """Test registering multiple validators for the same type overwrites"""
        # Create two validators for the same type
        validator1 = Mock(spec=ChallengeValidator)
        validator1.get_challenge_type.return_value = "test-01"
        validator2 = Mock(spec=ChallengeValidator)
        validator2.get_challenge_type.return_value = "test-01"

        # Register both
        self.registry.register_validator(validator1)
        self.registry.register_validator(validator2)

        # The second should overwrite the first
        result = self.registry.get_validator("test-01")
        self.assertEqual(result, validator2)
        self.assertNotEqual(result, validator1)


class TestHttpChallengeValidator(unittest.TestCase):
    """Test cases for HttpChallengeValidator"""

    def setUp(self):
        """Setup for HTTP validator tests"""
        self.logger = Mock(spec=logging.Logger)
        self.validator = HttpChallengeValidator(self.logger)

    def test_026_get_challenge_type(self):
        """Test get_challenge_type returns correct type"""
        result = self.validator.get_challenge_type()
        self.assertEqual(result, "http-01")

    def test_027_perform_validation_import_error(self):
        """Test perform_validation with import error"""
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        # Mock the import to raise ImportError
        with patch(
            "builtins.__import__", side_effect=ImportError("Module not found")
        ) as mock_import:

            def selective_import_error(name, *args, **kwargs):
                if name == "acme2certifier.acme_srv.helper" or (
                    len(args) > 0 and "acme2certifier.acme_srv.helper" in str(args)
                ):
                    raise ImportError("Module not found")
                return mock_import.return_value

            mock_import.side_effect = selective_import_error

            result = self.validator.perform_validation(context)

            self.assertFalse(result.success)
            self.assertTrue(result.invalid)
            self.assertIn("Required dependencies not available", result.error_message)
            self.assertIn("import_error", result.details)
            self.assertIn("import_error", result.details)

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.url_get_dns_pinned")
    @patch("acme2certifier.acme_srv.helper.proxy_check")
    def test_028_perform_validation_dns_success(
        self, mock_proxy_check, mock_url_get_dns_pinned, mock_fqdn_resolve
    ):
        """Test successful DNS-based HTTP validation with DNS pinning"""
        # Setup mocks
        mock_fqdn_resolve.return_value = (["8.8.8.8"], False, None)
        mock_proxy_check.return_value = None
        expected_response = "test_token.test_thumb"
        mock_url_get_dns_pinned.return_value = (expected_response, 200, None)

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
            timeout=10,
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)
        self.assertIsNone(result.error_message)
        self.assertEqual(result.details["expected"], expected_response)
        self.assertEqual(result.details["received"], expected_response)
        self.assertEqual(result.details["pinned_ips"], ["8.8.8.8"])

        # Verify function calls
        mock_fqdn_resolve.assert_called_once_with(
            self.logger, "example.com", None, catch_all=True
        )
        mock_url_get_dns_pinned.assert_called_once_with(
            self.logger,
            host="example.com",
            path="/.well-known/acme-challenge/test_token",
            pinned_ips=["8.8.8.8"],
            verify=False,
            timeout=10,
            max_redirects=5,
            allow_ip_redirect=False,
            block_private=False,
            dns_server_list=None,
        )

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    def test_029_perform_validation_dns_resolution_failed(self, mock_fqdn_resolve):
        """Test HTTP validation with DNS resolution failure"""
        mock_fqdn_resolve.return_value = ([], True, "NXDOMAIN: test.com does not exist")

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="invalid.example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 400, "type": "urn:ietf:params:acme:error:dns", "detail": "DNS resolution failed: NXDOMAIN: test.com does not exist"}',
        )
        self.assertEqual(result.details["fqdn"], "invalid.example.com")

    @patch("acme2certifier.acme_srv.helper.ip_validate")
    @patch("acme2certifier.acme_srv.helper.url_get_dns_pinned")
    @patch("acme2certifier.acme_srv.helper.proxy_check")
    def test_030_perform_validation_ip_success(
        self, mock_proxy_check, mock_url_get_dns_pinned, mock_ip_validate
    ):
        """Test successful IP-based HTTP validation with DNS pinning"""
        # Setup mocks
        mock_ip_validate.return_value = ("192.168.1.1", False)
        mock_proxy_check.return_value = None
        expected_response = "test_token.test_thumb"
        mock_url_get_dns_pinned.return_value = (expected_response, 200, None)

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="ip",
            authorization_value="192.168.1.1",
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)

        # Verify function calls
        mock_ip_validate.assert_called_once_with(self.logger, "192.168.1.1")
        mock_url_get_dns_pinned.assert_called_once_with(
            self.logger,
            host="192.168.1.1",
            path="/.well-known/acme-challenge/test_token",
            pinned_ips=["192.168.1.1"],
            verify=False,
            timeout=10,
            max_redirects=5,
            allow_ip_redirect=False,
            block_private=False,
            dns_server_list=None,
        )

    @patch("acme2certifier.acme_srv.helper.ip_validate")
    def test_031_perform_validation_invalid_ip(self, mock_ip_validate):
        """Test HTTP validation with invalid IP address"""
        mock_ip_validate.return_value = ("", True)

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="ip",
            authorization_value="invalid.ip",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 400, "type": "urn:ietf:params:acme:error:malformed", "detail": "Invalid IP address: invalid.ip"}',
        )
        self.assertEqual(result.details["ip"], "invalid.ip")

    def test_032_perform_validation_unsupported_authorization_type(self):
        """Test HTTP validation with unsupported authorization type"""
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="unsupported",
            authorization_value="test.example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 400, "type": "urn:ietf:params:acme:error:unsupported", "detail": "Unsupported authorization type: unsupported"}',
        )
        self.assertEqual(result.details["type"], "unsupported")

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.url_get_dns_pinned")
    @patch("acme2certifier.acme_srv.helper.proxy_check")
    def test_033_perform_validation_http_request_failed(
        self, mock_proxy_check, mock_url_get_dns_pinned, mock_fqdn_resolve
    ):
        """Test HTTP validation with failed HTTP request"""
        mock_fqdn_resolve.return_value = (["8.8.8.8"], False, None)
        mock_proxy_check.return_value = None
        mock_url_get_dns_pinned.return_value = (
            None,
            500,
            "Connection failed",
        )  # Simulate request failure

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertFalse(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 403, "type": "urn:ietf:params:acme:error:incorrectResponse", "detail": "Key authorization not found or incorrect"}',
        )
        self.assertIn("url", result.details)
        self.assertEqual(
            result.details["url"],
            "http://example.com/.well-known/acme-challenge/test_token",
        )
        self.logger.warning.assert_called_with(
            "http-01 fetch failed: challenge=%s status=%s",
            "test",
            500,
        )
        debug_text = " ".join(str(call) for call in self.logger.debug.call_args_list)
        self.assertIn(
            "http://example.com/.well-known/acme-challenge/test_token", debug_text
        )
        self.assertIn("Connection failed", debug_text)
        warning_text = " ".join(
            str(call) for call in self.logger.warning.call_args_list
        )
        self.assertNotIn("test_token", warning_text)
        self.assertNotIn("Connection failed", warning_text)

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.url_get_dns_pinned")
    @patch("acme2certifier.acme_srv.helper.proxy_check")
    def test_034_perform_validation_response_mismatch(
        self, mock_proxy_check, mock_url_get_dns_pinned, mock_fqdn_resolve
    ):
        """Test HTTP validation with response mismatch"""
        mock_fqdn_resolve.return_value = (["8.8.8.8"], False, None)
        mock_proxy_check.return_value = None
        mock_url_get_dns_pinned.return_value = (
            "wrong_response\nmore_content",
            200,
            None,
        )

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 403, "type": "urn:ietf:params:acme:error:incorrectResponse", "detail": "Key authorization not found or incorrect"}',
        )
        self.assertEqual(result.details["expected"], "test_token.test_thumb")
        self.assertEqual(result.details["received"], "wrong_response")
        self.logger.warning.assert_called_with(
            "http-01 keyauthorization mismatch: challenge=%s",
            "test",
        )
        warning_text = " ".join(
            str(call) for call in self.logger.warning.call_args_list
        )
        debug_text = " ".join(str(call) for call in self.logger.debug.call_args_list)
        self.assertNotIn("test_token", warning_text)
        self.assertNotIn("wrong_response", warning_text)
        self.assertIn("test_token.test_thumb", debug_text)
        self.assertIn("wrong_response", debug_text)
        self.assertIn("example.com", debug_text)
        self.assertIn(
            "http://example.com/.well-known/acme-challenge/test_token", debug_text
        )

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.url_get")
    @patch("acme2certifier.acme_srv.helper.proxy_check")
    def test_035_perform_validation_with_proxy(
        self, mock_proxy_check, mock_url_get, mock_fqdn_resolve
    ):
        """Test HTTP validation with proxy server (policy check + hostname fetch)"""
        mock_fqdn_resolve.return_value = (["8.8.8.8"], False, None)
        mock_proxy_check.return_value = "http://proxy.example.com:8080"
        expected_response = "test_token.test_thumb"
        mock_url_get.return_value = (expected_response, 200, None)

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
            proxy_servers={"example.com": "http://proxy.example.com:8080"},
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)

        # Verify proxy_check was called
        mock_proxy_check.assert_called_once_with(
            self.logger,
            "example.com",
            {"example.com": "http://proxy.example.com:8080"},
        )

        # Verify url_get was called with proxy (pinning skipped for proxy path)
        mock_url_get.assert_called_once_with(
            self.logger,
            "http://example.com/.well-known/acme-challenge/test_token",
            dns_server_list=None,
            proxy_server="http://proxy.example.com:8080",
            verify=False,
            timeout=10,
            http01_restrict_redirects=True,
            max_redirects=5,
            allow_ip_redirect=False,
            block_private=False,
        )

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.url_get_dns_pinned")
    def test_036_perform_validation_block_private_ips(
        self, mock_url_get_dns_pinned, mock_fqdn_resolve
    ):
        """Strict mode rejects private resolved addresses"""
        mock_fqdn_resolve.return_value = (["10.0.0.5"], False, None)

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="internal.example.com",
            options={"http01_block_private_ips": True},
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertIn("rejectedIdentifier", result.error_message)
        mock_url_get_dns_pinned.assert_not_called()

    @patch("acme2certifier.acme_srv.helper.ip_validate")
    @patch("acme2certifier.acme_srv.helper.url_get_dns_pinned")
    def test_037_perform_validation_block_loopback_in_strict_mode(
        self, mock_url_get_dns_pinned, mock_ip_validate
    ):
        """Strict mode rejects loopback IP identifiers"""
        mock_ip_validate.return_value = ("127.0.0.1", False)

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="ip",
            authorization_value="127.0.0.1",
            options={"http01_block_private_ips": True},
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertIn("rejectedIdentifier", result.error_message)
        mock_url_get_dns_pinned.assert_not_called()

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.url_get_dns_pinned")
    def test_038_perform_validation_allows_private_by_default(
        self, mock_url_get_dns_pinned, mock_fqdn_resolve
    ):
        """Default (enterprise) mode allows RFC1918 and pins the fetch"""
        mock_fqdn_resolve.return_value = (["10.0.0.5"], False, None)
        mock_url_get_dns_pinned.return_value = ("test_token.test_thumb", 200, None)

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="internal.example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        mock_url_get_dns_pinned.assert_called_once_with(
            self.logger,
            host="internal.example.com",
            path="/.well-known/acme-challenge/test_token",
            pinned_ips=["10.0.0.5"],
            verify=False,
            timeout=10,
            max_redirects=5,
            allow_ip_redirect=False,
            block_private=False,
            dns_server_list=None,
        )

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.url_get_dns_pinned")
    def test_039_perform_validation_strict_uses_public_from_mixed(
        self, mock_url_get_dns_pinned, mock_fqdn_resolve
    ):
        """Strict mode pins to public IPs when mixed with private"""
        mock_fqdn_resolve.return_value = (
            ["10.0.0.5", "8.8.8.8"],
            False,
            None,
        )
        mock_url_get_dns_pinned.return_value = ("test_token.test_thumb", 200, None)

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
            options={"http01_block_private_ips": True},
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        mock_url_get_dns_pinned.assert_called_once_with(
            self.logger,
            host="example.com",
            path="/.well-known/acme-challenge/test_token",
            pinned_ips=["8.8.8.8"],
            verify=False,
            timeout=10,
            max_redirects=5,
            allow_ip_redirect=False,
            block_private=True,
            dns_server_list=None,
        )

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.url_get_dns_pinned")
    def test_040_perform_validation_invalid_max_redirects_falls_back(
        self, mock_url_get_dns_pinned, mock_fqdn_resolve
    ):
        """Non-integer http01_max_redirects falls back to 5"""
        mock_fqdn_resolve.return_value = (["8.8.8.8"], False, None)
        mock_url_get_dns_pinned.return_value = ("test_token.test_thumb", 200, None)

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
            options={"http01_max_redirects": "not-an-int"},
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertEqual(5, mock_url_get_dns_pinned.call_args.kwargs["max_redirects"])

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.url_get_dns_pinned")
    def test_041_perform_validation_error_hides_fetch_outcome(
        self, mock_url_get_dns_pinned, mock_fqdn_resolve
    ):
        """Failed fetches share one client-facing error (no status oracle)"""
        mock_fqdn_resolve.return_value = (["8.8.8.8"], False, None)
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        errors = set()
        for fetch_result in (
            ("wrong_response", 200, None),
            ("", 200, None),
            ("Forbidden", 403, "http://10.0.0.1/admin Forbidden"),
            ("Not Found", 404, "http://10.0.0.1/admin Not Found"),
            (None, 500, "Could not fetch URL: http://10.0.0.1/ - Connection error."),
        ):
            mock_url_get_dns_pinned.return_value = fetch_result
            result = self.validator.perform_validation(context)
            self.assertFalse(result.success)
            errors.add(result.error_message)

        self.assertEqual(
            {
                '{"status": 403, "type": "urn:ietf:params:acme:error:incorrectResponse", "detail": "Key authorization not found or incorrect"}'
            },
            errors,
        )

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    def test_042_perform_validation_rejects_mailbox_dns_identifier(
        self, mock_fqdn_resolve
    ):
        """Rewritten mailboxes stored as dns must not pass http-01."""
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="user@mail.example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 400, "type": "urn:ietf:params:acme:error:malformed", "detail": "HTTP-01 identifier is not a DNS name"}',
        )
        mock_fqdn_resolve.assert_not_called()


class TestDnsChallengeValidator(unittest.TestCase):
    """Test cases for DnsChallengeValidator"""

    def setUp(self):
        """Setup for DNS validator tests"""
        self.logger = Mock(spec=logging.Logger)
        self.validator = DnsChallengeValidator(self.logger)

    def test_040_get_challenge_type(self):
        """Test get_challenge_type returns correct type"""
        result = self.validator.get_challenge_type()
        self.assertEqual(result, "dns-01")

    def test_041_perform_validation_import_error(self):
        """Test perform_validation with import error"""
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        # Mock the import to raise ImportError
        with patch(
            "builtins.__import__", side_effect=ImportError("Module not found")
        ) as mock_import:

            def selective_import_error(name, *args, **kwargs):
                if name == "acme2certifier.acme_srv.helper" or (
                    len(args) > 0 and "acme2certifier.acme_srv.helper" in str(args)
                ):
                    raise ImportError("Module not found")
                return mock_import.return_value

            mock_import.side_effect = selective_import_error

            result = self.validator.perform_validation(context)

            self.assertFalse(result.success)
            self.assertTrue(result.invalid)
            self.assertIn("Required dependencies not available", result.error_message)
            self.assertIn("import_error", result.details)

    @patch("acme2certifier.acme_srv.helper.txt_get")
    @patch("acme2certifier.acme_srv.helper.b64_url_encode")
    @patch("acme2certifier.acme_srv.helper.sha256_hash")
    def test_042_perform_validation_basic_functionality(
        self, mock_sha256, mock_b64_encode, mock_txt_get
    ):
        """Test perform_validation basic functionality"""
        # Mock all external calls to avoid actual DNS lookups
        mock_sha256.return_value = b"mocked_hash"
        mock_b64_encode.return_value = "mocked_encoded_hash"
        mock_txt_get.return_value = []  # Empty DNS response

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        # This should not crash and return a ValidationResult
        result = self.validator.perform_validation(context)
        self.assertIsInstance(result, ValidationResult)

    @patch("acme2certifier.acme_srv.helper.b64_url_encode")
    @patch("acme2certifier.acme_srv.helper.sha256_hash")
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_043_perform_validation_success(
        self, mock_txt_get, mock_sha256_hash, mock_b64_url_encode
    ):
        """Test successful DNS validation"""
        # Setup mocks
        mock_sha256_hash.return_value = b"mocked_hash"
        mock_b64_url_encode.return_value = "expected_hash"
        mock_txt_get.return_value = ["expected_hash", "other_record"]

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)
        self.assertIsNone(result.error_message)
        self.assertEqual(result.details["dns_record"], "_acme-challenge.example.com")
        self.assertEqual(result.details["expected_hash"], "expected_hash")
        self.assertEqual(
            result.details["found_records"], ["expected_hash", "other_record"]
        )

        # Verify function calls
        mock_sha256_hash.assert_called_once_with(self.logger, "test_token.test_thumb")
        mock_b64_url_encode.assert_called_once_with(self.logger, b"mocked_hash")
        mock_txt_get.assert_called_once_with(
            self.logger, "_acme-challenge.example.com", None
        )

    @patch("acme2certifier.acme_srv.helper.b64_url_encode")
    @patch("acme2certifier.acme_srv.helper.sha256_hash")
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_044_perform_validation_hash_not_found(
        self, mock_txt_get, mock_sha256_hash, mock_b64_url_encode
    ):
        """Test DNS validation when expected hash is not found"""
        # Setup mocks
        mock_sha256_hash.return_value = b"mocked_hash"
        mock_b64_url_encode.return_value = "expected_hash"
        mock_txt_get.return_value = ["wrong_hash", "other_record"]

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 403, "type": "urn:ietf:params:acme:error:incorrectResponse", "detail": "DNS record not found or incorrect"}',
        )
        self.assertEqual(result.details["expected_hash"], "expected_hash")
        self.assertEqual(
            result.details["found_records"], ["wrong_hash", "other_record"]
        )

    @patch("acme2certifier.acme_srv.helper.b64_url_encode")
    @patch("acme2certifier.acme_srv.helper.sha256_hash")
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_045_perform_validation_wildcard_domain(
        self, mock_txt_get, mock_sha256_hash, mock_b64_url_encode
    ):
        """Test DNS validation with wildcard domain"""
        # Setup mocks
        mock_sha256_hash.return_value = b"mocked_hash"
        mock_b64_url_encode.return_value = "expected_hash"
        mock_txt_get.return_value = ["expected_hash"]

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="*.example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)

        # Verify that wildcard was handled correctly
        mock_txt_get.assert_called_once_with(
            self.logger, "_acme-challenge.example.com", None
        )

    @patch("acme2certifier.acme_srv.helper.b64_url_encode")
    @patch("acme2certifier.acme_srv.helper.sha256_hash")
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_046_perform_validation_with_dns_servers(
        self, mock_txt_get, mock_sha256_hash, mock_b64_url_encode
    ):
        """Test DNS validation with custom DNS servers"""
        # Setup mocks
        mock_sha256_hash.return_value = b"mocked_hash"
        mock_b64_url_encode.return_value = "expected_hash"
        mock_txt_get.return_value = ["expected_hash"]

        dns_servers = ["8.8.8.8", "1.1.1.1"]
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
            dns_servers=dns_servers,
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)

        # Verify DNS servers were passed to txt_get
        mock_txt_get.assert_called_once_with(
            self.logger, "_acme-challenge.example.com", dns_servers
        )

    def test_047_handle_wildcard_domain_with_wildcard(self):
        """Test _handle_wildcard_domain with wildcard domain"""
        result = self.validator._handle_wildcard_domain("*.example.com")
        self.assertEqual(result, "example.com")

    def test_048_handle_wildcard_domain_without_wildcard(self):
        """Test _handle_wildcard_domain with regular domain"""
        result = self.validator._handle_wildcard_domain("example.com")
        self.assertEqual(result, "example.com")

    def test_049_handle_wildcard_domain_subdomain_wildcard(self):
        """Test _handle_wildcard_domain with subdomain wildcard"""
        result = self.validator._handle_wildcard_domain("*.sub.example.com")
        self.assertEqual(result, "sub.example.com")

    @patch("acme2certifier.acme_srv.helper.b64_url_encode")
    @patch("acme2certifier.acme_srv.helper.sha256_hash")
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_050_perform_validation_empty_dns_records(
        self, mock_txt_get, mock_sha256_hash, mock_b64_url_encode
    ):
        """Test DNS validation with empty DNS records"""
        # Setup mocks
        mock_sha256_hash.return_value = b"mocked_hash"
        mock_b64_url_encode.return_value = "expected_hash"
        mock_txt_get.return_value = []

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(result.details["found_records"], [])

    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_051_perform_validation_unsupported_authorization_type(self, mock_txt_get):
        """dns-01 rejects identifier types other than dns."""
        mock_txt_get.return_value = ["expected_hash"]

        for authorization_type, authorization_value in (
            ("email", "user@mail.example.com"),
            ("ip", "192.0.2.1"),
            ("TNAuthList", "foo"),
        ):
            with self.subTest(authorization_type=authorization_type):
                context = ChallengeContext(
                    challenge_name="test",
                    token="test_token",
                    jwk_thumbprint="test_thumb",
                    authorization_type=authorization_type,
                    authorization_value=authorization_value,
                )

                result = self.validator.perform_validation(context)

                self.assertFalse(result.success)
                self.assertTrue(result.invalid)
                self.assertEqual(
                    json.loads(result.error_message),
                    {
                        "status": 400,
                        "type": "urn:ietf:params:acme:error:unsupported",
                        "detail": (
                            f"Unsupported authorization type: {authorization_type}"
                        ),
                    },
                )
                self.assertEqual(result.details, {"type": authorization_type})

        mock_txt_get.assert_not_called()

    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_052_perform_validation_rejects_mailbox_dns_identifier(self, mock_txt_get):
        """dns-01 rejects a rewritten mailbox stored as type dns."""
        mock_txt_get.return_value = ["expected_hash"]
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="user@mail.example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            json.loads(result.error_message),
            {
                "status": 400,
                "type": "urn:ietf:params:acme:error:malformed",
                "detail": "DNS-01 identifier is not a DNS name",
            },
        )
        mock_txt_get.assert_not_called()


class TestTlsAlpnChallengeValidator(unittest.TestCase):
    """Test cases for TlsAlpnChallengeValidator"""

    def setUp(self):
        """Setup for TLS-ALPN validator tests"""
        self.logger = Mock(spec=logging.Logger)
        self.validator = TlsAlpnChallengeValidator(self.logger)

    def test_051_get_challenge_type(self):
        """Test get_challenge_type returns correct type"""
        result = self.validator.get_challenge_type()
        self.assertEqual(result, "tls-alpn-01")

    def test_052_perform_validation_import_error(self):
        """Test perform_validation with import error"""
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        # Mock the import to raise ImportError
        with patch(
            "builtins.__import__", side_effect=ImportError("Module not found")
        ) as mock_import:

            def selective_import_error(name, *args, **kwargs):
                if name == "acme2certifier.acme_srv.helper" or (
                    len(args) > 0 and "acme2certifier.acme_srv.helper" in str(args)
                ):
                    raise ImportError("Module not found")
                return mock_import.return_value

            mock_import.side_effect = selective_import_error

            result = self.validator.perform_validation(context)

            self.assertFalse(result.success)
            self.assertTrue(result.invalid)
            self.assertIn("Required dependencies not available", result.error_message)
            self.assertIn("import_error", result.details)

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.sha256_hash_hex")
    @patch("acme2certifier.acme_srv.helper.servercert_get")
    @patch("acme2certifier.acme_srv.helper.proxy_check")
    def test_053_perform_validation_basic_functionality(
        self,
        mock_proxy_check,
        mock_servercert_get,
        mock_sha256_hash_hex,
        mock_fqdn_resolve,
    ):
        """Test perform_validation basic functionality"""
        # Mock all external calls to avoid actual network operations
        mock_fqdn_resolve.return_value = (
            [],
            True,
            "DNS resolution error",
        )  # DNS resolution failed
        mock_sha256_hash_hex.return_value = (
            "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"
        )
        mock_servercert_get.return_value = (None, None)
        mock_proxy_check.return_value = None

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        # This should not crash and return a ValidationResult
        result = self.validator.perform_validation(context)
        self.assertIsInstance(result, ValidationResult)

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.sha256_hash_hex")
    @patch("acme2certifier.acme_srv.helper.servercert_get")
    @patch("acme2certifier.acme_srv.helper.proxy_check")
    def test_054_perform_validation_dns_success(
        self,
        mock_proxy_check,
        mock_servercert_get,
        mock_sha256_hash_hex,
        mock_fqdn_resolve,
    ):
        """Test successful TLS-ALPN validation with DNS"""
        # Setup mocks
        mock_fqdn_resolve.return_value = (["192.168.1.1"], False, None)
        mock_sha256_hash_hex.return_value = (
            "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"
        )
        mock_servercert_get.return_value = ("mock_certificate", "acme-tls/1")
        mock_proxy_check.return_value = None

        # Mock the certificate validation method
        with patch.object(
            self.validator, "_validate_certificate_extensions", return_value=True
        ):
            context = ChallengeContext(
                challenge_name="test",
                token="test_token",
                jwk_thumbprint="test_thumb",
                authorization_type="dns",
                authorization_value="example.com",
            )

            result = self.validator.perform_validation(context)

            self.assertTrue(result.success)
            self.assertFalse(result.invalid)
            self.assertIsNone(result.error_message)

            # Verify function calls
            mock_fqdn_resolve.assert_called_once_with(
                self.logger, "example.com", None, catch_all=True
            )
            mock_sha256_hash_hex.assert_called_once_with(
                self.logger, "test_token.test_thumb"
            )
            mock_servercert_get.assert_called_once_with(
                self.logger,
                "example.com",
                443,
                None,
                "example.com",
                connect_host="192.168.1.1",
                timeout=10,
            )

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    def test_055_perform_validation_dns_resolution_failed(self, mock_fqdn_resolve):
        """Test TLS-ALPN validation with DNS resolution failure"""
        mock_fqdn_resolve.return_value = ([], True, "DNS resolution error")

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="invalid.example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 400, "type": "urn:ietf:params:acme:error:dns", "detail": "DNS resolution failed: DNS resolution error"}',
        )

    @patch("acme2certifier.acme_srv.helper.ip_validate")
    @patch("acme2certifier.acme_srv.helper.sha256_hash_hex")
    @patch("acme2certifier.acme_srv.helper.servercert_get")
    @patch("acme2certifier.acme_srv.helper.proxy_check")
    def test_056_perform_validation_ip_success(
        self,
        mock_proxy_check,
        mock_servercert_get,
        mock_sha256_hash_hex,
        mock_ip_validate,
    ):
        """Test successful TLS-ALPN validation with IP"""
        # Setup mocks
        mock_ip_validate.return_value = ("192.168.1.1", False)
        mock_sha256_hash_hex.return_value = (
            "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"
        )
        mock_servercert_get.return_value = ("mock_certificate", "acme-tls/1")
        mock_proxy_check.return_value = None

        # Mock the certificate validation method
        with patch.object(
            self.validator, "_validate_certificate_extensions", return_value=True
        ):
            context = ChallengeContext(
                challenge_name="test",
                token="test_token",
                jwk_thumbprint="test_thumb",
                authorization_type="ip",
                authorization_value="192.168.1.1",
            )

            result = self.validator.perform_validation(context)

            self.assertTrue(result.success)
            self.assertFalse(result.invalid)

            # Verify IP validation was called
            mock_ip_validate.assert_called_once_with(self.logger, "192.168.1.1")
            mock_servercert_get.assert_called_once_with(
                self.logger,
                "192.168.1.1",
                443,
                None,
                "192.168.1.1",
                connect_host="192.168.1.1",
                timeout=10,
            )

    @patch("acme2certifier.acme_srv.helper.ip_validate")
    def test_057_perform_validation_invalid_ip(self, mock_ip_validate):
        """Test TLS-ALPN validation with invalid IP"""
        mock_ip_validate.return_value = ("", True)

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="ip",
            authorization_value="invalid.ip",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 400, "type": "urn:ietf:params:acme:error:malformed", "detail": "Invalid IP address: invalid.ip"}',
        )

    def test_058_perform_validation_unsupported_authorization_type(self):
        """Test TLS-ALPN validation with unsupported authorization type"""
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="unsupported",
            authorization_value="test.example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 400, "type": "urn:ietf:params:acme:error:unsupported", "detail": "Unsupported authorization type: unsupported"}',
        )

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.sha256_hash_hex")
    @patch("acme2certifier.acme_srv.helper.servercert_get")
    @patch("acme2certifier.acme_srv.helper.proxy_check")
    def test_059_perform_validation_cert_retrieval_failed(
        self,
        mock_proxy_check,
        mock_servercert_get,
        mock_sha256_hash_hex,
        mock_fqdn_resolve,
    ):
        """Test TLS-ALPN validation with certificate retrieval failure"""
        # Setup mocks
        mock_fqdn_resolve.return_value = (["192.168.1.1"], False, None)
        mock_sha256_hash_hex.return_value = (
            "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"
        )
        mock_servercert_get.return_value = (None, None)  # Simulate failure
        mock_proxy_check.return_value = None

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertFalse(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 403, "type": "urn:ietf:params:acme:error:incorrectResponse", "detail": "TLS-ALPN-01 validation failed"}',
        )

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.sha256_hash_hex")
    @patch("acme2certifier.acme_srv.helper.servercert_get")
    @patch("acme2certifier.acme_srv.helper.proxy_check")
    def test_060_perform_validation_cert_validation_failed(
        self,
        mock_proxy_check,
        mock_servercert_get,
        mock_sha256_hash_hex,
        mock_fqdn_resolve,
    ):
        """Test TLS-ALPN validation with certificate validation failure"""
        # Setup mocks
        mock_fqdn_resolve.return_value = (["192.168.1.1"], False, None)
        mock_sha256_hash_hex.return_value = (
            "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"
        )
        mock_servercert_get.return_value = ("mock_certificate", "acme-tls/1")
        mock_proxy_check.return_value = None

        # Mock the certificate validation method to return False
        with patch.object(
            self.validator, "_validate_certificate_extensions", return_value=False
        ):
            context = ChallengeContext(
                challenge_name="test",
                token="test_token",
                jwk_thumbprint="test_thumb",
                authorization_type="dns",
                authorization_value="example.com",
            )

            result = self.validator.perform_validation(context)

            self.assertFalse(result.success)
            self.assertTrue(result.invalid)
            self.assertEqual(
                result.error_message,
                '{"status": 403, "type": "urn:ietf:params:acme:error:incorrectResponse", "detail": "TLS-ALPN-01 validation failed"}',
            )

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.sha256_hash_hex")
    @patch("acme2certifier.acme_srv.helper.servercert_get")
    @patch("acme2certifier.acme_srv.helper.proxy_check")
    def test_061_perform_validation_alpn_mismatch(
        self,
        mock_proxy_check,
        mock_servercert_get,
        mock_sha256_hash_hex,
        mock_fqdn_resolve,
    ):
        """TLS-ALPN validation fails when negotiated ALPN is wrong"""
        mock_fqdn_resolve.return_value = (["192.168.1.1"], False, None)
        mock_sha256_hash_hex.return_value = "a" * 64
        mock_servercert_get.return_value = ("mock_certificate", "http/1.1")
        mock_proxy_check.return_value = None

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )
        result = self.validator.perform_validation(context)
        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 403, "type": "urn:ietf:params:acme:error:incorrectResponse", "detail": "TLS-ALPN-01 validation failed"}',
        )
        self.assertEqual(result.details["selected_alpn"], "http/1.1")

    @patch("acme2certifier.acme_srv.helper.cert_san_get")
    @patch("acme2certifier.acme_srv.helper.fqdn_in_san_check")
    @patch("acme2certifier.acme_srv.helper.cert_acme_tls_alpn_extension_ok")
    def test_062_validate_certificate_extensions_success(
        self, mock_ext_ok, mock_fqdn_in_san_check, mock_cert_san_get
    ):
        """Test _validate_certificate_extensions with successful validation"""
        mock_cert_san_get.return_value = ["example.com", "www.example.com"]
        mock_fqdn_in_san_check.return_value = True
        mock_ext_ok.return_value = True
        digest = "a" * 64

        result = self.validator._validate_certificate_extensions(
            cert="mock_cert", sha256_digest_hex=digest, fqdn="example.com"
        )

        self.assertTrue(result)

        mock_cert_san_get.assert_called_once_with(
            self.logger, "mock_cert", recode=False
        )
        mock_fqdn_in_san_check.assert_called_once_with(
            self.logger, ["example.com", "www.example.com"], "example.com"
        )
        mock_ext_ok.assert_called_once_with(
            self.logger, "mock_cert", digest, recode=False
        )

    @patch("acme2certifier.acme_srv.helper.cert_san_get")
    @patch("acme2certifier.acme_srv.helper.fqdn_in_san_check")
    def test_063_validate_certificate_extensions_fqdn_not_in_san(
        self, mock_fqdn_in_san_check, mock_cert_san_get
    ):
        """Test _validate_certificate_extensions with FQDN not in SAN"""
        # Setup mocks
        mock_cert_san_get.return_value = ["other.example.com"]
        mock_fqdn_in_san_check.return_value = False

        result = self.validator._validate_certificate_extensions(
            cert="mock_cert", sha256_digest_hex="a" * 64, fqdn="example.com"
        )

        self.assertFalse(result)

    @patch("acme2certifier.acme_srv.helper.cert_san_get")
    @patch("acme2certifier.acme_srv.helper.fqdn_in_san_check")
    @patch("acme2certifier.acme_srv.helper.cert_acme_tls_alpn_extension_ok")
    def test_064_validate_certificate_extensions_extension_not_found(
        self, mock_ext_ok, mock_fqdn_in_san_check, mock_cert_san_get
    ):
        """Test _validate_certificate_extensions with extension not found"""
        mock_cert_san_get.return_value = ["example.com"]
        mock_fqdn_in_san_check.return_value = True
        mock_ext_ok.return_value = False

        result = self.validator._validate_certificate_extensions(
            cert="mock_cert", sha256_digest_hex="a" * 64, fqdn="example.com"
        )

        self.assertFalse(result)

    @patch("acme2certifier.acme_srv.helper.cert_san_get")
    @patch("acme2certifier.acme_srv.helper.fqdn_in_san_check")
    @patch("acme2certifier.acme_srv.helper.cert_acme_tls_alpn_extension_ok")
    def test_065_validate_certificate_extensions_basic_functionality(
        self, mock_ext_ok, mock_fqdn_in_san_check, mock_cert_san_get
    ):
        """Test _validate_certificate_extensions basic functionality"""
        mock_cert_san_get.return_value = ["example.com"]
        mock_fqdn_in_san_check.return_value = True
        mock_ext_ok.return_value = True

        result = self.validator._validate_certificate_extensions(
            cert="mock_cert", sha256_digest_hex="a" * 64, fqdn="example.com"
        )

        self.assertTrue(result)

    def test_066_validate_certificate_extensions_import_error(self):
        """Test _validate_certificate_extensions with import error"""
        # Mock the import to raise ImportError for the helper functions
        with patch(
            "builtins.__import__", side_effect=ImportError("Module not found")
        ) as mock_import:

            def selective_import_error(name, *args, **kwargs):
                if name == "acme2certifier.acme_srv.helper" or (
                    len(args) > 0 and "acme2certifier.acme_srv.helper" in str(args)
                ):
                    raise ImportError("Module not found")
                return mock_import.return_value

            mock_import.side_effect = selective_import_error

            result = self.validator._validate_certificate_extensions(
                cert="mock_cert",
                sha256_digest_hex="a" * 64,
                fqdn="example.com",
            )

            # Should return False when import fails
            self.assertFalse(result)

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.sha256_hash_hex")
    @patch("acme2certifier.acme_srv.helper.servercert_get")
    @patch("acme2certifier.acme_srv.helper.proxy_check")
    def test_067_perform_validation_with_proxy_servers(
        self,
        mock_proxy_check,
        mock_servercert_get,
        mock_sha256_hash_hex,
        mock_fqdn_resolve,
    ):
        """Test TLS-ALPN validation with proxy servers configured"""
        # Setup mocks
        mock_fqdn_resolve.return_value = (["192.168.1.1"], False, None)
        mock_sha256_hash_hex.return_value = (
            "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"
        )
        mock_servercert_get.return_value = ("mock_certificate", "acme-tls/1")
        mock_proxy_check.return_value = (
            "proxy.example.com:8080"  # Return a proxy server
        )

        # Mock the certificate validation method
        with patch.object(
            self.validator, "_validate_certificate_extensions", return_value=True
        ):
            context = ChallengeContext(
                challenge_name="test",
                token="test_token",
                jwk_thumbprint="test_thumb",
                authorization_type="dns",
                authorization_value="example.com",
            )
            # Set proxy_servers to trigger the proxy_check code path (line 73)
            context.proxy_servers = [
                "proxy1.example.com:8080",
                "proxy2.example.com:8080",
            ]

            result = self.validator.perform_validation(context)

            self.assertTrue(result.success)
            self.assertFalse(result.invalid)
            self.assertIsNone(result.error_message)

            # Verify that proxy_check was called with the correct parameters
            mock_proxy_check.assert_called_once_with(
                self.logger,
                "example.com",
                ["proxy1.example.com:8080", "proxy2.example.com:8080"],
            )
            # Verify that servercert_get was called with the proxy server and pinned IP
            mock_servercert_get.assert_called_once_with(
                self.logger,
                "example.com",
                443,
                "proxy.example.com:8080",
                "example.com",
                connect_host="192.168.1.1",
                timeout=10,
            )

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    def test_068_perform_validation_rejects_mailbox_dns_identifier(
        self, mock_fqdn_resolve
    ):
        """Rewritten mailboxes stored as dns must not pass tls-alpn-01."""
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="user@mail.example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            json.loads(result.error_message),
            {
                "status": 400,
                "type": "urn:ietf:params:acme:error:malformed",
                "detail": "TLS-ALPN-01 identifier is not a DNS name",
            },
        )
        mock_fqdn_resolve.assert_not_called()

    @patch("acme2certifier.acme_srv.helper.servercert_get")
    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    def test_069_tls_alpn_error_hides_handshake_outcome(
        self, mock_fqdn_resolve, mock_servercert_get
    ):
        """Failed TLS-ALPN-01 handshakes share one client-facing error."""
        mock_fqdn_resolve.return_value = (["93.184.216.34"], False, None)
        context = ChallengeContext(
            challenge_name="chal-oracle",
            token="tok",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )
        errors = set()
        with patch.object(
            self.validator, "_validate_certificate_extensions", return_value=False
        ):
            for fetch_result in (
                (None, None),
                ("mock_cert", None),
                ("mock_cert", "h2"),
                ("mock_cert", "http/1.1"),
                ("mock_cert", "acme-tls/1"),
            ):
                mock_servercert_get.return_value = fetch_result
                result = self.validator.perform_validation(context)
                self.assertFalse(result.success)
                errors.add(result.error_message)

        self.assertEqual(
            {
                '{"status": 403, "type": "urn:ietf:params:acme:error:incorrectResponse", "detail": "TLS-ALPN-01 validation failed"}'
            },
            errors,
        )

    @patch("acme2certifier.acme_srv.helper.servercert_get")
    def test_070_tls_alpn_blocks_private_ip_identifier_when_enabled(
        self, mock_servercert_get
    ):
        """Non-global IP identifier is rejected before connect when block_private is on."""
        context = ChallengeContext(
            challenge_name="chal-ip-priv",
            token="tok",
            jwk_thumbprint="thumb",
            authorization_type="ip",
            authorization_value="127.0.0.1",
            options={"http01_block_private_ips": True},
        )
        result = self.validator.perform_validation(context)
        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            json.loads(result.error_message),
            {
                "status": 400,
                "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                "detail": "No allowed address for TLS-ALPN-01 validation",
            },
        )
        mock_servercert_get.assert_not_called()

    @patch("acme2certifier.acme_srv.helper.servercert_get")
    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    def test_071_tls_alpn_blocks_private_dns_target_when_enabled(
        self, mock_fqdn_resolve, mock_servercert_get
    ):
        """DNS identifier resolving only to private IPs is rejected before connect."""
        mock_fqdn_resolve.return_value = (["10.20.30.40"], False, None)
        context = ChallengeContext(
            challenge_name="chal-dns-priv",
            token="tok",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="internal.example.test",
            options={"http01_block_private_ips": True},
        )
        result = self.validator.perform_validation(context)
        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertIn("rejectedIdentifier", result.error_message)
        self.assertIn("TLS-ALPN-01 validation", result.error_message)
        mock_servercert_get.assert_not_called()
        mock_fqdn_resolve.assert_called_once_with(
            self.logger, "internal.example.test", None, catch_all=True
        )

    @patch("acme2certifier.acme_srv.helper.servercert_get")
    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    def test_072_tls_alpn_filters_private_ip_and_pins_global_ip(
        self, mock_fqdn_resolve, mock_servercert_get
    ):
        """Mixed private + global DNS answer pins the first global IP when blocking is on."""
        mock_fqdn_resolve.return_value = (
            ["10.20.30.40", "93.184.216.34"],
            False,
            None,
        )
        mock_servercert_get.return_value = ("mock_cert", "acme-tls/1")
        with patch.object(
            self.validator, "_validate_certificate_extensions", return_value=True
        ):
            context = ChallengeContext(
                challenge_name="chal-dns-mixed",
                token="tok",
                jwk_thumbprint="thumb",
                authorization_type="dns",
                authorization_value="mixed.example.test",
                options={"http01_block_private_ips": True},
            )
            result = self.validator.perform_validation(context)
        self.assertTrue(result.success)
        self.assertEqual(
            mock_servercert_get.call_args.kwargs.get("connect_host"),
            "93.184.216.34",
        )

    @patch("acme2certifier.acme_srv.helper.servercert_get")
    @patch("acme2certifier.acme_srv.helper.ip_validate")
    def test_073_tls_alpn_allows_private_ip_by_default(
        self, mock_ip_validate, mock_servercert_get
    ):
        """Default enterprise mode still connects to RFC1918 IP identifiers."""
        mock_ip_validate.return_value = ("192.168.1.1", False)
        mock_servercert_get.return_value = ("mock_cert", "acme-tls/1")
        with patch.object(
            self.validator, "_validate_certificate_extensions", return_value=True
        ):
            context = ChallengeContext(
                challenge_name="chal-ip-default",
                token="tok",
                jwk_thumbprint="thumb",
                authorization_type="ip",
                authorization_value="192.168.1.1",
            )
            result = self.validator.perform_validation(context)
        self.assertTrue(result.success)
        mock_servercert_get.assert_called_once()
        self.assertEqual(
            mock_servercert_get.call_args.kwargs.get("connect_host"),
            "192.168.1.1",
        )

    @patch("acme2certifier.acme_srv.helper.servercert_get")
    @patch("acme2certifier.acme_srv.helper.ip_validate")
    def test_074_tls_alpn_pins_global_ip_identifier_when_blocking_enabled(
        self, mock_ip_validate, mock_servercert_get
    ):
        """A global IP identifier is pinned as the connect host when blocking is on."""
        mock_ip_validate.return_value = ("93.184.216.34", False)
        mock_servercert_get.return_value = ("mock_cert", "acme-tls/1")
        with patch.object(
            self.validator, "_validate_certificate_extensions", return_value=True
        ):
            context = ChallengeContext(
                challenge_name="chal-ip-global",
                token="tok",
                jwk_thumbprint="thumb",
                authorization_type="ip",
                authorization_value="93.184.216.34",
                options={"http01_block_private_ips": True},
            )
            result = self.validator.perform_validation(context)
        self.assertTrue(result.success)
        mock_servercert_get.assert_called_once()
        self.assertEqual(
            mock_servercert_get.call_args.kwargs.get("connect_host"),
            "93.184.216.34",
        )


class TestEmailReplyChallengeValidator(unittest.TestCase):
    """Test cases for EmailReplyChallengeValidator"""

    def setUp(self):
        """Setup for Email Reply validator tests"""
        self.logger = Mock(spec=logging.Logger)
        self.validator = EmailReplyChallengeValidator(self.logger)

    def test_068_get_challenge_type(self):
        """Test get_challenge_type returns correct type"""
        result = self.validator.get_challenge_type()
        self.assertEqual(result, "email-reply-00")

    def test_069_perform_validation_import_error(self):
        """Test perform_validation with import error"""
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        # Mock the import to raise ImportError
        with patch(
            "builtins.__import__", side_effect=ImportError("Module not found")
        ) as mock_import:

            def selective_import_error(name, *args, **kwargs):
                if name == "acme2certifier.acme_srv.email_handler" or (
                    len(args) > 0
                    and "acme2certifier.acme_srv.email_handler" in str(args)
                ):
                    raise ImportError("Module not found")
                return mock_import.return_value

            mock_import.side_effect = selective_import_error

            result = self.validator.perform_validation(context)

            self.assertFalse(result.success)
            self.assertTrue(result.invalid)
            self.assertIn("Email handler not available", result.error_message)
            self.assertIn("import_error", result.details)

    @patch("acme2certifier.acme_srv.email_handler.EmailHandler")
    def test_070_perform_validation_basic_functionality(self, mock_email_handler):
        """Test perform_validation basic functionality"""
        # Setup a basic mock that doesn't crash
        mock_handler_instance = Mock()
        mock_handler_instance.receive.return_value = None
        mock_email_handler.return_value.__enter__.return_value = mock_handler_instance

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="email",
            authorization_value="test@example.com",
        )

        # This should not crash and return a ValidationResult
        result = self.validator.perform_validation(context)
        self.assertIsInstance(result, ValidationResult)

    @patch("acme2certifier.acme_srv.email_handler.EmailHandler")
    @patch.object(EmailReplyChallengeValidator, "_generate_email_keyauth")
    @patch.object(EmailReplyChallengeValidator, "_extract_email_keyauth")
    def test_071_perform_validation_success(
        self, mock_extract, mock_generate, mock_email_handler
    ):
        """Test successful email reply validation"""
        # Setup mocks
        mock_generate.return_value = ("expected_keyauth", "rfc_token1")
        mock_extract.return_value = "expected_keyauth"

        mock_handler_instance = Mock()
        mock_handler_instance.receive.return_value = {
            "body": "email_body_content",
            "from": "test@example.com",
        }
        mock_email_handler.return_value.__enter__.return_value = mock_handler_instance

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="email",
            authorization_value="test@example.com",
            keyauthorization="test_keyauth",
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)
        self.assertIsNone(result.error_message)
        self.assertEqual(result.details["calculated_keyauth"], "expected_keyauth")
        mock_handler_instance.receive.assert_called_once()
        self.assertEqual(
            mock_handler_instance.receive.call_args.kwargs["subject"], "rfc_token1"
        )

    @patch("acme2certifier.acme_srv.email_handler.EmailHandler")
    @patch.object(EmailReplyChallengeValidator, "_generate_email_keyauth")
    def test_072_perform_validation_no_email_received(
        self, mock_generate, mock_email_handler
    ):
        """Test validation with no email received"""
        # Setup mocks
        mock_generate.return_value = ("expected_keyauth", "rfc_token1")

        mock_handler_instance = Mock()
        mock_handler_instance.receive.return_value = None
        mock_email_handler.return_value.__enter__.return_value = mock_handler_instance

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="email",
            authorization_value="test@example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertFalse(result.invalid)
        self.assertEqual(
            result.error_message, "No email received or email body missing"
        )
        self.logger.warning.assert_called()
        warn_args = self.logger.warning.call_args[0]
        self.assertIn(
            "no email received or email body missing challenge=%s", warn_args[0]
        )
        self.assertEqual(warn_args[1], "test")

    @patch("acme2certifier.acme_srv.email_handler.EmailHandler")
    @patch.object(EmailReplyChallengeValidator, "_generate_email_keyauth")
    def test_073_perform_validation_email_missing_body(
        self, mock_generate, mock_email_handler
    ):
        """Test validation with email missing body"""
        # Setup mocks
        mock_generate.return_value = ("expected_keyauth", "rfc_token1")

        mock_handler_instance = Mock()
        mock_handler_instance.receive.return_value = {"subject": "ACME challenge"}
        mock_email_handler.return_value.__enter__.return_value = mock_handler_instance

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="email",
            authorization_value="test@example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertFalse(result.invalid)
        self.assertEqual(
            result.error_message, "No email received or email body missing"
        )
        self.logger.warning.assert_called()
        warn_args = self.logger.warning.call_args[0]
        self.assertIn(
            "no email received or email body missing challenge=%s", warn_args[0]
        )

    @patch("acme2certifier.acme_srv.email_handler.EmailHandler")
    @patch.object(EmailReplyChallengeValidator, "_generate_email_keyauth")
    @patch.object(EmailReplyChallengeValidator, "_extract_email_keyauth")
    def test_074_perform_validation_keyauth_mismatch(
        self, mock_extract, mock_generate, mock_email_handler
    ):
        """Test validation with keyauth mismatch"""
        # Setup mocks
        mock_generate.return_value = ("expected_keyauth", "rfc_token1")
        mock_extract.return_value = "wrong_keyauth"

        mock_handler_instance = Mock()
        mock_handler_instance.receive.return_value = {
            "body": "email_body_content",
            "from": "test@example.com",
        }
        mock_email_handler.return_value.__enter__.return_value = mock_handler_instance

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="email",
            authorization_value="test@example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(result.error_message, "Email keyauthorization mismatch")
        self.assertEqual(result.details["expected"], "expected_keyauth")
        self.assertEqual(result.details["received"], "wrong_keyauth")

    @patch(
        "acme2certifier.acme_srv.challenge_validators.email_reply_validator.convert_byte_to_string"
    )
    @patch(
        "acme2certifier.acme_srv.challenge_validators.email_reply_validator.b64_url_encode"
    )
    @patch(
        "acme2certifier.acme_srv.challenge_validators.email_reply_validator.sha256_hash"
    )
    def test_075_generate_email_keyauth(
        self, mock_sha256, mock_b64_encode, mock_convert
    ):
        """Test _generate_email_keyauth method"""
        mock_sha256.return_value = b"hash_result"
        mock_b64_encode.return_value = b"encoded_result"
        mock_convert.return_value = "string_result"

        result, rfc_token = self.validator._generate_email_keyauth(
            challenge_name="test_challenge",
            rfc_token2="token2",
            jwk_thumbprint="thumb",
            rfc_token1="token1",
        )

        self.assertEqual(result, "string_result")
        self.assertEqual(rfc_token, "token1")

        # Verify function calls
        mock_sha256.assert_called_once_with(self.logger, "token1token2.thumb")
        mock_b64_encode.assert_called_once_with(self.logger, b"hash_result")
        mock_convert.assert_called_once_with(b"encoded_result")

    def test_076_filter_email_matching_subject(self):
        """Test _filter_email with matching subject"""
        email_data = {
            "subject": "ACME: token123",
            "body": "test email body",
            "from": "user@example.com",
        }
        rfc_token1 = "token123"

        result = self.validator._filter_email(
            email_data, rfc_token1, "user@example.com"
        )

        self.assertEqual(result, email_data)

    def test_077_filter_email_non_matching_subject(self):
        """Test _filter_email with non-matching subject"""
        email_data = {"subject": "Different subject", "body": "test email body"}
        rfc_token1 = "token123"

        result = self.validator._filter_email(
            email_data, rfc_token1, "user@example.com"
        )

        self.assertIsNone(result)

    def test_078_filter_email_missing_subject(self):
        """Test _filter_email with missing subject"""
        email_data = {"body": "test email body"}
        rfc_token1 = "token123"

        result = self.validator._filter_email(
            email_data, rfc_token1, "user@example.com"
        )

        self.assertIsNone(result)

    def test_079_filter_email_wrong_sender(self):
        """Test _filter_email rejects matching subject from wrong sender"""
        email_data = {
            "subject": "ACME: token123",
            "from": "attacker@example.com",
        }

        result = self.validator._filter_email(
            email_data, "token123", "user@example.com"
        )

        self.assertIsNone(result)

    @patch("acme2certifier.acme_srv.email_handler.EmailHandler")
    @patch.object(EmailReplyChallengeValidator, "_generate_email_keyauth")
    def test_080_perform_validation_from_mismatch(
        self, mock_generate, mock_email_handler
    ):
        """Test validation rejects reply From that does not match identifier"""
        mock_generate.return_value = ("expected_keyauth", "rfc_token1")

        mock_handler_instance = Mock()
        mock_handler_instance.receive.return_value = {
            "body": "email body",
            "from": "attacker@example.com",
        }
        mock_email_handler.return_value.__enter__.return_value = mock_handler_instance

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="email",
            authorization_value="user@example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            result.error_message, "Reply From does not match email identifier"
        )

    @patch("acme2certifier.acme_srv.email_handler.EmailHandler")
    @patch.object(EmailReplyChallengeValidator, "_generate_email_keyauth")
    @patch.object(EmailReplyChallengeValidator, "_extract_email_keyauth")
    def test_081_perform_validation_list_headers_rejected(
        self, mock_extract, mock_generate, mock_email_handler
    ):
        """Test validation rejects replies with List-* headers"""
        mock_generate.return_value = ("expected_keyauth", "rfc_token1")
        mock_extract.return_value = "expected_keyauth"

        mock_handler_instance = Mock()
        mock_handler_instance.receive.return_value = {
            "body": "email body",
            "from": "user@example.com",
            "has_list_headers": True,
        }
        mock_email_handler.return_value.__enter__.return_value = mock_handler_instance

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="email",
            authorization_value="user@example.com",
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(result.error_message, "List-* headers not allowed in response")

    @patch("acme2certifier.acme_srv.email_handler.EmailHandler")
    @patch.object(EmailReplyChallengeValidator, "_generate_email_keyauth")
    @patch.object(EmailReplyChallengeValidator, "_extract_email_keyauth")
    def test_082_perform_validation_threading_mismatch(
        self, mock_extract, mock_generate, mock_email_handler
    ):
        """Test validation rejects wrong In-Reply-To when threading headers present"""
        mock_generate.return_value = ("expected_keyauth", "rfc_token1")
        mock_extract.return_value = "expected_keyauth"

        mock_handler_instance = Mock()
        mock_handler_instance.receive.return_value = {
            "body": "email body",
            "from": "user@example.com",
            "in_reply_to": "<wrong@example.com>",
        }
        mock_email_handler.return_value.__enter__.return_value = mock_handler_instance

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="email",
            authorization_value="user@example.com",
            options={"challenge_message_id": "<challenge@example.com>"},
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertIn("Message-ID", result.error_message)

    @patch("acme2certifier.acme_srv.email_handler.EmailHandler")
    @patch.object(EmailReplyChallengeValidator, "_generate_email_keyauth")
    @patch.object(EmailReplyChallengeValidator, "_extract_email_keyauth")
    def test_083_perform_validation_threading_match(
        self, mock_extract, mock_generate, mock_email_handler
    ):
        """Test validation accepts matching In-Reply-To header"""
        mock_generate.return_value = ("expected_keyauth", "rfc_token1")
        mock_extract.return_value = "expected_keyauth"

        mock_handler_instance = Mock()
        mock_handler_instance.receive.return_value = {
            "body": "email body",
            "from": "user@example.com",
            "in_reply_to": "<challenge@example.com>",
        }
        mock_email_handler.return_value.__enter__.return_value = mock_handler_instance

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="email",
            authorization_value="user@example.com",
            options={"challenge_message_id": "<challenge@example.com>"},
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)

    def test_084_extract_email_keyauth_valid_format(self):
        """Test _extract_email_keyauth with valid format"""
        email_body = """
        Some email content
        -----BEGIN ACME RESPONSE-----
        test_keyauth_value
        -----END ACME RESPONSE-----
        More content
        """

        result = self.validator._extract_email_keyauth(email_body)

        self.assertEqual(result, "test_keyauth_value")

    def test_085_extract_email_keyauth_multiline_response(self):
        """Test _extract_email_keyauth with multiline response"""
        email_body = """
        Some email content
        -----BEGIN ACME RESPONSE-----
        test_keyauth_value
        with multiple lines
        -----END ACME RESPONSE-----
        More content
        """

        result = self.validator._extract_email_keyauth(email_body)

        self.assertEqual(result, "test_keyauth_value\n        with multiple lines")

    def test_086_extract_email_keyauth_no_match(self):
        """Test _extract_email_keyauth with no match"""
        email_body = "Some email content without ACME response"

        result = self.validator._extract_email_keyauth(email_body)

        self.assertIsNone(result)

    def test_087_extract_email_keyauth_empty_body(self):
        """Test _extract_email_keyauth with empty body"""
        result = self.validator._extract_email_keyauth("")

        self.assertIsNone(result)

    def test_088_extract_email_keyauth_none_body(self):
        """Test _extract_email_keyauth with None body"""
        result = self.validator._extract_email_keyauth(None)

        self.assertIsNone(result)

    def test_089_extract_email_keyauth_base64url(self):
        """Test _extract_email_keyauth with base64url characters (.-_)"""
        email_body = """
-----BEGIN ACME RESPONSE-----
abc-DEF_123.xyz==
-----END ACME RESPONSE-----
"""
        result = self.validator._extract_email_keyauth(email_body)
        self.assertEqual(result, "abc-DEF_123.xyz==")

    def test_090_extract_email_keyauth_empty_block(self):
        """Test _extract_email_keyauth with empty ACME response block"""
        email_body = """
-----BEGIN ACME RESPONSE-----
-----END ACME RESPONSE-----
"""
        result = self.validator._extract_email_keyauth(email_body)
        self.assertIsNone(result)

    def test_091_sender_matches_identifier_empty_after_normalize(self):
        """_sender_matches_identifier returns False when normalize yields empty"""
        self.assertFalse(
            self.validator._sender_matches_identifier("", "user@example.com")
        )
        self.assertFalse(
            self.validator._sender_matches_identifier("user@example.com", "")
        )
        self.assertFalse(self.validator._sender_matches_identifier("not-an-email", "x"))

    def test_092_thread_matches_challenge_no_stored_message_id(self):
        """_thread_matches_challenge skips when headers present but no stored Message-ID"""
        email_data = {"in_reply_to": "<challenge@example.com>", "references": ""}
        self.assertIsNone(self.validator._thread_matches_challenge(email_data, None))
        self.assertIsNone(self.validator._thread_matches_challenge(email_data, ""))

    def test_093_filter_email_token1_not_logged(self):
        """_filter_email logs neither token1 nor the subject of a mail"""
        self.validator.logger = Mock()
        for email_data in (
            {"subject": "ACME: token123", "from": "user@example.com"},
            {"subject": "ACME: token123", "from": "attacker@example.com"},
            {"subject": "Re: ACME: othertoken", "from": "user@example.com"},
        ):
            self.validator._filter_email(email_data, "token123", "user@example.com")

        logged = str(self.validator.logger.mock_calls)
        self.assertNotIn("token123", logged)
        self.assertNotIn("othertoken", logged)

    def test_094_extract_message_ids_stops_at_angle_bracket(self):
        """_extract_message_ids yields no id that spans a '<' or whitespace"""
        self.assertEqual(
            self.validator._extract_message_ids(
                "<<challenge@example.com>", "<a@example.com>\r\n <b@example.com> <c d>"
            ),
            {"<challenge@example.com>", "<a@example.com>", "<b@example.com>"},
        )

    def test_095_extract_message_ids_unterminated_is_linear(self):
        """_extract_message_ids stays linear on headers of '<' with no closing '>'"""
        started = time.process_time()
        self.assertEqual(self.validator._extract_message_ids("<" * 200000, ""), set())
        self.assertEqual(
            self.validator._extract_message_ids("", "\r\n ".join(["<" * 900] * 200)),
            set(),
        )
        self.assertLess(time.process_time() - started, 2)


class TestTkauthChallengeValidator(unittest.TestCase):
    """Test cases for TkauthChallengeValidator"""

    def setUp(self):
        """Setup for TKAuth validator tests"""
        self.logger = Mock(spec=logging.Logger)
        self.validator = TkauthChallengeValidator(self.logger)

    def test_093_get_challenge_type(self):
        """Test get_challenge_type returns correct type"""
        result = self.validator.get_challenge_type()
        self.assertEqual(result, "tkauth-01")

    def test_094_perform_validation_fails_closed(self):
        """Test perform_validation refuses the challenge without acknowledgement"""
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        with patch.dict("os.environ", {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(result.error_message, NOT_IMPLEMENTED_MSG)
        self.assertEqual(result.details["validation_type"], "tkauth-01")
        self.assertEqual(result.details["authorization_value"], "example.com")

    def test_095_perform_validation_logs_error_when_refused(self):
        """Test perform_validation logs the break-glass hint when refusing"""
        logger = logging.getLogger("test_a2c")
        validator = TkauthChallengeValidator(logger)
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        with patch.dict("os.environ", {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            with self.assertLogs("test_a2c", level="ERROR") as lcm:
                validator.perform_validation(context)

        self.assertTrue(
            any(
                NOT_IMPLEMENTED_MSG in line and SECURITY_DISABLE_ACK_ENV in line
                for line in lcm.output
            )
        )

    def test_096_perform_validation_acknowledged(self):
        """Test perform_validation accepts any token once acknowledged"""
        logger = logging.getLogger("test_a2c")
        validator = TkauthChallengeValidator(logger)
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        with patch.dict("os.environ", {SECURITY_DISABLE_ACK_ENV: "1"}, clear=False):
            with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
                result = validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)
        self.assertIsNone(result.error_message)
        self.assertTrue(
            any("SECURITY DISABLE ACKNOWLEDGED" in line for line in lcm.output)
        )


class TestSourceAddressValidator(unittest.TestCase):
    """Test cases for SourceAddressValidator"""

    def setUp(self):
        """Setup for Source Address validator tests"""
        self.logger = Mock(spec=logging.Logger)
        self.validator = SourceAddressValidator(
            self.logger, forward_check=True, reverse_check=True
        )

    def test_097_get_challenge_type(self):
        """Test get_challenge_type returns correct type"""
        result = self.validator.get_challenge_type()
        self.assertEqual(result, "source-address")

    def test_098_perform_validation_import_error(self):
        """Test perform_validation with import error"""
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )
        context.source_address = "192.168.1.1"

        # Mock the import to raise ImportError
        with patch(
            "builtins.__import__", side_effect=ImportError("Module not found")
        ) as mock_import:

            def selective_import_error(name, *args, **kwargs):
                if name == "acme2certifier.acme_srv.helper" or (
                    len(args) > 0 and "acme2certifier.acme_srv.helper" in str(args)
                ):
                    raise ImportError("Module not found")
                return mock_import.return_value

            mock_import.side_effect = selective_import_error

            result = self.validator.perform_validation(context)

            self.assertFalse(result.success)
            self.assertTrue(result.invalid)
            self.assertIn("Required dependencies not available", result.error_message)
            self.assertIn("import_error", result.details)

    @patch("acme2certifier.acme_srv.helper.ptr_resolve")
    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    def test_099_perform_validation_basic_functionality(
        self, mock_fqdn_resolve, mock_ptr_resolve
    ):
        """Test perform_validation basic functionality"""
        # Mock DNS resolution to prevent network calls
        mock_fqdn_resolve.return_value = (["192.168.1.1"], False, None)
        mock_ptr_resolve.return_value = ("example.com", False)

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )
        context.source_address = "192.168.1.1"

        # This should not crash and return a ValidationResult
        result = self.validator.perform_validation(context)
        self.assertIsInstance(result, ValidationResult)

    def test_100_perform_validation_no_source_address_checks_enabled(self):
        """Missing source with address checks enabled must fail closed (M4 item 2)."""
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )
        # No source_address set; setUp enables forward and reverse checks

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(result.details["message"], "No source address provided")
        self.assertIn("no source address provided", result.error_message)

    def test_101_perform_validation_no_source_address_checks_disabled(self):
        """Missing source is skipped only when neither address check is enabled."""
        validator = SourceAddressValidator(
            self.logger, forward_check=False, reverse_check=False
        )
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )

        result = validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)
        self.assertEqual(
            result.details["message"], "No source address provided, skipping validation"
        )

    @patch.object(SourceAddressValidator, "_perform_forward_check")
    @patch.object(SourceAddressValidator, "_perform_reverse_check")
    def test_102_perform_validation_both_checks_success(
        self, mock_reverse, mock_forward
    ):
        """Test successful validation with both checks enabled"""
        # Setup mocks
        mock_forward.return_value = {
            "forward_check_passed": True,
            "resolved_ips": ["192.168.1.1"],
        }
        mock_reverse.return_value = {
            "reverse_check_passed": True,
            "reverse_domains": ["example.com"],
        }

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )
        context.source_address = "192.168.1.1"
        context.dns_servers = []

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)

        # Verify method calls
        mock_forward.assert_called_once_with("example.com", "192.168.1.1", [])
        mock_reverse.assert_called_once_with("example.com", "192.168.1.1", [])

    @patch.object(SourceAddressValidator, "_perform_forward_check")
    def test_103_perform_validation_forward_check_failed(self, mock_forward):
        """Test validation with forward check failure"""
        mock_forward.return_value = {
            "forward_check_passed": False,
            "resolved_ips": ["192.168.1.100"],
        }

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )
        context.source_address = "192.168.1.1"
        context.dns_servers = []

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 400, "type": "urn:ietf:params:acme:error:unauthorized", "detail": "Forward check failed: Forward address check failed"}',
        )

    @patch.object(SourceAddressValidator, "_perform_forward_check")
    @patch.object(SourceAddressValidator, "_perform_reverse_check")
    def test_104_perform_validation_reverse_check_failed(
        self, mock_reverse, mock_forward
    ):
        """Test validation with reverse check failure"""
        mock_forward.return_value = {
            "forward_check_passed": True,
            "resolved_ips": ["192.168.1.1"],
        }
        mock_reverse.return_value = {
            "reverse_check_passed": False,
            "reverse_domains": ["other.com"],
        }

        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )
        context.source_address = "192.168.1.1"
        context.dns_servers = []

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(
            result.error_message,
            '{"status": 400, "type": "urn:ietf:params:acme:error:unauthorized", "detail": "Reverse check failed: Reverse address check failed"}',
        )

    def test_105_perform_validation_forward_only(self):
        """Test validation with only forward check enabled"""
        validator = SourceAddressValidator(
            self.logger, forward_check=True, reverse_check=False
        )

        with patch.object(validator, "_perform_forward_check") as mock_forward:
            mock_forward.return_value = {
                "forward_check_passed": True,
                "resolved_ips": ["192.168.1.1"],
            }

            context = ChallengeContext(
                challenge_name="test",
                token="test_token",
                jwk_thumbprint="test_thumb",
                authorization_type="dns",
                authorization_value="example.com",
            )
            context.source_address = "192.168.1.1"
            context.dns_servers = []

            result = validator.perform_validation(context)

            self.assertTrue(result.success)
            self.assertFalse(result.invalid)
            mock_forward.assert_called_once()

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    def test_106_perform_forward_check_success(self, mock_fqdn_resolve):
        """Test _perform_forward_check success"""
        mock_fqdn_resolve.return_value = (["192.168.1.1", "192.168.1.2"], False, None)

        result = self.validator._perform_forward_check("example.com", "192.168.1.1", [])

        self.assertTrue(result["forward_check_passed"])
        self.assertEqual(result["resolved_ips"], ["192.168.1.1", "192.168.1.2"])
        self.assertEqual(result["domain"], "example.com")

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    def test_107_perform_forward_check_failure(self, mock_fqdn_resolve):
        """Test _perform_forward_check failure"""
        mock_fqdn_resolve.return_value = (
            ["192.168.1.100"],
            False,
            None,
        )  # Different IP

        result = self.validator._perform_forward_check("example.com", "192.168.1.1", [])

        self.assertFalse(result["forward_check_passed"])
        self.assertEqual(result["resolved_ips"], ["192.168.1.100"])

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    def test_108_perform_forward_check_exception(self, mock_fqdn_resolve):
        """Test _perform_forward_check with exception"""
        mock_fqdn_resolve.side_effect = Exception("DNS error")

        result = self.validator._perform_forward_check("example.com", "192.168.1.1", [])

        self.assertFalse(result["forward_check_passed"])
        self.assertEqual(result["error"], "DNS error")

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.ptr_resolve")
    def test_109_perform_reverse_check_success(
        self, mock_ptr_resolve, mock_fqdn_resolve
    ):
        """Exact PTR + FCrDNS (source IP in PTR A/AAAA) passes reverse check."""
        mock_ptr_resolve.return_value = ("example.com", False)
        mock_fqdn_resolve.return_value = (["192.168.1.1"], False, None)

        result = self.validator._perform_reverse_check("example.com", "192.168.1.1", [])

        self.assertTrue(result["reverse_check_passed"])
        self.assertEqual(result["reverse_domains"], ["example.com"])
        self.assertEqual(result["fcrdns_resolved_ips"], ["192.168.1.1"])
        mock_fqdn_resolve.assert_called_once()

    @patch("acme2certifier.acme_srv.helper.ptr_resolve")
    def test_110_perform_reverse_check_failure(self, mock_ptr_resolve):
        """Test _perform_reverse_check failure when PTR hostname does not match"""
        mock_ptr_resolve.return_value = ("other.com", False)

        result = self.validator._perform_reverse_check("example.com", "192.168.1.1", [])

        self.assertFalse(result["reverse_check_passed"])
        self.assertEqual(result["reverse_domains"], ["other.com"])
        self.assertEqual(result["error"], "No matching domains found")

    @patch("acme2certifier.acme_srv.helper.ptr_resolve")
    def test_111_perform_reverse_check_exception(self, mock_ptr_resolve):
        """Test _perform_reverse_check with exception"""
        mock_ptr_resolve.side_effect = Exception("PTR error")

        result = self.validator._perform_reverse_check("example.com", "192.168.1.1", [])

        self.assertFalse(result["reverse_check_passed"])
        self.assertEqual(result["error"], "PTR error")

    def test_112_domain_matches_exact(self):
        """Test _domain_matches with exact match"""
        result = self.validator._domain_matches("example.com", "example.com")
        self.assertTrue(result)

    def test_113_domain_matches_subdomain_rejected(self):
        """Subdomain PTR must not validate a parent authz name (M4 item 1)."""
        self.assertFalse(
            self.validator._domain_matches("example.com", "www.example.com")
        )
        self.assertFalse(self.validator._domain_matches("bank.com", "x.bank.com"))

    def test_114_domain_matches_no_match(self):
        """Test _domain_matches with no match"""
        result = self.validator._domain_matches("example.com", "other.com")
        self.assertFalse(result)

    def test_115_domain_matches_case_insensitive(self):
        """Test _domain_matches is case insensitive"""
        result = self.validator._domain_matches("Example.Com", "EXAMPLE.COM")
        self.assertTrue(result)

    def test_116_domain_matches_trailing_dots(self):
        """Test _domain_matches handles trailing dots"""
        result = self.validator._domain_matches("example.com.", "example.com")
        self.assertTrue(result)

    def test_117_perform_validation_context_options_override(self):
        """Test perform_validation with context options overriding check settings"""
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="example.com",
        )
        context.source_address = "192.168.1.1"
        context.dns_servers = []
        # Set options to override the validator's default settings
        context.options = {
            "forward_address_check": False,
            "reverse_address_check": False,
        }

        # Mock the forward and reverse check methods to track if they're called
        with (
            patch.object(self.validator, "_perform_forward_check") as mock_forward,
            patch.object(self.validator, "_perform_reverse_check") as mock_reverse,
        ):

            result = self.validator.perform_validation(context)

            # Since both checks are disabled via options, neither should be called
            mock_forward.assert_not_called()
            mock_reverse.assert_not_called()

            # Should return success since no validation is performed
            self.assertTrue(result.success)
            self.assertFalse(result.invalid)

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    def test_118_perform_forward_check_dns_error_logging(self, mock_fqdn_resolve):
        """Test _perform_forward_check with DNS resolution error and logging"""
        # Setup mock to return an error message
        mock_fqdn_resolve.return_value = ([], False, "DNS resolution timeout")

        result = self.validator._perform_forward_check("example.com", "192.168.1.1", [])

        self.assertFalse(result["forward_check_passed"])
        self.assertEqual(result["error"], "DNS resolution timeout")
        self.assertEqual(result["domain"], "example.com")

        # Verify that the error was logged
        self.logger.error.assert_called_once_with(
            "Forward address check DNS resolution failed: %s", "DNS resolution timeout"
        )

    def test_119_domain_matches_empty_resolved_domain(self):
        """Test _domain_matches with empty resolved_domain returns False"""
        # Test with None resolved_domain
        result = self.validator._domain_matches("example.com", None)
        self.assertFalse(result)

        # Test with empty string resolved_domain
        result = self.validator._domain_matches("example.com", "")
        self.assertFalse(result)

        # Test with whitespace-only resolved_domain
        result = self.validator._domain_matches("example.com", "   ")
        self.assertFalse(result)

    @patch("acme2certifier.acme_srv.helper.ptr_resolve")
    def test_120_perform_reverse_check_ptr_invalid(self, mock_ptr_resolve):
        """Test _perform_reverse_check fails closed when ptr_resolve marks invalid"""
        mock_ptr_resolve.return_value = (None, True)

        result = self.validator._perform_reverse_check("example.com", "192.168.1.1", [])

        self.assertFalse(result["reverse_check_passed"])
        self.assertEqual(result["reverse_domains"], [])
        self.assertEqual(result["error"], "PTR resolution failed")

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.ptr_resolve")
    def test_121_perform_reverse_check_subdomain_rejected(
        self, mock_ptr_resolve, mock_fqdn_resolve
    ):
        """Subdomain PTR must not pass reverse check for a parent authz name."""
        mock_ptr_resolve.return_value = ("www.example.com", False)

        result = self.validator._perform_reverse_check("example.com", "192.168.1.1", [])

        self.assertFalse(result["reverse_check_passed"])
        self.assertEqual(result["reverse_domains"], ["www.example.com"])
        self.assertEqual(result["error"], "No matching domains found")
        mock_fqdn_resolve.assert_not_called()

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.ptr_resolve")
    def test_122_perform_reverse_check_exact_match_fcrdns(
        self, mock_ptr_resolve, mock_fqdn_resolve
    ):
        """Exact PTR still requires FCrDNS (source IP in PTR A/AAAA)."""
        mock_ptr_resolve.return_value = ("example.com", False)
        mock_fqdn_resolve.return_value = (["192.168.1.1"], False, None)

        result = self.validator._perform_reverse_check("example.com", "192.168.1.1", [])

        self.assertTrue(result["reverse_check_passed"])
        self.assertEqual(result["reverse_domains"], ["example.com"])

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.ptr_resolve")
    def test_123_perform_reverse_check_fcrdns_failure(
        self, mock_ptr_resolve, mock_fqdn_resolve
    ):
        """Exact PTR without forward confirmation must fail (M4 item 3)."""
        mock_ptr_resolve.return_value = ("bank.com", False)
        mock_fqdn_resolve.return_value = (["203.0.113.9"], False, None)

        result = self.validator._perform_reverse_check("bank.com", "192.0.2.1", [])

        self.assertFalse(result["reverse_check_passed"])
        self.assertTrue(result["error"].startswith("FCrDNS failed:"))
        self.assertEqual(result["fcrdns_resolved_ips"], ["203.0.113.9"])

    @patch("acme2certifier.acme_srv.helper.fqdn_resolve")
    @patch("acme2certifier.acme_srv.helper.ptr_resolve")
    def test_124_perform_reverse_check_fcrdns_check_disable(
        self, mock_ptr_resolve, mock_fqdn_resolve
    ):
        """fcrdns_check_disable allows exact PTR without A/AAAA confirmation."""
        validator = SourceAddressValidator(
            self.logger,
            forward_check=False,
            reverse_check=True,
            fcrdns_check_disable=True,
        )
        mock_ptr_resolve.return_value = ("bank.com", False)

        result = validator._perform_reverse_check("bank.com", "192.0.2.1", [])

        self.assertTrue(result["reverse_check_passed"])
        self.assertTrue(result["fcrdns_skipped"])
        mock_fqdn_resolve.assert_not_called()

    @patch.object(SourceAddressValidator, "_perform_reverse_check")
    @patch.object(SourceAddressValidator, "_perform_forward_check")
    def test_125_perform_validation_wildcard_rejected(self, mock_forward, mock_reverse):
        """A wildcard identifier is never authorized by an address check."""
        mock_forward.return_value = {"forward_check_passed": True}
        mock_reverse.return_value = {"reverse_check_passed": True}

        for forward_check, reverse_check in (
            (True, False),
            (False, True),
            (True, True),
        ):
            validator = SourceAddressValidator(
                self.logger, forward_check=forward_check, reverse_check=reverse_check
            )
            context = ChallengeContext(
                challenge_name="test",
                token="test_token",
                jwk_thumbprint="test_thumb",
                authorization_type="dns",
                authorization_value="*.example.com",
            )
            context.source_address = "192.168.1.1"
            context.dns_servers = []

            result = validator.perform_validation(context)

            self.assertFalse(result.success)
            self.assertTrue(result.invalid)
            self.assertEqual(
                result.error_message,
                '{"status": 400, "type": "urn:ietf:params:acme:error:unauthorized", "detail": "Source address check failed: wildcard identifiers are not supported"}',
            )
        mock_forward.assert_not_called()
        mock_reverse.assert_not_called()

    def test_126_perform_validation_host_still_authorized(self):
        """Ordinary host names keep the address-check path."""
        validator = SourceAddressValidator(
            self.logger, forward_check=True, reverse_check=False
        )

        with patch.object(validator, "_perform_forward_check") as mock_forward:
            mock_forward.return_value = {
                "forward_check_passed": True,
                "resolved_ips": ["192.168.1.1"],
            }
            context = ChallengeContext(
                challenge_name="test",
                token="test_token",
                jwk_thumbprint="test_thumb",
                authorization_type="dns",
                authorization_value="example.com",
            )
            context.source_address = "192.168.1.1"
            context.dns_servers = []

            result = validator.perform_validation(context)

            self.assertTrue(result.success)
            self.assertFalse(result.invalid)
            mock_forward.assert_called_once()

    @patch.object(SourceAddressValidator, "_perform_reverse_check")
    @patch.object(SourceAddressValidator, "_perform_forward_check")
    def test_127_perform_validation_non_hostname_value_rejected(
        self, mock_forward, mock_reverse
    ):
        """A dns value that is not a host name is refused before any lookup.

        With email_identifier_rewrite a mailbox is kept as a dns identifier."""
        for authorization_value in (
            "ceo@mail.example.com",
            "foo_bar.example.com",
            "",
            None,
        ):
            with self.subTest(authorization_value=authorization_value):
                context = ChallengeContext(
                    challenge_name="test",
                    token="test_token",
                    jwk_thumbprint="test_thumb",
                    authorization_type="dns",
                    authorization_value=authorization_value,
                )
                context.source_address = "192.168.1.1"
                context.dns_servers = []

                result = self.validator.perform_validation(context)

                self.assertFalse(result.success)
                self.assertTrue(result.invalid)
                self.assertIn("is not a host name", result.error_message)
                self.assertEqual(
                    result.details["authorization_value"], authorization_value
                )
                mock_forward.assert_not_called()
                mock_reverse.assert_not_called()

    @patch.object(SourceAddressValidator, "_perform_forward_check")
    def test_128_perform_validation_hostname_case_insensitive(self, mock_forward):
        """A mixed-case host name is passed on to the forward check as it is."""
        validator = SourceAddressValidator(
            self.logger, forward_check=True, reverse_check=False
        )
        mock_forward.return_value = {
            "forward_check_passed": True,
            "resolved_ips": ["192.168.1.1"],
        }
        context = ChallengeContext(
            challenge_name="test",
            token="test_token",
            jwk_thumbprint="test_thumb",
            authorization_type="dns",
            authorization_value="WWW.Example.com",
        )
        context.source_address = "192.168.1.1"
        context.dns_servers = []

        result = validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)
        mock_forward.assert_called_once_with("WWW.Example.com", "192.168.1.1", [])


class TestDnsPersistChallengeValidator(unittest.TestCase):
    """Test cases for DnsPersistChallengeValidator."""

    def setUp(self):
        self.logger = Mock(spec=logging.Logger)
        self.validator = DnsPersistChallengeValidator(self.logger)

    def test_121_get_challenge_type(self):
        self.assertEqual(self.validator.get_challenge_type(), "dns-persist-01")

    @patch("acme2certifier.acme_srv.helper.uts_now", return_value=1700000000)
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_122_perform_validation_success(self, mock_txt_get, _mock_uts_now):
        mock_txt_get.return_value = [
            "authority.example; accounturi=https://ca.example/acme/acct/abc; persistUntil=1800000000"
        ]

        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
            },
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)

    @patch("acme2certifier.acme_srv.helper.uts_now", return_value=1700000000)
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_123_perform_validation_bad_persistuntil_malformed(
        self, mock_txt_get, _mock_uts_now
    ):
        mock_txt_get.return_value = [
            "authority.example; accounturi=https://ca.example/acme/acct/abc; persistUntil=bad"
        ]

        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
            },
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertIn("malformed", result.error_message)

    @patch("acme2certifier.acme_srv.helper.uts_now", return_value=1700000000)
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_124_perform_validation_expired_persistuntil_unauthorized(
        self, mock_txt_get, _mock_uts_now
    ):
        mock_txt_get.return_value = [
            "authority.example; accounturi=https://ca.example/acme/acct/abc; persistUntil=1600000000"
        ]

        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
            },
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertIn("unauthorized", result.error_message)

    @patch("acme2certifier.acme_srv.helper.uts_now", return_value=1700000000)
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_125_perform_validation_accounturi_mismatch(self, mock_txt_get, _):
        mock_txt_get.return_value = [
            "authority.example; accounturi=https://ca.example/acme/acct/xyz"
        ]

        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
            },
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertIn("unauthorized", result.error_message)

    @patch("acme2certifier.acme_srv.helper.uts_now", return_value=1700000000)
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_126_perform_validation_bytes_txt_record(self, mock_txt_get, _):
        """Test validation with TXT records returned as bytes by resolver."""
        mock_txt_get.return_value = [
            b"authority.example; accounturi=https://ca.example/acme/acct/abc"
        ]

        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
            },
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)

    @patch("acme2certifier.acme_srv.helper.uts_now", return_value=1700000000)
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_127_wildcard_request_policy_disabled(self, mock_txt_get, _):
        """Wildcard request must fail when wildcard policy support is disabled."""
        mock_txt_get.return_value = [
            "authority.example; accounturi=https://ca.example/acme/acct/abc; policy=wildcard"
        ]

        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="*.example.com",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
                "allow_policy_wildcard": False,
            },
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertIn("unauthorized", result.error_message)

    @patch("acme2certifier.acme_srv.helper.uts_now", return_value=1700000000)
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_128_wildcard_request_policy_enabled(self, mock_txt_get, _):
        """Wildcard request should pass when policy=wildcard and support is enabled."""
        mock_txt_get.return_value = [
            "authority.example; accounturi=https://ca.example/acme/acct/abc; policy=wildcard"
        ]

        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="*.example.com",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
                "allow_policy_wildcard": True,
            },
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)

    @patch("acme2certifier.acme_srv.helper.uts_now", return_value=1700000000)
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_129_wildcard_request_missing_policy(self, mock_txt_get, _):
        """Wildcard request should fail if policy=wildcard is missing."""
        mock_txt_get.return_value = [
            "authority.example; accounturi=https://ca.example/acme/acct/abc"
        ]

        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="*.example.com",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
                "allow_policy_wildcard": True,
            },
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertIn("unauthorized", result.error_message)

    @patch("acme2certifier.acme_srv.helper.uts_now", return_value=1700000000)
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_130_wildcard_request_option_without_star_prefix(self, mock_txt_get, _):
        """JIT-style context: stripped value + wildcard_request option still requires policy."""
        mock_txt_get.return_value = [
            "authority.example; accounturi=https://ca.example/acme/acct/abc"
        ]

        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
                "allow_policy_wildcard": True,
                "wildcard_request": True,
            },
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertIn("unauthorized", result.error_message)

    @patch("acme2certifier.acme_srv.helper.uts_now", return_value=1700000000)
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_131_wildcard_request_option_with_policy(self, mock_txt_get, _):
        """JIT-style context succeeds when wildcard_request option and policy=wildcard."""
        mock_txt_get.return_value = [
            "authority.example; accounturi=https://ca.example/acme/acct/abc; policy=wildcard"
        ]

        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
                "allow_policy_wildcard": True,
                "wildcard_request": True,
            },
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)

    @patch("acme2certifier.acme_srv.helper.uts_now", return_value=1700000000)
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_132_perform_validation_normalizes_dns_record_name(
        self, mock_txt_get, _mock_uts_now
    ):
        """Validator should normalize case and trailing dot in authorization value."""
        mock_txt_get.return_value = [
            "authority.example; accounturi=https://ca.example/acme/acct/abc; persistUntil=1800000000"
        ]

        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="Example.COM.",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
            },
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)
        mock_txt_get.assert_called_once_with(
            self.logger, "_validation-persist.example.com", None
        )

    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_133_perform_validation_invalid_authorization_value_malformed(
        self, mock_txt_get
    ):
        """Invalid DNS authorization value should fail as malformed before DNS query."""
        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="bad value",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
            },
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertIn("malformed", result.error_message)
        mock_txt_get.assert_not_called()

    def test_134_perform_validation_helper_import_error(self):
        """Import failure for helper dependencies should return internal error."""
        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
            },
        )

        real_import = __import__

        def selective_import_error(
            name, globals=None, locals=None, fromlist=(), level=0
        ):
            if name == "acme2certifier.acme_srv.helper":
                raise ImportError("helper unavailable")
            return real_import(name, globals, locals, fromlist, level)

        with patch("builtins.__import__", side_effect=selective_import_error):
            result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(result.error_message, self.validator._INTERNAL_ERROR)
        self.assertEqual(
            result.details,
            {"reason": "validator_dependency_missing"},
        )
        self.logger.error.assert_called_with(
            "DnsPersistChallengeValidator dependencies unavailable: %s",
            unittest.mock.ANY,
        )

    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_135_perform_validation_returns_context_check_early(self, mock_txt_get):
        """Context precondition failures should return immediately without DNS query."""
        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="ip",
            authorization_value="example.com",
            options={
                "accounturi": "https://ca.example/acme/acct/abc",
                "issuer_domain_names": ["authority.example"],
            },
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(result.error_message, self.validator._UNAUTHORIZED_ERROR)
        self.assertEqual(
            result.details,
            {"reason": "dns-persist-01 only supports DNS identifiers"},
        )
        mock_txt_get.assert_not_called()

    def test_136_validate_context_missing_accounturi_returns_malformed(self):
        """Missing accounturi should fail context validation as malformed."""
        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
            options={
                "issuer_domain_names": ["authority.example"],
            },
        )

        result = self.validator._validate_context(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)
        self.assertEqual(result.error_message, self.validator._MALFORMED_ERROR)
        self.assertEqual(
            result.details,
            {
                "reason": "Missing accounturi or issuer-domain-names in challenge context"
            },
        )

    def test_137_evaluate_record_returns_malformed_when_parsed_malformed(self):
        """Malformed parsed record should return (None, True)."""
        with patch.object(
            self.validator,
            "_parse_issue_value",
            return_value={"malformed": True},
        ):
            verdict, record_malformed = self.validator._evaluate_record(
                record="bad-record",
                accounturi="https://ca.example/acme/acct/abc",
                normalized_issuers={"authority.example"},
                wildcard_request=False,
                allow_policy_wildcard=False,
                uts_now=lambda: 1700000000,
            )

        self.assertIsNone(verdict)
        self.assertTrue(record_malformed)
        self.logger.warning.assert_any_call(
            "dns-persist-01 record malformed: record=%s",
            "bad-record",
        )

    def test_138_evaluate_record_issuer_not_allowed_returns_unauthorized(self):
        """Issuer not in normalized_issuers should return (None, False)."""
        with patch.object(
            self.validator,
            "_parse_issue_value",
            return_value={
                "malformed": False,
                "issuer_domain_name": "other.example",
                "params": {"accounturi": "https://ca.example/acme/acct/abc"},
            },
        ):
            verdict, record_malformed = self.validator._evaluate_record(
                record="other.example; accounturi=https://ca.example/acme/acct/abc",
                accounturi="https://ca.example/acme/acct/abc",
                normalized_issuers={"authority.example"},
                wildcard_request=False,
                allow_policy_wildcard=False,
                uts_now=lambda: 1700000000,
            )

        self.assertIsNone(verdict)
        self.assertFalse(record_malformed)
        self.logger.warning.assert_any_call(
            "dns-persist-01 issuer not allowed: issuer=%s allowed=%s",
            "other.example",
            {"authority.example"},
        )

    def test_139_evaluate_record_missing_accounturi_param_returns_malformed(self):
        """Missing accounturi parameter should return (None, True)."""
        with patch.object(
            self.validator,
            "_parse_issue_value",
            return_value={
                "malformed": False,
                "issuer_domain_name": "authority.example",
                "params": {},
            },
        ):
            verdict, record_malformed = self.validator._evaluate_record(
                record="authority.example",
                accounturi="https://ca.example/acme/acct/abc",
                normalized_issuers={"authority.example"},
                wildcard_request=False,
                allow_policy_wildcard=False,
                uts_now=lambda: 1700000000,
            )

        self.assertIsNone(verdict)
        self.assertTrue(record_malformed)
        self.logger.warning.assert_any_call(
            "dns-persist-01 missing accounturi: record=%s",
            "authority.example",
        )

    def test_140_evaluate_record_accounturi_mismatch_returns_unauthorized(self):
        """Account URI mismatch should return (None, False)."""
        expected_accounturi = "https://ca.example/acme/acct/abc"
        found_accounturi = "https://ca.example/acme/acct/xyz"
        with patch.object(
            self.validator,
            "_parse_issue_value",
            return_value={
                "malformed": False,
                "issuer_domain_name": "authority.example",
                "params": {"accounturi": found_accounturi},
            },
        ):
            verdict, record_malformed = self.validator._evaluate_record(
                record=f"authority.example; accounturi={found_accounturi}",
                accounturi=expected_accounturi,
                normalized_issuers={"authority.example"},
                wildcard_request=False,
                allow_policy_wildcard=False,
                uts_now=lambda: 1700000000,
            )

        self.assertIsNone(verdict)
        self.assertFalse(record_malformed)
        self.logger.warning.assert_any_call(
            "dns-persist-01 accounturi mismatch: expected=%s found=%s",
            expected_accounturi,
            found_accounturi,
        )

    def test_141_parse_issue_value_valid_record(self):
        """Valid issue-value record should parse issuer and params."""
        result = self.validator._parse_issue_value(
            "authority.example; accounturi=https://ca.example/acme/acct/abc; persistuntil=1800000000"
        )

        self.assertFalse(result["malformed"])
        self.assertEqual(result["issuer_domain_name"], "authority.example")
        self.assertEqual(
            result["params"],
            {
                "accounturi": "https://ca.example/acme/acct/abc",
                "persistuntil": "1800000000",
            },
        )

    def test_142_parse_issue_value_bytes_record(self):
        """Bytes TXT records should be decoded and parsed."""
        result = self.validator._parse_issue_value(
            b"authority.example; accounturi=https://ca.example/acme/acct/abc"
        )

        self.assertFalse(result["malformed"])
        self.assertEqual(result["issuer_domain_name"], "authority.example")
        self.assertEqual(
            result["params"],
            {"accounturi": "https://ca.example/acme/acct/abc"},
        )

    def test_143_parse_issue_value_none_record_is_malformed(self):
        """None record should be treated as malformed."""
        result = self.validator._parse_issue_value(None)
        self.assertEqual(result, {"malformed": True})

    def test_144_parse_issue_value_empty_after_trim_is_malformed(self):
        """Whitespace/quoted empty values should be malformed."""
        result = self.validator._parse_issue_value('   ""   ')
        self.assertEqual(result, {"malformed": True})

    def test_145_parse_issue_value_invalid_issuer_is_malformed(self):
        """Issuer containing '=' should be rejected as malformed."""
        result = self.validator._parse_issue_value("issuer=bad; accounturi=x")
        self.assertEqual(result, {"malformed": True})
        self.logger.debug.assert_any_call(
            "DnsPersistChallengeValidator._parse_issue_value(): Missing or invalid issuer in record: %s",
            "issuer=bad; accounturi=x",
        )

    def test_146_parse_issue_value_missing_equals_in_param_is_malformed(self):
        """Parameter part without '=' should be malformed."""
        result = self.validator._parse_issue_value("authority.example; accounturi")
        self.assertEqual(result, {"malformed": True})
        self.logger.debug.assert_any_call(
            "DnsPersistChallengeValidator._parse_issue_value(): Missing '=' in parameter part: %s",
            "accounturi",
        )

    def test_147_parse_issue_value_missing_key_in_param_is_malformed(self):
        """Parameter with empty key should be malformed."""
        result = self.validator._parse_issue_value("authority.example; =value")
        self.assertEqual(result, {"malformed": True})
        self.logger.debug.assert_any_call(
            "DnsPersistChallengeValidator._parse_issue_value(): Missing key in parameter part: %s",
            "=value",
        )

    def test_148_parse_issue_value_duplicate_key_is_malformed(self):
        """Duplicate parameter keys should be malformed."""
        record = "authority.example; accounturi=a; accounturi=b"
        result = self.validator._parse_issue_value(record)
        self.assertEqual(result, {"malformed": True})
        self.logger.debug.assert_any_call(
            "DnsPersistChallengeValidator._parse_issue_value(): Duplicate key in parameter part: %s",
            "accounturi=b",
        )

    def test_149_parse_issue_value_ignores_empty_parameter_segments(self):
        """Empty parameter segments should be ignored (lines 225-226)."""
        record = (
            "authority.example; ; accounturi=https://ca.example/acme/acct/abc; ; "
            "persistuntil=1800000000;"
        )
        result = self.validator._parse_issue_value(record)

        self.assertFalse(result["malformed"])
        self.assertEqual(result["issuer_domain_name"], "authority.example")
        self.assertEqual(
            result["params"],
            {
                "accounturi": "https://ca.example/acme/acct/abc",
                "persistuntil": "1800000000",
            },
        )

    def test_150_normalize_fqdn_for_dns_query_none(self):
        """None FQDN normalizes to empty string"""
        self.assertEqual(self.validator._normalize_fqdn_for_dns_query(None), "")

    def test_151_normalize_fqdn_for_dns_query_valid_and_invalid(self):
        """Normalize valid names; reject blank, spaces, and illegal chars"""
        self.assertEqual(
            self.validator._normalize_fqdn_for_dns_query("Example.COM."),
            "example.com",
        )
        self.assertEqual(self.validator._normalize_fqdn_for_dns_query("  "), "")
        self.assertEqual(
            self.validator._normalize_fqdn_for_dns_query("bad name.com"), ""
        )
        self.assertEqual(self.validator._normalize_fqdn_for_dns_query(".leading"), "")
        self.assertEqual(self.validator._normalize_fqdn_for_dns_query("a..b"), "")
        self.assertEqual(
            self.validator._normalize_fqdn_for_dns_query("foo_bar.com"), ""
        )

    @patch("acme2certifier.acme_srv.helper.uts_now", return_value=1700000000)
    @patch("dns.resolver.resolve")
    def test_152_perform_validation_expired_persistuntil_split_strings(
        self, mock_resolve, _mock_uts_now
    ):
        """Expired persistUntil in a later character-string must still refuse."""
        import dns.rdataclass
        import dns.rdatatype
        from dns.rdtypes.ANY.TXT import TXT

        accounturi = "https://ca.example/acme/acct/abc"
        grant = f"authority.example; accounturi={accounturi};".encode()
        mock_resolve.return_value = [
            TXT(
                dns.rdataclass.IN,
                dns.rdatatype.TXT,
                (grant, b" persistUntil=1600000000"),
            )
        ]
        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
            options={
                "accounturi": accounturi,
                "issuer_domain_names": ["authority.example"],
            },
        )

        result = self.validator.perform_validation(context)

        self.assertFalse(result.success)
        self.assertTrue(result.invalid)

    @patch("acme2certifier.acme_srv.helper.uts_now", return_value=1700000000)
    @patch("dns.resolver.resolve")
    def test_153_perform_validation_live_persistuntil_split_strings(
        self, mock_resolve, _mock_uts_now
    ):
        """A still-valid persistUntil split across strings must still authorize."""
        import dns.rdataclass
        import dns.rdatatype
        from dns.rdtypes.ANY.TXT import TXT

        accounturi = "https://ca.example/acme/acct/abc"
        grant = f"authority.example; accounturi={accounturi};".encode()
        mock_resolve.return_value = [
            TXT(
                dns.rdataclass.IN,
                dns.rdatatype.TXT,
                (grant, b" persistUntil=1800000000"),
            )
        ]
        context = ChallengeContext(
            challenge_name="test",
            token="token",
            jwk_thumbprint="thumb",
            authorization_type="dns",
            authorization_value="example.com",
            options={
                "accounturi": accounturi,
                "issuer_domain_names": ["authority.example"],
            },
        )

        result = self.validator.perform_validation(context)

        self.assertTrue(result.success)
        self.assertFalse(result.invalid)


class TestTlsAlpnFirstResolvedIp(unittest.TestCase):
    """Coverage for TlsAlpnChallengeValidator._first_resolved_ip"""

    def setUp(self):
        self.logger = Mock(spec=logging.Logger)
        self.validator = TlsAlpnChallengeValidator(self.logger)

    def test_152_first_resolved_ip_string_and_empty(self):
        """String address is returned; empty/None yield None"""
        self.assertEqual(
            self.validator._first_resolved_ip("203.0.113.10"), "203.0.113.10"
        )
        self.assertIsNone(self.validator._first_resolved_ip(""))
        self.assertIsNone(self.validator._first_resolved_ip(None))
        self.assertIsNone(self.validator._first_resolved_ip([]))
        self.assertEqual(
            self.validator._first_resolved_ip(["198.51.100.1", "198.51.100.2"]),
            "198.51.100.1",
        )


if __name__ == "__main__":
    unittest.main()
