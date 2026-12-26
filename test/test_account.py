#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for account.py"""

# pylint: disable=C0302, C0415, R0904, R0913, R0914, R0915, W0212
import unittest
import importlib
import configparser
import json
import sys
from unittest.mock import patch, MagicMock, Mock

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class FakeDBStore(object):
    """face DBStore class needed for mocking"""

    # pylint: disable=W0107, R0903
    pass


class TestAccountRepository(unittest.TestCase):
    """test class for AccountRepository"""

    def setUp(self):
        """setup unittest"""
        models_mock = MagicMock()
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        import logging

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        self.dbstore = MagicMock()
        from acme2certifier.acme_srv.account import AccountRepository

        self.account_repository = AccountRepository(self.dbstore, self.logger)

    def test_001_lookup_account_success(self):
        """test enter"""
        self.account_repository.dbstore.account_lookup.return_value = {
            "account": "account"
        }
        self.assertEqual(
            self.account_repository.lookup_account("field", "value"),
            {"account": "account"},
        )

    def test_002_lookup_account_exception(self):
        """test enter"""
        self.account_repository.dbstore.account_lookup.side_effect = Exception(
            "DB error"
        )
        with self.assertRaises(Exception) as context:
            with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                self.account_repository.lookup_account("field", "value")
        self.assertIn(
            "Failed to look up account: DB error",
            str(context.exception),
        )
        self.assertIn(
            "CRITICAL:test_a2c:Database error during account lookup: DB error",
            log_cm.output,
        )

    def test_003_add_account_success(self):
        """test add_account success"""
        self.account_repository.dbstore.account_add.return_value = (
            "test_account",
            True,
        )
        self.assertEqual(
            self.account_repository.add_account({"name": "test_account"}),
            ("test_account", True),
        )

    def test_004_add_account_exception(self):
        """test add_account exception"""
        self.account_repository.dbstore.account_add.side_effect = Exception("DB error")
        with self.assertRaises(Exception) as context:
            with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                self.account_repository.add_account({"name": "test_account"})
        self.assertIn("Failed to add account: DB error", str(context.exception))
        self.assertIn(
            "CRITICAL:test_a2c:Database error while adding account: DB error",
            log_cm.output,
        )

    def test_005_update_account_success(self):
        """test update_account success"""
        self.account_repository.dbstore.account_update.return_value = True
        self.assertTrue(
            self.account_repository.update_account({"name": "test_account"})
        )

    def test_006_update_account_exception(self):
        """test update_account exception"""
        self.account_repository.dbstore.account_update.side_effect = Exception(
            "DB error"
        )
        with self.assertRaises(Exception) as context:
            with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                self.account_repository.update_account({"name": "test_account"})
        self.assertIn("Failed to update account: DB error", str(context.exception))
        self.assertIn(
            "CRITICAL:test_a2c:Database error while updating account: DB error",
            log_cm.output,
        )

    def test_007_delete_account_success(self):
        """test delete_account success"""
        self.account_repository.dbstore.account_delete.return_value = True
        self.assertTrue(self.account_repository.delete_account("test_account"))

    def test_008_delete_account_exception(self):
        """test delete_account exception"""
        self.account_repository.dbstore.account_delete.side_effect = Exception(
            "DB error"
        )
        with self.assertRaises(Exception) as context:
            with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                self.account_repository.delete_account("test_account")
        self.assertIn("Failed to delete account: DB error", str(context.exception))
        self.assertIn(
            "CRITICAL:test_a2c:Database error while deleting account: DB error",
            log_cm.output,
        )

    def test_009_load_jwk_success(self):
        """test load_jwk success"""
        self.account_repository.dbstore.jwk_load.return_value = {"jwk": "value"}
        self.assertEqual(
            self.account_repository.load_jwk("test_account"), {"jwk": "value"}
        )

    def test_010_load_jwk_exception(self):
        """test load_jwk exception"""
        self.account_repository.dbstore.jwk_load.side_effect = Exception("DB error")
        with self.assertRaises(Exception) as context:
            with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                self.account_repository.load_jwk("test_account")
        self.assertIn("Failed to load JWK: DB error", str(context.exception))
        self.assertIn(
            "CRITICAL:test_a2c:Database error while loading JWK: DB error",
            log_cm.output,
        )

    def test_011_update_account_key_success(self):
        """test update_account_key success when the conditional write matches"""
        self.account_repository.dbstore.account_update_if_jwk.return_value = 1
        self.assertTrue(
            self.account_repository.update_account_key(
                "test_account", "new-jwk", "old-jwk", "ES256"
            )
        )
        self.account_repository.dbstore.account_update_if_jwk.assert_called_once_with(
            "test_account", "new-jwk", "old-jwk", "ES256"
        )

    def test_012_update_account_key_miss(self):
        """test update_account_key returns False when the stored key changed"""
        self.account_repository.dbstore.account_update_if_jwk.return_value = 0
        self.assertFalse(
            self.account_repository.update_account_key(
                "test_account", "new-jwk", "old-jwk", "ES256"
            )
        )

    def test_013_update_account_key_exception(self):
        """test update_account_key exception"""
        self.account_repository.dbstore.account_update_if_jwk.side_effect = Exception(
            "DB error"
        )
        with self.assertRaises(Exception) as context:
            with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                self.account_repository.update_account_key(
                    "test_account", "new-jwk", "old-jwk", "ES256"
                )
        self.assertIn("Failed to update account key: DB error", str(context.exception))
        self.assertIn(
            "CRITICAL:test_a2c:Database error while updating account key: DB error",
            log_cm.output,
        )


class TestExternalAccountBinding(unittest.TestCase):
    """test class for ExternalAccountBinding"""

    def setUp(self):
        """setup unittest"""
        models_mock = MagicMock()
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        import logging

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        self.eabhandler = MagicMock()
        from acme2certifier.acme_srv.account import ExternalAccountBinding

        self.eab = ExternalAccountBinding(
            self.logger, self.eabhandler, "http://tester.local"
        )

    def test_011_get_kid_success(self):
        """test get_kid success"""
        # Simulate a valid protected header (base64 encoded JSON)
        import base64

        protected = base64.b64encode(b'{"kid": "test_kid"}').decode()
        self.assertEqual(self.eab.get_kid(protected), "test_kid")

    def test_012_get_kid_invalid(self):
        """test get_kid invalid input"""
        # Simulate invalid base64 or JSON
        with self.assertLogs("test_a2c", level="ERROR") as log_cm:
            self.assertIsNone(self.eab.get_kid("invalid_base64"))
        self.assertIn(
            "ERROR:test_a2c:Failed to decode protected header:", log_cm.output[0]
        )

    def test_013_compare_jwk_success(self):
        """test compare_jwk success"""
        import base64

        protected = {"jwk": {"kty": "oct", "k": "abc"}}
        payload = base64.b64encode(b'{"kty": "oct", "k": "abc"}').decode()
        self.assertTrue(self.eab.compare_jwk(protected, payload))

    def test_014_compare_jwk_mismatch(self):
        """test compare_jwk mismatch"""
        import base64

        protected = {"jwk": {"kty": "oct", "k": "abc"}}
        payload = base64.b64encode(b'{"kty": "oct", "k": "xyz"}').decode()
        self.assertFalse(self.eab.compare_jwk(protected, payload))

    def test_015_compare_jwk_no_jwk(self):
        """test compare_jwk no jwk in protected"""
        self.assertFalse(self.eab.compare_jwk({}, "payload"))

    def test_016_compare_jwk_invalid_payload(self):
        """test compare_jwk with invalid base64 or JSON payload"""
        protected = {"jwk": {"kty": "oct", "k": "abc"}}
        with self.assertLogs("test_a2c", level="ERROR") as log_cm:
            self.assertFalse(self.eab.compare_jwk(protected, "invalid_base64"))
        self.assertIn(
            "ERROR:test_a2c:Failed to decode EAB JWK payload:",
            log_cm.output[0],
        )

    def test_017_compare_jwk_non_json_payload(self):
        """test compare_jwk with base64 payload that is not JSON"""
        import base64

        protected = {"jwk": {"kty": "oct", "k": "abc"}}
        payload = base64.b64encode(b"not json").decode()
        with self.assertLogs("test_a2c", level="ERROR") as log_cm:
            self.assertFalse(self.eab.compare_jwk(protected, payload))
        self.assertIn(
            "ERROR:test_a2c:Failed to decode EAB JWK payload:",
            log_cm.output[0],
        )

    def test_018_compare_jwk_payload_not_object(self):
        """test compare_jwk when decoded payload is JSON but not an object"""
        import base64

        protected = {"jwk": {"kty": "oct", "k": "abc"}}
        payload = base64.b64encode(b'["not", "an", "object"]').decode()
        with self.assertLogs("test_a2c", level="ERROR") as log_cm:
            self.assertFalse(self.eab.compare_jwk(protected, payload))
        self.assertIn(
            "ERROR:test_a2c:EAB JWK payload is not a JSON object",
            log_cm.output,
        )

    def test_019_verify_signature_success(self):
        """test verify_signature success"""
        content = {"foo": "bar"}
        mac_key = "key"
        # Patch Signature.eab_check to return (True, None)
        with patch(
            "acme2certifier.acme_srv.signature.Signature.eab_check",
            return_value=(True, None),
        ):
            result, error = self.eab.verify_signature(content, mac_key)
            self.assertTrue(result)
            self.assertIsNone(error)

    def test_020_verify_signature_failure(self):
        """test verify_signature failure"""
        content = {"foo": "bar"}
        mac_key = "key"
        with patch(
            "acme2certifier.acme_srv.signature.Signature.eab_check",
            return_value=(False, "error"),
        ):
            result, error = self.eab.verify_signature(content, mac_key)
            self.assertFalse(result)
            self.assertEqual(error, "error")

    def test_021_verify_signature_no_content(self):
        """test verify_signature with no content or mac_key"""
        result, error = self.eab.verify_signature(None, None)
        self.assertFalse(result)
        self.assertIsNone(error)

    def test_022_verify_success(self):
        """test verify success"""
        payload = {
            "externalaccountbinding": {"protected": "eyJraWQiOiAidGVzdF9raWQifQ=="}
        }
        self.eabhandler.return_value.__enter__.return_value.mac_key_get.return_value = (
            "key"
        )
        with patch(
            "acme2certifier.acme_srv.signature.Signature.eab_check",
            return_value=(True, None),
        ):
            code, message, detail = self.eab.verify(
                payload, {"unauthorized": "unauthorized"}
            )
            self.assertEqual(code, 200)
            self.assertIsNone(message)
            self.assertIsNone(detail)

    def test_023_verify_signature_error(self):
        """test verify signature error logs ERROR with kid"""
        payload = {
            "externalaccountbinding": {"protected": "eyJraWQiOiAidGVzdF9raWQifQ=="}
        }
        self.eabhandler.return_value.__enter__.return_value.mac_key_get.return_value = (
            "key"
        )
        with patch(
            "acme2certifier.acme_srv.signature.Signature.eab_check",
            return_value=(False, "error"),
        ):
            with self.assertLogs("test_a2c", level="ERROR") as log_cm:
                code, message, detail = self.eab.verify(
                    payload, {"unauthorized": "unauthorized"}
                )
            self.assertEqual(code, 403)
            self.assertEqual(message, "unauthorized")
            self.assertEqual(detail, "invalid eab credentials")
            self.assertIn(
                "ERROR:test_a2c:EAB signature verification failed kid=test_kid error=error",
                log_cm.output,
            )

    def test_024_verify_no_mac_key(self):
        """test verify no mac_key found logs ERROR with kid"""
        payload = {
            "externalaccountbinding": {"protected": "eyJraWQiOiAidGVzdF9raWQifQ=="}
        }
        self.eabhandler.return_value.__enter__.return_value.mac_key_get.return_value = (
            None
        )
        with self.assertLogs("test_a2c", level="ERROR") as log_cm:
            code, message, detail = self.eab.verify(
                payload, {"unauthorized": "unauthorized"}
            )
        self.assertEqual(code, 403)
        self.assertEqual(message, "unauthorized")
        self.assertEqual(detail, "invalid eab credentials")
        self.assertIn(
            "ERROR:test_a2c:EAB kid lookup failed kid=test_kid",
            log_cm.output,
        )

    def test_025_check_success(self):
        """test check success"""
        import base64

        newaccount_url = "http://tester.local/acme/newaccount"
        protected = {
            "jwk": {"kty": "oct", "k": "abc"},
            "url": newaccount_url,
        }
        eab_protected = base64.b64encode(
            json.dumps({"kid": "test_kid", "url": newaccount_url}).encode()
        ).decode()
        payload = {
            "externalaccountbinding": {
                "payload": base64.b64encode(b'{"kty": "oct", "k": "abc"}').decode(),
                "protected": eab_protected,
            }
        }
        self.eabhandler.return_value.__enter__.return_value.mac_key_get.return_value = (
            "key"
        )
        with patch(
            "acme2certifier.acme_srv.signature.Signature.eab_check",
            return_value=(True, None),
        ):
            code, message, detail = self.eab.check(
                protected,
                payload,
                {
                    "unauthorized": "unauthorized",
                    "malformed": "malformed",
                    "externalaccountrequired": "externalaccountrequired",
                },
                request_url=newaccount_url,
            )
            self.assertEqual(code, 200)
            self.assertIsNone(message)
            self.assertIsNone(detail)

    def test_026_check_jwk_mismatch(self):
        """test check jwk mismatch logs WARNING"""
        import base64

        protected = {"jwk": {"kty": "oct", "k": "abc"}}
        payload = {
            "externalaccountbinding": {
                "payload": base64.b64encode(b'{"kty": "oct", "k": "xyz"}').decode(),
                "protected": base64.b64encode(b'{"kid": "test_kid"}').decode(),
            }
        }
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self.eab.check(
                protected,
                payload,
                {
                    "unauthorized": "unauthorized",
                    "malformed": "malformed",
                    "externalaccountrequired": "externalaccountrequired",
                },
            )
        self.assertEqual(code, 403)
        self.assertEqual(message, "malformed")
        self.assertEqual(detail, "Malformed request")
        self.assertIn(
            "WARNING:test_a2c:EAB malformed: outer/inner JWK mismatch",
            log_cm.output,
        )

    def test_027_check_missing_protected(self):
        """test check missing protected in binding logs WARNING"""
        import base64

        protected = {"jwk": {"kty": "oct", "k": "abc"}}
        payload = {
            "externalaccountbinding": {
                "payload": base64.b64encode(b'{"kty": "oct", "k": "abc"}').decode(),
            }
        }
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self.eab.check(
                protected,
                payload,
                {
                    "unauthorized": "unauthorized",
                    "malformed": "malformed",
                    "externalaccountrequired": "externalaccountrequired",
                },
            )
        self.assertEqual(code, 403)
        self.assertEqual(message, "malformed")
        self.assertEqual(detail, "Malformed request")
        self.assertIn(
            "WARNING:test_a2c:EAB malformed: missing protected header in binding",
            log_cm.output,
        )

    def test_028_check_no_externalaccountbinding(self):
        """test check no externalaccountbinding logs WARNING"""
        protected = {"jwk": {"kty": "oct", "k": "abc"}}
        payload = {}
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self.eab.check(
                protected,
                payload,
                {
                    "unauthorized": "unauthorized",
                    "malformed": "malformed",
                    "externalaccountrequired": "externalaccountrequired",
                },
            )
        self.assertEqual(code, 403)
        self.assertEqual(message, "externalaccountrequired")
        self.assertEqual(detail, "External account binding required")
        self.assertIn(
            "WARNING:test_a2c:EAB required: externalAccountBinding missing or empty",
            log_cm.output,
        )

    def test_029_verify_no_kid(self):
        """test verify with no kid logs ERROR kid=None"""
        payload = {"externalaccountbinding": {"protected": "invalid_base64"}}
        with self.assertLogs("test_a2c", level="ERROR") as log_cm:
            code, message, detail = self.eab.verify(
                payload, {"unauthorized": "unauthorized"}
            )
        self.assertEqual(code, 403)
        self.assertEqual(message, "unauthorized")
        self.assertEqual(detail, "invalid eab credentials")
        self.assertTrue(
            any("EAB kid lookup failed kid=None" in line for line in log_cm.output),
            log_cm.output,
        )

    def _eab_err_dic(self):
        return {
            "unauthorized": "unauthorized",
            "malformed": "malformed",
            "externalaccountrequired": "externalaccountrequired",
        }

    def test_030_check_rejects_inner_outer_url_mismatch(self):
        """RFC 8555 §7.3.4: EAB inner url must match outer protected url"""
        import base64

        protected = {
            "jwk": {"kty": "oct", "k": "abc"},
            "url": "http://tester.local/acme/newaccount",
        }
        eab_protected = base64.b64encode(
            json.dumps(
                {
                    "kid": "test_kid",
                    "url": "https://other.example/acme/newaccount",
                }
            ).encode()
        ).decode()
        payload = {
            "externalaccountbinding": {
                "payload": base64.b64encode(b'{"kty": "oct", "k": "abc"}').decode(),
                "protected": eab_protected,
            }
        }
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self.eab.check(
                protected, payload, self._eab_err_dic()
            )
        self.assertEqual(code, 403)
        self.assertEqual(message, "malformed")
        self.assertEqual(detail, "Malformed request")
        self.assertTrue(
            any("EAB url mismatch" in line for line in log_cm.output),
            log_cm.output,
        )

    def test_031_check_rejects_missing_inner_url(self):
        """EAB protected header without url is rejected"""
        import base64

        protected = {
            "jwk": {"kty": "oct", "k": "abc"},
            "url": "http://tester.local/acme/newaccount",
        }
        payload = {
            "externalaccountbinding": {
                "payload": base64.b64encode(b'{"kty": "oct", "k": "abc"}').decode(),
                "protected": base64.b64encode(b'{"kid": "test_kid"}').decode(),
            }
        }
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self.eab.check(
                protected, payload, self._eab_err_dic()
            )
        self.assertEqual(code, 403)
        self.assertEqual(message, "malformed")
        self.assertIn(
            "WARNING:test_a2c:EAB malformed: missing url in protected header",
            log_cm.output,
        )

    def test_032_check_rejects_request_url_mismatch(self):
        """EAB inner url must also match the HTTP newAccount request URL"""
        import base64

        newaccount_url = "http://tester.local/acme/newaccount"
        protected = {
            "jwk": {"kty": "oct", "k": "abc"},
            "url": newaccount_url,
        }
        eab_protected = base64.b64encode(
            json.dumps({"kid": "test_kid", "url": newaccount_url}).encode()
        ).decode()
        payload = {
            "externalaccountbinding": {
                "payload": base64.b64encode(b'{"kty": "oct", "k": "abc"}').decode(),
                "protected": eab_protected,
            }
        }
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self.eab.check(
                protected,
                payload,
                self._eab_err_dic(),
                request_url="http://other.local/acme/newaccount",
            )
        self.assertEqual(code, 403)
        self.assertEqual(message, "malformed")
        self.assertTrue(
            any("request=" in line for line in log_cm.output),
            log_cm.output,
        )

    def test_033_decode_protected_non_object_json(self):
        """_decode_protected returns None when JSON is not an object"""
        import base64

        protected = base64.b64encode(b'["not", "an", "object"]').decode()
        self.assertIsNone(self.eab._decode_protected(protected))

    def test_034_reject_eab_url_undecodable_protected(self):
        """_reject_eab_url_mismatch rejects undecodable EAB protected header"""
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            result = self.eab._reject_eab_url_mismatch(
                {"url": "http://tester.local/acme/newaccount"},
                "not-valid-base64!!!",
                self._eab_err_dic(),
            )
        self.assertEqual(
            result,
            (403, "malformed", self.eab.MALFORMED_REQUEST_DETAIL),
        )
        self.assertIn(
            "WARNING:test_a2c:EAB malformed: protected header not decodable",
            log_cm.output,
        )

    def test_035_reject_eab_url_missing_outer_url(self):
        """_reject_eab_url_mismatch rejects missing outer protected url"""
        import base64

        eab_protected = base64.b64encode(
            json.dumps(
                {"kid": "test_kid", "url": "http://tester.local/acme/newaccount"}
            ).encode()
        ).decode()
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            result = self.eab._reject_eab_url_mismatch(
                {},
                eab_protected,
                self._eab_err_dic(),
            )
        self.assertEqual(
            result,
            (403, "malformed", self.eab.MALFORMED_REQUEST_DETAIL),
        )
        self.assertIn(
            "WARNING:test_a2c:EAB malformed: missing url in outer protected header",
            log_cm.output,
        )

    def test_036_verify_mac_key_lookup_error(self):
        """test verify answers 403 if the eab handler fails to look up the kid"""
        payload = {
            "externalaccountbinding": {"protected": "eyJraWQiOiAidGVzdF9raWQifQ=="}
        }
        self.eabhandler.return_value.__enter__.return_value.mac_key_get.side_effect = (
            Exception("store down")
        )
        with self.assertLogs("test_a2c", level="ERROR") as log_cm:
            code, message, detail = self.eab.verify(
                payload, {"unauthorized": "unauthorized"}
            )
        self.assertEqual(code, 403)
        self.assertEqual(message, "unauthorized")
        self.assertEqual(detail, "invalid eab credentials")
        self.assertIn("ERROR:test_a2c:EAB handler error: store down", log_cm.output)

    def _eab_binding(self, mac_key, alg, **header):
        """build a flattened EAB JWS for kid test_kid with a MAC from mac_key"""
        from jwcrypto import jwk, jws

        token = jws.JWS(json.dumps({"kty": "oct", "k": "abc"}))
        token.add_signature(
            jwk.JWK(kty="oct", k=mac_key),
            None,
            json.dumps(
                {
                    "alg": alg,
                    "kid": "test_kid",
                    "url": "http://tester.local/acme/newaccount",
                    **header,
                }
            ),
            None,
        )
        return json.loads(token.serialize())

    def _eab_check(self, binding):
        newaccount_url = "http://tester.local/acme/newaccount"
        return self.eab.check(
            {"jwk": {"kty": "oct", "k": "abc"}, "url": newaccount_url},
            {"externalaccountbinding": binding},
            self._eab_err_dic(),
            request_url=newaccount_url,
        )

    def test_037_dummy_mac_key_long_enough_for_all_hmac_algorithms(self):
        """the dummy key is accepted by jwcrypto for every hmac algorithm"""
        for alg in ("HS256", "HS384", "HS512"):
            with self.subTest(alg=alg):
                binding = self._eab_binding(self.eab.DUMMY_MAC_KEY, alg)
                self.assertEqual(
                    (True, None),
                    self.eab.verify_signature(binding, self.eab.DUMMY_MAC_KEY),
                )

    def test_038_verify_unknown_kid_runs_dummy_verification(self):
        """unknown kid: the dummy verification runs and its outcome is discarded"""
        payload = {
            "externalaccountbinding": self._eab_binding(
                self.eab.DUMMY_MAC_KEY, "HS512"
            )
        }
        self.eabhandler.return_value.__enter__.return_value.mac_key_get.return_value = (
            None
        )
        with patch.object(
            self.eab, "verify_signature", wraps=self.eab.verify_signature
        ) as mock_verify:
            code, message, detail = self.eab.verify(
                payload, {"unauthorized": "unauthorized"}
            )
        self.assertEqual(code, 403)
        self.assertEqual(message, "unauthorized")
        self.assertEqual(detail, "invalid eab credentials")
        mock_verify.assert_called_once_with(
            payload["externalaccountbinding"], self.eab.DUMMY_MAC_KEY
        )

    def test_039_verify_undeserializable_binding_known_and_unknown_kid(self):
        """a binding without signature gets the same answer for known and unknown kid"""
        binding = self._eab_binding(self.eab.DUMMY_MAC_KEY, "HS256")
        del binding["signature"]
        for mac_key in ("bWFjX2tleV9tYWNfa2V5X21hY19rZXlfbWFjX2tleV8", None):
            with self.subTest(mac_key=mac_key):
                self.eabhandler.return_value.__enter__.return_value.mac_key_get.return_value = (
                    mac_key
                )
                self.assertEqual(
                    (403, "unauthorized", "invalid eab credentials"),
                    self.eab.verify(
                        {"externalaccountbinding": binding},
                        {"unauthorized": "unauthorized"},
                    ),
                )

    def test_040_check_rejects_oversized_binding(self):
        """a binding longer than MAX_BINDING_LENGTH is rejected without a kid lookup"""
        mac_key = "bWFjX2tleV9tYWNfa2V5X21hY19rZXlfbWFjX2tleV8"
        binding = self._eab_binding(
            mac_key, "HS256", padding="A" * self.eab.MAX_BINDING_LENGTH
        )
        self.eabhandler.return_value.__enter__.return_value.mac_key_get.return_value = (
            mac_key
        )
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self._eab_check(binding)
        self.assertEqual(code, 403)
        self.assertEqual(message, "malformed")
        self.assertEqual(detail, "Malformed request")
        self.assertIn(
            "WARNING:test_a2c:EAB malformed: binding exceeds 8192 bytes",
            log_cm.output,
        )
        self.assertFalse(self.eabhandler.called)

    def test_041_check_rejects_general_jws_serialization(self):
        """a binding carrying a signatures list is rejected without a kid lookup"""
        mac_key = "bWFjX2tleV9tYWNfa2V5X21hY19rZXlfbWFjX2tleV8"
        binding = self._eab_binding(mac_key, "HS256")
        binding["signatures"] = [
            {"protected": binding["protected"], "signature": binding["signature"]}
        ]
        self.eabhandler.return_value.__enter__.return_value.mac_key_get.return_value = (
            mac_key
        )
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self._eab_check(binding)
        self.assertEqual(code, 403)
        self.assertEqual(message, "malformed")
        self.assertEqual(detail, "Malformed request")
        self.assertIn(
            "WARNING:test_a2c:EAB malformed: binding is not a flattened JWS",
            log_cm.output,
        )
        self.assertFalse(self.eabhandler.called)

    def test_042_check_accepts_signed_binding_below_limit(self):
        """a normal-sized binding with a mac from the stored key is accepted"""
        mac_key = "bWFjX2tleV9tYWNfa2V5X21hY19rZXlfbWFjX2tleV8"
        self.eabhandler.return_value.__enter__.return_value.mac_key_get.return_value = (
            mac_key
        )
        self.assertEqual(
            (200, None, None), self._eab_check(self._eab_binding(mac_key, "HS256"))
        )

    def test_043_check_rejects_non_dict_binding(self):
        """a binding that is not a flattened JWS object is rejected"""
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self._eab_check("not-a-jws")
        self.assertEqual(code, 403)
        self.assertEqual(message, "malformed")
        self.assertEqual(detail, "Malformed request")
        self.assertIn(
            "WARNING:test_a2c:EAB malformed: binding is not a flattened JWS",
            log_cm.output,
        )
        self.assertFalse(self.eabhandler.called)

    def test_044_verify_dummy_verification_exception_is_ignored(self):
        """dummy verification errors stay generic when the kid has no mac key"""
        payload = {
            "externalaccountbinding": {"protected": "eyJraWQiOiAidGVzdF9raWQifQ=="}
        }
        self.eabhandler.return_value.__enter__.return_value.mac_key_get.return_value = (
            None
        )
        with patch.object(
            self.eab, "verify_signature", side_effect=RuntimeError("dummy failed")
        ):
            with self.assertLogs("test_a2c", level="ERROR") as log_cm:
                code, message, detail = self.eab.verify(
                    payload, {"unauthorized": "unauthorized"}
                )
        self.assertEqual(code, 403)
        self.assertEqual(message, "unauthorized")
        self.assertEqual(detail, "invalid eab credentials")
        self.assertIn(
            "ERROR:test_a2c:EAB kid lookup failed kid=test_kid",
            log_cm.output,
        )


class TestAccount(unittest.TestCase):
    """test class for Account"""

    @patch.dict("os.environ", {"ACME_SRV_CONFIGFILE": "ACME_SRV_CONFIGFILE"})
    def setUp(self):
        """setup unittest"""
        models_mock = MagicMock()
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        import logging

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        from acme2certifier.acme_srv.account import Account
        from acme2certifier.acme_srv.message import Message
        from acme2certifier.acme_srv.signature import Signature

        self.account = Account(False, "http://tester.local", self.logger)
        self.account.repository = MagicMock()
        self.message = Message(False, "http://tester.local", self.logger)
        self.signature = Signature(False, "http://tester.local", self.logger)

    def test_036__enter_(self):
        """test enter"""
        self.account.__enter__()

    def test_037__enter_(self):
        """test enter"""
        self.account.__exit__()

    def test_038_create_account_success(self):
        """test create_account success"""
        content = {"protected": {}, "payload": {}}
        with patch.object(self.account, "message") as mock_message:
            mock_message.check.return_value = (200, None, None, {}, {}, None)
            with patch.object(
                self.account,
                "_create_account",
                return_value=(200, "test_account", None),
            ) as mock_create_account:
                with patch.object(
                    self.account, "_build_response", return_value="build_response"
                ):
                    self.assertEqual(
                        self.account.create_account(content), "build_response"
                    )
                    mock_create_account.assert_called_once()

    def test_039_create_account_msg_check_failure(self):
        """test create_account failure"""
        content = {"protected": {}, "payload": {}}
        with patch.object(self.account, "message") as mock_message:
            mock_message.check.return_value = (400, "error", "detail", {}, {}, None)
            with patch.object(
                self.account,
                "_create_account",
                return_value=(200, "test_account", None),
            ) as mock_create_account:
                with patch.object(
                    self.account, "_build_response", return_value="build_response"
                ):
                    self.assertEqual(
                        self.account.create_account(content), "build_response"
                    )
                    mock_create_account.assert_not_called()

    def test_040_create_account_onlyreturnexisting(self):
        """test create_account onlyreturnexisting branch"""
        content = {"protected": {}, "payload": {"onlyreturnexisting": True}}
        with patch.object(self.account, "message") as mock_message:
            mock_message.check.return_value = (
                200,
                None,
                None,
                {},
                {"onlyreturnexisting": True},
                None,
            )
            with patch.object(
                self.account,
                "_onlyreturnexisting",
                return_value=(200, "test_account", None),
            ) as mock_onlyreturnexisting:
                with patch.object(
                    self.account, "_build_response", return_value="build_response"
                ):
                    self.assertEqual(
                        self.account.create_account(content), "build_response"
                    )
                    mock_onlyreturnexisting.assert_called_once()

    def test_041__validate_contact_missing(self):
        """test _validate_contact missing contact logs WARNING"""
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self.account._validate_contact([])
        self.assertEqual(code, 400)
        self.assertEqual(message, self.account.err_msg_dic["malformed"])
        self.assertEqual(detail, "Contact information is missing")
        self.assertIn(
            "WARNING:test_a2c:Contact information is missing",
            log_cm.output,
        )

    def test_042__validate_contact_invalid(self):
        """test _validate_contact invalid contact logs WARNING"""
        with patch(
            "acme2certifier.acme_srv.account.validate_email", return_value=False
        ):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                code, message, detail = self.account._validate_contact(
                    ["invalid@contact"]
                )
            self.assertEqual(code, 400)
            self.assertEqual(message, self.account.err_msg_dic["invalidcontact"])
            self.assertEqual(detail, "Invalid contact information")
            self.assertIn(
                "WARNING:test_a2c:Invalid contact information",
                log_cm.output,
            )

    def test_043__validate_contact_valid(self):
        """test _validate_contact valid contact"""
        with patch("acme2certifier.acme_srv.account.validate_email", return_value=True):
            code, message, detail = self.account._validate_contact(["valid@contact"])
            self.assertEqual(code, 200)
            self.assertIsNone(message)

    def test_044__check_tos_agreed(self):
        """test _check_tos agreed"""
        content = {"termsofserviceagreed": True}
        code, message, detail = self.account._check_tos(content)
        self.assertEqual(code, 200)
        self.assertIsNone(message)

    def test_045__check_tos_not_agreed(self):
        """test _check_tos not agreed logs WARNING"""
        content = {"termsofserviceagreed": False}
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self.account._check_tos(content)
        self.assertEqual(code, 403)
        self.assertEqual(message, self.account.err_msg_dic["useractionrequired"])
        self.assertEqual(detail, "Terms of service must be agreed")
        self.assertIn(
            "WARNING:test_a2c:Terms of service must be agreed",
            log_cm.output,
        )

    def test_046__check_tos_missing(self):
        """test _check_tos missing flag logs WARNING"""
        content = {}
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self.account._check_tos(content)
        self.assertEqual(code, 403)
        self.assertEqual(message, self.account.err_msg_dic["useractionrequired"])
        self.assertEqual(detail, "termsofserviceagreed flag missing")
        self.assertIn(
            "WARNING:test_a2c:termsofserviceagreed flag missing",
            log_cm.output,
        )

    def test_047__add_account_to_db_success_new(self):
        """test _add_account_to_db success"""
        account_data = MagicMock()
        account_data.name = "test_account"
        account_data.jwk = {}
        account_data.contact = []
        with patch.object(
            self.account.repository, "add_account", return_value=("test_account", True)
        ):
            code, message, detail = self.account._add_account_to_db(account_data)
            self.assertEqual(code, 201)
            self.assertEqual(message, "test_account")

    def test_048__add_account_to_db_success_existing(self):
        """test _add_account_to_db success"""
        account_data = MagicMock()
        account_data.name = "test_account"
        account_data.jwk = {}
        account_data.contact = []
        with patch.object(
            self.account.repository, "add_account", return_value=("test_account", False)
        ):
            code, message, detail = self.account._add_account_to_db(account_data)
            self.assertEqual(code, 200)
            self.assertEqual(message, "test_account")

    def test_049__add_account_to_db_exception(self):
        """test _add_account_to_db exception"""
        account_data = MagicMock()
        account_data.name = "test_account"
        account_data.jwk = {}
        account_data.contact = []
        with patch.object(
            self.account.repository, "add_account", side_effect=Exception("DB error")
        ):
            with self.assertRaises(Exception) as context:
                with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                    code, message, detail = self.account._add_account_to_db(
                        account_data
                    )
                    self.assertEqual(code, 500)
                    self.assertEqual(
                        message, self.account.err_msg_dic["serverinternal"]
                    )
                self.assertIn("DB error", str(context.exception))
                self.assertIn("Database error while adding account", log_cm.output[0])

    def test_050__parse_query_valid(self):
        """test _parse_query valid account"""
        with patch.object(
            self.account,
            "_lookup_account_by_name",
            return_value={
                "status": "valid",
                "jwk": "{}",
                "contact": "[]",
                "created_at": "2026-02-08",
            },
        ):
            data = self.account._parse_query("test_account")
            self.assertEqual(data["status"], "valid")

    def test_051__parse_query_invalid(self):
        """test _parse_query invalid account"""
        with patch.object(self.account, "_lookup_account_by_name", return_value=None):
            data = self.account._parse_query("test_account")
            self.assertEqual(data["status"], "invalid")

    def test_052__onlyreturnexisting_acc_lookup_success(self):
        """test _onlyreturnexisting success"""
        protected = {"jwk": {}}
        payload = {"onlyreturnexisting": True}
        with patch.object(
            self.account,
            "_lookup_account_by_field",
            return_value={"name": "test_account"},
        ):
            with patch.object(
                self.account, "_parse_query", return_value={"status": "valid"}
            ):
                code, message, detail = self.account._onlyreturnexisting(
                    protected, payload
                )
                self.assertEqual(code, 200)
                self.assertEqual(message, "test_account")
                self.assertEqual(detail, {"status": "valid"})

    def test_053__onlyreturnexisting_acc_lookup_failed(self):
        """test _onlyreturnexisting miss logs WARNING"""
        protected = {"jwk": {}}
        payload = {"onlyreturnexisting": True}
        with patch.object(self.account, "_lookup_account_by_field", return_value=None):
            with patch.object(
                self.account, "_parse_query", return_value={"status": "valid"}
            ):
                with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                    code, message, detail = self.account._onlyreturnexisting(
                        protected, payload
                    )
                self.assertEqual(code, 400)
                self.assertEqual(
                    message, self.account.err_msg_dic["accountdoesnotexist"]
                )
                self.assertFalse(detail)
                self.assertIn(
                    "WARNING:test_a2c:onlyReturnExisting: account does not exist",
                    log_cm.output,
                )

    def test_054__onlyreturnexisting_no_jwk(self):
        """test _onlyreturnexisting no jwk logs WARNING"""
        protected = {}
        payload = {"onlyreturnexisting": True}
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self.account._onlyreturnexisting(protected, payload)
        self.assertEqual(code, 400)
        self.assertEqual(message, self.account.err_msg_dic["malformed"])
        self.assertEqual(detail, "jwk structure missing")
        self.assertIn(
            "WARNING:test_a2c:onlyReturnExisting: jwk structure missing",
            log_cm.output,
        )

    def test_055__onlyreturnexisting_false(self):
        """test _onlyreturnexisting onlyreturnexisting false logs WARNING"""
        protected = {"jwk": {}}
        payload = {"onlyreturnexisting": False}
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self.account._onlyreturnexisting(protected, payload)
        self.assertEqual(code, 400)
        self.assertEqual(message, self.account.err_msg_dic["useractionrequired"])
        self.assertEqual(detail, "onlyReturnExisting must be true")
        self.assertIn(
            "WARNING:test_a2c:onlyReturnExisting must be true",
            log_cm.output,
        )

    def test_056__onlyreturnexisting_missing(self):
        """test _onlyreturnexisting missing flag logs WARNING"""
        protected = {"jwk": {}}
        payload = {}
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self.account._onlyreturnexisting(protected, payload)
        self.assertEqual(code, 400)
        self.assertEqual(message, self.account.err_msg_dic["malformed"])
        self.assertEqual(detail, "onlyReturnExisting without payload")
        self.assertIn(
            "WARNING:test_a2c:onlyReturnExisting without payload",
            log_cm.output,
        )

    def test_057__handle_deactivation_success(self):
        """test _handle_deactivation success"""
        payload = {"status": "deactivated"}
        account_obj = {
            "status": "valid",
            "jwk": '{"kty": "RSA", "n": "abc", "e": "AQAB"}',
            "contact": '["mailto:test@example.com"]',
            "created_at": "2026-02-08 12:00:00",
        }
        with patch.object(
            self.account, "_lookup_account_by_name", return_value=account_obj
        ):
            with patch.object(
                self.account, "_deactivate_account", return_value=(200, None, None)
            ):
                result = self.account._handle_deactivation("test_account", payload)
                self.assertIn("data", result)
                self.assertEqual(result["code"], 200)
                self.assertEqual(result["data"]["status"], "deactivated")
                self.assertEqual(result["data"]["contact"], ["mailto:test@example.com"])
                self.assertEqual(
                    result["data"]["key"], {"kty": "RSA", "n": "abc", "e": "AQAB"}
                )

    def test_058__handle_deactivation_fail(self):
        """test _handle_deactivation failure"""
        payload = {"status": "deactivated"}
        account_obj = {
            "status": "valid",
            "jwk": "{}",
            "contact": "[]",
            "created_at": "2026-02-08",
        }
        with patch.object(
            self.account, "_lookup_account_by_name", return_value=account_obj
        ):
            with patch.object(
                self.account,
                "_deactivate_account",
                return_value=(400, "deact_message", "deact_detail"),
            ):
                result = self.account._handle_deactivation("test_account", payload)
                self.assertIn("data", result)
                self.assertEqual(result["data"]["status"], 400)
                self.assertEqual(result["data"]["type"], "deact_message")
                self.assertEqual(result["data"]["detail"], "deact_detail")

    def test_059__handle_deactivation_account_not_found(self):
        """test _handle_deactivation when account lookup fails logs WARNING"""
        payload = {"status": "deactivated"}
        with patch.object(self.account, "_lookup_account_by_name", return_value=None):
            with patch.object(self.account, "_deactivate_account") as mock_deactivate:
                with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                    result = self.account._handle_deactivation("test_account", payload)
                mock_deactivate.assert_not_called()
                self.assertEqual(result["data"]["status"], 400)
                self.assertEqual(
                    result["data"]["type"],
                    self.account.err_msg_dic["accountdoesnotexist"],
                )
                self.assertIn(
                    "WARNING:test_a2c:Deactivation failed: account does not exist account=test_account",
                    log_cm.output,
                )

    def test_060__handle_deactivation_status_invalid(self):
        """test _handle_deactivation invalid status logs WARNING"""
        payload = {"status": "active"}
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            result = self.account._handle_deactivation("test_account", payload)
        self.assertEqual(result["data"]["status"], 400)
        self.assertEqual(result["data"]["type"], self.account.err_msg_dic["malformed"])
        self.assertEqual(result["data"]["detail"], "Invalid status for deactivation")
        self.assertIn(
            "WARNING:test_a2c:Invalid status for deactivation account=test_account status=active",
            log_cm.output,
        )

    def test_061__handle_deactivation_status_non_string(self):
        """non-string status must not raise; treat as malformed"""
        payload = {"status": 1}
        result = self.account._handle_deactivation("test_account", payload)
        self.assertEqual(result["code"], 400)
        self.assertEqual(result["data"]["type"], self.account.err_msg_dic["malformed"])
        self.assertEqual(result["data"]["detail"], "Invalid status for deactivation")

    def test_062__deactivate_account_success(self):
        """test _deactivate_account success"""
        with patch.object(self.account.repository, "update_account", return_value=True):
            code, message, detail = self.account._deactivate_account("test_account")
            self.assertEqual(code, 200)

    def test_063__deactivate_account_failure(self):
        """test _deactivate_account failure logs WARNING"""
        with patch.object(
            self.account.repository, "update_account", return_value=False
        ):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                code, message, detail = self.account._deactivate_account("test_account")
            self.assertEqual(code, 400)
            self.assertIn(
                "WARNING:test_a2c:Deactivation failed: account does not exist account=test_account",
                log_cm.output,
            )

    def test_064__deactivate_account_exception(self):
        """test _deactivate_account exception"""
        with patch.object(
            self.account.repository, "update_account", side_effect=Exception("DB error")
        ):
            with self.assertRaises(Exception) as context:
                with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                    code, message, detail = self.account._deactivate_account(
                        "test_account"
                    )
                    self.assertEqual(code, 500)
                    self.assertEqual(
                        message, self.account.err_msg_dic["serverinternal"]
                    )
                    self.assertIn("DB error", str(context.exception))
                    self.assertIn(
                        "Database error while deactivating account", log_cm.output[0]
                    )

    def test_065__handle_contact_update_success(self):
        """test _handle_contact_update success"""
        with patch.object(
            self.account, "_update_account_contacts", return_value=(200, None, None)
        ):
            with patch.object(
                self.account,
                "_lookup_account_by_name",
                return_value={
                    "status": "valid",
                    "jwk": "{}",
                    "contact": "[]",
                    "created_at": "2026-02-08",
                },
            ):
                with patch.object(
                    self.account,
                    "_build_account_info",
                    return_value={"status": "valid"},
                ):
                    with patch.object(
                        self.account, "_build_response", return_value={"data": {}}
                    ):
                        result = self.account._handle_contact_update("test_account", {})
                        self.assertIn("data", result)

    def test_066__handle_contact_update_failure(self):
        """test _handle_contact_update failure"""
        with patch.object(
            self.account,
            "_update_account_contacts",
            return_value=(400, "error", "detail"),
        ):
            with patch.object(
                self.account, "_build_response", return_value={"data": {}}
            ):
                result = self.account._handle_contact_update("test_account", {})
                self.assertIn("data", result)

    def test_067__update_account_contacts_validation_failes(self):
        """test _update_account_contacts does not call update_account if validation fails"""
        with patch.object(self.account.repository, "update_account") as mock_update:
            with patch.object(
                self.account, "_validate_contact", return_value=(400, "foo", "bar")
            ):
                code, message, detail = self.account._update_account_contacts(
                    "test_account", {"contact": []}
                )
                self.assertEqual(code, 400)
                self.assertEqual(message, "foo")
                self.assertEqual(detail, "bar")
                mock_update.assert_not_called()

    def test_068__update_account_contacts_success(self):
        """test _update_account_contacts success"""
        self.account.repository.update_account.return_value = True
        with patch.object(
            self.account, "_validate_contact", return_value=(200, None, None)
        ):
            code, message, detail = self.account._update_account_contacts(
                "test_account", {"contact": []}
            )
            self.assertEqual(code, 200)

    def test_069__update_account_contacts_failure(self):
        """test _update_account_contacts failure logs WARNING with account="""
        self.account.repository.update_account.return_value = False
        with patch.object(
            self.account, "_validate_contact", return_value=(200, None, None)
        ):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                code, message, detail = self.account._update_account_contacts(
                    "test_account", {"contact": []}
                )
            self.assertEqual(code, 400)
            self.assertIn(
                "WARNING:test_a2c:Account does not exist for contact update account=test_account",
                log_cm.output,
            )

    def test_070__update_account_contacts_exception(self):
        """test _update_account_contacts exception"""
        self.account.repository.update_account.side_effect = Exception("DB error")
        with patch.object(
            self.account, "_validate_contact", return_value=(200, None, None)
        ):
            with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                code, message, detail = self.account._update_account_contacts(
                    "test_account", {"contact": []}
                )
                self.assertEqual(code, 500)
                self.assertEqual(message, self.account.err_msg_dic["serverinternal"])
                self.assertIn(
                    "Database error while updating account contacts", log_cm.output[0]
                )

    def test_071__handle_key_change_success(self):
        """test _handle_key_change success"""
        with patch.object(self.account, "message") as mock_message:
            mock_message.check.return_value = (200, None, None, {}, {}, None)
            with patch.object(
                self.account, "_rollover_account_key", return_value=(200, None, None)
            ):
                with patch.object(
                    self.account, "_build_response", return_value={"data": {}}
                ):
                    result = self.account._handle_key_change("test_account", {}, {})
                    self.assertIn("data", result)

    def test_072__handle_key_change_failure(self):
        """test _handle_key_change without key-change url logs WARNING"""
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            result = self.account._handle_key_change("test_account", {}, {})
        self.assertEqual(result["data"]["status"], 400)
        self.assertEqual(result["data"]["type"], self.account.err_msg_dic["malformed"])
        self.assertEqual(result["data"]["detail"], "Malformed key-change request")
        self.assertIn(
            "WARNING:test_a2c:Malformed key-change request account=test_account",
            log_cm.output,
        )

    def test_073__handle_key_change_rejects_non_keychange_http_target(self):
        """Key-change payload posted to /acct/... must be rejected"""
        self.account.message.request_url = "http://tester.local/acme/acct/1"
        protected = {"url": "http://tester.local/acme/key-change"}
        result = self.account._handle_key_change(
            "test_account", {"payload": {}}, protected
        )
        self.assertEqual(result["data"]["status"], 400)
        self.assertIn("key-change URL", result["data"]["detail"])

    def test_074__rollover_account_key_validation_success(self):
        """test _rollover_account_key success persists jwk and alg"""
        self.account.repository.update_account_key.return_value = True
        with (
            patch.object(
                self.account, "_validate_key_change", return_value=(200, None, None)
            ),
            patch.object(
                self.account,
                "_old_key_compare",
                return_value=(200, None, None, "old-jwk"),
            ),
        ):
            code, message, detail = self.account._rollover_account_key(
                "test_account",
                {},
                {"alg": "ES256", "jwk": {"kty": "EC", "crv": "P-256"}},
                {},
            )
            self.assertEqual(code, 200)
            self.account.repository.update_account_key.assert_called_once_with(
                "test_account",
                json.dumps({"kty": "EC", "crv": "P-256"}),
                "old-jwk",
                "ES256",
            )

    def test_075__rollover_account_key_validation_failure(self):
        """test _rollover_account_key success"""
        self.account.repository.update_account.return_value = True
        with patch.object(
            self.account,
            "_validate_key_change",
            return_value=(400, "message", "detail"),
        ):
            self.assertEqual(
                (400, "message", "detail"),
                self.account._rollover_account_key(
                    "test_account", {}, {"jwk": {"foo": "bar"}}, {}
                ),
            )

    def test_076__rollover_account_key_failure(self):
        """a lost key-change CAS is rejected as a stale oldKey"""
        self.account.repository.update_account_key.return_value = False
        with (
            patch.object(
                self.account, "_validate_key_change", return_value=(200, None, None)
            ),
            patch.object(
                self.account,
                "_old_key_compare",
                return_value=(200, None, None, "old-jwk"),
            ),
        ):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                code, message, detail = self.account._rollover_account_key(
                    "test_account", {}, {"jwk": {"foo": "bar"}}, {}
                )
                self.assertEqual(code, 401)
                self.assertEqual(message, self.account.err_msg_dic["unauthorized"])
                self.assertEqual(detail, "wrong public key")
            self.assertIn(
                "WARNING:test_a2c:Key rollover failed: account key already replaced "
                "account=test_account",
                log_cm.output[0],
            )

    def test_077__rollover_account_key_exception(self):
        """test _rollover_account_key exception"""
        self.account.repository.update_account_key.side_effect = Exception("DB error")
        with (
            patch.object(
                self.account, "_validate_key_change", return_value=(200, None, None)
            ),
            patch.object(
                self.account,
                "_old_key_compare",
                return_value=(200, None, None, "old-jwk"),
            ),
        ):
            with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                code, message, detail = self.account._rollover_account_key(
                    "test_account", {}, {"jwk": {"foo": "bar"}}, {}
                )
                self.assertEqual(code, 500)
                self.assertEqual(message, self.account.err_msg_dic["serverinternal"])
                self.assertIn(
                    "Database error while updating account key", log_cm.output[0]
                )

    def test_078__validate_key_change_success(self):
        """test _validate_key_change success"""
        old_key = {"kty": "EC", "crv": "P-256", "x": "aa", "y": "bb", "alg": "ES256"}
        protected = {"url": "test", "kid": "kid"}
        inner_protected = {"jwk": {}, "url": "test"}
        inner_payload = {"account": "kid", "oldkey": old_key}
        self.account.repository.lookup_account.return_value = {
            "jwk": json.dumps(
                {key: value for key, value in old_key.items() if key != "alg"}
            ),
            "alg": "ES256",
        }
        with patch.object(self.account, "_lookup_account_by_field", return_value=None):
            code, message, detail = self.account._validate_key_change(
                "test_account", protected, inner_protected, inner_payload
            )
            self.assertEqual(code, 200)
            self.assertIsNone(message)
            self.assertIsNone(detail)

    def test_079__validate_key_change_missing_jwk(self):
        """test _validate_key_change missing jwk logs WARNING"""
        protected = {"url": "test", "kid": "kid"}
        inner_protected = {"url": "test"}
        inner_payload = {"account": "kid"}
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            code, message, detail = self.account._validate_key_change(
                "test_account", protected, inner_protected, inner_payload
            )
        self.assertEqual(code, 400)
        self.assertEqual(detail, "Inner JWS is missing JWK")
        self.assertIn(
            "WARNING:test_a2c:Key-change validation failed account=test_account detail=Inner JWS is missing JWK",
            log_cm.output,
        )

    def test_080__validate_key_change_key_exists(self):
        """test _validate_key_change key exists logs WARNING"""
        protected = {"url": "test", "kid": "kid"}
        inner_protected = {"jwk": {}, "url": "test"}
        inner_payload = {"account": "kid"}
        with patch.object(
            self.account,
            "_lookup_account_by_field",
            return_value={"name": "test_account"},
        ):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                code, message, detail = self.account._validate_key_change(
                    "test_account", protected, inner_protected, inner_payload
                )
            self.assertEqual(code, 400)
            self.assertEqual(detail, "Public key already exists")
            self.assertIn(
                "WARNING:test_a2c:Key-change validation failed account=test_account detail=Public key already exists",
                log_cm.output,
            )

    def test_081__validate_key_change_url_mismatch(self):
        """test _validate_key_change url mismatch logs WARNING"""
        protected = {"url": "test", "kid": "kid"}
        inner_protected = {"jwk": {}, "url": "other"}
        inner_payload = {"account": "kid"}
        with patch.object(self.account, "_lookup_account_by_field", return_value=None):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                code, message, detail = self.account._validate_key_change(
                    "test_account", protected, inner_protected, inner_payload
                )
            self.assertEqual(code, 400)
            self.assertEqual(detail, "URL mismatch in inner and outer JWS")
            self.assertIn(
                "WARNING:test_a2c:Key-change validation failed account=test_account detail=URL mismatch in inner and outer JWS",
                log_cm.output,
            )

    def test_082__validate_key_change_missing_url(self):
        """test _validate_key_change missing url logs WARNING"""
        protected = {"kid": "kid"}
        inner_protected = {"jwk": {}}
        inner_payload = {"account": "kid"}
        with patch.object(self.account, "_lookup_account_by_field", return_value=None):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                code, message, detail = self.account._validate_key_change(
                    "test_account", protected, inner_protected, inner_payload
                )
            self.assertEqual(code, 400)
            self.assertEqual(detail, "Missing URL in inner or outer JWS")
            self.assertIn(
                "WARNING:test_a2c:Key-change validation failed account=test_account detail=Missing URL in inner or outer JWS",
                log_cm.output,
            )

    def test_083__validate_key_change_kid_account_mismatch(self):
        """test _validate_key_change kid/account mismatch logs WARNING"""
        protected = {"url": "test", "kid": "kid"}
        inner_protected = {"jwk": {}, "url": "test"}
        inner_payload = {"account": "other"}
        with patch.object(self.account, "_lookup_account_by_field", return_value=None):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                code, message, detail = self.account._validate_key_change(
                    "test_account", protected, inner_protected, inner_payload
                )
            self.assertEqual(code, 400)
            self.assertEqual(detail, "KID and account do not match")
            self.assertIn(
                "WARNING:test_a2c:Key-change validation failed account=test_account detail=KID and account do not match",
                log_cm.output,
            )

    def test_084__validate_key_change_missing_kid_account(self):
        """test _validate_key_change missing kid/account logs WARNING"""
        protected = {"url": "test"}
        inner_protected = {"jwk": {}, "url": "test"}
        inner_payload = {}
        with patch.object(self.account, "_lookup_account_by_field", return_value=None):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                code, message, detail = self.account._validate_key_change(
                    "test_account", protected, inner_protected, inner_payload
                )
            self.assertEqual(code, 400)
            self.assertEqual(detail, "Missing KID or account in payload")
            self.assertIn(
                "WARNING:test_a2c:Key-change validation failed account=test_account detail=Missing KID or account in payload",
                log_cm.output,
            )

    def test_085__load_configuration(self):
        """test _load_configuration covers all config branches and error handling"""
        from acme2certifier.acme_srv.account import Account

        # Patch load_config to return a configparser-like mock
        # eab_strict_mode defaults to True in AccountConfig; here we explicitly test False.
        config_mock = MagicMock()
        config_mock.getboolean.side_effect = lambda section, key, fallback=False: {
            ("Account", "inner_header_nonce_allow"): True,
            ("Account", "ecc_only"): True,
            ("Account", "p256_account_key_deny"): True,
            ("Account", "tos_check_disable"): True,
            ("Account", "contact_check_disable"): True,
            ("EABhandler", "eab_strict_mode"): False,
        }.get((section, key), fallback)
        config_mock.get.side_effect = lambda section, key, fallback=None: {
            ("Directory", "tos_url"): "http://tos.url",
            ("Directory", "url_prefix"): "/prefix",
        }.get((section, key), fallback)
        config_mock.__contains__.side_effect = lambda k: k in ["EABhandler"]
        config_mock.__getitem__.side_effect = lambda k: (
            {"eab_handler_file": "handler.py"} if k == "EABhandler" else {}
        )

        # Patch eab_handler_load to return a module with EABhandler
        eab_handler_module = MagicMock()
        eab_handler_module.EABhandler = "EABhandlerClass"

        with (
            patch(
                "acme2certifier.acme_srv.account.load_config", return_value=config_mock
            ),
            patch(
                "acme2certifier.acme_srv.account.eab_handler_load",
                return_value=eab_handler_module,
            ),
        ):
            account = Account(False, "http://tester.local", self.logger)
            account._load_configuration()
            self.assertTrue(account.config.inner_header_nonce_allow)
            self.assertTrue(account.config.ecc_only)
            self.assertTrue(account.config.p256_account_key_deny)
            self.assertTrue(account.config.tos_check_disable)
            self.assertTrue(account.config.contact_check_disable)
            self.assertEqual(account.config.tos_url, "http://tos.url")
            self.assertTrue(account.config.eab_check)
            self.assertFalse(account.config.eab_strict_mode)
            self.assertEqual(account.config.eab_handler, "EABhandlerClass")
            self.assertTrue(account.config.path_dic["acct_path"].startswith("/prefix"))

        # Test EABhandler config incomplete branch
        config_mock2 = MagicMock()
        config_mock2.getboolean.return_value = False
        config_mock2.get.return_value = None
        config_mock2.__contains__.side_effect = lambda k: k in ["EABhandler"]
        config_mock2.__getitem__.side_effect = lambda k: {} if k == "EABhandler" else {}
        with (
            patch(
                "acme2certifier.acme_srv.account.load_config", return_value=config_mock2
            ),
            patch(
                "acme2certifier.acme_srv.account.eab_handler_load", return_value=None
            ),
        ):
            account = Account(False, "http://tester.local", self.logger)
            with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                account._load_configuration()
                self.assertIn(
                    "Configuration error: EABHandler incomplete",
                    " ".join(log_cm.output),
                )

        # Test EABhandler load failure branch
        config_mock3 = MagicMock()
        config_mock3.getboolean.return_value = False
        config_mock3.get.return_value = None
        config_mock3.__contains__.side_effect = lambda k: k in ["EABhandler"]
        config_mock3.__getitem__.side_effect = lambda k: (
            {"eab_handler_file": "handler.py"} if k == "EABhandler" else {}
        )
        with (
            patch(
                "acme2certifier.acme_srv.account.load_config", return_value=config_mock3
            ),
            patch(
                "acme2certifier.acme_srv.account.eab_handler_load", return_value=None
            ),
        ):
            account = Account(False, "http://tester.local", self.logger)
            with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                account._load_configuration()
                self.assertIn(
                    "EABHandler could not get loaded", " ".join(log_cm.output)
                )

    def test_086_load_configuration_without_accountsection(self):
        from acme2certifier.acme_srv.account import Account

        config_mock = MagicMock()
        config_mock.getboolean.side_effect = lambda section, key, fallback=False: {
            ("CAhandler", "foo"): "bar",
        }.get((section, key), fallback)

        # Patch eab_handler_load to return a module with EABhandler
        eab_handler_module = MagicMock()
        eab_handler_module.EABhandler = "EABhandlerClass"

        with (
            patch(
                "acme2certifier.acme_srv.account.load_config", return_value=config_mock
            ),
            patch(
                "acme2certifier.acme_srv.account.eab_handler_load",
                return_value=eab_handler_module,
            ),
        ):
            account = Account(False, "http://tester.local", self.logger)
            account._load_configuration()
            self.assertFalse(
                account.config.tos_check_disable
            )  # Default value should be used
            self.assertTrue(
                account.config.eab_strict_mode
            )  # Default value should be used
            self.assertFalse(
                account.config.inner_header_nonce_allow
            )  # Default value should be used
            self.assertFalse(account.config.eab_check)  # Default value should be used

    def test_087__create_account_success(self):
        """test _create_account success (all checks pass, EAB off)"""
        self.account.config.tos_url = None
        self.account.config.tos_check_disable = False
        self.account.config.eab_check = False
        self.account.config.contact_check_disable = False
        payload = {"contact": ["test@example.com"]}
        protected = {"alg": "RS256", "jwk": {"kty": "RSA", "n": "abc", "e": "AQAB"}}
        with (
            patch.object(
                self.account, "_validate_contact", return_value=(200, None, None)
            ),
            patch.object(
                self.account,
                "_add_account_to_db",
                return_value=(201, "test_account", None),
            ) as mock_add_db,
        ):
            code, message, detail = self.account._create_account(payload, protected)
            self.assertEqual(code, 201)
            self.assertEqual(message, "test_account")
            mock_add_db.assert_called_once()

    def test_088__create_account_tos_check_fail(self):
        """test _create_account fails TOS check"""
        self.account.config.tos_url = "http://tos.url"
        self.account.config.tos_check_disable = False
        self.account.config.eab_check = False
        payload = {"contact": ["test@example.com"]}
        protected = {"alg": "RS256", "jwk": {}}
        with patch.object(
            self.account, "_check_tos", return_value=(403, "tos_error", "tos_detail")
        ):
            code, message, detail = self.account._create_account(payload, protected)
            self.assertEqual(code, 403)
            self.assertEqual(message, "tos_error")

    def test_089__create_account_eab_check_fail(self):
        """test _create_account fails EAB check"""
        self.account.config.tos_url = None
        self.account.config.tos_check_disable = False
        self.account.config.eab_check = True
        self.account.config.eab_handler = MagicMock()
        payload = {"contact": ["test@example.com"]}
        protected = {"alg": "RS256", "jwk": {}}
        with patch(
            "acme2certifier.acme_srv.account.ExternalAccountBinding"
        ) as mock_eab:
            mock_eab.return_value.check.return_value = (403, "eab_error", "eab_detail")
            code, message, detail = self.account._create_account(payload, protected)
            self.assertEqual(code, 403)
            self.assertEqual(message, "eab_error")

    def test_090__create_account_eab_check_strict_mode_off(self):
        """test _create_account skips EAB check in non-strict mode without EAB payload"""
        self.account.config.tos_url = None
        self.account.config.tos_check_disable = False
        self.account.config.eab_check = True
        self.account.config.eab_strict_mode = False
        self.account.config.eab_handler = MagicMock()
        payload = {"contact": ["test@example.com"]}
        protected = {"alg": "RS256", "jwk": {}}
        with (
            patch("acme2certifier.acme_srv.account.ExternalAccountBinding") as mock_eab,
            patch(
                "acme2certifier.acme_srv.account.generate_random_string",
                return_value="testaccount123",
            ),
            patch.object(
                self.account,
                "_add_account_to_db",
                return_value=(201, "test_account", None),
            ) as mock_add_db,
        ):
            with self.assertLogs("test_a2c", level="DEBUG") as log_cm:
                code, message, detail = self.account._create_account(payload, protected)
            self.assertEqual(code, 201)
            self.assertEqual(message, "test_account")
            mock_eab.assert_not_called()
            mock_add_db.assert_called_once()
            self.assertIn(
                "DEBUG:test_a2c:Account._create_account() EAB check skipped due to non-strict mode and missing EAB payload",
                log_cm.output,
            )
            self.assertIn(
                "DEBUG:test_a2c:Account._create_account() EAB binding skipped for account testaccount123 due to non-strict mode and missing EAB payload",
                log_cm.output,
            )

    def test_091__create_account_contact_check_fail(self):
        """test _create_account fails contact validation"""
        self.account.config.tos_url = None
        self.account.config.tos_check_disable = False
        self.account.config.eab_check = False
        self.account.config.contact_check_disable = False
        payload = {"contact": ["bad@example.com"]}
        protected = {"alg": "RS256", "jwk": {}}
        with patch.object(
            self.account,
            "_validate_contact",
            return_value=(400, "contact_error", "contact_detail"),
        ):
            code, message, detail = self.account._create_account(payload, protected)
            self.assertEqual(code, 400)
            self.assertEqual(message, "contact_error")

    def test_092__create_account_missing_jwk(self):
        """_create_account rejects protected header without jwk"""
        self.account.config.tos_url = None
        self.account.config.tos_check_disable = False
        self.account.config.eab_check = False
        self.account.config.contact_check_disable = True
        payload = {"contact": ["test@example.com"]}
        protected = {"alg": "RS256"}
        code, message, detail = self.account._create_account(payload, protected)
        self.assertEqual(code, 400)
        self.assertEqual(message, self.account.err_msg_dic["malformed"])
        self.assertEqual(detail, "jwk and alg required in protected header")

    def test_093__create_account_missing_alg(self):
        """_create_account rejects protected header without alg"""
        self.account.config.tos_url = None
        self.account.config.tos_check_disable = False
        self.account.config.eab_check = False
        self.account.config.contact_check_disable = True
        payload = {"contact": ["test@example.com"]}
        protected = {"jwk": {"kty": "RSA", "n": "abc", "e": "AQAB"}}
        code, message, detail = self.account._create_account(payload, protected)
        self.assertEqual(code, 400)
        self.assertEqual(message, self.account.err_msg_dic["malformed"])
        self.assertEqual(detail, "jwk and alg required in protected header")

    def test_094__create_account_eab_kid_set(self):
        """test _create_account sets eab_kid if present"""
        self.account.config.tos_url = None
        self.account.config.tos_check_disable = False
        self.account.config.eab_check = True
        self.account.config.eab_handler = MagicMock()
        payload = {
            "contact": ["test@example.com"],
            "externalaccountbinding": {"protected": "protectedval"},
        }
        protected = {"alg": "RS256", "jwk": {}}
        with (
            patch("acme2certifier.acme_srv.account.ExternalAccountBinding") as mock_eab,
            patch.object(
                self.account, "_validate_contact", return_value=(200, None, None)
            ),
            patch.object(
                self.account,
                "_add_account_to_db",
                return_value=(201, "test_account", None),
            ) as mock_add_db,
        ):
            mock_eab.return_value.check.return_value = (200, None, None)
            mock_eab.return_value.get_kid.return_value = "eabkid123"
            code, message, detail = self.account._create_account(payload, protected)
            self.assertEqual(code, 201)
            self.assertEqual(message, "test_account")
            mock_add_db.assert_called_once()
            # Check that eab_kid was set in the AccountData passed to _add_account_to_db
            args, kwargs = mock_add_db.call_args
            self.assertEqual(args[0].eab_kid, "eabkid123")

    def test_095__handle_key_change_success(self):
        """test _handle_key_change success path (code==200)"""
        account_name = "test_account"
        payload = {"foo": "bar"}
        protected = {"url": "key-change/123"}
        with (
            patch.object(self.account, "message") as mock_message,
            patch.object(
                self.account, "_rollover_account_key", return_value=(200, None, None)
            ) as mock_rollover,
            patch.object(
                self.account, "_build_response", return_value={"data": {}}
            ) as mock_build_response,
        ):
            mock_message.check.return_value = (
                200,
                None,
                None,
                {"jwk": {}},
                {"account": "acc"},
                None,
            )
            result = self.account._handle_key_change(account_name, payload, protected)
            self.assertIn("data", result)
            mock_rollover.assert_called_once()
            mock_build_response.assert_called_once()

    def test_096__handle_key_change_check_fail(self):
        """test _handle_key_change when message.check returns code!=200 preserves detail"""
        account_name = "test_account"
        payload = {"foo": "bar"}
        protected = {"url": "key-change/123"}
        with (
            patch.object(
                self.account.message,
                "check",
                return_value=(
                    400,
                    self.account.err_msg_dic["malformed"],
                    "inner check failed",
                    {},
                    {},
                    None,
                ),
            ),
            patch.object(self.account, "_rollover_account_key") as mock_rollover,
        ):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                result = self.account._handle_key_change(
                    account_name, payload, protected
                )
            mock_rollover.assert_not_called()
            self.assertEqual(result["data"]["status"], 400)
            self.assertEqual(
                result["data"]["type"], self.account.err_msg_dic["malformed"]
            )
            self.assertEqual(result["data"]["detail"], "inner check failed")
            self.assertIn(
                "WARNING:test_a2c:Key-change inner JWS check failed account=test_account detail=inner check failed",
                log_cm.output,
            )

    def test_097__handle_key_change_rollover_fail(self):
        """test _handle_key_change when rollover returns code!=200 preserves message/detail"""
        account_name = "test_account"
        payload = {"foo": "bar"}
        protected = {"url": "key-change/123"}
        with (
            patch.object(
                self.account.message,
                "check",
                return_value=(
                    200,
                    None,
                    None,
                    {"jwk": {}},
                    {"account": "acc"},
                    None,
                ),
            ),
            patch.object(
                self.account,
                "_rollover_account_key",
                return_value=(
                    400,
                    self.account.err_msg_dic["badpubkey"],
                    "Public key already exists",
                ),
            ) as mock_rollover,
        ):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                result = self.account._handle_key_change(
                    account_name, payload, protected
                )
            mock_rollover.assert_called_once()
            self.assertEqual(result["data"]["status"], 400)
            self.assertEqual(
                result["data"]["type"], self.account.err_msg_dic["badpubkey"]
            )
            self.assertEqual(result["data"]["detail"], "Public key already exists")
            self.assertIn(
                "WARNING:test_a2c:Key rollover failed account=test_account detail=Public key already exists",
                log_cm.output,
            )

    def test_098__handle_key_change_url_missing(self):
        """test _handle_key_change with missing url in protected logs WARNING"""
        account_name = "test_account"
        payload = {"foo": "bar"}
        protected = {"noturl": "nope"}
        with self.assertLogs("test_a2c", level="WARNING") as log_cm:
            result = self.account._handle_key_change(account_name, payload, protected)
        self.assertEqual(result["data"]["status"], 400)
        self.assertEqual(result["data"]["type"], self.account.err_msg_dic["malformed"])
        self.assertEqual(result["data"]["detail"], "Malformed key-change request")
        self.assertIn(
            "WARNING:test_a2c:Malformed key-change request account=test_account",
            log_cm.output,
        )

    def test_099__handle_account_query_valid(self):
        """test _handle_account_query with valid account"""
        account_name = "test_account"
        account_obj = {
            "status": "valid",
            "jwk": "{}",
            "contact": "[]",
            "created_at": "2026-02-08",
        }
        with (
            patch.object(
                self.account, "_lookup_account_by_name", return_value=account_obj
            ),
            patch.object(
                self.account, "_build_account_info", return_value={"status": "valid"}
            ),
            patch.object(
                self.account, "_build_response", return_value={"data": {}}
            ) as mock_build_response,
        ):
            result = self.account._handle_account_query(account_name)
            self.assertIn("data", result)
            mock_build_response.assert_called_once()

    def test_100__handle_account_query_valid(self):
        """test _handle_account_query with valid account"""
        account_name = "test_account"
        account_obj = {
            "status": "valid",
            "jwk": "{}",
            "contact": "[]",
            "created_at": "2026-02-08",
        }
        with (
            patch.object(
                self.account, "_lookup_account_by_name", return_value=account_obj
            ),
            patch.object(
                self.account, "_build_account_info", return_value={"status": "valid"}
            ),
        ):
            result = self.account._handle_account_query(account_name)
            self.assertEqual(
                "http://tester.local/acme/acct/test_account",
                result["header"]["Location"],
            )

    def test_101__handle_account_query_invalid(self):
        """test _handle_account_query with invalid account (not found)"""
        account_name = "test_account"
        with (
            patch.object(self.account, "_lookup_account_by_name", return_value=None),
            patch.object(
                self.account, "_build_account_info", return_value={"status": "valid"}
            ) as mock_build_account_info,
            patch.object(
                self.account, "_build_response", return_value={"data": {}}
            ) as mock_build_response,
        ):
            result = self.account._handle_account_query(account_name)
            self.assertIn("data", result)
            mock_build_response.assert_called_once()
            mock_build_account_info.assert_not_called()

    def test_102__lookup_account_by_name_success(self):
        """test _lookup_account_by_name returns account on success"""
        with patch.object(
            self.account.repository,
            "lookup_account",
            return_value={"name": "test_account"},
        ) as mock_lookup:
            result = self.account._lookup_account_by_name("test_account")
            self.assertEqual(result, {"name": "test_account"})
            mock_lookup.assert_called_once_with("name", "test_account")

    def test_103__lookup_account_by_name_exception(self):
        """test _lookup_account_by_name returns None on AccountDatabaseError"""
        with patch.object(
            self.account.repository, "lookup_account", side_effect=Exception("DB error")
        ) as mock_lookup:
            with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                result = self.account._lookup_account_by_name("test_account")
                self.assertIsNone(result)
                self.assertIn(
                    "Database error during account lookup", " ".join(log_cm.output)
                )

    def test_104__lookup_account_by_field_success(self):
        """test _lookup_account_by_name returns account on success"""
        with patch.object(
            self.account.repository,
            "lookup_account",
            return_value={"name": "test_account"},
        ) as mock_lookup:
            result = self.account._lookup_account_by_field("field", "value")
            self.assertEqual(result, {"name": "test_account"})
            mock_lookup.assert_called_once_with("value", "field")

    def test_105__lookup_account_by_field_exception(self):
        """test _lookup_account_by_name returns None on AccountDatabaseError"""
        with patch.object(
            self.account.repository, "lookup_account", side_effect=Exception("DB error")
        ) as mock_lookup:
            with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
                result = self.account._lookup_account_by_field("field", "value")
                self.assertIsNone(result)
                self.assertIn(
                    "Database error during account lookup", " ".join(log_cm.output)
                )

    def test_106__build_account_info_normal(self):
        """test _build_account_info with all fields present"""
        account_obj = {
            "status": "valid",
            "jwk": '{"kty": "RSA", "n": "abc", "e": "AQAB"}',
            "contact": '["mailto:test@example.com"]',
            "created_at": "2026-02-08 12:00:00",
        }
        with patch(
            "acme2certifier.acme_srv.account.date_to_datestr", return_value="date_str"
        ):
            result = self.account._build_account_info(account_obj)
            self.assertEqual(result["status"], "valid")
            self.assertEqual(result["key"], {"kty": "RSA", "n": "abc", "e": "AQAB"})
            self.assertEqual(result["contact"], ["mailto:test@example.com"])
            self.assertEqual(result["createdAt"], "date_str")

    def test_107__build_account_info_witheab(self):
        """test _build_account_info with all fields present"""
        account_obj = {
            "status": "valid",
            "jwk": '{"kty": "RSA", "n": "abc", "e": "AQAB"}',
            "contact": '["mailto:test@example.com"]',
            "created_at": "2026-02-08 12:00:00",
            "eab_kid": "kid123",
        }
        with patch(
            "acme2certifier.acme_srv.account.date_to_datestr", return_value="date_str"
        ):
            result = self.account._build_account_info(account_obj)
            self.assertEqual(result["status"], "valid")
            self.assertEqual(result["key"], {"kty": "RSA", "n": "abc", "e": "AQAB"})
            self.assertEqual(result["contact"], ["mailto:test@example.com"])
            self.assertEqual(result["createdAt"], "date_str")
            self.assertEqual(result["eab_kid"], "kid123")

    def test_108__build_account_info_missing_fields(self):
        """test _build_account_info with missing optional fields"""
        account_obj = {
            "jwk": "{}",
            "contact": "[]",
            "created_at": "2026-02-08 12:00:00",
        }
        with patch(
            "acme2certifier.acme_srv.account.date_to_datestr", return_value="date_str"
        ):
            result = self.account._build_account_info(account_obj)
            self.assertEqual(result["status"], "valid")  # default
            self.assertEqual(result["key"], {})
            self.assertEqual(result["contact"], [])
            self.assertEqual(result["createdAt"], "date_str")
            self.assertNotIn("eab_kid", result)

    def test_109__build_account_info_eab_kid_empty(self):
        """test _build_account_info with eab_kid present but empty"""
        account_obj = {
            "status": "valid",
            "jwk": "{}",
            "contact": "[]",
            "created_at": "2026-02-08 12:00:00",
            "eab_kid": "",
        }
        result = self.account._build_account_info(account_obj)
        self.assertNotIn("eab_kid", result)

    def test_110__build_response_201(self):
        """test _build_response for code 201 (account creation)"""
        code = 201
        message = "test_account"
        detail = None
        payload = {"contact": ["mailto:test@example.com"]}
        self.account.server_name = "http://tester.local"
        self.account.config.path_dic = {"acct_path": "/acme/acct/"}
        with patch.object(
            self.account.message,
            "prepare_response",
            return_value={"data": {"status": "valid"}, "header": {}},
        ) as mock_prepare:
            result = self.account._build_response(code, message, detail, payload)
            self.assertIn("data", result)
            self.assertIn("header", result)
            mock_prepare.assert_called_once()

    def test_111__build_response_200(self):
        """test _build_response for code 200 (success, detail contains status)"""
        code = 200
        message = "test_account"
        detail = {"status": "valid"}
        payload = {}
        self.account.server_name = "http://tester.local"
        self.account.config.path_dic = {"acct_path": "/acme/acct/"}
        with patch.object(
            self.account.message,
            "prepare_response",
            return_value={"data": {"status": "valid"}, "header": {}},
        ) as mock_prepare:
            result = self.account._build_response(code, message, detail, payload)
            self.assertIn("data", result)
            self.assertIn("header", result)
            mock_prepare.assert_called_once()

    def test_112__build_response_error(self):
        """test _build_response for error code (e.g. 400)"""
        code = 400
        message = "error"
        detail = "tosfalse"
        payload = {}
        with patch.object(
            self.account.message, "prepare_response", return_value={"error": "error"}
        ) as mock_prepare:
            result = self.account._build_response(code, message, detail, payload)
            self.assertIn("error", result)
            mock_prepare.assert_called_once()

    def test_113__build_response_eab_binding(self):
        """test _build_response with eab_check and externalaccountbinding in payload"""
        code = 201
        message = "test_account"
        detail = None
        payload = {
            "contact": ["mailto:test@example.com"],
            "externalaccountbinding": {"foo": "bar"},
        }
        self.account.server_name = "http://tester.local"
        self.account.config.path_dic = {"acct_path": "/acme/acct/"}
        self.account.config.eab_check = True
        with patch.object(
            self.account.message,
            "prepare_response",
            return_value={
                "data": {"status": "valid", "externalaccountbinding": {"foo": "bar"}},
                "header": {},
            },
        ) as mock_prepare:
            result = self.account._build_response(code, message, detail, payload)
            self.assertIn("data", result)
            self.assertIn("externalaccountbinding", result["data"])
            mock_prepare.assert_called_once()

    def test_114__build_response_200_eab_check_no_payload(self):
        """test _build_response with eab_check and no payload (e.g. key rollover)"""
        self.account.server_name = "http://tester.local"
        self.account.config.path_dic = {"acct_path": "/acme/acct/"}
        self.account.config.eab_check = True
        with patch.object(
            self.account.message,
            "prepare_response",
            side_effect=lambda response_dic, status_dic, **_kwargs: response_dic,
        ):
            result = self.account._build_response(200, "test_account", None)
        self.assertEqual(
            result["header"]["Location"],
            "http://tester.local/acme/acct/test_account",
        )
        self.assertNotIn("externalaccountbinding", result.get("data", {}))

    def test_115_parse_request_error(self):
        """test parse_request returns error response when message.check fails"""
        content = {"foo": "bar"}
        with (
            patch.object(
                self.account.message,
                "check",
                return_value=(400, "error", "fail", {}, {}, None),
            ),
            patch.object(
                self.account, "_build_response", return_value={"error": "fail"}
            ) as mock_build_response,
        ):
            result = self.account.parse_request(content)
            self.assertEqual(result, {"error": "fail"})
            mock_build_response.assert_called_once()

    def test_116_parse_request_deactivation(self):
        """test parse_request handles deactivation branch"""
        content = {"foo": "bar"}
        payload = {"status": "deactivated"}
        with (
            patch.object(
                self.account.message,
                "check",
                return_value=(200, None, None, {}, payload, "test_account"),
            ),
            patch.object(
                self.account,
                "_handle_deactivation",
                return_value={"data": {"status": "deactivated"}},
            ) as mock_handle,
        ):
            result = self.account.parse_request(content)
            self.assertIn("data", result)
            mock_handle.assert_called_once_with("test_account", payload)

    def test_117_parse_request_contact_update(self):
        """test parse_request handles contact update branch"""
        content = {"foo": "bar"}
        payload = {"contact": ["mailto:test@example.com"]}
        with (
            patch.object(
                self.account.message,
                "check",
                return_value=(200, None, None, {}, payload, "test_account"),
            ),
            patch.object(
                self.account,
                "_handle_contact_update",
                return_value={"data": {"contact": ["mailto:test@example.com"]}},
            ) as mock_handle,
        ):
            result = self.account.parse_request(content)
            self.assertIn("data", result)
            mock_handle.assert_called_once_with("test_account", payload)

    def test_118_parse_request_key_change(self):
        """test parse_request handles key change branch"""
        content = {"foo": "bar"}
        payload = {"payload": {}}
        protected = {"protected": {}}
        with (
            patch.object(
                self.account.message,
                "check",
                return_value=(200, None, None, protected, payload, "test_account"),
            ),
            patch.object(
                self.account,
                "_handle_key_change",
                return_value={"data": {"keychange": True}},
            ) as mock_handle,
        ):
            result = self.account.parse_request(content)
            self.assertIn("data", result)
            mock_handle.assert_called_once_with("test_account", payload, protected)

    def test_119_parse_request_account_query(self):
        """test parse_request handles account query branch (empty payload)"""
        content = {"foo": "bar"}
        with (
            patch.object(
                self.account.message,
                "check",
                return_value=(200, None, None, {}, {}, "test_account"),
            ),
            patch.object(
                self.account,
                "_handle_account_query",
                return_value={"data": {"status": "valid"}},
            ) as mock_handle,
        ):
            result = self.account.parse_request(content)
            self.assertIn("data", result)
            mock_handle.assert_called_once_with("test_account")

    def test_120_parse_request_unknown(self):
        """test parse_request handles unknown request branch and logs WARNING"""
        content = {"foo": "bar"}
        payload = {"unknown": True}
        with (
            patch.object(
                self.account.message,
                "check",
                return_value=(200, None, None, {}, payload, "test_account"),
            ),
            patch.object(
                self.account,
                "_build_response",
                return_value={"error": "Unknown request"},
            ) as mock_build_response,
        ):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                result = self.account.parse_request(content)
            self.assertEqual(result, {"error": "Unknown request"})
            mock_build_response.assert_called_once_with(
                400,
                self.account.err_msg_dic["malformed"],
                "Unknown request",
                account_name="test_account",
            )
            self.assertIn(
                "WARNING:test_a2c:Unknown request account=test_account",
                log_cm.output,
            )

    def test_121_new_calls_create_account(self):
        """test new() calls create_account and returns its result"""
        content = {"foo": "bar"}
        with patch.object(
            self.account, "create_account", return_value={"data": {"status": "valid"}}
        ) as mock_create:
            result = self.account.new(content)
            self.assertEqual(result, {"data": {"status": "valid"}})
            mock_create.assert_called_once_with(content)

    def test_122_parse_calls_parse_request(self):
        """test parse() calls parse_request and returns its result"""
        content = {"foo": "bar"}
        with patch.object(
            self.account, "parse_request", return_value={"data": {"status": "valid"}}
        ) as mock_parse_request:
            result = self.account.parse(content)
            self.assertEqual(result, {"data": {"status": "valid"}})
            mock_parse_request.assert_called_once_with(content)

    def test_123_outcome_from_response_code(self):
        """map ACME status codes onto acme.outcome"""
        self.assertEqual("success", self.account._outcome_from_response_code(200))
        self.assertEqual("success", self.account._outcome_from_response_code("201"))
        self.assertEqual("error", self.account._outcome_from_response_code(503))
        self.assertEqual("failure", self.account._outcome_from_response_code(400))
        self.assertEqual("failure", self.account._outcome_from_response_code("nope"))

    def test_124__validate_key_change_missing_old_key(self):
        """inner oldKey is required"""
        protected = {"url": "test", "kid": "kid"}
        inner_protected = {"jwk": {}, "url": "test"}
        inner_payload = {"account": "kid"}
        with patch.object(self.account, "_lookup_account_by_field", return_value=None):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                code, message, detail = self.account._validate_key_change(
                    "test_account", protected, inner_protected, inner_payload
                )
        self.assertEqual(code, 400)
        self.assertEqual(message, self.account.err_msg_dic["malformed"])
        self.assertEqual(detail, "old key is missing")
        self.assertIn(
            "WARNING:test_a2c:Key-change validation failed account=test_account detail=old key is missing",
            log_cm.output,
        )

    def test_125__validate_key_change_old_key_mismatch(self):
        """inner oldKey must match the stored account key"""
        protected = {"url": "test", "kid": "kid"}
        inner_protected = {"jwk": {}, "url": "test"}
        inner_payload = {
            "account": "kid",
            "oldkey": {"kty": "EC", "crv": "P-256", "x": "aa", "y": "bb"},
        }
        self.account.repository.lookup_account.return_value = {
            "jwk": json.dumps(
                {"kty": "EC", "crv": "P-256", "x": "cc", "y": "dd"}
            ),
            "alg": "ES256",
        }
        with patch.object(self.account, "_lookup_account_by_field", return_value=None):
            with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                code, message, detail = self.account._validate_key_change(
                    "test_account", protected, inner_protected, inner_payload
                )
        self.assertEqual(code, 401)
        self.assertEqual(message, self.account.err_msg_dic["unauthorized"])
        self.assertEqual(detail, "wrong public key")
        self.assertIn("detail=wrong public key", log_cm.output[0])

    def test_126__old_key_compare_copies_missing_alg(self):
        """an oldKey without alg matches the stored key"""
        stored = {"kty": "RSA", "n": "aa", "e": "AQAB"}
        stored_jwk = json.dumps(stored)
        self.account.repository.lookup_account.return_value = {
            "jwk": stored_jwk,
            "alg": "RS256",
        }
        code, message, detail, jwk_old = self.account._old_key_compare(
            "test_account", {"kty": "RSA", "n": "aa", "e": "AQAB"}
        )
        self.assertEqual(
            (200, None, None, stored_jwk), (code, message, detail, jwk_old)
        )

    def test_127__old_key_compare_accepts_ecdsa_alg(self):
        """ECDSA in oldKey matches a stored ES* alg"""
        stored_jwk = json.dumps(
            {"kty": "EC", "crv": "P-256", "x": "aa", "y": "bb"}
        )
        self.account.repository.lookup_account.return_value = {
            "jwk": stored_jwk,
            "alg": "ES256",
        }
        code, message, detail, jwk_old = self.account._old_key_compare(
            "test_account",
            {"kty": "EC", "crv": "P-256", "x": "aa", "y": "bb", "alg": "ECDSA"},
        )
        self.assertEqual(
            (200, None, None, stored_jwk), (code, message, detail, jwk_old)
        )

    def test_128__old_key_compare_database_error(self):
        """a database error while loading the current key fails closed"""
        self.account.repository.lookup_account.side_effect = Exception("db down")
        with self.assertLogs("test_a2c", level="CRITICAL") as log_cm:
            code, message, detail, jwk_old = self.account._old_key_compare(
                "test_account", {"kty": "EC"}
            )
        self.assertEqual(code, 500)
        self.assertEqual(message, self.account.err_msg_dic["serverinternal"])
        self.assertEqual(detail, "Database error")
        self.assertIsNone(jwk_old)
        self.assertIn("db down", log_cm.output[0])

    def test_129__rollover_account_key_persists_mldsa_alg(self):
        """keyChange to ML-DSA updates account.alg from the inner protected header"""
        self.account.repository.update_account_key.return_value = True
        inner_protected = {
            "alg": "ML-DSA-65",
            "jwk": {"kty": "AKP", "alg": "ML-DSA-65", "pub": "x"},
        }
        with (
            patch.object(
                self.account, "_validate_key_change", return_value=(200, None, None)
            ),
            patch.object(
                self.account,
                "_old_key_compare",
                return_value=(200, None, None, "old-jwk"),
            ),
        ):
            code, _message, _detail = self.account._rollover_account_key(
                "test_account", {}, inner_protected, {}
            )
        self.assertEqual(code, 200)
        self.account.repository.update_account_key.assert_called_once_with(
            "test_account",
            json.dumps(inner_protected["jwk"]),
            "old-jwk",
            "ML-DSA-65",
        )

    def test_130__rollover_account_key_alg_fallback_from_jwk(self):
        """when protected alg is missing, use jwk.alg (AKP)"""
        self.account.repository.update_account_key.return_value = True
        inner_protected = {
            "jwk": {"kty": "AKP", "alg": "ML-DSA-44", "pub": "x"},
        }
        with (
            patch.object(
                self.account, "_validate_key_change", return_value=(200, None, None)
            ),
            patch.object(
                self.account,
                "_old_key_compare",
                return_value=(200, None, None, "old-jwk"),
            ),
        ):
            code, _message, _detail = self.account._rollover_account_key(
                "test_account", {}, inner_protected, {}
            )
        self.assertEqual(code, 200)
        self.account.repository.update_account_key.assert_called_once_with(
            "test_account",
            json.dumps(inner_protected["jwk"]),
            "old-jwk",
            "ML-DSA-44",
        )

    def test_131__key_change_alg_prefers_protected_header(self):
        """protected-header alg wins over jwk.alg"""
        self.assertEqual(
            "ES256",
            self.account._key_change_alg(
                {"alg": "ES256", "jwk": {"kty": "EC", "alg": "ES384"}}
            ),
        )

    def test_132__key_change_alg_none_when_jwk_is_not_a_dict(self):
        """no algorithm when protected alg is absent and jwk is not an object"""
        self.assertIsNone(self.account._key_change_alg({"jwk": "not-a-jwk"}))
        self.assertIsNone(self.account._key_change_alg({}))

    def test_133_create_account_warns_on_p256(self):
        """newAccount with a P-256 key logs a warning and still succeeds."""
        content = {"protected": {}, "payload": {}}
        protected = {"jwk": {"kty": "EC", "crv": "P-256", "x": "aa", "y": "bb"}}
        with patch.object(self.account, "message") as mock_message:
            mock_message.check.return_value = (200, None, None, protected, {}, None)
            with patch.object(
                self.account,
                "_create_account",
                return_value=(201, "test_account", None),
            ):
                with patch.object(
                    self.account, "_build_response", return_value="build_response"
                ):
                    with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                        self.assertEqual(
                            self.account.create_account(content), "build_response"
                        )
        self.assertIn(
            "WARNING:test_a2c:P-256 account key signed request account=test_account crv=P-256",
            log_cm.output,
        )

    def test_134_create_account_silent_on_p384(self):
        """newAccount with a P-384 key does not log the P-256 warning."""
        content = {"protected": {}, "payload": {}}
        protected = {"jwk": {"kty": "EC", "crv": "P-384", "x": "aa", "y": "bb"}}
        with patch.object(self.account, "message") as mock_message:
            mock_message.check.return_value = (200, None, None, protected, {}, None)
            with patch.object(
                self.account,
                "_create_account",
                return_value=(201, "test_account", None),
            ):
                with patch.object(
                    self.account, "_build_response", return_value="build_response"
                ):
                    with patch.object(self.account.logger, "warning") as mock_warning:
                        self.assertEqual(
                            self.account.create_account(content), "build_response"
                        )
        mock_warning.assert_not_called()

    def test_135_create_account_silent_when_signature_fails(self):
        """a failed newAccount signature check does not log the P-256 warning."""
        content = {"protected": {}, "payload": {}}
        protected = {"jwk": {"kty": "EC", "crv": "P-256", "x": "aa", "y": "bb"}}
        with patch.object(self.account, "message") as mock_message:
            mock_message.check.return_value = (
                400,
                "error",
                "detail",
                protected,
                {},
                None,
            )
            with patch.object(
                self.account, "_build_response", return_value="build_response"
            ):
                with patch.object(self.account.logger, "warning") as mock_warning:
                    self.assertEqual(
                        self.account.create_account(content), "build_response"
                    )
        mock_warning.assert_not_called()

    def test_136_create_account_warns_when_later_check_rejects(self):
        """a P-256 key still warns when contact, ToS, or EAB rejects the create."""
        content = {"protected": {}, "payload": {}}
        protected = {"jwk": {"kty": "EC", "crv": "P-256", "x": "aa", "y": "bb"}}
        with patch.object(self.account, "message") as mock_message:
            mock_message.check.return_value = (200, None, None, protected, {}, None)
            with patch.object(
                self.account,
                "_create_account",
                return_value=(400, "urn:ietf:params:acme:error:malformed", "detail"),
            ):
                with patch.object(
                    self.account, "_build_response", return_value="build_response"
                ):
                    with self.assertLogs("test_a2c", level="WARNING") as log_cm:
                        self.assertEqual(
                            self.account.create_account(content), "build_response"
                        )
        self.assertIn(
            "WARNING:test_a2c:P-256 account key signed request account= crv=P-256",
            log_cm.output,
        )

    def _p256_jwk(self) -> dict:
        return {"kty": "EC", "crv": "P-256", "x": "aa", "y": "bb"}

    def _prepare_create(self) -> None:
        self.account.config.tos_url = None
        self.account.config.eab_check = False
        self.account.config.contact_check_disable = True

    def test_137_create_account_denies_new_p256(self):
        """p256_account_key_deny rejects a P-256 key that is not already stored."""
        self._prepare_create()
        self.account.config.p256_account_key_deny = True
        protected = {"alg": "ES256", "jwk": self._p256_jwk()}
        with (
            patch.object(self.account, "_lookup_account_by_field", return_value=None),
            patch.object(self.account, "_add_account_to_db") as mock_add,
            self.assertLogs("test_a2c", level="WARNING") as log_cm,
        ):
            code, message, detail = self.account._create_account({}, protected)
        self.assertEqual(400, code)
        self.assertEqual(self.account.err_msg_dic["badpubkey"], message)
        self.assertEqual("P-256 account keys are not accepted", detail)
        mock_add.assert_not_called()
        self.assertIn(
            "WARNING:test_a2c:Account create rejected: P-256 account key",
            log_cm.output,
        )

    def test_138_create_account_allows_existing_p256_when_denied(self):
        """an account that already has this P-256 key still gets newAccount."""
        self._prepare_create()
        self.account.config.p256_account_key_deny = True
        protected = {"alg": "ES256", "jwk": self._p256_jwk()}
        with (
            patch.object(
                self.account,
                "_lookup_account_by_field",
                return_value={"name": "existing"},
            ),
            patch.object(
                self.account,
                "_add_account_to_db",
                return_value=(200, "existing", None),
            ) as mock_add,
        ):
            code, message, detail = self.account._create_account({}, protected)
        self.assertEqual((200, "existing", None), (code, message, detail))
        mock_add.assert_called_once()

    def test_139_create_account_allows_p256_when_flag_off(self):
        """with the flag off, a new P-256 account is stored."""
        self._prepare_create()
        self.account.config.p256_account_key_deny = False
        protected = {"alg": "ES256", "jwk": self._p256_jwk()}
        with (
            patch.object(self.account, "_lookup_account_by_field") as mock_lookup,
            patch.object(
                self.account,
                "_add_account_to_db",
                return_value=(201, "test_account", None),
            ) as mock_add,
        ):
            code, message, _detail = self.account._create_account({}, protected)
        self.assertEqual((201, "test_account"), (code, message))
        mock_add.assert_called_once()
        mock_lookup.assert_not_called()

    def test_140_create_account_allows_p384_when_denied(self):
        """the deny flag does not apply to P-384."""
        self._prepare_create()
        self.account.config.p256_account_key_deny = True
        protected = {
            "alg": "ES384",
            "jwk": {"kty": "EC", "crv": "P-384", "x": "aa", "y": "bb"},
        }
        with patch.object(
            self.account,
            "_add_account_to_db",
            return_value=(201, "test_account", None),
        ) as mock_add:
            code, message, _detail = self.account._create_account({}, protected)
        self.assertEqual((201, "test_account"), (code, message))
        mock_add.assert_called_once()

    def test_141_key_change_denies_p256(self):
        """a rollover onto P-256 is rejected when the flag is on."""
        self.account.config.p256_account_key_deny = True
        protected = {"url": "test", "kid": "kid"}
        inner_protected = {"jwk": self._p256_jwk(), "url": "test"}
        inner_payload = {"account": "kid", "oldkey": {"kty": "RSA"}}
        with (
            patch.object(self.account, "_lookup_account_by_field", return_value=None),
            self.assertLogs("test_a2c", level="WARNING") as log_cm,
        ):
            code, message, detail = self.account._validate_key_change(
                "test_account", protected, inner_protected, inner_payload
            )
        self.assertEqual(400, code)
        self.assertEqual(self.account.err_msg_dic["badpubkey"], message)
        self.assertEqual("P-256 account keys are not accepted", detail)
        self.assertIn(
            "WARNING:test_a2c:Key-change validation failed account=test_account detail=P-256 account keys are not accepted",
            log_cm.output,
        )

    def test_142_key_change_allows_p256_when_flag_off(self):
        """with the flag off, a P-256 rollover is not rejected for the curve."""
        self.account.config.p256_account_key_deny = False
        protected = {"url": "test", "kid": "kid"}
        inner_protected = {"jwk": self._p256_jwk(), "url": "test"}
        inner_payload = {"account": "kid"}
        with (
            patch.object(self.account, "_lookup_account_by_field", return_value=None),
            self.assertLogs("test_a2c", level="WARNING") as log_cm,
        ):
            code, message, detail = self.account._validate_key_change(
                "test_account", protected, inner_protected, inner_payload
            )
        self.assertEqual(400, code)
        self.assertEqual(self.account.err_msg_dic["malformed"], message)
        self.assertEqual("old key is missing", detail)
        self.assertIn("old key is missing", log_cm.output[0])

    def test_143_key_change_allows_leaving_p256(self):
        """rolling from P-256 onto P-384 is not rejected by the deny flag."""
        self.account.config.p256_account_key_deny = True
        protected = {"url": "test", "kid": "kid"}
        inner_protected = {
            "jwk": {"kty": "EC", "crv": "P-384", "x": "aa", "y": "bb"},
            "url": "test",
        }
        inner_payload = {"account": "kid"}
        with (
            patch.object(self.account, "_lookup_account_by_field", return_value=None),
            self.assertLogs("test_a2c", level="WARNING") as log_cm,
        ):
            code, _message, detail = self.account._validate_key_change(
                "test_account", protected, inner_protected, inner_payload
            )
        self.assertEqual(400, code)
        self.assertEqual("old key is missing", detail)
        self.assertIn("old key is missing", log_cm.output[0])

    def _rsa_jwk(self) -> dict:
        return {"kty": "RSA", "n": "aa", "e": "AQAB"}

    def test_144_create_account_denies_rsa_when_ecc_only(self):
        """ecc_only rejects a new RSA account key."""
        self._prepare_create()
        self.account.config.ecc_only = True
        protected = {"alg": "RS256", "jwk": self._rsa_jwk()}
        with (
            patch.object(self.account, "_lookup_account_by_field", return_value=None),
            patch.object(self.account, "_add_account_to_db") as mock_add,
            self.assertLogs("test_a2c", level="WARNING") as log_cm,
        ):
            code, message, detail = self.account._create_account({}, protected)
        self.assertEqual(400, code)
        self.assertEqual(self.account.err_msg_dic["badpubkey"], message)
        self.assertEqual("Only ECC account keys are accepted", detail)
        mock_add.assert_not_called()
        self.assertIn(
            "WARNING:test_a2c:Account create rejected: non-ECC account key",
            log_cm.output,
        )

    def test_145_create_account_allows_existing_rsa_when_ecc_only(self):
        """an account that already has this RSA key still gets newAccount."""
        self._prepare_create()
        self.account.config.ecc_only = True
        protected = {"alg": "RS256", "jwk": self._rsa_jwk()}
        with (
            patch.object(
                self.account,
                "_lookup_account_by_field",
                return_value={"name": "existing"},
            ),
            patch.object(
                self.account,
                "_add_account_to_db",
                return_value=(200, "existing", None),
            ) as mock_add,
        ):
            code, message, detail = self.account._create_account({}, protected)
        self.assertEqual((200, "existing", None), (code, message, detail))
        mock_add.assert_called_once()

    def test_146_create_account_allows_ec_when_ecc_only(self):
        """ecc_only accepts a new EC account key."""
        self._prepare_create()
        self.account.config.ecc_only = True
        protected = {
            "alg": "ES384",
            "jwk": {"kty": "EC", "crv": "P-384", "x": "aa", "y": "bb"},
        }
        with patch.object(
            self.account,
            "_add_account_to_db",
            return_value=(201, "test_account", None),
        ) as mock_add:
            code, message, _detail = self.account._create_account({}, protected)
        self.assertEqual((201, "test_account"), (code, message))
        mock_add.assert_called_once()

    def test_147_create_account_allows_rsa_when_ecc_only_off(self):
        """with ecc_only off, a new RSA account is stored."""
        self._prepare_create()
        self.account.config.ecc_only = False
        protected = {"alg": "RS256", "jwk": self._rsa_jwk()}
        with (
            patch.object(self.account, "_lookup_account_by_field") as mock_lookup,
            patch.object(
                self.account,
                "_add_account_to_db",
                return_value=(201, "test_account", None),
            ) as mock_add,
        ):
            code, message, _detail = self.account._create_account({}, protected)
        self.assertEqual((201, "test_account"), (code, message))
        mock_add.assert_called_once()
        mock_lookup.assert_not_called()

    def test_148_key_change_denies_rsa_when_ecc_only(self):
        """a rollover onto RSA is rejected when ecc_only is on."""
        self.account.config.ecc_only = True
        protected = {"url": "test", "kid": "kid"}
        inner_protected = {"jwk": self._rsa_jwk(), "url": "test"}
        inner_payload = {"account": "kid", "oldkey": {"kty": "EC", "crv": "P-384"}}
        with (
            patch.object(self.account, "_lookup_account_by_field", return_value=None),
            self.assertLogs("test_a2c", level="WARNING") as log_cm,
        ):
            code, message, detail = self.account._validate_key_change(
                "test_account", protected, inner_protected, inner_payload
            )
        self.assertEqual(400, code)
        self.assertEqual(self.account.err_msg_dic["badpubkey"], message)
        self.assertEqual("Only ECC account keys are accepted", detail)
        self.assertIn(
            "WARNING:test_a2c:Key-change validation failed account=test_account detail=Only ECC account keys are accepted",
            log_cm.output,
        )

    def test_149_key_change_allows_ec_when_ecc_only(self):
        """rolling onto EC is not rejected by ecc_only."""
        self.account.config.ecc_only = True
        protected = {"url": "test", "kid": "kid"}
        inner_protected = {
            "jwk": {"kty": "EC", "crv": "P-384", "x": "aa", "y": "bb"},
            "url": "test",
        }
        inner_payload = {"account": "kid"}
        with (
            patch.object(self.account, "_lookup_account_by_field", return_value=None),
            self.assertLogs("test_a2c", level="WARNING") as log_cm,
        ):
            code, _message, detail = self.account._validate_key_change(
                "test_account", protected, inner_protected, inner_payload
            )
        self.assertEqual(400, code)
        self.assertEqual("old key is missing", detail)
        self.assertIn("old key is missing", log_cm.output[0])

    def test_150__deactivate_account_jwk_marker(self):
        """jwk is a unique column - each account needs a marker of its own"""
        with patch.object(
            self.account.repository, "update_account", return_value=True
        ) as mock_update:
            with patch(
                "acme2certifier.acme_srv.account.uts_now", return_value=1543640400
            ):
                self.account._deactivate_account("account1")
                self.account._deactivate_account("account2")
        jwk_list = [call.args[0]["jwk"] for call in mock_update.call_args_list]
        self.assertEqual(
            [
                "DEACTIVATED account1 2018-12-01T05:00:00Z",
                "DEACTIVATED account2 2018-12-01T05:00:00Z",
            ],
            jwk_list,
        )

    def test_151__old_key_compare_missing_account(self):
        """a missing stored key fails closed"""
        self.account.repository.lookup_account.return_value = {}
        code, message, detail, jwk_old = self.account._old_key_compare(
            "test_account", {"kty": "EC"}
        )
        self.assertEqual(401, code)
        self.assertEqual(self.account.err_msg_dic["unauthorized"], message)
        self.assertEqual("wrong public key", detail)
        self.assertIsNone(jwk_old)

    def test_152__rollover_account_key_stale_old_key_after_validate(self):
        """a key replaced after validation is rejected before the write"""
        with (
            patch.object(
                self.account, "_validate_key_change", return_value=(200, None, None)
            ),
            patch.object(
                self.account,
                "_old_key_compare",
                return_value=(
                    401,
                    self.account.err_msg_dic["unauthorized"],
                    "wrong public key",
                    None,
                ),
            ),
        ):
            code, message, detail = self.account._rollover_account_key(
                "test_account", {}, {"jwk": {"foo": "bar"}}, {}
            )
        self.assertEqual(401, code)
        self.assertEqual(self.account.err_msg_dic["unauthorized"], message)
        self.assertEqual("wrong public key", detail)
        self.account.repository.update_account_key.assert_not_called()

    def test_153__rollover_account_key_overlapping_cas(self):
        """only the writer that still holds oldKey stores a new key"""
        stored = {"jwk": json.dumps({"kty": "EC", "x": "aa"}), "alg": "ES256"}

        def _lookup(_field, _value):
            return dict(stored)

        def _cas(_name, new_jwk, jwk_old, alg):
            if stored["jwk"] != jwk_old:
                return False
            stored["jwk"] = new_jwk
            stored["alg"] = alg
            return True

        self.account.repository.lookup_account.side_effect = _lookup
        self.account.repository.update_account_key.side_effect = _cas
        old_key = {"kty": "EC", "x": "aa"}
        protected = {"url": "test", "kid": "kid"}
        with patch.object(self.account, "_lookup_account_by_field", return_value=None):
            cmp_a = self.account._old_key_compare("test_account", dict(old_key))
            cmp_b = self.account._old_key_compare("test_account", dict(old_key))
            self.assertEqual(200, cmp_a[0])
            self.assertEqual(200, cmp_b[0])
            first = self.account._rollover_account_key(
                "test_account",
                protected,
                {"alg": "ES256", "jwk": {"kty": "EC", "x": "bb"}, "url": "test"},
                {"account": "kid", "oldkey": dict(old_key)},
            )
            second = self.account._rollover_account_key(
                "test_account",
                protected,
                {"alg": "ES256", "jwk": {"kty": "EC", "x": "cc"}, "url": "test"},
                {"account": "kid", "oldkey": dict(old_key)},
            )
        self.assertEqual((200, None, None), first)
        self.assertEqual(
            (401, self.account.err_msg_dic["unauthorized"], "wrong public key"),
            second,
        )
        self.assertEqual("bb", json.loads(stored["jwk"])["x"])


if __name__ == "__main__":
    unittest.main()
