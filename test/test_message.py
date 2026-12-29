# -*- coding: utf-8 -*-
"""unittests for message.py"""

# pylint: disable=C0302, C0415, R0904, R0913, R0914, R0915, W0212
import unittest
import sys
import importlib
import configparser
from unittest.mock import patch, MagicMock

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class FakeDBStore(object):
    """face DBStore class needed for mocking"""

    # pylint: disable=W0107, R0903
    pass


class TestACMEHandler(unittest.TestCase):
    """test class for ACMEHandler"""

    acme = None

    @patch.dict("os.environ", {"ACME_SRV_CONFIGFILE": "ACME_SRV_CONFIGFILE"})
    def setUp(self):
        """setup unittest"""
        models_mock = MagicMock()
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        import logging

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        from acme2certifier.acme_srv.message import Message

        self.message = Message(False, "http://tester.local", self.logger)

    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_001_message_check_decoding_error(self, mock_decode):
        """message_check failed bcs of decoding error"""
        message = '{"foo" : "bar"}'
        mock_decode.return_value = (False, "detail", None, None, None)
        self.assertEqual(
            (400, "urn:ietf:params:acme:error:malformed", "detail", None, None, None),
            self.message.check(message),
        )

    @patch("acme2certifier.acme_srv.nonce.Nonce.check")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_002_message_check_nonce_failed(self, mock_decode, mock_nonce_check):
        """message_check nonce check failed"""
        message = '{"foo" : "bar"}'
        mock_decode.return_value = (True, None, "protected", "payload", "signature")
        mock_nonce_check.return_value = (400, "badnonce", None)
        self.assertEqual(
            (400, "badnonce", None, "protected", "payload", None),
            self.message.check(message),
        )

    @patch("acme2certifier.acme_srv.nonce.Nonce.check")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_003_message_check_account_lookup_failed(
        self, mock_decode, mock_nonce_check
    ):
        """message check failed bcs account id lookup failed"""
        mock_decode.return_value = (True, None, "protected", "payload", "signature")
        mock_nonce_check.return_value = (200, None, None)
        self.message.eabkid_check_disable = True
        message = '{"foo" : "bar"}'
        self.assertEqual(
            (
                403,
                "urn:ietf:params:acme:error:accountDoesNotExist",
                None,
                "protected",
                "payload",
                None,
            ),
            self.message.check(message),
        )

    @patch(
        "acme2certifier.acme_srv.message.Message._check_and_handle_invalid_eab_credentials"
    )
    @patch("acme2certifier.acme_srv.signature.Signature.check")
    @patch("acme2certifier.acme_srv.message.Message._extract_account_name_from_content")
    @patch("acme2certifier.acme_srv.nonce.Nonce.check")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_004_message_check_signature_failed(
        self, mock_decode, mock_nonce_check, mock_aname, mock_sig, mock_eabchk
    ):
        """message check failed bcs signature_check_failed"""
        mock_decode.return_value = (True, None, "protected", "payload", "signature")
        mock_nonce_check.return_value = (200, None, None)
        mock_aname.return_value = "account_name"
        mock_eabchk.return_value = "account_name"
        mock_sig.return_value = (False, "error", "detail")
        message = '{"foo" : "bar"}'
        self.assertEqual(
            (403, "error", "detail", "protected", "payload", "account_name"),
            self.message.check(message),
        )

    @patch(
        "acme2certifier.acme_srv.message.Message._check_and_handle_invalid_eab_credentials"
    )
    @patch("acme2certifier.acme_srv.signature.Signature.check")
    @patch("acme2certifier.acme_srv.message.Message._extract_account_name_from_content")
    @patch("acme2certifier.acme_srv.nonce.Nonce.check")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_005_message_check_invalid_eab_credentials(
        self, mock_decode, mock_nonce_check, mock_aname, mock_sig, mock_eabchk
    ):
        """message check failed bcs eab credentials are invalid"""
        mock_decode.return_value = (True, None, "protected", "payload", "signature")
        mock_nonce_check.return_value = (200, None, None)
        mock_aname.return_value = "account_name"
        mock_eabchk.return_value = None
        mock_sig.return_value = (True, None, None)
        message = '{"foo" : "bar"}'
        self.message.config.eabkid_check_disable = False
        self.assertEqual(
            (
                403,
                "urn:ietf:params:acme:error:unauthorized",
                "invalid eab credentials",
                "protected",
                "payload",
                None,
            ),
            self.message.check(message),
        )

    @patch(
        "acme2certifier.acme_srv.message.Message._check_and_handle_invalid_eab_credentials"
    )
    @patch("acme2certifier.acme_srv.signature.Signature.check")
    @patch("acme2certifier.acme_srv.message.Message._extract_account_name_from_content")
    @patch("acme2certifier.acme_srv.nonce.Nonce.check")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_006_message_check_successful(
        self, mock_decode, mock_nonce_check, mock_aname, mock_sig, mock_eabchk
    ):
        """message check successful"""
        mock_decode.return_value = (True, None, "protected", "payload", "signature")
        mock_nonce_check.return_value = (200, None, None)
        mock_aname.return_value = "account_name"
        mock_eabchk.return_value = "account_name"
        mock_sig.return_value = (True, None, None)
        message = '{"foo" : "bar"}'
        self.assertEqual(
            (200, None, None, "protected", "payload", "account_name"),
            self.message.check(message),
        )

    @patch(
        "acme2certifier.acme_srv.message.Message._check_and_handle_invalid_eab_credentials"
    )
    @patch("acme2certifier.acme_srv.signature.Signature.check")
    @patch("acme2certifier.acme_srv.message.Message._extract_account_name_from_content")
    @patch("acme2certifier.acme_srv.nonce.Nonce.check")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_007_message_check_nonce_disabled(
        self, mock_decode, mock_nonce_check, mock_aname, mock_sig, mock_eabchk
    ):
        """message check successful as nonce check is disabled"""
        mock_decode.return_value = (True, None, "protected", "payload", "signature")
        mock_nonce_check.return_value = (400, "badnonce", None)
        mock_aname.return_value = "account_name"
        mock_sig.return_value = (True, None, None)
        mock_eabchk.return_value = "account_name"
        message = '{"foo" : "bar"}'
        self.message.config.nonce_check_disable = True
        self.message.config.signature_check_disable = True
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (200, None, None, "protected", "payload", "account_name"),
                self.message.check(message, skip_nonce_check=True),
            )
        self.assertIn(
            "ERROR:test_a2c:**** NONCE CHECK DISABLED!!! Severe security issue ****",
            lcm.output,
        )

    @patch(
        "acme2certifier.acme_srv.message.Message._check_and_handle_invalid_eab_credentials"
    )
    @patch("acme2certifier.acme_srv.signature.Signature.check")
    @patch("acme2certifier.acme_srv.message.Message._extract_account_name_from_content")
    @patch("acme2certifier.acme_srv.nonce.Nonce.check")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_008_message_check_signature_nonce_disabled(
        self, mock_decode, mock_nonce_check, mock_aname, mock_sig, mock_eabchk
    ):
        """message check successful as nonce check is disabled"""
        mock_decode.return_value = (True, None, "protected", "payload", "signature")
        mock_nonce_check.return_value = (400, "badnonce", None)
        mock_aname.return_value = "account_name"
        mock_sig.return_value = (True, None, None)
        self.message.config.eabkid_check_disable = True
        self.message.config.nonce_check_disable = True
        self.message.config.signature_check_disable = True
        message = '{"foo" : "bar"}'

        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (200, None, None, "protected", "payload", "account_name"),
                self.message.check(message, skip_nonce_check=True),
            )
        self.assertIn(
            "ERROR:test_a2c:**** SIGNATURE_CHECK_DISABLE!!! Severe security issue ****",
            lcm.output,
        )
        self.assertIn(
            "ERROR:test_a2c:**** NONCE CHECK DISABLED!!! Severe security issue ****",
            lcm.output,
        )
        self.assertFalse(mock_eabchk.called)

    @patch(
        "acme2certifier.acme_srv.message.Message._check_and_handle_invalid_eab_credentials"
    )
    @patch("acme2certifier.acme_srv.signature.Signature.check")
    @patch("acme2certifier.acme_srv.message.Message._extract_account_name_from_content")
    @patch("acme2certifier.acme_srv.nonce.Nonce.check")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_009_message_check_nonce_disabled_keyrollover(
        self, mock_decode, mock_nonce_check, mock_aname, mock_sig, mock_eab_chk
    ):
        """message check successful as nonce check is disabled"""
        mock_decode.return_value = (True, None, "protected", "payload", "signature")
        mock_nonce_check.return_value = (400, "badnonce", None)
        mock_aname.return_value = "account_name"
        mock_sig.return_value = (True, None, None)
        mock_eab_chk.return_value = "account_name"
        message = '{"foo" : "bar"}'
        self.message.config.nonce_check_disable = False
        self.message.config.signature_check_disable = True
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (200, None, None, "protected", "payload", "account_name"),
                self.message.check(message, skip_nonce_check=True),
            )
        self.assertIn(
            "INFO:test_a2c:Skip nonce check of inner payload during keyrollover",
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.nonce.Nonce.generate_and_add")
    def test_010_message_prepare_response_complete_data(self, mock_nnonce):
        """Message.prepare_respons for code 200 and complete data"""
        data_dic = {
            "data": {"foo_data": "bar_bar"},
            "header": {"foo_header": "bar_header"},
        }
        mock_nnonce.return_value = "new_nonce"
        config_dic = {"code": 200, "message": "message", "detail": "detail"}
        self.assertEqual(
            {
                "header": {"foo_header": "bar_header", "Replay-Nonce": "new_nonce"},
                "code": 200,
                "data": {"foo_data": "bar_bar"},
            },
            self.message.prepare_response(data_dic, config_dic),
        )

    @patch("acme2certifier.acme_srv.error.Error.enrich_error")
    @patch("acme2certifier.acme_srv.nonce.Nonce.generate_and_add")
    def test_011_message_prepare_response_no_header(self, mock_nnonce, mock_error):
        """Message.prepare_respons for code 200 without header tag in response_dic"""
        data_dic = {
            "data": {"foo_data": "bar_bar"},
        }
        mock_nnonce.return_value = "new_nonce"
        mock_error.return_value = "mock_error"
        config_dic = {"code": 200, "message": "message", "detail": "detail"}
        self.assertEqual(
            {
                "header": {"Replay-Nonce": "new_nonce"},
                "code": 200,
                "data": {"foo_data": "bar_bar"},
            },
            self.message.prepare_response(data_dic, config_dic),
        )

    @patch("acme2certifier.acme_srv.nonce.Nonce.generate_and_add")
    def test_012_message_prepare_response_no_code(self, mock_nnonce):
        """Message.prepare_response for config_dic without code key"""
        data_dic = {
            "data": {"foo_data": "bar_bar"},
            "header": {"foo_header": "bar_header"},
        }
        mock_nnonce.return_value = "new_nonce"
        # mock_error.return_value = 'mock_error'
        config_dic = {"message": "type", "detail": "detail"}
        self.assertEqual(
            {
                "header": {"Replay-Nonce": "new_nonce", "foo_header": "bar_header"},
                "code": 500,
                "data": {
                    "detail": "http status code missing",
                    "type": "urn:ietf:params:acme:error:serverInternal",
                    "status": 500,
                },
            },
            self.message.prepare_response(data_dic, config_dic),
        )

    @patch("acme2certifier.acme_srv.nonce.Nonce.generate_and_add")
    def test_013_message_prepare_response_no_message(self, mock_nnonce):
        """Message.prepare_response for config_dic without message key"""
        data_dic = {
            "data": {"foo_data": "bar_bar"},
            "header": {"foo_header": "bar_header"},
        }
        mock_nnonce.return_value = "new_nonce"
        # mock_error.return_value = 'mock_error'
        config_dic = {"code": 400, "detail": "detail"}
        self.assertEqual(
            {
                "header": {"Replay-Nonce": "new_nonce", "foo_header": "bar_header"},
                "code": 400,
                "data": {
                    "detail": "detail",
                    "type": "urn:ietf:params:acme:error:serverInternal",
                    "status": 400,
                },
            },
            self.message.prepare_response(data_dic, config_dic),
        )

    @patch("acme2certifier.acme_srv.nonce.Nonce.generate_and_add")
    def test_014_message_prepare_response_no_detail(self, mock_nnonce):
        """Message.repare_response for config_dic without detail key"""
        data_dic = {
            "data": {"foo_data": "bar_bar"},
            "header": {"foo_header": "bar_header"},
        }
        mock_nnonce.return_value = "new_nonce"
        config_dic = {"code": 400, "type": "message"}
        self.assertEqual(
            {
                "header": {"Replay-Nonce": "new_nonce", "foo_header": "bar_header"},
                "code": 400,
                "data": {"type": "message", "status": 400},
            },
            self.message.prepare_response(data_dic, config_dic),
        )

    @patch("acme2certifier.acme_srv.error.Error.enrich_error")
    @patch("acme2certifier.acme_srv.nonce.Nonce.generate_and_add")
    def test_015_message_prepare_response_no_data(self, mock_nnonce, mock_error):
        """Message.prepare_response for response_dic without data key"""
        data_dic = {"header": {"foo_header": "bar_header"}}
        mock_nnonce.return_value = "new_nonce"
        mock_error.return_value = "mock_error"
        config_dic = {"code": 400, "type": "message", "detail": "detail"}
        self.assertEqual(
            {
                "header": {"Replay-Nonce": "new_nonce", "foo_header": "bar_header"},
                "code": 400,
                "data": {"detail": "mock_error", "type": "message", "status": 400},
            },
            self.message.prepare_response(data_dic, config_dic),
        )

    @patch("acme2certifier.acme_srv.nonce.Nonce.generate_and_add")
    def test_016_message_prepare_response_logs_4xx_with_account(self, mock_nnonce):
        """prepare_response logs ACME 4xx problems at WARNING with account"""
        mock_nnonce.return_value = "new_nonce"
        data_dic = {"header": {}}
        config_dic = {
            "code": 403,
            "type": "urn:ietf:params:acme:error:unauthorized",
            "detail": "invalid eab credentials",
        }
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.message.prepare_response(data_dic, config_dic, account_name="acct-123")
        self.assertTrue(
            any(
                "ACME problem code=403" in line
                and "type=urn:ietf:params:acme:error:unauthorized" in line
                and "detail=invalid eab credentials" in line
                and "account=acct-123" in line
                for line in lcm.output
            )
        )

    @patch("acme2certifier.acme_srv.nonce.Nonce.generate_and_add")
    def test_017_message_prepare_response_logs_5xx(self, mock_nnonce):
        """prepare_response logs ACME 5xx problems at ERROR"""
        mock_nnonce.return_value = "new_nonce"
        data_dic = {"header": {}}
        config_dic = {
            "code": 500,
            "type": "urn:ietf:params:acme:error:serverInternal",
            "detail": "Database error",
        }
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.message.prepare_response(data_dic, config_dic)
        self.assertTrue(
            any(
                line.startswith("ERROR:test_a2c:ACME problem code=500")
                and "account=None" in line
                for line in lcm.output
            )
        )

    def test_018_message_name_get_empty_content(self):
        """test Message.name_get() with empty content"""
        protected = {}
        self.assertFalse(self.message._extract_account_name_from_content(protected))

    def test_019_message_name_get_kid_nonsense(self):
        """test Message.name_get() with kid with nonsens in content"""
        protected = {"kid": "foo"}
        self.assertEqual(
            "foo", self.message._extract_account_name_from_content(protected)
        )

    def test_020_message_name_get_wrong_kid(self):
        """test Message.name_get() with wrong kid in content"""
        protected = {"kid": "http://tester.local/acme/account/account_name"}
        self.assertEqual(
            None, self.message._extract_account_name_from_content(protected)
        )

    def test_021_message_name_get_correct_kid(self):
        """test Message.name_get() with correct kid in content"""
        protected = {"kid": "http://tester.local/acme/acct/account_name"}
        self.assertEqual(
            "account_name", self.message._extract_account_name_from_content(protected)
        )

    def test_022_message_name_get_jwk_no_url(self):
        """test Message.name_get() with 'jwk' in content but without URL"""
        protected = {"jwk": "jwk"}
        self.assertEqual(
            None, self.message._extract_account_name_from_content(protected)
        )

    def test_023_message_name_get_jwk_wrong_url(self):
        """test Message.name_get() with 'jwk' and 'url' in content but url is wrong"""
        protected = {"jwk": "jwk", "url": "url"}
        self.assertEqual(
            None, self.message._extract_account_name_from_content(protected)
        )

    def test_024_message__name_get(self):
        """test Message.name_get() with 'jwk' and correct 'url' in content but no 'n' in jwk"""
        protected = {"jwk": "jwk", "url": "http://tester.local/acme/revokecert"}
        self.assertEqual(
            None, self.message._extract_account_name_from_content(protected)
        )

    def test_025_message__name_get(self):
        """test Message.name_get() with 'jwk' and correct 'url' but account lookup failed"""
        protected = {"jwk": {"n": "n"}, "url": "http://tester.local/acme/revokecert"}
        self.message.repo = MagicMock()
        self.message.repo.account_lookup.return_value = {}
        self.assertEqual(
            None, self.message._extract_account_name_from_content(protected)
        )

    def test_026_message__name_get(self):
        """test Message.name_get() with 'jwk' and correct 'url' and wrong account lookup data"""
        protected = {"jwk": {"n": "n"}, "url": "http://tester.local/acme/revokecert"}
        self.message.repo = MagicMock()
        self.message.repo.account_lookup.return_value = {"bar": "foo"}
        self.assertEqual(
            None, self.message._extract_account_name_from_content(protected)
        )

    def test_027_message__name_get(self):
        """test Message.name_get() with 'jwk' and correct 'url' and wrong account lookup data"""
        protected = {"jwk": {"n": "n"}, "url": "http://tester.local/acme/revokecert"}
        self.message.repo = MagicMock()
        self.message.repo.account_lookup.return_value = {"name": "foo"}
        self.assertEqual(
            "foo", self.message._extract_account_name_from_content(protected)
        )

    def test_028_message__name_get(self):
        """test Message.name_get() - dbstore.account_lookup raises an exception"""
        protected = {"jwk": {"n": "n"}, "url": "http://tester.local/acme/revokecert"}
        self.message.repo = MagicMock()
        self.message.repo.account_lookup.side_effect = Exception("exc_mess__name_get")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.message._extract_account_name_from_content(protected)
        self.assertIn(
            "CRITICAL:test_a2c:Database error: failed to look up account name for revocation: exc_mess__name_get",
            lcm.output,
        )

    def test_029__enter__(self):
        """test enter"""
        self.message.__enter__()

    @patch("acme2certifier.acme_srv.message.load_config")
    def test_030_config_load(self, mock_load_cfg):
        """test _config_load empty config"""
        parser = configparser.ConfigParser()
        # parser['Account'] = {'foo': 'bar'}
        mock_load_cfg.return_value = parser
        from acme2certifier.acme_srv.message import Message

        self.message = Message(False, "http://tester.local", self.logger)
        self.assertFalse(self.message.config.nonce_check_disable)
        self.assertFalse(self.message.config.signature_check_disable)
        self.assertTrue(self.message.config.eabkid_check_disable)
        self.assertFalse(self.message.config.invalid_eabkid_deactivate)

    @patch("acme2certifier.acme_srv.message.load_config")
    def test_031_config_load(self, mock_load_cfg):
        """test _config_load"""
        parser = configparser.ConfigParser()
        parser["Nonce"] = {
            "nonce_check_disable": False,
            "signature_check_disable": False,
        }
        mock_load_cfg.return_value = parser
        from acme2certifier.acme_srv.message import Message

        self.message = Message(False, "http://tester.local", self.logger)
        self.assertFalse(self.message.config.nonce_check_disable)
        self.assertFalse(self.message.config.signature_check_disable)
        self.assertTrue(self.message.config.eabkid_check_disable)
        self.assertFalse(self.message.config.invalid_eabkid_deactivate)

    @patch("acme2certifier.acme_srv.message.load_config")
    def test_032_config_load(self, mock_load_cfg):
        """test _config_load ignores nonce_check_disable without break-glass env"""
        parser = configparser.ConfigParser()
        parser["Nonce"] = {
            "nonce_check_disable": True,
            "signature_check_disable": False,
        }
        mock_load_cfg.return_value = parser
        from acme2certifier.acme_srv.message import Message, SECURITY_DISABLE_ACK_ENV

        with patch.dict("os.environ", {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                message = Message(False, "http://tester.local", self.logger)
        self.assertFalse(message.config.nonce_check_disable)
        self.assertFalse(message.config.signature_check_disable)
        self.assertTrue(
            any(
                "Ignoring nonce_check_disable" in line
                and SECURITY_DISABLE_ACK_ENV in line
                for line in lcm.output
            )
        )

    @patch("acme2certifier.acme_srv.message.load_config")
    def test_033_config_load(self, mock_load_cfg):
        """test _config_load ignores signature_check_disable without break-glass env"""
        parser = configparser.ConfigParser()
        parser["Nonce"] = {
            "nonce_check_disable": False,
            "signature_check_disable": True,
        }
        mock_load_cfg.return_value = parser
        from acme2certifier.acme_srv.message import Message, SECURITY_DISABLE_ACK_ENV

        with patch.dict("os.environ", {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                message = Message(False, "http://tester.local", self.logger)
        self.assertFalse(message.config.nonce_check_disable)
        self.assertFalse(message.config.signature_check_disable)
        self.assertTrue(
            any(
                "Ignoring signature_check_disable" in line
                and SECURITY_DISABLE_ACK_ENV in line
                for line in lcm.output
            )
        )

    @patch("acme2certifier.acme_srv.message.load_config")
    def test_034_config_load_security_disable_with_ack(self, mock_load_cfg):
        """test _config_load allows disable flags when break-glass env is set"""
        parser = configparser.ConfigParser()
        parser["Nonce"] = {
            "nonce_check_disable": True,
            "signature_check_disable": True,
        }
        mock_load_cfg.return_value = parser
        from acme2certifier.acme_srv.message import Message, SECURITY_DISABLE_ACK_ENV

        with patch.dict("os.environ", {SECURITY_DISABLE_ACK_ENV: "1"}, clear=False):
            with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
                message = Message(False, "http://tester.local", self.logger)
        self.assertTrue(message.config.nonce_check_disable)
        self.assertTrue(message.config.signature_check_disable)
        self.assertTrue(
            any(
                "SECURITY DISABLE ACKNOWLEDGED" in line
                and SECURITY_DISABLE_ACK_ENV in line
                for line in lcm.output
            )
        )

    @patch("acme2certifier.acme_srv.message.load_config")
    def test_035_config_load(self, mock_load_cfg):
        """test _config_load"""
        parser = configparser.ConfigParser()
        parser["Directory"] = {"url_prefix": "url_prefix", "foo": "bar"}
        mock_load_cfg.return_value = parser
        from acme2certifier.acme_srv.message import Message

        self.message = Message(False, "http://tester.local", self.logger)
        self.assertFalse(self.message.config.nonce_check_disable)
        self.assertFalse(self.message.config.signature_check_disable)
        self.assertEqual("url_prefix/acme/acct/", self.message.config.acct_path)
        self.assertEqual(
            "url_prefix/acme/revokecert", self.message.config.revocation_path
        )
        self.assertTrue(self.message.config.eabkid_check_disable)
        self.assertFalse(self.message.config.invalid_eabkid_deactivate)

    @patch("acme2certifier.acme_srv.message.eab_handler_load")
    @patch("acme2certifier.acme_srv.message.load_config")
    def test_036_config_load(self, mock_load_cfg, mock_eab):
        """test _config_load explicit false in cfg"""
        parser = configparser.ConfigParser()
        parser["EABhandler"] = {
            "eab_handler_file": "eab_handler_file",
            "eabkid_check_disable": False,
        }
        mock_load_cfg.return_value = parser
        mock_eab.return_value = MagicMock()
        from acme2certifier.acme_srv.message import Message

        self.message = Message(False, "http://tester.local", self.logger)
        # self.message._config_load()
        self.assertFalse(self.message.config.nonce_check_disable)
        self.assertFalse(self.message.config.signature_check_disable)
        self.assertFalse(self.message.config.eabkid_check_disable)
        self.assertTrue(mock_eab.called)
        self.assertFalse(self.message.config.invalid_eabkid_deactivate)

    @patch("acme2certifier.acme_srv.message.eab_handler_load")
    @patch("acme2certifier.acme_srv.message.load_config")
    def test_037_config_load_eabkid_disable_ignored_without_ack(
        self, mock_load_cfg, mock_eab
    ):
        """eabkid_check_disable is ignored without break-glass env; handler still loads"""
        parser = configparser.ConfigParser()
        parser["EABhandler"] = {
            "eab_handler_file": "eab_handler_file",
            "eabkid_check_disable": True,
        }
        mock_load_cfg.return_value = parser
        mock_eab.return_value = MagicMock()
        from acme2certifier.acme_srv.message import Message, SECURITY_DISABLE_ACK_ENV

        with patch.dict("os.environ", {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.message = Message(False, "http://tester.local", self.logger)
        self.assertFalse(self.message.config.nonce_check_disable)
        self.assertFalse(self.message.config.signature_check_disable)
        self.assertFalse(self.message.config.eabkid_check_disable)
        self.assertTrue(mock_eab.called)
        self.assertFalse(self.message.config.invalid_eabkid_deactivate)
        self.assertTrue(
            any(
                "Ignoring eabkid_check_disable" in line
                and SECURITY_DISABLE_ACK_ENV in line
                for line in lcm.output
            )
        )

    @patch("acme2certifier.acme_srv.message.eab_handler_load")
    @patch("acme2certifier.acme_srv.message.load_config")
    def test_038_config_load_eabkid_disable_with_ack(self, mock_load_cfg, mock_eab):
        """eabkid_check_disable honored when break-glass env is set"""
        parser = configparser.ConfigParser()
        parser["EABhandler"] = {
            "eab_handler_file": "eab_handler_file",
            "eabkid_check_disable": True,
        }
        mock_load_cfg.return_value = parser
        from acme2certifier.acme_srv.message import Message, SECURITY_DISABLE_ACK_ENV

        with patch.dict("os.environ", {SECURITY_DISABLE_ACK_ENV: "1"}, clear=False):
            with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
                self.message = Message(False, "http://tester.local", self.logger)
        self.assertFalse(self.message.config.nonce_check_disable)
        self.assertFalse(self.message.config.signature_check_disable)
        self.assertTrue(self.message.config.eabkid_check_disable)
        self.assertFalse(mock_eab.called)
        self.assertFalse(self.message.config.invalid_eabkid_deactivate)
        self.assertTrue(
            any(
                "SECURITY DISABLE ACKNOWLEDGED" in line
                and "eabkid_check_disable" in line
                for line in lcm.output
            )
        )

    @patch("acme2certifier.acme_srv.message.eab_handler_load")
    @patch("acme2certifier.acme_srv.message.load_config")
    def test_039_config_load(self, mock_load_cfg, mock_eab):
        """incomplete EABhandler with eabkid_check_disable ignored without ack"""
        parser = configparser.ConfigParser()
        parser["EABhandler"] = {"foo": "bar", "eabkid_check_disable": True}
        mock_load_cfg.return_value = parser
        from acme2certifier.acme_srv.message import Message, SECURITY_DISABLE_ACK_ENV

        with patch.dict("os.environ", {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.message = Message(False, "http://tester.local", self.logger)
        self.assertFalse(self.message.config.nonce_check_disable)
        self.assertFalse(self.message.config.signature_check_disable)
        self.assertFalse(self.message.config.eabkid_check_disable)
        self.assertFalse(mock_eab.called)
        self.assertFalse(self.message.config.invalid_eabkid_deactivate)
        self.assertTrue(
            any(
                "Configuration error: EABHandler incomplete" in line
                for line in lcm.output
            )
        )

    @patch("acme2certifier.acme_srv.message.eab_handler_load")
    @patch("acme2certifier.acme_srv.message.load_config")
    def test_040_config_load(self, mock_load_cfg, mock_eab):
        """test _config_load wrong eab handler config"""
        parser = configparser.ConfigParser()
        parser["EABhandler"] = {"foo": "bar", "invalid_eabkid_deactivate": True}
        mock_load_cfg.return_value = parser
        mock_eab.return_value = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.message._load_configuration()
        self.assertIn(
            "CRITICAL:test_a2c:Configuration error: EABHandler incomplete",
            lcm.output,
        )
        self.assertFalse(self.message.config.nonce_check_disable)
        self.assertFalse(self.message.config.signature_check_disable)
        self.assertTrue(self.message.config.eabkid_check_disable)
        self.assertFalse(mock_eab.called)
        self.assertFalse(self.message.config.invalid_eabkid_deactivate)

    @patch("acme2certifier.acme_srv.message.eab_handler_load")
    @patch("acme2certifier.acme_srv.message.load_config")
    def test_041_config_load(self, mock_load_cfg, mock_eab):
        """test _config_load empty config"""
        parser = configparser.ConfigParser()
        parser["CAHandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        mock_eab.return_value = None
        self.message._load_configuration()
        self.assertFalse(self.message.config.nonce_check_disable)
        self.assertFalse(self.message.config.signature_check_disable)
        self.assertTrue(self.message.config.eabkid_check_disable)
        self.assertFalse(mock_eab.called)
        self.assertFalse(self.message.config.invalid_eabkid_deactivate)

    @patch("acme2certifier.acme_srv.message.eab_handler_load")
    @patch("acme2certifier.acme_srv.message.load_config")
    def test_042_config_load(self, mock_load_cfg, mock_eab):
        """eabkid_check_disable without ack loads handler (handler returns None)"""
        parser = configparser.ConfigParser()
        parser["EABhandler"] = {
            "eab_handler_file": "eab_handler_file",
            "eabkid_check_disable": True,
        }
        mock_load_cfg.return_value = parser
        mock_eab.return_value = None
        from acme2certifier.acme_srv.message import Message, SECURITY_DISABLE_ACK_ENV

        with patch.dict("os.environ", {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.message = Message(False, "http://tester.local", self.logger)
        self.assertFalse(self.message.config.nonce_check_disable)
        self.assertFalse(self.message.config.signature_check_disable)
        self.assertFalse(self.message.config.eabkid_check_disable)
        self.assertTrue(mock_eab.called)
        self.assertFalse(self.message.config.invalid_eabkid_deactivate)
        self.assertIn(
            "CRITICAL:test_a2c:EABHandler could not get loaded",
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.message.eab_handler_load")
    @patch("acme2certifier.acme_srv.message.load_config")
    def test_043_config_load(self, mock_load_cfg, mock_eab):
        """test _config_load eab_load returned None"""
        parser = configparser.ConfigParser()
        parser["EABhandler"] = {"eab_handler_file": "eab_handler_file"}
        mock_load_cfg.return_value = parser
        mock_eab.return_value = None
        from acme2certifier.acme_srv.message import Message

        with self.assertLogs("test_a2c", level="INFO") as lcm:

            self.message = Message(False, "http://tester.local", self.logger)
        self.assertIn(
            "CRITICAL:test_a2c:EABHandler could not get loaded",
            lcm.output,
        )
        self.assertFalse(self.message.config.nonce_check_disable)
        self.assertFalse(self.message.config.signature_check_disable)
        self.assertFalse(self.message.config.eabkid_check_disable)
        self.assertTrue(mock_eab.called)
        self.assertFalse(self.message.config.invalid_eabkid_deactivate)

    @patch("acme2certifier.acme_srv.message.eab_handler_load")
    @patch("acme2certifier.acme_srv.message.load_config")
    def test_044_config_load(self, mock_load_cfg, mock_eab):
        """test _config_load"""
        parser = configparser.ConfigParser()
        parser["EABhandler"] = {
            "eab_handler_file": "eab_handler_file",
            "invalid_eabkid_deactivate": True,
        }
        mock_load_cfg.return_value = parser
        mock_eab.return_value = MagicMock()
        # with self.assertLogs('test_a2c', level='INFO') as lcm:
        from acme2certifier.acme_srv.message import Message

        self.message = Message(False, "http://tester.local", self.logger)
        self.assertFalse(self.message.config.nonce_check_disable)
        self.assertFalse(self.message.config.signature_check_disable)
        self.assertFalse(self.message.config.eabkid_check_disable)
        self.assertTrue(mock_eab.called)
        self.assertTrue(self.message.config.invalid_eabkid_deactivate)

    @patch("acme2certifier.acme_srv.message.eab_handler_load")
    @patch("acme2certifier.acme_srv.message.load_config")
    def test_045_config_load(self, mock_load_cfg, mock_eab):
        """eabkid_check_disable without ack loads handler despite disable request"""
        parser = configparser.ConfigParser()
        parser["EABhandler"] = {
            "eab_handler_file": "eab_handler_file",
            "invalid_eabkid_deactivate": True,
            "eabkid_check_disable": True,
        }
        mock_load_cfg.return_value = parser
        mock_eab.return_value = None
        from acme2certifier.acme_srv.message import Message, SECURITY_DISABLE_ACK_ENV

        with patch.dict("os.environ", {SECURITY_DISABLE_ACK_ENV: ""}, clear=False):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.message = Message(False, "http://tester.local", self.logger)
        self.assertFalse(self.message.config.nonce_check_disable)
        self.assertFalse(self.message.config.signature_check_disable)
        self.assertFalse(self.message.config.eabkid_check_disable)
        self.assertTrue(mock_eab.called)
        self.assertFalse(self.message.config.invalid_eabkid_deactivate)
        self.assertIn(
            "CRITICAL:test_a2c:EABHandler could not get loaded",
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_046_message_check(self, mock_decode):
        """cli_check failed bcs of decoding error"""
        message = '{"foo" : "bar"}'
        mock_decode.return_value = (False, "detail", None, None, None)
        self.assertEqual(
            (
                400,
                "urn:ietf:params:acme:error:malformed",
                "detail",
                None,
                None,
                None,
                {},
            ),
            self.message.cli_check(message),
        )

    @patch("acme2certifier.acme_srv.signature.Signature.cli_check")
    @patch("acme2certifier.acme_srv.message.Message._extract_account_name_from_content")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_047_message_check(self, mock_decode, mock_name_get, mock_check):
        """message check failed bcs sig.cli_check() failed"""
        self.message.dbstore = MagicMock()
        mock_decode.return_value = (True, None, "protected", "payload", "signature")
        mock_check.return_value = (False, "error", "detail")
        mock_name_get.return_value = "name"
        message = '{"foo" : "bar"}'
        self.assertEqual(
            (403, "error", "detail", "protected", "payload", "name", {}),
            self.message.cli_check(message),
        )
        self.assertFalse(self.message.dbstore.cli_permissions_get.called)

    @patch("acme2certifier.acme_srv.signature.Signature.cli_check")
    @patch("acme2certifier.acme_srv.message.Message._extract_account_name_from_content")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_048_message_check(self, mock_decode, mock_name_get, mock_check):
        """message check failed bcs sig.cli_check() successful"""
        mock_decode.return_value = (True, None, "protected", "payload", "signature")
        mock_check.return_value = ("True", "error", "detail")
        self.message.repo = MagicMock()
        self.message.repo.cli_permissions_get.return_value = {"foo": "bar"}
        mock_name_get.return_value = "name"
        message = '{"foo" : "bar"}'
        self.assertEqual(
            (200, None, None, "protected", "payload", "name", {"foo": "bar"}),
            self.message.cli_check(message),
        )

    @patch("acme2certifier.acme_srv.signature.Signature.cli_check")
    @patch("acme2certifier.acme_srv.message.Message._extract_account_name_from_content")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_049_message_check(self, mock_decode, mock_name_get, mock_check):
        """message check failed bcs sig.cli_check() successful"""
        mock_decode.return_value = (True, None, "protected", "payload", "signature")
        mock_check.return_value = ("True", "error", "detail")
        self.message.repo = MagicMock()
        self.message.repo.cli_permissions_get.side_effect = Exception("db error")
        mock_name_get.return_value = "name"
        message = '{"foo" : "bar"}'
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (200, None, None, "protected", "payload", "name", {}),
                self.message.cli_check(message),
            )
        self.assertIn(
            "ERROR:test_a2c:cli_permissions_get failed: db error",
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_050_message_check_rejects_mixed_kid_and_jwk(self, mock_decode):
        """RFC 8555 §6.2: Message.check rejects protected headers with both kid and jwk"""
        protected = {
            "kid": "http://tester.local/acme/acct/attacker",
            "jwk": {"kty": "RSA", "n": "victim", "e": "AQAB"},
            "url": "http://tester.local/acme/newaccount",
            "alg": "RS256",
            "nonce": "n",
        }
        mock_decode.return_value = (True, None, protected, {}, "sig")
        code, message, detail, *_rest = self.message.check('{"foo":"bar"}', True)
        self.assertEqual(400, code)
        self.assertEqual("urn:ietf:params:acme:error:malformed", message)
        self.assertIn("kid", detail)
        self.assertIn("jwk", detail)

    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_051_cli_check_rejects_mixed_kid_and_jwk(self, mock_decode):
        """cli_check also rejects mixed kid and jwk"""
        protected = {
            "kid": "http://tester.local/acme/acct/attacker",
            "jwk": {"kty": "RSA", "n": "victim", "e": "AQAB"},
        }
        mock_decode.return_value = (True, None, protected, {}, "sig")
        code, message, detail, *_rest = self.message.cli_check('{"foo":"bar"}')
        self.assertEqual(400, code)
        self.assertEqual("urn:ietf:params:acme:error:malformed", message)
        self.assertIn("kid", detail)

    def test_052_reject_mixed_kid_and_jwk_helper(self):
        """Helper returns None when only one of kid/jwk is present"""
        self.assertIsNone(self.message._reject_invalid_key_headers({"kid": "x"}))
        self.assertIsNone(self.message._reject_invalid_key_headers({"jwk": {}}))
        self.assertIsNone(self.message._reject_invalid_key_headers({}))
        rejected = self.message._reject_invalid_key_headers({"kid": "x", "jwk": {}})
        self.assertEqual(400, rejected[0])

    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_053_message_check_rejects_protected_url_mismatch(self, mock_decode):
        """RFC 8555 §6.4: protected url must match the HTTP request URL"""
        protected = {
            "kid": "http://tester.local/acme/acct/1",
            "url": "http://tester.local/acme/key-change",
            "alg": "RS256",
            "nonce": "n",
        }
        mock_decode.return_value = (True, None, protected, {}, "sig")
        code, message, detail, *_rest = self.message.check(
            '{"foo":"bar"}',
            request_url="http://tester.local/acme/acct/1",
        )
        self.assertEqual(400, code)
        self.assertEqual("urn:ietf:params:acme:error:malformed", message)
        self.assertIn("does not match", detail)

    @patch("acme2certifier.acme_srv.message.decode_message")
    @patch("acme2certifier.acme_srv.message.Signature.check")
    @patch("acme2certifier.acme_srv.message.Nonce.check")
    def test_054_message_check_accepts_matching_protected_url(
        self, mock_nonce, mock_sig, mock_decode
    ):
        """Matching protected url and request URL continues validation"""
        protected = {
            "kid": "http://tester.local/acme/acct/1",
            "url": "http://tester.local/acme/acct/1",
            "alg": "RS256",
            "nonce": "n",
        }
        mock_decode.return_value = (True, None, protected, {"contact": []}, "sig")
        mock_nonce.return_value = (200, None, None)
        mock_sig.return_value = (True, None, None)
        self.message.config.eabkid_check_disable = True
        self.message.request_url = "http://tester.local/acme/acct/1/"
        code, message, detail, *_rest = self.message.check('{"foo":"bar"}')
        self.assertEqual(200, code)
        self.assertIsNone(message)
        self.assertIsNone(detail)

    def test_055_normalize_and_match_request_url(self):
        """URL normalization ignores trailing slash and case of scheme/host"""
        from acme2certifier.acme_srv.helper import (
            normalize_request_url,
            protected_url_matches_request,
        )

        self.assertEqual(
            normalize_request_url("HTTPS://Tester.Local/acme/acct/1/"),
            "https://tester.local/acme/acct/1",
        )
        self.assertTrue(
            protected_url_matches_request(
                "http://tester.local/acme/key-change",
                "HTTP://tester.local/acme/key-change/",
            )
        )
        self.assertFalse(
            protected_url_matches_request(
                "http://tester.local/acme/key-change",
                "http://tester.local/acme/acct/1",
            )
        )

    def test_056_reject_protected_url_mismatch_helper(self):
        """Helper rejects missing url and mismatches"""
        self.assertIsNotNone(
            self.message._reject_protected_url_mismatch(
                {}, "http://tester.local/acme/acct/1"
            )
        )
        self.assertIsNone(
            self.message._reject_protected_url_mismatch(
                {"url": "http://tester.local/acme/acct/1"},
                "http://tester.local/acme/acct/1",
            )
        )

    def test_057_reject_protected_url_non_dict(self):
        """_reject_protected_url_mismatch rejects non-dict protected header"""
        code, message, detail = self.message._reject_protected_url_mismatch(
            None, "http://tester.local/acme/acct/1"
        )
        self.assertEqual(400, code)
        self.assertEqual("urn:ietf:params:acme:error:malformed", message)
        self.assertEqual("url missing in protected header", detail)

    def test_058_invalid_eab_check(self):
        """test _invalid_eab_check - ok"""
        self.message.repo = MagicMock()
        self.message.repo.account_lookup.side_effect = None
        self.message.repo.account_lookup.return_value = {"eab_kid": "eab_kid"}
        eab_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.eab_handler.skeleton_eab_handler"
        )
        self.message.config.eab_handler = eab_handler_module.EABhandler
        self.message.config.eab_handler.mac_key_get = MagicMock(return_value="mac_key")
        self.assertEqual(
            "account_name",
            self.message._check_and_handle_invalid_eab_credentials("account_name"),
        )

    def test_059_invalid_eab_check(self):
        """test _invalid_eab_check - ok"""
        self.message.repo = MagicMock()
        self.message.repo.account_lookup.side_effect = None
        self.message.repo.account_lookup.return_value = {"eab_kid": "eab_kid"}
        eab_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.eab_handler.skeleton_eab_handler"
        )
        self.message.config.eab_handler = eab_handler_module.EABhandler
        self.message.config.eab_handler.mac_key_get = MagicMock(return_value=None)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.message._check_and_handle_invalid_eab_credentials("account_name")
            )
        self.assertIn(
            "ERROR:test_a2c:EAB credentials: eab_kid could not be found in eab-credential store.",
            lcm.output,
        )

    def test_060_invalid_eab_check(self):
        """test _invalid_eab_check - ok"""
        self.message.repo = MagicMock()
        self.message.repo.account_lookup.side_effect = None
        self.message.repo.account_update.side_effect = None
        self.message.repo.account_lookup.return_value = {"eab_kid": "eab_kid"}
        eab_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.eab_handler.skeleton_eab_handler"
        )
        self.message.config.eab_handler = eab_handler_module.EABhandler
        self.message.config.eab_handler.mac_key_get = MagicMock(return_value=None)
        self.message.config.invalid_eabkid_deactivate = True
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.message._check_and_handle_invalid_eab_credentials("account_name")
            )
        self.assertIn(
            "ERROR:test_a2c:EAB credentials: eab_kid could not be found in eab-credential store.",
            lcm.output,
        )
        self.assertIn(
            "ERROR:test_a2c:Account account_name will be deactivated due to missing eab credentials",
            lcm.output,
        )
        self.assertTrue(self.message.repo.account_update.called)

    def test_061_invalid_eab_check(self):
        """test _invalid_eab_check - ok"""
        self.message.repo = MagicMock()
        self.message.repo.account_lookup.side_effect = None
        self.message.repo.account_lookup.return_value = {"foo": "bar"}
        eab_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.eab_handler.skeleton_eab_handler"
        )
        self.message.config.eab_handler = eab_handler_module.EABhandler
        self.message.config.eab_handler.mac_key_get = MagicMock(return_value=None)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.message._check_and_handle_invalid_eab_credentials("account_name")
            )
        self.assertIn(
            "ERROR:test_a2c:Account account_name has no eab credentials", lcm.output
        )

    def test_062_invalid_eab_check(self):
        """test _invalid_eab_check - ok"""
        self.message.repo = MagicMock()
        self.message.repo.account_lookup.side_effect = None
        self.message.repo.account_lookup.return_value = None
        eab_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.eab_handler.skeleton_eab_handler"
        )
        self.message.config.eab_handler = eab_handler_module.EABhandler
        self.message.config.eab_handler.mac_key_get = MagicMock(return_value=None)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.message._check_and_handle_invalid_eab_credentials("account_name")
            )
        self.assertIn(
            "ERROR:test_a2c:Account lookup for account_name failed.", lcm.output
        )

    def test_063_invalid_eab_check_non_strict_no_eab_kid(self):
        """test _invalid_eab_check allows missing eab_kid in non-strict mode"""
        self.message.repo = MagicMock()
        self.message.repo.account_lookup.side_effect = None
        self.message.repo.account_lookup.return_value = {"foo": "bar"}
        self.message.config.eab_strict_mode = False
        self.message.config.eab_handler = None

        with self.assertLogs("test_a2c", level="DEBUG") as lcm:
            self.assertEqual(
                "account_name",
                self.message._check_and_handle_invalid_eab_credentials("account_name"),
            )
        self.assertIn(
            "DEBUG:test_a2c:Message._check_and_handle_invalid_eab_credentials() eab credentials validated or not required for account_name: account_name",
            lcm.output,
        )

    def test_064__safe_account_lookup_db_error(self):
        """test _safe_account_lookup - dbstore.account_lookup raises an exception"""
        self.message.repo = MagicMock()
        self.message.repo.account_lookup.side_effect = Exception(
            "exc_safe_account_lookup"
        )
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(None, self.message._safe_account_lookup("account_name"))
        self.assertIn(
            "ERROR:test_a2c:Account lookup for account_name failed: exc_safe_account_lookup",
            lcm.output,
        )

    def test_065_eab_mac_key_exists_exception(self):
        """Test _eab_mac_key_exists handles exception and returns None"""
        self.message.config.eab_handler = MagicMock()
        # Simulate eab_handler raising an exception when called
        self.message.config.eab_handler.side_effect = Exception("handler error")
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            result = self.message._eab_mac_key_exists("dummy_kid")
        self.assertIsNone(result)
        self.assertIn("ERROR:test_a2c:EAB handler error: handler error", lcm.output)

    def test_066_handle_missing_eab_credentials_db_error(self):
        """Test _handle_missing_eab_credentials handles db error gracefully"""
        self.message.repo = MagicMock()
        self.message.repo.account_update.side_effect = Exception("db error")
        self.message.config.invalid_eabkid_deactivate = True
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.message._handle_missing_eab_credentials("dummy_account", "eab_kid")
        self.assertIn(
            "ERROR:test_a2c:EAB credentials: eab_kid could not be found in eab-credential store.",
            lcm.output,
        )
        self.assertIn(
            "ERROR:test_a2c:Account dummy_account will be deactivated due to missing eab credentials",
            lcm.output,
        )
        self.assertIn(
            "ERROR:test_a2c:Account update failed: db error",
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.message.Message._extract_account_name_from_content")
    def test_067_extract_account_name_from_content(self, mock_name_get):
        """Test _extract_account_name_from_content handles unexpected exceptions gracefully"""
        mock_name_get.return_value = "account_name"
        protected = {"jwk": {"n": "n"}, "url": "http://tester.local/acme/revokecert"}
        self.assertEqual(
            "account_name", self.message.extract_account_name_from_content(protected)
        )

    def test_068_injected_config_skips_load_config(self):
        """Message.__init__ uses injected config_dic and does not call load_config()"""
        from acme2certifier.acme_srv.message import Message

        parser = configparser.ConfigParser(interpolation=None)
        parser.optionxform = str
        parser.add_section("Nonce")
        with patch("acme2certifier.acme_srv.message.load_config") as mock_load:
            message = Message(
                False, "http://tester.local", self.logger, config_dic=parser
            )
        mock_load.assert_not_called()
        self.assertIs(message.config_dic, parser)

    @patch("acme2certifier.acme_srv.nonce.Nonce.generate_and_add")
    def test_069_message_finish_response_wraps_prepare_response(self, mock_nnonce):
        """finish_response builds the standard status dict for prepare_response"""
        mock_nnonce.return_value = "new_nonce"
        result = self.message.finish_response(
            {"data": {"ok": True}}, 200, None, None, account_name="acct"
        )
        self.assertEqual(
            {
                "header": {"Replay-Nonce": "new_nonce"},
                "code": 200,
                "data": {"ok": True},
            },
            result,
        )
        err = self.message.finish_response(
            None, 400, "urn:ietf:params:acme:error:malformed", "bad", add_nonce=False
        )
        self.assertEqual(400, err["code"])
        self.assertEqual("urn:ietf:params:acme:error:malformed", err["data"]["type"])
        self.assertIn("bad", err["data"]["detail"])
        self.assertNotIn("Replay-Nonce", err.get("header", {}))

    def test_070_handle_missing_eab_credentials_jwk_marker(self):
        """jwk is a unique column - each account needs a marker of its own"""
        self.message.repo = MagicMock()
        self.message.config.invalid_eabkid_deactivate = True
        with patch("acme2certifier.acme_srv.message.uts_now", return_value=1543640400):
            self.message._handle_missing_eab_credentials("account1", "eab_kid")
            self.message._handle_missing_eab_credentials("account2", "eab_kid")
        jwk_list = [
            call.args[0]["jwk"]
            for call in self.message.repo.account_update.call_args_list
        ]
        self.assertEqual(
            [
                "DEACTIVATED invalid_eabkid_deactivate account1 2018-12-01T05:00:00Z",
                "DEACTIVATED invalid_eabkid_deactivate account2 2018-12-01T05:00:00Z",
            ],
            jwk_list,
        )

    def test_071_invalid_eab_check_lookup_failed(self):
        """test _invalid_eab_check - no deactivation if the store lookup failed"""
        self.message.repo = MagicMock()
        self.message.repo.account_lookup.side_effect = None
        self.message.repo.account_lookup.return_value = {"eab_kid": "eab_kid"}
        eab_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.eab_handler.skeleton_eab_handler"
        )
        self.message.config.eab_handler = eab_handler_module.EABhandler
        self.message.config.invalid_eabkid_deactivate = True
        with patch.object(
            eab_handler_module.EABhandler,
            "mac_key_get",
            side_effect=Exception("store down"),
        ):
            with self.assertLogs("test_a2c", level="INFO") as lcm:
                self.assertFalse(
                    self.message._check_and_handle_invalid_eab_credentials(
                        "account_name"
                    )
                )
        self.assertIn("ERROR:test_a2c:EAB handler error: store down", lcm.output)
        self.assertIn(
            "ERROR:test_a2c:EAB credentials: eab_kid could not be verified as eab-credential store lookup failed.",
            lcm.output,
        )
        self.assertFalse(self.message.repo.account_update.called)

    @patch(
        "acme2certifier.acme_srv.message.Message._check_and_handle_invalid_eab_credentials"
    )
    @patch("acme2certifier.acme_srv.signature.Signature.check")
    @patch("acme2certifier.acme_srv.message.Message._extract_account_name_from_content")
    @patch("acme2certifier.acme_srv.nonce.Nonce.check")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_072_failed_signature_skips_eab_check(
        self, mock_decode, mock_nonce_check, mock_aname, mock_sig, mock_eabchk
    ):
        """unsigned request must not reach the EAB deactivation path"""
        mock_decode.return_value = (True, None, "protected", "payload", "signature")
        mock_nonce_check.return_value = (200, None, None)
        mock_aname.return_value = "account_name"
        mock_sig.return_value = (False, "error", "detail")
        mock_eabchk.return_value = None
        self.message.config.eabkid_check_disable = False
        self.assertEqual(
            (403, "error", "detail", "protected", "payload", "account_name"),
            self.message.check('{"foo" : "bar"}'),
        )
        mock_eabchk.assert_not_called()

    @patch(
        "acme2certifier.acme_srv.message.Message._check_and_handle_invalid_eab_credentials"
    )
    @patch("acme2certifier.acme_srv.signature.Signature.check")
    @patch("acme2certifier.acme_srv.message.Message._extract_account_name_from_content")
    @patch("acme2certifier.acme_srv.nonce.Nonce.check")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_073_valid_signature_still_runs_eab_check(
        self, mock_decode, mock_nonce_check, mock_aname, mock_sig, mock_eabchk
    ):
        """owner request with a missing kid still hits the EAB check"""
        mock_decode.return_value = (True, None, "protected", "payload", "signature")
        mock_nonce_check.return_value = (200, None, None)
        mock_aname.return_value = "account_name"
        mock_sig.return_value = (True, None, None)
        mock_eabchk.return_value = None
        self.message.config.eabkid_check_disable = False
        self.assertEqual(
            (
                403,
                "urn:ietf:params:acme:error:unauthorized",
                "invalid eab credentials",
                "protected",
                "payload",
                None,
            ),
            self.message.check('{"foo" : "bar"}'),
        )
        mock_eabchk.assert_called_once_with("account_name")

    def test_074_invalid_eab_check_no_handler(self):
        """kid-bound account is refused without deactivation if no EAB handler is loaded"""
        self.message.repo = MagicMock()
        self.message.repo.account_lookup.side_effect = None
        self.message.repo.account_lookup.return_value = {"eab_kid": "eab_kid"}
        self.message.config.eab_handler = None
        self.message.config.invalid_eabkid_deactivate = True
        for strict_mode in (True, False):
            self.message.config.eab_strict_mode = strict_mode
            with self.assertLogs("test_a2c", level="INFO") as lcm:
                self.assertFalse(
                    self.message._check_and_handle_invalid_eab_credentials(
                        "account_name"
                    )
                )
            self.assertIn(
                "ERROR:test_a2c:EAB credentials of account account_name cannot be verified: no EAB handler loaded",
                lcm.output,
            )
        self.assertFalse(self.message.repo.account_update.called)

    @patch("acme2certifier.acme_srv.message.eab_handler_load")
    @patch("acme2certifier.acme_srv.signature.Signature.check")
    @patch("acme2certifier.acme_srv.nonce.Nonce.check")
    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_075_message_check_eab_handler_not_loaded(
        self, mock_decode, mock_nonce_check, mock_sig, mock_eab
    ):
        """message_check rejects an account with eab_kid if the configured handler failed to load"""
        from acme2certifier.acme_srv.message import Message

        parser = configparser.ConfigParser()
        parser["EABhandler"] = {"eab_handler_module": "eab_handler_module"}
        mock_eab.return_value = None
        mock_decode.return_value = (
            True,
            None,
            {"kid": "http://tester.local/acme/acct/account_name"},
            "payload",
            "signature",
        )
        mock_nonce_check.return_value = (200, None, None)
        mock_sig.return_value = (True, None, None)
        with self.assertLogs("test_a2c", level="INFO"):
            message = Message(
                False, "http://tester.local", self.logger, config_dic=parser
            )
        message.repo = MagicMock()
        message.repo.account_lookup.return_value = {"eab_kid": "eab_kid"}
        with self.assertLogs("test_a2c", level="INFO"):
            self.assertEqual(
                (
                    403,
                    "urn:ietf:params:acme:error:unauthorized",
                    "invalid eab credentials",
                    {"kid": "http://tester.local/acme/acct/account_name"},
                    "payload",
                    None,
                ),
                message.check('{"foo" : "bar"}'),
            )
        self.assertFalse(message.repo.account_update.called)

    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_076_malformed_protected_headers(self, mock_decode: MagicMock) -> None:
        """Reject invalid URL and kid values before checking the nonce."""
        target = "http://tester.local/acme/acct/1"
        for field, value in (
            ("url", "https://["),
            ("url", 1),
            ("kid", 1),
            ("kid", None),
        ):
            with self.subTest(field=field, value=value):
                protected = {"url": target, "kid": target, field: value}
                mock_decode.return_value = (True, None, protected, {}, "sig")
                with patch.object(self.message.nonce, "check") as nonce:
                    result = self.message.check("{}", request_url=target)
                    nonce.assert_not_called()
                self.assertEqual(
                    (400, "urn:ietf:params:acme:error:malformed"), result[:2]
                )

    @patch("acme2certifier.acme_srv.message.decode_message")
    def test_077_cli_rejects_non_string_kid(self, mock_decode: MagicMock) -> None:
        """CLI requests must reject invalid kid types before account extraction."""
        mock_decode.return_value = (True, None, {"kid": ["account"]}, {}, "sig")
        result = self.message.cli_check("{}")
        self.assertEqual((400, "urn:ietf:params:acme:error:malformed"), result[:2])


class TestAccountRepository(unittest.TestCase):
    """Unit tests for AccountRepository class"""

    def setUp(self):
        self.mock_dbstore = MagicMock()
        self.repo = importlib.import_module(
            "acme2certifier.acme_srv.message"
        ).AccountRepository(self.mock_dbstore)

    def test_070_account_lookup_calls_dbstore(self):
        self.mock_dbstore.account_lookup.return_value = "result"
        result = self.repo.account_lookup("key", "value")
        self.mock_dbstore.account_lookup.assert_called_once_with("key", "value")
        self.assertEqual(result, "result")

    def test_071_account_update_calls_dbstore(self):
        self.mock_dbstore.account_update.return_value = "updated"
        result = self.repo.account_update({"foo": "bar"}, True)
        self.mock_dbstore.account_update.assert_called_once_with({"foo": "bar"}, True)
        self.assertEqual(result, "updated")

    def test_072_cli_permissions_get_calls_dbstore(self):
        self.mock_dbstore.cli_permissions_get.return_value = {"perm": True}
        result = self.repo.cli_permissions_get("account_name")
        self.mock_dbstore.cli_permissions_get.assert_called_once_with("account_name")
        self.assertEqual(result, {"perm": True})


if __name__ == "__main__":
    unittest.main()
