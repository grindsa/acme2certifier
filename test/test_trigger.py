#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for account.py"""

# pylint: disable=C0302, C0415, R0904, R0913, R0914, R0915, W0212
import unittest
import sys
import importlib
import configparser
from types import SimpleNamespace
from unittest.mock import patch, MagicMock, Mock

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class FakeDBStore(object):
    """face DBStore class needed for mocking"""

    # pylint: disable=W0107, R0903
    pass


class TestACMEHandler(unittest.TestCase):
    """test class for ACMEHandler"""

    acme = None

    def setUp(self):
        """setup unittest"""
        models_mock = MagicMock()
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        import logging

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        from acme2certifier.acme_srv.trigger import Trigger
        from acme2certifier.acme_srv.order import Order

        self.order = Order(False, "http://tester.local", self.logger)
        self.trigger = Trigger(False, "http://tester.local", self.logger)
        # Unit tests exercise parse/process when endpoint is enabled
        self.trigger.enabled = True
        self.trigger.auth_disabled = True
        self.trigger.hmac_keys = ["unit-test-key"]
        self.trigger.ca_cert = "/tmp/trigger-unit-ca.pem"
        self._chain_verify_patcher = patch(
            "acme2certifier.acme_srv.trigger.trigger_cert_chain_verify",
            return_value=True,
        )
        self._chain_verify_patcher.start()

    def tearDown(self):
        """stop patches"""
        try:
            self._chain_verify_patcher.stop()
        except RuntimeError:
            pass

    @patch("importlib.import_module")
    @patch("acme2certifier.acme_srv.certificate.Certificate.certlist_search")
    @patch("acme2certifier.acme_srv.trigger.cert_pubkey_get")
    def test_001_trigger__certname_lookup(
        self, mock_cert_pub, mock_search_list, mock_import
    ):
        """trigger._certname_lookup() failed bcs. of empty certificate list"""
        mock_cert_pub.return_value = "foo"
        mock_search_list.return_value = []
        mock_import.return_value = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.assertEqual([], self.trigger._certname_lookup("cert_pem"))

    @patch("importlib.import_module")
    @patch("acme2certifier.acme_srv.certificate.Certificate.certlist_search")
    @patch("acme2certifier.acme_srv.trigger.cert_pubkey_get")
    def test_002_trigger__certname_lookup(
        self, mock_cert_pub, mock_search_list, mock_import
    ):
        """trigger._certname_lookup() failed bcs. of wrong certificate list"""
        mock_cert_pub.return_value = "foo"
        mock_search_list.return_value = [{"foo": "bar"}]
        mock_import.return_value = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.assertEqual([], self.trigger._certname_lookup("cert_pem"))

    @patch("importlib.import_module")
    @patch("acme2certifier.acme_srv.certificate.Certificate.certlist_search")
    @patch("acme2certifier.acme_srv.trigger.cert_pubkey_get")
    def test_003_trigger__certname_lookup(
        self, mock_cert_pub, mock_search_list, mock_import
    ):
        """trigger._certname_lookup() failed bcs. of emty csr field"""
        mock_cert_pub.return_value = "foo"
        mock_search_list.return_value = [{"csr": None}]
        mock_import.return_value = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.assertEqual([], self.trigger._certname_lookup("cert_pem"))

    @patch("importlib.import_module")
    @patch("acme2certifier.acme_srv.trigger.csr_pubkey_get")
    @patch("acme2certifier.acme_srv.certificate.Certificate.certlist_search")
    @patch("acme2certifier.acme_srv.trigger.cert_pubkey_get")
    def test_004_trigger__certname_lookup(
        self, mock_cert_pub, mock_search_list, mock_csr_pub, mock_import
    ):
        """trigger._certname_lookup() failed bcs. of emty csr field"""
        mock_cert_pub.return_value = "foo"
        mock_csr_pub.return_value = "foo1"
        mock_search_list.return_value = [{"csr": None}]
        mock_import.return_value = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.assertEqual([], self.trigger._certname_lookup("cert_pem"))

    @patch("importlib.import_module")
    @patch("acme2certifier.acme_srv.trigger.csr_pubkey_get")
    @patch("acme2certifier.acme_srv.certificate.Certificate.certlist_search")
    @patch("acme2certifier.acme_srv.trigger.cert_pubkey_get")
    def test_005_trigger__certname_lookup(
        self, mock_cert_pub, mock_search_list, mock_csr_pub, mock_import
    ):
        """trigger._certname_lookup() failed bcs. of emty csr field"""
        mock_cert_pub.return_value = "foo"
        mock_csr_pub.return_value = "foo"
        mock_search_list.return_value = [
            {"csr": "csr", "name": "cert_name", "order__name": "order_name"}
        ]
        mock_import.return_value = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.assertEqual(
            [
                {
                    "cert_name": "cert_name",
                    "order_name": "order_name",
                    "csr": "csr",
                }
            ],
            self.trigger._certname_lookup("cert_pem"),
        )

    def test_006_trigger_parse(self):
        """Trigger.parse() with empty payload"""
        payload = ""
        result = {
            "header": {},
            "code": 400,
            "data": {"detail": "payload missing", "type": "malformed", "status": 400},
        }
        self.assertEqual(result, self.trigger.parse(payload))

    def test_007_trigger_parse_disabled(self):
        """Trigger.parse() returns 403 when endpoint is disabled"""
        self.trigger.enabled = False
        result = {
            "header": {},
            "code": 403,
            "data": {
                "status": 403,
                "type": "unauthorized",
                "detail": "trigger endpoint disabled",
            },
        }
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertEqual(result, self.trigger.parse('{"payload": "foo"}'))
        self.assertTrue(any("Trigger endpoint disabled" in line for line in lcm.output))

    def test_008_trigger_parse(self):
        """Trigger.parse() with wrong payload"""
        payload = '{"foo": "bar"}'
        result = {
            "header": {},
            "code": 400,
            "data": {"detail": "payload missing", "type": "malformed", "status": 400},
        }
        self.assertEqual(result, self.trigger.parse(payload))

    def test_009_trigger_parse(self):
        """Trigger.parse() with empty payload key"""
        payload = '{"payload": ""}'
        result = {
            "header": {},
            "code": 400,
            "data": {"detail": "payload empty", "type": "malformed", "status": 400},
        }
        self.assertEqual(result, self.trigger.parse(payload))

    @patch("acme2certifier.acme_srv.trigger.Trigger._payload_process")
    def test_010_trigger_parse(self, mock_process):
        """Trigger.parse() with payload mock result 400"""
        payload = '{"payload": "foo"}'
        mock_process.return_value = (400, "message", "detail")
        result = {
            "header": {},
            "code": 400,
            "data": {"detail": "detail", "type": "message", "status": 400},
        }
        self.assertEqual(result, self.trigger.parse(payload))

    @patch("acme2certifier.acme_srv.trigger.Trigger._payload_process")
    def test_011_trigger_parse(self, mock_process):
        """Trigger.parse() with payload mock result 200"""
        payload = '{"payload": "foo"}'
        mock_process.return_value = (200, "message", "detail")
        result = {
            "header": {},
            "code": 200,
            "data": {"detail": "detail", "type": "message", "status": 200},
        }
        self.assertEqual(result, self.trigger.parse(payload))

    def test_012_trigger__payload_process(self):
        """Trigger._payload_process() without payload"""
        payload = {}
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.trigger.cahandler = ca_handler_module.CAhandler
        self.trigger.cahandler.trigger = Mock(return_value=("error", None, None))
        self.assertEqual(
            (400, "payload malformed", None), self.trigger._payload_process(payload)
        )

    def test_013_trigger__payload_process(self):
        """Trigger._payload_process() without certbunde and cert_raw"""
        payload = {"payload": "foo"}
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.trigger.cahandler = ca_handler_module.CAhandler
        self.trigger.cahandler.trigger = Mock(return_value=("error", None, None))
        self.assertEqual((400, "error", None), self.trigger._payload_process(payload))

    def test_014_trigger__payload_process(self):
        """Trigger._payload_process() with bundle and without cart_raw"""
        payload = {"payload": "foo"}
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.trigger.cahandler = ca_handler_module.CAhandler
        self.trigger.cahandler.trigger = Mock(return_value=("error", "bundle", None))
        self.assertEqual((400, "error", None), self.trigger._payload_process(payload))

    def test_015_trigger__payload_process(self):
        """Trigger._payload_process() with bundle and without cart_raw"""
        payload = {"payload": "foo"}
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.trigger.cahandler = ca_handler_module.CAhandler
        self.trigger.cahandler.trigger = Mock(return_value=("error", None, "raw"))
        self.assertEqual((400, "error", None), self.trigger._payload_process(payload))

    @patch("acme2certifier.acme_srv.trigger.Trigger._certificate_record_add")
    @patch("acme2certifier.acme_srv.trigger.Trigger._certname_lookup")
    @patch("acme2certifier.acme_srv.trigger.b64_decode")
    @patch("acme2certifier.acme_srv.trigger.cert_der2pem")
    @patch("acme2certifier.acme_srv.trigger.convert_byte_to_string")
    def test_016_trigger__payload_process(
        self, mock_cobystr, mock_der2pem, mock_b64dec, mock_lookup, mock_store
    ):
        """Trigger._payload_process() with certificae_name"""
        payload = {"payload": "foo"}
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.trigger.cahandler = ca_handler_module.CAhandler
        self.trigger.cahandler.trigger = Mock(return_value=("error", "bundle", "raw"))
        mock_der2pem.return_value = "der2pem"
        mock_cobystr.return_value = "cert_pem"
        mock_b64dec.return_value = "b64dec"
        mock_lookup.return_value = [
            {"cert_name": "certificate_name", "order_name": None}
        ]
        mock_store.return_value = True
        self.assertEqual((200, "OK", None), self.trigger._payload_process(payload))

    @patch("acme2certifier.acme_srv.trigger.Trigger._certificate_record_add")
    @patch("acme2certifier.acme_srv.trigger.Trigger._certname_lookup")
    @patch("acme2certifier.acme_srv.trigger.b64_decode")
    @patch("acme2certifier.acme_srv.trigger.cert_der2pem")
    @patch("acme2certifier.acme_srv.trigger.convert_byte_to_string")
    def test_017_trigger__payload_process(
        self, mock_cobystr, mock_der2pem, mock_b64dec, mock_lookup, mock_store
    ):
        """Trigger._payload_process() without certificate_name"""
        payload = {"payload": "foo"}
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.trigger.cahandler = ca_handler_module.CAhandler
        self.trigger.cahandler.trigger = Mock(return_value=("error", "bundle", "raw"))
        mock_der2pem.return_value = "der2pem"
        mock_cobystr.return_value = "cert_pem"
        mock_b64dec.return_value = "b64dec"
        mock_lookup.return_value = [{"cert_name": None, "order_name": "order_name"}]
        mock_store.return_value = True
        self.assertEqual((200, "OK", None), self.trigger._payload_process(payload))

    @patch("acme2certifier.acme_srv.trigger.Trigger._certname_lookup")
    @patch("acme2certifier.acme_srv.trigger.b64_decode")
    @patch("acme2certifier.acme_srv.trigger.cert_der2pem")
    @patch("acme2certifier.acme_srv.trigger.convert_byte_to_string")
    def test_018_trigger__payload_process(
        self, mock_cobystr, mock_der2pem, mock_b64dec, mock_lookup
    ):
        """Trigger._payload_process() _certname.lookup() returned empty list"""
        payload = {"payload": "foo"}
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.trigger.cahandler = ca_handler_module.CAhandler
        self.trigger.cahandler.trigger = Mock(return_value=("error", "bundle", "raw"))
        mock_der2pem.return_value = "der2pem"
        mock_cobystr.return_value = "cert_pem"
        mock_b64dec.return_value = "b64dec"
        mock_lookup.return_value = []
        self.assertEqual(
            (400, "certificate_name lookup failed", None),
            self.trigger._payload_process(payload),
        )

    @patch("acme2certifier.acme_srv.trigger.Trigger._certificate_record_add")
    @patch("acme2certifier.acme_srv.trigger.Trigger._certname_lookup")
    @patch("acme2certifier.acme_srv.trigger.b64_decode")
    @patch("acme2certifier.acme_srv.trigger.cert_der2pem")
    @patch("acme2certifier.acme_srv.trigger.convert_byte_to_string")
    def test_019_trigger__payload_process(
        self, mock_cobystr, mock_der2pem, mock_b64dec, mock_lookup, mock_store
    ):
        """Trigger._payload_process() without certificate_name"""
        payload = {"payload": "foo"}
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.trigger.cahandler = ca_handler_module.CAhandler
        self.trigger.cahandler.trigger = Mock(return_value=("error", "bundle", "raw"))
        mock_der2pem.return_value = "der2pem"
        mock_cobystr.return_value = "cert_pem"
        mock_b64dec.return_value = "b64dec"
        mock_lookup.return_value = [
            {"cert_name": "certificate_name", "order_name": "order_name"}
        ]
        mock_store.return_value = True
        self.order.dbstore.order_update.return_value = None
        self.assertEqual((200, "OK", None), self.trigger._payload_process(payload))

    @patch("acme2certifier.acme_srv.trigger.Trigger._certname_lookup")
    @patch("acme2certifier.acme_srv.trigger.b64_decode")
    @patch("acme2certifier.acme_srv.trigger.cert_der2pem")
    @patch("acme2certifier.acme_srv.trigger.convert_byte_to_string")
    def test_020_trigger__payload_process(
        self, mock_cobystr, mock_der2pem, mock_b64dec, mock_lookup
    ):
        """Trigger._payload_process() rejects ambiguous pubkey matches"""
        payload = {"payload": "foo"}
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.trigger.cahandler = ca_handler_module.CAhandler
        self.trigger.cahandler.trigger = Mock(return_value=("error", "bundle", "raw"))
        mock_der2pem.return_value = "der2pem"
        mock_cobystr.return_value = "cert_pem"
        mock_b64dec.return_value = "b64dec"
        mock_lookup.return_value = [
            {"cert_name": "certificate_name1", "order_name": "order_name1"},
            {"cert_name": "certificate_name2", "order_name": "order_name2"},
        ]
        self.assertEqual(
            (409, "ambiguous certificate match", None),
            self.trigger._payload_process(payload),
        )

    @patch("acme2certifier.acme_srv.trigger.Trigger._certificate_record_add")
    @patch("acme2certifier.acme_srv.trigger.Trigger._certname_lookup")
    @patch("acme2certifier.acme_srv.trigger.b64_decode")
    @patch("acme2certifier.acme_srv.trigger.cert_der2pem")
    @patch("acme2certifier.acme_srv.trigger.convert_byte_to_string")
    def test_021_trigger__payload_process(
        self, mock_cobystr, mock_der2pem, mock_b64dec, mock_lookup, mock_store
    ):
        """test Trigger._payload_process - dbstore.order_update() raises an exception"""
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.trigger.cahandler = ca_handler_module.CAhandler
        self.trigger.cahandler.trigger = Mock(
            return_value=(None, "certificate", "certificate_raw")
        )
        mock_der2pem.return_value = "der2pem"
        mock_cobystr.return_value = "cert_pem"
        mock_b64dec.return_value = "b64dec"
        mock_lookup.return_value = [
            {"cert_name": "certificate_name1", "order_name": "order_name1"},
        ]
        mock_store.return_value = True
        self.trigger.dbstore.order_update.side_effect = Exception(
            "exc_trigger_order_upd"
        )
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.trigger._payload_process("payload")
        self.assertIn(
            "CRITICAL:test_a2c:Database error: failed to update order status during trigger processing: exc_trigger_order_upd",
            lcm.output,
        )

    @patch(
        "acme2certifier.acme_srv.certificate.Certificate._store_certificate_in_database"
    )
    @patch("acme2certifier.acme_srv.trigger.Trigger._certname_lookup")
    @patch("acme2certifier.acme_srv.trigger.b64_decode")
    @patch("acme2certifier.acme_srv.trigger.cert_der2pem")
    @patch("acme2certifier.acme_srv.trigger.convert_byte_to_string")
    def test_022_trigger__payload_process(
        self, mock_cobystr, mock_der2pem, mock_b64dec, mock_lookup, mock_store
    ):
        """test Trigger._payload_process - the certificate store raises an exception"""
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.trigger.cahandler = ca_handler_module.CAhandler
        self.trigger.cahandler.trigger = Mock(
            return_value=(None, "certificate", "certificate_raw")
        )
        mock_der2pem.return_value = "der2pem"
        mock_cobystr.return_value = "cert_pem"
        mock_b64dec.return_value = "b64dec"
        mock_lookup.return_value = [
            {"cert_name": "certificate_name1", "order_name": "order_name1"},
        ]
        mock_store.side_effect = Exception("exc_trigger_order_add")
        with patch.object(self.trigger, "_order_status_valid_set") as mock_valid:
            with self.assertLogs("test_a2c", level="INFO") as lcm:
                result = self.trigger._payload_process("payload")
        self.assertIn(
            "CRITICAL:test_a2c:Database error: failed to add certificate during trigger processing: exc_trigger_order_add",
            lcm.output,
        )
        # no certificate in the database, so no valid order and no OK for the ca
        self.assertEqual((500, "certificate store failed", None), result)
        mock_valid.assert_not_called()

    @patch("acme2certifier.acme_srv.trigger.load_config")
    def test_023_config_load(self, mock_load_cfg):
        """test _config_load missing ca_handler"""
        mock_load_cfg.return_value = {}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.trigger._config_load()
        self.assertIn(
            "ERROR:test_a2c:Configuration error: CAhandler configuration missing in config file",
            lcm.output,
        )
        self.assertFalse(self.trigger.enabled)

    @patch("acme2certifier.acme_srv.trigger.trigger_ca_cert_load")
    @patch("acme2certifier.acme_srv.trigger.trigger_hmac_keys_load")
    @patch("acme2certifier.acme_srv.trigger.ca_handler_load")
    @patch("acme2certifier.acme_srv.trigger.load_config")
    def test_024_config_load_trigger_enabled_with_support(
        self, mock_load_cfg, mock_ca_load, mock_keys, mock_ca_cert
    ):
        """_config_load sets enabled when config+supports_trigger+auth+ca_cert"""
        parser = configparser.ConfigParser()
        parser["Trigger"] = {"enabled": "True"}
        mock_load_cfg.return_value = parser
        mock_keys.return_value = (["k1"], False)
        mock_ca_cert.return_value = "/tmp/ca.pem"

        class _Handler:
            supports_trigger = True

        mock_ca_load.return_value = MagicMock(CAhandler=_Handler)
        self.trigger._config_load()
        self.assertTrue(self.trigger.enabled)

    @patch("acme2certifier.acme_srv.trigger.ca_handler_load")
    def test_025_resolve_trigger_endpoint_misconfig_warns(self, mock_ca_load):
        """config enabled without supports_trigger → False + warning"""
        from acme2certifier.acme_srv.trigger import resolve_trigger_endpoint

        parser = configparser.ConfigParser()
        parser["Trigger"] = {"enabled": "True"}

        class _Handler:
            pass

        mock_ca_load.return_value = MagicMock(CAhandler=_Handler)
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertFalse(
                resolve_trigger_endpoint(self.logger, parser, log_status=True)
            )
        self.assertTrue(any("supports_trigger=True" in line for line in lcm.output))

    def test_026_resolve_trigger_endpoint_default_off(self):
        """absent [Trigger] → False"""
        from acme2certifier.acme_srv.trigger import resolve_trigger_endpoint

        parser = configparser.ConfigParser()
        self.assertFalse(
            resolve_trigger_endpoint(self.logger, parser, log_status=False)
        )

    @patch("acme2certifier.acme_srv.trigger.Trigger._config_load")
    def test_027__enter__(self, mock_cfg):
        """test enter"""
        mock_cfg.return_value = True
        self.trigger.__enter__()
        self.assertTrue(mock_cfg.called)

    @patch("acme2certifier.acme_srv.trigger.load_config")
    def test_028_config_load(self, mock_load_cfg):
        """test _config_load empty config"""
        parser = configparser.ConfigParser()
        # parser['Account'] = {'foo': 'bar'}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.trigger._config_load()
        self.assertFalse(self.trigger.tnauthlist_support)
        self.assertIn(
            "ERROR:test_a2c:Configuration error: CAhandler configuration missing in config file",
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.trigger.load_config")
    def test_029_config_load(self, mock_load_cfg):
        """test _config_load bogus ca_handler"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"handler_file": "foo"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.trigger._config_load()
        self.assertIn(
            "CRITICAL:test_a2c:Loading CAhandler configured in [CAhandler] failed with err: Cannot load module 'CAhandler' from 'foo'",
            lcm.output,
        )

    @patch("importlib.import_module")
    @patch("acme2certifier.acme_srv.trigger.load_config")
    def test_030_config_load(self, mock_load_cfg, mock_imp):
        """test _config_load missing ca_handler"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"handler_file": "foo"}
        mock_load_cfg.return_value = parser
        mock_imp.return_value = Mock()
        self.trigger._config_load()
        self.assertTrue(self.trigger.cahandler)

    @patch("importlib.import_module")
    @patch("acme2certifier.acme_srv.trigger.load_config")
    def test_031_config_load(self, mock_load_cfg, mock_imp):
        """test _config_load missing ca_handler"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        mock_imp.return_value = Mock()
        self.trigger._config_load()
        self.assertTrue(self.trigger.cahandler)

    @patch("acme2certifier.acme_srv.trigger.load_config")
    def test_032_config_load(self, mock_load_cfg):
        """test _config_load empty config"""
        parser = configparser.ConfigParser()
        parser["Order"] = {"tnauthlist_support": False}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.trigger._config_load()
        self.assertFalse(self.trigger.tnauthlist_support)

    @patch("acme2certifier.acme_srv.trigger.load_config")
    def test_033_config_load(self, mock_load_cfg):
        """test _config_load empty config"""
        parser = configparser.ConfigParser()
        parser["Order"] = {"tnauthlist_support": True}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.trigger._config_load()
        self.assertTrue(self.trigger.tnauthlist_support)

    @patch("acme2certifier.acme_srv.trigger.ca_handler_load")
    @patch("acme2certifier.acme_srv.trigger.load_config")
    def test_034_config_load(self, mock_load_cfg, mock_cahandler_load):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["Foo"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        mock_cahandler_load.return_value = "foo"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.trigger._config_load()
        self.assertIn(
            "CRITICAL:test_a2c:Failed to load CA handler module: 'str' object has no attribute 'CAhandler'",
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.trigger.ca_handler_load")
    @patch("acme2certifier.acme_srv.trigger.load_config")
    def test_035_config_load(self, mock_load_cfg, mock_cahandler_load):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["Foo"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.trigger._config_load()
        self.assertTrue(self.trigger.cahandler)

    def test_036_trigger_config_enabled_dict_fallback(self):
        """trigger_config_enabled() handles dict-style configs"""
        from acme2certifier.acme_srv.trigger import trigger_config_enabled

        self.assertTrue(trigger_config_enabled({"Trigger": {"enabled": "on"}}))

    @patch("acme2certifier.acme_srv.trigger.ca_handler_load")
    def test_037_resolve_trigger_endpoint_handler_missing(self, mock_cahandler_load):
        """resolve_trigger_endpoint() logs warning when handler missing"""
        from acme2certifier.acme_srv.trigger import resolve_trigger_endpoint

        mock_cahandler_load.return_value = object()
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertFalse(
                resolve_trigger_endpoint(
                    self.logger,
                    {"Trigger": {"enabled": "true"}},
                    log_status=True,
                )
            )
        self.assertTrue(
            any(
                "Trigger enabled in config but CA handler could not be loaded" in line
                for line in lcm.output
            )
        )

    @patch("acme2certifier.acme_srv.trigger.trigger_ca_cert_load")
    @patch("acme2certifier.acme_srv.trigger.trigger_hmac_keys_load")
    @patch("acme2certifier.acme_srv.trigger.ca_handler_load")
    def test_038_resolve_trigger_endpoint_enabled(
        self, mock_cahandler_load, mock_keys, mock_ca_cert
    ):
        """resolve_trigger_endpoint() logs info when endpoint enabled"""
        from acme2certifier.acme_srv.trigger import resolve_trigger_endpoint

        cahandler_cls = type("FakeCAhandler", (), {"supports_trigger": True})
        mock_cahandler_load.return_value = SimpleNamespace(CAhandler=cahandler_cls)
        mock_keys.return_value = (["k1", "k2"], False)
        mock_ca_cert.return_value = "/tmp/ca.pem"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertTrue(
                resolve_trigger_endpoint(
                    self.logger,
                    {"Trigger": {"enabled": "true"}},
                    log_status=True,
                )
            )
        self.assertTrue(
            any("Trigger HTTP endpoint enabled" in line for line in lcm.output)
        )

    def test_039_parse_hmac_missing_signature(self):
        """parse() returns 403 when HMAC required and signature missing"""
        self.trigger.auth_disabled = False
        self.trigger.hmac_keys = ["secret"]
        result = self.trigger.parse(b'{"payload":"Zm9v"}', headers={})
        self.assertEqual(403, result["code"])
        self.assertEqual("trigger authentication failed", result["data"]["detail"])

    def test_040_parse_hmac_wrong_signature(self):
        """parse() returns 403 for wrong HMAC"""
        self.trigger.auth_disabled = False
        self.trigger.hmac_keys = ["secret"]
        body = b'{"payload":"Zm9v"}'
        result = self.trigger.parse(
            body, headers={"HTTP_X_A2C_TRIGGER_SIGNATURE": "00" * 32}
        )
        self.assertEqual(403, result["code"])

    def test_041_parse_hmac_accepts_any_configured_key(self):
        """parse() accepts HMAC from any key in hmac_keys list"""
        import hashlib
        import hmac as hm

        self.trigger.auth_disabled = False
        self.trigger.hmac_keys = ["new-key", "old-key"]
        body = b'{"payload":"Zm9v"}'
        sig = hm.new(b"old-key", body, hashlib.sha256).hexdigest()
        with patch.object(
            self.trigger, "_payload_process", return_value=(200, "OK", None)
        ):
            result = self.trigger.parse(
                body, headers={"HTTP_X_A2C_TRIGGER_SIGNATURE": sig}
            )
        self.assertEqual(200, result["code"])

    @patch("acme2certifier.acme_srv.helpers.trigger_auth.security_disable_acknowledged")
    def test_042_auth_disable_requires_gate(self, mock_ack):
        """auth_disable without gate keeps auth on"""
        from acme2certifier.acme_srv.helpers.trigger_auth import trigger_hmac_keys_load

        mock_ack.return_value = False
        parser = configparser.ConfigParser()
        parser["Trigger"] = {
            "hmac_keys": '["k1"]',
            "auth_disable": "True",
        }
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            keys, disabled = trigger_hmac_keys_load(self.logger, parser)
        self.assertEqual(["k1"], keys)
        self.assertFalse(disabled)
        self.assertTrue(
            any("auth_disable is set but ignored" in line for line in lcm.output)
        )

    @patch("acme2certifier.acme_srv.helpers.trigger_auth.security_disable_acknowledged")
    def test_043_auth_disable_with_gate(self, mock_ack):
        """auth_disable with gate disables HMAC"""
        from acme2certifier.acme_srv.helpers.trigger_auth import trigger_hmac_keys_load

        mock_ack.return_value = True
        parser = configparser.ConfigParser()
        parser["Trigger"] = {"auth_disable": "True"}
        with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
            _keys, disabled = trigger_hmac_keys_load(self.logger, parser)
        self.assertTrue(disabled)
        self.assertTrue(any("auth_disable" in line for line in lcm.output))

    def test_044_cert_store_rejects_failed_chain_verify(self):
        """_cert_store rejects when ca_cert chain verify fails"""
        self._chain_verify_patcher.stop()
        with patch(
            "acme2certifier.acme_srv.trigger.trigger_cert_chain_verify",
            return_value=False,
        ):
            code, message, _detail = self.trigger._cert_store(
                "bundle",
                "raw",
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            )
        self.assertEqual(400, code)
        self.assertEqual("certificate verification failed", message)
        self._chain_verify_patcher = patch(
            "acme2certifier.acme_srv.trigger.trigger_cert_chain_verify",
            return_value=True,
        )
        self._chain_verify_patcher.start()

    def test_045_trigger_hmac_keys_file_json(self):
        """hmac_keys_file JSON list is loaded"""
        import tempfile
        import os
        from acme2certifier.acme_srv.helpers.trigger_auth import trigger_hmac_keys_load

        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write('["file-key-1", "file-key-2"]\n')
            path = handle.name
        try:
            parser = configparser.ConfigParser()
            parser["Trigger"] = {"hmac_keys_file": path}
            keys, disabled = trigger_hmac_keys_load(self.logger, parser)
            self.assertEqual(["file-key-1", "file-key-2"], keys)
            self.assertFalse(disabled)
        finally:
            os.unlink(path)

    def test_046_trigger_signature_from_headers_variants(self):
        """header extraction covers META keys and case-insensitive fallback"""
        from acme2certifier.acme_srv.helpers.trigger_auth import (
            trigger_signature_from_headers,
        )

        self.assertIsNone(trigger_signature_from_headers(None))
        self.assertIsNone(trigger_signature_from_headers({}))
        self.assertEqual(
            "abc",
            trigger_signature_from_headers({"X-A2C-Trigger-Signature": " abc "}),
        )
        self.assertEqual(
            "def",
            trigger_signature_from_headers({"x-a2c-trigger-signature": "def"}),
        )
        self.assertEqual(
            "ghi",
            trigger_signature_from_headers({"X_A2C_Trigger_Signature": " ghi "}),
        )
        self.assertIsNone(
            trigger_signature_from_headers({"x-a2c-trigger-signature": ""})
        )
        self.assertIsNone(
            trigger_signature_from_headers({"X_A2C_Trigger_Signature": ""})
        )
        self.assertIsNone(trigger_signature_from_headers({"Other": "x"}))

    def test_047_normalize_and_load_keys_file_line_and_empty(self):
        """_load_keys_from_file handles empty, line format, comments, bad JSON list"""
        import tempfile
        import os
        from acme2certifier.acme_srv.helpers.trigger_auth import (
            _load_keys_from_file,
            _normalize_key_list,
        )

        self.assertEqual([], _normalize_key_list([None, "  "]))
        self.assertEqual(["a", "a"], _normalize_key_list([None, "  ", "a", "a"]))
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write("\n")
            empty_path = handle.name
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write("# comment\nkey-one\n\nkey-two\n")
            line_path = handle.name
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write("[1, 2]\n")
            array_path = handle.name
        try:
            self.assertEqual([], _load_keys_from_file(self.logger, empty_path))
            self.assertEqual(
                ["key-one", "key-two"],
                _load_keys_from_file(self.logger, line_path),
            )
            with patch(
                "acme2certifier.acme_srv.helpers.trigger_auth.json.loads",
                return_value={"not": "list"},
            ):
                with self.assertRaises(ValueError):
                    _load_keys_from_file(self.logger, array_path)
        finally:
            os.unlink(empty_path)
            os.unlink(line_path)
            os.unlink(array_path)

    def test_048_hmac_keys_load_parse_errors_and_missing_file(self):
        """hmac_keys parse errors and missing hmac_keys_file are logged"""
        import configparser
        from acme2certifier.acme_srv.helpers.trigger_auth import trigger_hmac_keys_load

        parser = configparser.ConfigParser()
        parser["Trigger"] = {"hmac_keys": '{"not":"list"}'}
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            keys, disabled = trigger_hmac_keys_load(self.logger, parser)
        self.assertEqual([], keys)
        self.assertFalse(disabled)
        self.assertTrue(
            any("Failed to parse [Trigger] hmac_keys" in x for x in lcm.output)
        )

        parser2 = configparser.ConfigParser()
        parser2["Trigger"] = {"hmac_keys_file": "/no/such/trigger_keys.json"}
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            keys, _disabled = trigger_hmac_keys_load(self.logger, parser2)
        self.assertEqual([], keys)
        self.assertTrue(any("hmac_keys_file" in x for x in lcm.output))

    def test_049_hmac_keys_load_file_read_error_and_dict_config(self):
        """hmac_keys_file load exception and plain-dict config path"""
        import tempfile
        import os
        from acme2certifier.acme_srv.helpers.trigger_auth import trigger_hmac_keys_load

        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write('["ok"]\n')
            path = handle.name
        try:
            with patch(
                "acme2certifier.acme_srv.helpers.trigger_auth._load_keys_from_file",
                side_effect=OSError("boom"),
            ):
                parser = configparser.ConfigParser()
                parser["Trigger"] = {"hmac_keys_file": path}
                with self.assertLogs("test_a2c", level="ERROR") as lcm:
                    keys, _d = trigger_hmac_keys_load(self.logger, parser)
                self.assertEqual([], keys)
                self.assertTrue(
                    any(
                        "Failed to load [Trigger] hmac_keys_file" in x
                        for x in lcm.output
                    )
                )
        finally:
            os.unlink(path)

        keys, disabled = trigger_hmac_keys_load(
            self.logger, {"Trigger": {"hmac_keys": '["dict-key"]'}}
        )
        self.assertEqual(["dict-key"], keys)
        self.assertFalse(disabled)
        self.assertEqual(
            ([], False), trigger_hmac_keys_load(self.logger, {"Other": {}})
        )

    def test_050_hmac_keys_getboolean_exception(self):
        """auth_disable getboolean exception falls back to False"""
        from acme2certifier.acme_srv.helpers.trigger_auth import trigger_hmac_keys_load

        class _BrokenBool(configparser.ConfigParser):
            def getboolean(self, section, option, **kwargs):
                raise ValueError("bad bool")

        parser = _BrokenBool()
        parser["Trigger"] = {"hmac_keys": '["k"]', "auth_disable": "maybe"}
        keys, disabled = trigger_hmac_keys_load(self.logger, parser)
        self.assertEqual(["k"], keys)
        self.assertFalse(disabled)

    def test_051_ca_cert_load_paths(self):
        """trigger_ca_cert_load covers missing get, missing file, success"""
        import tempfile
        import os
        from acme2certifier.acme_srv.helpers.trigger_auth import trigger_ca_cert_load

        self.assertIsNone(trigger_ca_cert_load(self.logger, object()))
        self.assertIsNone(trigger_ca_cert_load(self.logger, {"Trigger": {}}))
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.assertIsNone(
                trigger_ca_cert_load(
                    self.logger, {"Trigger": {"ca_cert": "/missing/ca.pem"}}
                )
            )
        self.assertTrue(any("[Trigger] ca_cert" in x for x in lcm.output))
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write(
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
            )
            path = handle.name
        try:
            parser = configparser.ConfigParser()
            parser["Trigger"] = {"ca_cert": path}
            self.assertEqual(path, trigger_ca_cert_load(self.logger, parser))
        finally:
            os.unlink(path)

    def test_052_hmac_verify_edge_cases(self):
        """trigger_hmac_verify rejects bad input and accepts matching key"""
        import hashlib
        import hmac as hm
        from acme2certifier.acme_srv.helpers.trigger_auth import trigger_hmac_verify

        body = b"payload"
        self.assertFalse(trigger_hmac_verify(body, None, ["k"]))
        self.assertFalse(trigger_hmac_verify(body, "ab", []))
        self.assertFalse(trigger_hmac_verify(None, "ab", ["k"]))
        self.assertFalse(trigger_hmac_verify(body, "zz", ["k"]))
        sig = hm.new(b"secret", body, hashlib.sha256).hexdigest()
        self.assertTrue(trigger_hmac_verify(body, sig, ["wrong", "secret"]))
        self.assertFalse(trigger_hmac_verify(body, sig, ["wrong"]))

    def test_053_verify_signed_by_branches(self):
        """_verify_signed_by covers issuer mismatch, RSA ok, EC path, failures"""
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa, ec
        from cryptography.x509.oid import NameOID
        from acme2certifier.acme_srv.helpers.trigger_auth import _verify_signed_by

        def _name(cn):
            return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

        ca_key = rsa.generate_private_key(65537, 2048)
        ee_key = rsa.generate_private_key(65537, 2048)
        ca = (
            x509.CertificateBuilder()
            .subject_name(_name("ca"))
            .issuer_name(_name("ca"))
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(
                datetime.datetime.now(datetime.timezone.utc)
                - datetime.timedelta(days=1)
            )
            .not_valid_after(
                datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(days=1)
            )
            .sign(ca_key, hashes.SHA256())
        )
        leaf = (
            x509.CertificateBuilder()
            .subject_name(_name("ee"))
            .issuer_name(_name("ca"))
            .public_key(ee_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(
                datetime.datetime.now(datetime.timezone.utc)
                - datetime.timedelta(days=1)
            )
            .not_valid_after(
                datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(days=1)
            )
            .sign(ca_key, hashes.SHA256())
        )
        self.assertTrue(_verify_signed_by(leaf, ca))
        self.assertFalse(_verify_signed_by(leaf, leaf))

        leaf_bad = MagicMock()
        leaf_bad.issuer = ca.subject
        leaf_bad.signature_hash_algorithm = None
        self.assertFalse(_verify_signed_by(leaf_bad, ca))

        ec_ca_key = ec.generate_private_key(ec.SECP256R1())
        ec_ee_key = ec.generate_private_key(ec.SECP256R1())
        ec_ca = (
            x509.CertificateBuilder()
            .subject_name(_name("ecca"))
            .issuer_name(_name("ecca"))
            .public_key(ec_ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(
                datetime.datetime.now(datetime.timezone.utc)
                - datetime.timedelta(days=1)
            )
            .not_valid_after(
                datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(days=1)
            )
            .sign(ec_ca_key, hashes.SHA256())
        )
        ec_leaf = (
            x509.CertificateBuilder()
            .subject_name(_name("ecee"))
            .issuer_name(_name("ecca"))
            .public_key(ec_ee_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(
                datetime.datetime.now(datetime.timezone.utc)
                - datetime.timedelta(days=1)
            )
            .not_valid_after(
                datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(days=1)
            )
            .sign(ec_ca_key, hashes.SHA256())
        )
        self.assertTrue(_verify_signed_by(ec_leaf, ec_ca))

        # wrong key type falls through
        weird_issuer = MagicMock()
        weird_issuer.subject = leaf.issuer
        weird_issuer.public_key.return_value = object()
        self.assertFalse(_verify_signed_by(leaf, weird_issuer))

        # verify exception path
        bad_issuer = MagicMock()
        bad_issuer.subject = leaf.issuer
        bad_rsa = MagicMock(spec=rsa.RSAPublicKey)
        bad_rsa.verify.side_effect = Exception("sig")
        bad_issuer.public_key.return_value = bad_rsa
        self.assertFalse(_verify_signed_by(leaf, bad_issuer))

    def test_054_cert_chain_verify_success_and_failures(self):
        """trigger_cert_chain_verify success, load fail, empty trust, bad bundle, no trust"""
        import datetime
        import tempfile
        import os
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from acme2certifier.acme_srv.helpers.trigger_auth import (
            trigger_cert_chain_verify,
        )

        def _name(cn):
            return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

        def _build(subject, issuer_name, key, issuer_key, ca=False):
            return (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer_name)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(
                    datetime.datetime.now(datetime.timezone.utc)
                    - datetime.timedelta(days=1)
                )
                .not_valid_after(
                    datetime.datetime.now(datetime.timezone.utc)
                    + datetime.timedelta(days=1)
                )
                .add_extension(
                    x509.BasicConstraints(ca=ca, path_length=None), critical=True
                )
                .sign(issuer_key, hashes.SHA256())
            )

        ik = rsa.generate_private_key(65537, 2048)
        inter = _build(_name("inter"), _name("inter"), ik, ik, ca=True)
        lk = rsa.generate_private_key(65537, 2048)
        leaf = _build(_name("leaf"), _name("inter"), lk, ik, ca=False)
        tk = rsa.generate_private_key(65537, 2048)
        trust_other = _build(_name("trust"), _name("trust"), tk, tk, ca=True)

        leaf_pem = leaf.public_bytes(serialization.Encoding.PEM).decode()
        inter_pem = inter.public_bytes(serialization.Encoding.PEM).decode()
        other_pem = trust_other.public_bytes(serialization.Encoding.PEM).decode()
        bundle = leaf_pem + inter_pem

        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.assertFalse(
                trigger_cert_chain_verify(self.logger, "not-a-cert", None, "/no/ca.pem")
            )
        self.assertTrue(any("Failed to load leaf or ca_cert" in x for x in lcm.output))

        with tempfile.NamedTemporaryFile("wb", delete=False) as handle:
            handle.write(b"")
            empty_path = handle.name
        try:
            with (
                patch(
                    "acme2certifier.acme_srv.helpers.trigger_auth.x509.load_pem_x509_certificates",
                    return_value=[],
                ),
                patch(
                    "acme2certifier.acme_srv.helpers.trigger_auth.x509.load_pem_x509_certificate",
                    return_value=leaf,
                ),
            ):
                with self.assertLogs("test_a2c", level="ERROR") as lcm:
                    self.assertFalse(
                        trigger_cert_chain_verify(
                            self.logger, leaf_pem, None, empty_path
                        )
                    )
                self.assertTrue(any("No certificates found" in x for x in lcm.output))
        finally:
            os.unlink(empty_path)

        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write(inter_pem)
            trust_path = handle.name
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write(other_pem)
            other_path = handle.name
        try:
            self.assertTrue(
                trigger_cert_chain_verify(self.logger, leaf_pem, bundle, trust_path)
            )
            # bytes leaf / bytes bundle
            self.assertTrue(
                trigger_cert_chain_verify(
                    self.logger,
                    leaf_pem.encode(),
                    bundle.encode(),
                    trust_path,
                )
            )
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertFalse(
                    trigger_cert_chain_verify(
                        self.logger, leaf_pem, "not-pem-bundle", other_path
                    )
                )
            self.assertTrue(
                any("Could not parse trigger cert_bundle" in x for x in lcm.output)
            )
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertFalse(
                    trigger_cert_chain_verify(self.logger, leaf_pem, None, other_path)
                )
            self.assertTrue(any("no issuer for leaf/cert" in x for x in lcm.output))
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertFalse(
                    trigger_cert_chain_verify(self.logger, leaf_pem, bundle, other_path)
                )
            self.assertTrue(any("trust anchor not reached" in x for x in lcm.output))
            # 20 bundle certificates reach the walk, 21 are refused ahead of it
            with patch(
                "acme2certifier.acme_srv.helpers.trigger_auth._walk_cert_chain_to_trust",
                return_value=True,
            ) as mock_walk:
                self.assertTrue(
                    trigger_cert_chain_verify(
                        self.logger, leaf_pem, leaf_pem + other_pem * 20, trust_path
                    )
                )
                self.assertTrue(mock_walk.called)
                mock_walk.reset_mock()
                with self.assertLogs("test_a2c", level="WARNING") as lcm:
                    self.assertFalse(
                        trigger_cert_chain_verify(
                            self.logger, leaf_pem, leaf_pem + other_pem * 21, trust_path
                        )
                    )
                self.assertTrue(
                    any("cert_bundle has 21 certificates" in x for x in lcm.output)
                )
                self.assertFalse(mock_walk.called)
        finally:
            os.unlink(trust_path)
            os.unlink(other_path)

    @patch("acme2certifier.acme_srv.trigger.trigger_ca_cert_load")
    @patch("acme2certifier.acme_srv.trigger.trigger_hmac_keys_load")
    @patch("acme2certifier.acme_srv.trigger.ca_handler_load")
    def test_055_resolve_trigger_missing_ca_cert(
        self, mock_cahandler_load, mock_keys, mock_ca_cert
    ):
        """resolve_trigger_endpoint errors when ca_cert missing"""
        from acme2certifier.acme_srv.trigger import resolve_trigger_endpoint

        cahandler_cls = type("FakeCAhandler", (), {"supports_trigger": True})
        mock_cahandler_load.return_value = SimpleNamespace(CAhandler=cahandler_cls)
        mock_keys.return_value = (["k"], False)
        mock_ca_cert.return_value = None
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.assertFalse(
                resolve_trigger_endpoint(
                    self.logger,
                    {"Trigger": {"enabled": "true"}},
                    log_status=True,
                )
            )
        self.assertTrue(any("ca_cert is missing" in x for x in lcm.output))

    @patch("acme2certifier.acme_srv.trigger.trigger_ca_cert_load")
    @patch("acme2certifier.acme_srv.trigger.trigger_hmac_keys_load")
    @patch("acme2certifier.acme_srv.trigger.ca_handler_load")
    def test_056_resolve_trigger_missing_hmac_keys(
        self, mock_cahandler_load, mock_keys, mock_ca_cert
    ):
        """resolve_trigger_endpoint errors when hmac keys missing"""
        from acme2certifier.acme_srv.trigger import resolve_trigger_endpoint

        cahandler_cls = type("FakeCAhandler", (), {"supports_trigger": True})
        mock_cahandler_load.return_value = SimpleNamespace(CAhandler=cahandler_cls)
        mock_keys.return_value = ([], False)
        mock_ca_cert.return_value = "/tmp/ca.pem"
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.assertFalse(
                resolve_trigger_endpoint(
                    self.logger,
                    {"Trigger": {"enabled": "true"}},
                    log_status=True,
                )
            )
        self.assertTrue(any("no hmac_keys" in x for x in lcm.output))

    def test_057_cert_store_missing_ca_cert(self):
        """_cert_store errors when ca_cert unset"""
        self.trigger.ca_cert = None
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            code, message, _detail = self.trigger._cert_store("b", "r", "pem")
        self.assertEqual(400, code)
        self.assertEqual("certificate verification failed", message)
        self.assertTrue(any("ca_cert not configured" in x for x in lcm.output))

    def test_058_trigger_section_present_no_contains(self):
        """_trigger_section_present is False when config has no section API"""
        from acme2certifier.acme_srv.helpers.trigger_auth import (
            _trigger_section_present,
        )

        self.assertFalse(_trigger_section_present(object()))

    def test_059_trigger_option_get_non_callable_get(self):
        """_trigger_option_get returns fallback when get is not callable"""
        from acme2certifier.acme_srv.helpers.trigger_auth import _trigger_option_get

        class NoGet:
            get = "not-callable"

        self.assertEqual("fb", _trigger_option_get(NoGet(), "hmac_keys", fallback="fb"))

    def test_060_cahandler_class_load_none_module(self):
        """_cahandler_class_load returns None when ca_handler_load yields None"""
        from acme2certifier.acme_srv.trigger import _cahandler_class_load

        with patch(
            "acme2certifier.acme_srv.trigger.ca_handler_load", return_value=None
        ):
            self.assertIsNone(_cahandler_class_load(self.logger, {}))

    def test_061_payload_process_rewrites_bundle(self):
        """trigger stores the rewritten chain"""
        from acme2certifier.acme_srv.helpers.cahandler_registry import BoundCAHandler

        payload = {"payload": "foo"}
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        ca_handler_module.CAhandler.trigger = Mock(return_value=(None, "bundle", "raw"))
        self.trigger.cahandler = BoundCAHandler(
            ca_handler_module.CAhandler,
            "CAhandler",
            "default",
            cert_chain_skip_list=["aa"],
        )
        with (
            patch.object(
                self.trigger.cahandler,
                "cert_chain_rewrite",
                return_value=(None, "rewritten"),
            ) as mock_rewrite,
            patch.object(
                self.trigger, "_cert_store", return_value=(200, "OK", None)
            ) as mock_store,
            patch("acme2certifier.acme_srv.trigger.b64_decode", return_value=b"raw"),
            patch("acme2certifier.acme_srv.trigger.cert_der2pem", return_value=b"pem"),
            patch(
                "acme2certifier.acme_srv.trigger.convert_byte_to_string",
                return_value="pem",
            ),
        ):
            self.assertEqual((200, "OK", None), self.trigger._payload_process(payload))
        mock_rewrite.assert_called_once_with(self.trigger.logger, "bundle")
        mock_store.assert_called_once_with("rewritten", "raw", "pem")

    def test_062_payload_process_rewrite_failure(self):
        """trigger rewrite failure does not store"""
        from acme2certifier.acme_srv.helpers.cahandler_registry import BoundCAHandler

        payload = {"payload": "foo"}
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        ca_handler_module.CAhandler.trigger = Mock(return_value=(None, "bundle", "raw"))
        self.trigger.cahandler = BoundCAHandler(
            ca_handler_module.CAhandler,
            "CAhandler",
            "default",
            cert_chain_skip_list_error="Configuration error: skip",
        )
        with (
            patch.object(self.trigger, "_cert_store") as mock_store,
            patch("acme2certifier.acme_srv.trigger.b64_decode", return_value=b"raw"),
            patch("acme2certifier.acme_srv.trigger.cert_der2pem", return_value=b"pem"),
            patch(
                "acme2certifier.acme_srv.trigger.convert_byte_to_string",
                return_value="pem",
            ),
        ):
            self.assertEqual(
                (400, "Configuration error: skip", None),
                self.trigger._payload_process(payload),
            )
        mock_store.assert_not_called()

    def test_063_payload_process_eab_overlay_error(self):
        """invalid kid-profile overlay fails closed and does not store"""
        from acme2certifier.acme_srv.helpers.cahandler_registry import BoundCAHandler

        payload = {"payload": "foo"}
        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        ca_handler_module.CAhandler.trigger = Mock(return_value=(None, "bundle", "raw"))
        self.trigger.cahandler = BoundCAHandler(
            ca_handler_module.CAhandler,
            "CAhandler",
            "default",
        )
        self.trigger.eab_profiling = True
        self.trigger.eab_handler_class = Mock()
        with (
            patch.object(
                self.trigger, "_eab_processing_csr", return_value=("csr", "certname")
            ),
            patch.object(
                self.trigger,
                "_eab_cahandler_profile",
                return_value={"cert_chain_skip_list": "nope"},
            ),
            patch.object(
                self.trigger.cahandler,
                "eab_chain_overlay",
                return_value=("Configuration error: skip", self.trigger.cahandler),
            ) as mock_overlay,
            patch.object(self.trigger, "_cert_store") as mock_store,
            patch("acme2certifier.acme_srv.trigger.b64_decode", return_value=b"raw"),
            patch("acme2certifier.acme_srv.trigger.cert_der2pem", return_value=b"pem"),
            patch(
                "acme2certifier.acme_srv.trigger.convert_byte_to_string",
                return_value="pem",
            ),
        ):
            self.assertEqual(
                (400, "Configuration error: skip", None),
                self.trigger._payload_process(payload),
            )
        mock_overlay.assert_called_once()
        mock_store.assert_not_called()

    def test_064_eab_cahandler_profile_disabled(self):
        """profiling off skips the EAB lookup"""
        self.trigger.eab_profiling = False
        self.trigger.eab_handler_class = Mock()
        self.assertEqual({}, self.trigger._eab_cahandler_profile("csr"))

    def test_065_eab_cahandler_profile_get(self):
        """kid cahandler profile is returned from the EAB handler"""
        handler = MagicMock()
        handler.eab_profile_get.return_value = {"cert_chain_skip_list": ["aa"]}
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = handler
        self.trigger.eab_profiling = True
        self.trigger.eab_handler_class = eab_cls
        self.assertEqual(
            {"cert_chain_skip_list": ["aa"]},
            self.trigger._eab_cahandler_profile("csr"),
        )

    def test_066_eab_cahandler_profile_get_none(self):
        """None from eab_profile_get becomes an empty dict"""
        handler = MagicMock()
        handler.eab_profile_get.return_value = None
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = handler
        self.trigger.eab_profiling = True
        self.trigger.eab_handler_class = eab_cls
        self.assertEqual({}, self.trigger._eab_cahandler_profile("csr"))

    def test_067_eab_cahandler_profile_without_get(self):
        """handler without eab_profile_get yields an empty dict"""

        class _Handler:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        self.trigger.eab_profiling = True
        self.trigger.eab_handler_class = MagicMock(return_value=_Handler())
        self.assertEqual({}, self.trigger._eab_cahandler_profile("csr"))

    def test_068_eab_cahandler_profile_exception(self):
        """EAB lookup failures are warned and ignored"""
        self.trigger.eab_profiling = True
        self.trigger.eab_handler_class = MagicMock(side_effect=RuntimeError("eab down"))
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertEqual({}, self.trigger._eab_cahandler_profile("csr"))
        self.assertIn(
            "WARNING:test_a2c:Failed to look up EAB cahandler profile: eab down",
            lcm.output,
        )

    def test_069_eab_processing_csr_disabled(self):
        """profiling off does not look up a processing CSR"""
        self.trigger.eab_profiling = False
        self.trigger.eab_handler_class = Mock()
        self.assertEqual((None, None), self.trigger._eab_processing_csr("pem"))

    def test_070_eab_processing_csr_unique(self):
        """a unique processing-order match returns its CSR and certificate name"""
        self.trigger.eab_profiling = True
        self.trigger.eab_handler_class = Mock()
        with patch.object(
            self.trigger,
            "_certname_lookup",
            return_value=[{"csr": "csr1", "cert_name": "cert1"}],
        ):
            self.assertEqual(("csr1", "cert1"), self.trigger._eab_processing_csr("pem"))

    def test_071_eab_processing_csr_ambiguous(self):
        """non-unique matches do not return a CSR"""
        self.trigger.eab_profiling = True
        self.trigger.eab_handler_class = Mock()
        with patch.object(
            self.trigger,
            "_certname_lookup",
            return_value=[{"csr": "a"}, {"csr": "b"}],
        ):
            self.assertEqual((None, None), self.trigger._eab_processing_csr("pem"))

    @patch("importlib.import_module")
    @patch("acme2certifier.acme_srv.trigger.csr_pubkey_get")
    @patch("acme2certifier.acme_srv.certificate.Certificate.certlist_search")
    @patch("acme2certifier.acme_srv.trigger.cert_pubkey_get")
    def test_072_trigger__certname_lookup(
        self, mock_cert_pub, mock_search_list, mock_csr_pub, mock_import
    ) -> None:
        """trigger._certname_lookup() skips a csr whose public key cannot be read"""
        mock_cert_pub.return_value = "foo"
        mock_csr_pub.side_effect = [Exception("Unknown key type"), "foo"]
        mock_search_list.return_value = [
            {"csr": "badcsr", "name": "bad_name", "order__name": "bad_order"},
            {"csr": "csr", "name": "cert_name", "order__name": "order_name"},
        ]
        mock_import.return_value = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertEqual(
                [
                    {
                        "cert_name": "cert_name",
                        "order_name": "order_name",
                        "csr": "csr",
                    }
                ],
                self.trigger._certname_lookup("cert_pem"),
            )
        self.assertIn(
            "WARNING:test_a2c:Skipping certificate bad_name (order=bad_order): public key of csr cannot be read: Unknown key type",
            lcm.output,
        )

    @patch("importlib.import_module")
    @patch("acme2certifier.acme_srv.certificate.Certificate.certlist_search")
    @patch("acme2certifier.acme_srv.trigger.cert_pubkey_get")
    def test_073_trigger__certname_lookup(
        self, mock_cert_pub, mock_search_list, mock_import
    ) -> None:
        """trigger._certname_lookup() skips a genuine csr carrying an unknown key type"""
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from acme2certifier.acme_srv.helper import b64_encode, csr_pubkey_get

        key = ec.generate_private_key(ec.SECP256R1())
        csr_der = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([]))
            .sign(key, hashes.SHA256())
            .public_bytes(serialization.Encoding.DER)
        )
        csr = b64_encode(self.logger, csr_der)
        # same request, key algorithm id-ecPublicKey (1.2.840.10045.2.1)
        # swapped for the unassigned 1.2.840.10045.2.9
        badcsr = b64_encode(
            self.logger,
            csr_der.replace(
                bytes.fromhex("06072a8648ce3d0201"),
                bytes.fromhex("06072a8648ce3d0209"),
            ),
        )
        mock_cert_pub.return_value = csr_pubkey_get(self.logger, csr)
        mock_search_list.return_value = [
            {"csr": badcsr, "name": "bad_name", "order__name": "bad_order"},
            {"csr": csr, "name": "cert_name", "order__name": "order_name"},
        ]
        mock_import.return_value = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertEqual(
                [
                    {
                        "cert_name": "cert_name",
                        "order_name": "order_name",
                        "csr": csr,
                    }
                ],
                self.trigger._certname_lookup("cert_pem"),
            )
        self.assertIn(
            "WARNING:test_a2c:Skipping certificate bad_name (order=bad_order): public key of csr cannot be read: Unknown key type: 1.2.840.10045.2.9",
            lcm.output,
        )

    def test_074_eab_cahandler_profile_certificate_bound(self):
        """the kid lookup runs bound to the matched certificate name"""
        from acme2certifier.acme_srv.helpers.config import enrollment_certificate_get

        handler = MagicMock()
        handler.eab_profile_get.side_effect = lambda _csr: {
            "bound": enrollment_certificate_get()
        }
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = handler
        self.trigger.eab_profiling = True
        self.trigger.eab_handler_class = eab_cls
        self.assertEqual(
            {"bound": "cert1"}, self.trigger._eab_cahandler_profile("csr", "cert1")
        )
        self.assertIsNone(enrollment_certificate_get())

    def test_075_eab_cahandler_profile_lookup_failed(self):
        """A failed kid lookup is not turned into an empty chain profile."""
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        handler = MagicMock()
        handler.eab_profile_get.side_effect = EabProfileLookupError(
            "eab_kid lookup failed for csr"
        )
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = handler
        self.trigger.eab_profiling = True
        self.trigger.eab_handler_class = eab_cls
        with self.assertRaises(EabProfileLookupError):
            self.trigger._eab_cahandler_profile("csr", "cert1")
        from acme2certifier.acme_srv.helpers.config import enrollment_certificate_get

        self.assertIsNone(enrollment_certificate_get())

    def test_076_cert_bundle_rewrite_eab_lookup_failed(self):
        """EAB profile lookup failure fails trigger chain rewrite closed."""
        from acme2certifier.acme_srv.helpers.cahandler_registry import BoundCAHandler
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        ca_handler_module = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.trigger.cahandler = BoundCAHandler(
            ca_handler_module.CAhandler,
            "CAhandler",
            "default",
        )
        with (
            patch.object(
                self.trigger, "_eab_processing_csr", return_value=("csr", "certname")
            ),
            patch.object(
                self.trigger,
                "_eab_cahandler_profile",
                side_effect=EabProfileLookupError("kid missing"),
            ),
            self.assertLogs("test_a2c", level="ERROR") as lcm,
        ):
            error, bundle = self.trigger._cert_bundle_rewrite("bundle", "pem")
        self.assertEqual("EAB profile lookup failed", error)
        self.assertIsNone(bundle)
        self.assertIn(
            "ERROR:test_a2c:Trigger chain rewrite failed: kid missing",
            lcm.output,
        )

    def _hmac_keys_file_load(self, content, encoding="utf-8"):
        """store content as a temporary hmac_keys_file and return the loaded keys"""
        import tempfile
        import os
        from acme2certifier.acme_srv.helpers.trigger_auth import trigger_hmac_keys_load

        with tempfile.NamedTemporaryFile(
            "w", delete=False, encoding=encoding
        ) as handle:
            handle.write(content)
            path = handle.name
        try:
            parser = configparser.ConfigParser()
            parser["Trigger"] = {"hmac_keys_file": path}
            return trigger_hmac_keys_load(self.logger, parser)[0]
        finally:
            os.unlink(path)

    def test_077_hmac_keys_file_json_list_bom_and_comment(self):
        """a JSON list behind a byte order mark or comment line keeps its secrets"""
        json_list = '[\n  "file-key-1",\n  "file-key-2"\n]\n'
        self.assertEqual(
            ["file-key-1", "file-key-2"],
            self._hmac_keys_file_load(json_list, encoding="utf-8-sig"),
        )
        self.assertEqual(
            ["file-key-1", "file-key-2"],
            self._hmac_keys_file_load("# retired keys\n\n" + json_list),
        )
        self.assertEqual(
            ["key-one", "key-two"],
            self._hmac_keys_file_load("key-one\nkey-two\n", encoding="utf-8-sig"),
        )

    def test_078_hmac_keys_file_json_never_read_as_lines(self):
        """JSON other than a list loads no key, its bracket lines are no secrets"""
        for content in (
            '{\n  "kid1": "file-key-1",\n  "kid2": "file-key-2"\n}\n',
            '# comment\n{\n  "kid1": "file-key-1"\n}\n',
            '{"kid1": "file-key-1"}\n',
            '// comment\n[\n  "file-key-1",\n  "file-key-2"\n]\n',
            'keys = [\n  "file-key-1",\n  "file-key-2"\n]\n',
            '"file-key-1",\n"file-key-2"\n],\n',
            '[\n  "file-key-1",\n]\n',
        ):
            with self.subTest(content=content):
                with self.assertLogs("test_a2c", level="ERROR") as lcm:
                    self.assertEqual([], self._hmac_keys_file_load(content))
                self.assertTrue(
                    any(
                        "Failed to load [Trigger] hmac_keys_file" in x
                        for x in lcm.output
                    )
                )

    @patch("acme2certifier.acme_srv.trigger.cert_dates_get")
    @patch("acme2certifier.acme_srv.trigger.Certificate")
    def test_079_certificate_record_add(self, mock_certificate, mock_dates):
        """the store goes through Certificate and carries the validity dates"""
        mock_dates.return_value = (10, 20)
        certificate = mock_certificate.return_value.__enter__.return_value
        certificate._store_certificate_in_database.return_value = 1
        self.assertTrue(
            self.trigger._certificate_record_add("bundle", "cert_name", "raw")
        )
        mock_dates.assert_called_once_with(self.logger, "raw")
        certificate._store_certificate_in_database.assert_called_once_with(
            "cert_name", "bundle", "raw", 10, 20
        )

    @patch("importlib.import_module")
    @patch(
        "acme2certifier.acme_srv.certificate.DatabaseCertificateRepository.certificate_add"
    )
    def test_080_certificate_record_add(self, mock_add, mock_import):
        """a real certificate is recorded with dates, serial, aki and renewal_info"""
        import base64
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        not_before = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        not_after = datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "trigger-ca")])
        ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(1)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .add_extension(ca_ski, False)
            .sign(ca_key, hashes.SHA256())
        )
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "trigger-leaf")])
            )
            .issuer_name(ca_name)
            .public_key(leaf_key.public_key())
            .serial_number(0xABCDEF0)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
                False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        cert_raw = base64.b64encode(
            leaf_cert.public_bytes(serialization.Encoding.DER)
        ).decode()
        cert_bundle = (
            leaf_cert.public_bytes(serialization.Encoding.PEM).decode()
            + ca_cert.public_bytes(serialization.Encoding.PEM).decode()
        )
        mock_import.return_value = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        mock_add.return_value = 1

        self.assertTrue(
            self.trigger._certificate_record_add(cert_bundle, "cert_name", cert_raw)
        )
        mock_add.assert_called_once()
        data_dic = mock_add.call_args[0][0]
        self.assertEqual(cert_bundle, data_dic["cert"])
        self.assertEqual("cert_name", data_dic["name"])
        self.assertEqual(cert_raw, data_dic["cert_raw"])
        self.assertEqual(int(not_before.timestamp()), data_dic["issue_uts"])
        self.assertEqual(int(not_after.timestamp()), data_dic["expire_uts"])
        self.assertEqual("0abcdef0", data_dic["serial"])
        self.assertEqual(ca_ski.digest.hex(), data_dic["aki"])
        self.assertTrue(data_dic["renewal_info"].endswith("02040abcdef0"))

    def test_081_cert_store_san_check_failed(self):
        """_cert_store stores nothing when the san check refuses the certificate"""
        self.trigger.dbstore = Mock()
        with (
            patch.object(
                self.trigger,
                "_certname_lookup",
                return_value=[
                    {
                        "cert_name": "cert_name1",
                        "order_name": "order_name1",
                        "csr": "csr1",
                    }
                ],
            ),
            patch.object(
                self.trigger, "_cert_san_check", return_value="san_error"
            ) as mock_san,
        ):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertEqual(
                    (400, "certificate san check failed", None),
                    self.trigger._cert_store("bundle", "raw", "cert_pem"),
                )
        mock_san.assert_called_once_with("csr1", "cert_pem")
        self.assertIn(
            "WARNING:test_a2c:submitted certificate does not match the csr of order order_name1",
            lcm.output,
        )
        self.assertFalse(self.trigger.dbstore.certificate_add.called)
        self.assertFalse(self.trigger.dbstore.order_update.called)

    def test_082_cert_store_san_check_passed(self):
        """_cert_store stores a certificate the san check accepts"""
        with (
            patch.object(
                self.trigger,
                "_certname_lookup",
                return_value=[
                    {
                        "cert_name": "cert_name1",
                        "order_name": "order_name1",
                        "csr": "csr1",
                    }
                ],
            ),
            patch.object(
                self.trigger, "_cert_san_check", return_value=None
            ) as mock_san,
            patch.object(
                self.trigger, "_matched_certificates_store", return_value=True
            ) as mock_store,
        ):
            self.assertEqual(
                (200, "OK", None),
                self.trigger._cert_store("bundle", "raw", "cert_pem"),
            )
        mock_san.assert_called_once_with("csr1", "cert_pem")
        mock_store.assert_called_once_with(
            [
                {
                    "cert_name": "cert_name1",
                    "order_name": "order_name1",
                    "csr": "csr1",
                }
            ],
            "bundle",
            "raw",
        )

    @patch("importlib.import_module")
    @patch(
        "acme2certifier.acme_srv.certificate.Certificate._check_issued_certificate_sans"
    )
    def test_083_cert_san_check(self, mock_check, mock_import):
        """_cert_san_check delegates to the san check of enrollment and poll"""
        mock_import.return_value = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        mock_check.side_effect = [None, "san_error"]
        self.assertIsNone(self.trigger._cert_san_check("csr", "cert_pem"))
        self.assertEqual("san_error", self.trigger._cert_san_check("csr", "cert_pem"))
        mock_check.assert_called_with("csr", "cert_pem")

    @patch("importlib.import_module")
    @patch(
        "acme2certifier.acme_srv.certificate.cert_san_get",
        return_value=["DNS:old.example.com"],
    )
    @patch(
        "acme2certifier.acme_srv.certificate.csr_san_get",
        return_value=["DNS:new.example.com"],
    )
    def test_084_cert_store_san_check_strict(
        self, mock_csr_san, mock_cert_san, mock_import
    ):
        """only cert_san_check_strict keeps a certificate lacking a csr san out"""
        mock_import.return_value = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        for strict, result in (
            ("True", (400, "certificate san check failed", None)),
            ("False", (200, "OK", None)),
        ):
            parser = configparser.ConfigParser()
            parser["CAhandler"] = {"handler_module": "foo"}
            parser["Certificate"] = {"cert_san_check_strict": strict}
            self.trigger.config_dic = parser
            with (
                patch.object(
                    self.trigger,
                    "_certname_lookup",
                    return_value=[
                        {
                            "cert_name": "cert_name1",
                            "order_name": "order_name1",
                            "csr": "csr1",
                        }
                    ],
                ),
                patch.object(
                    self.trigger, "_matched_certificates_store", return_value=True
                ) as mock_store,
            ):
                with self.assertLogs("test_a2c", level="ERROR") as lcm:
                    self.assertEqual(
                        result, self.trigger._cert_store("bundle", "raw", "cert_pem")
                    )
            self.assertIn(
                "ERROR:test_a2c:Issued certificate missing CSR SANs: ['dns:new.example.com']",
                lcm.output,
            )
            mock_csr_san.assert_called_with(self.logger, "csr1")
            mock_cert_san.assert_called_with(self.logger, "cert_pem", recode=False)
            self.assertEqual(strict == "False", mock_store.called)

    def test_085_cert_chain_verify_validity_period(self):
        """trigger_cert_chain_verify rejects certs outside their validity period"""
        import datetime
        import tempfile
        import os
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from acme2certifier.acme_srv.helpers.trigger_auth import (
            trigger_cert_chain_verify,
        )

        now = datetime.datetime.now(datetime.timezone.utc)

        def _name(cn):
            return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

        def _build(subject, issuer, key, issuer_key, start, end):
            return (
                x509.CertificateBuilder()
                .subject_name(_name(subject))
                .issuer_name(_name(issuer))
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now + datetime.timedelta(days=start))
                .not_valid_after(now + datetime.timedelta(days=end))
                .sign(issuer_key, hashes.SHA256())
                .public_bytes(serialization.Encoding.PEM)
                .decode()
            )

        ck = ec.generate_private_key(ec.SECP256R1())
        lk = ec.generate_private_key(ec.SECP256R1())
        ca_pem = _build("ca", "ca", ck, ck, -400, 400)
        ca_old_pem = _build("ca", "ca", ck, ck, -400, -1)
        leaf_pem = _build("leaf", "ca", lk, ck, -1, 1)
        expired_pem = _build("leaf", "ca", lk, ck, -290, -200)
        future_pem = _build("leaf", "ca", lk, ck, 1, 2)
        # issued by a ca whose clock runs one minute ahead of ours
        skewed_pem = _build("leaf", "ca", lk, ck, 1 / 1440, 1)

        paths = {}
        for name, content in (
            ("ca", ca_pem),
            ("ca_old", ca_old_pem),
            ("ca_both", ca_old_pem + ca_pem),
        ):
            with tempfile.NamedTemporaryFile("w", delete=False) as handle:
                handle.write(content)
                paths[name] = handle.name
        try:
            self.assertTrue(
                trigger_cert_chain_verify(self.logger, leaf_pem, None, paths["ca"])
            )
            self.assertTrue(
                trigger_cert_chain_verify(self.logger, skewed_pem, None, paths["ca"])
            )
            for pem in (expired_pem, future_pem):
                with self.assertLogs("test_a2c", level="WARNING") as lcm:
                    self.assertFalse(
                        trigger_cert_chain_verify(self.logger, pem, None, paths["ca"])
                    )
                self.assertIn(
                    "WARNING:test_a2c:Trigger cert chain verify failed: certificate expired or not yet valid",
                    lcm.output,
                )
            # expired issuer, once as trust anchor only and once also in the bundle
            for bundle in (None, ca_old_pem):
                with self.assertLogs("test_a2c", level="WARNING") as lcm:
                    self.assertFalse(
                        trigger_cert_chain_verify(
                            self.logger, leaf_pem, bundle, paths["ca_old"]
                        )
                    )
                self.assertIn(
                    "WARNING:test_a2c:Trigger cert chain verify failed: no issuer for leaf/cert",
                    lcm.output,
                )
            # the renewed ca certificate is used although its expired twin comes first
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertTrue(
                    trigger_cert_chain_verify(
                        self.logger, leaf_pem, ca_old_pem, paths["ca_both"]
                    )
                )
            self.assertIn(
                "WARNING:test_a2c:Trigger cert chain verify: ignoring 2 expired or not yet valid certificate(s) from cert_bundle/ca_cert",
                lcm.output,
            )
        finally:
            for path in paths.values():
                os.unlink(path)

    def test_086_cert_validity_period_ok_legacy_cryptography(self):
        """_cert_validity_period_ok handles the naive dates of cryptography < 42"""
        import datetime
        from acme2certifier.acme_srv.helpers.trigger_auth import (
            _cert_validity_period_ok,
        )

        now = datetime.datetime.now(datetime.timezone.utc)
        naive_now = now.replace(tzinfo=None)
        cert = Mock(spec=["not_valid_before", "not_valid_after"])
        cert.not_valid_before = naive_now - datetime.timedelta(days=2)
        cert.not_valid_after = naive_now + datetime.timedelta(days=1)
        self.assertTrue(_cert_validity_period_ok(cert, now))
        cert.not_valid_after = naive_now - datetime.timedelta(days=1)
        self.assertFalse(_cert_validity_period_ok(cert, now))

    def test_087_matched_certificates_store_logs_issuance(self):
        """a certificate stored via trigger is logged as issued"""
        with (
            patch.object(self.trigger, "_certificate_record_add", return_value=True),
            patch.object(self.trigger, "_success_hook_error", return_value=None),
            patch.object(self.trigger, "_order_status_valid_set") as mock_valid,
            patch.object(self.trigger, "_certificate_issuance_log") as mock_log,
        ):
            self.trigger._matched_certificates_store(
                [{"cert_name": "cert_name", "order_name": "order_name"}],
                "bundle",
                "raw",
            )
        mock_valid.assert_called_once_with("order_name")
        mock_log.assert_called_once_with("cert_name", "raw", "order_name")

    def test_088_matched_certificates_store_not_stored_no_issuance_log(self):
        """a failing certificate store leaves no issuance record"""
        with (
            patch.object(self.trigger, "_certificate_record_add", return_value=False),
            patch.object(self.trigger, "_certificate_issuance_log") as mock_log,
            patch.object(self.trigger, "_order_status_valid_set") as mock_valid,
        ):
            self.assertFalse(
                self.trigger._matched_certificates_store(
                    [{"cert_name": "cert_name", "order_name": "order_name"}],
                    "bundle",
                    "raw",
                )
            )
        mock_log.assert_not_called()
        mock_valid.assert_not_called()

    @patch("acme2certifier.acme_srv.trigger.Certificate")
    def test_089_certificate_issuance_log(self, mock_certificate):
        """the record goes through Certificate.log_certificate_issuance()"""
        certificate = mock_certificate.return_value.__enter__.return_value
        self.trigger._certificate_issuance_log("cert_name", "raw", "order_name")
        certificate.log_certificate_issuance.assert_called_once_with(
            "cert_name", "raw", "order_name"
        )

    def test_090_matched_certificates_store_success_hook_failed(self):
        """a failing success_hook invalidates the order and skips the issuance log"""
        with (
            patch.object(self.trigger, "_certificate_record_add", return_value=True),
            patch.object(
                self.trigger,
                "_success_hook_error",
                return_value=(None, "success_hook_error", "success-hook failed"),
            ),
            patch.object(self.trigger, "_order_status_valid_set") as mock_valid,
            patch.object(self.trigger, "_order_status_invalid_set") as mock_invalid,
            patch.object(self.trigger, "_certificate_issuance_log") as mock_log,
        ):
            self.assertTrue(
                self.trigger._matched_certificates_store(
                    [
                        {
                            "cert_name": "cert_name",
                            "order_name": "order_name",
                            "csr": "csr",
                        }
                    ],
                    "bundle",
                    "raw",
                )
            )
        mock_invalid.assert_called_once_with("order_name")
        mock_valid.assert_not_called()
        mock_log.assert_not_called()

    @patch("acme2certifier.acme_srv.trigger.Certificate")
    def test_091_success_hook_error(self, mock_certificate):
        """trigger success_hook runs through Certificate.run_success_hook()"""
        certificate = mock_certificate.return_value.__enter__.return_value
        certificate.run_success_hook.return_value = None
        self.assertIsNone(
            self.trigger._success_hook_error(
                "cert_name", "order_name", "csr", "bundle", "raw"
            )
        )
        certificate.run_success_hook.assert_called_once_with(
            "cert_name", "order_name", "csr", "bundle", "raw", None
        )

    @patch("importlib.import_module")
    @patch("acme2certifier.acme_srv.certificate.Certificate.certlist_search")
    @patch("acme2certifier.acme_srv.trigger.csr_pubkey_get")
    @patch("acme2certifier.acme_srv.trigger.cert_pubkey_get")
    def test_092_certname_lookup_keeps_order_handler_fields(
        self, mock_cert_pub, mock_csr_pub, mock_search_list, mock_import
    ):
        """lookup keeps the stored order handler and profile for later resolve"""
        mock_cert_pub.return_value = "foo"
        mock_csr_pub.return_value = "foo"
        mock_search_list.return_value = [
            {
                "csr": "csr",
                "name": "cert_name",
                "order__name": "order_name",
                "order__profile": "premium",
                "order__cahandler": "premium",
            }
        ]
        mock_import.return_value = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.assertEqual(
            [
                {
                    "cert_name": "cert_name",
                    "order_name": "order_name",
                    "csr": "csr",
                    "order_profile": "premium",
                    "order_cahandler": "premium",
                }
            ],
            self.trigger._certname_lookup("cert_pem"),
        )
        mock_search_list.assert_called_once_with(
            "order__status_id",
            4,
            ["name", "csr", "order__name", "order__profile", "order__cahandler"],
        )

    def test_093_order_cahandler_resolve_uses_stored_name(self):
        """multi-handler resolve prefers the handler stored on the order"""
        bound = Mock()
        bound.name = "premium"
        registry = Mock()
        registry.multi_handler = True
        registry.resolve.return_value = bound
        self.trigger.cahandler_registry = registry
        self.assertIs(
            bound,
            self.trigger._order_cahandler_resolve(
                {
                    "csr": "csr",
                    "order_profile": "premium",
                    "order_cahandler": "premium",
                }
            ),
        )
        registry.resolve.assert_called_once_with(
            cahandler_name=None,
            order_profile="premium",
            csr="csr",
            stored_name="premium",
        )

    def test_094_multi_handler_rejects_foreign_ca_delivery(self):
        """a default-CA cert must not complete an order routed to another handler"""
        premium = MagicMock()
        premium.name = "premium"
        premium.supports_trigger = True
        premium.return_value.__enter__.return_value.trigger.return_value = (
            "certificate not found",
            None,
            None,
        )
        registry = Mock()
        registry.multi_handler = True
        registry.resolve.return_value = premium
        self.trigger.cahandler_registry = registry
        with (
            patch.object(self.trigger, "_payload_leaf_pem", return_value="pem"),
            patch.object(
                self.trigger,
                "_certname_lookup",
                return_value=[
                    {
                        "cert_name": "cert_name",
                        "order_name": "order_name",
                        "csr": "csr",
                        "order_cahandler": "premium",
                    }
                ],
            ),
            patch.object(self.trigger, "_cert_store") as mock_store,
        ):
            self.assertEqual(
                (400, "certificate not found", None),
                self.trigger._payload_process("payload"),
            )
        mock_store.assert_not_called()
        premium.return_value.__enter__.return_value.trigger.assert_called_once_with(
            "payload"
        )

    def test_095_multi_handler_completes_non_default_same_ca(self):
        """two handlers on one CA still complete the non-default order"""
        premium = MagicMock()
        premium.name = "premium"
        premium.supports_trigger = True
        premium.return_value.__enter__.return_value.trigger.return_value = (
            None,
            "bundle",
            "raw",
        )
        registry = Mock()
        registry.multi_handler = True
        registry.resolve.return_value = premium
        self.trigger.cahandler_registry = registry
        match = {
            "cert_name": "cert_name",
            "order_name": "order_name",
            "csr": "csr",
            "order_cahandler": "premium",
        }
        with (
            patch.object(self.trigger, "_payload_leaf_pem", return_value="pem"),
            patch.object(self.trigger, "_certname_lookup", return_value=[match]),
            patch.object(
                self.trigger, "_payload_store_bundle", return_value=(200, "OK", None)
            ) as mock_store,
        ):
            self.assertEqual(
                (200, "OK", None), self.trigger._payload_process("payload")
            )
        mock_store.assert_called_once_with(
            "bundle",
            "raw",
            premium,
            cert_name_list=[match],
            csr="csr",
            certificate_name="cert_name",
        )

    def test_096_multi_handler_drops_handler_that_rejects_cert(self):
        """when two same-key orders wait, the handler that rejects the cert is dropped"""
        basic = MagicMock()
        basic.name = "basic"
        basic.supports_trigger = True
        basic.return_value.__enter__.return_value.trigger.return_value = (
            None,
            "bundle",
            "raw",
        )
        premium = MagicMock()
        premium.name = "premium"
        premium.supports_trigger = True
        premium.return_value.__enter__.return_value.trigger.return_value = (
            "not this ca",
            None,
            None,
        )
        registry = Mock()
        registry.multi_handler = True
        registry.resolve.side_effect = [premium, basic]
        self.trigger.cahandler_registry = registry
        premium_match = {
            "cert_name": "premium_cert",
            "order_name": "premium_order",
            "csr": "csr",
            "order_cahandler": "premium",
        }
        basic_match = {
            "cert_name": "basic_cert",
            "order_name": "basic_order",
            "csr": "csr",
            "order_cahandler": "basic",
        }
        with (
            patch.object(self.trigger, "_payload_leaf_pem", return_value="pem"),
            patch.object(
                self.trigger,
                "_certname_lookup",
                return_value=[premium_match, basic_match],
            ),
            patch.object(
                self.trigger, "_payload_store_bundle", return_value=(200, "OK", None)
            ) as mock_store,
        ):
            self.assertEqual(
                (200, "OK", None), self.trigger._payload_process("payload")
            )
        mock_store.assert_called_once_with(
            "bundle",
            "raw",
            basic,
            cert_name_list=[basic_match],
            csr="csr",
            certificate_name="basic_cert",
        )

    def test_097_multi_handler_payload_decode_failure(self):
        """an undecodable multi-handler payload does not look up an order"""
        registry = Mock()
        registry.multi_handler = True
        self.trigger.cahandler_registry = registry
        with (
            patch.object(self.trigger, "_payload_leaf_pem", return_value=None),
            patch.object(self.trigger, "_certname_lookup") as mock_lookup,
        ):
            self.assertEqual(
                (400, "payload malformed", None),
                self.trigger._payload_process("payload"),
            )
        mock_lookup.assert_not_called()

    def test_098_eab_cahandler_name_disabled(self):
        """profiling off skips the EAB handler-name lookup"""
        self.trigger.eab_profiling = False
        self.trigger.eab_handler_class = Mock()
        self.assertIsNone(self.trigger._eab_cahandler_name("csr"))

    def test_099_eab_cahandler_name_get(self):
        """kid cahandler name is returned from the EAB handler"""
        handler = MagicMock()
        handler.cahandler_name_get.return_value = "premium"
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = handler
        self.trigger.eab_profiling = True
        self.trigger.eab_handler_class = eab_cls
        self.assertEqual("premium", self.trigger._eab_cahandler_name("csr"))
        handler.cahandler_name_get.assert_called_once_with("csr")

        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        handler.cahandler_name_get.side_effect = EabProfileLookupError("kid missing")
        with self.assertRaises(EabProfileLookupError):
            self.trigger._eab_cahandler_name("csr")

    def test_100_multi_handler_trigger_exception_is_rejected(self):
        """a handler exception while checking a foreign cert does not 500"""
        premium = MagicMock()
        premium.name = "premium"
        premium.supports_trigger = True
        premium.return_value.__enter__.return_value.trigger.side_effect = IndexError(
            "list index out of range"
        )
        registry = Mock()
        registry.multi_handler = True
        registry.resolve.return_value = premium
        self.trigger.cahandler_registry = registry
        with (
            patch.object(self.trigger, "_payload_leaf_pem", return_value="pem"),
            patch.object(
                self.trigger,
                "_certname_lookup",
                return_value=[
                    {
                        "cert_name": "cert_name",
                        "order_name": "order_name",
                        "csr": "csr",
                        "order_cahandler": "premium",
                    }
                ],
            ),
            patch.object(self.trigger, "_cert_store") as mock_store,
        ):
            self.assertEqual(
                (400, "certificate lookup failed", None),
                self.trigger._payload_process("payload"),
            )
        mock_store.assert_not_called()

    @patch("importlib.import_module")
    @patch("acme2certifier.acme_srv.trigger.csr_pubkey_get")
    @patch("acme2certifier.acme_srv.certificate.Certificate.certlist_search")
    @patch("acme2certifier.acme_srv.trigger.cert_pubkey_get")
    def test_101_certname_lookup_skips_pubkey_mismatch(
        self, mock_cert_pub, mock_search_list, mock_csr_pub, mock_import
    ):
        """a processing csr with a different public key is not a match"""
        mock_cert_pub.return_value = "foo"
        mock_csr_pub.return_value = "bar"
        mock_search_list.return_value = [
            {"csr": "csr", "name": "cert_name", "order__name": "order_name"}
        ]
        mock_import.return_value = importlib.import_module(
            "acme2certifier.share.skeletons.ca_handler.skeleton_ca_handler"
        )
        self.assertEqual([], self.trigger._certname_lookup("cert_pem"))

    @patch("acme2certifier.acme_srv.trigger.cert_dates_get")
    @patch("acme2certifier.acme_srv.trigger.Certificate")
    def test_102_certificate_record_add_store_returns_no_id(
        self, mock_certificate, mock_dates
    ):
        """a store that returns no id is a failed trigger certificate add"""
        mock_dates.return_value = (10, 20)
        certificate = mock_certificate.return_value.__enter__.return_value
        certificate._store_certificate_in_database.return_value = None
        with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
            self.assertFalse(
                self.trigger._certificate_record_add("bundle", "cert_name", "raw")
            )
        self.assertTrue(
            any(
                "failed to add certificate during trigger processing: store returned no id"
                in line
                for line in lcm.output
            )
        )

    def test_103_order_status_invalid_set_db_error(self):
        """a db error while invalidating the order is logged and swallowed"""
        self.trigger.dbstore = Mock()
        self.trigger.dbstore.order_update.side_effect = Exception("db down")
        with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
            self.trigger._order_status_invalid_set("order_name")
        self.assertTrue(
            any(
                "failed to update order status during trigger processing" in line
                for line in lcm.output
            )
        )

    def test_104_eab_cahandler_name_generic_error(self):
        """a non-lookup EAB error is logged and treated as no handler name"""
        handler = MagicMock()
        handler.cahandler_name_get.side_effect = RuntimeError("eab boom")
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = handler
        self.trigger.eab_profiling = True
        self.trigger.eab_handler_class = eab_cls
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertIsNone(self.trigger._eab_cahandler_name("csr"))
        self.assertTrue(
            any(
                "Failed to look up cahandler_name via EAB handler" in line
                for line in lcm.output
            )
        )

    def test_105_order_cahandler_resolve_single_handler(self):
        """without multi-handler the trigger keeps the default CA handler"""
        default = Mock()
        self.trigger.cahandler = default
        self.trigger.cahandler_registry = None
        self.assertIs(default, self.trigger._order_cahandler_resolve({"csr": "csr"}))

    def test_106_order_cahandler_resolve_eab_lookup_failed(self):
        """a failed EAB handler-name lookup leaves the order unresolved"""
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        registry = Mock()
        registry.multi_handler = True
        self.trigger.cahandler_registry = registry
        with patch.object(
            self.trigger,
            "_eab_cahandler_name",
            side_effect=EabProfileLookupError("kid missing"),
        ):
            with self.assertLogs("test_a2c", level="ERROR") as lcm:
                self.assertIsNone(self.trigger._order_cahandler_resolve({"csr": "csr"}))
        self.assertTrue(any("no handler resolved" in line for line in lcm.output))
        registry.resolve.assert_not_called()

    def test_107_order_cahandler_resolve_unresolved_name(self):
        """an unresolved EAB handler name is not replaced by the default handler"""
        registry = Mock()
        registry.multi_handler = True
        registry.resolve.return_value = None
        self.trigger.cahandler_registry = registry
        self.trigger.cahandler = Mock()
        with patch.object(self.trigger, "_eab_cahandler_name", return_value="premium"):
            self.assertIsNone(self.trigger._order_cahandler_resolve({"csr": "csr"}))

    def test_108_order_cahandler_resolve_falls_back_to_default(self):
        """without an EAB handler name an unresolved order uses the default handler"""
        registry = Mock()
        registry.multi_handler = True
        registry.resolve.return_value = None
        default = Mock()
        self.trigger.cahandler_registry = registry
        self.trigger.cahandler = default
        with patch.object(self.trigger, "_eab_cahandler_name", return_value=None):
            with self.assertLogs("test_a2c", level="ERROR") as lcm:
                self.assertIs(
                    default, self.trigger._order_cahandler_resolve({"csr": "csr"})
                )
        self.assertTrue(
            any("no handler resolved; using default" in line for line in lcm.output)
        )

    def test_109_payload_leaf_pem_from_pem_and_der(self):
        """a trigger payload may be PEM or DER; undecodable payloads fail"""
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from acme2certifier.acme_srv.helper import b64_encode

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf.example")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(
                datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
            )
            .not_valid_after(
                datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc)
            )
            .sign(key, hashes.SHA256())
        )
        pem = cert.public_bytes(serialization.Encoding.PEM)
        der = cert.public_bytes(serialization.Encoding.DER)
        pem_leaf = self.trigger._payload_leaf_pem(b64_encode(self.logger, pem))
        self.assertIn("BEGIN CERTIFICATE", pem_leaf)
        with (
            patch(
                "acme2certifier.acme_srv.trigger.b64_decode",
                return_value=der.decode("latin-1"),
            ),
            patch(
                "acme2certifier.acme_srv.trigger.convert_string_to_byte",
                return_value=der,
            ) as mock_to_bytes,
            patch("acme2certifier.acme_srv.trigger.cert_der2pem", return_value=pem),
        ):
            der_leaf = self.trigger._payload_leaf_pem("ignored")
        mock_to_bytes.assert_called()
        self.assertEqual(pem_leaf, der_leaf)
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertIsNone(self.trigger._payload_leaf_pem("%%%"))
        self.assertTrue(
            any("Trigger payload leaf decode failed" in line for line in lcm.output)
        )

    def test_110_payload_store_bundle_with_cert_name_list(self):
        """a multi-handler store passes the matched certificate list"""
        with (
            patch("acme2certifier.acme_srv.trigger.b64_decode", return_value=b"raw"),
            patch("acme2certifier.acme_srv.trigger.cert_der2pem", return_value=b"pem"),
            patch(
                "acme2certifier.acme_srv.trigger.convert_byte_to_string",
                return_value="pem",
            ),
            patch.object(
                self.trigger, "_cert_bundle_rewrite", return_value=(None, "bundle")
            ),
            patch.object(
                self.trigger, "_cert_store", return_value=(200, "OK", None)
            ) as mock_store,
        ):
            match = [{"cert_name": "cert_name", "order_name": "order_name"}]
            self.assertEqual(
                (200, "OK", None),
                self.trigger._payload_store_bundle(
                    "bundle", "raw", self.trigger.cahandler, cert_name_list=match
                ),
            )
        mock_store.assert_called_once_with("bundle", "raw", "pem", cert_name_list=match)

    def test_111_multi_handler_no_matching_order(self):
        """a decoded leaf that matches no processing order is rejected"""
        registry = Mock()
        registry.multi_handler = True
        self.trigger.cahandler_registry = registry
        with (
            patch.object(self.trigger, "_payload_leaf_pem", return_value="pem"),
            patch.object(self.trigger, "_certname_lookup", return_value=[]),
        ):
            self.assertEqual(
                (400, "certificate_name lookup failed", None),
                self.trigger._payload_process("payload"),
            )

    def test_112_multi_handler_unresolved_handler(self):
        """a match whose handler cannot be resolved is skipped"""
        registry = Mock()
        registry.multi_handler = True
        self.trigger.cahandler_registry = registry
        with (
            patch.object(self.trigger, "_payload_leaf_pem", return_value="pem"),
            patch.object(
                self.trigger,
                "_certname_lookup",
                return_value=[
                    {
                        "cert_name": "cert_name",
                        "order_name": "order_name",
                        "csr": "csr",
                    }
                ],
            ),
            patch.object(self.trigger, "_order_cahandler_resolve", return_value=None),
        ):
            self.assertEqual(
                (400, "certificate_name lookup failed", None),
                self.trigger._payload_process("payload"),
            )

    def test_113_multi_handler_skips_handler_without_trigger(self):
        """a bound handler that does not support trigger is skipped"""
        basic = MagicMock()
        basic.name = "basic"
        basic.supports_trigger = False
        registry = Mock()
        registry.multi_handler = True
        self.trigger.cahandler_registry = registry
        with (
            patch.object(self.trigger, "_payload_leaf_pem", return_value="pem"),
            patch.object(
                self.trigger,
                "_certname_lookup",
                return_value=[
                    {
                        "cert_name": "cert_name",
                        "order_name": "order_name",
                        "csr": "csr",
                    }
                ],
            ),
            patch.object(self.trigger, "_order_cahandler_resolve", return_value=basic),
            patch.object(self.trigger, "_cert_store") as mock_store,
        ):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertEqual(
                    (400, "certificate_name lookup failed", None),
                    self.trigger._payload_process("payload"),
                )
        mock_store.assert_not_called()
        self.assertTrue(any("does not support trigger" in line for line in lcm.output))

    def test_114_multi_handler_ambiguous_accepted_matches(self):
        """two handlers that both accept the same leaf are an ambiguous match"""
        basic = MagicMock()
        basic.name = "basic"
        basic.supports_trigger = True
        basic.return_value.__enter__.return_value.trigger.return_value = (
            None,
            "bundle",
            "raw",
        )
        premium = MagicMock()
        premium.name = "premium"
        premium.supports_trigger = True
        premium.return_value.__enter__.return_value.trigger.return_value = (
            None,
            "bundle",
            "raw",
        )
        registry = Mock()
        registry.multi_handler = True
        self.trigger.cahandler_registry = registry
        with (
            patch.object(self.trigger, "_payload_leaf_pem", return_value="pem"),
            patch.object(
                self.trigger,
                "_certname_lookup",
                return_value=[
                    {
                        "cert_name": "basic_cert",
                        "order_name": "basic_order",
                        "csr": "csr",
                    },
                    {
                        "cert_name": "premium_cert",
                        "order_name": "premium_order",
                        "csr": "csr",
                    },
                ],
            ),
            patch.object(
                self.trigger,
                "_order_cahandler_resolve",
                side_effect=[basic, premium],
            ),
            patch.object(self.trigger, "_cert_store") as mock_store,
        ):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertEqual(
                    (409, "ambiguous certificate match", None),
                    self.trigger._payload_process("payload"),
                )
        mock_store.assert_not_called()
        self.assertTrue(
            any(
                "ambiguous pubkey match for 2 processing orders" in line
                for line in lcm.output
            )
        )

    def test_115_parse_hmac_non_ascii_signature(self) -> None:
        """Reject a non-ASCII signature before processing the payload."""
        self.trigger.auth_disabled = False
        self.trigger.hmac_keys = ["secret"]
        with patch.object(self.trigger, "_payload_process") as process:
            result = self.trigger.parse(
                b'{"payload":"Zm9v"}', headers={"HTTP_X_A2C_TRIGGER_SIGNATURE": "é"}
            )
        self.assertEqual(403, result["code"])
        self.assertEqual("trigger authentication failed", result["data"]["detail"])
        process.assert_not_called()


if __name__ == "__main__":
    unittest.main()
