#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for openssl_ca_handler"""

# pylint: disable=C0415, R0904, R0913, W0212
import importlib
import io
import sys
import os
import tempfile
import unittest
from unittest.mock import patch, mock_open, Mock, MagicMock
from io import StringIO

# from OpenSSL import crypto
import shutil
import configparser
import json

sys.path.insert(0, ".")
sys.path.insert(1, "..")

_WSGI_MODULE = "acme2certifier.share.acme2certifier_wsgi"


def _wsgi_test_config():
    """Unmerged ConfigParser as injected by WSGI (not a nested dict)."""
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.add_section("Directory")
    parser.set("Directory", "url_prefix", "")
    return parser


class FakeDBStore(object):
    """face DBStore class needed for mocking"""

    # pylint: disable=W0107, R0903
    pass


class TestACMEHandler(unittest.TestCase):
    """test class for cgi_handler"""

    def setUp(self):
        """setup unittest with fresh wsgi module state"""
        import logging
        import importlib

        # Fake config + writable deploy base: module import runs Housekeeping/DBstore.
        self._tmpdir = tempfile.mkdtemp(prefix="a2c_wsgi_test_")
        self._env_patcher = patch.dict(
            os.environ,
            {
                "ACME_SRV_CONFIGFILE": "ACME_SRV_CONFIGFILE",
                "ACME2CERTIFIER_BASE_DIR": self._tmpdir,
                "ACME2CERTIFIER_DEBUG": "0",
            },
        )
        self._env_patcher.start()
        sys.modules.pop(_WSGI_MODULE, None)

        import acme2certifier.share.acme2certifier_wsgi

        importlib.reload(acme2certifier.share.acme2certifier_wsgi)
        from acme2certifier.share.acme2certifier_wsgi import (
            create_header,
            get_request_body,
            acct,
            acmechallenge_serve,
            authz,
            handle_exception,
            newaccount,
            directory,
            cert,
            chall,
            neworders,
            newnonce,
            order,
            revokecert,
            trigger,
            not_found,
            application,
            get_handler_cls,
            housekeeping,
            renewalinfo,
        )

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        self.acct = acct
        self.create_header = create_header
        self.get_request_body = get_request_body
        self.acmechallenge_serve = acmechallenge_serve
        self.handle_exception = handle_exception
        self.housekeeping = housekeeping
        self.authz = authz
        self.newaccount = newaccount
        self.neworders = neworders
        self.newnonce = newnonce
        self.directory = directory
        self.cert = cert
        self.chall = chall
        self.order = order
        self.revokecert = revokecert
        self.trigger = trigger
        self.not_found = not_found
        self.application = application
        self.get_handler_cls = get_handler_cls
        self.renewalinfo = renewalinfo
        self.start_response = MagicMock()

    def tearDown(self):
        """teardown"""
        if hasattr(self, "_env_patcher"):
            self._env_patcher.stop()
        if hasattr(self, "_tmpdir") and os.path.isdir(self._tmpdir):
            shutil.rmtree(self._tmpdir, ignore_errors=True)
        sys.modules.pop(_WSGI_MODULE, None)

    def test_001_default(self):
        """default test which always passes"""
        self.assertEqual("foo", "foo")

    def test_002_create_header(self):
        """create header"""
        response_dic = {}
        result = [("Content-Type", "application/json")]
        self.assertEqual(result, self.create_header(response_dic))

    def test_003_create_header(self):
        """create header unknown response_dic"""
        response_dic = {"foo": "bar"}
        result = [("Content-Type", "application/json")]
        self.assertEqual(result, self.create_header(response_dic))

    def test_004_create_header(self):
        """create header response_dic with header"""
        response_dic = {"header": {"foo": "bar"}}
        result = [("Content-Type", "application/json"), ("foo", "bar")]
        self.assertEqual(result, self.create_header(response_dic))

    def test_005_create_header(self):
        """create header response_dic with header and code = 200"""
        response_dic = {"code": 200, "header": {"foo": "bar"}}
        result = [("Content-Type", "application/json"), ("foo", "bar")]
        self.assertEqual(result, self.create_header(response_dic))

    def test_006_create_header(self):
        """create header response_dic with header and code = 201"""
        response_dic = {"code": 201, "header": {"foo": "bar"}}
        result = [("Content-Type", "application/json"), ("foo", "bar")]
        self.assertEqual(result, self.create_header(response_dic))

    def test_007_create_header(self):
        """create header response_dic with header and code = 400"""
        response_dic = {"code": 400, "header": {"foo": "bar"}}
        result = [("Content-Type", "application/problem+json"), ("foo", "bar")]
        self.assertEqual(result, self.create_header(response_dic))

    def test_008_create_header(self):
        """create header response_dic with header and add_json_header false"""
        response_dic = {"code": 400, "header": {"foo": "bar"}}
        result = [("foo", "bar")]
        self.assertEqual(
            result, self.create_header(response_dic, add_json_header=False)
        )

    def test_009_create_header(self):
        """create header response_dic with header and code = 400 and add_json_header true"""
        response_dic = {"code": 400, "header": {"foo": "bar"}}
        result = [("Content-Type", "application/problem+json"), ("foo", "bar")]
        self.assertEqual(result, self.create_header(response_dic, add_json_header=True))

    def test_010_get_request_body(self):
        """get_request_body with empty environment"""
        environ = {}
        self.assertFalse(self.get_request_body(environ))

    def test_011_get_request_body(self):
        """get_request_body with environment data but no CONTENT_LENGTH specification"""
        environ = {"wsgi.input": StringIO("""foo""")}
        self.assertFalse(self.get_request_body(environ))

    def test_012_get_request_body(self):
        """get_request_body with environment data but CONTENT_LENGTH specification 0 (read full content)"""
        environ = {"wsgi.input": StringIO("""foo"""), "CONTENT_LENGTH": 0}
        self.assertFalse(self.get_request_body(environ))

    def test_013_get_request_body(self):
        """get_request_body with environment data content length lower than string length"""
        environ = {"wsgi.input": StringIO("""foo"""), "CONTENT_LENGTH": 2}
        self.assertEqual("fo", self.get_request_body(environ))

    def test_014_get_request_body(self):
        """get_request_body with environment data content length lower than string length"""
        environ = {"wsgi.input": StringIO("""foo"""), "CONTENT_LENGTH": 3}
        self.assertEqual("foo", self.get_request_body(environ))

    def test_015_get_request_body(self):
        """get_request_body with environment data content length lower than string length"""
        environ = {"wsgi.input": StringIO("""foo"""), "CONTENT_LENGTH": 10}
        self.assertEqual("foo", self.get_request_body(environ))

    def test_016_get_request_body(self):
        """get_request_body with environment data content length lower than string length"""
        environ = {"wsgi.input": StringIO("""foo"""), "CONTENT_LENGTH": "aaa"}
        self.assertFalse(self.get_request_body(environ))

    @patch("acme2certifier.share.acme2certifier_wsgi.log_response")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.acme_srv.account.Account.parse")
    def test_017_acct(self, mock_parse, mock_body, mock_url, mock_header, mock_log):
        """acct"""
        environ = {
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_parse.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.acct(environ, Mock()))
        self.assertTrue(mock_body.called)
        self.assertTrue(mock_parse.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)
        self.assertTrue(mock_log.called)

    @patch("acme2certifier.acme_srv.acmechallenge.Acmechallenge.lookup")
    def test_018_acmechallenge_serve(self, mock_lookup):
        """acmechallenge_serve"""
        environ = {"PATH_INFO": "PATH_INFO", "REMOTE_ADDR": "REMOTE_ADDR"}
        mock_lookup.return_value = "foo"
        self.assertEqual([b"foo"], self.acmechallenge_serve(environ, Mock()))

    @patch("acme2certifier.acme_srv.acmechallenge.Acmechallenge.lookup")
    def test_019_acmechallenge_serve(self, mock_lookup):
        """acmechallenge_serve no key_authorization"""
        environ = {"PATH_INFO": "PATH_INFO", "REMOTE_ADDR": "REMOTE_ADDR"}
        mock_lookup.return_value = None
        self.assertEqual([b"NOT FOUND"], self.acmechallenge_serve(environ, Mock()))

    @patch("acme2certifier.acme_srv.authorization.Authorization.new_post")
    @patch("acme2certifier.acme_srv.authorization.Authorization.new_get")
    def test_020_authz(self, mock_get, mock_post):
        """authz neither get or post"""
        environ = {"foo": "bar", "wsgi.input": StringIO("""foo""")}
        self.assertEqual(
            [
                b'{\n  "status": 405,\n  "message": "Method Not Allowed",\n  "detail": "Wrong request type. Expected POST."\n}'
            ],
            self.authz(environ, Mock()),
        )
        self.assertFalse(mock_get.called)
        self.assertFalse(mock_post.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.acme_srv.authorization.Authorization.new_post")
    @patch("acme2certifier.acme_srv.authorization.Authorization.new_get")
    def test_021_authz(self, mock_get, mock_post, mock_header):
        """authz GET rejected when legacy_acme_get is False"""
        import acme2certifier.share.acme2certifier_wsgi as wsgi_mod

        wsgi_mod.LEGACY_ACME_GET = False
        environ = {
            "REQUEST_METHOD": "GET",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
            "wsgi.input": StringIO("""foo"""),
        }
        mock_header.return_value = {"header": "foo"}
        mock_get.return_value = {"code": 200, "data": "data"}
        result = self.authz(environ, Mock())
        self.assertIn(b"POST-as-GET", result[0])
        self.assertFalse(mock_get.called)
        self.assertFalse(mock_post.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.acme_srv.authorization.Authorization.new_post")
    @patch("acme2certifier.acme_srv.authorization.Authorization.new_get")
    def test_022_authz_legacy_get(self, mock_get, mock_post, mock_header):
        """authz GET allowed when legacy_acme_get is True"""
        import acme2certifier.share.acme2certifier_wsgi as wsgi_mod

        wsgi_mod.LEGACY_ACME_GET = True
        environ = {
            "REQUEST_METHOD": "GET",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
            "wsgi.input": StringIO("""foo"""),
        }
        mock_header.return_value = {"header": "foo"}
        mock_get.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.authz(environ, Mock()))
        self.assertTrue(mock_get.called)
        self.assertFalse(mock_post.called)
        wsgi_mod.LEGACY_ACME_GET = False

    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.acme_srv.authorization.Authorization.new_post")
    @patch("acme2certifier.acme_srv.authorization.Authorization.new_get")
    def test_023_authz(self, mock_get, mock_post, mock_header):
        """authz post no content length"""
        environ = {
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/jose+json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
            "wsgi.input": StringIO("""foo"""),
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.authz(environ, Mock()))
        self.assertFalse(mock_get.called)
        self.assertTrue(mock_post.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.acme_srv.authorization.Authorization.new_post")
    @patch("acme2certifier.acme_srv.authorization.Authorization.new_get")
    def test_024_authz(self, mock_get, mock_post, mock_header):
        """authz post content length int"""
        environ = {
            "CONTENT_LENGTH": 2,
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/jose+json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
            "wsgi.input": StringIO("""foo"""),
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.authz(environ, Mock()))
        self.assertFalse(mock_get.called)
        self.assertTrue(mock_post.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.acme_srv.authorization.Authorization.new_post")
    @patch("acme2certifier.acme_srv.authorization.Authorization.new_get")
    def test_025_authz(self, mock_get, mock_post, mock_header):
        """authz post no content length string"""
        environ = {
            "CONTENT_LENGTH": "A",
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/jose+json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
            "wsgi.input": StringIO("""foo"""),
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.authz(environ, Mock()))
        self.assertFalse(mock_get.called)
        self.assertTrue(mock_post.called)

    @patch("sys.__excepthook__")
    def test_026_handle_exception_keyboard_interrupt(self, mock_excepthook):
        """test handle_exception with KeyboardInterrupt - should call sys.__excepthook__"""
        exc_type = KeyboardInterrupt
        exc_value = KeyboardInterrupt("Test keyboard interrupt")
        exc_traceback = Mock()

        result = self.handle_exception(exc_type, exc_value, exc_traceback)

        # Verify that sys.__excepthook__ was called with correct parameters
        mock_excepthook.assert_called_once_with(exc_type, exc_value, exc_traceback)
        # Verify function returned None (early return)
        self.assertIsNone(result)

    @patch("sys.__excepthook__")
    def test_027_handle_exception_keyboard_interrupt_subclass(self, mock_excepthook):
        """test handle_exception with KeyboardInterrupt subclass"""

        class CustomKeyboardInterrupt(KeyboardInterrupt):
            pass

        exc_type = CustomKeyboardInterrupt
        exc_value = CustomKeyboardInterrupt("Custom keyboard interrupt")
        exc_traceback = Mock()

        result = self.handle_exception(exc_type, exc_value, exc_traceback)

        # Verify that sys.__excepthook__ was called
        mock_excepthook.assert_called_once_with(exc_type, exc_value, exc_traceback)
        self.assertIsNone(result)

    @patch("acme2certifier.share.acme2certifier_wsgi.LOGGER")
    @patch("sys.__excepthook__")
    def test_028_handle_exception_regular_exception(self, mock_excepthook, mock_logger):
        """test handle_exception with regular exception - should log via LOGGER"""
        exc_type = ValueError
        exc_value = ValueError("Test value error")
        exc_traceback = Mock()

        result = self.handle_exception(exc_type, exc_value, exc_traceback)

        # Verify that sys.__excepthook__ was NOT called
        mock_excepthook.assert_not_called()

        # Verify that LOGGER.exception was called with correct parameters
        mock_logger.exception.assert_called_once_with(
            "Uncaught exception", exc_info=(exc_type, exc_value, exc_traceback)
        )
        self.assertIsNone(result)

    @patch("acme2certifier.share.acme2certifier_wsgi.LOGGER")
    @patch("sys.__excepthook__")
    def test_029_handle_exception_runtime_error(self, mock_excepthook, mock_logger):
        """test handle_exception with RuntimeError"""
        exc_type = RuntimeError
        exc_value = RuntimeError("Test runtime error")
        exc_traceback = Mock()

        result = self.handle_exception(exc_type, exc_value, exc_traceback)

        mock_excepthook.assert_not_called()
        mock_logger.exception.assert_called_once_with(
            "Uncaught exception", exc_info=(exc_type, exc_value, exc_traceback)
        )
        self.assertIsNone(result)

    @patch("acme2certifier.share.acme2certifier_wsgi.LOGGER")
    @patch("sys.__excepthook__")
    def test_030_handle_exception_system_exit(self, mock_excepthook, mock_logger):
        """test handle_exception with SystemExit - should log, not call excepthook"""
        exc_type = SystemExit
        exc_value = SystemExit(1)
        exc_traceback = Mock()

        result = self.handle_exception(exc_type, exc_value, exc_traceback)

        # SystemExit is not a subclass of KeyboardInterrupt, so should log
        mock_excepthook.assert_not_called()
        mock_logger.exception.assert_called_once_with(
            "Uncaught exception", exc_info=(exc_type, exc_value, exc_traceback)
        )
        self.assertIsNone(result)

    @patch("acme2certifier.share.acme2certifier_wsgi.LOGGER")
    @patch("sys.__excepthook__")
    def test_031_handle_exception_exc_info_tuple_format(
        self, mock_excepthook, mock_logger
    ):
        """test that exc_info is passed as correct tuple format"""
        exc_type = RuntimeError
        exc_value = RuntimeError("Test runtime error")
        exc_traceback = Mock()

        self.handle_exception(exc_type, exc_value, exc_traceback)

        # Verify the exc_info parameter is passed as a tuple
        mock_logger.exception.assert_called_once()
        call_args = mock_logger.exception.call_args

        # Check the exc_info keyword argument
        self.assertIn("exc_info", call_args.kwargs)
        exc_info_tuple = call_args.kwargs["exc_info"]

        # Verify it's a tuple with 3 elements
        self.assertIsInstance(exc_info_tuple, tuple)
        self.assertEqual(len(exc_info_tuple), 3)
        self.assertEqual(exc_info_tuple[0], exc_type)
        self.assertEqual(exc_info_tuple[1], exc_value)
        self.assertEqual(exc_info_tuple[2], exc_traceback)

    def test_032_handle_exception_issubclass_check_various_types(self):
        """test that issubclass check works correctly for various exception types"""
        test_cases = [
            (ValueError, False),
            (RuntimeError, False),
            (AttributeError, False),
            (TypeError, False),
            (KeyError, False),
            (IndexError, False),
            (ImportError, False),
            (OSError, False),
            (SystemExit, False),
            (BaseException, False),
            (KeyboardInterrupt, True),
        ]

        for exc_type, should_call_excepthook in test_cases:
            with self.subTest(exc_type=exc_type):
                with patch(
                    "acme2certifier.share.acme2certifier_wsgi.LOGGER"
                ) as mock_logger:
                    with patch("sys.__excepthook__") as mock_excepthook:
                        exc_value = exc_type("Test exception")
                        exc_traceback = Mock()

                        result = self.handle_exception(
                            exc_type, exc_value, exc_traceback
                        )

                        if should_call_excepthook:
                            mock_excepthook.assert_called_once()
                            mock_logger.exception.assert_not_called()
                        else:
                            mock_excepthook.assert_not_called()
                            mock_logger.exception.assert_called_once()

                        self.assertIsNone(result)

    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.acme_srv.account.Account.new")
    def test_033_newaccount(self, mock_new, mock_body, mock_url, mock_header):
        """new account - post"""
        environ = {
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/jose+json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_new.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.newaccount(environ, Mock()))
        self.assertTrue(mock_body.called)
        self.assertTrue(mock_new.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.acme_srv.account.Account.new")
    def test_034_newaccount(self, mock_new, mock_body, mock_url, mock_header):
        """newaccount - wrong request method"""
        environ = {
            "REQUEST_METHOD": "WRONG",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_new.return_value = {"code": 200, "data": "data"}
        self.assertEqual(
            [
                b'{\n  "status": 405,\n  "message": "Method Not Allowed",\n  "detail": "Wrong request type. Expected POST."\n}'
            ],
            self.newaccount(environ, Mock()),
        )
        self.assertFalse(mock_body.called)
        self.assertFalse(mock_new.called)
        self.assertFalse(mock_url.called)
        self.assertFalse(mock_header.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.acme_srv.directory.Directory.directory_get")
    def test_035_directory(self, mock_get, mock_body, mock_url, mock_header):
        """newaccount - all ok"""
        environ = {"REMOTE_ADDR": "REMOTE_ADDR", "PATH_INFO": "PATH_INFO"}
        mock_get.return_value = {"code": 200, "data": "data"}
        self.assertEqual(
            [b'{\n  "code": 200,\n  "data": "data"\n}'], self.directory(environ, Mock())
        )
        self.assertFalse(mock_body.called)
        self.assertTrue(mock_get.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.acme_srv.directory.Directory.directory_get")
    def test_036_directory(self, mock_get, mock_body, mock_url, mock_header):
        """newaccount - directory.get throws an error"""
        environ = {"REMOTE_ADDR": "REMOTE_ADDR", "PATH_INFO": "PATH_INFO"}
        mock_get.return_value = {"code": 500, "error": "error"}
        self.assertEqual(
            [b'{\n  "status": 403,\n  "message": "Forbidden",\n  "detail": "error"\n}'],
            self.directory(environ, Mock()),
        )
        self.assertFalse(mock_body.called)
        self.assertTrue(mock_get.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.certificate.Certificate.new_post")
    @patch("acme2certifier.acme_srv.certificate.Certificate.new_get")
    def test_037_cert(self, mock_get, mock_post, mock_url, mock_header, mock_body):
        """cert unknown request method"""
        environ = {
            "REQUEST_METHOD": "UNK",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        # mock_post.return_value = {'code': 200, 'data': 'data'}
        self.assertEqual(
            [
                b'{\n  "status": 405,\n  "message": "Method Not Allowed",\n  "detail": "Wrong request type. Expected POST."\n}'
            ],
            self.cert(environ, Mock()),
        )
        self.assertFalse(mock_get.called)
        self.assertFalse(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertFalse(mock_header.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.certificate.Certificate.new_post")
    @patch("acme2certifier.acme_srv.certificate.Certificate.new_get")
    def test_038_cert(self, mock_get, mock_post, mock_url, mock_header, mock_body):
        """cert GET request"""
        environ = {
            "REQUEST_METHOD": "GET",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_get.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b"data"], self.cert(environ, Mock()))
        self.assertTrue(mock_get.called)
        self.assertFalse(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.certificate.Certificate.new_post")
    @patch("acme2certifier.acme_srv.certificate.Certificate.new_get")
    def test_039_cert_get_error_returns_bytes(
        self, mock_get, mock_post, mock_url, mock_header, mock_body
    ):
        """cert GET error body must be bytes for wsgiref"""
        environ = {
            "REQUEST_METHOD": "GET",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "/acme/cert/d%",
        }
        mock_header.return_value = {"header": "foo"}
        mock_get.return_value = {
            "code": 403,
            "data": "urn:ietf:params:acme:error:orderNotReady",
            "detail": None,
        }
        body = self.cert(environ, Mock())
        self.assertEqual(1, len(body))
        self.assertIsInstance(body[0], bytes)
        self.assertIn(b"orderNotReady", body[0])
        self.assertTrue(mock_get.called)
        self.assertFalse(mock_post.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.certificate.Certificate.new_post")
    @patch("acme2certifier.acme_srv.certificate.Certificate.new_get")
    def test_040_cert(self, mock_get, mock_post, mock_url, mock_header, mock_body):
        """cert POST request"""
        environ = {
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/jose+json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b"data"], self.cert(environ, Mock()))
        self.assertFalse(mock_get.called)
        self.assertTrue(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)
        self.assertTrue(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.challenge.Challenge.parse")
    @patch("acme2certifier.acme_srv.challenge.Challenge.get")
    def test_041_chall(self, mock_get, mock_post, mock_url, mock_header, mock_body):
        """chall unknown request method"""
        environ = {
            "REQUEST_METHOD": "UNK",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        # mock_post.return_value = {'code': 200, 'data': 'data'}
        self.assertEqual(
            [
                b'{\n  "status": 405,\n  "message": "Method Not Allowed",\n  "detail": "Wrong request type. Expected POST."\n}'
            ],
            self.chall(environ, Mock()),
        )
        self.assertFalse(mock_get.called)
        self.assertFalse(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertFalse(mock_header.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.challenge.Challenge.parse")
    @patch("acme2certifier.acme_srv.challenge.Challenge.get")
    def test_042_chall(self, mock_get, mock_post, mock_url, mock_header, mock_body):
        """chall GET rejected when legacy_acme_get is False"""
        import acme2certifier.share.acme2certifier_wsgi as wsgi_mod

        wsgi_mod.LEGACY_ACME_GET = False
        environ = {
            "REQUEST_METHOD": "GET",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_get.return_value = {"code": 200, "data": "data"}
        result = self.chall(environ, Mock())
        self.assertIn(b"POST-as-GET", result[0])
        self.assertFalse(mock_get.called)
        self.assertFalse(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertFalse(mock_header.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.challenge.Challenge.parse")
    @patch("acme2certifier.acme_srv.challenge.Challenge.get")
    def test_043_chall_legacy_get(
        self, mock_get, mock_post, mock_url, mock_header, mock_body
    ):
        """chall GET allowed when legacy_acme_get is True"""
        import acme2certifier.share.acme2certifier_wsgi as wsgi_mod

        wsgi_mod.LEGACY_ACME_GET = True
        environ = {
            "REQUEST_METHOD": "GET",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_get.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.chall(environ, Mock()))
        self.assertTrue(mock_get.called)
        self.assertFalse(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertFalse(mock_header.called)
        self.assertFalse(mock_body.called)
        wsgi_mod.LEGACY_ACME_GET = False

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.challenge.Challenge.parse")
    @patch("acme2certifier.acme_srv.challenge.Challenge.get")
    def test_044_chall(self, mock_get, mock_post, mock_url, mock_header, mock_body):
        """chall POST request"""
        environ = {
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/jose+json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.chall(environ, Mock()))
        self.assertFalse(mock_get.called)
        self.assertTrue(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)
        self.assertTrue(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.order.Order.new")
    def test_045_order(self, mock_post, mock_url, mock_header, mock_body):
        """order POST request"""
        environ = {
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/jose+json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.neworders(environ, Mock()))
        self.assertTrue(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)
        self.assertTrue(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.order.Order.new")
    def test_046_order(self, mock_post, mock_url, mock_header, mock_body):
        """order unknown request type"""
        environ = {
            "REQUEST_METHOD": "UNK",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual(
            [
                b'{\n  "status": 405,\n  "message": "Method Not Allowed",\n  "detail": "Wrong request type. Expected POST."\n}'
            ],
            self.neworders(environ, Mock()),
        )
        self.assertFalse(mock_post.called)
        self.assertFalse(mock_url.called)
        self.assertFalse(mock_header.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.acme_srv.nonce.Nonce.generate_and_add")
    def test_047_nnonce(self, mock_gen, mock_header, mock_body):
        """chall GET request"""
        environ = {
            "REQUEST_METHOD": "GET",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_gen.return_value = "foo"
        self.assertFalse(self.newnonce(environ, Mock()))
        self.assertTrue(mock_gen.called)
        self.assertFalse(mock_header.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.acme_srv.nonce.Nonce.generate_and_add")
    def test_048_nnonce(self, mock_gen):
        """chall HEAD request"""
        environ = {
            "REQUEST_METHOD": "HEAD",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_gen.return_value = "foo"
        self.assertFalse(self.newnonce(environ, Mock()))
        self.assertTrue(mock_gen.called)

    @patch("acme2certifier.acme_srv.nonce.Nonce.generate_and_add")
    def test_049_nnonce(self, mock_gen):
        """chall HEAD request"""
        environ = {
            "REQUEST_METHOD": "UNK",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_gen.return_value = "foo"
        self.assertEqual(
            [
                b'{\n  "status": 405,\n  "message": "Method Not Allowed",\n  "detail": "Wrong request type. Expected HEAD or GET."\n}'
            ],
            self.newnonce(environ, Mock()),
        )
        self.assertFalse(mock_gen.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.order.Order.parse")
    def test_050_order(self, mock_post, mock_url, mock_header, mock_body):
        """order POST request"""
        environ = {
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/jose+json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.order(environ, Mock()))
        self.assertTrue(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)
        self.assertTrue(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.order.Order.new")
    def test_051_order(self, mock_post, mock_url, mock_header, mock_body):
        """order unknown request type"""
        environ = {
            "REQUEST_METHOD": "UNK",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual(
            [
                b'{\n  "status": 405,\n  "message": "Method Not Allowed",\n  "detail": "Wrong request type. Expected POST."\n}'
            ],
            self.order(environ, Mock()),
        )
        self.assertFalse(mock_post.called)
        self.assertFalse(mock_url.called)
        self.assertFalse(mock_header.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.certificate.Certificate.revoke")
    def test_052_revokecert(self, mock_post, mock_url, mock_header, mock_body):
        """order POST request"""
        environ = {
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/jose+json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.revokecert(environ, Mock()))
        self.assertTrue(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)
        self.assertTrue(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.certificate.Certificate.revoke")
    def test_053_revokecert(self, mock_post, mock_url, mock_header, mock_body):
        """order POST request"""
        environ = {
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/jose+json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200}
        self.assertFalse(self.revokecert(environ, Mock()))
        self.assertTrue(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)
        self.assertTrue(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.order.Order.new")
    def test_054_revokecert(self, mock_post, mock_url, mock_header, mock_body):
        """order unknown request type"""
        environ = {
            "REQUEST_METHOD": "UNK",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual(
            [
                b'{\n  "status": 405,\n  "message": "Method Not Allowed",\n  "detail": "Wrong request type. Expected POST."\n}'
            ],
            self.revokecert(environ, Mock()),
        )
        self.assertFalse(mock_post.called)
        self.assertFalse(mock_url.called)
        self.assertFalse(mock_header.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.share.acme2certifier_wsgi.TRIGGER_ENDPOINT_ENABLED", True)
    @patch("acme2certifier.acme_srv.trigger.Trigger.parse")
    def test_055_trigger(self, mock_post, mock_url, mock_header, mock_body):
        """trigger POST request"""
        environ = {
            "REQUEST_METHOD": "POST",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.trigger(environ, Mock()))
        self.assertTrue(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)
        self.assertTrue(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.share.acme2certifier_wsgi.TRIGGER_ENDPOINT_ENABLED", True)
    @patch("acme2certifier.acme_srv.trigger.Trigger.parse")
    def test_056_trigger(self, mock_post, mock_url, mock_header, mock_body):
        """trigger POST request"""
        environ = {
            "REQUEST_METHOD": "POST",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200}
        self.assertFalse(self.trigger(environ, Mock()))
        self.assertTrue(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)
        self.assertTrue(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.share.acme2certifier_wsgi.TRIGGER_ENDPOINT_ENABLED", True)
    @patch("acme2certifier.acme_srv.trigger.Trigger.parse")
    def test_057_trigger(self, mock_post, mock_url, mock_header, mock_body):
        """trigger unknown request type"""
        environ = {
            "REQUEST_METHOD": "UNK",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual(
            [
                b'{\n  "status": 405,\n  "message": "Method Not Allowed",\n  "detail": "Wrong request type. Expected POST."\n}'
            ],
            self.trigger(environ, Mock()),
        )
        self.assertFalse(mock_post.called)
        self.assertFalse(mock_url.called)
        self.assertFalse(mock_header.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.log_response")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.TRIGGER_ENDPOINT_ENABLED", False)
    @patch("acme2certifier.acme_srv.trigger.Trigger.parse")
    def test_058_trigger_disabled(self, mock_parse, mock_header, mock_log):
        """trigger returns 403 when endpoint gate is disabled"""
        environ = {
            "REQUEST_METHOD": "POST",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        response = self.trigger(environ, Mock())
        self.assertIn(b'"detail": "trigger endpoint disabled"', response[0])
        self.assertFalse(mock_parse.called)
        self.assertTrue(mock_header.called)
        self.assertTrue(mock_log.called)

    def test_059_notfound(self):
        """notfound"""
        environ = {
            "REQUEST_METHOD": "UNK",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        self.assertEqual(
            [
                b'{\n  "status": 404,\n  "message": "Not Found",\n  "detail": "Not Found"\n}'
            ],
            self.not_found(environ, Mock()),
        )

    @patch(
        "acme2certifier.share.acme2certifier_wsgi.CONFIG",
        _wsgi_test_config(),
    )
    def test_060_application(self):
        """Test redirect to /directory when root URL is accessed."""
        self.environ = {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "",
            "REMOTE_ADDR": "127.0.0.1",
        }
        self.start_response = MagicMock()
        self.environ["PATH_INFO"] = "/"
        response = self.application(self.environ, self.start_response)
        self.start_response.assert_called_with(
            "302 Found", [("Location", "/directory")]
        )
        self.assertEqual(response, [])

    @patch(
        "acme2certifier.share.acme2certifier_wsgi.CONFIG",
        _wsgi_test_config(),
    )
    @patch(
        "acme2certifier.acme_srv.directory.DirectoryRepository.get_db_version",
        return_value=("1.0", "script_name"),
    )
    @patch("acme2certifier.acme_srv.directory.Directory.directory_get")
    def test_061_application(self, mock_directory_get, mock_get_db_version):
        """Test accessing the /acme/directory endpoint."""
        mock_directory_get.return_value = {"code": 200, "data": "data"}
        self.environ = {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "",
            "REMOTE_ADDR": "127.0.0.1",
            "PATH_INFO": "/acme/directory",
        }
        response = self.application(self.environ, self.start_response)
        self.start_response.assert_called()
        self.assertIsInstance(response, list)

    @patch(
        "acme2certifier.share.acme2certifier_wsgi.CONFIG",
        _wsgi_test_config(),
    )
    def test_062_application(self):
        """Test accessing the /acme/acct endpoint."""
        self.environ = {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "",
            "REMOTE_ADDR": "127.0.0.1",
            "PATH_INFO": "/acme/acct",
        }
        with patch("acme2certifier.share.acme2certifier_wsgi.acct", self.acct):
            response = self.application(self.environ, self.start_response)
            self.start_response.assert_called()
            self.assertIsInstance(response, list)

    @patch(
        "acme2certifier.share.acme2certifier_wsgi.CONFIG",
        _wsgi_test_config(),
    )
    def test_063_application(self):
        """Test accessing the /acme/newaccount endpoint."""
        self.environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "",
            "REMOTE_ADDR": "127.0.0.1",
            "PATH_INFO": "/acme/newaccount",
        }
        with patch(
            "acme2certifier.share.acme2certifier_wsgi.newaccount", self.newaccount
        ):
            response = self.application(self.environ, self.start_response)
            self.start_response.assert_called()
            self.assertIsInstance(response, list)

    @patch(
        "acme2certifier.share.acme2certifier_wsgi.CONFIG",
        _wsgi_test_config(),
    )
    def test_064_application(self):
        """Test accessing an unknown endpoint."""
        self.environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "",
            "REMOTE_ADDR": "127.0.0.1",
            "PATH_INFO": "/unknown/path",
        }
        with patch(
            "acme2certifier.share.acme2certifier_wsgi.not_found", self.not_found
        ):
            response = self.application(self.environ, self.start_response)
            self.start_response.assert_called_with(
                "404 NOT FOUND", [("Content-Type", "text/plain")]
            )
            self.assertIsInstance(response, list)

    @patch("acme2certifier.share.acme2certifier_wsgi.HOUSEKEEPING_CLI_ENABLED", True)
    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.acme_srv.housekeeping.Housekeeping.parse")
    def test_065_housekeeping(self, mock_post, mock_header, mock_body):
        """housekeeping POST request"""
        environ = {
            "REQUEST_METHOD": "POST",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.housekeeping(environ, Mock()))
        self.assertTrue(mock_post.called)
        self.assertTrue(mock_header.called)
        self.assertTrue(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.acme_srv.housekeeping.Housekeeping.parse")
    def test_066_housekeeping(self, mock_post, mock_header, mock_body):
        """housekeeping POST request"""
        environ = {
            "REQUEST_METHOD": "UNK",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual(
            [
                b'{\n  "status": 405,\n  "message": "Method Not Allowed",\n  "detail": "Wrong request type. Expected POST."\n}'
            ],
            self.housekeeping(environ, Mock()),
        )
        self.assertFalse(mock_post.called)
        self.assertFalse(mock_header.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.HOUSEKEEPING_CLI_ENABLED", True)
    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.acme_srv.housekeeping.Housekeeping.parse")
    def test_067_housekeeping(self, mock_post, mock_header, mock_body):
        """housekeeping POST request without data"""
        environ = {
            "REQUEST_METHOD": "POST",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "foo": "bar"}
        self.assertFalse(self.housekeeping(environ, Mock()))
        self.assertTrue(mock_post.called)
        self.assertTrue(mock_header.called)
        self.assertTrue(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.HOUSEKEEPING_CLI_ENABLED", False)
    @patch("acme2certifier.share.acme2certifier_wsgi.log_response")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.acme_srv.housekeeping.Housekeeping.parse")
    def test_068_housekeeping_disabled(self, mock_parse, mock_header, mock_log):
        """housekeeping returns 403 when endpoint gate is disabled"""
        environ = {
            "REQUEST_METHOD": "POST",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = [("Content-Type", "application/json")]
        response = self.housekeeping(environ, Mock())
        self.assertIn(b'"detail": "housekeeping CLI endpoint disabled"', response[0])
        self.assertFalse(mock_parse.called)
        self.assertTrue(mock_log.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.renewalinfo.Renewalinfo.update")
    @patch("acme2certifier.acme_srv.renewalinfo.Renewalinfo.get")
    def test_069_renewalinfo(
        self, mock_get, mock_post, mock_url, mock_header, mock_body
    ):
        """renewalinfo unknown request method"""
        environ = {
            "REQUEST_METHOD": "UNK",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        # mock_post.return_value = {'code': 200, 'data': 'data'}
        self.assertEqual(
            [
                b'{\n  "status": 405,\n  "message": "Method Not Allowed",\n  "detail": "Wrong request type. Expected POST."\n}'
            ],
            self.renewalinfo(environ, Mock()),
        )
        self.assertFalse(mock_get.called)
        self.assertFalse(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertFalse(mock_header.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.renewalinfo.Renewalinfo.update")
    @patch("acme2certifier.acme_srv.renewalinfo.Renewalinfo.get")
    def test_070_renewalinfo(
        self, mock_get, mock_post, mock_url, mock_header, mock_body
    ):
        """renewalinfo GET request"""
        environ = {
            "REQUEST_METHOD": "GET",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_get.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.renewalinfo(environ, Mock()))
        self.assertTrue(mock_get.called)
        self.assertFalse(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.renewalinfo.Renewalinfo.update")
    @patch("acme2certifier.acme_srv.renewalinfo.Renewalinfo.get")
    def test_071_renewalinfo(
        self, mock_get, mock_post, mock_url, mock_header, mock_body
    ):
        """renewalinfo GET request"""
        environ = {
            "REQUEST_METHOD": "GET",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_get.return_value = {"code": 200}
        self.assertFalse(self.renewalinfo(environ, Mock()))
        self.assertTrue(mock_get.called)
        self.assertFalse(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.renewalinfo.Renewalinfo.update")
    @patch("acme2certifier.acme_srv.renewalinfo.Renewalinfo.get")
    def test_072_renewalinfot(
        self, mock_get, mock_post, mock_url, mock_header, mock_body
    ):
        """renewalinfo POST request"""
        environ = {
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/jose+json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual([], self.renewalinfo(environ, Mock()))
        self.assertFalse(mock_get.called)
        self.assertTrue(mock_post.called)
        self.assertTrue(mock_url.called)
        self.assertTrue(mock_header.called)
        self.assertTrue(mock_body.called)

    def test_073_get_path_with_prefix(self):
        from acme2certifier.share.acme2certifier_wsgi import get_path_with_prefix

        # No Directory/url_prefix in config
        environ = {"PATH_INFO": "/foo/bar"}
        config = {}
        self.assertEqual(get_path_with_prefix(environ, config), "foo/bar")

        # Directory/url_prefix present, prefix matches
        environ = {"PATH_INFO": "/api/v1/resource"}
        config = {"Directory": {"url_prefix": "api/v1"}}
        self.assertEqual(get_path_with_prefix(environ, config), "resource")

        # Directory/url_prefix present, prefix does not match
        environ = {"PATH_INFO": "/other/resource"}
        config = {"Directory": {"url_prefix": "api/v1"}}
        self.assertEqual(get_path_with_prefix(environ, config), "other/resource")

        # Directory/url_prefix is empty string
        environ = {"PATH_INFO": "/foo/bar"}
        config = {"Directory": {"url_prefix": ""}}
        self.assertEqual(get_path_with_prefix(environ, config), "foo/bar")

        # PATH_INFO is empty
        environ = {"PATH_INFO": ""}
        config = {"Directory": {"url_prefix": "api/v1"}}
        self.assertEqual(get_path_with_prefix(environ, config), "")

        # PATH_INFO does not start with slash
        environ = {"PATH_INFO": "foo/bar"}
        config = {"Directory": {"url_prefix": "foo"}}
        self.assertEqual(get_path_with_prefix(environ, config), "bar")

        # PATH_INFO is just the prefix
        environ = {"PATH_INFO": "/api/v1/"}
        config = {"Directory": {"url_prefix": "api/v1"}}
        self.assertEqual(get_path_with_prefix(environ, config), "")

        # PATH_INFO is None
        environ = {}
        config = {"Directory": {"url_prefix": "api/v1"}}
        self.assertEqual(get_path_with_prefix(environ, config), "")

        # Directory key missing
        environ = {"PATH_INFO": "/foo/bar"}
        config = {}
        self.assertEqual(get_path_with_prefix(environ, config), "foo/bar")

        # url_prefix key missing
        environ = {"PATH_INFO": "/foo/bar"}
        config = {"Directory": {}}
        self.assertEqual(get_path_with_prefix(environ, config), "foo/bar")

        # url_prefix with trailing slash
        environ = {"PATH_INFO": "/api/v1/resource"}
        config = {"Directory": {"url_prefix": "api/v1/"}}
        self.assertEqual(get_path_with_prefix(environ, config), "resource")

        # PATH_INFO with multiple leading slashes
        environ = {"PATH_INFO": "///api/v1/resource"}
        config = {"Directory": {"url_prefix": "api/v1"}}
        self.assertEqual(get_path_with_prefix(environ, config), "resource")

        # PATH_INFO with only slash
        environ = {"PATH_INFO": "/"}
        config = {"Directory": {"url_prefix": "api/v1"}}
        self.assertEqual(get_path_with_prefix(environ, config), "")

        # PATH_INFO to check fix for #313
        environ = {"PATH_INFO": "/directory"}
        config = {"Directory": {"url_prefix": "/dfoo"}}
        self.assertEqual(get_path_with_prefix(environ, config), "directory")

        # test for cornercase where PATH_INFO starts with url_prefix but is not actually a match
        environ = {"PATH_INFO": "api/v10/resource"}
        config = {"Directory": {"url_prefix": "api/v1"}}
        self.assertEqual(get_path_with_prefix(environ, config), "api/v10/resource")

        # test for cornercase where PATH_INFO is None and url_prefix is present
        environ = {"PATH_INFO": None}
        config = {"Directory": {"url_prefix": "api/v1"}}
        self.assertEqual(get_path_with_prefix(environ, config), "")

    def test_074_application_url_match(self):
        """Test application() returns correct callback for matching URL pattern."""
        # Patch URLS and callback
        import acme2certifier.share.acme2certifier_wsgi as wsgi_mod

        called = {}

        def fake_callback(environ, start_response):
            called["called"] = True
            return ["matched"]

        # Save and patch URLS
        orig_URLS = wsgi_mod.URLS[:]
        wsgi_mod.URLS.clear()
        wsgi_mod.URLS.append((r"^foo", fake_callback))
        try:
            environ = {"PATH_INFO": "foo"}
            start_response = lambda *a, **kw: None
            result = wsgi_mod.application(environ, start_response)
            self.assertEqual(result, ["matched"])
            self.assertTrue(called.get("called"))
        finally:
            wsgi_mod.URLS[:] = orig_URLS

    def test_075_application_url_no_match(self):
        """Test application() calls not_found if no URL matches."""
        import acme2certifier.share.acme2certifier_wsgi as wsgi_mod

        # Patch URLS to empty and patch not_found
        orig_URLS = wsgi_mod.URLS[:]
        orig_not_found = wsgi_mod.not_found
        wsgi_mod.URLS.clear()
        called = {}

        def fake_not_found(environ, start_response):
            called["not_found"] = True
            return ["notfound"]

        wsgi_mod.not_found = fake_not_found
        try:
            environ = {"PATH_INFO": "doesnotmatch"}
            start_response = lambda *a, **kw: None
            result = wsgi_mod.application(environ, start_response)
            self.assertEqual(result, ["notfound"])
            self.assertTrue(called.get("not_found"))
        finally:
            wsgi_mod.not_found = orig_not_found
            wsgi_mod.URLS[:] = orig_URLS

    def test_076_application_challenge_url_at_module_load(self):
        """Challenge URL is registered once when CAhandler.acme_url is set."""
        import acme2certifier.share.acme2certifier_wsgi as wsgi_mod

        orig_URLS = wsgi_mod.URLS[:]
        called = {}

        def fake_callback(environ, start_response):
            called["challenge"] = True
            return ["challenge"]

        wsgi_mod.URLS.clear()
        wsgi_mod.URLS.append((r"^.well-known/acme-challenge/", fake_callback))
        try:
            environ = {"PATH_INFO": ".well-known/acme-challenge/abc"}
            start_response = lambda *a, **kw: None
            result = wsgi_mod.application(environ, start_response)
            self.assertEqual(result, ["challenge"])
            self.assertTrue(called.get("challenge"))
        finally:
            wsgi_mod.URLS[:] = orig_URLS

    def test_077_application_does_not_grow_urls(self):
        """application() must not append routes on each request (M8)."""
        import acme2certifier.share.acme2certifier_wsgi as wsgi_mod

        orig_CONFIG = dict(wsgi_mod.CONFIG)
        orig_URLS = wsgi_mod.URLS[:]
        wsgi_mod.CONFIG["CAhandler"] = {"acme_url": "something"}
        before = len(wsgi_mod.URLS)
        try:
            environ = {"PATH_INFO": "doesnotmatch"}
            start_response = lambda *a, **kw: None
            for _ in range(5):
                wsgi_mod.application(environ, start_response)
            self.assertEqual(len(wsgi_mod.URLS), before)
        finally:
            wsgi_mod.URLS[:] = orig_URLS
            wsgi_mod.CONFIG.clear()
            wsgi_mod.CONFIG.update(orig_CONFIG)

    def test_078_redirect_with_url_prefix(self):
        """Test redirect() covers the 'if URL_PREFIX:' branch (line 527)."""
        import acme2certifier.share.acme2certifier_wsgi as wsgi_mod

        # Save and patch URL_PREFIX
        orig_url_prefix = wsgi_mod.URL_PREFIX
        wsgi_mod.URL_PREFIX = "/my-prefix"
        called = {}

        def fake_start_response(status, headers):
            called["status"] = status
            called["headers"] = headers

        try:
            result = wsgi_mod.redirect({}, fake_start_response)
            self.assertEqual(result, [])
            self.assertEqual(called["status"], "302 Found")
            self.assertIn(("Location", "/my-prefix/directory"), called["headers"])
        finally:
            wsgi_mod.URL_PREFIX = orig_url_prefix

    def test_079_get_handler_cls_address_string(self):
        """Test get_handler_cls() returns handler with correct address_string()."""
        handler_cls = self.get_handler_cls()

        # Create a dummy instance with client_address attribute
        class DummyRequest:
            pass

        dummy = DummyRequest()
        dummy.client_address = ("1.2.3.4", 12345)
        # The handler expects self.client_address, so we set it
        # The handler may expect more, but for address_string() only client_address is needed
        handler = handler_cls.__new__(handler_cls)
        handler.client_address = dummy.client_address
        result = handler.address_string()
        self.assertEqual(result, "1.2.3.4")

    def test_080_get_path_with_prefix_exact_prefix_match(self):
        """PATH_INFO equal to url_prefix (no trailing slash) returns empty path"""
        from acme2certifier.share.acme2certifier_wsgi import get_path_with_prefix

        environ = {"PATH_INFO": "/api/v1"}
        config = {"Directory": {"url_prefix": "api/v1"}}
        self.assertEqual(get_path_with_prefix(environ, config), "")

        environ = {"PATH_INFO": "/my-prefix"}
        config = {"Directory": {"url_prefix": "/my-prefix/"}}
        self.assertEqual(get_path_with_prefix(environ, config), "")

    def test_081_urls_register_optional_endpoints_when_enabled(self):
        """Module import appends /housekeeping and /trigger when gates are True"""
        import importlib

        with (
            patch(
                "acme2certifier.acme_srv.trigger.resolve_trigger_endpoint",
                return_value=True,
            ),
            patch(
                "acme2certifier.acme_srv.housekeeping.resolve_housekeeping_cli_endpoint",
                return_value=True,
            ),
        ):
            sys.modules.pop(_WSGI_MODULE, None)
            wsgi_mod = importlib.import_module(_WSGI_MODULE)

        patterns = [pattern for pattern, _callback in wsgi_mod.URLS]
        self.assertIn("^housekeeping(/.*)?$", patterns)
        self.assertIn("^trigger(/.*)?$", patterns)
        self.assertTrue(wsgi_mod.HOUSEKEEPING_CLI_ENABLED)
        self.assertTrue(wsgi_mod.TRIGGER_ENDPOINT_ENABLED)

    def test_082_urls_reject_unanchored_resource_aliases(self):
        """Resource routes do not match aliases like acctFOO or orderstuff"""
        import re
        import importlib

        patterns = {
            "acct": r"^acme/acct(/.*)?$",
            "order": r"^acme/order(/.*)?$",
            "authz": r"^acme/authz(/.*)?$",
            "key-change": r"^acme/key-change$",
            "revokecert": r"^acme/revokecert$",
        }
        self.assertIsNone(re.search(patterns["acct"], "acme/acctFOO"))
        self.assertIsNotNone(re.search(patterns["acct"], "acme/acct/abc"))
        self.assertIsNone(re.search(patterns["order"], "acme/orderstuff"))
        self.assertIsNotNone(re.search(patterns["order"], "acme/order/x/finalize"))
        self.assertIsNone(re.search(patterns["authz"], "acme/authzExtra"))
        self.assertIsNotNone(re.search(patterns["key-change"], "acme/key-change"))
        self.assertIsNone(re.search(patterns["key-change"], "acme/key-change/extra"))
        self.assertIsNone(re.search(patterns["revokecert"], "acme/revokecertX"))

        wsgi_mod = importlib.import_module(_WSGI_MODULE)
        live = {pattern for pattern, _callback in wsgi_mod.URLS}
        for pattern in patterns.values():
            self.assertIn(pattern, live)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.renewalinfo.Renewalinfo.update")
    @patch("acme2certifier.acme_srv.renewalinfo.Renewalinfo.get")
    def test_083_renewalinfo_post_error_body(
        self, mock_get, mock_post, mock_url, mock_header, mock_body
    ):
        """renewalinfo POST with ACME problem returns JSON body"""
        environ = {
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/jose+json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {
            "code": 403,
            "data": {"type": "urn:ietf:params:acme:error:unauthorized"},
        }
        result = self.renewalinfo(environ, Mock())
        self.assertEqual(
            [b'{"type": "urn:ietf:params:acme:error:unauthorized"}'],
            result,
        )
        mock_header.assert_called_once_with(mock_post.return_value, True)
        self.assertFalse(mock_get.called)
        self.assertTrue(mock_post.called)
        self.assertTrue(mock_body.called)

    def test_084_otel_peek_wsgi_body(self):
        """peek restores wsgi.input and skips oversized or unreadable bodies"""
        wsgi_mod = importlib.import_module(_WSGI_MODULE)
        with patch.object(wsgi_mod, "is_otel_enabled", return_value=False):
            self.assertEqual(b"", wsgi_mod._otel_peek_wsgi_body({}))
        with patch.object(wsgi_mod, "is_otel_enabled", return_value=True):
            self.assertEqual(
                b"", wsgi_mod._otel_peek_wsgi_body({"CONTENT_LENGTH": "nope"})
            )
            self.assertEqual(
                b"",
                wsgi_mod._otel_peek_wsgi_body(
                    {"CONTENT_LENGTH": "0", "wsgi.input": io.BytesIO(b"")}
                ),
            )
            with patch.object(wsgi_mod, "jws_trace_body_max_bytes", return_value=1):
                self.assertEqual(
                    b"",
                    wsgi_mod._otel_peek_wsgi_body(
                        {"CONTENT_LENGTH": "4", "wsgi.input": io.BytesIO(b"abcd")}
                    ),
                )
            environ = {"CONTENT_LENGTH": "4", "wsgi.input": io.BytesIO(b"abcd")}
            self.assertEqual(b"abcd", wsgi_mod._otel_peek_wsgi_body(environ))
            self.assertEqual(b"abcd", environ["wsgi.input"].read())

    def test_085_application_start_response_status_and_exc_info(self):
        """bad status is ignored; exc_info is forwarded to the WSGI server"""
        wsgi_mod = importlib.import_module(_WSGI_MODULE)

        def fake_not_found(_environ, start_response):
            start_response("bogus", [])
            start_response("200 OK", [], (ValueError, ValueError("x"), None))
            return [b"nf"]

        real_start = MagicMock()
        with patch.object(wsgi_mod, "not_found", fake_not_found):
            result = wsgi_mod.application(
                {"PATH_INFO": "zz-unmatched", "REQUEST_METHOD": "GET"}, real_start
            )
        self.assertEqual([b"nf"], result)
        self.assertEqual("bogus", real_start.call_args_list[0].args[0])
        self.assertEqual(
            (ValueError, real_start.call_args_list[1].args[2][1].__class__),
            (ValueError, ValueError),
        )
        self.assertIsInstance(real_start.call_args_list[1].args[2][1], ValueError)

    def test_086_http_status_line_unknown_code(self):
        """unknown ACME codes must not KeyError"""
        wsgi_mod = importlib.import_module(_WSGI_MODULE)
        self.assertEqual(wsgi_mod.http_status_line(429), "429 Too Many Requests")
        self.assertEqual(wsgi_mod.http_status_line(599), "599 Error")
        self.assertEqual(wsgi_mod.http_status_line(200), "200 OK")
        self.assertEqual(wsgi_mod.http_status_line(201), "201 Created")

    def test_087_application_unhandled_exception_returns_nonce(self):
        """handler crashes become ACME 500 with Replay-Nonce"""
        wsgi_mod = importlib.import_module(_WSGI_MODULE)

        def boom(_environ, _start_response):
            raise RuntimeError("boom")

        real_start = MagicMock()
        with (
            patch.object(wsgi_mod, "not_found", boom),
            patch.object(
                wsgi_mod.Nonce,
                "generate_and_add",
                return_value="nonce-l13",
            ),
        ):
            result = wsgi_mod.application(
                {"PATH_INFO": "zz-unmatched", "REQUEST_METHOD": "POST"}, real_start
            )
        self.assertEqual(real_start.call_args.args[0], "500 Internal Server Error")
        headers = dict(real_start.call_args.args[1])
        self.assertEqual(headers.get("Replay-Nonce"), "nonce-l13")
        self.assertIn(b"serverInternal", result[0])

    def test_088_unhandled_exception_nonce_failure(self):
        """Nonce issuance failure still returns ACME 500 without Replay-Nonce"""
        wsgi_mod = importlib.import_module(_WSGI_MODULE)
        real_start = MagicMock()
        with patch.object(
            wsgi_mod.Nonce,
            "generate_and_add",
            side_effect=RuntimeError("nonce fail"),
        ):
            result = wsgi_mod.unhandled_exception_response(real_start)
        headers = dict(real_start.call_args.args[1])
        self.assertNotIn("Replay-Nonce", headers)
        self.assertIn(b"serverInternal", result[0])

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.certificate.Certificate.new_post")
    @patch("acme2certifier.acme_srv.certificate.Certificate.new_get")
    def test_089_cert_get_bytes_and_dict_bodies(
        self, mock_get, mock_post, mock_url, mock_header, mock_body
    ):
        """cert GET returns bytes as-is and JSON-encodes dict bodies"""
        environ = {
            "REQUEST_METHOD": "GET",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_header.return_value = {"header": "foo"}
        mock_get.return_value = {"code": 200, "data": b"raw-bytes"}
        self.assertEqual([b"raw-bytes"], self.cert(environ, Mock()))

        mock_get.return_value = {"code": 200, "data": {"status": "valid"}}
        body = self.cert(environ, Mock())
        self.assertEqual(1, len(body))
        self.assertIn(b'"status": "valid"', body[0])
        self.assertFalse(mock_post.called)
        self.assertFalse(mock_body.called)

    def test_090_urls_register_acmechallenge_when_acme_url(self):
        """Module import appends ACME HTTP-01 route when CAhandler.acme_url is set"""
        cfg_path = os.path.join(self._tmpdir, "acme_srv_acme_url.cfg")
        with open(cfg_path, "w", encoding="utf-8") as handle:
            handle.write("[CAhandler]\nacme_url = http://acme.example/directory\n")
        with patch.dict(
            os.environ,
            {
                "ACME_SRV_CONFIGFILE": cfg_path,
                "ACME2CERTIFIER_BASE_DIR": self._tmpdir,
                "ACME2CERTIFIER_DEBUG": "0",
            },
        ):
            sys.modules.pop(_WSGI_MODULE, None)
            wsgi_mod = importlib.import_module(_WSGI_MODULE)
        patterns = [pattern for pattern, _callback in wsgi_mod.URLS]
        self.assertIn("^.well-known/acme-challenge/", patterns)

    def test_091_get_request_body_negative_content_length(self):
        """get_request_body does not read until EOF on a negative CONTENT_LENGTH"""
        environ = {"wsgi.input": StringIO("""foo"""), "CONTENT_LENGTH": "-1"}
        self.assertFalse(self.get_request_body(environ))

    def test_092_get_request_body_too_large(self):
        """get_request_body does not buffer a body above MAX_REQUEST_BODY_SIZE"""
        wsgi_mod = importlib.import_module(_WSGI_MODULE)

        wsgi_input = Mock()
        wsgi_input.read.return_value = ""
        environ = {
            "wsgi.input": wsgi_input,
            "CONTENT_LENGTH": str(wsgi_mod.MAX_REQUEST_BODY_SIZE + 1),
        }
        self.assertFalse(self.get_request_body(environ))
        wsgi_input.read.assert_called_once_with(0)

        wsgi_input.reset_mock()
        environ["CONTENT_LENGTH"] = str(wsgi_mod.MAX_REQUEST_BODY_SIZE)
        self.get_request_body(environ)
        wsgi_input.read.assert_called_once_with(wsgi_mod.MAX_REQUEST_BODY_SIZE)

    def test_093_application_request_too_large(self):
        """application() answers 413 without reading an oversized body"""
        wsgi_mod = importlib.import_module(_WSGI_MODULE)

        wsgi_input = Mock()
        start_response = Mock()
        for path in ("/acme/newaccount", "/acme/authz/foo", "/doesnotmatch"):
            start_response.reset_mock()
            environ = {
                "PATH_INFO": path,
                "REQUEST_METHOD": "POST",
                "REMOTE_ADDR": "REMOTE_ADDR",
                "CONTENT_LENGTH": str(wsgi_mod.MAX_REQUEST_BODY_SIZE + 1),
                "wsgi.input": wsgi_input,
            }
            result = wsgi_mod.application(environ, start_response)
            self.assertEqual(
                (
                    "413 Content Too Large",
                    [("Content-Type", "application/problem+json")],
                ),
                start_response.call_args[0],
            )
            self.assertEqual(413, json.loads(result[0])["status"])
        self.assertFalse(wsgi_input.read.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.acme_srv.authorization.Authorization.new_post")
    def test_094_authz_request_too_large(self, mock_post, mock_header):
        """authz post does not buffer a body above MAX_REQUEST_BODY_SIZE"""
        wsgi_mod = importlib.import_module(_WSGI_MODULE)

        wsgi_input = Mock()
        wsgi_input.read.return_value = ""
        environ = {
            "CONTENT_LENGTH": str(wsgi_mod.MAX_REQUEST_BODY_SIZE + 1),
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/jose+json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
            "wsgi.input": wsgi_input,
        }
        mock_header.return_value = {"header": "foo"}
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.authz(environ, Mock()))
        wsgi_input.read.assert_called_once_with(0)
        mock_post.assert_called_once_with("")

    @patch("acme2certifier.share.acme2certifier_wsgi.log_response")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.acme_srv.account.Account.parse")
    def test_095_acct_nested_data_is_not_indented(
        self, mock_parse, mock_body, mock_url, mock_header, mock_log
    ):
        """acct - body size follows the data and not its nesting depth"""
        environ = {
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        data = [0] * 1000
        for _ in range(300):
            data = [data]
        mock_parse.return_value = {"code": 200, "data": {"key": data}}
        result = self.acct(environ, Mock())
        self.assertEqual({"key": data}, json.loads(result[0]))
        self.assertLess(len(result[0]), 5000)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    def test_096_jws_post_content_type(self, mock_url, mock_body):
        """JWS POST with a media type other than application/jose+json gets a 415"""
        for handler in (
            self.acct,
            self.authz,
            self.newaccount,
            self.cert,
            self.chall,
            self.neworders,
            self.order,
            self.renewalinfo,
            self.revokecert,
        ):
            for content_type in (
                None,
                "",
                "text/plain",
                "application/json",
                "application/x-www-form-urlencoded",
                "multipart/form-data; boundary=application/jose+json",
                "text/plain; charset=application/jose+json",
            ):
                with self.subTest(handler=handler.__name__, content_type=content_type):
                    environ = {
                        "REQUEST_METHOD": "POST",
                        "REMOTE_ADDR": "REMOTE_ADDR",
                        "PATH_INFO": "PATH_INFO",
                    }
                    if content_type is not None:
                        environ["CONTENT_TYPE"] = content_type
                    start_response = Mock()
                    result = handler(environ, start_response)
                    self.assertEqual(415, json.loads(result[0])["status"])
                    start_response.assert_called_once_with(
                        "415 Unsupported Media Type",
                        [("Content-Type", "application/problem+json")],
                    )
        self.assertFalse(mock_url.called)
        self.assertFalse(mock_body.called)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.challenge.Challenge.parse")
    def test_097_jws_post_content_type(self, mock_post, mock_url, mock_body):
        """JWS POST passes when application/jose+json has parameters or other case"""
        mock_post.return_value = {"code": 200, "data": "data"}
        for content_type in (
            "application/jose+json; charset=utf-8",
            "Application/JOSE+JSON",
        ):
            with self.subTest(content_type=content_type):
                environ = {
                    "REQUEST_METHOD": "POST",
                    "CONTENT_TYPE": content_type,
                    "REMOTE_ADDR": "REMOTE_ADDR",
                    "PATH_INFO": "PATH_INFO",
                }
                self.assertEqual([b'"data"'], self.chall(environ, Mock()))
        self.assertEqual(2, mock_post.call_count)

    @patch("acme2certifier.share.acme2certifier_wsgi.get_request_body")
    @patch("acme2certifier.share.acme2certifier_wsgi.create_header")
    @patch("acme2certifier.share.acme2certifier_wsgi.get_url")
    @patch("acme2certifier.acme_srv.trigger.Trigger.parse")
    def test_098_trigger_content_type(
        self, mock_post, mock_url, mock_header, mock_body
    ):
        """trigger POST carries no JWS, so application/json is still accepted"""
        import acme2certifier.share.acme2certifier_wsgi as wsgi_mod

        wsgi_mod.TRIGGER_ENDPOINT_ENABLED = True
        environ = {
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/json",
            "REMOTE_ADDR": "REMOTE_ADDR",
            "PATH_INFO": "PATH_INFO",
        }
        mock_post.return_value = {"code": 200, "data": "data"}
        self.assertEqual([b'"data"'], self.trigger(environ, Mock()))
        self.assertTrue(mock_post.called)


if __name__ == "__main__":

    unittest.main()
