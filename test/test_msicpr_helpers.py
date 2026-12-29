#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for ms_icpr helpers"""

# pylint: disable=C0415, W0212
import socket
import sys
import threading
import unittest
from importlib.util import find_spec
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

sys.path.insert(0, ".")
sys.path.insert(1, "..")


requires_impacket = unittest.skipUnless(
    find_spec("impacket") is not None, "Requires optional impacket dependency"
)


@requires_impacket
class TestMsWcceErrors(unittest.TestCase):
    """tests for ms_icpr.errors"""

    def test_001_translate_error_code_known(self):
        """translate_error_code returns known HRESULT message"""
        from acme2certifier.cahandlers.ms_icpr.errors import translate_error_code
        from impacket import hresult_errors

        error_code = next(iter(hresult_errors.ERROR_MESSAGES))
        short, verbose = hresult_errors.ERROR_MESSAGES[error_code]
        result = translate_error_code(error_code)
        self.assertIn("code: 0x%x" % (error_code & 0xFFFFFFFF), result)
        self.assertIn(short, result)
        self.assertIn(verbose, result)

    def test_002_translate_error_code_unknown(self):
        """translate_error_code returns unknown message for unmapped codes"""
        from acme2certifier.cahandlers.ms_icpr.errors import translate_error_code

        result = translate_error_code(0xDEADBEEF)
        self.assertEqual("unknown error code: 0xdeadbeef", result)


class TestMsWcceTarget(unittest.TestCase):
    """tests for ms_icpr.target"""

    def test_003_is_ip_true(self):
        """is_ip returns True for IPv4 addresses"""
        from acme2certifier.cahandlers.ms_icpr.target import is_ip

        self.assertTrue(is_ip("127.0.0.1"))

    def test_004_is_ip_false(self):
        """is_ip returns False for hostnames"""
        from acme2certifier.cahandlers.ms_icpr.target import is_ip

        self.assertFalse(is_ip("example.com"))

    def test_005_dnsresolver_from_options_uses_ns(self):
        """DnsResolver.from_options prefers options.ns"""
        from acme2certifier.cahandlers.ms_icpr.target import DnsResolver

        options = SimpleNamespace(ns="8.8.8.8", dns_tcp=True)
        target = SimpleNamespace(dc_ip="1.1.1.1")
        resolver = DnsResolver.from_options(options, target)
        self.assertEqual(["8.8.8.8"], resolver.resolver.nameservers)
        self.assertTrue(resolver.use_tcp)

    def test_006_dnsresolver_from_options_falls_back_to_dc_ip(self):
        """DnsResolver.from_options falls back to target.dc_ip"""
        from acme2certifier.cahandlers.ms_icpr.target import DnsResolver

        options = SimpleNamespace(ns=None, dns_tcp=False)
        target = SimpleNamespace(dc_ip="9.9.9.9")
        resolver = DnsResolver.from_options(options, target)
        self.assertEqual(["9.9.9.9"], resolver.resolver.nameservers)
        self.assertFalse(resolver.use_tcp)

    def test_007_dnsresolver_create_uses_ns(self):
        """DnsResolver.create uses explicit nameserver"""
        from acme2certifier.cahandlers.ms_icpr.target import DnsResolver

        target = SimpleNamespace(dc_ip="1.1.1.1")
        resolver = DnsResolver.create(target=target, ns_="8.8.4.4", dns_tcp=True)
        self.assertEqual(["8.8.4.4"], resolver.resolver.nameservers)
        self.assertTrue(resolver.use_tcp)

    def test_008_dnsresolver_create_falls_back_to_dc_ip(self):
        """DnsResolver.create falls back to target.dc_ip"""
        from acme2certifier.cahandlers.ms_icpr.target import DnsResolver

        target = SimpleNamespace(dc_ip="1.2.3.4")
        resolver = DnsResolver.create(target=target, ns_=None, dns_tcp=False)
        self.assertEqual(["1.2.3.4"], resolver.resolver.nameservers)

    def test_009_dnsresolver_resolve_from_cache(self):
        """DnsResolver.resolve returns cached mapping"""
        from acme2certifier.cahandlers.ms_icpr.target import DnsResolver

        resolver = DnsResolver()
        resolver.mappings["host.example"] = "10.0.0.1"
        self.assertEqual("10.0.0.1", resolver.resolve("host.example"))

    def test_010_dnsresolver_resolve_ip_passthrough(self):
        """DnsResolver.resolve returns IP addresses unchanged"""
        from acme2certifier.cahandlers.ms_icpr.target import DnsResolver

        resolver = DnsResolver()
        self.assertEqual("10.0.0.2", resolver.resolve("10.0.0.2"))

    def test_011_dnsresolver_resolve_via_nameserver(self):
        """DnsResolver.resolve uses resolver answers when available"""
        from acme2certifier.cahandlers.ms_icpr.target import DnsResolver

        resolver = DnsResolver()
        resolver.resolver.nameservers = ["8.8.8.8"]
        resolver.use_tcp = False
        answer = Mock()
        answer.to_text.return_value = "10.1.2.3"
        with patch.object(resolver.resolver, "resolve", return_value=[answer]):
            self.assertEqual("10.1.2.3", resolver.resolve("host.example"))
        self.assertEqual("10.1.2.3", resolver.mappings["host.example"])

    def test_012_dnsresolver_resolve_empty_answers_then_gethostbyname(self):
        """DnsResolver.resolve falls back to gethostbyname on empty answers"""
        from acme2certifier.cahandlers.ms_icpr.target import DnsResolver

        resolver = DnsResolver()
        resolver.use_tcp = False
        mock_resolver = Mock()
        mock_resolver.nameservers = [None]
        mock_resolver.resolve.return_value = []
        resolver.resolver = mock_resolver
        with patch(
            "acme2certifier.cahandlers.ms_icpr.target.socket.gethostbyname",
            return_value="10.9.8.7",
        ):
            self.assertEqual("10.9.8.7", resolver.resolve("host.example"))
        mock_resolver.resolve.assert_called_once()

    def test_013_dnsresolver_resolve_failure_returns_hostname(self):
        """DnsResolver.resolve returns hostname when all lookups fail"""
        from acme2certifier.cahandlers.ms_icpr.target import DnsResolver

        resolver = DnsResolver()
        resolver.resolver.nameservers = ["8.8.8.8"]
        resolver.use_tcp = False
        with (
            patch.object(
                resolver.resolver, "resolve", side_effect=Exception("dns fail")
            ),
            patch(
                "acme2certifier.cahandlers.ms_icpr.target.socket.gethostbyname",
                side_effect=Exception("local fail"),
            ),
            self.assertLogs(level="WARNING") as lcm,
        ):
            self.assertEqual("host.example", resolver.resolve("host.example"))
        self.assertTrue(
            any("Failed to resolve: host.example" in msg for msg in lcm.output)
        )

    def test_014_target_init_defaults_and_warning(self):
        """Target warns on empty password and resolves remote_name"""
        from acme2certifier.cahandlers.ms_icpr.target import Target

        with patch(
            "acme2certifier.cahandlers.ms_icpr.target.DnsResolver.create"
        ) as mock_create:
            mock_resolver = Mock()
            mock_resolver.resolve.return_value = "10.0.0.5"
            mock_create.return_value = mock_resolver
            with self.assertLogs(level="WARNING") as lcm:
                target = Target(
                    domain=None,
                    username="user",
                    password="",
                    remote_name="ca.example",
                    dc_ip="1.1.1.1",
                )
        self.assertEqual("", target.domain)
        self.assertEqual("10.0.0.5", target.target_ip)
        self.assertIn(
            "Empty password supplied for user 'user'",
            " ".join(lcm.output),
        )
        self.assertIn("<Target (", repr(target))

    def test_015_target_init_remote_name_ip(self):
        """Target uses remote_name as target_ip when remote_name is an IP"""
        from acme2certifier.cahandlers.ms_icpr.target import Target

        with patch(
            "acme2certifier.cahandlers.ms_icpr.target.DnsResolver.create"
        ) as mock_create:
            mock_create.return_value = Mock()
            target = Target(
                domain="DOMAIN",
                username="user",
                password="pass",
                remote_name="192.168.1.10",
                no_pass=True,
            )
        self.assertEqual("192.168.1.10", target.target_ip)
        self.assertEqual("DOMAIN", target.domain)

    def test_016_target_repr_redacts_secrets(self):
        """Target.__repr__ redacts password, hashes, and Kerberos TGT"""
        from acme2certifier.cahandlers.ms_icpr.target import Target

        with patch(
            "acme2certifier.cahandlers.ms_icpr.target.DnsResolver.create"
        ) as mock_create:
            mock_create.return_value = Mock()
            target = Target(
                domain="DOMAIN",
                username="user",
                password="super-secret",
                remote_name="192.168.1.10",
                no_pass=True,
                tgt={"ticket": "secret-tgt"},
            )
        target.lmhash = "aabbccdd"
        target.nthash = "11223344"
        rendered = repr(target)
        self.assertIn("<Target (", rendered)
        self.assertIn("'username': 'user'", rendered)
        self.assertIn("'domain': 'DOMAIN'", rendered)
        self.assertNotIn("super-secret", rendered)
        self.assertNotIn("secret-tgt", rendered)
        self.assertNotIn("aabbccdd", rendered)
        self.assertNotIn("11223344", rendered)
        self.assertIn("'password': '******'", rendered)
        self.assertIn("'lmhash': '******'", rendered)
        self.assertIn("'nthash': '******'", rendered)
        self.assertIn("'tgt': '******'", rendered)


@requires_impacket
class TestMsWcceRpc(unittest.TestCase):
    """tests for ms_icpr.rpc"""

    def setUp(self):
        from impacket.uuid import uuidtup_to_bin

        self.interface = uuidtup_to_bin(("91ae6020-9e3c-11cf-8d7c-00aa00c091be", "0.0"))

    def _target(self):
        return SimpleNamespace(
            target_ip="10.0.0.1",
            remote_name="ca.example",
            username="user",
            password="pass",
            domain="DOMAIN",
            lmhash="",
            nthash="",
            dc_ip="10.0.0.2",
            do_kerberos=False,
        )

    @patch("acme2certifier.cahandlers.ms_icpr.rpc.transport.DCERPCTransportFactory")
    def test_017_get_dce_rpc_from_string_binding(self, mock_factory):
        """get_dce_rpc_from_string_binding configures transport and returns dce"""
        from acme2certifier.cahandlers.ms_icpr.rpc import (
            get_dce_rpc_from_string_binding,
        )
        from impacket.dcerpc.v5 import rpcrt

        mock_transport = Mock()
        mock_dce = Mock()
        mock_transport.get_dce_rpc.return_value = mock_dce
        mock_factory.return_value = mock_transport
        target = self._target()

        dce = get_dce_rpc_from_string_binding(
            "ncacn_np:10.0.0.1[\\pipe\\cert]",
            target,
            timeout=7,
            do_kerberos=True,
        )
        self.assertIs(mock_dce, dce)
        mock_transport.setRemoteHost.assert_called_once_with("10.0.0.1")
        mock_transport.setRemoteName.assert_called_once_with("ca.example")
        mock_transport.set_connect_timeout.assert_called_once_with(7)
        mock_transport.set_kerberos.assert_called_once_with(True, kdcHost="10.0.0.2")
        mock_dce.set_auth_level.assert_called_once_with(
            rpcrt.RPC_C_AUTHN_LEVEL_PKT_PRIVACY
        )
        mock_dce.set_auth_type.assert_called_once_with(rpcrt.RPC_C_AUTHN_GSS_NEGOTIATE)
        self.assertTrue(target.do_kerberos)

    @patch("acme2certifier.cahandlers.ms_icpr.rpc.transport.DCERPCTransportFactory")
    def test_018_get_dce_rpc_from_string_binding_overrides(self, mock_factory):
        """get_dce_rpc_from_string_binding accepts explicit target_ip/remote_name"""
        from acme2certifier.cahandlers.ms_icpr.rpc import (
            get_dce_rpc_from_string_binding,
        )

        mock_transport = Mock()
        mock_transport.get_dce_rpc.return_value = Mock()
        mock_factory.return_value = mock_transport
        get_dce_rpc_from_string_binding(
            "binding",
            self._target(),
            target_ip="1.2.3.4",
            remote_name="override",
            do_kerberos=False,
        )
        mock_transport.setRemoteHost.assert_called_once_with("1.2.3.4")
        mock_transport.setRemoteName.assert_called_once_with("override")
        mock_transport.get_dce_rpc.return_value.set_auth_type.assert_not_called()

    @patch(
        "acme2certifier.cahandlers.ms_icpr.rpc.epm.hept_map", return_value="endpoint"
    )
    @patch("acme2certifier.cahandlers.ms_icpr.rpc.transport.DCERPCTransportFactory")
    def test_019_get_dynamic_endpoint_success(self, mock_factory, mock_hept):
        """get_dynamic_endpoint returns mapped endpoint"""
        from acme2certifier.cahandlers.ms_icpr.rpc import get_dynamic_endpoint

        mock_transport = Mock()
        mock_dce = Mock()
        mock_transport.get_dce_rpc.return_value = mock_dce
        mock_factory.return_value = mock_transport
        self.assertEqual("endpoint", get_dynamic_endpoint(self.interface, "10.0.0.1"))
        mock_dce.connect.assert_called_once_with()
        mock_hept.assert_called_once()

    @patch("acme2certifier.cahandlers.ms_icpr.rpc.transport.DCERPCTransportFactory")
    def test_020_get_dynamic_endpoint_connect_failure(self, mock_factory):
        """get_dynamic_endpoint returns None when connect fails"""
        from acme2certifier.cahandlers.ms_icpr.rpc import get_dynamic_endpoint

        mock_transport = Mock()
        mock_dce = Mock()
        mock_dce.connect.side_effect = Exception("connect fail")
        mock_transport.get_dce_rpc.return_value = mock_dce
        mock_factory.return_value = mock_transport
        with self.assertLogs(level="WARNING") as lcm:
            self.assertIsNone(get_dynamic_endpoint(self.interface, "10.0.0.1"))
        self.assertTrue(
            any("Failed to connect to endpoint mapper" in msg for msg in lcm.output)
        )

    @patch(
        "acme2certifier.cahandlers.ms_icpr.rpc.epm.hept_map",
        side_effect=Exception("map"),
    )
    @patch("acme2certifier.cahandlers.ms_icpr.rpc.transport.DCERPCTransportFactory")
    def test_021_get_dynamic_endpoint_map_failure(self, mock_factory, _mock_hept):
        """get_dynamic_endpoint returns None when hept_map fails"""
        from acme2certifier.cahandlers.ms_icpr.rpc import get_dynamic_endpoint

        mock_transport = Mock()
        mock_dce = Mock()
        mock_transport.get_dce_rpc.return_value = mock_dce
        mock_factory.return_value = mock_transport
        self.assertIsNone(get_dynamic_endpoint(self.interface, "10.0.0.1"))

    @patch("acme2certifier.cahandlers.ms_icpr.rpc.get_dce_rpc_from_string_binding")
    def test_022_get_dce_rpc_named_pipe_success(self, mock_from_binding):
        """get_dce_rpc returns dce from named pipe binding"""
        from acme2certifier.cahandlers.ms_icpr.rpc import get_dce_rpc

        mock_dce = Mock()
        mock_from_binding.return_value = mock_dce
        result = get_dce_rpc(self.interface, r"\pipe\cert", self._target())
        self.assertIs(mock_dce, result)
        mock_dce.connect.assert_called_once_with()
        mock_dce.bind.assert_called_once_with(self.interface)

    @patch(
        "acme2certifier.cahandlers.ms_icpr.rpc.get_dynamic_endpoint", return_value=None
    )
    @patch("acme2certifier.cahandlers.ms_icpr.rpc.get_dce_rpc_from_string_binding")
    def test_023_get_dce_rpc_falls_back_and_fails(self, mock_from_binding, _mock_dyn):
        """get_dce_rpc returns None when named pipe and dynamic endpoints fail"""
        from acme2certifier.cahandlers.ms_icpr.rpc import get_dce_rpc

        mock_dce = Mock()
        mock_dce.connect.side_effect = Exception("np fail")
        mock_from_binding.return_value = mock_dce
        with self.assertLogs(level="ERROR") as lcm:
            self.assertIsNone(
                get_dce_rpc(self.interface, r"\pipe\cert", self._target(), verbose=True)
            )
        self.assertTrue(
            any(
                "Failed to get dynamic TCP endpoint for CertSvc" in msg
                for msg in lcm.output
            )
        )

    @patch(
        "acme2certifier.cahandlers.ms_icpr.rpc.get_dynamic_endpoint",
        return_value="dyn-binding",
    )
    @patch("acme2certifier.cahandlers.ms_icpr.rpc.get_dce_rpc_from_string_binding")
    def test_024_get_dce_rpc_dynamic_success(self, mock_from_binding, _mock_dyn):
        """get_dce_rpc uses dynamic endpoint after named pipe failure"""
        from acme2certifier.cahandlers.ms_icpr.rpc import get_dce_rpc

        mock_np = Mock()
        mock_np.connect.side_effect = Exception("np fail")
        mock_dyn = Mock()
        mock_from_binding.side_effect = [mock_np, mock_dyn]
        result = get_dce_rpc(
            self.interface, r"\pipe\cert", self._target(), verbose=False
        )
        self.assertIs(mock_dyn, result)
        mock_dyn.connect.assert_called_once_with()
        mock_dyn.bind.assert_called_once_with(self.interface)

    @patch("impacket.dcerpc.v5.transport.SMBConnection")
    def test_025_get_dce_rpc_from_string_binding_smb1(self, mock_smb):
        """named pipe connect is refused before the login when SMB1 is selected"""
        from acme2certifier.cahandlers.ms_icpr.rpc import (
            get_dce_rpc_from_string_binding,
        )
        from impacket.dcerpc.v5 import rpcrt
        from impacket.smb import SMB_DIALECT

        mock_smb.return_value.getDialect.return_value = SMB_DIALECT
        for do_kerberos in (False, True):
            dce = get_dce_rpc_from_string_binding(
                "ncacn_np:10.0.0.1[\\pipe\\cert]",
                self._target(),
                do_kerberos=do_kerberos,
            )
            with self.assertLogs(level="ERROR") as lcm:
                with self.assertRaises(rpcrt.DCERPCException) as err:
                    dce.connect()
            self.assertIn("SMB1 is not supported", str(err.exception))
            self.assertIn("10.0.0.1 selected SMB1", lcm.output[0])
        mock_smb.return_value.login.assert_not_called()
        mock_smb.return_value.kerberosLogin.assert_not_called()
        mock_smb.return_value.connectTree.assert_not_called()
        smb_server = mock_smb.return_value.getSMBServer.return_value
        self.assertEqual(2, smb_server.close_session.call_count)

    @patch("impacket.dcerpc.v5.transport.SMBConnection")
    def test_026_get_dce_rpc_from_string_binding_smb2(self, mock_smb):
        """named pipe connect still logs in when SMB2 or SMB3 is selected"""
        from acme2certifier.cahandlers.ms_icpr.rpc import (
            get_dce_rpc_from_string_binding,
        )
        from impacket.smb3structs import (
            SMB2_DIALECT_002,
            SMB2_DIALECT_21,
            SMB2_DIALECT_30,
            SMB2_DIALECT_311,
        )

        for dialect in (
            SMB2_DIALECT_002,
            SMB2_DIALECT_21,
            SMB2_DIALECT_30,
            SMB2_DIALECT_311,
        ):
            mock_smb.reset_mock()
            mock_smb.return_value.getDialect.return_value = dialect
            dce = get_dce_rpc_from_string_binding(
                "ncacn_np:10.0.0.1[\\pipe\\cert]", self._target()
            )
            dce.connect()
            mock_smb.return_value.login.assert_called_once_with(
                "user", "pass", "DOMAIN", "", ""
            )
            mock_smb.return_value.connectTree.assert_called_once_with("IPC$")
            smb_server = mock_smb.return_value.getSMBServer.return_value
            smb_server.close_session.assert_not_called()

    def _dce_with_reply(self, fragments, timeout=5):
        """dce on a tcp endpoint whose peer replies with the given fragments"""
        from acme2certifier.cahandlers.ms_icpr.rpc import (
            get_dce_rpc_from_string_binding,
        )
        from impacket.dcerpc.v5 import rpcrt

        def _fragment(flags, data):
            header = rpcrt.MSRPCRespHeader()
            header["type"] = rpcrt.MSRPC_RESPONSE
            header["flags"] = flags
            header["pduData"] = data
            return header.get_packet()

        class _Socket:
            """socket handing out the fragments and repeating the final one forever"""

            def __init__(self):
                self.fragments = [_fragment(*fragment) for fragment in fragments]
                self.buffer = b""
                self.received = 0

            def send(self, data):
                return len(data)

            def recv(self, count):
                if not self.buffer:
                    self.buffer = self.fragments[0]
                    if len(self.fragments) > 1:
                        self.fragments.pop(0)
                data, self.buffer = self.buffer[:count], self.buffer[count:]
                self.received += len(data)
                return data

            def shutdown(self, _how):
                return None

            def close(self):
                return None

        dce = get_dce_rpc_from_string_binding(
            "ncacn_ip_tcp:10.0.0.1[49152]",
            self._target(),
            timeout=timeout,
            auth_level=rpcrt.RPC_C_AUTHN_LEVEL_NONE,
        )
        sock = _Socket()
        dce.get_rpc_transport()._TCPTransport__socket = sock
        # a bind would have negotiated the fragment size
        dce.set_max_tfrag(4280)
        return dce, sock

    def test_027_limit_reply_complete(self):
        """a reply terminated by a last fragment is passed on unchanged"""
        from impacket.dcerpc.v5 import rpcrt

        dce, _sock = self._dce_with_reply(
            [
                (rpcrt.PFC_FIRST_FRAG, b"a" * 4000),
                (0, b"b" * 4000),
                (rpcrt.PFC_LAST_FRAG, b"c" * 10),
            ]
        )
        dce.call(0, b"request")
        self.assertEqual(b"a" * 4000 + b"b" * 4000 + b"c" * 10, dce.recv())

    def test_028_limit_reply_size(self):
        """a reply with no last fragment is aborted beyond MAX_REPLY_SIZE bytes"""
        from acme2certifier.cahandlers.ms_icpr.rpc import MAX_REPLY_SIZE
        from impacket.dcerpc.v5 import rpcrt

        dce, sock = self._dce_with_reply([(0, bytes(65000))])
        dce.call(0, b"request")
        with self.assertLogs(
            "acme2certifier.cahandlers.ms_icpr.rpc", level="ERROR"
        ) as lcm:
            with self.assertRaises(rpcrt.DCERPCException) as err:
                dce.recv()
        self.assertIn("Reply exceeds %s bytes" % MAX_REPLY_SIZE, str(err.exception))
        self.assertIn(
            "Reply of 10.0.0.1 exceeds %s bytes. Request aborted." % MAX_REPLY_SIZE,
            lcm.output[0],
        )
        self.assertGreater(sock.received, MAX_REPLY_SIZE)
        self.assertLess(sock.received, MAX_REPLY_SIZE + 65536)

    @patch("acme2certifier.cahandlers.ms_icpr.rpc.time")
    def test_029_limit_reply_duration(self, mock_time):
        """a reply with no last fragment is aborted once the timeout is over"""
        from impacket.dcerpc.v5 import rpcrt

        # the clock advances one second per read (fragment header, fragment body)
        mock_time.monotonic.side_effect = range(100, 200)
        dce, sock = self._dce_with_reply([(0, b"a" * 100)], timeout=7)
        dce.call(0, b"request")
        with self.assertLogs(
            "acme2certifier.cahandlers.ms_icpr.rpc", level="ERROR"
        ) as lcm:
            with self.assertRaises(rpcrt.DCERPCException) as err:
                dce.recv()
        self.assertIn("Reply is not complete after 7 seconds", str(err.exception))
        self.assertIn(
            "Reply of 10.0.0.1 is not complete after 7 seconds. Request aborted.",
            lcm.output[0],
        )
        # seven reads fit in: three whole fragments plus the header of a fourth
        self.assertEqual(3 * 124 + 24, sock.received)

    @patch("acme2certifier.cahandlers.ms_icpr.rpc.time")
    def test_030_limit_reply_per_request(self, mock_time):
        """size and duration are accounted for each request separately"""
        from acme2certifier.cahandlers.ms_icpr.rpc import MAX_REPLY_SIZE, _limit_reply
        from impacket.dcerpc.v5 import rpcrt

        mock_time.monotonic.return_value = 100
        mock_send = Mock(return_value="sent")
        mock_recv = Mock(return_value=bytes(MAX_REPLY_SIZE))
        mock_transport = Mock(send=mock_send, recv=mock_recv)
        mock_transport.getRemoteHost.return_value = "10.0.0.1"
        _limit_reply(mock_transport, 5)
        for clock in (100, 200):
            mock_time.monotonic.return_value = clock
            self.assertEqual("sent", mock_transport.send(b"request", forceRecv=1))
            mock_time.monotonic.return_value = clock + 5
            self.assertEqual(bytes(MAX_REPLY_SIZE), mock_transport.recv(1, count=24))
        mock_send.assert_called_with(b"request", forceRecv=1)
        mock_recv.assert_called_with(1, count=24)
        self.assertEqual(2, mock_recv.call_count)
        # a single byte on top of the same reply is too much
        mock_recv.return_value = b"a"
        with self.assertLogs("acme2certifier.cahandlers.ms_icpr.rpc", level="ERROR"):
            with self.assertRaises(rpcrt.DCERPCException):
                mock_transport.recv()
        # past the deadline nothing is read anymore
        mock_time.monotonic.return_value = 300
        mock_transport.send(b"request")
        mock_time.monotonic.return_value = 306
        with self.assertLogs("acme2certifier.cahandlers.ms_icpr.rpc", level="ERROR"):
            with self.assertRaises(rpcrt.DCERPCException):
                mock_transport.recv()
        self.assertEqual(3, mock_recv.call_count)

    @patch("acme2certifier.cahandlers.ms_icpr.rpc.epm.hept_map")
    @patch("acme2certifier.cahandlers.ms_icpr.rpc._limit_reply")
    @patch("acme2certifier.cahandlers.ms_icpr.rpc.transport.DCERPCTransportFactory")
    def test_031_limit_reply_installed(self, mock_factory, mock_limit, _mock_hept):
        """replies of the ca and of the endpoint mapper are both limited"""
        from acme2certifier.cahandlers.ms_icpr.rpc import (
            get_dce_rpc_from_string_binding,
            get_dynamic_endpoint,
        )

        get_dce_rpc_from_string_binding("binding", self._target(), timeout=7)
        mock_limit.assert_called_once_with(mock_factory.return_value, 7)
        mock_limit.reset_mock()
        get_dynamic_endpoint(self.interface, "10.0.0.1", timeout=9)
        mock_limit.assert_called_once_with(mock_factory.return_value, 9)

    def _kdc(self, *replies, interval=0, hold=0):
        """local KDC: reads a request, sends replies, holds the connection"""
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        done = threading.Event()
        self.addCleanup(done.set)

        def _serve():
            try:
                conn, _addr = listener.accept()
                with conn:
                    conn.recv(1024)
                    for reply in replies:
                        conn.sendall(reply)
                        done.wait(interval)
                    done.wait(hold)
            except OSError:
                pass

        threading.Thread(target=_serve, daemon=True).start()
        return listener.getsockname()[1]

    def _kdc_exchange(self, port, timeout=1):
        """KDC exchange of impacket after a binding with the given timeout"""
        from acme2certifier.cahandlers.ms_icpr.rpc import (
            get_dce_rpc_from_string_binding,
        )
        from impacket.krb5 import kerberosv5

        result = []

        def _exchange():
            # binding and exchange share a thread: the timeout is kept per thread
            get_dce_rpc_from_string_binding(
                "binding", self._target(), timeout=timeout, do_kerberos=True
            )
            try:
                result.append(
                    kerberosv5.sendReceive(b"request", "127.0.0.1", "127.0.0.1", port)
                )
            except Exception as err:
                result.append(err)

        with patch(
            "acme2certifier.cahandlers.ms_icpr.rpc.transport.DCERPCTransportFactory"
        ):
            thread = threading.Thread(target=_exchange, daemon=True)
            thread.start()
            thread.join(timeout + 5)
        self.assertFalse(thread.is_alive(), "KDC exchange did not end")
        return result[0]

    def test_032_kdc_connection_timeout(self):
        """timeout of the binding ends a KDC exchange without reply"""
        port = self._kdc(hold=10)
        self.assertIsInstance(self._kdc_exchange(port), socket.timeout)

    def test_033_kdc_connection_deadline(self):
        """timeout of the binding is not renewed by a KDC sending single bytes"""
        port = self._kdc(b"\x00\x00\x01\x00", *[b"x"] * 10, interval=0.3)
        self.assertIsInstance(self._kdc_exchange(port), socket.timeout)

    def test_034_kdc_connection_closed(self):
        """a KDC closing the connection within its reply ends the exchange"""
        port = self._kdc(b"\x00\x00\x00\x10truncated")
        self.assertIsInstance(self._kdc_exchange(port), ConnectionError)

    def test_035_kdc_reply(self):
        """a complete KDC reply is returned unchanged"""
        port = self._kdc(b"\x00\x00\x00\x05", b"re", b"ply", interval=0.1)
        self.assertEqual(b"reply", self._kdc_exchange(port))

    def test_036_kdc_recv_after_deadline(self):
        """recv() after the enrollment deadline raises immediately"""
        from impacket.krb5 import kerberosv5

        sock = kerberosv5.socket.socket()
        self.addCleanup(sock.close)
        sock._deadline = 0
        with self.assertRaises(socket.timeout) as err:
            sock.recv(1)
        self.assertIn("KDC did not answer in time", str(err.exception))

    def test_037_transport_socket_and_shutdown(self):
        """the transport socket is shut down, or closed when shutdown fails"""
        from acme2certifier.cahandlers.ms_icpr.rpc import (
            _shutdown_transport,
            _transport_socket,
        )

        broken = Mock()
        broken.get_socket.side_effect = Exception("no socket")
        self.assertIsNone(_transport_socket(broken))

        empty = Mock()
        empty.get_socket.return_value = None
        self.assertIsNone(_transport_socket(empty))
        empty.get_socket.return_value = 0
        self.assertIsNone(_transport_socket(empty))

        sock = Mock()
        transport = Mock()
        transport.get_socket.return_value = sock
        self.assertIs(sock, _transport_socket(transport))
        _shutdown_transport(empty)
        _shutdown_transport(transport)
        sock.shutdown.assert_called_once_with(socket.SHUT_RDWR)

        sock.shutdown.side_effect = OSError("already down")
        _shutdown_transport(transport)
        sock.close.assert_called_once_with()

        sock.close.side_effect = OSError("already closed")
        _shutdown_transport(transport)

    def test_038_limit_reply_timeout_shuts_transport(self):
        """the reply timer unblocks a waiting recv by shutting the socket down"""
        from acme2certifier.cahandlers.ms_icpr.rpc import _limit_reply

        sock = Mock()
        mock_transport = Mock()
        mock_transport.send = Mock(return_value="sent")
        mock_transport.recv = Mock(return_value=b"x")
        mock_transport.get_socket.return_value = sock
        mock_transport.getRemoteHost.return_value = "10.0.0.1"
        captured = {}

        def _timer(_timeout, callback):
            captured["callback"] = callback
            timer = Mock()
            return timer

        with patch(
            "acme2certifier.cahandlers.ms_icpr.rpc.threading.Timer",
            side_effect=_timer,
        ):
            _limit_reply(mock_transport, 5)
            mock_transport.send(b"request")
        captured["callback"]()
        sock.shutdown.assert_called_once_with(socket.SHUT_RDWR)

    @patch("acme2certifier.cahandlers.ms_icpr.rpc.time")
    def test_039_limit_reply_recv_error_after_deadline(self, mock_time):
        """a recv() error after the deadline is reported as a timeout"""
        from acme2certifier.cahandlers.ms_icpr.rpc import _limit_reply
        from impacket.dcerpc.v5 import rpcrt

        mock_time.monotonic.side_effect = [100, 100, 106]
        mock_transport = Mock()
        mock_transport.send = Mock(return_value="sent")
        mock_transport.recv = Mock(side_effect=OSError("reset"))
        mock_transport.getRemoteHost.return_value = "10.0.0.1"
        _limit_reply(mock_transport, 5)
        mock_transport.send(b"request")
        with self.assertLogs("acme2certifier.cahandlers.ms_icpr.rpc", level="ERROR"):
            with self.assertRaises(rpcrt.DCERPCException) as err:
                mock_transport.recv()
        self.assertIn("Reply is not complete after 5 seconds", str(err.exception))

    @patch(
        "acme2certifier.cahandlers.ms_icpr.rpc.epm.hept_map", return_value="endpoint"
    )
    @patch("acme2certifier.cahandlers.ms_icpr.rpc.transport.DCERPCTransportFactory")
    def test_040_get_dynamic_endpoint_disconnect_failure(
        self, mock_factory, _mock_hept
    ):
        """a disconnect error after mapping still returns the endpoint"""
        from acme2certifier.cahandlers.ms_icpr.rpc import get_dynamic_endpoint

        mock_transport = Mock()
        mock_dce = Mock()
        mock_dce.disconnect.side_effect = Exception("gone")
        mock_transport.get_dce_rpc.return_value = mock_dce
        mock_factory.return_value = mock_transport
        self.assertEqual("endpoint", get_dynamic_endpoint(self.interface, "10.0.0.1"))

    @patch("acme2certifier.cahandlers.ms_icpr.rpc.time")
    def test_041_limit_reply_recv_error_before_deadline(self, mock_time):
        """a recv() error before the deadline is passed through"""
        from acme2certifier.cahandlers.ms_icpr.rpc import _limit_reply

        mock_time.monotonic.return_value = 100
        mock_transport = Mock()
        mock_transport.send = Mock(return_value="sent")
        mock_transport.recv = Mock(side_effect=OSError("reset"))
        mock_transport.getRemoteHost.return_value = "10.0.0.1"
        _limit_reply(mock_transport, 5)
        mock_transport.send(b"request")
        with self.assertRaises(OSError):
            mock_transport.recv()


@requires_impacket
class TestMsWcceRequest(unittest.TestCase):
    """tests for ms_icpr.request"""

    def test_025_csr_pem_to_der(self):
        """csr_pem_to_der converts PEM CSR to DER bytes"""
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from acme2certifier.cahandlers.ms_icpr.request import csr_pem_to_der

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.example")])
            )
            .sign(key, hashes.SHA256())
        )
        pem = csr.public_bytes(serialization.Encoding.PEM)
        der = csr_pem_to_der(pem)
        self.assertEqual(csr.public_bytes(serialization.Encoding.DER), der)

    def test_026_der_to_pem(self):
        """der_to_pem converts DER certificate to PEM bytes"""
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        from acme2certifier.cahandlers.ms_icpr.request import der_to_pem
        import os

        cert_path = os.path.join(
            os.path.dirname(os.path.realpath(__file__)), "ca", "root-ca-cert.pem"
        )
        with open(cert_path, "rb") as open_file:
            pem = open_file.read()
        cert = x509.load_pem_x509_certificate(pem)
        der = cert.public_bytes(Encoding.DER)
        self.assertEqual(pem.strip(), der_to_pem(der).strip())

    def test_027_dcerpc_session_error_str(self):
        """DCERPCSessionError.__str__ includes translated error code"""
        from acme2certifier.cahandlers.ms_icpr.request import DCERPCSessionError
        from impacket import hresult_errors

        error_code = next(iter(hresult_errors.ERROR_MESSAGES))
        err = DCERPCSessionError(error_string="err", error_code=error_code)
        text = str(err)
        self.assertTrue(text.startswith("RequestSessionError: "))
        self.assertIn("code: 0x%x" % (error_code & 0xFFFFFFFF), text)

    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_028_request_init(self, mock_get_dce):
        """Request.__init__ stores options and opens DCE channel"""
        from acme2certifier.cahandlers.ms_icpr.request import Request

        mock_get_dce.return_value = Mock(name="dce")
        target = SimpleNamespace(timeout=9)
        req = Request(
            target=target,
            ca="CA-NAME",
            template="WebServer",
            alt="user@example.com",
            debug=True,
            do_kerberos=True,
        )
        self.assertEqual("CA-NAME", req.ca)
        self.assertEqual("WebServer", req.template)
        self.assertEqual("user@example.com", req.alt_name)
        self.assertTrue(req.verbose)
        self.assertTrue(req.do_kerberos)
        mock_get_dce.assert_called_once()

    def _response(
        self,
        disposition=3,
        request_id=11,
        cert_bytes=b"",
        disposition_message=b"",
        chain_bytes=b"",
    ):
        return {
            "pdwDisposition": disposition,
            "pdwRequestId": request_id,
            "pctbEncodedCert": {"pb": [cert_bytes] if cert_bytes else []},
            "pctbCert": {"pb": [chain_bytes] if chain_bytes else []},
            "pctbDispositionMessage": {
                "pb": [disposition_message] if disposition_message else []
            },
        }

    @patch("acme2certifier.cahandlers.ms_icpr.request.der_to_pem", return_value=b"PEM")
    @patch(
        "acme2certifier.cahandlers.ms_icpr.request.csr_pem_to_der", return_value=b"DER"
    )
    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_029_get_cert_issued(self, mock_get_dce, _mock_csr, mock_der):
        """get_cert returns certificate on issued disposition"""
        from acme2certifier.cahandlers.ms_icpr.request import Request
        from cryptography.hazmat.primitives.serialization import Encoding
        from cryptography import x509
        import os

        cert_path = os.path.join(
            os.path.dirname(os.path.realpath(__file__)), "ca", "root-ca-cert.pem"
        )
        with open(cert_path, "rb") as open_file:
            cert = x509.load_pem_x509_certificate(open_file.read())
        cert_der = cert.public_bytes(Encoding.DER)

        mock_dce = Mock()
        mock_dce.request.return_value = self._response(
            disposition=3,
            cert_bytes=cert_der,
            disposition_message="issued".encode("utf-16le"),
        )
        mock_get_dce.return_value = mock_dce
        req = Request(
            target=SimpleNamespace(timeout=5),
            ca="CA",
            template="WebServer",
            alt="alt@example.com",
        )
        with self.assertLogs(level="INFO") as lcm:
            result = req.get_cert(b"CSR")
        self.assertEqual(11, result["request_id"])
        self.assertEqual(3, result["disposition"])
        self.assertEqual("issued", result["disposition_message"])
        self.assertEqual(b"PEM", result["certificate"])
        self.assertIsNone(result["certificate_chain"])
        mock_der.assert_called_once()
        self.assertTrue(
            any("Successfully requested certificate" in msg for msg in lcm.output)
        )

    @patch(
        "acme2certifier.cahandlers.ms_icpr.request.csr_pem_to_der", return_value=b"DER"
    )
    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_030_get_cert_issued_with_cms_chain(self, mock_get_dce, _mock_csr):
        """get_cert extracts CA chain from pctbCert CMS blob"""
        from acme2certifier.cahandlers.ms_icpr.request import Request
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        from cryptography.hazmat.primitives.serialization.pkcs7 import (
            serialize_certificates,
        )
        import os

        base = os.path.join(os.path.dirname(os.path.realpath(__file__)), "ca")
        with open(os.path.join(base, "sub-ca-client.pem"), "rb") as open_file:
            leaf = x509.load_pem_x509_certificate(open_file.read())
        with open(os.path.join(base, "sub-ca-cert.pem"), "rb") as open_file:
            sub_ca = x509.load_pem_x509_certificate(open_file.read())
        with open(os.path.join(base, "root-ca-cert.pem"), "rb") as open_file:
            root_ca = x509.load_pem_x509_certificate(open_file.read())

        leaf_der = leaf.public_bytes(Encoding.DER)
        cms_der = serialize_certificates([leaf, sub_ca, root_ca], Encoding.DER)

        mock_dce = Mock()
        mock_dce.request.return_value = self._response(
            disposition=3,
            cert_bytes=leaf_der,
            chain_bytes=cms_der,
            disposition_message="issued".encode("utf-16le"),
        )
        mock_get_dce.return_value = mock_dce
        req = Request(target=SimpleNamespace(timeout=5), ca="CA", template="T")
        with self.assertLogs(level="INFO") as lcm:
            result = req.get_cert(b"CSR")

        self.assertEqual(leaf.public_bytes(Encoding.PEM), result["certificate"])
        self.assertIsNotNone(result["certificate_chain"])
        chain_pem = result["certificate_chain"].decode()
        self.assertIn("BEGIN CERTIFICATE", chain_pem)
        self.assertNotIn(leaf.public_bytes(Encoding.PEM).decode(), chain_pem)
        self.assertIn(sub_ca.public_bytes(Encoding.PEM).decode(), chain_pem)
        self.assertIn(root_ca.public_bytes(Encoding.PEM).decode(), chain_pem)
        self.assertTrue(
            any("Extracted CA certificate chain" in msg for msg in lcm.output)
        )

    def test_031_ca_chain_pem_from_cms_empty(self):
        """ca_chain_pem_from_cms returns None for empty input"""
        from acme2certifier.cahandlers.ms_icpr.request import ca_chain_pem_from_cms

        self.assertIsNone(ca_chain_pem_from_cms(b""))
        self.assertIsNone(ca_chain_pem_from_cms(b"not-a-cms"))

    def test_032_ca_chain_pem_from_cms_strips_leaf(self):
        """ca_chain_pem_from_cms strips matching leaf certificate"""
        from acme2certifier.cahandlers.ms_icpr.request import ca_chain_pem_from_cms
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        from cryptography.hazmat.primitives.serialization.pkcs7 import (
            serialize_certificates,
        )
        import os

        base = os.path.join(os.path.dirname(os.path.realpath(__file__)), "ca")
        with open(os.path.join(base, "sub-ca-client.pem"), "rb") as open_file:
            leaf = x509.load_pem_x509_certificate(open_file.read())
        with open(os.path.join(base, "sub-ca-cert.pem"), "rb") as open_file:
            sub_ca = x509.load_pem_x509_certificate(open_file.read())

        cms_der = serialize_certificates([leaf, sub_ca], Encoding.DER)
        chain = ca_chain_pem_from_cms(cms_der, leaf.public_bytes(Encoding.DER))
        self.assertEqual(sub_ca.public_bytes(Encoding.PEM), chain)

    @patch(
        "acme2certifier.cahandlers.ms_icpr.request.csr_pem_to_der", return_value=b"DER"
    )
    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_033_get_cert_issued_without_bytes(self, mock_get_dce, _mock_csr):
        """get_cert logs error when issued without certificate bytes"""
        from acme2certifier.cahandlers.ms_icpr.request import Request

        mock_dce = Mock()
        mock_dce.request.return_value = self._response(disposition=3, cert_bytes=b"")
        mock_get_dce.return_value = mock_dce
        req = Request(target=SimpleNamespace(timeout=5), ca="CA", template="T")
        with self.assertLogs(level="ERROR") as lcm:
            result = req.get_cert(b"CSR")
        self.assertIsNone(result["certificate"])
        self.assertTrue(
            any("issued but no certificate was returned" in msg for msg in lcm.output)
        )

    @patch(
        "acme2certifier.cahandlers.ms_icpr.request.csr_pem_to_der", return_value=b"DER"
    )
    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_034_get_cert_pending(self, mock_get_dce, _mock_csr):
        """get_cert logs warning for pending disposition"""
        from acme2certifier.cahandlers.ms_icpr.request import Request

        mock_dce = Mock()
        mock_dce.request.return_value = self._response(disposition=5)
        mock_get_dce.return_value = mock_dce
        req = Request(target=SimpleNamespace(timeout=5), ca="CA", template="T")
        with self.assertLogs(level="WARNING") as lcm:
            result = req.get_cert(b"CSR")
        self.assertEqual(5, result["disposition"])
        self.assertTrue(any("pending approval" in msg for msg in lcm.output))

    @patch("acme2certifier.cahandlers.ms_icpr.request.translate_error_code")
    @patch(
        "acme2certifier.cahandlers.ms_icpr.request.csr_pem_to_der", return_value=b"DER"
    )
    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_035_get_cert_known_error(self, mock_get_dce, _mock_csr, mock_translate):
        """get_cert logs known error codes"""
        from acme2certifier.cahandlers.ms_icpr.request import Request

        mock_translate.return_value = "code: 0x1 - KNOWN - detail"
        mock_dce = Mock()
        mock_dce.request.return_value = self._response(disposition=1)
        mock_get_dce.return_value = mock_dce
        req = Request(target=SimpleNamespace(timeout=5), ca="CA", template="T")
        with self.assertLogs(level="ERROR") as lcm:
            req.get_cert(b"CSR")
        self.assertTrue(
            any(
                "Got error while trying to request certificate" in msg
                for msg in lcm.output
            )
        )

    @patch("acme2certifier.cahandlers.ms_icpr.request.translate_error_code")
    @patch(
        "acme2certifier.cahandlers.ms_icpr.request.csr_pem_to_der", return_value=b"DER"
    )
    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_036_get_cert_unknown_error(self, mock_get_dce, _mock_csr, mock_translate):
        """get_cert logs unknown error codes with disposition message"""
        from acme2certifier.cahandlers.ms_icpr.request import Request

        mock_translate.return_value = "unknown error code: 0x99"
        mock_dce = Mock()
        mock_dce.request.return_value = self._response(
            disposition=0x99,
            disposition_message=b"a",  # odd length -> utf-16le decode failure
        )
        mock_get_dce.return_value = mock_dce
        req = Request(target=SimpleNamespace(timeout=5), ca="CA", template="T")
        with self.assertLogs(level="ERROR") as lcm:
            result = req.get_cert(b"CSR")
        self.assertIsNone(result["disposition_message"])
        self.assertTrue(
            any(
                "Got unknown error while trying to request certificate" in msg
                for msg in lcm.output
            )
        )

    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_037_get_cert_raises_when_dce_unavailable(self, mock_get_dce):
        """get_cert raises ConnectionError when DCE bind/connect returned None"""
        from acme2certifier.cahandlers.ms_icpr.request import Request

        mock_get_dce.return_value = None
        req = Request(target=SimpleNamespace(timeout=5), ca="CA", template="T")
        with self.assertRaises(ConnectionError) as raised:
            req.get_cert(b"CSR")
        self.assertIn("DCE/RPC connection", str(raised.exception))

    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_038_request_close_disconnects(self, mock_get_dce):
        """close() disconnects DCE and clears the handle"""
        from acme2certifier.cahandlers.ms_icpr.request import Request

        mock_dce = Mock()
        mock_get_dce.return_value = mock_dce
        req = Request(target=SimpleNamespace(timeout=5), ca="CA", template="T")
        req.close()
        mock_dce.disconnect.assert_called_once_with()
        self.assertIsNone(req.dce)
        # Second close is a no-op
        req.close()
        mock_dce.disconnect.assert_called_once_with()

    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_039_request_context_manager_closes(self, mock_get_dce):
        """Request context manager disconnects on exit"""
        from acme2certifier.cahandlers.ms_icpr.request import Request

        mock_dce = Mock()
        mock_get_dce.return_value = mock_dce
        with Request(target=SimpleNamespace(timeout=5), ca="CA", template="T") as req:
            self.assertIs(mock_dce, req.dce)
        mock_dce.disconnect.assert_called_once_with()
        self.assertIsNone(req.dce)

    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_040_request_close_logs_disconnect_failure(self, mock_get_dce):
        """close() logs disconnect failures and still clears the handle"""
        from acme2certifier.cahandlers.ms_icpr.request import Request

        mock_dce = Mock()
        mock_dce.disconnect.side_effect = Exception("disconnect fail")
        mock_get_dce.return_value = mock_dce
        req = Request(target=SimpleNamespace(timeout=5), ca="CA", template="T")
        with self.assertLogs(level="WARNING") as lcm:
            req.close()
        self.assertIsNone(req.dce)
        self.assertTrue(
            any("Failed to disconnect DCE/RPC session" in msg for msg in lcm.output)
        )

    def test_041_ca_chain_pem_from_cms_leaf_only(self):
        """ca_chain_pem_from_cms returns None when CMS contains only the leaf"""
        from acme2certifier.cahandlers.ms_icpr.request import ca_chain_pem_from_cms
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        from cryptography.hazmat.primitives.serialization.pkcs7 import (
            serialize_certificates,
        )
        import os

        base = os.path.join(os.path.dirname(os.path.realpath(__file__)), "ca")
        with open(os.path.join(base, "sub-ca-client.pem"), "rb") as open_file:
            leaf = x509.load_pem_x509_certificate(open_file.read())

        leaf_der = leaf.public_bytes(Encoding.DER)
        cms_der = serialize_certificates([leaf], Encoding.DER)
        self.assertIsNone(ca_chain_pem_from_cms(cms_der, leaf_der))

    @patch("acme2certifier.cahandlers.ms_icpr.request.der_to_pem", return_value=b"PEM")
    @patch(
        "acme2certifier.cahandlers.ms_icpr.request.ca_chain_pem_from_cms",
        return_value=None,
    )
    @patch(
        "acme2certifier.cahandlers.ms_icpr.request.csr_pem_to_der", return_value=b"DER"
    )
    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_042_get_cert_issued_cms_chain_unextractable(
        self, mock_get_dce, _mock_csr, _mock_chain, _mock_der
    ):
        """get_cert warns when pctbCert is present but CA chain cannot be extracted"""
        from acme2certifier.cahandlers.ms_icpr.request import Request

        mock_dce = Mock()
        mock_dce.request.return_value = self._response(
            disposition=3,
            cert_bytes=b"leaf-der",
            chain_bytes=b"cms-blob",
            disposition_message="issued".encode("utf-16le"),
        )
        mock_get_dce.return_value = mock_dce
        req = Request(target=SimpleNamespace(timeout=5), ca="CA", template="T")
        with self.assertLogs(level="WARNING") as lcm:
            result = req.get_cert(b"CSR")
        self.assertIsNone(result["certificate_chain"])
        self.assertTrue(
            any("no CA certificates could be extracted" in msg for msg in lcm.output)
        )

    def test_043_certtransblob_marshalling(self):
        """CERTTRANSBLOB packs bytes at once, with the result of impacket's PBYTE"""
        import random
        from impacket.dcerpc.v5.dtypes import PBYTE, ULONG
        from impacket.dcerpc.v5.ndr import NDRCALL, NDRSTRUCT, NDRUniConformantArray
        from acme2certifier.cahandlers.ms_icpr.request import CERTTRANSBLOB

        class GenericBlob(NDRSTRUCT):
            structure = (("cb", ULONG), ("pb", PBYTE))

        class GenericCall(NDRCALL):
            structure = (("first", GenericBlob), ("second", GenericBlob))

        class Call(NDRCALL):
            structure = (("first", CERTTRANSBLOB), ("second", CERTTRANSBLOB))

        for ndr64 in (False, True):
            for size in (0, 1, 2, 3, 4, 5, 1000, 1001):
                data = bytes(i % 251 for i in range(size))
                # every pointer draws a random referent id when it is created
                random.seed(size)
                generic = GenericCall(isNDR64=ndr64)
                for name in ("first", "second"):
                    blob = GenericBlob(isNDR64=ndr64)
                    blob["cb"] = size
                    blob["pb"] = data
                    generic[name] = blob
                expected = generic.getData()

                random.seed(size)
                call = Call(isNDR64=ndr64)
                for name in ("first", "second"):
                    blob = CERTTRANSBLOB(isNDR64=ndr64)
                    blob["cb"] = size
                    blob["pb"] = data
                    call[name] = blob
                # impacket's own pack() handles one byte per iteration
                with patch.object(NDRUniConformantArray, "pack") as mock_pack:
                    self.assertEqual(expected, call.getData())
                mock_pack.assert_not_called()

    def test_044_certtransblob_unmarshalling(self):
        """CERTTRANSBLOB of a parsed response keeps its values and packs again"""
        from acme2certifier.cahandlers.ms_icpr.request import (
            CertServerRequestResponse,
            _blob_bytes,
            _certtransblob,
        )

        response = CertServerRequestResponse()
        response["pdwRequestId"] = 11
        response["pdwDisposition"] = 3
        response["pctbCert"] = _certtransblob(b"")
        response["pctbEncodedCert"] = _certtransblob(b"DER-CERT")
        response["pctbDispositionMessage"] = _certtransblob("Issued".encode("utf-16le"))
        data = response.getData()

        parsed = CertServerRequestResponse(data)
        self.assertEqual(11, parsed["pdwRequestId"])
        self.assertEqual(3, parsed["pdwDisposition"])
        self.assertEqual(b"", _blob_bytes(parsed["pctbCert"]))
        self.assertEqual(b"DER-CERT", _blob_bytes(parsed["pctbEncodedCert"]))
        self.assertEqual(
            "Issued", _blob_bytes(parsed["pctbDispositionMessage"]).decode("utf-16le")
        )
        # after parsing, the array is a list with one bytes object per byte
        self.assertEqual(data, parsed.getData())

    def test_045_debug_logged_below_acme2certifier(self):
        """ms_icpr modules log via their own acme2certifier.* logger, not via root"""
        from acme2certifier.cahandlers.ms_icpr import request, rpc, target

        for module in (request, rpc, target):
            self.assertEqual(module.__name__, module.logger.name)
        with patch("acme2certifier.cahandlers.ms_icpr.target.Resolver"):
            resolver = target.DnsResolver()
        resolver.mappings["host.example"] = "10.0.0.1"
        with self.assertLogs("acme2certifier", level="DEBUG") as lcm:
            self.assertEqual("10.0.0.1", resolver.resolve("host.example"))
        self.assertTrue(any("from cache: 10.0.0.1" in msg for msg in lcm.output))

    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_046_request_attributes(self, _mock_get_dce):
        """_request_attributes builds one attribute per line"""
        from acme2certifier.cahandlers.ms_icpr.request import Request

        req = Request(
            target=SimpleNamespace(timeout=5),
            ca="CA",
            template="WebServer",
            alt="user@example.com",
        )
        self.assertEqual(
            "CertificateTemplate:WebServer\nSAN:upn=user@example.com\x00".encode(
                "utf-16le"
            ),
            req._request_attributes(),
        )

    @patch(
        "acme2certifier.cahandlers.ms_icpr.request.csr_pem_to_der", return_value=b"DER"
    )
    @patch("acme2certifier.cahandlers.ms_icpr.request.get_dce_rpc")
    def test_047_request_attributes_control_character(self, mock_get_dce, _mock_csr):
        """get_cert refuses values which would add request attributes"""
        from acme2certifier.cahandlers.ms_icpr.request import Request

        mock_dce = Mock()
        mock_get_dce.return_value = mock_dce
        for template, alt in (
            ("WebServer\nSAN:dns=victim.example.com", None),
            ("WebServer\r\nSAN:dns=victim.example.com", None),
            ("WebServer\u2028SAN:dns=victim.example.com", None),
            ("WebServer\x00", None),
            ("WebServer", "user@example.com\nSAN:dns=victim.example.com"),
        ):
            req = Request(
                target=SimpleNamespace(timeout=5), ca="CA", template=template, alt=alt
            )
            with self.assertRaises(ValueError):
                req.get_cert(b"CSR")
        mock_dce.request.assert_not_called()


if __name__ == "__main__":

    unittest.main()
