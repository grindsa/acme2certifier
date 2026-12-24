"""rpc.py"""

# pylint: disable=C0209, C0415, E0401, R0913, W1201
import logging
from impacket import uuid
from impacket.dcerpc.v5 import epm, rpcrt, transport
from impacket.smb import SMB_DIALECT
from acme2certifier.cahandlers.ms_icpr.target import Target

logger = logging.getLogger(__name__)


def _refuse_smb1(rpctransport: transport.SMBTransport) -> None:
    """refuse the login on a named pipe transport if the server picks SMB1"""
    # The dialect is chosen by the server: impacket proposes "NT LM 0.12"
    # together with SMB2/3 and carries on with the answer. In SMB1 the server
    # also dictates the login, down to NTLMv1 or the password in cleartext.
    # So we hook in between the negotiation and the first use of credentials.
    setup_smb_connection = rpctransport.setup_smb_connection

    def _setup_smb_connection() -> None:
        setup_smb_connection()
        smb_connection = rpctransport.get_smb_connection()
        if smb_connection.getDialect() == SMB_DIALECT:
            smb_connection.getSMBServer().close_session()
            logger.error(
                "%s selected SMB1 for the named pipe connection. Login refused."
                % rpctransport.getRemoteHost()
            )
            raise rpcrt.DCERPCException("SMB1 is not supported")

    rpctransport.setup_smb_connection = _setup_smb_connection


def get_dce_rpc_from_string_binding(
    string_binding: str,
    target: Target,
    timeout: int = 5,
    target_ip: str = None,
    remote_name: str = None,
    auth_level: int = rpcrt.RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
    do_kerberos=False,
) -> rpcrt.DCERPC_v5:
    """get dce from rpc"""
    if target_ip is None:
        target_ip = target.target_ip
    if remote_name is None:
        remote_name = target.remote_name

    target.do_kerberos = do_kerberos

    rpctransport = transport.DCERPCTransportFactory(string_binding)
    if isinstance(rpctransport, transport.SMBTransport):
        _refuse_smb1(rpctransport)

    rpctransport.setRemoteHost(target_ip)
    rpctransport.setRemoteName(remote_name)

    rpctransport.set_connect_timeout(timeout)
    rpctransport.set_kerberos(target.do_kerberos, kdcHost=target.dc_ip)

    rpctransport.set_credentials(
        target.username,
        target.password,
        target.domain,
        target.lmhash,
        target.nthash,
        TGT=getattr(target, "tgt", None),
        TGS=None,
    )

    dce = rpctransport.get_dce_rpc()
    dce.set_auth_level(auth_level)

    if target.do_kerberos is True:
        dce.set_auth_type(rpcrt.RPC_C_AUTHN_GSS_NEGOTIATE)

    return dce


def get_dynamic_endpoint(interface: bytes, target: str, timeout: int = 5):
    """get endpoint"""
    string_binding = r"ncacn_ip_tcp:%s[135]" % target
    rpctransport = transport.DCERPCTransportFactory(string_binding)
    rpctransport.set_connect_timeout(timeout)
    dce = rpctransport.get_dce_rpc()
    logger.debug(
        "Trying to resolve dynamic endpoint %s" % repr(uuid.bin_to_string(interface))
    )
    try:
        dce.connect()
    except Exception as err_:
        logger.warning("Failed to connect to endpoint mapper: %s" % err_)
        return None
    try:
        endpoint = epm.hept_map(target, interface, protocol="ncacn_ip_tcp", dce=dce)
        logger.debug(
            "Resolved dynamic endpoint %s to %s"
            % (repr(uuid.bin_to_string(interface)), repr(endpoint))
        )
        return endpoint
    except Exception:
        logger.debug(
            "Failed to resolve dynamic endpoint %s"
            % repr(uuid.bin_to_string(interface))
        )
        return None


def get_dce_rpc(
    interface: bytes,
    named_pipe: str,
    target: Target,
    timeout=5,
    verbose=False,
    do_kerberos=False,
    auth_level_np: int = rpcrt.RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
    auth_level_dyn: int = rpcrt.RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
) -> rpcrt.DCERPC_v5:
    """get dce rpc"""

    def _try_binding(string_binding: str, auth_level: int) -> rpcrt.DCERPC_v5:
        dce = get_dce_rpc_from_string_binding(
            string_binding,
            target,
            timeout,
            auth_level=auth_level,
            do_kerberos=do_kerberos,
        )
        logger.debug("Trying to connect to endpoint: %s" % string_binding)
        try:
            dce.connect()
        except Exception as err_:
            if verbose:
                logger.warning(
                    "Failed to connect to endpoint %s: %s" % (string_binding, err_)
                )
            return None

        logger.debug("Connected to endpoint: %s" % string_binding)

        dce.bind(interface)

        return dce

    def _try_np() -> rpcrt.DCERPC_v5:
        # Try named pipe
        string_binding = "ncacn_np:%s[%s]" % (target.target_ip, named_pipe)
        return _try_binding(string_binding, auth_level=auth_level_np)

    def _try_dyn() -> rpcrt.DCERPC_v5:
        string_binding = get_dynamic_endpoint(interface, target.target_ip, timeout)
        if string_binding is None:
            # Possible errors:
            # - TCP Port 135 is firewalled off
            # - CertSvc is not running
            logger.error("Failed to get dynamic TCP endpoint for CertSvc")
            return None

        dce = _try_binding(string_binding, auth_level=auth_level_dyn)
        return dce

    for method in [_try_np, _try_dyn]:
        dce = method()
        if dce is not None:
            return dce

    return None
