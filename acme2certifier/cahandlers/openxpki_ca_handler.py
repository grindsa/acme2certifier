# -*- coding: utf-8 -*-
"""openxpki rpc ca handler"""

import math
import time
from typing import Any, Tuple, Dict
import requests
from requests_pkcs12 import Pkcs12Adapter

# pylint: disable=e0401
from acme2certifier.acme_srv.helper import (
    b64_encode,
    b64_url_recode,
    build_pem_file,
    cert_pem2der,
    config_eab_profile_load,
    config_enroll_config_log_load,
    config_headerinfo_load,
    config_number_load,
    config_option_load,
    config_ca_bundle_load,
    config_profile_load,
    eab_profile_header_info_check,
    eab_profile_revocation_check,
    enrollment_config_log,
    error_dic_get,
    handler_config_check,
    load_config,
    request_operation,
    client_session_apply,
)
from acme2certifier.acme_srv.helpers.global_variables import CONFIGURATION_ERROR_DETAIL
from acme2certifier.acme_srv.db_handler import DBstore


class CAhandler(object):
    """ejbca rest handler class"""

    def __init__(self, _debug: bool = None, logger: object = None):
        self.logger = logger
        self.host = None
        self.ca_bundle = True
        self.proxy = None
        self.request_timeout = 5
        self.request_retries = 3
        self.request_retry_backoff = 2.0
        self.session = None
        self.cert_profile_name = None
        self.client_cert = None
        self.client_key = None
        self.cert_passphrase = None
        self.endpoint_name = None
        self.polling_timeout = 0
        self.rpc_path = "/rpc/"
        self.err_msg_dic = error_dic_get(self.logger)
        self.dbstore = DBstore(False, self.logger)
        self.profiles = {}
        self.header_info_field = False
        self.eab_handler = None
        self.eab_profiling = False
        self.enrollment_config_log = False
        self.enrollment_config_log_skip_list = []
        self.profile_mapping_field = "cert_profile_name"

    def __enter__(self):
        """Makes CAhandler a Context Manager"""
        if not self.host:
            self._config_load()
        return self

    def __exit__(self, *args):
        """cose the connection at the end of the context"""

    def _cert_bundle_create(self, response: Dict[str, str]) -> Tuple[str, str, str]:
        """format bundle"""
        error = None
        cert_bundle = None
        cert_raw = None

        if (
            "data" in response
            and "certificate" in response["data"]
            and "chain" in response["data"]
        ):
            # create base65 encoded der file
            cert_raw = b64_encode(
                self.logger, cert_pem2der(response["data"]["certificate"])
            )
            cert_bundle = (
                f'{response["data"]["certificate"]}\n{response["data"]["chain"]}'
            )
        else:
            error = "Malformed response"
            self.logger.error(
                "Certificate bundle creation failed: malformed response from CA: %s",
                response,
            )

        return (error, cert_bundle, cert_raw)

    def _cert_identifier_get(self, cert_raw: str) -> str:
        """get cert_identifier"""
        self.logger.debug("CAhandler._cert_identifier_get()")

        cert_identifier = None
        result = self.dbstore.certificate_lookup(
            "cert_raw", cert_raw, vlist=("name", "poll_identifier")
        )
        if "poll_identifier" in result and result["poll_identifier"]:
            cert_identifier = result["poll_identifier"]

        self.logger.debug(
            "CAhandler._cert_identifier_get() ended with: %s", cert_identifier
        )
        return cert_identifier

    def _config_server_load(self, config_dic):
        """load server information"""
        self.logger.debug("CAhandler._config_auth_load()")

        if "CAhandler" in config_dic:

            self.host = config_dic.get("CAhandler", "host", fallback=self.host)
            self.endpoint_name = config_dic.get(
                "CAhandler", "endpoint_name", fallback=self.endpoint_name
            )
            self.rpc_path = config_dic.get(
                "CAhandler", "rpc_path", fallback=self.rpc_path
            )

            self.request_timeout = config_number_load(
                self.logger,
                config_dic,
                "request_timeout",
                cast=int,
                current=self.request_timeout,
            )
            self.request_retries = config_number_load(
                self.logger,
                config_dic,
                "request_retries",
                cast=int,
                current=self.request_retries,
            )
            self.request_retry_backoff = config_number_load(
                self.logger,
                config_dic,
                "request_retry_backoff",
                cast=float,
                current=self.request_retry_backoff,
            )

        self.logger.debug("CAhandler._config_server_load() ended")

    def _config_ca_load(self, config_dic):
        """load ca information"""
        self.logger.debug("CAhandler._config_ca_load()")

        if "CAhandler" in config_dic:
            self.cert_profile_name = config_dic.get(
                "CAhandler", self.profile_mapping_field, fallback=self.cert_profile_name
            )
            self.ca_bundle = config_ca_bundle_load(
                self.logger, config_dic, current=self.ca_bundle
            )

            self.polling_timeout = config_number_load(
                self.logger,
                config_dic,
                "polling_timeout",
                cast=int,
                current=self.polling_timeout,
            )
        self.logger.debug("CAhandler._config_ca_load() ended")

    def _config_passphrase_load(self, config_dic: Any):
        """load passphrase"""
        self.logger.debug("CAhandler._config_passphrase_load()")
        self.cert_passphrase = config_option_load(
            self.logger, config_dic, "cert_passphrase", current=self.cert_passphrase
        )
        self.logger.debug("CAhandler._config_passphrase_load() ended")

    def _session_load(self) -> None:
        """build the requests session from handler attributes"""
        self.logger.debug("CAhandler._session_load()")

        with requests.Session() as self.session:
            # client auth via pem files
            if self.client_cert and self.client_key:
                self.logger.debug(
                    "CAhandler._session_load() cert and key in pem format"
                )
                client_session_apply(
                    self.session,
                    pem_cert=self.client_cert,
                    pem_key=self.client_key,
                )
            elif self.client_cert and self.cert_passphrase:
                client_session_apply(
                    self.session,
                    pkcs12_filename=self.client_cert,
                    pkcs12_password=self.cert_passphrase,
                    mount_url=self.host,
                    pkcs12_adapter_cls=Pkcs12Adapter,
                )
            else:
                self.logger.error(
                    '%s: missing "client_cert", "client_key", or "client_passphrase variable" in config file.',
                    CONFIGURATION_ERROR_DETAIL,
                )
        self.logger.debug("CAhandler._session_load() ended")

    def _config_session_load(self, config_dic: Any):
        """load session"""
        self.logger.debug("CAhandler._config_session_load()")

        if "CAhandler" in config_dic:
            self.client_cert = config_dic.get(
                "CAhandler", "client_cert", fallback=self.client_cert
            )
            self.client_key = config_dic.get(
                "CAhandler", "client_key", fallback=self.client_key
            )
            if not self.client_key:
                self._config_passphrase_load(config_dic)
        self._session_load()

        self.logger.debug("CAhandler._config_session_load() ended")

    def _config_load(self):
        """ " load config from file"""
        self.logger.debug("CAhandler._config_load()")

        config_dic = load_config(self.logger, "CAhandler")

        # load configuration
        self._config_server_load(config_dic)
        self._config_ca_load(config_dic)
        self._config_session_load(config_dic)

        # load enrollment config log
        (
            self.enrollment_config_log,
            self.enrollment_config_log_skip_list,
        ) = config_enroll_config_log_load(self.logger, config_dic)

        # load profiling
        self.eab_profiling, self.eab_handler = config_eab_profile_load(
            self.logger, config_dic
        )

        # load profiles
        self.profiles = config_profile_load(self.logger, config_dic)

        # load header info
        # self.header_info_field = config_headerinfo_load(self.logger, config_dic)

        if (
            "CAhandler" in config_dic
            and "client_cert" in config_dic["CAhandler"]
            and not self.ca_bundle
        ):
            self.logger.error(
                "Client authentication requires ca_bundle to be enabled in configuration."
            )
            # load profiles
            self.profiles = config_profile_load(self.logger, config_dic)
        # check configuration for completeness
        variable_dic = self.__dict__
        for ele in ["host", self.profile_mapping_field, "endpoint_name"]:
            if not variable_dic[ele]:
                self.logger.error(
                    '%s: parameter "%s" is missing in configuration file.',
                    CONFIGURATION_ERROR_DETAIL,
                    ele,
                )
        self.logger.debug("CAhandler._config_load() ended")

    def _enroll(self, data_dic: Dict[str, str]) -> Tuple[str, str, str, str]:
        """enroll operation"""
        self.logger.debug("CAhandler._enroll()")

        cert_bundle = None
        error = None
        cert_raw = None
        poll_indentifier = None
        poll_cnt = math.ceil(self.polling_timeout / 10) + 1
        break_loop = False

        if self.enrollment_config_log:
            enrollment_config_log(
                self.logger, self, self.enrollment_config_log_skip_list
            )

        cnt = 1
        while cnt <= poll_cnt:
            cnt += 1
            sign_response = self._rpc_post(self.rpc_path + self.endpoint_name, data_dic)
            if (
                "result" in sign_response
                and "state" in sign_response["result"]
                and sign_response["result"]["state"].upper() == "SUCCESS"
            ):
                # successful enrollment
                error, cert_bundle, cert_raw = self._cert_bundle_create(
                    sign_response["result"]
                )
                poll_indentifier = sign_response["result"]["data"]["cert_identifier"]
                break_loop = True
            elif (
                "result" in sign_response
                and "state" in sign_response["result"]
                and sign_response["result"]["state"].upper() == "PENDING"
            ):
                # request to be approved by operator
                poll_indentifier = sign_response["result"]["data"]["transaction_id"]
                self.logger.info(
                    "Request pending. Transaction_id: %s Workflow_id: %s",
                    poll_indentifier,
                    sign_response["result"]["id"],
                )
            else:
                # ernoll failed
                error = "Malformed response"
                self.logger.error(
                    "Malformed response from CA during enrollment: %s", sign_response
                )
                break_loop = True

            if break_loop:
                break

            if cnt < poll_cnt:
                # sleep
                time.sleep(10)

        if error:
            # a failed enrollment is final: an identifier next to the error would
            # tell the core the request is still open and leave the order processing
            poll_indentifier = None

        self.logger.debug(
            "CAhandler._enroll() ended: Poll_identifier: %s", poll_indentifier
        )
        return (error, cert_bundle, cert_raw, poll_indentifier)

    def _rpc_post(self, path: str, data_dic: Dict[str, str]) -> Dict[str, str]:
        """enrollment via post request to openxpki RPC interface"""
        self.logger.debug("CAhandler._rpc_post()")

        _code, response = request_operation(
            self.logger,
            url=self.host + path,
            method="post",
            payload=data_dic,
            verify=self.ca_bundle,
            proxy=self.proxy,
            timeout=self.request_timeout,
            session=self.session,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )
        if isinstance(response, str):
            self.logger.error("RPC POST request failed: %s", response)
            response = {}

        self.logger.debug("CAhandler._rpc_post() ended.")
        return response

    def _revoke(self, cert_identifier: str, rev_reason: str) -> Tuple[int, str, str]:
        """exceute revokation via rpc call"""
        self.logger.debug("CAhandler._revoke()")
        code = None
        message = None
        detail = None

        if self.host:

            data_dic = {
                "method": "RevokeCertificate",
                "cert_identifier": cert_identifier,
                "reason_code": rev_reason,
            }
            revocation_response = self._rpc_post(
                self.rpc_path + self.endpoint_name, data_dic
            )

            if (
                "result" in revocation_response
                and "state" in revocation_response["result"]
                and revocation_response["result"]["state"].upper() == "SUCCESS"
            ):
                code = 200
            else:
                code = 400
                message = self.err_msg_dic["serverinternal"]
                detail = "Revocation failed"
                self.logger.error(
                    "Certificate revocation failed: %s", revocation_response
                )
        else:
            self.logger.warning(
                "Certificate revoke failed: %s host not configured",
                CONFIGURATION_ERROR_DETAIL,
            )
            code = 400
            message = self.err_msg_dic["serverinternal"]
            detail = CONFIGURATION_ERROR_DETAIL

        self.logger.debug("CAhandler._revoke() ended with: %s %s", code, detail)
        return (code, message, detail)

    def enroll(self, csr: str) -> Tuple[str, str, str, str]:
        """enroll certificate"""
        self.logger.debug("CAhandler.enroll()")

        cert_bundle = None
        error = None
        cert_raw = None
        poll_indentifier = None

        if self.host:

            # check for eab profiling and header_info
            error = eab_profile_header_info_check(
                self.logger, self, csr, self.profile_mapping_field
            )
            if self.eab_profiling:
                # client cert may have been replaced by the eab profile
                self._session_load()

            if not error:
                # prepare the CSR to be signed
                csr = build_pem_file(
                    self.logger, None, b64_url_recode(self.logger, csr), None, True
                )

                data_dic = {
                    "method": "RequestCertificate",
                    "comment": "acme2certifier",
                    "pkcs10": csr,
                    "cert_profile": self.cert_profile_name,
                }
                if self.session:
                    # enroll via RPC
                    error, cert_bundle, cert_raw, poll_indentifier = self._enroll(
                        data_dic
                    )
                else:
                    self.logger.error(
                        "%s: client authentication is missing",
                        CONFIGURATION_ERROR_DETAIL,
                    )
                    error = CONFIGURATION_ERROR_DETAIL
            else:
                self.logger.warning("CSR check failed: %s", error)
        else:
            self.logger.error(
                "%s: host variable is missing",
                CONFIGURATION_ERROR_DETAIL,
            )
            error = CONFIGURATION_ERROR_DETAIL

        self.logger.debug("Certificate.enroll() ended")
        return (error, cert_bundle, cert_raw, poll_indentifier)

    def handler_check(self):
        """check if handler is ready"""
        self.logger.debug("CAhandler.check()")
        error = handler_config_check(
            self.logger, self, ["host", self.profile_mapping_field, "endpoint_name"]
        )
        self.logger.debug("CAhandler.check() ended with %s", error)
        return error

    def poll(
        self, _cert_name: str, poll_identifier: str, _csr: str
    ) -> Tuple[str, str, str, str, bool]:
        """poll status of pending CSR and download certificates"""
        self.logger.debug("CAhandler.poll()")

        error = "Method not implemented."
        cert_bundle = None
        cert_raw = None
        rejected = False

        self.logger.debug("CAhandler.poll() ended")
        return (error, cert_bundle, cert_raw, poll_identifier, rejected)

    def revoke(
        self, cert: str, rev_reason: str = "unspecified", rev_date: str = None
    ) -> Tuple[int, str, str]:
        """revoke certificate"""
        self.logger.debug("CAhandler.revoke(%s: %s)", rev_reason, rev_date)
        code = None
        message = None
        detail = None

        # modify handler configuration in case of eab profiling
        if self.eab_profiling:
            eab_profile_revocation_check(self.logger, self, cert)
            # client cert may have been replaced by the eab profile
            self._session_load()

        cert_raw = b64_url_recode(self.logger, cert)
        cert_identifier = self._cert_identifier_get(cert_raw)

        if cert_identifier:
            code, message, detail = self._revoke(cert_identifier, rev_reason)
        else:
            self.logger.warning(
                "Certificate revoke failed: certificate identifier not found"
            )
            code = 400
            message = self.err_msg_dic["serverinternal"]
            detail = "Unknown status"

        self.logger.debug("Certificate.revoke() ended")
        return (code, message, detail)

    def trigger(self, _payload: str) -> Tuple[str, str, str]:
        """process trigger message and return certificate"""
        self.logger.debug("CAhandler.trigger()")

        error = "Method not implemented."
        cert_bundle = None
        cert_raw = None

        self.logger.debug("CAhandler.trigger() ended with error: %s", error)
        return (error, cert_bundle, cert_raw)
