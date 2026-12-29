# -*- coding: utf-8 -*-
"""CA handler using Digicert CertCentralAPI"""

from __future__ import print_function
import re
from typing import Any, Dict, List, Optional, Tuple

# pylint: disable=e0401
from acme2certifier.acme_srv.helper import (
    b64_encode,
    cert_pem2der,
    cert_raw_equal,
    cert_serial_get,
    config_eab_profile_load,
    config_enroll_config_log_load,
    config_headerinfo_load,
    config_number_load,
    config_profile_load,
    csr_cn_lookup,
    csr_san_get,
    eab_profile_header_info_check,
    eab_profile_revocation_check,
    enrollment_config_log,
    handler_config_check,
    load_config,
    ca_api_request,
    uts_now,
    uts_to_date_utc,
)
from acme2certifier.acme_srv.helpers.global_variables import CONFIGURATION_ERROR_DETAIL

CONTENT_TYPE = "application/json"
# Grammar of a product identifier (ssl_basic, private_ssl_plus, ...). A client
# can pick cert_type (ACME profile, header info) and it is put into the request
# path, so it has to be exactly one path segment: never "/", "?", "#", "%" or
# a dot, which would lead to a different endpoint of the API.
CERT_TYPE_RE = re.compile(r"[A-Za-z0-9_-]+")


class CAhandler(object):
    """Digicert CertCentralAP handler"""

    def __init__(self, _debug: bool = None, logger: object = None):
        self.logger = logger
        self.api_url = "https://www.digicert.com/services/v2/"
        self.api_key = None
        self.cert_type = "ssl_basic"
        self.signature_hash = "sha256"
        self.order_validity = 1
        self.proxy = None
        self.request_timeout = 10
        self.request_retries = 3
        self.request_retry_backoff = 2.0
        self.organization_id = None
        self.organization_name = None
        self.header_info_field = False
        self.eab_handler = None
        self.eab_profiling = False
        self.enrollment_config_log = False
        self.enrollment_config_log_skip_list = []
        self.profiles = {}
        self.profile_mapping_field = "cert_type"

    def __enter__(self):
        """Makes CAhandler a Context Manager"""
        if not self.api_key:
            self._config_load()
        return self

    def __exit__(self, *args):
        """cose the connection at the end of the context"""

    def _api_get(self, url: str, *, accept_pem: bool = False) -> Tuple[int, Any]:
        """Get JSON or an explicitly requested PEM certificate."""
        headers = {"X-DC-DEVKEY": self.api_key, "Content-Type": CONTENT_TYPE}
        return ca_api_request(
            self.logger,
            "get",
            url,
            accept_pem=accept_pem,
            headers=headers,
            proxy=self.proxy,
            timeout=self.request_timeout,
            payload=None,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )

    def _api_post(self, url: str, data: Dict[str, str]) -> Tuple[int, Dict[str, str]]:
        """post data to API"""
        headers = {"X-DC-DEVKEY": self.api_key, "Content-Type": CONTENT_TYPE}
        return ca_api_request(
            self.logger,
            "post",
            url,
            headers=headers,
            proxy=self.proxy,
            timeout=self.request_timeout,
            payload=data,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )

    def _api_put(self, url: str, data: Dict[str, str]) -> Tuple[int, Dict[str, str]]:
        """post data to API"""
        headers = {"X-DC-DEVKEY": self.api_key, "Content-Type": CONTENT_TYPE}
        return ca_api_request(
            self.logger,
            "put",
            url,
            headers=headers,
            proxy=self.proxy,
            timeout=self.request_timeout,
            payload=data,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )

    def _config_check(self) -> str:
        """check config"""
        self.logger.debug("CAhandler._config_check()")

        error = handler_config_check(
            self.logger, self, ["api_url", "api_key", "organization_name"]
        )

        self.logger.debug("CAhandler._config_check() ended with: %s", error)
        return error

    def _config_load(self):
        """ " load config from file"""
        self.logger.debug("CAhandler._config_load()")

        config_dic = load_config(self.logger, "CAhandler")
        if "CAhandler" in config_dic:
            self.api_url = config_dic.get(
                "CAhandler", "api_url", fallback="https://www.digicert.com/services/v2/"
            )
            self.api_key = config_dic.get("CAhandler", "api_key", fallback=self.api_key)
            self.cert_type = config_dic.get(
                "CAhandler", self.profile_mapping_field, fallback="ssl_basic"
            )
            self.signature_hash = config_dic.get(
                "CAhandler", "signature_hash", fallback="sha256"
            )
            self.order_validity = config_number_load(
                self.logger,
                config_dic,
                "order_validity",
                cast=int,
                current=self.order_validity,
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
            self.organization_id = config_dic.get(
                "CAhandler", "organization_id", fallback=self.organization_id
            )
            self.organization_name = config_dic.get(
                "CAhandler", "organization_name", fallback=self.organization_name
            )

        # load profiling
        self.eab_profiling, self.eab_handler = config_eab_profile_load(
            self.logger, config_dic
        )
        # load profiles
        self.profiles = config_profile_load(self.logger, config_dic)
        # load header info
        self.header_info_field = config_headerinfo_load(self.logger, config_dic)
        # load enrollment config log
        (
            self.enrollment_config_log,
            self.enrollment_config_log_skip_list,
        ) = config_enroll_config_log_load(self.logger, config_dic)

        self.logger.debug("CAhandler._config_load() ended")

    def _dns_names_from_san_list(self, csr_san_list: Optional[List[str]]) -> List[str]:
        """Extract unique DNS SANs for DigiCert dns_names (IP/EMAIL ignored)."""
        dns_names: List[str] = []
        for san in csr_san_list or []:
            try:
                san_type, san_value = san.split(":", 1)
            except ValueError as err:
                self.logger.error("Error while splitting SAN %s: %s", san, err)
                continue
            if san_type == "DNS" and san_value and san_value not in dns_names:
                dns_names.append(san_value)
        return dns_names

    def _order_send(
        self,
        csr: str,
        csr_cn,
        csr_san_list: Optional[List[str]] = None,
    ) -> Tuple[str, str]:
        """place certificate order"""
        self.logger.debug("CAhandler._order_send()")
        order_url = f"{self.api_url}order/certificate/{self.cert_type}"

        if self.enrollment_config_log:
            enrollment_config_log(
                self.logger, self, self.enrollment_config_log_skip_list
            )

        if not csr.endswith("="):
            # padding if needed
            csr = csr + "=" * (-len(csr) % 4)

        if not self.organization_id and self.organization_name and self.api_key:
            self.organization_id = self._organiation_id_get()

        if not self.organization_id:
            self.logger.error(
                "%s: organisation_id is missing", CONFIGURATION_ERROR_DETAIL
            )
            self.logger.debug("CAhandler._order_send() ended with code: %s", 500)
            return 500, "organisation_id is missing"

        data_dic = {
            "certificate": {
                "common_name": csr_cn,
                "csr": csr,
                "signature_hash": self.signature_hash,
                "server_platform": {"id": 34},
            },
            "organization": {
                "id": self.organization_id,
            },
            "order_validity": {"years": self.order_validity},
        }
        # DigiCert Services API does not extract SANs from the CSR;
        # DNS names must be supplied explicitly.
        dns_names = self._dns_names_from_san_list(csr_san_list)
        if dns_names:
            data_dic["certificate"]["dns_names"] = dns_names
        code, content = self._api_post(order_url, data_dic)

        self.logger.debug("CAhandler._order_send() ended with code: %s", code)
        return code, content

    def _order_response_parse(self, content: Dict[str, str]) -> Tuple[str, str, str]:
        """parse order response"""
        self.logger.debug("CAhandler._order_response_parse()")

        cert_bundle = None
        cert_raw = None
        poll_identifier = None

        if content and "certificate_chain" in content:
            cert_bundle = ""
            for cert in content["certificate_chain"]:
                if "pem" in cert:
                    cert_bundle += cert["pem"] + "\n"
                else:
                    self.logger.error(
                        "Order response parsing failed: no pem in certificate_chain"
                    )
            cert_raw = b64_encode(
                self.logger, cert_pem2der(content["certificate_chain"][0]["pem"])
            )
            if "id" in content:
                poll_identifier = content["id"]
            else:
                self.logger.error(
                    "Polling_identifier generation failed: no id in response"
                )
        else:
            self.logger.error(
                "Order response parsing failed: no certificate_chain in response"
            )

        self.logger.debug("CAhandler._order_response_parse() ended")
        return cert_bundle, cert_raw, poll_identifier

    def _organiation_id_get(self):
        """get organization ID"""
        self.logger.debug("CAhandler._organiation_id_get()")

        org_url = f"{self.api_url}organization"
        code, content = self._api_get(org_url)

        organization_id = None
        if code in (200, 201):
            for org in content["organizations"]:
                if org["name"] == self.organization_name:
                    self.logger.debug(
                        "CAhandler._organiation_id_get() found organization ID: %s",
                        org["id"],
                    )
                    organization_id = org["id"]
                    break

        if not organization_id:
            self.logger.error("Could not get organization id.")

        self.logger.debug(
            "CAhandler._organiation_id_get() ended with: %s", organization_id
        )
        return organization_id

    def _cert_type_is_safe(self) -> bool:
        """True if cert_type is a plain product name, False if it could be a path."""
        return isinstance(self.cert_type, str) and bool(
            CERT_TYPE_RE.fullmatch(self.cert_type)
        )

    def _organization_id_after_eab_profile(
        self,
        configured_organization_id: Any,
        configured_organization_name: Optional[str],
    ) -> Any:
        """Keep a profile organization, otherwise restore the configured id."""
        if self.organization_id:
            return self.organization_id
        if self.organization_name != configured_organization_name:
            return None
        return configured_organization_id

    def _csr_check(self, csr: str) -> str:
        """check csr"""
        self.logger.debug("CAhandler._csr_check()")

        # an organization_id from the config is only valid for the organization_name
        # from the config - park it while the eab-profile is applied so that it can
        # neither override a profile id nor get attached to a profile name
        organization_id = self.organization_id
        organization_name = self.organization_name
        self.organization_id = None

        # check for eab profiling and header_info
        error = eab_profile_header_info_check(
            self.logger, self, csr, self.profile_mapping_field
        )
        self.organization_id = self._organization_id_after_eab_profile(
            organization_id, organization_name
        )

        if not error and not self._cert_type_is_safe():
            self.logger.error(
                "Invalid %s: %r", self.profile_mapping_field, self.cert_type
            )
            error = f"Invalid {self.profile_mapping_field}"

        self.logger.debug("CAhandler._csr_check() ended with: %s", error)
        return error

    def enroll(self, csr: str) -> Tuple[str, str, str, str]:
        """enroll certificate"""
        self.logger.debug("CAhandler.enroll()")

        cert_bundle = None
        error = None
        cert_raw = None
        poll_indentifier = None

        # check configuration
        error = self._config_check()

        if not error:
            # check csr and profiling
            error = self._csr_check(csr)

            if not error:
                csr_cn = csr_cn_lookup(self.logger, csr)
                csr_san_list = csr_san_get(self.logger, csr)
                code, content = self._order_send(csr, csr_cn, csr_san_list)

                if code in (200, 201):
                    # successful
                    (
                        cert_bundle,
                        cert_raw,
                        poll_indentifier,
                    ) = self._order_response_parse(content)
                else:
                    if "errors" in content:
                        error = (
                            f"Error during order creation: {code} - {content['errors']}"
                        )
                    else:
                        error = f"Error during order creation: {code} - {content}"

                    self.logger.error("Certificate enrollment failed: %s", error)
            else:
                self.logger.warning("CSR check failed: %s", error)

        self.logger.debug("Certificate.enroll() ended")
        return (error, cert_bundle, cert_raw, poll_indentifier)

    def handler_check(self):
        """check if handler is ready"""
        self.logger.debug("CAhandler.check()")
        error = self._config_check()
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

    def _certificate_id(self, serial: str) -> Optional[int]:
        """Resolve a single DigiCert certificate ID, never the enclosing order ID."""
        code, content = self._api_get(
            f"{self.api_url}order/certificate?filters[serial_number]={serial}"
        )
        orders = content.get("orders") if isinstance(content, dict) else None
        if code != 200 or not isinstance(orders, list) or len(orders) != 1:
            return None
        order = orders[0]
        certificate = order.get("certificate") if isinstance(order, dict) else None
        cert_id = certificate.get("id") if isinstance(certificate, dict) else None
        return cert_id if type(cert_id) is int and cert_id > 0 else None

    def revoke(
        self,
        certificate_raw: str,
        _rev_reason: str = "unspecified",
        _rev_date: str = uts_to_date_utc(uts_now()),
    ) -> Tuple[int, str, str]:
        """revoke certificate"""
        self.logger.debug("CAhandler.revoke()")

        code = None
        message = None
        detail = None

        cert_serial = cert_serial_get(self.logger, certificate_raw, hexformat=True)

        if cert_serial:
            # modify handler configuration in case of eab profiling
            if self.eab_profiling:
                eab_profile_revocation_check(self.logger, self, certificate_raw)

            cert_id = self._certificate_id(cert_serial)
            if cert_id is None:
                self.logger.error("Could not resolve DigiCert certificate ID")
                return (
                    400,
                    "urn:ietf:params:acme:error:serverInternal",
                    "Could not resolve DigiCert certificate ID",
                )

            held_code, held_content = self._api_get(
                f"{self.api_url}certificate/{cert_id}/download/format/pem_nointermediate",
                accept_pem=True,
            )
            held = None
            if isinstance(held_content, dict):
                held = held_content.get("pem") or held_content.get("certificate")
            elif isinstance(held_content, str):
                held = held_content
            if held_code not in (200, 201) or not cert_raw_equal(
                self.logger, certificate_raw, held
            ):
                self.logger.error("Certificate was not issued by this CA")
                return (
                    400,
                    "urn:ietf:params:acme:error:serverInternal",
                    "Certificate was not issued by this CA",
                )

            revocation_url = f"{self.api_url}certificate/{cert_id}/revoke"
            data_dic = {"skip_approval": True}
            code, detail = self._api_put(revocation_url, data_dic)
            if code == 204:
                # rewrite reponse code to not confuse with success
                code = 200
        else:
            self.logger.warning(
                "Certificate revoke failed: failed to parse certificate serial"
            )
            code = 400
            detail = "Failed to parse certificate serial"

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
