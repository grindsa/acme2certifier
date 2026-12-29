# -*- coding: utf-8 -*-
"""CA handler using HashiCorp Vault"""

from __future__ import print_function
from typing import Tuple, Dict, List, Optional
import datetime
import os
import json
import re

# pylint: disable=e0401
from acme2certifier.acme_srv.helper import (
    b64_encode,
    b64_url_recode,
    build_pem_file,
    cert_pem2der,
    cert_raw_equal,
    cert_serial_get,
    eab_profile_header_info_check,
    eab_profile_revocation_check,
    load_config,
    uts_now,
    uts_to_date_utc,
    csr_cn_lookup,
    config_eab_profile_load,
    config_enroll_config_log_load,
    config_headerinfo_load,
    config_profile_load,
    config_proxy_load,
    enrollment_config_log,
    handler_config_check,
    config_ca_bundle_load,
    config_number_load,
    ca_api_request,
)

CONTENT_TYPE = "application/json"
# Grammar of a Vault role name (framework.GenericNameRegex). A client can pick
# vault_role (ACME profile, header info) and it is put into the request path,
# so it has to be exactly one path segment: never "/", "?", "#", "%", nor a
# bare "." or "..", which would lead to a different endpoint of the mount.
VAULT_ROLE_RE = re.compile(r"\w(?:[\w.-]*\w)?", re.ASCII)


class CAhandler(object):
    """Hashicorp vault handler"""

    def __init__(self, _debug: bool = None, logger: object = None):
        self.logger = logger
        self.vault_url = None
        self.vault_path = None
        self.vault_role = None
        self.vault_token = None
        self.issuer_ref = None
        self.cert_validity_days = None  # type: Optional[int]
        self.request_timeout = 20
        self.request_retries = 3
        self.request_retry_backoff = 2.0
        self.ca_bundle = True

        self.header_info_field = False
        self.eab_handler = None
        self.eab_profiling = False
        self.enrollment_config_log = False
        self.enrollment_config_log_skip_list = []
        self.profiles = {}
        self.proxy = {}
        self.profile_mapping_field = "vault_role"

    def __enter__(self):
        """Makes CAhandler a Context Manager"""
        if not self.vault_url:
            self._config_load()
        return self

    def __exit__(self, *args):
        """close the connection at the end of the context"""

    def _api_get(self, url: str) -> Tuple[int, Dict[str, str]]:
        """post data to API"""
        headers = {"Content-Type": CONTENT_TYPE, "X-Vault-Token": self.vault_token}
        return ca_api_request(
            self.logger,
            "get",
            url,
            headers=headers,
            proxy=self.proxy,
            timeout=self.request_timeout,
            payload=None,
            verify=self.ca_bundle,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )

    def _api_post(self, url: str, data: Dict[str, str]) -> Tuple[int, Dict[str, str]]:
        """post data to API"""
        headers = {"Content-Type": CONTENT_TYPE, "X-Vault-Token": self.vault_token}
        return ca_api_request(
            self.logger,
            "post",
            url,
            headers=headers,
            proxy=self.proxy,
            timeout=self.request_timeout,
            payload=data,
            verify=self.ca_bundle,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )

    def _api_put(self, url: str, data: Dict[str, str]) -> Tuple[int, Dict[str, str]]:
        """post data to API"""
        headers = {"Content-Type": CONTENT_TYPE, "X-Vault-Token": self.vault_token}
        return ca_api_request(
            self.logger,
            "put",
            url,
            headers=headers,
            proxy=self.proxy,
            timeout=self.request_timeout,
            payload=data,
            verify=self.ca_bundle,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )

    def _config_check(self) -> str:
        """check if config is valid"""
        self.logger.debug("CAhandler._config_check()")
        error = handler_config_check(
            self.logger,
            self,
            [
                "vault_url",
                "vault_path",
                self.profile_mapping_field,
                "vault_token",
            ],
        )
        if (
            not error
            and self.cert_validity_days is not None
            and self.cert_validity_days <= 0
        ):
            error = "cert_validity_days must be a positive integer"
        self.logger.debug("CAhandler._config_check() ended with %s", error)
        return error

    def _config_load(self):
        """load config from file"""
        self.logger.debug("CAhandler._config_load()")

        config_dic = load_config(self.logger, "CAhandler")
        # Leave the Vault role's TTL in effect unless explicitly overridden.
        self.cert_validity_days = None
        if "CAhandler" in config_dic:
            self.vault_url = config_dic.get("CAhandler", "vault_url", fallback=None)
            self.vault_path = config_dic.get("CAhandler", "vault_path", fallback=None)
            self.vault_role = config_dic.get(
                "CAhandler", self.profile_mapping_field, fallback=None
            )
            self.vault_token = config_dic.get("CAhandler", "vault_token", fallback=None)
            self.issuer_ref = config_dic.get("CAhandler", "issuer_ref", fallback=None)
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
            if "cert_validity_days" in config_dic["CAhandler"]:
                self.cert_validity_days = config_number_load(
                    self.logger,
                    config_dic,
                    "cert_validity_days",
                    cast=int,
                    current=0,
                )

            self.ca_bundle = config_ca_bundle_load(
                self.logger, config_dic, current=self.ca_bundle
            )

        # load profiling
        self.eab_profiling, self.eab_handler = config_eab_profile_load(
            self.logger, config_dic
        )

        # load proxies
        self._config_proxy_load(config_dic)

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

    def _config_proxy_load(self, config_dic) -> None:
        """pick the proxy that belongs to the vault_url in use"""
        self.logger.debug("CAhandler._config_proxy_load()")
        self.proxy = config_proxy_load(self.logger, config_dic, self.vault_url)
        self.logger.debug("CAhandler._config_proxy_load() ended")

    def _csr_check(self, csr: str) -> str:
        """check csr"""
        self.logger.debug("CAhandler._csr_check()")

        error = eab_profile_header_info_check(
            self.logger, self, csr, self.profile_mapping_field
        )
        if self.eab_profiling:
            # vault_url may have been replaced by the kid profile
            self._config_proxy_load(load_config(self.logger, "CAhandler"))
        if not error and not self._vault_role_is_safe():
            self.logger.error(
                "Invalid %s: %r", self.profile_mapping_field, self.vault_role
            )
            error = f"Invalid {self.profile_mapping_field}"

        self.logger.debug("CAhandler._csr_check() ended with: %s", error)
        return error

    def _vault_role_is_safe(self) -> bool:
        """True if vault_role is a plain role name, False if it could be a path."""
        return isinstance(self.vault_role, str) and bool(
            VAULT_ROLE_RE.fullmatch(self.vault_role)
        )

    def _enrollment_request_prepare(self, csr: str) -> Tuple[str, str, str]:
        """prepare enrollment request"""
        self.logger.debug("CAhandler._enrollment_request_prepare()")

        csr_cn = csr_cn_lookup(self.logger, csr)
        # reformat csr
        # prepare the CSR to be signed
        csr = build_pem_file(
            self.logger, None, b64_url_recode(self.logger, csr), None, True
        )

        self.logger.debug("CAhandler._enrollment_request_prepare() ended")
        return csr_cn, csr

    def _preconfig_check(self, csr: str) -> str:
        """check if config and csr is valid"""
        self.logger.debug("CAhandler._preconfig_check()")

        error = self._config_check()
        if not error:
            error = self._csr_check(csr)

        self.logger.debug("CAhandler._preconfig_check() ended with %s", error)
        return error

    def enroll(self, csr: str) -> Tuple[str, str, str, str]:
        """enroll certificate"""
        self.logger.debug("CAhandler.enroll()")

        cert_bundle = None
        error = None
        cert_raw = None
        poll_indentifier = None

        # check config and csr
        error = self._preconfig_check(csr)

        if not error:
            csr_cn, csr = self._enrollment_request_prepare(csr)

            data_dic = {
                "csr": csr,
                "common_name": csr_cn,
            }
            if self.cert_validity_days is not None:
                data_dic["ttl"] = f"{self.cert_validity_days * 24}h"
            if self.issuer_ref:
                enroll_url = f"{self.vault_url}/v1/{self.vault_path}/issuer/{self.issuer_ref}/sign/{self.vault_role}"
            else:
                enroll_url = (
                    f"{self.vault_url}/v1/{self.vault_path}/sign/{self.vault_role}"
                )

            if self.enrollment_config_log:
                self.enrollment_config_log_skip_list.extend(
                    ["enrollment_config_log_skip_list", "enrollment_config_log"]
                )
                enrollment_config_log(
                    self.logger, self, self.enrollment_config_log_skip_list
                )

            # enroll certificate
            code, content = self._api_post(enroll_url, data_dic)

            if (
                code in (200, 201)
                and content.get("data").get("certificate")
                and content.get("data").get("ca_chain")
            ):
                cert_bundle = f'{content["data"]["certificate"]}\n' + "\n".join(
                    content["data"]["ca_chain"]
                )
                cert_raw = b64_encode(
                    self.logger, cert_pem2der(content["data"]["certificate"])
                )
            else:
                error = (
                    json.dumps(content["errors"])
                    if "errors" in content
                    else json.dumps(content)
                )
                self.logger.error("Failed to enroll certificate: %s", error)

        self.logger.debug("Certificate.enroll() ended")
        return error, cert_bundle, cert_raw, poll_indentifier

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

    def _held_certificate_get(self, cert_serial: str) -> Optional[str]:
        """Return the certificate Vault stores for this serial, if any."""
        self.logger.debug("CAhandler._held_certificate_get()")

        held = None
        held_code, held_content = self._api_get(
            f"{self.vault_url}/v1/{self.vault_path}/cert/{cert_serial}"
        )
        if held_code in (200, 201) and isinstance(held_content, dict):
            held = (held_content.get("data") or {}).get("certificate")

        self.logger.debug("CAhandler._held_certificate_get() ended")
        return held

    def _revoke_error_detail(self, content: Dict[str, str]) -> str:
        """Extract Vault revoke error detail."""
        if "errors" in content:
            return json.dumps(content["errors"])
        return json.dumps(content)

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

        if not cert_serial:
            self.logger.error("Failed to get certificate serial number")
            code = 500
            detail = "Failed to parse certificate serial"
            self.logger.debug("Certificate.revoke() ended")
            return (code, message, detail)

        self.logger.debug("Certificate serial number found: %s", cert_serial)

        # modify handler configuration in case of eab profiling
        if self.eab_profiling:
            eab_profile_revocation_check(self.logger, self, certificate_raw)
            # vault_url may have been replaced by the kid profile
            self._config_proxy_load(load_config(self.logger, "CAhandler"))

        if self.enrollment_config_log:
            # log enrollment config
            self.enrollment_config_log_skip_list.extend(
                ["enrollment_config_log_skip_list", "enrollment_config_log"]
            )
            enrollment_config_log(
                self.logger, self, self.enrollment_config_log_skip_list
            )

        # reformat serial number
        cert_serial = ":".join(
            cert_serial[i : i + 2] for i in range(0, len(cert_serial), 2)
        ).lower()
        held = self._held_certificate_get(cert_serial)
        if not cert_raw_equal(self.logger, certificate_raw, held):
            self.logger.error("Certificate was not issued by this CA")
            return (
                400,
                "urn:ietf:params:acme:error:serverInternal",
                "Certificate was not issued by this CA",
            )
        data_dic = {"serial_number": f"{cert_serial}"}
        revoke_url = f"{self.vault_url}/v1/{self.vault_path}/revoke"
        code, content = self._api_post(revoke_url, data_dic)
        if code not in (200, 201):
            detail = self._revoke_error_detail(content)
            self.logger.error("Failed to revoke certificate: %s", detail)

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
