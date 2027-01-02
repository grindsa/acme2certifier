# -*- coding: utf-8 -*-
"""ca handler for "NetGuard Certificate Lifecycle Manager" via REST-API class"""

from __future__ import print_function
import time
from typing import Any, List, Optional, Tuple, Dict
from urllib.parse import urlsplit
import requests

# pylint: disable=e0401, r0913
from acme2certifier.acme_srv.helper import (
    b64_encode,
    b64_url_recode,
    build_pem_file,
    cert_raw_equal,
    cert_serial_get,
    config_eab_profile_load,
    config_enroll_config_log_load,
    config_headerinfo_load,
    config_number_load,
    config_option_load,
    config_ca_bundle_load,
    config_profile_load,
    convert_string_to_byte,
    eab_profile_header_info_check,
    eab_profile_revocation_check,
    enrollment_config_log,
    error_dic_get,
    header_info_get,
    load_config,
    config_proxy_load,
    request_operation,
    uts_now,
    uts_to_date_utc,
)

# upper bound for the certificates of a chain (the end-entity certificate counts)
MAX_CHAIN_LENGTH = 10


class CAhandler(object):
    """CA  handler"""

    def __init__(self, _debug=None, logger=None):
        self.logger = logger
        self.api_host = None
        self.nclm_version = None
        self.api_version = "/v2"
        self.ca_bundle = True
        self.credential_dic = {"api_user": None, "api_password": None}
        self.container_info_dic = {"name": None, "id": None}
        self.template_info_dic = {"name": None, "id": None}
        self.headers = None
        self.ca_name = None
        self.error = None
        self.wait_interval = 5
        self.proxy = None
        self.request_timeout = 20
        self.header_info_field = False
        self.eab_handler = None
        self.eab_profiling = False
        self.enrollment_config_log = False
        self.enrollment_config_log_skip_list = []
        self.profiles = {}
        self.profile_mapping_field = "template_name"
        self.request_retries = 3
        self.request_retry_backoff = 2.0

    @property
    def api_user(self) -> Optional[str]:
        """NCLM API user stored in credential_dic."""
        return self.credential_dic.get("api_user")

    @api_user.setter
    def api_user(self, value: Optional[str]) -> None:
        self.credential_dic["api_user"] = value

    @property
    def api_password(self) -> Optional[str]:
        """NCLM API password stored in credential_dic."""
        return self.credential_dic.get("api_password")

    @api_password.setter
    def api_password(self, value: Optional[str]) -> None:
        self.credential_dic["api_password"] = value

    @property
    def container_name(self) -> Optional[str]:
        """NCLM container name stored in container_info_dic."""
        return self.container_info_dic.get("name")

    @container_name.setter
    def container_name(self, value: Optional[str]) -> None:
        self.container_info_dic["name"] = value

    @property
    def tsg_name(self) -> Optional[str]:
        """Deprecated alias for container_name."""
        return self.container_name

    @tsg_name.setter
    def tsg_name(self, value: Optional[str]) -> None:
        self.container_name = value

    @property
    def template_name(self) -> Optional[str]:
        """NCLM template name stored in template_info_dic."""
        return self.template_info_dic.get("name")

    @template_name.setter
    def template_name(self, value: Optional[str]) -> None:
        self.template_info_dic["name"] = value

    def __enter__(self):
        """Makes CAhandler a Context Manager"""
        if not self.api_host:
            self._config_load()
            self._config_check()
        if not self.headers and not self.error:
            self._login()
        if not self.container_info_dic["id"] and not self.error:
            self._container_id_lookup()
        return self

    def __exit__(self, *args):
        """cose the connection at the end of the context"""

    def _api_post(self, url: str, data: Dict[str, str]) -> Dict[str, str]:
        """generic wrapper for an API post call"""
        self.logger.debug("CAhandler._api_post()")
        code, content = request_operation(
            self.logger,
            url=url,
            method="post",
            payload=data,
            headers=self.headers,
            verify=self.ca_bundle,
            proxy=self.proxy,
            timeout=self.request_timeout,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )
        if isinstance(content, dict):
            api_response = content
        elif isinstance(content, str):
            api_response = content
        else:
            api_response = {"status": code}

        self.logger.debug("CAhandler._api_post() ended with: %s", api_response)
        return api_response

    def _ca_id_get(self, ca_list: Dict[str, str]) -> int:
        """get ca_id"""
        self.logger.debug("CAhandler._ca_id_get()")
        ca_id = None
        if "items" in ca_list:
            for ca_ in ca_list["items"]:
                # compare name or description field against config value
                if "name" in ca_ and ca_["name"] == self.ca_name:
                    # pylint: disable=R1723
                    if "id" in ca_:
                        ca_id = ca_["id"]
                        break
                    else:
                        self.logger.error("CA response missing policyLinkId field.")

        self.logger.debug("CAhandler._ca_id_get() with %s", ca_id)
        return ca_id

    def _ca_policylink_id_lookup(self) -> int:
        """lookup CA ID based on CA_name"""
        self.logger.debug("CAhandler._ca_policylink_id_lookup()")

        # query CAs
        _code, ca_list = request_operation(
            self.logger,
            url=f'{self.api_host}{self.api_version}/containers/{self.container_info_dic["id"]}/issuers',
            headers=self.headers,
            verify=self.ca_bundle,
            proxy=self.proxy,
            timeout=self.request_timeout,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )
        if "items" in ca_list:
            ca_id = self._ca_id_get(ca_list)
        else:
            # log error
            ca_id = None
            self.logger.error("No CAs found in issuer response.")

        if not ca_id:
            # log error
            self.logger.error("No policy link ID found for CA name: %s", self.ca_name)
        self.logger.debug("CAhandler._ca_policylink_id_lookup() ended with: %s", ca_id)
        return ca_id

    def _cert_enroll(self, csr: str, policylink_id: int) -> Tuple[str, str, str]:
        """enroll operation"""
        self.logger.debug("CAhandler._cert_enroll()")

        error = None
        cert_bundle = None
        cert_raw = None
        cert_id = None

        # post csr
        job_id = self._csr_post(csr, policylink_id)

        if job_id:
            cert_id = self._cert_id_get(job_id)
            if cert_id:
                error, cert_bundle, cert_raw = self._cert_bundle_build(cert_id)
            else:
                self.logger.error("Certificate ID lookup failed for job: %s", job_id)
                error = "Certifcate_id lookup failed"
        else:
            self.logger.error("Job ID lookup failed during certificate enrollment.")
            error = "job_id lookup failed"

        self.logger.debug("CAhandler._cert_enroll() ended with error: %s", error)
        return (error, cert_bundle, cert_raw, cert_id)

    def _csr_post(self, csr: str, policylink_id: int) -> Dict[str, str]:
        """post csr"""
        self.logger.debug("CAhandler._csr_post()")

        job_id = None
        # build_pem_file
        csr = build_pem_file(self.logger, None, csr, 64, True)
        csr = b64_encode(self.logger, convert_string_to_byte(csr))
        data_dic = {"allowDuplicateCn": True, "request": {"pkcs10": csr}}

        # add template if correctly configured
        if "id" in self.template_info_dic and self.template_info_dic["id"]:
            data_dic["template"] = {"id": self.template_info_dic["id"]}

        response = self._api_post(
            f"{self.api_host}{self.api_version}/containers/{self.container_info_dic['id']}/issuers/{policylink_id}/csr",
            data_dic,
        )

        if "id" in response:
            job_id = response["id"]

        self.logger.debug("CAhandler._csr_post() ended with: %s", job_id)
        return job_id

    def _issuer_url(self, link: object) -> "str | None":
        """Accept only paths so the configured API base owns the authority."""
        if (
            not isinstance(link, str)
            or not self.api_host
            or link.startswith("//")
            or "\\" in link
            or "#" in link
            or not link.isprintable()
            or any(char.isspace() for char in link)
        ):
            return None
        try:
            parts = urlsplit(link)
        except ValueError:
            return None
        if parts.scheme or parts.netloc or not parts.path.strip("/"):
            return None
        return self.api_host.rstrip("/") + "/" + link.lstrip("/")

    def _issuer_certid_get(
        self, cert_dic: "dict[str, Any]"
    ) -> "tuple[str | None, bool]":
        """get cert id of issuer"""
        self.logger.debug("CAhandler._issuer_certid_get()")

        cert_id = None
        issuer_loop = False

        if (
            isinstance(cert_dic, dict)
            and isinstance(cert_dic.get("urls"), dict)
            and "issuer" in cert_dic["urls"]
        ):
            issuer_url = self._issuer_url(cert_dic["urls"]["issuer"])
            if issuer_url is None:
                self.logger.warning("Invalid NCLM issuer link. Stopping chain lookup.")
                return None, False
            self.logger.debug(
                "CAhandler._cert_bundle_build() fetch issuer : %s",
                cert_dic["urls"]["issuer"],
            )
            _code, cert_dic = request_operation(
                self.logger,
                url=issuer_url,
                headers=self.headers,
                verify=self.ca_bundle,
                proxy=self.proxy,
                timeout=self.request_timeout,
                retries=self.request_retries,
                retry_backoff=self.request_retry_backoff,
            )
            if (
                isinstance(cert_dic, dict)
                and "urls" in cert_dic
                and "certificate" in cert_dic["urls"]
            ):
                cert_id = cert_dic["urls"]["certificate"].replace(
                    "/v2/certificates/", ""
                )
                self.logger.debug(
                    "CAhandler._cert_bundle_build() fetch certificate for issuer-certid: %s",
                    cert_id,
                )
                issuer_loop = True

        self.logger.debug("CAhandler._issuer_certid_get() ended with: %s", cert_id)
        return (cert_id, issuer_loop)

    def _cert_bundle_build(self, cert_id: int) -> Tuple[str, str, str]:
        """download cert and create bundle"""
        self.logger.debug("CAhandler._cert_bundle_build(%s)", cert_id)
        cert_bundle = ""
        error = None
        cert_raw = None
        issuer_loop = True
        count = 0
        cert_id_list = []

        while issuer_loop:
            # set issuer loop to False to avoid ending in an endless loop
            issuer_loop = False
            count += 1
            cert_id_list.append(cert_id)
            self.logger.debug(
                "CAhandler._cert_bundle_build() fetch certificate for certid: %s",
                cert_id,
            )

            _code, cert_dic = request_operation(
                self.logger,
                url=f"{self.api_host}{self.api_version}/certificates/{cert_id}",
                headers=self.headers,
                verify=self.ca_bundle,
                proxy=self.proxy,
                timeout=self.request_timeout,
                retries=self.request_retries,
                retry_backoff=self.request_retry_backoff,
            )
            if isinstance(cert_dic, dict) and "der" in cert_dic:
                if count == 1:
                    # get cert_raw
                    cert_raw = cert_dic["der"]

                # build_pem_file
                cert_bundle = build_pem_file(
                    self.logger,
                    existing=cert_bundle,
                    certificate=cert_dic["der"],
                    wrap=True,
                    csr=False,
                )
                cert_id, issuer_loop = self._issuer_certid_get(cert_dic)
                if issuer_loop and cert_id in cert_id_list:
                    # issuer was fetched before - the issuer links are circular
                    self.logger.warning(
                        "Circular issuer reference in CA response. "
                        "Stop building certificate chain."
                    )
                    issuer_loop = False
                elif issuer_loop and count >= MAX_CHAIN_LENGTH:
                    self.logger.error(
                        "Certificate chain exceeds %s certificates. "
                        "Stop building certificate chain.",
                        MAX_CHAIN_LENGTH,
                    )
                    issuer_loop = False
            else:
                self.logger.error(
                    "Certificate download failed for certificate id: %s", cert_id
                )

        # we need this for backwards compability
        if cert_bundle == "":
            cert_bundle = None

        self.logger.debug("CAhandler._cert_bundle_build() ended")
        return (error, cert_bundle, cert_raw)

    def _cert_id_get(self, job_id: int) -> int:
        """lookup get cert_id from enrollment job"""
        self.logger.debug("CAhandler._cert_id_get(%s)", job_id)

        cert_id = None
        # check job status
        cnt = 0
        while cnt < 10:
            _code, response = request_operation(
                self.logger,
                url=f"{self.api_host}{self.api_version}/jobs/{job_id}",
                headers=self.headers,
                verify=self.ca_bundle,
                proxy=self.proxy,
                timeout=self.request_timeout,
                retries=self.request_retries,
                retry_backoff=self.request_retry_backoff,
            )
            if isinstance(response, dict) and response.get("status", None) == "done":
                entities = response.get("entities", [])
                if (
                    isinstance(entities, list)
                    and entities
                    and isinstance(entities[0], dict)
                    and "ref" in entities[0]
                    and entities[0]["ref"].lower() == "certificate"
                    and "url" in entities[0]
                ):
                    cert_id = entities[0]["url"].replace("/v2/certificates/", "")
                    break
                else:
                    self.logger.error(
                        "Job completed but certificate reference is missing or malformed: %s",
                        response,
                    )
                    break

            self.logger.debug(
                "CAhandler._cert_id_get() waiting for job to complete. Attempt: %s status: %s",
                cnt,
                response.get("status", None),
            )
            cnt += 1
            time.sleep(self.wait_interval)

        self.logger.debug("CAhandler._cert_id_get() ended with: %s", cert_id)
        return cert_id

    def _certid_get_from_serial(self, cert_raw: str) -> List[str]:
        """get certificates"""
        self.logger.debug("CAhandler._certid_get_from_serial()")

        cert_serial = cert_serial_get(self.logger, cert_raw, hexformat=True)

        # search for certificate
        _code, cert_list = request_operation(
            self.logger,
            url=f"{self.api_host}{self.api_version}/certificates?freeText=={cert_serial}&containerId={self.container_info_dic['id']}",
            headers=self.headers,
            verify=self.ca_bundle,
            proxy=self.proxy,
            timeout=self.request_timeout,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )
        if not isinstance(cert_list, dict):
            cert_list = {}

        items = cert_list.get("items", [])

        if (
            isinstance(items, list)
            and items
            and isinstance(items[0], dict)
            and "id" in items[0]
        ):
            cert_id = items[0]["id"]
        else:
            cert_id = None
            self.logger.error(
                "Failed to retrieve certificate by serial: %s",
                cert_serial,
            )

        self.logger.debug(
            "CAhandler._certid_get_from_serial() ended with code: %s", cert_id
        )
        return cert_id

    def _cert_id_lookup(self, cert_raw: str) -> int:
        """get tracking id"""
        self.logger.debug("CAhandler._cert_id_lookup()")

        cert_id = None

        # we misuse header_info_get() to get the tracking id from database
        cert_recode = b64_url_recode(self.logger, cert_raw)
        pid_list = header_info_get(
            self.logger,
            csr=cert_recode,
            vlist=["poll_identifier"],
            field_name="cert_raw",
        )

        for ele in pid_list:
            if "poll_identifier" in ele:
                cert_id = ele["poll_identifier"]
                break

        if not cert_id:
            # lookup through NCLM API
            self.logger.info("Cert_id not found in database. Lookup trough NCLM API")
            cert_id = self._certid_get_from_serial(cert_raw)

        self.logger.debug("CAhandler._cert_id_lookup() ended with %s", cert_id)
        return cert_id

    def _config_api_access_check(self):
        """check config for consitency"""
        self.logger.debug("CAhandler._config_api_access_check()")

        if not self.api_host:
            self.logger.error('Missing "api_host" in configuration.')
            self.error = "api_host to be set in config file"

        if not self.error and not self.credential_dic.get("api_user"):
            self.logger.error('Missing "api_user" in configuration.')
            self.error = "api_user to be set in config file"

        if not self.error and not (
            "api_password" in self.credential_dic
            and self.credential_dic["api_password"]
        ):
            self.logger.error('Missing "api_password" in configuration.')
            self.error = "api_password to be set in config file"

        self.logger.debug("CAhandler._config_api_access_check() ended")

    def _config_names_check(self):
        """check config for consitency"""
        self.logger.debug("CAhandler._config_names_check()")

        if not self.error and not self.container_info_dic.get("name"):
            self.logger.error('"tsg_name" to be set in config file')
            self.error = "tsg_name to be set in config file"

        if not self.error and not self.ca_name:
            self.logger.error('"ca_name" to be set in config file')
            self.error = "ca_name to be set in config file"

        if not self.error and self.ca_bundle is False:
            self.logger.warning(
                'CA bundle validation is disabled ("ca_bundle" set to False). Server certificate will not be validated.'
            )

        self.logger.debug("CAhandler._config_names_check() ended")

    def _config_check(self):
        """check config for consitency"""
        self.logger.debug("CAhandler._config_check()")

        self._config_api_access_check()
        self._config_names_check()

        self.logger.debug("CAhandler._config_check() ended")

    def _config_api_user_load(self, config_dic: Any):
        """load user"""
        self.logger.debug("CAhandler._config_api_user_load()")
        self.credential_dic["api_user"] = config_option_load(
            self.logger,
            config_dic,
            "api_user",
            current=self.credential_dic.get("api_user"),
        )
        self.logger.debug("CAhandler._config_api_user_load() ended.")

    def _config_api_password_load(self, config_dic: Any):
        """load password"""
        self.logger.debug("CAhandler._config_api_password_load()")
        self.credential_dic["api_password"] = config_option_load(
            self.logger,
            config_dic,
            "api_password",
            current=self.credential_dic.get("api_password"),
        )
        self.logger.debug("CAhandler._config_api_password_load() ended")

    def _config_names_load(self, config_dic: Any):
        """load names from config"""
        self.logger.debug("CAhandler._config_names_load()")

        self.api_host = config_dic.get("CAhandler", "api_host", fallback=self.api_host)
        self.ca_name = config_dic.get("CAhandler", "ca_name", fallback=self.ca_name)
        self.template_info_dic["name"] = config_dic.get(
            "CAhandler", self.profile_mapping_field, fallback=None
        )
        if "container_name" in config_dic["CAhandler"]:
            self.container_info_dic["name"] = config_dic.get(
                "CAhandler", "container_name", fallback=None
            )
        elif "tsg_name" in config_dic["CAhandler"]:
            # for backwards compatibility
            self.logger.warning(
                "Configuration uses deprecated 'tsg_name'. Use 'container_name' instead."
            )
            self.container_info_dic["name"] = config_dic.get(
                "CAhandler", "tsg_name", fallback=None
            )

        self.logger.debug("CAhandler._config_names_load() ended")

    def _config_proxy_load(self, config_dic: Any):
        """load proxy configuration"""
        self.logger.debug("CAhandler._config_proxy_load()")
        self.proxy = config_proxy_load(self.logger, config_dic, self.api_host)
        self.logger.debug("CAhandler._config_proxy_load() ended")

    def _config_timer_load(self, config_dic: Any):
        """load timer"""
        self.logger.debug("CAhandler._config_proxy_load()")

        self.ca_bundle = config_ca_bundle_load(
            self.logger, config_dic, current=self.ca_bundle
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

        self.logger.debug("CAhandler._config_proxy_load() ended")

    def _config_load(self):
        """ " load config from file"""
        # pylint: disable=r0912
        self.logger.debug("CAhandler._config_load()")
        config_dic = load_config(self.logger, "CAhandler")
        if "CAhandler" in config_dic:

            self._config_names_load(config_dic)
            self._config_api_user_load(config_dic)
            self._config_api_password_load(config_dic)
            self._config_timer_load(config_dic)

        self._config_proxy_load(config_dic)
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

    def _container_id_lookup(self):
        """get target system id based on name"""
        self.logger.debug(
            "CAhandler._container_id_lookup() for tsg: %s",
            self.container_info_dic["name"],
        )
        _code, tsg_list = request_operation(
            self.logger,
            url=self.api_host
            + "/containers?freeText="
            + str(self.container_info_dic["name"])
            + "&offset=0&limit=50&fetchPath=true",
            headers=self.headers,
            verify=self.ca_bundle,
            proxy=self.proxy,
            timeout=self.request_timeout,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )
        if not isinstance(tsg_list, dict):
            tsg_list = {}

        if "items" in tsg_list:
            for tsg in tsg_list["items"]:
                if "name" in tsg and "id" in tsg:
                    if self.container_info_dic["name"] == tsg["name"]:
                        self.container_info_dic["id"] = tsg["id"]
                        break
                else:
                    self.logger.error("Incomplete container response: %s", tsg)
        else:
            self.logger.error(
                "No target system groups found for filter: %s.",
                self.container_info_dic["name"],
            )
        self.logger.debug(
            "CAhandler._container_id_lookup() ended with: %s",
            str(self.container_info_dic["id"]),
        )

    def _profile_identity(self) -> Tuple[Any, Any, Any, Any, Any, Any]:
        """Return the NCLM identity fields that a profile may replace."""
        return (
            self.api_host,
            self.api_user,
            self.api_password,
            self.container_name,
            self.template_name,
            self.ca_name,
        )

    def _profile_relogin(
        self, before: Tuple[Any, Any, Any, Any, Any, Any]
    ) -> Optional[str]:
        """Re-login and refresh ids when the eab profile changed NCLM identity."""
        self.logger.debug("CAhandler._profile_relogin()")
        error = None
        after = self._profile_identity()
        if before == after:
            self.logger.debug("CAhandler._profile_relogin() ended with: %s", error)
            return error

        login_changed = before[:4] != after[:4]
        self.template_info_dic["id"] = None
        if login_changed:
            self.headers = None
            self.container_info_dic["id"] = None
            self.error = None
            self._login()
            if not self.headers:
                error = "Login to NCLM failed"
            else:
                self._container_id_lookup()
                if not self.container_info_dic.get("id"):
                    error = f'ID lookup for container"{self.container_name}" failed.'
        self.logger.debug("CAhandler._profile_relogin() ended with: %s", error)
        return error

    def _csr_check(self, csr: str) -> str:
        """check csr"""
        self.logger.debug("CAhandler._csr_check()")

        before = self._profile_identity()
        # check for eab profiling and header_info
        error = eab_profile_header_info_check(
            self.logger, self, csr, self.profile_mapping_field
        )
        if self.eab_profiling:
            # api_host may have been replaced by the kid profile
            self._config_proxy_load(load_config(self.logger, "CAhandler"))
        if not error:
            error = self._profile_relogin(before)

        self.logger.debug("CAhandler._csr_check() ended with: %s", error)
        return error

    def _enroll(self, csr: str, ca_id: int) -> Tuple[str, str, str, str]:
        """enroll certificate from NCLM"""
        self.logger.debug("CAhandler._enroll()")

        error = None
        cert_bundle = None
        cert_raw = None
        cert_id = None

        if self.enrollment_config_log:
            enrollment_config_log(
                self.logger, self, self.enrollment_config_log_skip_list
            )

        if ca_id and self.container_info_dic["id"]:
            # enroll operation
            error, cert_bundle, cert_raw, cert_id = self._cert_enroll(csr, ca_id)
        else:
            error = f'Enrollment aborted. ca: {ca_id}, tsg_id: {self.container_info_dic["id"]}'
            self.logger.info(
                "CAhandler.eroll(): Enrollment aborted. ca_id: %s, container: %s",
                ca_id,
                self.container_info_dic["id"],
            )

        self.logger.debug("CAhandler._enroll() ended with: %s", error)
        return (error, cert_bundle, cert_raw, cert_id)

    def _login_preflight(self) -> Tuple[int, Dict[str, str]]:
        """Check if NCLM API endpoint is reachable and return response payload."""
        api_code, api_content = request_operation(
            self.logger,
            url=self.api_host + "/v1",
            proxy=self.proxy,
            timeout=self.request_timeout,
            verify=self.ca_bundle,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )
        self.logger.debug("api response code:%s", api_code)
        return api_code, api_content

    def _login_store_version(self, api_content: Dict[str, str]) -> None:
        """Store NCLM version from API preflight response when available."""
        if isinstance(api_content, dict) and "versionNumber" in api_content:
            self.nclm_version = api_content["versionNumber"]
            self.logger.debug("NCLM version: %s", self.nclm_version)

    def _login_request(self) -> Tuple[int, Dict[str, str]]:
        """Authenticate against NCLM and return login response tuple."""
        self.logger.debug(
            'log in to %s as user "%s"',
            self.api_host,
            self.credential_dic["api_user"],
        )
        data = {
            "username": self.credential_dic["api_user"],
            "password": self.credential_dic["api_password"],
        }
        return request_operation(
            self.logger,
            url=self.api_host
            + self.api_version
            + "/token?grant_type=client_credentials",
            method="post",
            payload=data,
            proxy=self.proxy,
            timeout=self.request_timeout,
            verify=self.ca_bundle,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )

    def _login_handle_success(self, login_content: Dict[str, str]) -> None:
        """Process successful login response and set authorization headers."""
        json_dic = login_content if isinstance(login_content, dict) else {}
        if "access_token" in json_dic:
            self.headers = {"Authorization": f"Bearer {json_dic['access_token']}"}
            _username = json_dic.get("username", None)
            _realms = json_dic.get("realms", None)
            self.logger.debug(
                "login response:\n user: %s\n token: <redacted>\n realms: %s\n",
                _username,
                _realms,
            )
            return

        self.logger.error("No token returned after logging in. Aborting.")

    @staticmethod
    def _response_ok(code: int) -> bool:
        """Return True when an HTTP status code indicates success."""
        return bool(code and code < 400)

    def _login(self):
        """_login into NCLM API"""
        self.logger.debug("CAhandler._login()")
        api_code, api_content = self._login_preflight()
        if not self._response_ok(api_code):
            self.logger.error("Login failed. Error: %s", api_code)
            return

        self._login_store_version(api_content)
        login_code, login_content = self._login_request()

        if self._response_ok(login_code):
            self._login_handle_success(login_content)
        else:
            self.logger.error("Login Error: %s", login_code)

    def _revocation_status_poll(
        self, job_id: int, err_dic: Dict[str, str]
    ) -> Tuple[int, str, str]:
        """poll status of revocation job"""
        self.logger.debug("CAhandler._revocation_status_poll()")

        cnt = 0
        while cnt < 10:
            _code, response = request_operation(
                self.logger,
                url=f"{self.api_host}{self.api_version}/jobs/{job_id}",
                headers=self.headers,
                verify=self.ca_bundle,
                proxy=self.proxy,
                timeout=self.request_timeout,
                retries=self.request_retries,
                retry_backoff=self.request_retry_backoff,
            )
            if (
                isinstance(response, dict)
                and "status" in response
                and response["status"] in ["done", "failed"]
            ):
                if response["status"] == "done":
                    code = 200
                    message = None
                    detail = None
                elif response["status"] == "failed":
                    code = 500
                    message = err_dic["serverinternal"]
                    detail = "Revocation operation failed: error from API"
                break
            time.sleep(self.wait_interval)
            cnt += 1

        if cnt == 10:
            code = 500
            message = err_dic["serverinternal"]
            detail = "Revocation operation failed: Timeout"

        self.logger.debug("CAhandler._revocation_status_poll() ended with: %s", code)
        return (code, message, detail)

    def _template_list_get(self, ca_id: int) -> Dict[str, str]:
        """get list of templates"""
        self.logger.debug("CAhandler._template_list_get(%s)", ca_id)
        _code, template_list = request_operation(
            self.logger,
            url=f"{self.api_host}{self.api_version}/containers/{self.container_info_dic['id']}/issuers/{ca_id}/templates",
            headers=self.headers,
            verify=self.ca_bundle,
            proxy=self.proxy,
            timeout=self.request_timeout,
            retries=self.request_retries,
            retry_backoff=self.request_retry_backoff,
        )
        if not isinstance(template_list, dict):
            template_list = {}

        items = template_list.get("items", [])
        if not isinstance(items, list):
            items = []

        tmpl_cnt = len(items)

        self.logger.debug(
            "CAhandler._template_list_get() ended with: %s templates", tmpl_cnt
        )
        return template_list

    def _templates_enumerate(self, template_list: Dict[str, str]):
        """get template id based on name"""
        self.logger.debug(
            "CAhandler._templates_enumerate() for template: %s",
            self.template_info_dic["name"],
        )

        items = (
            template_list.get("items", []) if isinstance(template_list, dict) else []
        )
        if not isinstance(items, list):
            return

        for template in items:
            if (
                isinstance(template, dict)
                and "name" in template
                and template["name"] == self.template_info_dic["name"]
                and "id" in template
            ):
                self.template_info_dic["id"] = template["id"]
                break

    def _template_id_lookup(self, ca_id: int):
        """get template id based on name"""
        self.logger.debug(
            "CAhandler._template_id_lookup() for template: %s",
            self.template_info_dic["name"],
        )

        # get list of templates
        template_list = self._template_list_get(ca_id)
        items = (
            template_list.get("items", []) if isinstance(template_list, dict) else []
        )

        # enumerate templates to get template-id
        if isinstance(items, list) and items:
            self._templates_enumerate(template_list)
        else:
            self.logger.error(
                "No templates found for filter: %s.",
                self.template_info_dic["name"],
            )

        self.logger.debug(
            "CAhandler._template_id_lookup() ended with: %s",
            str(self.template_info_dic["id"]),
        )

    def enroll(self, csr: str) -> Tuple[str, str, str, str]:
        """enroll certificate from NCLM"""
        self.logger.debug("CAhandler.enroll()")

        cert_bundle = None
        error = None
        cert_raw = None
        cert_id = None

        # recode csr
        csr = b64_url_recode(self.logger, csr)

        if not self.error:
            if self.container_info_dic["id"]:
                error = self._csr_check(csr)
                if error:
                    self.logger.error(
                        "EAB profile lookup failed with error: %s",
                        error,
                    )
                elif self.container_info_dic["id"]:
                    # templating after the profile so ca_name/template_name apply
                    ca_id = self._ca_policylink_id_lookup()

                    if (
                        ca_id
                        and self.template_info_dic["name"]
                        and not self.template_info_dic["id"]
                    ):
                        self._template_id_lookup(ca_id)
                        if not self.template_info_dic["id"]:
                            self.logger.error(
                                "Enrollment aborted: could not resolve NCLM template %s",
                                self.template_name,
                            )
                            return "Template ID lookup failed", None, None, None

                    error, cert_bundle, cert_raw, cert_id = self._enroll(csr, ca_id)
                else:
                    error = (
                        f'ID lookup for container"{self.container_info_dic["name"]}" failed.'
                    )
            else:
                error = f'ID lookup for container"{self.container_info_dic["name"]}" failed.'
        else:
            error = self.error
            self.logger.error(self.error)

        self.logger.debug("CAhandler.enroll() ended")
        return (error, cert_bundle, cert_raw, cert_id)

    def handler_check(self):
        """check if handler is ready"""
        self.logger.debug("CAhandler.check()")
        self._config_check()

        self.logger.debug("CAhandler.check() ended with %s", self.error)
        return self.error

    def poll(
        self, _cert_name: str, poll_identifier: str, csr: str
    ) -> Tuple[str, str, str, str, bool]:
        """poll status of pending CSR and download certificates"""
        self.logger.debug("CAhandler.poll()")

        error = None
        cert_bundle = None
        cert_raw = None
        rejected = False

        if not self.error:
            # same csr recoding and profile check as in enroll()
            error = self._csr_check(b64_url_recode(self.logger, csr))

            if not error:
                # enroll() handed out the nclm certificate id as poll_identifier
                # when the certificate was issued but its download failed
                error, cert_bundle, cert_raw = self._cert_bundle_build(poll_identifier)
                if not cert_bundle and not error:
                    error = "Certificate download failed"
            else:
                self.logger.error(
                    "EAB profile lookup failed with error: %s",
                    error,
                )
        else:
            error = self.error
            self.logger.error(self.error)

        self.logger.debug("CAhandler.poll() ended with error: %s", error)
        return (error, cert_bundle, cert_raw, poll_identifier, rejected)

    def revoke(
        self,
        cert: str,
        rev_reason: str = "unspecified",
        rev_date: str = uts_to_date_utc(uts_now()),
    ) -> Tuple[int, str, str]:
        """revoke certificate"""
        self.logger.debug("CAhandler.revoke()")

        err_dic = error_dic_get(self.logger)

        code = 500
        message = err_dic["serverinternal"]
        detail = "Revocation operation failed"

        # modify handler configuration in case of eab profiling
        if self.eab_profiling:
            before = self._profile_identity()
            eab_profile_revocation_check(self.logger, self, cert)
            # api_host may have been replaced by the kid profile
            self._config_proxy_load(load_config(self.logger, "CAhandler"))
            relogin_error = self._profile_relogin(before)
            if relogin_error:
                self.logger.debug("CAhandler.revoke() ended with: %s", 500)
                return (500, message, relogin_error)

        # get tracking id as input for revocation call
        cert_id = self._cert_id_lookup(cert)

        if cert_id:
            _code, held_dic = request_operation(
                self.logger,
                url=f"{self.api_host}{self.api_version}/certificates/{cert_id}",
                headers=self.headers,
                verify=self.ca_bundle,
                proxy=self.proxy,
                timeout=self.request_timeout,
                retries=self.request_retries,
                retry_backoff=self.request_retry_backoff,
            )
            held = held_dic.get("der") if isinstance(held_dic, dict) else None
            if not cert_raw_equal(self.logger, cert, held):
                self.logger.error("Certificate was not issued by this CA")
                return (
                    400,
                    err_dic["serverinternal"],
                    "Certificate was not issued by this CA",
                )
            data_dic = {"reason": rev_reason, "time": rev_date}
            response = self._api_post(
                f"{self.api_host}{self.api_version}/certificates/{cert_id}/revoke",
                data_dic,
            )
            if "urls" in response and "job" in response["urls"]:
                job_id = response["urls"]["job"].replace("/v2/jobs/", "")
            else:
                job_id = None
                self.logger.error(
                    "Job ID lookup failed for certificate: %s",
                    cert_id,
                )

        if job_id:
            code, message, detail = self._revocation_status_poll(job_id, err_dic)

        self.logger.debug("CAhandler.revoke() ended with: %s", code)
        return (code, message, detail)

    def trigger(self, _payload: str) -> Tuple[str, str, str]:
        """process trigger message and return certificate"""
        self.logger.debug("CAhandler.trigger()")

        error = "Method not implemented."
        cert_bundle = None
        cert_raw = None

        self.logger.debug("CAhandler.trigger() ended with error: %s", error)
        return (error, cert_bundle, cert_raw)
