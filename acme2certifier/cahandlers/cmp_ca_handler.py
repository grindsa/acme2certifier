# -*- coding: utf-8 -*-
"""ca handler for generic cmpv2 ca handler"""

from __future__ import print_function
import os
import shutil
import subprocess
import tempfile
from typing import Any, List, Tuple, Dict

# pylint: disable=e0401
from acme2certifier.acme_srv.helper import (
    load_config,
    build_pem_file,
    b64_url_recode,
    config_profile_load,
    config_option_load,
)
from acme2certifier.acme_srv.helpers.global_variables import CONFIGURATION_ERROR_DETAIL


class CAhandler(object):
    """EST CA  handler"""

    # openssl cmp options whose argument is a password source (pass:, env:, file:, ...)
    PASSPHRASE_OPTIONS = ("secret", "keypass", "newkeypass", "otherpass", "tls_keypass")

    def __init__(self, _debug: bool = False, logger: object = None):
        self.logger = logger
        self.config_dic = {}
        self.openssl_bin = None
        self.tmp_dir = None
        self.recipient = None
        self.ref = None
        self.secret = None
        self.ca_pubs_file = None
        self.cert_file = None
        self.openssl_env = {}
        self.profiles = {}

    def __enter__(self):
        """Makes CAhandler a Context Manager"""
        if not self.openssl_bin:
            self._config_load()
        return self

    def __exit__(self, *args):
        """cose the connection at the end of the context"""

    def _certs_bundle(self) -> Tuple[str, str]:
        """create needed cert(bundle)"""
        self.logger.debug("CAhandler._certs_bundle()")

        cert_raw = None
        cert_bundle = None
        ca_pem = None

        if os.path.isfile(self.ca_pubs_file):
            with open(self.ca_pubs_file, "r", encoding="utf-8") as fso:
                ca_pem = fso.read()

        # open certificate
        if os.path.isfile(self.cert_file):
            with open(self.cert_file, "r", encoding="utf-8") as fso:
                cert_raw = fso.read()

            # create bundle and raw cert
            if cert_raw and ca_pem:
                cert_bundle = cert_raw + ca_pem
            elif cert_raw:
                cert_bundle = cert_raw
            if cert_raw:
                cert_raw = cert_raw.replace("-----BEGIN CERTIFICATE-----\n", "")
                cert_raw = cert_raw.replace("-----END CERTIFICATE-----\n", "")
                cert_raw = cert_raw.replace("\n", "")
        self.logger.debug(
            "CAhandler._certs_bundle() ended with %s/%s",
            bool(cert_bundle),
            bool(cert_raw),
        )
        return (cert_bundle, cert_raw)

    def _config_refsecret_load(self, config_dic: Any):
        """ " load ref secrets from file"""
        self.logger.debug("CAhandler._config_refsecret_load()")
        self.ref = config_option_load(
            self.logger, config_dic, "cmp_ref", current=self.ref
        )
        self.secret = config_option_load(
            self.logger, config_dic, "cmp_secret", current=self.secret
        )
        self.logger.debug("CAhandler._config_refsecret_load() ended")

    def _config_paramters_load(self):
        """ " load refsecrets from file"""
        self.logger.debug("CAhandler._config_paramters_load()")

        if "cmd" not in self.config_dic:
            self.config_dic["cmd"] = "ir"
        if "popo" not in self.config_dic:
            self.config_dic["popo"] = 0

        # defaulting openssl_bin
        if not self.openssl_bin:
            self.logger.warning(
                "cmp_openssl_bin parameter missing in configuration. Using default: /usr/bin/openssl"
            )
            self.openssl_bin = "/usr/bin/openssl"

        if not self.recipient:
            self.logger.error("cmp_recipient parameter missing in configuration.")

        self.logger.debug("CAhandler._config_paramters_load() ended")

    def _config_cmprecipient_load(self, config_dic: Any):
        """load and format recipient"""
        self.logger.debug("CAhandler._config_cmprecipient_load()")

        if config_dic["CAhandler"]["cmp_recipient"].startswith("/"):
            value = config_dic["CAhandler"]["cmp_recipient"]
        else:
            value = "/" + config_dic["CAhandler"]["cmp_recipient"]
        value = value.replace(", ", "/")
        value = value.replace(",", "/")
        self.config_dic["recipient"] = value

        self.logger.debug("CAhandler._config_cmprecipient_load() ended")

    def _config_cmpparameter_load(self, ele: str, config_dic: Any):
        """load cmp parameters"""
        self.logger.debug("CAhandler._config_cmpparameter_load()")

        if ele == "cmp_openssl_bin":
            self.openssl_bin = config_dic["CAhandler"]["cmp_openssl_bin"]
        elif ele == "cmp_recipient":
            self._config_cmprecipient_load(config_dic)
        elif ele in (
            "cmp_secret",
            "cmp_ref",
            "cmp_ref_variable",
            "cmp_secret_variable",
        ):
            self.logger.debug("CAhandler._config_cmpparameter_load() ignore %s", ele)
        else:
            if (
                config_dic["CAhandler"][ele] == "True"
                or config_dic["CAhandler"][ele] == "False"
            ):
                self.config_dic[ele[4:]] = config_dic.getboolean(
                    "CAhandler", ele, fallback=False
                )
            else:
                self.config_dic[ele[4:]] = config_dic["CAhandler"][ele]

        self.logger.debug("CAhandler._config_cmpparameter_load() ended")

    def _config_load(self):
        """ " load config from file"""
        # pylint: disable=R0912, R0915
        self.logger.debug("CAhandler._config_load()")
        config_dic = load_config(self.logger, "CAhandler")

        if "CAhandler" in config_dic:
            for ele in config_dic["CAhandler"]:
                if ele.startswith("cmp_"):
                    self._config_cmpparameter_load(ele, config_dic)

        # load ref/psk information
        self._config_refsecret_load(config_dic)
        # load file and directory names
        self._config_paramters_load()

        # load profiles
        self.profiles = config_profile_load(self.logger, config_dic)
        self.logger.debug("CAhandler._config_load() ended")

    @staticmethod
    def _opensslcmd_log_repr(cmd_list: List[str]) -> str:
        """Return cmd_list as a log-safe string (redact values after -secret/-ref)."""
        parts: List[str] = []
        redact_next = False
        for arg in cmd_list:
            if redact_next:
                parts.append("***")
                redact_next = False
            elif arg in ("-secret", "-ref"):
                parts.append(arg)
                redact_next = True
            else:
                parts.append(arg)
        return " ".join(parts)

    def _passphrase_hide(self, option: str, value: str) -> str:
        """move a plain passphrase off the command line into the child environment"""
        if (
            not value
            or value == "stdin"
            or value.startswith(("env:", "file:", "fd:"))
        ):
            # already a reference to a source openssl reads itself - nothing to hide
            return value

        variable = f"A2C_CMP_{option.upper()}"
        # everything else is a literal passphrase for openssl ("pass:" is optional)
        self.openssl_env[variable] = value[5:] if value.startswith("pass:") else value
        return f"env:{variable}"

    def _opensslcmd_build(self) -> List[str]:
        """build openssl command"""
        self.logger.debug("CAhandler._opensslcmd_build()")

        # start with an empty set of passphrase variables for this command
        self.openssl_env = {}
        cmd_list = [self.openssl_bin, "cmp"]
        for ele, value in self.config_dic.items():
            cmd_list.append(f"-{str(ele)}")
            if value is not True:
                if ele in self.PASSPHRASE_OPTIONS:
                    value = self._passphrase_hide(ele, str(value))
                cmd_list.append(str(value))

        cmd_list.extend(
            [
                "-csr",
                f"{self.tmp_dir}/csr.pem",
                "-extracertsout",
                self.ca_pubs_file,
                "-certout",
                self.cert_file,
            ]
        )

        # requested names are those of the csr; openssl otherwise copies
        # subjectAltName from the reference certificate (cmp_cert/cmp_oldcert)
        if "-san_nodefault" not in cmd_list:
            cmd_list.append("-san_nodefault")

        # set timeouts if not configured
        if "-msg_timeout" not in cmd_list:
            cmd_list.extend(["-msg_timeout", "5"])
        if "-total_timeout" not in cmd_list:
            cmd_list.extend(["-total_timeout", "10"])

        log_cmd = self._opensslcmd_log_repr(cmd_list)
        if self.secret and self.ref:
            cmd_list.extend(
                [
                    "-ref",
                    self.ref,
                    "-secret",
                    self._passphrase_hide("secret", self.secret),
                ]
            )
            log_cmd = f"{log_cmd} -ref *** -secret ***"

        self.logger.debug(
            "CAhandler._opensslcmd_build() ended with: %s",
            log_cmd,
        )
        return cmd_list

    def _file_save(self, filename: str, content: str):
        """save content to file"""
        self.logger.debug("CAhandler._file_save(%s)", filename)
        with open(filename, "w", encoding="utf-8") as fso:
            fso.write(content)
        self.logger.debug("CAhandler._file_save() ended")

    def _tmp_dir_create(self) -> None:
        """create temp directory and set file names"""
        self.logger.debug("CAhandler._tmp_dir_create()")

        self.tmp_dir = tempfile.mkdtemp()
        self.ca_pubs_file = f"{self.tmp_dir}/capubs.pem"
        self.cert_file = f"{self.tmp_dir}/cert.pem"

        self.logger.debug("CAhandler._tmp_dir_create() ended with %s", self.tmp_dir)

    def _tmp_dir_delete(self) -> None:
        """delete temp files"""
        self.logger.debug("CAhandler._tmp_dir_delete(%s)", self.tmp_dir)

        if not self.tmp_dir:
            return
        if os.path.exists(self.tmp_dir):
            shutil.rmtree(self.tmp_dir)
        else:
            self.logger.error("Could not delate tmp_dir: %s", self.tmp_dir)

    def enroll(self, csr: str) -> Tuple[str, str, str, bool]:
        """enroll certificate from via MS certsrv"""
        self.logger.debug("CAhandler.enroll()")
        cert_bundle = None
        error = None
        cert_raw = None

        if self.openssl_bin:

            # temporary directory lives only as long as this enrollment
            self._tmp_dir_create()
            try:
                # prepare the CSR to be signed
                csr = build_pem_file(
                    self.logger, None, b64_url_recode(self.logger, csr), None, True
                )
                # dump csr key
                self._file_save(f"{self.tmp_dir}/csr.pem", csr)

                # build openssl command and run it
                openssl_cmd = self._opensslcmd_build()
                # unlike the argument list, the environment is visible to its owner only
                rcode = subprocess.call(
                    openssl_cmd, env={**os.environ, **self.openssl_env}
                )
                if rcode:
                    self.logger.error(f"Enrollment failed with rcode: {rcode}")
                    error = "rc from enrollment not 0"

                # generate certificates we need to return
                if os.path.isfile(f"{self.tmp_dir}/cert.pem"):
                    cert_bundle, cert_raw = self._certs_bundle()
                else:
                    error = "Enrollment failed"
            finally:
                # delete temporary files
                self._tmp_dir_delete()

        else:
            error = CONFIGURATION_ERROR_DETAIL

        self.logger.debug("Certificate.enroll() ended with error: %s", error)
        return (error, cert_bundle, cert_raw, None)

    def poll(
        self, _cert_name: str, poll_identifier: str, _csr: str
    ) -> Tuple[str, str, str, str, str, bool]:
        """poll status of pending CSR and download certificates"""
        self.logger.debug("CAhandler.poll()")

        error = "Method not implemented."
        cert_bundle = None
        cert_raw = None
        rejected = False

        self.logger.debug("CAhandler.poll() ended")
        return (error, cert_bundle, cert_raw, poll_identifier, rejected)

    def revoke(
        self, _cert: str, _rev_reason: str, _rev_date: str
    ) -> Tuple[int, str, str]:
        """revoke certificate"""
        self.logger.debug("CAhandler.tsg_id_lookup()")

        # get serial from pem file and convert to formated hex

        code = 500
        message = "urn:ietf:params:acme:error:serverInternal"
        detail = "Revocation is not supported."

        return (code, message, detail)

    def trigger(self, _payload: str) -> Tuple[int, str, str]:
        """process trigger message and return certificate"""
        self.logger.debug("CAhandler.trigger()")

        error = "Method not implemented."
        cert_bundle = None
        cert_raw = None

        self.logger.debug("CAhandler.trigger() ended with error: %s", error)
        return (error, cert_bundle, cert_raw)
