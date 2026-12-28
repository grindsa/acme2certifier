# -*- coding: utf-8 -*-
"""handler for an openssl ca"""

from __future__ import print_function
import os
import datetime
import json
import re
import shutil
from contextlib import contextmanager
from typing import Any, Iterator, List, Tuple, Dict, Optional
import base64
import uuid
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.x509 import (
    BasicConstraints,
    ExtendedKeyUsage,
    SubjectKeyIdentifier,
    AuthorityKeyIdentifier,
    KeyUsage,
    SubjectAlternativeName,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

try:
    import fcntl
except ImportError:  # pragma: no cover
    # no fcntl on this platform - crl updates run without a lock
    fcntl = None

# pylint: disable=e0401
from acme2certifier.acme_srv.helper import (
    load_config,
    build_pem_file,
    uts_now,
    uts_to_date_utc,
    b64_url_recode,
    b64_decode,
    b64_encode,
    cert_pem2der,
    cert_der2pem,
    cert_issued_by,
    cert_serial_get,
    convert_string_to_byte,
    convert_byte_to_string,
    csr_cn_get,
    csr_subject_cn_only,
    san_general_names_acme_bound,
    config_enroll_config_log_load,
    config_number_load,
    config_option_load,
    config_shortname_denylist_load,
    enrollment_config_log,
    is_single_label_name,
    is_shortname_denied,
)
from acme2certifier.acme_srv.helpers.domain_utils import (
    _is_covering_fqdn_sibling,
    encode_domain,
)
from acme2certifier.acme_srv.helpers.eab_profile import (
    chk_san_lists_get,
    list_regex_check,
    wllist_check,
)
from acme2certifier.acme_srv.helpers.global_variables import CONFIGURATION_ERROR_DETAIL

BLOCK_ALL_DOMAIN = "block.all"
ACME_ERR_SERVER_INTERNAL = "urn:ietf:params:acme:error:serverInternal"
# days between thisUpdate and nextUpdate of the crl (as stated in docs/openssl.md)
CRL_NEXT_UPDATE_DAYS = 7
_TRIGGER_ENDED_WITH_ERROR = "CAhandler.trigger() ended with error: %s"
_SHORTNAME_ALLOWED_ENDED_FALSE = (
    "CAhandler._shortname_allowed_for_san() ended with False"
)
# blocklist entry written as a hostname: plain labels and dots, anchors optional
_HOSTNAME_ENTRY_REGEX = re.compile(
    r"\^?(?:\.\*)?((?:[a-z0-9_-]|\\?\.|\\[*-])*)\$?", re.IGNORECASE
)


class CAhandler(object):
    """CA  handler"""

    # Opt into the /trigger HTTP callback endpoint (see [Trigger] enabled).
    supports_trigger = True

    def __init__(self, debug: bool = False, logger: object = None):
        self.debug = debug
        self.logger = logger
        self.issuer_dict = {
            "issuing_ca_key": None,
            "issuing_ca_cert": None,
            "issuing_ca_crl": None,
        }
        self.ca_cert_chain_list = []
        self.cert_validity_days = 365
        self.cert_validity_adjust = False
        self.openssl_conf = None
        self.cert_save_path = None
        self.save_cert_as_hex = False
        self.allowed_domainlist = []
        self.blocked_domainlist = []
        self.allow_shortname_from_fqdn = False
        self.shortname_denylist = []
        self.cn_enforce = False
        self.enrollment_config_log = False
        self.enrollment_config_log_skip_list = []

    def __enter__(self):
        """Makes ACMEHandler a Context Manager"""
        if not self.issuer_dict["issuing_ca_key"]:
            self._config_load()
        return self

    def __exit__(self, *args):
        """cose the connection at the end of the context"""

    def _path_resolve(self, path: Optional[str]) -> Optional[str]:
        """Resolve relative paths against ACME2CERTIFIER_BASE_DIR when set.

        Absolute paths are left unchanged. Relative paths without BASE_DIR stay
        relative (process CWD), preserving historical behavior.
        """
        if not path:
            return path
        if os.path.isabs(path):
            return path
        base_dir = os.environ.get("ACME2CERTIFIER_BASE_DIR")
        if not base_dir:
            return path
        return os.path.normpath(os.path.join(base_dir, path))

    def _config_paths_resolve(self) -> None:
        """Apply BASE_DIR resolution to all configured filesystem paths."""
        self.logger.debug("CAhandler._config_paths_resolve()")
        for key in ("issuing_ca_key", "issuing_ca_cert", "issuing_ca_crl"):
            if self.issuer_dict.get(key):
                self.issuer_dict[key] = self._path_resolve(self.issuer_dict[key])
        self.cert_save_path = self._path_resolve(self.cert_save_path)
        self.openssl_conf = self._path_resolve(self.openssl_conf)
        if self.ca_cert_chain_list:
            self.ca_cert_chain_list = [
                self._path_resolve(ele) for ele in self.ca_cert_chain_list
            ]
        self.logger.debug("CAhandler._config_paths_resolve() ended")

    def _ca_load(self) -> Tuple[object, object]:
        """load ca key and cert"""
        self.logger.debug("CAhandler._ca_load()")
        ca_key = None
        ca_cert = None
        # open key and cert
        if "issuing_ca_key" in self.issuer_dict:
            if os.path.exists(self.issuer_dict["issuing_ca_key"]):
                with open(self.issuer_dict["issuing_ca_key"], "rb") as fso:
                    ca_key = serialization.load_pem_private_key(
                        fso.read(),
                        password=self.issuer_dict.get("passphrase", None),
                        backend=default_backend(),
                    )
        if "issuing_ca_cert" in self.issuer_dict:
            if os.path.exists(self.issuer_dict["issuing_ca_cert"]):
                with open(self.issuer_dict["issuing_ca_cert"], "rb") as fso:
                    ca_cert = x509.load_pem_x509_certificate(
                        fso.read(), backend=default_backend()
                    )
        self.logger.debug("CAhandler._ca_load() ended")
        return (ca_key, ca_cert)

    def _cert_extension_ku_parse(self, ext: str) -> Dict[str, str]:
        self.logger.debug("CAhandler._cert_extension_ku_parse()")

        template_dic = {
            "digital_signature": False,
            "content_commitment": False,
            "key_encipherment": False,
            "data_encipherment": False,
            "key_agreement": False,
            "key_cert_sign": False,
            "crl_sign": False,
            "encipher_only": False,
            "decipher_only": False,
        }
        ku_mapping_dic = {
            "digitalsignature": "digital_signature",
            "nonrepudiation": "content_commitment",
            "keyencipherment": "key_encipherment",
            "dataencipherment": "data_encipherment",
            "keyagreement": "key_agreement",
            "keycertsign": "key_cert_sign",
            "crlsign": "crl_sign",
            "encipheronly": "encipher_only",
            "decipheronly": "decipher_only",
        }
        for attribute in ext.split(","):
            if attribute.strip().lower() in ku_mapping_dic:
                self.logger.debug(
                    "CAhandler._cert_extension_ku_parse(): found %s", attribute
                )
                template_dic[ku_mapping_dic[attribute.strip().lower()]] = True

        self.logger.debug("CAhandler._cert_extension_ku_parse() ended")
        return template_dic

    def _cert_extension_eku_parse(self, ext: str) -> List[str]:
        self.logger.debug("CAhandler._cert_extension_eku_parse()")

        # eku included in tempalate
        eku_mapping_dic = {
            "clientauth": ExtendedKeyUsageOID.CLIENT_AUTH,
            "serverauth": ExtendedKeyUsageOID.SERVER_AUTH,
            "codesigning": ExtendedKeyUsageOID.CODE_SIGNING,
            "emailprotection": ExtendedKeyUsageOID.EMAIL_PROTECTION,
            "timestamping": ExtendedKeyUsageOID.TIME_STAMPING,
            "ocspsigning": ExtendedKeyUsageOID.OCSP_SIGNING,
            "ekeyuse": "eKeyUse",  # this is just for testing
        }

        # backwards compatibility with cryptography module coming Ubuntu 22.04
        if hasattr(ExtendedKeyUsageOID, "KERBEROS_PKINIT_KDC"):
            eku_mapping_dic["pkInitKDC"] = ExtendedKeyUsageOID.KERBEROS_PKINIT_KDC

        eku_list = []
        for attribute in ext.split(","):
            if attribute.strip().lower() in eku_mapping_dic:
                self.logger.debug(
                    "CAhandler._cert_extension_eku_parse(): found %s", attribute
                )
                eku_list.append(eku_mapping_dic[attribute.strip().lower()])

        self.logger.debug("CAhandler._cert_extension_eku_parse() ended")
        return eku_list

    def _cert_extension_dic_parse(
        self, cert_extension_dic: Dict[str, str], cert: str, ca_cert: str
    ) -> List[object]:
        """parse certificate exteions loaded from config file"""
        self.logger.debug("CAhandler.cert_extesion_dic_parse()")

        extension_list = []
        for ext_name, ext in cert_extension_dic.items():
            _tmp_dic = {"critical": ext["critical"]}

            if ext_name.lower() == "basicconstraints":
                self.logger.debug(
                    "CAhandler.cert_extesion_dic_parse(): basicConstraints"
                )
                _tmp_dic["name"] = BasicConstraints(ca=False, path_length=None)
            elif ext_name.lower() == "subjectkeyidentifier":
                self.logger.debug(
                    "CAhandler.cert_extesion_dic_parse(): subjectKeyIdentifier"
                )
                _tmp_dic["name"] = SubjectKeyIdentifier.from_public_key(
                    cert.public_key()
                )
                _tmp_dic["critical"] = False
            elif ext_name.lower() == "authoritykeyidentifier":
                self.logger.debug(
                    "CAhandler.cert_extesion_dic_parse(): authorityKeyIdentifier"
                )
                _tmp_dic["name"] = AuthorityKeyIdentifier.from_issuer_public_key(
                    ca_cert.public_key()
                )
            elif ext_name.lower() == "keyusage":
                self.logger.debug("CAhandler.cert_extesion_dic_parse(): keyUsage")
                _tmp_dic["name"] = KeyUsage(
                    **self._cert_extension_ku_parse(ext["value"])
                )
            elif ext_name.lower() == "extendedkeyusage":
                self.logger.debug(
                    "CAhandler.cert_extesion_dic_parse(): extendedKeyUsage"
                )
                _tmp_dic["name"] = ExtendedKeyUsage(
                    self._cert_extension_eku_parse(ext["value"])
                )

            extension_list.append(_tmp_dic)

        self.logger.debug("CAhandler.cert_extesion_dic_parse() ended.")
        return extension_list

    def _certificate_extension_parse(self, raw_value: str) -> Dict[str, Any]:
        """Parse one openssl [extensions] entry into critical/issuer/subject/value."""
        parsed: Dict[str, Any] = {}
        parameters = raw_value.split(",")

        # set crititcal task if applicable
        if parameters[0] == "critical":
            parsed["critical"] = bool(parameters.pop(0))
        else:
            parsed["critical"] = False

        # remove leading blank from first element
        parameters[0] = parameters[0].lstrip()

        # check if we have an issuer option (if so remove it and mark it as to be set)
        if "issuer:" in parameters[-1]:
            parsed["issuer"] = bool(parameters.pop(-1))

        # check if we have an issuer option (if so remove it and mark it as to be set)
        if "subject:" in parameters[-1]:
            parsed["subject"] = bool(parameters.pop(-1))

        # combine the remaining items and put them in as values
        parsed["value"] = ",".join(parameters)
        return parsed

    def _certificate_extensions_load(self) -> Dict[str, str]:
        """verify certificate chain"""
        self.logger.debug("CAhandler._certificate_extensions_load()")

        # openssl ignores blanks around a section name ("[ extensions ]");
        # configparser keeps them
        file_dic = {}
        for section, options in load_config(
            self.logger, cfg_file=self.openssl_conf
        ).items():
            section_name = str(section).strip()
            if section_name == "DEFAULT":
                continue
            file_dic.setdefault(section_name, {}).update(options)

        cert_extention_dic = {}
        if "extensions" in file_dic:
            for extension in file_dic["extensions"]:
                cert_extention_dic[extension] = self._certificate_extension_parse(
                    file_dic["extensions"][extension]
                )
        else:
            # fail closed: an unreadable file or a missing section must not
            # produce a certificate without the extensions of the profile
            raise ValueError(
                f"section [extensions] not found in openssl_conf {self.openssl_conf}"
            )

        self.logger.debug("CAhandler._certificate_extensions_load() ended")
        return cert_extention_dic

    def _certificate_store(self, cert: object):
        """store certificate on disk"""
        self.logger.debug("CAhandler._certificate_store()")
        serial = cert.serial_number

        # save cert if needed
        if self.cert_save_path and self.cert_save_path is not None:
            # create cert-store dir if not existing
            if not os.path.isdir(self.cert_save_path):
                self.logger.debug("create certsavedir %s", self.cert_save_path)
                os.mkdir(self.cert_save_path)

            # determine filename
            if self.save_cert_as_hex:
                self.logger.debug(
                    "Convert serial to hex: %s: %s", serial, f"{serial:X}"
                )
                cert_file = f"{serial:X}"
            else:
                cert_file = str(serial)
            with open(f"{self.cert_save_path}/{cert_file}.pem", "wb") as fso:
                fso.write(cert.public_bytes(serialization.Encoding.PEM))
        else:
            self.logger.error(
                "Certificate storage failed: cert_save_path is missing in the handler configuration."
            )

        self.logger.debug("CAhandler._certificate_store() ended")

    def _config_check_issuer(self) -> str:
        """check issuing CA configuration"""
        self.logger.debug("CAhandler._config_check_issuer()")

        error = None
        if "issuing_ca_key" in self.issuer_dict and self.issuer_dict["issuing_ca_key"]:
            if not os.path.exists(self.issuer_dict["issuing_ca_key"]):
                error = f"issuing_ca_key {self.issuer_dict['issuing_ca_key']} does not exist"
        else:
            error = "issuing_ca_key not specfied in config_file"

        if not error:
            if (
                "issuing_ca_cert" in self.issuer_dict
                and self.issuer_dict["issuing_ca_cert"]
            ):
                if not os.path.exists(self.issuer_dict["issuing_ca_cert"]):
                    error = f"issuing_ca_cert {self.issuer_dict['issuing_ca_cert']} does not exist"
            else:
                error = "issuing_ca_cert must be specified in config file"

        self.logger.debug("CAhandler._config_check_issuer() ended with: %s", error)
        return error

    def _config_check_crl(self, error: str = None) -> str:
        """check crl config"""
        self.logger.debug("CAhandler._config_check_crl()")

        if not error:
            if (
                "issuing_ca_crl" in self.issuer_dict
                and self.issuer_dict["issuing_ca_crl"]
            ):
                if not os.path.exists(self.issuer_dict["issuing_ca_crl"]):
                    self.logger.info(
                        "Issuing_ca_crl %s does not exist.",
                        self.issuer_dict["issuing_ca_crl"],
                    )
            else:
                error = "issuing_ca_crl must be specified in config file"

        self.logger.debug("CAhandler._config_check_crl() ended with: %s", error)
        return error

    def _config_parameters_check(self, error: str = None) -> str:
        """check remaining configuration"""
        self.logger.debug("CAhandler._config_parameters_check()")

        if not error:
            if self.cert_save_path:
                if not os.path.exists(self.cert_save_path):
                    error = f"cert_save_path {self.cert_save_path} does not exist"
            else:
                error = "cert_save_path must be specified in config file"

        if not error and self.openssl_conf and not os.path.exists(self.openssl_conf):
            error = f"openssl_conf {self.openssl_conf} does not exist"

        self.logger.debug("CAhandler._config_parameters_check() ended with: %s", error)
        return error

    def _config_check(self) -> str:
        """check config for consitency"""
        self.logger.debug("CAhandler._config_check()")

        # run checks
        error = self._config_check_issuer()
        error = self._config_check_crl(error)
        error = self._config_parameters_check(error)

        if error:
            self.logger.error("%s: %s", CONFIGURATION_ERROR_DETAIL, error)

        self.logger.debug("CAhandler._config_check() ended")
        return error

    def _config_domainlists_load(self, config_dic: Any):
        """ " load config from file"""
        self.logger.debug("CAhandler._config_domainlists_load()")

        self.openssl_conf = config_dic.get(
            "CAhandler", "openssl_conf", fallback=self.openssl_conf
        )
        if "allowed_domainlist" in config_dic["CAhandler"]:
            try:
                self.allowed_domainlist = json.loads(
                    config_dic.get("CAhandler", "allowed_domainlist")
                )
            except Exception as err:
                self.logger.error(
                    "Unable to load allowed_domainlist parameter. Block all domains: %s",
                    err,
                )
                self.allowed_domainlist = [BLOCK_ALL_DOMAIN]

        if "blocked_domainlist" in config_dic["CAhandler"]:
            try:
                self.blocked_domainlist = json.loads(
                    config_dic.get("CAhandler", "blocked_domainlist")
                )
            except Exception as err:
                self.logger.error(
                    "Unable to load blocked_domainlist parameter. Block all domains: %s",
                    err,
                )
                self.allowed_domainlist = [BLOCK_ALL_DOMAIN]

        if "whitelist" in config_dic["CAhandler"]:
            self.logger.error(
                'Deprecated config: found "whitelist". Please rename to "allowed_domainlist".'
            )
            try:
                self.allowed_domainlist = json.loads(
                    config_dic.get("CAhandler", "whitelist")
                )
            except Exception as err:
                self.logger.error(
                    "Unable to load whitelist parameter. Block all domains: %s", err
                )
                self.allowed_domainlist = [BLOCK_ALL_DOMAIN]

        if "blacklist" in config_dic["CAhandler"]:
            self.logger.error(
                'Deprecated config: found "blacklist". Please rename to "blocked_domainlist".'
            )
            try:
                self.blocked_domainlist = json.loads(
                    config_dic.get("CAhandler", "blacklist")
                )

            except Exception as err:
                self.logger.error(
                    "Unable to load blacklist parameter. Block all domains: %s", err
                )
                self.allowed_domainlist = [BLOCK_ALL_DOMAIN]

        self.shortname_denylist = config_shortname_denylist_load(
            self.logger, config_dic
        )
        if "Order" in config_dic:
            self.allow_shortname_from_fqdn = config_dic.getboolean(
                "Order", "allow_shortname_from_fqdn", fallback=False
            )

        self.logger.debug("CAhandler._config_domainlists_load() ended")

    def _config_credentials_load(self, config_dic: Any):
        """load credential config"""
        self.logger.debug("CAhandler._config_credentials_load()")

        self.issuer_dict["issuing_ca_key"] = config_dic.get(
            "CAhandler", "issuing_ca_key", fallback=None
        )
        self.issuer_dict["issuing_ca_cert"] = config_dic.get(
            "CAhandler", "issuing_ca_cert", fallback=None
        )

        if (
            "issuing_ca_key_passphrase_variable" in config_dic["CAhandler"]
            or "issuing_ca_key_passphrase" in config_dic["CAhandler"]
        ):
            passphrase = config_option_load(
                self.logger,
                config_dic,
                "issuing_ca_key_passphrase",
                current=self.issuer_dict.get("passphrase"),
            )
            if isinstance(passphrase, str):
                self.issuer_dict["passphrase"] = passphrase.encode("ascii")

        self.logger.debug("CAhandler._config_credentials_load() ended")

    def _config_policy_load(self, config_dic: Any):
        """load certificate policy"""
        self.logger.debug("CAhandler._config_policy_load()")

        self.cert_save_path = config_dic.get(
            "CAhandler", "cert_save_path", fallback=self.cert_save_path
        )
        self.issuer_dict["issuing_ca_crl"] = config_dic.get(
            "CAhandler", "issuing_ca_crl", fallback=None
        )

        if "ca_cert_chain_list" in config_dic["CAhandler"]:
            try:
                self.ca_cert_chain_list = json.loads(
                    config_dic["CAhandler"]["ca_cert_chain_list"]
                )
            except Exception as err:
                self.logger.error(
                    "Could not load ca_cert_chain_list parameter from config file: %s",
                    err,
                )
                self.ca_cert_chain = []

        self.cert_validity_days = config_number_load(
            self.logger,
            config_dic,
            "cert_validity_days",
            cast=int,
            current=self.cert_validity_days,
        )
        try:
            self.cn_enforce = config_dic.getboolean(
                "CAhandler", "cn_enforce", fallback=False
            )
        except Exception:
            self.logger.error("Could not parse cn_enforce from config file.")
        try:
            self.cert_validity_adjust = config_dic.getboolean(
                "CAhandler", "cert_validity_adjust", fallback=False
            )
        except Exception:
            self.logger.error("Could not parse cert_validity_adjust from config file.")

        self.logger.debug("CAhandler._config_policy_load() ended")

    def _config_load(self):
        """ " load config from file"""
        self.logger.debug("CAhandler._config_load()")
        config_dic = load_config(self.logger, "CAhandler")

        # load credentials
        self._config_credentials_load(config_dic)

        # load policy options
        self._config_policy_load(config_dic)

        # load allow/block lists
        self._config_domainlists_load(config_dic)

        self.save_cert_as_hex = config_dic.getboolean(
            "CAhandler", "save_cert_as_hex", fallback=False
        )

        (
            self.enrollment_config_log,
            self.enrollment_config_log_skip_list,
        ) = config_enroll_config_log_load(self.logger, config_dic)

        # relative volume/... paths → $ACME2CERTIFIER_BASE_DIR when set
        self._config_paths_resolve()

        self.logger.debug("CAhandler._config_load() ended")

    def _chk_san_lists_get(self, csr: str) -> Tuple[List[str], List[bool]]:
        """check lists"""
        self.logger.debug("CAhandler._chk_san_lists_get()")
        result = chk_san_lists_get(self.logger, csr)
        self.logger.debug("CAhandler._chk_san_lists_get() ended")
        return result

    def _cn_add(self, csr: str, san_list: List[str]) -> Tuple[List[str], str]:
        """add CN if required"""
        self.logger.debug("CAhandler._cn_add()")

        # get common name and attach it to san_list
        cn_ = csr_cn_get(self.logger, csr)

        if not cn_ and san_list:
            enforced_cn = san_list[0]
            self.logger.info("Enforce CN to %s", enforced_cn)
        else:
            enforced_cn = None

        if cn_:
            cn_ = cn_.lower()
            if cn_ not in san_list:
                # append cn to san_list
                self.logger.debug("Ahandler._csr_check(): append cn to san_list")
                san_list.append(cn_)

        self.logger.debug("CAhandler._cn_add() ended with: %s", enforced_cn)
        return (san_list, enforced_cn)

    def _shortname_allowed_for_san(self, san: str, san_list: List[str]) -> bool:
        """Allow single-label SAN when covered by an allowed multi-label sibling SAN."""
        self.logger.debug("CAhandler._shortname_allowed_for_san(%s)", san)
        if not self.allow_shortname_from_fqdn:
            self.logger.debug(_SHORTNAME_ALLOWED_ENDED_FALSE)
            return False
        if not is_single_label_name(self.logger, san):
            self.logger.debug(_SHORTNAME_ALLOWED_ENDED_FALSE)
            return False
        if is_shortname_denied(self.logger, san, self.shortname_denylist):
            self.logger.debug(
                "CAhandler._shortname_allowed_for_san() ended with False (denylist)"
            )
            return False

        short = san.lower().strip()
        # a sibling fqdn never lifts a blocked_domainlist match of the shortname itself
        if self.blocked_domainlist and self._list_check(short, self.blocked_domainlist):
            self.logger.debug(
                "CAhandler._shortname_allowed_for_san() ended with False (blocked_domainlist)"
            )
            return False

        for sibling in san_list:
            if not _is_covering_fqdn_sibling(self.logger, sibling):
                continue
            sibling_norm = sibling.lower().strip()
            if sibling_norm.split(".", 1)[0] != short:
                continue
            if self._string_wlbl_check(
                sibling_norm, self.allowed_domainlist, self.blocked_domainlist
            ):
                self.logger.debug(
                    "CAhandler._shortname_allowed_for_san() ended with True (sibling=%s)",
                    sibling_norm,
                )
                return True

        self.logger.debug(_SHORTNAME_ALLOWED_ENDED_FALSE)
        return False

    def _csr_check(self, csr: str) -> Tuple[bool, str]:
        """check CSR against definied allowed_domainlists"""
        self.logger.debug("CAhandler._csr_check()")

        san_list, check_list = self._chk_san_lists_get(csr)
        san_list, enforced_cn = self._cn_add(csr, san_list)

        if self.allowed_domainlist or self.blocked_domainlist:
            result = False

            # go over the san list and check each entry
            for san in san_list:
                allowed = self._string_wlbl_check(
                    san, self.allowed_domainlist, self.blocked_domainlist
                )
                if not allowed:
                    allowed = self._shortname_allowed_for_san(san, san_list)
                check_list.append(allowed)

            if check_list:
                # cover a cornercase with empty checklist (no san, no cn)
                if False in check_list:
                    self.logger.warning(
                        "CSR check failed: domain not allowed by allowed_domainlist/blocked_domainlist"
                    )
                    result = False
                else:
                    self.logger.debug(
                        "CSR check passed: allowed_domainlist/blocked_domainlist"
                    )
                    result = True
        else:
            result = True

        self.logger.debug(
            "CAhandler._csr_check() ended with: %s enforce_cn: %s", result, enforced_cn
        )
        return (result, enforced_cn)

    def _list_regex_check(self, entry: str, list_: List[str]) -> bool:
        """check entry against regex"""
        self.logger.debug("CAhandler._list_regex_check()")
        check_result = list_regex_check(self.logger, entry, list_)
        self.logger.debug("CAhandler._list_regex_check() ended with: %s", check_result)
        return check_result

    def _list_check(self, entry: str, list_: List[str], toggle: bool = False) -> bool:
        """check string against list"""
        self.logger.debug("CAhandler._list_check(%s:%s)", entry, toggle)
        self.logger.debug("check against list: %s", str(list_))
        check_result = wllist_check(self.logger, entry, list_, toggle)
        self.logger.debug("CAhandler._list_check() ended with: %s", check_result)
        return check_result

    def _wildcard_blocked_check(self, entry: str, list_: List[str]) -> bool:
        """Return True if the wildcard name entry covers a host blocked by list_.

        A certificate issued for ``*.zone`` is accepted for any host one label
        below ``zone``, but :func:`list_regex_check` only searches a regular
        expression in the string ``*.zone`` and so misses a blocked host under
        it. For an entry consisting of literal labels and dots (``^``, a leading
        ``.*`` and ``$`` are optional, a plain ``.`` is read as a dot) it is
        enough to test one host: the entry's own first label placed below the
        zone. Any other regular expression may match hosts which cannot be
        enumerated, so the wildcard is treated as blocked. ``*.`` entries are
        skipped; :func:`list_regex_check` compares them label by label.
        """
        self.logger.debug("CAhandler._wildcard_blocked_check(%s)", entry)
        check_result = False
        if entry:
            # a trailing DNS root dot names the same host: host.foo.bar. equals host.foo.bar
            entry = entry.rstrip(".")
        if entry and entry.startswith("*."):
            zone = entry[2:]
            for pattern in list_:
                if self._wildcard_pattern_blocked(entry, zone, pattern):
                    check_result = True
                    break
        self.logger.debug(
            "CAhandler._wildcard_blocked_check() ended with: %s", check_result
        )
        return check_result

    def _wildcard_pattern_blocked(self, entry: str, zone: str, pattern: str) -> bool:
        """Return True if a blocklist pattern covers ``*.zone`` or cannot be listed."""
        if pattern.startswith("*."):
            return False
        hostname_entry = _HOSTNAME_ENTRY_REGEX.fullmatch(pattern)
        if not hostname_entry:
            self.logger.warning(
                "Wildcard %s refused: blocklist entry %s cannot be checked against wildcards",
                entry,
                pattern,
            )
            return True
        label = hostname_entry.group(1).replace("\\", "").split(".", 1)[0]
        if not label or "*" in label:
            return False
        regex_compiled = re.compile(pattern, re.IGNORECASE)
        return bool(regex_compiled.search(f"{label.lower()}.{zone}"))

    def _pemcertchain_generate(self, ee_cert: str, issuer_cert: str) -> str:
        """build pem chain"""
        self.logger.debug("CAhandler._pemcertchain_generate()")

        if issuer_cert:
            pem_chain = f"{ee_cert}{issuer_cert}"
        else:
            pem_chain = ee_cert

        for cert in self.ca_cert_chain_list:
            if os.path.exists(cert):
                with open(cert, "r", encoding="utf8") as fso:
                    cert_pem = fso.read()
                pem_chain = f"{pem_chain}{cert_pem}"

        self.logger.debug("CAhandler._pemcertchain_generate() ended")
        return pem_chain

    def _blocklist_invalid_check(self, black_list: List[str]) -> bool:
        """check blocked_domainlist for wildcard entries which can never match"""
        self.logger.debug("CAhandler._blocklist_invalid_check()")

        # entries starting with *. are DNS wildcards; what follows has to be a hostname
        invalid_list = [
            pattern
            for pattern in black_list
            if pattern.startswith("*.")
            and not encode_domain(self.logger, pattern.lower().strip())
        ]
        if invalid_list:
            self.logger.error(
                "Invalid wildcard entry in blocked_domainlist. Block all domains: %s",
                invalid_list,
            )

        self.logger.debug(
            "CAhandler._blocklist_invalid_check() ended with: %s", bool(invalid_list)
        )
        return bool(invalid_list)

    def _string_wlbl_check(
        self, entry: str, white_list: List[str], black_list: List[str]
    ) -> bool:
        """check single against allowed_domainlist and blocked_domainlist"""
        self.logger.debug("CAhandler._string_wlbl_check(%s)", entry)

        # default setting
        chk_result = False

        # check if entry is in white_list
        wl_check = self._list_check(entry, white_list)
        if wl_check:
            self.logger.debug("%s in white_list", entry)
            if black_list:
                # we need to check blocked_domainlist if there is a blocked_domainlist and wl check passed
                if self._list_check(entry, black_list):
                    self.logger.debug("%s in black_list", entry)
                elif self._blocklist_invalid_check(black_list):
                    # fail closed if a block entry cannot be evaluated
                    self.logger.debug("%s refused as black_list is invalid", entry)
                elif self._wildcard_blocked_check(entry, black_list):
                    # the wildcard cert would also be valid for a blocked host below it
                    self.logger.debug("%s covers a name in black_list", entry)
                else:
                    self.logger.debug("%s not in black_list", entry)
                    chk_result = True
            else:
                chk_result = wl_check
        else:
            self.logger.debug("%s not in white_list", entry)

        self.logger.debug(
            "CAhandler._string_wlbl_check(%s) ended with: %s", entry, chk_result
        )
        return chk_result

    def _cert_expiry_get(self, cert):
        """get expiry date of certificate"""
        self.logger.debug("CAhandler._cert_expiry_get()")

        expiry_date = cert.not_valid_after

        self.logger.debug("CAhandler._cert_expiry_get() ended")
        return expiry_date

    def _cacert_expiry_get(self):
        """get closesd expiry date of issuing CA"""
        self.logger.debug("CAhandler._cacert_expiry_get()")

        ca_list = list(self.ca_cert_chain_list)
        if (
            self.issuer_dict["issuing_ca_cert"]
            and self.issuer_dict["issuing_ca_cert"] not in ca_list
        ):
            ca_list.append(self.issuer_dict["issuing_ca_cert"])

        expiry_days = 0
        cert = None

        for ca_cert in ca_list:
            if ca_cert:
                if os.path.exists(ca_cert):
                    with open(ca_cert, "rb") as fso:
                        ca_cert = x509.load_pem_x509_certificate(
                            fso.read(), backend=default_backend()
                        )
                        _tmp_expiry_days = (
                            self._cert_expiry_get(ca_cert) - datetime.datetime.now()
                        ).days
                        if not expiry_days or _tmp_expiry_days < expiry_days:
                            self.logger.debug(
                                "CAhandler._cacert_expiry_get(): set expiry_days to %s",
                                _tmp_expiry_days,
                            )
                            expiry_days = _tmp_expiry_days
                            cert = ca_cert
                else:
                    self.logger.error(
                        "CA file %s does not exist",
                        ca_cert,
                    )

        self.logger.debug("CAhandler._cacert_expiry_get() ended")
        return expiry_days, cert

    def _certexpiry_date_default(self) -> datetime.datetime:
        """set certificate validity"""
        self.logger.debug("CAhandler._certexpiry_date_default()")

        # default cert validity is taken from config
        cert_validity = datetime.datetime.now(
            datetime.timezone.utc
        ) + datetime.timedelta(days=self.cert_validity_days)

        self.logger.debug("CAhandler._certexpiry_date_default() ended")
        return cert_validity

    def _certexpiry_date_set(self) -> datetime.datetime:
        """set certificate validity"""
        self.logger.debug("CAhandler._certexpiry_date_set()")

        # default cert validity is taken from config
        cert_validity = self._certexpiry_date_default()

        if self.cert_validity_adjust:
            # adjust validity to match the validity of the issuing CA

            ca_cert_validity, cert = self._cacert_expiry_get()
            if ca_cert_validity < self.cert_validity_days:
                self.logger.info(
                    "Adjust validity to %s days.",
                    ca_cert_validity,
                )
                cert_validity = cert.not_valid_after

        self.logger.debug("CAhandler._certexpiry_date_set() ended")
        return cert_validity

    def _cert_subject_from_request(
        self, req: object, enforce_cn: Optional[str] = None
    ) -> x509.Name:
        """Build issued subject: first CSR CN only, or cn_enforce override."""
        self.logger.debug("CAhandler._cert_subject_from_request()")
        if self.cn_enforce and enforce_cn:
            self.logger.info("Overwrite CN with %s", enforce_cn)
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, enforce_cn)])
        else:
            csr_rdn_count = len(list(req.subject)) if req.subject else 0
            subject = csr_subject_cn_only(req.subject)
            if csr_rdn_count > len(list(subject)):
                self.logger.warning(
                    "Dropped non-CN subject RDNs from CSR for issued certificate"
                )
        self.logger.debug("CAhandler._cert_subject_from_request() ended")
        return subject

    def _cert_signing_prep(self, ca_cert: object, req: object, subject: str) -> object:
        """enroll certificate"""
        # pylint: disable=R0914, R0915
        self.logger.debug("CAhandler._cert_signing_prep()")

        cert_validity = self._certexpiry_date_set()

        # sign csr
        builder = x509.CertificateBuilder()
        builder = builder.not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        builder = builder.not_valid_after(cert_validity)
        builder = builder.issuer_name(ca_cert.subject)
        builder = builder.subject_name(subject)
        builder = builder.serial_number(uuid.uuid4().int)
        builder = builder.public_key(req.public_key())

        self.logger.debug("CAhandler._cert_signing_prep() ended")
        return builder

    def _cert_extension_default(self, ca_cert: object, req: object) -> List[str]:
        """add default extensions"""
        self.logger.debug("CAhandler._cert_extension_default()")

        default_extension_list = [
            {"name": BasicConstraints(ca=False, path_length=None), "critical": True},
            {
                "name": ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
                ),
                "critical": False,
            },
            {
                "name": KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                "critical": True,
            },
        ]
        if req:
            default_extension_list.append(
                {
                    "name": SubjectKeyIdentifier.from_public_key(req.public_key()),
                    "critical": False,
                },
            )
        if ca_cert:
            default_extension_list.append(
                {
                    "name": AuthorityKeyIdentifier.from_issuer_public_key(
                        ca_cert.public_key()
                    ),
                    "critical": False,
                }
            )

        self.logger.debug("CAhandler._cert_extension_default() ended")
        return default_extension_list

    def _cert_extension_apply(
        self, builder: object, ca_cert: object, req: object
    ) -> object:
        """add cert extensions"""
        self.logger.debug("CAhandler._cert_extension_apply()")

        # load certificate_profile (if applicable)
        if self.openssl_conf:
            cert_extension_dic = self._certificate_extensions_load()
            extension_list = self._cert_extension_dic_parse(
                cert_extension_dic, req, ca_cert
            )
        else:
            extension_list = self._cert_extension_default(ca_cert, req)

        # add subject alternative names (DNS/IP/email only; drop URI/otherName/…)
        if req:
            for ext in req.extensions:
                if ext.oid._name == "subjectAltName":  # pylint: disable=W0212
                    bound_sans = san_general_names_acme_bound(ext.value)
                    if bound_sans:
                        extension_list.append(
                            {
                                "name": SubjectAlternativeName(bound_sans),
                                "critical": False,
                            }
                        )
                    elif list(ext.value):
                        self.logger.warning(
                            "Dropped unbound SAN GeneralNames from CSR; none remain"
                        )

        for extension in extension_list:
            # add extensions to csr
            builder = builder.add_extension(
                extension["name"], critical=extension["critical"]
            )

        self.logger.debug("CAhandler._cert_extension_apply() ended")
        return builder

    def enroll(self, csr: str) -> Tuple[str, str, str, str]:
        """enroll certificate"""
        # pylint: disable=R0914, R0915
        self.logger.debug("CAhandler.enroll()")

        cert_bundle = None
        cert_raw = None

        error = self._config_check()

        if not error:
            if self.enrollment_config_log:
                # passphrase lives inside issuer_dict
                skip_list = self.enrollment_config_log_skip_list
                if isinstance(skip_list, list):
                    skip_list = skip_list + ["issuer_dict"]
                enrollment_config_log(self.logger, self, skip_list)
            try:
                # check CN and SAN against black/whitlist
                result, enforce_cn = self._csr_check(csr)

                if result:
                    # prepare the CSR
                    csr = build_pem_file(
                        self.logger, None, b64_url_recode(self.logger, csr), None, True
                    )

                    # load ca cert and key
                    ca_key, ca_cert = self._ca_load()

                    # creating a rest from CSR
                    req = x509.load_pem_x509_csr(
                        convert_string_to_byte(csr), default_backend()
                    )
                    subject = self._cert_subject_from_request(req, enforce_cn)

                    builder = self._cert_signing_prep(ca_cert, req, subject)
                    builder = self._cert_extension_apply(builder, ca_cert, req)

                    # sign certificate
                    cert = builder.sign(
                        private_key=ca_key,
                        algorithm=hashes.SHA256(),
                        backend=default_backend(),
                    )

                    # store certifiate
                    self._certificate_store(cert)
                    # create bundle and raw cert
                    with open(
                        self.issuer_dict["issuing_ca_cert"], "r", encoding="utf8"
                    ) as ca_fso:
                        cert_bundle = self._pemcertchain_generate(
                            convert_byte_to_string(
                                cert.public_bytes(serialization.Encoding.PEM)
                            ),
                            ca_fso.read(),
                        )
                        cert_raw = convert_byte_to_string(
                            base64.b64encode(
                                cert.public_bytes(serialization.Encoding.DER)
                            )
                        )
                else:
                    error = "urn:ietf:params:acme:badCSR"

            except Exception as err:
                self.logger.error(
                    "Certificate enrollment failed due to exception: %s", err
                )
                error = "Unknown exception"

        self.logger.debug("CAhandler.enroll() ended")
        return (error, cert_bundle, cert_raw, None)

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

    def _crlobject_build(
        self, ca_cert: object, serial: int
    ) -> Tuple[x509.CertificateRevocationListBuilder, object]:
        self.logger.debug("CAhandler._crlobject_build()")

        if os.path.exists(self.issuer_dict["issuing_ca_crl"]):
            self.logger.info(
                "Load existing crl %s)",
                self.issuer_dict["issuing_ca_crl"],
            )
            # load  existing CRL
            with open(self.issuer_dict["issuing_ca_crl"], "rb") as fso:
                crl_data = fso.read()
                crl = x509.load_pem_x509_crl(crl_data, default_backend())
            builder = x509.CertificateRevocationListBuilder()
            # issuer of the crl is the ca signing it - not the name stored in the file
            builder = builder.issuer_name(ca_cert.subject)
            # add crl certificates from file to the new crl object
            for revserial in crl:
                builder = builder.add_revoked_certificate(revserial)  # pragma: no cover

            # see if the cert to be revokek already in the list
            ret = crl.get_revoked_certificate_by_serial_number(serial)

        else:
            self.logger.info(
                "Create new crl %s)",
                self.issuer_dict["issuing_ca_crl"],
            )
            builder = x509.CertificateRevocationListBuilder()
            builder = builder.issuer_name(ca_cert.subject)
            ret = None

        self.logger.debug("CAhandler._crlobject_build() ended")
        return (builder, ret)

    @contextmanager
    def _crl_lock(self) -> Iterator[None]:
        """allow one crl update at a time (threads and worker processes)"""
        self.logger.debug("CAhandler._crl_lock()")

        # every update swaps the crl for a new file, so the lock is taken on
        # a companion file that stays in place
        crl_file = os.path.realpath(self.issuer_dict["issuing_ca_crl"])
        with open(f"{crl_file}.lock", "ab") as lockf:
            if fcntl:
                # closing the file gives the lock back
                fcntl.flock(lockf, fcntl.LOCK_EX)
            try:
                yield
            finally:
                self.logger.debug("CAhandler._crl_lock() ended")

    def _crl_save(self, crl: x509.CertificateRevocationList) -> None:
        """write crl to disk"""
        self.logger.debug("CAhandler._crl_save()")

        # follow symlinks - the file they point to is the one to be replaced
        crl_file = os.path.realpath(self.issuer_dict["issuing_ca_crl"])

        # the new crl is written to a file of its own and renamed afterwards.
        # That way the crl on disk is always complete, even if we get interrupted
        tmp_file = f"{crl_file}.{uuid.uuid4().hex}.tmp"
        try:
            with open(tmp_file, "wb") as fso:
                fso.write(crl.public_bytes(serialization.Encoding.PEM))
                fso.flush()
                os.fsync(fso.fileno())
            if os.path.exists(crl_file):
                # the new file takes over the mode of the crl it replaces
                shutil.copymode(crl_file, tmp_file)
            os.replace(tmp_file, crl_file)
        finally:
            if os.path.exists(tmp_file):
                os.unlink(tmp_file)

        self.logger.debug("CAhandler._crl_save() ended")

    def _revoke_return(self, code: int, message: str = None, detail: str = None):
        """Build revoke response tuple."""
        return (code, message, detail)

    def revoke(
        self, cert_pem: str, rev_reason: str = "unspecified", rev_date: str = None
    ) -> Tuple[int, str, str]:
        """revoke certificate"""
        self.logger.debug("CAhandler.revoke(%s: %s)", rev_reason, rev_date)

        rev_date_format = "%y%m%d%H%M%SZ"

        # overwrite revocation date - we ignore what has been submitted
        rev_date = uts_to_date_utc(uts_now(), rev_date_format)

        if not (
            "issuing_ca_crl" in self.issuer_dict and self.issuer_dict["issuing_ca_crl"]
        ):
            self.logger.warning(
                "Certificate revoke failed: Unsupported operation (issuing_ca_crl not configured)"
            )
            return self._revoke_return(
                400,
                ACME_ERR_SERVER_INTERNAL,
                "Unsupported operation",
            )

        # load ca cert and key
        ca_key, ca_cert = self._ca_load()

        # get serial number from certicate to be revoked
        serial = cert_serial_get(self.logger, cert_pem)

        if not serial:
            self.logger.warning(
                "Certificate revoke failed: failed to parse certificate serial"
            )
            return self._revoke_return(
                400,
                ACME_ERR_SERVER_INTERNAL,
                "Failed to parse certificate serial",
            )

        if not ca_key or not ca_cert:
            missing = []
            if not ca_key:
                missing.append("ca_key")
            if not ca_cert:
                missing.append("ca_cert")
            self.logger.warning(
                "Certificate revoke failed: %s missing=%s",
                CONFIGURATION_ERROR_DETAIL,
                ",".join(missing),
            )
            return self._revoke_return(
                400,
                ACME_ERR_SERVER_INTERNAL,
                CONFIGURATION_ERROR_DETAIL,
            )

        # the crl of this ca must only list serial numbers of certificates it issued
        if not cert_issued_by(self.logger, cert_pem, ca_cert):
            self.logger.warning(
                "Certificate revoke failed: certificate was not issued by issuing_ca_cert"
            )
            return self._revoke_return(
                400,
                ACME_ERR_SERVER_INTERNAL,
                "Certificate was not issued by this CA",
            )

        # reading the crl, adding the entry and writing it back is one step.
        # Two revocations overlapping here would lose the entry of the first writer
        with self._crl_lock():
            # build crl object
            builder, ret = self._crlobject_build(ca_cert, serial)

            if isinstance(ret, x509.RevokedCertificate):
                self.logger.warning("Certificate revoke failed: already revoked")
                return self._revoke_return(
                    400,
                    "urn:ietf:params:acme:error:alreadyRevoked",
                    "Certificate has already been revoked",
                )

            # this is the revocation operation
            revoked_dt = datetime.datetime.strptime(rev_date, rev_date_format)
            revoked_entry = (
                x509.RevokedCertificateBuilder()
                .serial_number(serial)
                .revocation_date(revoked_dt)
                .build(default_backend())
            )
            builder = builder.add_revoked_certificate(revoked_entry)

            # Sign the CRL
            crl = (
                builder.last_update(revoked_dt)
                .next_update(revoked_dt + datetime.timedelta(days=CRL_NEXT_UPDATE_DAYS))
                .sign(ca_key, hashes.SHA256())
            )

            # Save CRL
            self._crl_save(crl)

        self.logger.debug("CAhandler.revoke() ended")
        return self._revoke_return(200)

    def _trigger_error_return(
        self, error: str
    ) -> Tuple[str, Optional[str], Optional[str]]:
        """Log a trigger failure and return the standard error triple."""
        self.logger.debug(_TRIGGER_ENDED_WITH_ERROR, error)
        return (error, None, None)

    def _trigger_leaf_from_payload(self, payload: str) -> Tuple[str, str]:
        """Decode trigger payload as PEM or DER; return (leaf_pem, cert_raw_b64)."""
        cert = b64_decode(self.logger, payload)
        try:
            text = cert if isinstance(cert, str) else convert_byte_to_string(cert)
            der = cert_pem2der(text)
            cert_raw = b64_encode(self.logger, der)
            leaf_pem = convert_byte_to_string(cert_der2pem(der))
            return (leaf_pem, cert_raw)
        except Exception:
            der_bytes = convert_string_to_byte(cert) if isinstance(cert, str) else cert
            cert_raw = b64_encode(self.logger, der_bytes)
            leaf_pem = convert_byte_to_string(cert_der2pem(der_bytes))
            return (leaf_pem, cert_raw)

    def _trigger_issuing_ca_path(self) -> Optional[str]:
        """Ensure issuing CA cert is configured and exists on disk."""
        if not self.issuer_dict.get("issuing_ca_cert"):
            self._config_load()
        issuing_ca_cert = self.issuer_dict.get("issuing_ca_cert")
        if issuing_ca_cert and os.path.exists(issuing_ca_cert):
            return issuing_ca_cert
        return None

    def trigger(self, payload: str) -> Tuple[str, str, str]:
        """process trigger message and return certificate"""
        self.logger.debug("CAhandler.trigger()")

        if not payload:
            return self._trigger_error_return("No payload given")

        issuing_ca_cert = self._trigger_issuing_ca_path()
        if not issuing_ca_cert:
            return self._trigger_error_return("issuing_ca_cert missing or unreadable")

        leaf_pem, cert_raw = self._trigger_leaf_from_payload(payload)
        with open(issuing_ca_cert, "r", encoding="utf8") as ca_fso:
            cert_bundle = self._pemcertchain_generate(leaf_pem, ca_fso.read())

        self.logger.debug(_TRIGGER_ENDED_WITH_ERROR, None)
        return (None, cert_bundle, cert_raw)
