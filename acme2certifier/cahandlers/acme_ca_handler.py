# -*- coding: utf-8 -*-
"""generic ca handler for CAs supporting acme protocol"""

from __future__ import print_function

# pylint: disable= e0401, w0105, w0212
import inspect
import json
import os
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse
import requests
from requests.adapters import HTTPAdapter
import josepy
import subprocess
import tempfile
import time
import shlex
from threading import Lock, Thread
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from OpenSSL import crypto
from acme import client, messages, errors
from acme2certifier.acme_srv.db_handler import DBstore
from acme2certifier.acme_srv.helper import (
    allowed_domainlist_check,
    b64_encode,
    b64_url_encode,
    b64_url_recode,
    b64_url_decode,
    b64_wrap,
    cert_pem2der,
    client_parameter_validate,
    config_eab_profile_load,
    config_headerinfo_load,
    config_enroll_config_log_load,
    config_number_load,
    config_profile_load,
    config_shortname_denylist_load,
    eab_profile_as_bool,
    eab_profile_attr_cast,
    eab_profile_header_info_check,
    eab_profile_revocation_check,
    enrollment_config_log,
    load_config,
    parse_url,
    sha256_hash,
    txt_get,
    uts_now,
    uts_to_date_utc,
    handler_config_check,
)
from acme2certifier.acme_srv.helpers.eab import eab_profile_value_for_log
from acme2certifier.acme_srv.helpers.security_gate import (
    eab_profile_path_resolve,
    eab_profile_path_under_base,
    eab_profile_warn_if_denied,
)
from acme2certifier.acme_srv.helpers.global_variables import (
    CONFIGURATION_ERROR_DETAIL,
    USER_AGENT,
)

_ZEROSSL_EAB_URL = "https://api.zerossl.com/acme/eab-credentials-email"
_ACME_ERR_SERVER_INTERNAL = "urn:ietf:params:acme:error:serverInternal"
# a profile synchronization lasts as long as the CA takes to reply, while the
# request stops waiting after 2s: never run more than one of them per process
_PROFILES_SYNC_LOCK = Lock()


class AcmeServerAdapter(HTTPAdapter):
    """Pin a session to the scheme, host, and port of acme_url.

    Directory entries, authorizations, challenges, finalize, certificate, and
    redirects are chosen by the ACME server. Every request of a bound session,
    including redirect hops, is refused when it leaves that origin.
    """

    def __init__(self, acme_url: Optional[str], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        try:
            acme_url = requests.Request("GET", acme_url).prepare().url
        except Exception:
            acme_url = None
        self.acme_server = self._server(acme_url)

    @staticmethod
    def _server(url: Optional[str]) -> Optional[Tuple[str, str, int]]:
        """Return scheme, host, and port a request to url connects to."""
        try:
            url_obj = urlparse(url)
            scheme = url_obj.scheme.lower()
            port = url_obj.port or {"http": 80, "https": 443}.get(scheme)
        except (AttributeError, TypeError, ValueError):
            return None
        if not url_obj.hostname or port is None:
            return None
        return (scheme, url_obj.hostname, port)

    def send(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        """Send the request only when it is addressed to the configured ACME server."""
        server = self._server(request.url)
        if not server or server != self.acme_server:
            raise requests.exceptions.RequestException(
                "Refusing request to "
                f"{request.url}: not on the ACME server configured in acme_url",
                request=request,
            )
        return super().send(request, *args, **kwargs)


def _new_order_supports_profile(new_order: Any) -> bool:
    """Return True if new_order accepts a profile keyword argument."""
    try:
        parameters = inspect.signature(new_order).parameters
    except (TypeError, ValueError):
        return False
    profile_param = parameters.get("profile")
    if profile_param is not None and profile_param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    ):
        return True
    return any(
        parameter.kind == inspect.Parameter.VAR_KEYWORD
        for parameter in parameters.values()
    )


class CAhandler(object):
    """EST CA  handler"""

    def __init__(self, _debug: bool = False, logger: object = None):
        self.logger = logger
        self.account = None
        self.acme_keypath = None
        self.acme_keyfile = None
        self.acme_sh_script = None
        self.acme_sh_shell = None
        self.acme_url = None
        self.acme_url_dic = {}
        self.dbstore = DBstore(None, self.logger)
        self.dns_update_script = None
        self.dns_update_script_variables = None
        self.dns_validation_timeout = 20
        self.dns_record_dic = {}
        self.ca_error_details_forward = False
        self.eab_handler = None
        self.eab_kid = None
        self.eab_hmac_key = None
        self.eab_profiling = False
        self.email = None
        self.enrollment_config_log = False
        self.enrollment_config_log_skip_list = []
        self.header_info_field = False
        self.key_size = 2048
        self.path_dic = {"directory_path": "/directory", "acct_path": "/acme/acct/"}
        self.profile = None
        self.profile_ignore_unsupported = False
        self.profiles = {}
        self.ssl_verify = True
        self.profile_mapping_field = "profile"
        self.allow_shortname_from_fqdn = False
        self.shortname_denylist = []

    def __enter__(self):
        """Makes CAhandler a Context Manager"""
        if not self.acme_url:
            self._config_load()
        return self

    def __exit__(self, *args):
        """close the connection at the end of the context"""

    def _config_account_load(self, config_dic: Any):
        self.logger.debug("CAhandler._config_account_load()")

        self.acme_keyfile = config_dic.get("CAhandler", "acme_keyfile", fallback=None)
        self.acme_url = config_dic.get("CAhandler", "acme_url", fallback=None)
        self.acme_url_dic = parse_url(self.logger, self.acme_url)

        for ele in ("acme_keyfile", "acme_url"):
            if not getattr(self, ele):
                self.logger.error(
                    '%s: acme_ca_handler "%s" parameter is missing in config file',
                    CONFIGURATION_ERROR_DETAIL,
                    ele,
                )

        self.path_dic["acct_path"] = config_dic["CAhandler"].get(
            "account_path", "/acme/acct/"
        )
        self.key_size = config_dic.get(
            "CAhandler", "acme_account_keysize", fallback=2048
        )
        self.account = config_dic.get("CAhandler", "acme_account", fallback=None)
        self.email = config_dic.get("CAhandler", "acme_account_email", fallback=None)

        if "ssl_verify" in config_dic["CAhandler"]:
            try:
                self.ssl_verify = config_dic.getboolean(
                    "CAhandler", "ssl_verify", fallback=False
                )
            except Exception as err:
                self.logger.warning("Failed to parse ssl_verify parameter: %s", err)
        self.logger.debug("CAhandler._config_account_load() ended")

    def _config_parameters_load(self, config_dic: Any):
        """ " load eab config"""
        self.logger.debug("CAhandler._config_eab_load()")

        self.path_dic["directory_path"] = config_dic.get(
            "CAhandler", "directory_path", fallback=self.path_dic["directory_path"]
        )
        self.eab_kid = config_dic.get("CAhandler", "eab_kid", fallback=None)
        self.eab_hmac_key = config_dic.get("CAhandler", "eab_hmac_key", fallback=None)
        self.acme_keypath = config_dic.get("CAhandler", "acme_keypath", fallback=None)
        # load profile from config file if set
        self.profile = config_dic.get(
            "CAhandler", self.profile_mapping_field, fallback=None
        )
        try:
            self.profile_ignore_unsupported = config_dic.getboolean(
                "CAhandler", "profile_ignore_unsupported", fallback=False
            )
        except Exception as err:
            self.logger.warning(
                "Failed to parse profile_ignore_unsupported parameter: %s", err
            )
            self.profile_ignore_unsupported = False

        self.logger.debug("CAhandler._config_eab_load() ended")

    def _config_dns_update_script_load(self, config_dic: Any):
        """ " load dns update script"""
        self.logger.debug("CAhandler._config_dns_update_script_load()")

        self.dns_update_script = config_dic.get(
            "CAhandler", "dns_update_script", fallback=None
        )
        if self.dns_update_script and not os.path.exists(self.dns_update_script):
            self.logger.error(
                'CAhandler._config_dns_update_script_load(): dns update script "%s" does not exist',
                self.dns_update_script,
            )
            self.dns_update_script = None

        if self.dns_update_script:
            self.logger.debug(
                "CAhandler._config_dns_update_script_load(): dns update script: %s",
                self.dns_update_script,
            )

            self.acme_sh_script = config_dic.get(
                "CAhandler", "acme_sh_script", fallback=None
            )
            if self.acme_sh_script and not os.path.exists(self.acme_sh_script):
                self.logger.error(
                    'CAhandler._config_dns_update_script_load(): acme.sh script "%s" does not exist',
                    self.acme_sh_script,
                )
                self.acme_sh_script = None

            self.acme_sh_shell = config_dic.get(
                "CAhandler", "acme_sh_shell", fallback=self.acme_sh_shell
            )

            self.dns_validation_timeout = config_number_load(
                self.logger,
                config_dic,
                "dns_validation_timeout",
                cast=int,
                current=self.dns_validation_timeout,
                log_level="warning",
            )

            try:
                self.dns_update_script_variables = json.loads(
                    config_dic.get(
                        "CAhandler", "dns_update_script_variables", fallback=None
                    )
                )
            except Exception as err:
                self.logger.warning(
                    "CAhandler._config_dns_update_script_load(): Failed to parse dns_update_script_variables parameter: %s",
                    err,
                )

        self.logger.debug("CAhandler._config_dns_update_script_load() ended")

    def _config_profiles_load(self, config_dic: Any) -> Dict[str, str]:
        """ " load profiles from config file"""
        self.logger.debug("CAhandler._config_profiles_load()")
        # load profiles from config file
        profiles = config_profile_load(self.logger, config_dic)
        if (
            not profiles
            and "CAhandler" in config_dic
            and "profiles_sync" in config_dic["CAhandler"]
        ):
            # load profiles from db if profiles_sync is set. A list configured in
            # acme_srv.cfg switches the sync off and is used instead of the db one
            try:
                profiles_string = self.dbstore.hkparameter_get("profiles")
                profile_dic = json.loads(profiles_string)
                profiles = profile_dic.get("profiles", {})
            except Exception as err:
                self.logger.critical(
                    "Database error: failed to get profile list: %s", err
                )
                profiles = {}

        self.logger.debug("CAhandler._config_profiles_load() ended")
        return profiles

    def _config_load(self):
        """ " load config from file"""
        self.logger.debug("CAhandler._config_load()")
        config_dic = load_config()
        if "CAhandler" in config_dic:

            # load account configuration and paramters
            self._config_account_load(config_dic)
            self._config_parameters_load(config_dic)
            self.ca_error_details_forward = config_dic.getboolean(
                "CAhandler", "ca_error_details_forward", fallback=False
            )

            self.logger.debug("CAhandler._config_load() ended")
        else:
            self.logger.error(
                '%s: "CAhandler" section is missing in config file',
                CONFIGURATION_ERROR_DETAIL,
            )

        # load profiling
        self.eab_profiling, self.eab_handler = config_eab_profile_load(
            self.logger, config_dic
        )
        # load profiles
        # self.profiles = config_profile_load(self.logger, config_dic)
        self.profiles = self._config_profiles_load(config_dic)
        self.shortname_denylist = config_shortname_denylist_load(
            self.logger, config_dic
        )
        if "Order" in config_dic:
            self.allow_shortname_from_fqdn = config_dic.getboolean(
                "Order", "allow_shortname_from_fqdn", fallback=False
            )

        # load header info
        self.header_info_field = config_headerinfo_load(self.logger, config_dic)
        # load enrollment config log
        (
            self.enrollment_config_log,
            self.enrollment_config_log_skip_list,
        ) = config_enroll_config_log_load(self.logger, config_dic)

        self._config_dns_update_script_load(config_dic)

    def _acme_server_bind(
        self, session: requests.Session, acme_url: Optional[str]
    ) -> requests.Session:
        """Limit session to scheme, host, and port of acme_url."""
        self.logger.debug("CAhandler._acme_server_bind()")
        adapter = AcmeServerAdapter(acme_url)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        return session

    def _client_network(
        self, user_key: josepy.jwk.JWKRSA, **kwargs: Any
    ) -> client.ClientNetwork:
        """ClientNetwork which stays on the ACME server for links and redirects."""
        self.logger.debug("CAhandler._client_network()")
        net = client.ClientNetwork(user_key, **kwargs)
        self._acme_server_bind(net.session, self.acme_url)
        return net

    def _acme_server_get(
        self, acme_url: str, url: str, timeout: int = 10
    ) -> Tuple[Optional[str], int, Optional[str]]:
        """HTTP GET which stays on the ACME server when redirected."""
        self.logger.debug("CAhandler._acme_server_get(%s)", url)
        try:
            with self._acme_server_bind(requests.Session(), acme_url) as session:
                req = session.get(
                    url,
                    timeout=timeout,
                    headers={
                        "Connection": "close",
                        "Accept-Encoding": "gzip",
                        "User-Agent": USER_AGENT,
                    },
                )
            result = req.text
            status_code = req.status_code
            error_msg = None if status_code == 200 else f"{url} {req.reason}"
        except Exception as err:
            self.logger.error("Could not fetch URL: %s", err)
            result = None
            status_code = 500
            error_msg = f"Could not fetch URL: {url}"

        self.logger.debug(
            "CAhandler._acme_server_get() ended with status: %s, error: %s",
            status_code,
            error_msg,
        )
        return result, status_code, error_msg

    def _challenge_filter(
        self, authzr: messages.AuthorizationResource, chall_type: str = "http-01"
    ) -> messages.ChallengeBody:
        """filter authorization for challenge"""
        self.logger.debug("CAhandler._challenge_filter(%s)", chall_type)
        result = None
        for challenge in authzr.body.challenges:
            if challenge.chall.to_partial_json()["type"] == chall_type:
                result = challenge
                break
        if not result:
            self.logger.error(
                "Could not find challenge of type %s",
                chall_type,
            )

        return result

    def _challenge_info(
        self, authzr: messages.AuthorizationResource, user_key: josepy.jwk.JWKRSA
    ):
        """filter challenges and get challenge details"""
        self.logger.debug("CAhandler._challenge_info()")

        chall_name = None
        chall_content = None
        challenge = None

        if not authzr or not user_key:
            if authzr:
                self.logger.error("acme user is missing")
            else:
                self.logger.error("acme authorization is missing")
            self.logger.debug("CAhandler._challenge_info() ended with %s", chall_name)
            return (chall_name, chall_content, challenge)

        if self.dns_update_script:
            chall_name, chall_content, challenge = self._get_dns_challenge(
                authzr, user_key
            )
        else:
            chall_name, chall_content, challenge = self._get_http_or_email_challenge(
                authzr, user_key
            )

        self.logger.debug("CAhandler._challenge_info() ended with %s", chall_name)
        return (chall_name, chall_content, challenge)

    def _shell_exec(self, cmd: str, env: Optional[Dict[str, str]] = None) -> int:
        """Execute a shell command string.

        shell=True is required because the commands use 'source' (a shell builtin)
        to load acme.sh and DNS update scripts. All interpolated values are sanitized
        with shlex.quote() before reaching this method.
        """
        call_kwargs: Dict[str, Any] = {"shell": True}
        if env is not None:
            call_kwargs["env"] = env
        if self.acme_sh_shell:
            self.logger.debug(
                "CAhandler._shell_exec(): using shell: %s", self.acme_sh_shell
            )
            call_kwargs["executable"] = self.acme_sh_shell
        return subprocess.call(cmd, **call_kwargs)  # nosec B602

    def _dns_challenge_deprovision(self):
        """delete dns challenge"""
        self.logger.debug("CAhandler._dns_challenge_deprovision()")
        if self.dns_update_script and self.acme_sh_script and self.dns_record_dic:

            # get scriptname
            basename_w_ext = os.path.splitext(os.path.basename(self.dns_update_script))[
                0
            ]

            script_env = self._dns_script_env()

            for fqdn, txt_record_value_list in self.dns_record_dic.items():
                for txt_record_value in txt_record_value_list:
                    # remove txt record from dns server - to be moved to a later place in the code
                    cmd_list = (
                        f"source {shlex.quote(self.acme_sh_script)} &>/dev/null; "
                        f"source {shlex.quote(self.dns_update_script)}; "
                        f"{shlex.quote(basename_w_ext)}_rm "
                        f"{shlex.quote(fqdn)} "
                        f"{shlex.quote(txt_record_value.decode('utf-8') if isinstance(txt_record_value, bytes) else str(txt_record_value))}"
                    )
                    rcode = self._shell_exec(cmd_list, env=script_env)

                    self.logger.debug(
                        "_dns_challenge_deprovision(): %s rcode: %s", fqdn, rcode
                    )

    def _dns_challenge_provision(
        self, fqdn: str, key_authorization: str, _user_key: josepy.jwk.JWKRSA
    ) -> bool:
        self.logger.debug("CAhandler._dns_challenge_provision(%s)", fqdn)

        # create txt record value
        txt_record_value = b64_url_encode(
            self.logger, sha256_hash(self.logger, key_authorization)
        )

        fqdn = f"_acme-challenge.{fqdn}"
        self.logger.debug("fqdn: %s, txt_record_value: <redacted>", fqdn)

        basename_w_ext = os.path.splitext(os.path.basename(self.dns_update_script))[0]

        script_env = self._dns_script_env()

        # add txt record to dns server
        fqdn_escaped = shlex.quote(fqdn)
        txt_record_value_str = (
            txt_record_value.decode("utf-8")
            if isinstance(txt_record_value, bytes)
            else str(txt_record_value)
        )
        txt_record_value_escaped = shlex.quote(txt_record_value_str)
        acme_sh_script_escaped = shlex.quote(self.acme_sh_script)
        dns_update_script_escaped = shlex.quote(self.dns_update_script)
        basename_w_ext_escaped = shlex.quote(basename_w_ext)
        cmd_list = f"source {acme_sh_script_escaped} &>/dev/null; source {dns_update_script_escaped};  {basename_w_ext_escaped}_add {fqdn_escaped} {txt_record_value_escaped}"  # noqa

        rcode = self._shell_exec(cmd_list, env=script_env)

        self.logger.debug("_dns_challenge_provision(): %s rcode: %s", fqdn, rcode)

        # store dns record in dictionary - one record name can carry several values
        # (example.com and *.example.com both use _acme-challenge.example.com)
        # if rcode == 0:
        self.dns_record_dic.setdefault(fqdn, []).append(txt_record_value)

        cnt = 0
        query_record_value = None

        # wait for dns update to be propagated
        self.logger.debug(
            "CAhandler._dns_challenge_provision(): waiting 20s for dns update to be propagated"
        )
        time.sleep(20)

        if self.dns_validation_timeout - 20 > 0:
            sleep_interval = (self.dns_validation_timeout - 20) / 10
        else:
            sleep_interval = 1
        self.logger.debug(
            "CAhandler._dns_challenge_provision(): sleep_interval: %s",
            sleep_interval,
        )
        if self.dns_validation_timeout > 0:
            while cnt <= 10:
                # wait for dns update
                time.sleep(sleep_interval)
                query_record_value = txt_get(self.logger, fqdn)
                self.logger.debug(
                    "%s txt_record_lookup: found=%s",
                    cnt,
                    bool(query_record_value),
                )
                cnt += 1
                if query_record_value and txt_record_value in query_record_value:
                    # stop waiting if we found the record in DNS
                    self.logger.debug(
                        "_dns_challenge_provision(): found txt record in DNS"
                    )
                    break

    def _dns_script_env(self) -> Dict[str, str]:
        """Build a subprocess env for the DNS update script (never mutates os.environ)."""
        self.logger.debug("CAhandler._dns_script_env()")

        forbidden_variables_list = [
            "SHELL",
            "LANG",
            "PATH",
            "PWD",
            "HOME",
            "TZ",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "LD_AUDIT",
            "LD_DEBUG",
            "LD_DYNAMIC_WEAK",
            "LD_BIND_NOW",
            "LD_ORIGIN_PATH",
            "LD_RUN_PATH",
            "LD_ASSUME_KERNEL",
            "LD_TRACE_LOADED_OBJECTS",
            "LD_TRACE_PRELINKING",
            "LD_USE_LOAD_BIAS",
            "PYTHONPATH",
            "PYTHONHOME",
            "PYTHONUSERBASE",
        ]
        env = dict(os.environ)
        for key, value in (self.dns_update_script_variables or {}).items():
            if key in forbidden_variables_list:
                self.logger.warning(
                    'CAhandler._dns_script_env(): environment variable "%s" is forbidden and will not be changed',
                    key,
                )
                continue
            self.logger.debug(
                "CAhandler._dns_script_env(): applying environment variable: %s",
                key,
            )
            env[key] = value
        return env

    def _get_dns_challenge(self, authzr, user_key):
        self.logger.debug("_get_dns_challenge()")
        challenge = self._challenge_filter(authzr, chall_type="dns-01")
        chall_name = None
        chall_content = None
        if challenge:
            (
                chall_content_obj,
                _validation,
            ) = challenge.chall.response_and_validation(user_key)
            chall_content = chall_content_obj.key_authorization
            chall_name = "dns-challenge"
        return chall_name, chall_content, challenge

    def _get_http_or_email_challenge(self, authzr, user_key):
        self.logger.debug("CAhandler._get_http_or_email_challenge()")
        challenge = self._challenge_filter(authzr)
        chall_name = None
        chall_content = None
        if challenge:
            chall_content = challenge.chall.validation(user_key)
            try:
                chall_name, _token = chall_content.split(".", 2)
            except Exception:
                self.logger.error(
                    "Challenge split failed: %s",
                    chall_content,
                )
        else:
            challenge = self._challenge_filter(authzr, chall_type="sectigo-email-01")
            if challenge:
                chall_content = challenge.to_partial_json()
        self.logger.debug("CAhandler._get_http_or_email_challenge() ended")
        return chall_name, chall_content, challenge

    def _http_challenge_store(self, challenge_name: str, challenge_content: str):
        """store challenge into database"""
        self.logger.debug("CAhandler._http_challenge_store(%s)", challenge_name)

        if challenge_name and challenge_content:
            data_dic = {"name": challenge_name, "value1": challenge_content}
            # store challenge into db
            self.dbstore.cahandler_add(data_dic)
        self.logger.debug("CAhandler._http_challenge_store() ended.")

    def _key_generate(self) -> josepy.jwk.JWKRSA:
        """generate key"""
        self.logger.debug("CAhandler._key_generate(%s)", self.key_size)
        user_key = josepy.JWKRSA(
            key=rsa.generate_private_key(
                public_exponent=65537, key_size=self.key_size, backend=default_backend()
            )
        )
        self.logger.debug("CAhandler._key_generate() ended.")
        return user_key

    def _eab_kid_text(self, value: Any) -> str:
        """Normalize an eab_kid for keyfile comparison."""
        if value is None:
            return ""
        return str(value)

    def _keyfile_jwk_dic(self, user_key_dic: Dict[str, Any]) -> Dict[str, Any]:
        """Return the JWK fields of a keyfile, without account metadata."""
        jwk_dic = dict(user_key_dic)
        jwk_dic.pop("account", None)
        jwk_dic.pop("eab_kid", None)
        return jwk_dic

    def _keyfile_eab_kid_bind(self, user_key_dic: Dict[str, Any]) -> None:
        """Refuse a keyfile bound to another eab_kid; adopt a legacy unbound file."""
        self.logger.debug("CAhandler._keyfile_eab_kid_bind()")
        stored = self._eab_kid_text(user_key_dic.get("eab_kid"))
        current = self._eab_kid_text(self.eab_kid)
        if stored:
            if stored != current:
                self.logger.error(
                    "acme_keyfile '%s' is bound to eab_kid %s; this enrollment uses eab_kid %s",
                    self.acme_keyfile,
                    stored,
                    current or "(none)",
                )
                raise ValueError(
                    "acme_keyfile is bound to a different eab_kid; "
                    "give this profile its own acme_keyfile under acme_keypath"
                )
            return
        if not current:
            return
        self.logger.warning(
            "acme_keyfile '%s' has no stored eab_kid; adopting it for eab_kid %s",
            self.acme_keyfile,
            current,
        )
        stamped = dict(user_key_dic)
        stamped["eab_kid"] = current
        try:
            self._keyfile_write(self.acme_keyfile, json.dumps(stamped))
        except Exception as err:
            self.logger.error("Could not store eab_kid in keyfile: %s", err)
            raise

    def _keyfile_eab_kid_warn_mismatch(self, user_key_dic: Dict[str, Any]) -> None:
        """Log a stored eab_kid that differs from the current profile."""
        stored = self._eab_kid_text(user_key_dic.get("eab_kid"))
        current = self._eab_kid_text(self.eab_kid)
        if stored and stored != current:
            self.logger.warning(
                "Revoking with acme_keyfile '%s' bound to eab_kid %s; profile eab_kid is %s",
                self.acme_keyfile,
                stored,
                current or "(none)",
            )

    def _user_key_load(self, bind_eab_kid: bool = True) -> josepy.jwk.JWKRSA:
        """Load or create the upstream account key."""
        self.logger.debug("CAhandler._user_key_load(%s)", self.acme_keyfile)

        if os.path.exists(self.acme_keyfile):
            self.logger.debug("CAhandler._user_key_load() opening user_key")
            # a key file written by a release before 0.46 may be group/world accessible
            self._keyfile_mode_check(self.acme_keyfile)
            with open(self.acme_keyfile, "r", encoding="utf8") as keyf:

                user_key_dic = json.loads(keyf.read())
                # check if account_name is stored in keyfile
                if "account" in user_key_dic:
                    self.account = user_key_dic["account"]
                    self.logger.info("Account %s found in keyfile", self.account)
                if bind_eab_kid:
                    self._keyfile_eab_kid_bind(user_key_dic)
                else:
                    self._keyfile_eab_kid_warn_mismatch(user_key_dic)
                user_key = josepy.JWKRSA.fields_from_json(
                    self._keyfile_jwk_dic(user_key_dic)
                )
        else:
            self.logger.debug("CAhandler._user_key_load() generate and register key")
            user_key = self._key_generate()
            # dump keyfile to file
            created = True
            try:
                key_dic = dict(user_key.to_json())
                if self.eab_kid:
                    key_dic["eab_kid"] = self.eab_kid
                created = self._keyfile_write(
                    self.acme_keyfile, json.dumps(key_dic), overwrite=False
                )
            except Exception as err:
                self.logger.error("Error during key dumping: %s", err)
            if not created:
                # another enrollment running in parallel was faster. The account
                # key must stay unique: discard ours and load the stored one
                self.logger.info(
                    "Keyfile %s has been created in the meantime", self.acme_keyfile
                )
                return self._user_key_load(bind_eab_kid=bind_eab_kid)

        self.logger.debug("CAhandler._user_key_load() ended with: %s", bool(user_key))
        return user_key

    def _keyfile_mode_check(self, path: str) -> None:
        """Tighten the mode of the existing key file at *path* to 0600 if needed."""
        self.logger.debug("CAhandler._keyfile_mode_check(%s)", path)
        try:
            st_mode = os.stat(path).st_mode
            if st_mode & 0o077:
                os.chmod(path, 0o600)
                self.logger.warning(
                    "File permissions %s for acme_keyfile '%s' were too permissive and have been changed to 600. Replace the account key if other local users had access to it.",
                    oct(st_mode)[-3:],
                    path,
                )
        except Exception as err:
            self.logger.error(
                "Could not restrict file permissions for acme_keyfile '%s' to 600: %s",
                path,
                err,
            )

    def _keyfile_write(self, path: str, content: str, overwrite: bool = True) -> bool:
        """Write *content* to *path* with mode 0600 (create or replace).

        The data goes to a temporary file next to the target which is then put in
        place in one step: a parallel enrollment finds no keyfile or a complete
        one. Returns False if *overwrite* is off and the keyfile exists already.
        """
        # follow symlinks the way open() would do
        path = os.path.realpath(path)
        fd, tmp_path = tempfile.mkstemp(
            dir=os.path.dirname(path) or ".", prefix=f"{os.path.basename(path)}."
        )
        try:
            with os.fdopen(fd, "w", encoding="utf8") as keyf:
                keyf.write(content)
            if overwrite:
                os.replace(tmp_path, path)
            else:
                try:
                    # a hard link fails on an existing file, a rename replaces it
                    os.link(tmp_path, path)
                except FileExistsError:
                    return False
                except OSError:
                    # no hard links on this filesystem: exclusive create instead
                    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    try:
                        fd = os.open(path, flags, 0o600)
                    except FileExistsError:
                        return False
                    with os.fdopen(fd, "w", encoding="utf8") as keyf:
                        keyf.write(content)
            os.chmod(path, 0o600)
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        return True

    def _order_authorization(
        self,
        acmeclient: client.ClientV2,
        order: messages.OrderResource,
        user_key: josepy.jwk.JWKRSA,
    ) -> bool:
        """validate challenges (refactored for clarity)"""
        self.logger.debug("CAhandler._order_authorization()")
        authz_valid = False
        for authzr in order.authorizations:
            authz_valid = (
                self._handle_authzr_status(acmeclient, authzr, user_key) or authz_valid
            )
        self.logger.debug(
            "CAhandler._order_authorization() ended with: %s", authz_valid
        )
        return authz_valid

    def _handle_authzr_status(self, acmeclient, authzr, user_key):
        if authzr.body.status == messages.STATUS_PENDING:
            return self._handle_pending_status(acmeclient, authzr, user_key)
        elif authzr.body.status == messages.STATUS_VALID:
            self.logger.info(
                "Authorization already valid. Skipping challenge validation."
            )
            return True
        else:
            self.logger.warning(
                "CAhandler._order_authorization(): authorization in unexpected state: %s",
                authzr.body.status,
            )
            return False

    def _handle_pending_status(self, acmeclient, authzr, user_key):
        challenge_name, challenge_content, challenge = self._challenge_info(
            authzr, user_key
        )
        if challenge_name and challenge_content:
            if self.dns_update_script and self.acme_sh_script:
                self.logger.debug(
                    "CAhandler._order_authorization(): dns challenge detected"
                )
                self._dns_challenge_provision(
                    authzr.body.identifier.value, challenge_content, user_key
                )
            else:
                self.logger.debug(
                    "CAhandler._order_authorization(): http challenge detected"
                )
                self._http_challenge_store(challenge_name, challenge_content)
            self.logger.debug("CAhandler._order_authorization(): answer challenge")
            _auth_response = acmeclient.answer_challenge(
                challenge, challenge.chall.response(user_key)
            )  # lgtm [py/unused-local-variable]
            return True
        elif (
            isinstance(challenge_content, dict)
            and challenge_content.get("type", None) == "sectigo-email-01"
            and challenge_content.get("status", None) == "valid"
        ):
            self.logger.debug(
                "CAhandler._order_authorization(): sectigo-email-01 challenge detected"
            )
            return True
        return False

    def _order_new(
        self, acmeclient: client.ClientV2, csr_pem: str
    ) -> messages.OrderResource:
        """create new order"""
        self.logger.debug("CAhandler._order_new()")

        if self.profile:
            if not _new_order_supports_profile(acmeclient.new_order):
                if self.profile_ignore_unsupported:
                    self.logger.warning(
                        "CAhandler._order_new() ACME profile '%s' ignored: "
                        "installed acme library does not support the profile "
                        "parameter",
                        self.profile,
                    )
                    order = acmeclient.new_order(csr_pem=csr_pem)
                    self.logger.debug(
                        "CAhandler._order_new() ended with: %s", bool(order)
                    )
                    return order
                error = (
                    f"ACME profile '{self.profile}' is configured, but the "
                    "installed acme library does not support the profile parameter"
                )
                self.logger.error("CAhandler._order_new() %s", error)
                raise RuntimeError(error)
            self.logger.debug("CAhandler._order_new() adding profile: %s", self.profile)
            order = acmeclient.new_order(csr_pem=csr_pem, profile=self.profile)
        else:
            self.logger.debug("CAhandler._order_new() no profile set")
            order = acmeclient.new_order(csr_pem=csr_pem)
        self.logger.debug("CAhandler._order_new() ended with: %s", bool(order))
        return order

    def _order_issue(
        self, acmeclient: client.ClientV2, user_key: josepy.jwk.JWKRSA, csr_pem: str
    ) -> Tuple[str, str, str]:
        """isuse order"""
        self.logger.debug(
            "CAhandler._order_issue() csr_len=%s",
            len(csr_pem) if csr_pem is not None else 0,
        )

        # create new order
        order = self._order_new(acmeclient, csr_pem)

        error = None
        cert_bundle = None
        cert_raw = None
        order_valid = False

        try:
            # validate order
            order_valid = self._order_authorization(acmeclient, order, user_key)

            if order_valid:
                self.logger.debug("CAhandler._order_issue() polling for certificate")
                order = acmeclient.poll_and_finalize(order)
        finally:
            if self.dns_update_script and self.acme_sh_script:
                # delete dns-records - even if authorization or finalization raised
                self._dns_challenge_deprovision()

        if order_valid:
            if order.fullchain_pem:
                self.logger.debug("CAhandler._order_issue() successful")
                cert_bundle = str(order.fullchain_pem)
                # Split the chain into individual certificates
                certs = cert_bundle.strip().split("-----END CERTIFICATE-----")
                # The first certificate is the end-entity certificate
                cert_raw = b64_encode(
                    self.logger, cert_pem2der(certs[0] + "-----END CERTIFICATE-----")
                )
            else:
                self.logger.error("Error getting certificate: %s", order.error)
                error = f"Error getting certificate: {order.error}"
        else:
            self.logger.warning(
                "Order authorization failed. Challenges not answered correctly."
            )
            error = "Order authorization failed. Challenges not answered correctly."

        self.logger.debug("CAhandler._order_issue() ended")
        return (error, cert_bundle, cert_raw)

    def _account_lookup(
        self, acmeclient: client.ClientV2, reg: str, directory: messages.Directory
    ):
        """lookup account"""
        self.logger.debug("CAhandler._account_lookup()")

        response = acmeclient._post(directory["newAccount"], reg)
        regr = acmeclient._regr_from_response(response)
        regr = acmeclient.query_registration(regr)
        if regr:
            self.logger.info("Found existing account: %s", regr.uri)
            self.account = regr.uri
            if self.acme_url:
                # remove url from string
                self.account = self.account.replace(self.acme_url, "")
            if "acct_path" in self.path_dic and self.path_dic["acct_path"]:
                # remove acc_path
                self.account = self.account.replace(self.path_dic["acct_path"], "")

    def _jwk_strip(self, user_key: josepy.jwk.JWKRSA) -> josepy.jwk.JWKRSA:
        """
        Returns a new josepy.jwk.JWKRSA object containing only the minimal required fields (kty, n, e).
        """
        self.logger.debug("CAhandler._jwk_strip()")

        # Extract the minimal JWK dict
        full_jwk = user_key.to_json()
        if "kty" in full_jwk and full_jwk["kty"] == "RSA":
            self.logger.debug("Stripping JWK to minimal fields for RSA key")
            required_fields = ("kty", "n", "e")
            missing_fields = [k for k in required_fields if k not in full_jwk]
            if missing_fields:
                self.logger.error(
                    f"Missing required JWK fields for RSA key: {', '.join(missing_fields)}"
                )
                return None
            minimal_jwk = {k: full_jwk[k] for k in required_fields}
            # Reconstruct a JWKRSA object from the minimal dict
            try:
                result = josepy.JWKRSA.fields_from_json(minimal_jwk)
            except Exception as e:
                self.logger.error(
                    "Failed to strip JWK to minimal fields. Input: %s, Error: %s",
                    minimal_jwk,
                    str(e),
                )
                result = None
        else:
            result = user_key
        self.logger.debug("CAhandler._jwk_strip() ended")
        return result

    def _account_create(
        self,
        acmeclient: client.ClientV2,
        user_key: josepy.jwk.JWKRSA,
        directory: messages.Directory,
    ) -> messages.RegistrationResource:
        """register account"""
        self.logger.debug(
            "CAhandler._account_create(): register new account with email: %s",
            self.email,
        )

        regr = None
        if self.email:
            self.logger.debug(
                "CAhandler._account_create(): register new account with email: %s",
                self.email,
            )
            if (
                self.acme_url
                and "host" in self.acme_url_dic
                and (
                    self.acme_url_dic["host"] == "zerossl.com"
                    or self.acme_url_dic["host"].endswith(".zerossl.com")
                )
            ):  # lgtm [py/incomplete-url-substring-sanitization]
                # get zerossl eab credentials
                self._zerossl_eab_get()
            if self.eab_kid and self.eab_hmac_key:
                # use EAB credentials for registration
                self.logger.info(
                    "Using EAB key_id: %s for account registration", self.eab_kid
                )
                user_key = self._jwk_strip(user_key)
                eab = messages.ExternalAccountBinding.from_data(
                    account_public_key=user_key,
                    kid=self.eab_kid,
                    hmac_key=self.eab_hmac_key,
                    directory=directory,
                )
                reg = messages.NewRegistration.from_data(
                    key=user_key,
                    email=self.email,
                    terms_of_service_agreed=True,
                    external_account_binding=eab,
                )
            else:
                # register with email
                reg = messages.NewRegistration.from_data(
                    key=user_key, email=self.email, terms_of_service_agreed=True
                )
            try:
                try:
                    regr = acmeclient.new_account(reg)
                    self.logger.debug(
                        "CAhandler._account_create(): new account reqistered."
                    )
                except errors.ConflictError as err:
                    # the CA already knows this key (e.g. registered by a parallel
                    # enrollment using the same keyfile): continue with that account
                    self.logger.info("Account already registered: %s", err.location)
                    regr = acmeclient.query_registration(
                        messages.RegistrationResource(
                            uri=err.location, body=messages.Registration()
                        )
                    )
            except Exception as err:
                self.logger.error("Account registration failed: %s", err)
        else:
            self.logger.error("Registration aborted. Email address is missing")

        self.logger.debug("CAhandler._account_create() ended with: %s", bool(regr))
        return regr

    def _accountname_get(
        self, url: str, acme_url: str, path_dic: Dict[str, str]
    ) -> str:
        """get accountname from url"""
        self.logger.debug("CAhandler._accountname_get()")

        account = None

        acct_path = path_dic.get("acct_path", None)
        if acct_path == "/":
            # remove url from string
            account = url.replace(acme_url, "").lstrip("/")
        elif acct_path:
            # remove url from string
            account = url.replace(acme_url, "").replace(path_dic["acct_path"], "")
        else:
            account = url.replace(acme_url, "")

        self.logger.debug("CAhandler._accountname_get() ended with: %s", account)
        return account

    def _account_register(
        self,
        acmeclient: client.ClientV2,
        user_key: josepy.jwk.JWKRSA,
        directory: messages.Directory,
    ) -> messages.RegistrationResource:
        """register account / check registration"""
        self.logger.debug("CAhandler._account_register(%s)", self.email)

        try:
            # we assume that the account exist and need to query the account id
            reg = messages.NewRegistration.from_data(
                key=user_key,
                email=self.email,
                terms_of_service_agreed=True,
                only_return_existing=True,
            )
            response = acmeclient._post(directory["newAccount"], reg)
            regr = acmeclient._regr_from_response(response)
            regr = acmeclient.query_registration(regr)
            if hasattr(regr, "uri"):
                self.logger.debug(
                    "CAhandler.__account_register(): found existing account: %s",
                    regr.uri,
                )
        except Exception:
            regr = self._account_create(acmeclient, user_key, directory)

        if regr:
            # extract the account-name from registration ressource
            if self.acme_url and "acct_path" in self.path_dic:
                if hasattr(regr, "uri"):
                    self.account = self._accountname_get(
                        regr.uri, self.acme_url, self.path_dic
                    )

            if self.account:
                self.logger.info(
                    "acme-account id is %s. Please add an corresponding acme_account parameter to your acme_srv.cfg to avoid unnecessary lookups",
                    self.account,
                )
                self._account_to_keyfile()

        else:
            self.logger.error("Registration failed")
        return regr

    def _account_to_keyfile(self):
        """add account to keyfile"""
        self.logger.debug("CAhandler._account_to_keyfile()")

        if self.acme_keyfile and self.account:
            try:
                with open(self.acme_keyfile, "r", encoding="utf8") as keyf:
                    key_dic = json.loads(keyf.read())
                    key_dic["account"] = self.account
                    if self.eab_kid:
                        key_dic["eab_kid"] = self.eab_kid

                self._keyfile_write(self.acme_keyfile, json.dumps(key_dic))
            except Exception as err:
                self.logger.error("Could not map account to keyfile: %s", err)

    def _zerossl_eab_get(self) -> None:
        """Fetch ZeroSSL EAB credentials over HTTPS without following redirects."""
        self.logger.debug("CAhandler._zerossl_eab_get()")

        zero_eab_email = "https://api.zerossl.com/acme/eab-credentials-email"
        data = {"email": self.email}

        response = requests.post(
            zero_eab_email, data=data, timeout=20, allow_redirects=False
        )
        if response.is_redirect:
            self.logger.error(
                "Could not get eab credentials from ZeroSSL: HTTP %s",
                response.status_code,
            )
            return

        try:
            payload = response.json()
        except ValueError:
            self.logger.error(
                "Could not get eab credentials from ZeroSSL: HTTP %s",
                response.status_code,
            )
            return

        if (
            isinstance(payload, dict)
            and payload.get("success")
            and "eab_kid" in payload
            and "eab_hmac_key" in payload
        ):
            self.eab_kid = payload["eab_kid"]
            self.eab_hmac_key = payload["eab_hmac_key"]
            self.logger.debug("CAhandler._zerossl_eab_get() ended successfully")
        else:
            self.logger.error(
                "Could not get eab credentials from ZeroSSL: %s", response.text
            )

    def _eab_remember_paired_acme_urls(self, key: str, value: Any) -> None:
        """Cache acme_url list so a later acme_keyfile list can be index-paired."""
        self.logger.debug("CAhandler._eab_remember_paired_acme_urls(%s)", key)
        if key == "acme_url":
            self._eab_paired_acme_url_list = value if isinstance(value, list) else None

    def _eab_try_set_paired_acme_keyfile(self, key: str, value: Any) -> bool:
        """Set acme_keyfile from a list paired by current acme_url index.

        Returns True when the paired value was applied (caller should skip
        client_parameter_validate).
        """
        self.logger.debug("CAhandler._eab_try_set_paired_acme_keyfile(%s)", key)
        if key != "acme_keyfile" or not isinstance(value, list):
            return False
        if eab_profile_warn_if_denied(self.logger, key):
            return False

        paired_urls = getattr(self, "_eab_paired_acme_url_list", None)
        if not (
            paired_urls
            and self.acme_url
            and self.acme_url in paired_urls
            and len(paired_urls) == len(value)
        ):
            return False

        new_value = value[paired_urls.index(self.acme_url)]
        if not eab_profile_path_under_base(
            self.logger, key, new_value, self.acme_keypath
        ):
            return False
        new_value = eab_profile_path_resolve(new_value, self.acme_keypath)
        self.logger.debug(
            "CAhandler._eab_try_set_paired_acme_keyfile(): paired acme_keyfile "
            "for acme_url %s to %s",
            self.acme_url,
            new_value,
        )
        setattr(self, key, new_value)
        return True

    def _eab_apply_acme_url_side_effects(self, new_value: str) -> Optional[str]:
        """Update URL-derived state after an allowed acme_url profile change."""
        self.logger.debug("CAhandler._eab_apply_acme_url_side_effects(%s)", new_value)
        if not self.acme_keypath:
            self.logger.error("acme_keypath is missing in config")
            return "acme_keypath is missing in config"
        self.acme_url_dic = parse_url(self.logger, new_value)
        self.acme_keyfile = (
            f"{self.acme_keypath.rstrip('/')}/"
            f"{self.acme_url_dic['host'].replace(':', '.')}.json"
        )
        return None

    def _eab_profile_list_set(
        self, csr: str, key: str, value: str, field_name: str = "csr"
    ) -> Optional[str]:
        self.logger.debug(
            "CAhandler._acme_keyfile_set(): list: key: %s, value: %s",
            key,
            eab_profile_value_for_log(key, value),
        )

        self._eab_remember_paired_acme_urls(key, value)
        if self._eab_try_set_paired_acme_keyfile(key, value):
            return None

        new_value, error = client_parameter_validate(
            self.logger, csr, self, key, value, field_name
        )
        if not new_value:
            return error
        if eab_profile_warn_if_denied(self.logger, key):
            return None
        if key == "acme_keyfile":
            if not eab_profile_path_under_base(
                self.logger, key, new_value, self.acme_keypath
            ):
                return None
            new_value = eab_profile_path_resolve(new_value, self.acme_keypath)

        new_value = eab_profile_attr_cast(self, key, new_value)
        self.logger.debug(
            "CAhandler._eab_profile_list_set(): setting attribute: %s to %s",
            key,
            eab_profile_value_for_log(key, new_value),
        )
        setattr(self, key, new_value)
        if key == "acme_url":
            return self._eab_apply_acme_url_side_effects(new_value)
        return None

    def eab_profile_list_check(
        self,
        eab_handler: str,
        csr: str,
        key: str,
        value: str,
        field_name: str = "csr",
    ) -> Optional[str]:
        """check eab profile list"""
        self.logger.debug(
            "CAhandler._eab_profile_list_check(): list: key: %s, value: %s",
            key,
            eab_profile_value_for_log(key, value),
        )

        result = None
        if key == "allowed_domainlist":
            # check if csr contains allowed domains
            if "allowed_domains_check" in dir(eab_handler):
                # execute a function from eab_handler
                self.logger.info("Execute allowed_domains_check() from eab handler")
                error = eab_handler.allowed_domains_check(csr, value)
            else:
                # execute default adl function from helper
                self.logger.debug(
                    "Helper.eab_profile_list_check(): execute default allowed_domainlist_check()"
                )
                error = allowed_domainlist_check(
                    self.logger,
                    csr,
                    value,
                    allow_shortname_from_fqdn=self.allow_shortname_from_fqdn,
                    shortname_denylist=self.shortname_denylist,
                )
            if error:
                result = error
        elif key == "shortname_denylist":
            if isinstance(value, list):
                self.logger.debug(
                    "CAhandler._eab_profile_list_check(): setting shortname_denylist to %s",
                    value,
                )
                self.shortname_denylist = value
            else:
                self.logger.warning(
                    "handler specific EAB profile list checking: shortname_denylist must be a list"
                )
        elif hasattr(self, key):
            if not eab_profile_warn_if_denied(self.logger, key):
                result = self._eab_profile_list_set(csr, key, value, field_name)
        else:
            self.logger.error(
                "handler specific EAB profile list checking: ignore list attribute: key: %s value: %s",
                key,
                eab_profile_value_for_log(key, value),
            )

        self.logger.debug("CAhandler._eab_profile_list_check() ended with: %s", result)
        return result

    def _enroll(
        self,
        acmeclient: client.ClientV2,
        user_key: josepy.jwk.JWKRSA,
        csr_pem: str,
        regr: messages.RegistrationResource,
    ) -> Tuple[str, str, str]:
        """enroll certificate"""
        self.logger.debug("CAhandler._enroll()")
        error = None
        cert_bundle = None
        cert_raw = None

        if regr.body.status == "valid":
            self.logger.debug("CAhandler._enroll(): Valid ACME account: %s", regr.uri)
            error, cert_bundle, cert_raw = self._order_issue(
                acmeclient, user_key, csr_pem
            )
        elif not regr.body.status and regr.uri:
            # this is an exisitng but not configured account. Throw error but continue enrolling
            self.logger.info("Existing but not configured ACME account: %s", regr.uri)
            error, cert_bundle, cert_raw = self._order_issue(
                acmeclient, user_key, csr_pem
            )
        else:
            self.logger.error(
                "Enrollment failed: Bad ACME account: %s", regr.body.error
            )
            error = f"Bad ACME account: {regr.body.error}"

        self.logger.debug("CAhandler._enroll() ended with %s", bool(cert_raw))
        return error, cert_bundle, cert_raw

    def _registration_lookup(
        self,
        acmeclient: client.ClientV2,
        reg: messages.Registration,
        directory: messages.Directory,
        user_key,
    ) -> messages.RegistrationResource:
        """lookup registration"""
        self.logger.debug("CAhandler._registration_lookup()")

        if self.account:
            regr = messages.RegistrationResource(
                uri=f"{self.acme_url}{self.path_dic['acct_path']}{self.account}",
                body=reg,
            )
            self.logger.debug(
                "CAhandler._registration_lookup(): checking remote registration status"
            )
            regr = acmeclient.query_registration(regr)
            if hasattr(regr, "uri"):
                self.logger.info(
                    "Found existing account: %s",
                    regr.uri,
                )
            else:
                self.logger.error(
                    "Account lookup failed. Account %s not found. Trying to register new account.",
                    self.account,
                )
                regr = self._account_register(acmeclient, user_key, directory)
                if hasattr(regr, "uri"):
                    self.logger.info("New account: %s", regr.uri)
        else:
            # new account or existing account with missing account id
            regr = self._account_register(acmeclient, user_key, directory)
            if hasattr(regr, "uri"):
                self.logger.info("New account: %s", regr.uri)

        self.logger.debug("CAhandler._registration_lookup() ended with: %s", bool(regr))
        return regr

    def _revoke_or_fallback(self, acmeclient=None, cert: str = None):
        """revoke certificate or fallback to pre-4.0 method"""
        self.logger.debug("CAhandler._revoke_or_fallback()")

        cert_der = b64_url_decode(self.logger, cert)
        cert_obj = x509.load_der_x509_certificate(
            cert_der, backend=default_backend()
        )
        try:
            acmeclient.revoke(cert_obj, 1)
        except (TypeError, AttributeError) as err:
            # acme < 4 expects josepy.ComparableX509 and may raise AttributeError
            # on cryptography certificates (missing .wrapped). A CA refusal is
            # neither TypeError nor AttributeError.
            comparable = getattr(josepy, "ComparableX509", None)
            if comparable is None:
                raise
            self.logger.error(
                "Revocation error: %s. Fallback to pre-4.0 method",
                err,
            )
            cert_obj = comparable(
                crypto.load_certificate(
                    crypto.FILETYPE_ASN1,
                    cert_der,
                )
            )
            acmeclient.revoke(cert_obj, 1)

    def enroll(self, csr: str) -> Tuple[str, str, str, str]:
        """enroll certificate"""
        # pylint: disable=R0915
        self.logger.debug("CAhandler.enroll()")

        csr_pem = f"-----BEGIN CERTIFICATE REQUEST-----\n{b64_wrap(str(b64_url_recode(self.logger, csr)))}\n-----END CERTIFICATE REQUEST-----\n".encode(
            "utf-8"
        )  # noqa

        cert_bundle = None
        cert_raw = None
        poll_indentifier = None
        user_key = None

        # check for eab profiling and header_info
        error = eab_profile_header_info_check(
            self.logger, self, csr, self.profile_mapping_field
        )
        if not error:
            if self.enrollment_config_log:
                enrollment_config_log(
                    self.logger, self, self.enrollment_config_log_skip_list
                )

            try:
                user_key = self._user_key_load()
                net = self._client_network(user_key, verify_ssl=self.ssl_verify)

                directory = messages.Directory.from_json(
                    net.get(f'{self.acme_url}{self.path_dic["directory_path"]}').json()
                )
                acmeclient = client.ClientV2(directory, net=net)
                reg = messages.Registration.from_data(
                    key=user_key, terms_of_service_agreed=True
                )

                # lookup account / create new account
                regr = self._registration_lookup(acmeclient, reg, directory, user_key)
                if regr:
                    # enroll certificate
                    error, cert_bundle, cert_raw = self._enroll(
                        acmeclient, user_key, csr_pem, regr
                    )
                else:
                    self.logger.error("Account registration failed")
                    error = "Account registration failed"
            except Exception as err:
                self.logger.error("Enrollment error: %s", err)
                error = str(err)
            finally:
                del user_key
        else:
            self.logger.error("Enrollment error: CSR rejected. %s", error)

        self.logger.debug("Certificate.enroll() ended")
        return (error, cert_bundle, cert_raw, poll_indentifier)

    def handler_check(self):
        """check if handler is ready"""
        self.logger.debug("CAhandler.check()")

        error = handler_config_check(self.logger, self, ["acme_url", "email"])

        self.logger.debug("CAhandler.check() ended with %s", error)
        return error

    def _synchronize_profiles(self, repository: object, acme_url: str, uts: int):
        """synchronize profiles with CA"""
        self.logger.debug("CAhandler.synchronize_profiles()")

        result, code, error = self._acme_server_get(
            acme_url, acme_url + self.path_dic["directory_path"], timeout=5
        )
        if code == 200:
            try:
                # meta and profiles may be absent, but profiles has to be an object
                meta_dic = json.loads(result).get("meta") or {}
                profiles_dic = meta_dic.get("profiles") or {}
                if not isinstance(profiles_dic, dict):
                    raise ValueError("profiles is not a JSON object")
            except Exception as err:
                # store nothing - a bad value would be served until the next sync
                self.logger.error("Error during profile synchronization: %s", err)
                profiles_dic = None

            if profiles_dic is not None:
                profiles = json.dumps(
                    {
                        "profiles": profiles_dic,
                        "synchronized_at": uts,
                    }
                )
                data_dic = {"name": "profiles", "value": profiles}
                repository.profile_list_set(data_dic)
        else:
            self.logger.error("Error during profile synchronization: %s", error)

        self.logger.debug("CAhandler.synchronize_profiles() ended")

    def _synchronize_profiles_once(
        self, repository: object, acme_url: str, uts: int
    ) -> None:
        """synchronize profiles with CA, skipped if a synchronization is in progress"""
        if not _PROFILES_SYNC_LOCK.acquire(blocking=False):
            self.logger.debug(
                "CAhandler._synchronize_profiles_once(): synchronization already running."
            )
            return
        try:
            self._synchronize_profiles(repository, acme_url, uts)
        except Exception as err:
            self.logger.error("Error during profile synchronization: %s", err)
        finally:
            _PROFILES_SYNC_LOCK.release()

    def synchronize_profiles(
        self,
        repository: object,
        acme_url: str,
        profiles_sync_interval: int,
        async_mode: bool = False,
    ) -> Dict[str, str]:
        """synchronize profiles with CA"""
        self.logger.debug("CAhandler.synchronize_profiles()")

        uts = uts_now()
        profiles_dic = repository.profile_list_get()

        if profiles_dic and not (
            isinstance(profiles_dic, dict)
            and isinstance(profiles_dic.get("profiles", {}), dict)
        ):
            # a malformed entry is handled like a missing one and replaced by a new sync
            self.logger.warning(
                "CAhandler.synchronize_profiles(): ignoring malformed profile information in repository."
            )
            profiles_dic = {}

        if not profiles_dic or (
            "synchronized_at" in profiles_dic
            and int(profiles_dic["synchronized_at"]) + profiles_sync_interval < uts
        ):
            # profile does not exist or is outdated
            self.logger.info("CA profiles outdated. Synchronize from acme_server")
            # start profile update in separate thread
            twrv = Thread(
                target=self._synchronize_profiles_once,
                args=(repository, acme_url, uts),
            )
            twrv.daemon = True
            twrv.start()
            if async_mode:
                # full async mode - do not wait for result
                self.logger.debug(
                    "CAhandler.synchronize_profiles(): asynchronous processing enabled, not waiting for result"
                )
            else:
                twrv.join(timeout=2)

        else:
            self.logger.debug(
                "CAhandler.synchronize_profiles(): valid profile information found in repository. Skipping syncronization."
            )

        profiles = profiles_dic.get("profiles", {}) if profiles_dic else {}

        self.logger.debug("CAhandler.synchronize_profiles() ended")
        return profiles

    def _get_renewalinfo_endpoint_url(self, acme_url: str) -> str:
        """get renewalinfo endpoint url"""
        self.logger.debug("CAhandler._get_renewalinfo_endpoint_url()")

        renewalinfo_enpoint_url = f"{acme_url}/renewal-info"  # default fallback

        try:
            response = self._acme_server_get(
                acme_url, f"{acme_url}{self.path_dic['directory_path']}", timeout=10
            )
            if (
                isinstance(response, (list, tuple))
                and len(response) >= 2
                and response[1] == 200
            ):
                try:
                    directory_dic = json.loads(response[0])
                    if (
                        isinstance(directory_dic, dict)
                        and "renewalInfo" in directory_dic
                    ):
                        self.logger.debug(
                            "CAhandler._get_renewalinfo_endpoint_url(): using renewalInfo from directory"
                        )
                        renewalinfo_enpoint_url = directory_dic["renewalInfo"]
                    else:
                        self.logger.debug(
                            "CAhandler._get_renewalinfo_endpoint_url(): renewalInfo not found in directory, using default path"
                        )
                except Exception as e:
                    self.logger.error("Failed to parse directory JSON: %s", e)
            else:
                self.logger.warning(
                    "Failed to fetch directory or unexpected response: %s", response
                )
        except Exception as e:
            self.logger.error("Exception in _get_renewalinfo_endpoint_url: %s", e)

        self.logger.debug(
            "CAhandler._get_renewalinfo_endpoint_url() ended with: %s",
            renewalinfo_enpoint_url,
        )
        return renewalinfo_enpoint_url

    def lookup_renewalinfo(
        self, acme_url, renewalinfo_string: str
    ) -> Tuple[str, Dict[str, str]]:
        """lookup renewalinfo and return cert and csr"""
        self.logger.debug("CAhandler.lookup_renewalinfo()")

        renewal_enpoint_url = self._get_renewalinfo_endpoint_url(acme_url)
        url = f"{renewal_enpoint_url}/{renewalinfo_string}"
        rcode = 500
        renewalinfo_dic = {}

        try:
            ca_renewal_string = self._acme_server_get(acme_url, url, timeout=10)
            if (
                isinstance(ca_renewal_string, (list, tuple))
                and len(ca_renewal_string) >= 2
            ):
                try:
                    renewalinfo_dic = json.loads(ca_renewal_string[0])
                    rcode = ca_renewal_string[1]
                except Exception as err:
                    self.logger.error("Error decoding renewalinfo JSON: %s", err)
                    renewalinfo_dic = {}
                    rcode = 500
            else:
                self.logger.error(
                    "Unexpected response from _acme_server_get: %s", ca_renewal_string
                )
        except Exception as err:
            self.logger.error("Error during renewalinfo lookup: %s", err)
            renewalinfo_dic = {}
            rcode = 400

        self.logger.debug("CAhandler.lookup_renewalinfo() ended")
        return (rcode, renewalinfo_dic)

    def poll(
        self, _cert_name: str, poll_identifier: str, _csr: str
    ) -> Tuple[str, str, str, str, bool]:
        """poll status of pending CSR and download certificates"""
        self.logger.debug("CAhandler.poll()")

        error = "Not implemented"
        cert_bundle = None
        cert_raw = None
        rejected = False

        self.logger.debug("CAhandler.poll() ended")
        return (error, cert_bundle, cert_raw, poll_identifier, rejected)

    def _revocation_exception_detail(self, err: BaseException) -> str:
        """Client-visible revocation detail. Raw text only when explicitly enabled."""
        if eab_profile_as_bool(self.ca_error_details_forward, default=False):
            return str(err)
        return "revocation failed"

    def _revoke_loaded_key(
        self, cert: str, fallback_keyfile: Optional[str] = None
    ) -> Tuple[int, Optional[str], Optional[str]]:
        """Load the upstream account key and revoke *cert*. Drops the key afterwards."""
        user_key = None
        try:
            if not self.acme_keyfile or not os.path.exists(self.acme_keyfile):
                if (
                    fallback_keyfile
                    and fallback_keyfile != self.acme_keyfile
                    and os.path.exists(fallback_keyfile)
                ):
                    self.logger.warning(
                        "Revocation keyfile %s is missing; falling back to %s",
                        self.acme_keyfile,
                        fallback_keyfile,
                    )
                    self.acme_keyfile = fallback_keyfile
                    self.account = None
                else:
                    self.logger.error(
                        "Error during revocation: Could not load user_key %s",
                        self.acme_keyfile,
                    )
                    return (
                        500,
                        _ACME_ERR_SERVER_INTERNAL,
                        "Internal Error",
                    )
            # revocation must still reach the account that issued the certificate
            user_key = self._user_key_load(bind_eab_kid=False)
            if not user_key:
                return 500, _ACME_ERR_SERVER_INTERNAL, None
            return self._revoke_for_account(user_key, cert)
        finally:
            del user_key

    def _revoke_for_account(
        self, user_key: josepy.jwk.JWKRSA, cert: str
    ) -> Tuple[int, Optional[str], Optional[str]]:
        """Revoke *cert* with an already loaded upstream account key."""
        net = self._client_network(user_key)
        directory = messages.Directory.from_json(
            net.get(f"{self.acme_url}{self.path_dic['directory_path']}").json()
        )
        acmeclient = client.ClientV2(directory, net=net)
        reg = messages.NewRegistration.from_data(
            key=user_key,
            email=self.email,
            terms_of_service_agreed=True,
            only_return_existing=True,
        )
        if not self.account:
            self._account_lookup(acmeclient, reg, directory)
        if not self.account:
            self.logger.error(
                "Error during revocation operation. Could not find account key "
                "and lookup at acme-endpoint failed."
            )
            return 500, _ACME_ERR_SERVER_INTERNAL, "account lookup failed"

        regr = messages.RegistrationResource(
            uri=f"{self.acme_url}{self.path_dic['acct_path']}{self.account}",
            body=reg,
        )
        self.logger.debug("CAhandler.revoke() checking remote registration status")
        regr = acmeclient.query_registration(regr)
        if regr.body.status != "valid":
            self.logger.error("Enrollment error: Bad ACME account: %s", regr.body.error)
            return (
                500,
                _ACME_ERR_SERVER_INTERNAL,
                f"Bad ACME account: {regr.body.error}",
            )

        self.logger.debug("CAhandler.revoke() issuing revocation order")
        self._revoke_or_fallback(acmeclient, cert)
        self.logger.debug("CAhandler.revoke() successful")
        return 200, None, None

    def revoke(
        self,
        _cert: str,
        _rev_reason: str = "unspecified",
        _rev_date: str = uts_to_date_utc(uts_now()),
    ) -> Tuple[int, str, str]:
        """revoke certificate"""
        self.logger.debug("CAhandler.revoke()")

        code = 500
        message = _ACME_ERR_SERVER_INTERNAL
        detail = None

        # modify handler configuration in case of eab profiling
        cfg_keyfile = self.acme_keyfile
        if self.eab_profiling:
            eab_profile_revocation_check(self.logger, self, _cert)

        try:
            code, message, detail = self._revoke_loaded_key(
                _cert, fallback_keyfile=cfg_keyfile
            )
        except Exception as err:
            self.logger.error("Revocation error: %s", err)
            detail = self._revocation_exception_detail(err)

        self.logger.debug("Certificate.revoke() ended")
        return (code, message, detail)

    def trigger(self, _payload: str) -> Tuple[int, str, str]:
        """process trigger message and return certificate"""
        self.logger.debug("CAhandler.trigger()")

        error = "Not implemented"
        cert_bundle = None
        cert_raw = None

        self.logger.debug("CAhandler.trigger() ended with error: %s", error)
        return (error, cert_bundle, cert_raw)
