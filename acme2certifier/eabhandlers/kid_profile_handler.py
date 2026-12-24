#!/usr/bin/python
# -*- coding: utf-8 -*-
"""eab kid-profile JSON/YAML handler"""

from __future__ import print_function
import json
import yaml

from acme2certifier.acme_srv.helpers.eab_profile import EabProfileMixin
from acme2certifier.eabhandlers.base import EABStoreError, KeyFileEABhandler


class EABhandler(KeyFileEABhandler, EabProfileMixin):
    """EAB kid-profile handler"""

    def keyfile_content_load(self, key_file_content, strict: bool = False) -> dict:
        """Parse profiles from JSON or YAML key_file content."""
        self.logger.debug("EABhandler.keyfile_content_load()")
        try:
            profiles_dic = json.loads(key_file_content)
        except Exception as err:
            self.logger.error("Failed to parse key file content as JSON: %s", err)
            try:
                profiles_dic = yaml.safe_load(key_file_content)
            except Exception as err:
                # the text of a YAML error repeats parts of the key file (hmac,
                # cahandler credentials), so only its type and position are logged
                position = ""
                mark = getattr(err, "problem_mark", None)
                if mark:
                    position = f" at line {mark.line + 1} column {mark.column + 1}"
                detail = f"{type(err).__name__}{position}"
                self.logger.error(
                    "Failed to parse key file content as YAML: %s",
                    detail,
                )
                if strict:
                    raise EABStoreError(
                        f"key file content could not be parsed: {detail}"
                    ) from err
                profiles_dic = {}
        if strict and not isinstance(profiles_dic, dict):
            raise EABStoreError("key file content is not a kid -> profile mapping")
        self.logger.debug(
            "EABhandler.keyfile_content_load() ended with %s", bool(profiles_dic)
        )
        return profiles_dic

    def key_file_load(self, strict: bool = False):
        """Load profiles from key_file."""
        self.logger.debug("EABhandler.key_file_load()")
        if self.key_file:
            try:
                with open(self.key_file, encoding="utf8") as key_file_content:
                    profiles_dic = self.keyfile_content_load(
                        key_file_content.read(), strict
                    )
            except EABStoreError:
                raise
            except Exception as err:
                self.logger.error("Failed to load key file: %s", err)
                if strict:
                    raise EABStoreError(f"key file could not be loaded: {err}") from err
                profiles_dic = {}
        else:
            self.logger.error("No key_file specified for EAB profile loading.")
            if strict:
                raise EABStoreError("key_file is not configured")
            profiles_dic = {}
        self.logger.debug(
            "EABhandler.key_file_load() ended with %s", bool(profiles_dic)
        )
        return profiles_dic

    def mac_key_get(self, kid: str = None) -> str:
        """Look up hmac for an external account binding kid.

        None means the key_file was loaded and holds no hmac for the kid;
        EABStoreError is raised when the key_file could not be loaded.
        """
        self.logger.debug("EABhandler.mac_key_get(%s)", kid)
        mac_key = None
        try:
            if not kid:
                self.logger.warning("MAC key retrieval failed: kid=%s", kid)
            elif not self.key_file:
                self.logger.warning("MAC key retrieval failed: key_file is None")
                raise EABStoreError("key_file is not configured")
            else:
                with open(self.key_file, encoding="utf8") as key_file_content:
                    data_dic = self.keyfile_content_load(
                        key_file_content.read(), strict=True
                    )
                    if kid in data_dic and "hmac" in data_dic[kid]:
                        mac_key = data_dic[kid]["hmac"]
                    elif kid in data_dic:
                        self.logger.warning(
                            "MAC key retrieval failed: kid=%s missing hmac in key file",
                            kid,
                        )
                    else:
                        self.logger.warning(
                            "MAC key retrieval failed: kid=%s not found in key file",
                            kid,
                        )
        except EABStoreError:
            raise
        except Exception as err:
            self.logger.error("Failed to retrieve MAC key for kid=%s: %s", kid, err)
            raise EABStoreError(f"MAC key lookup failed: {err}") from err
        self.logger.debug("EABhandler.mac_key_get() ended with: %s", bool(mac_key))
        return mac_key
