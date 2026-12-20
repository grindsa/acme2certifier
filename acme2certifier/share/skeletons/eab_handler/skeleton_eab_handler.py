#!/usr/bin/python
# -*- coding: utf-8 -*-
"""eab json handler"""

from __future__ import print_function

# pylint: disable=E0401
from acme2certifier.acme_srv.helper import load_config


class EABhandler(object):
    """EAB file handler"""

    def __init__(self, logger: object = None):
        self.logger = logger
        self.key = None

    def __enter__(self):
        """Makes EABhandler a Context Manager"""
        if not self.key:
            self._config_load()
        return self

    def __exit__(self, *args):
        """cose the connection at the end of the context"""

    def _config_load(self):
        """ " load config from file"""
        self.logger.debug("EABhandler._config_load()")

        config_dic = load_config(self.logger, "EABhandler")
        if "EABhandler" in config_dic and "key" in config_dic["EABhandler"]:
            self.key = config_dic["EABhandler"]["key"]

        self.logger.debug("EABhandler._config_load() ended")

    def allowed_domains_check(self, csr, value) -> str:
        """check allowed domains"""
        self.logger.debug("EABhandler.allowed_domains_check(%s, %s)", csr, value)
        error = "ERROR"  # error message or None

        return error

    def mac_key_get(self, kid: str = None) -> str:
        """check external account binding

        None is reserved for a kid which the credential store does not hold;
        if the store cannot be queried raise an exception instead
        (e.g. acme2certifier.eabhandlers.base.EABStoreError)"""
        self.logger.debug("EABhandler.mac_key_get(%s)", kid)
        mac_key = "mac_key"

        return mac_key
