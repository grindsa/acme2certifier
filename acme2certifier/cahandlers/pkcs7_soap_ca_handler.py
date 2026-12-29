# -*- coding: utf-8 -*-
"""propritary soap_ca_handler"""

from __future__ import print_function
import subprocess

# pylint: disable=e0401
import os
import binascii
import requests
import xmltodict
from pyasn1_modules import rfc2314, rfc2315
from pyasn1.codec.der import encoder, decoder
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import padding
from requests.structures import CaseInsensitiveDict
from acme2certifier.acme_srv.helper import (
    load_config,
    b64_url_recode,
    b64_decode,
    b64_encode,
    convert_byte_to_string,
    convert_string_to_byte,
    generate_random_string,
    config_ca_bundle_load,
)
from acme2certifier.acme_srv.helpers.certificates import csr_leaf_first
from acme2certifier.acme_srv.helpers.global_variables import CONFIGURATION_ERROR_DETAIL

INVALID_FILE_PATH_ERROR = "Invalid file path"


def _validate_binary_path(file_name, for_write=False):
    """validate path before filesystem access"""
    if not file_name or not isinstance(file_name, str):
        raise ValueError(INVALID_FILE_PATH_ERROR)

    if "\x00" in file_name:
        raise ValueError(INVALID_FILE_PATH_ERROR)

    normalized = os.path.normpath(file_name)
    if not os.path.isabs(file_name) and (
        normalized == os.pardir or normalized.startswith(os.pardir + os.sep)
    ):
        raise ValueError("Path traversal detected")

    candidate = os.path.realpath(os.path.abspath(file_name))

    if for_write:
        target_dir = os.path.dirname(candidate) or os.getcwd()
        if not os.path.isdir(target_dir):
            raise ValueError("Target directory does not exist")
    else:
        file_exists = os.path.isfile(candidate) or (
            os.path.exists(candidate) and not os.path.isdir(candidate)
        )
        if not file_exists:
            raise ValueError("Input file does not exist")

    return candidate


def _sanitize_config_file_path(file_name):
    """sanitize configured file path before filesystem access"""
    if not file_name or not isinstance(file_name, str):
        raise ValueError(INVALID_FILE_PATH_ERROR)

    if "\x00" in file_name:
        raise ValueError(INVALID_FILE_PATH_ERROR)

    normalized = os.path.normpath(file_name)
    if not os.path.isabs(file_name) and (
        normalized == os.pardir or normalized.startswith(os.pardir + os.sep)
    ):
        raise ValueError("Path traversal detected")

    return os.path.realpath(os.path.abspath(file_name))


def binary_read(logger, file_name):
    """dump filename in binary format"""
    logger.debug("read_binary(%s)", file_name)
    safe_file_name = _validate_binary_path(file_name)
    # dump csr into file
    with open(safe_file_name, "rb") as reader:
        content = reader.read()

    return content


def binary_write(logger, file_name, content):
    """dump filename in binary format"""
    logger.debug("write_binary(%s)", file_name)
    safe_file_name = _validate_binary_path(file_name, for_write=True)

    # dump csr into file
    with open(safe_file_name, "wb") as writer:
        writer.write(content)


class CAhandler(object):
    """pkcs7 soap ca handler"""

    def __init__(self, _debug=None, logger=None):
        self.logger = logger
        self.soap_srv = None
        self.profilename = None
        self.password = None
        self.signing_cert = None
        self.signing_key = None
        self.ca_bundle = True
        self.email = None
        self.signing_script_dic = {}

    def __enter__(self):
        """Makes CAhandler a Context Manager"""
        if not self.soap_srv:
            self._config_load()
        return self

    def __exit__(self, *args):
        """cose the connection at the end of the context"""

    def _script_config_load(self, config_dic):
        """load configuriation options for external signing script"""
        self.logger.debug("CAhandler._script_config_load()")

        parameters_dic = {
            "signing_script": 0,
            "signing_user": 0,
            "signing_alias": 1,
            "signing_csr_path": 1,
            "signing_config_variant": 1,
            "signing_sleep_timer": 0,
            "signing_interpreter": 0,
        }
        for ele, value in parameters_dic.items():
            if ele in config_dic["CAhandler"]:
                self.signing_script_dic[ele] = config_dic["CAhandler"][ele]
            else:
                if value:
                    self.logger.error(
                        "%s option is missing in configuration file.",
                        ele,
                    )

    def _sanitize_signing_path(self, path_value, err_msg):
        """sanitize configured signing path and log validation issues"""
        try:
            return _sanitize_config_file_path(path_value)
        except ValueError as err:
            self.logger.error(err_msg, err)
            return None

    def _validated_signing_file_path(
        self, path_value, invalid_err_msg, missing_err_msg
    ):
        """sanitize and validate a configured file path before read access"""
        sanitized_path = self._sanitize_signing_path(path_value, invalid_err_msg)
        if not sanitized_path:
            return None

        try:
            return _validate_binary_path(sanitized_path)
        except ValueError as err:
            if str(err) == "Input file does not exist":
                self.logger.error(missing_err_msg, path_value)
            else:
                self.logger.error(invalid_err_msg, err)
            return None

    def _signing_cert_load(self, config_dic):
        """load signing certificate from configured path"""
        if "signing_cert" not in config_dic["CAhandler"]:
            self.logger.error(
                "Signing certificate option is missing in configuration file."
            )
            return

        cert_path_raw = config_dic["CAhandler"]["signing_cert"]
        cert_path = self._validated_signing_file_path(
            cert_path_raw,
            "Invalid signing certificate path: %s",
            "Signing certificate file not found: %s",
        )
        if not cert_path:
            return

        with open(cert_path, "rb") as open_file:
            self.signing_cert = x509.load_pem_x509_certificate(
                open_file.read(), default_backend()
            )

    def _signing_key_load(self, config_dic):
        """load signing key from configured path"""
        if "signing_key" not in config_dic["CAhandler"]:
            self.logger.error("Signing key option is missing in configuration file.")
            return

        key_path_raw = config_dic["CAhandler"]["signing_key"]
        key_path = self._validated_signing_file_path(
            key_path_raw,
            "Invalid signing key path: %s",
            "Signing key file not found: %s",
        )
        if not key_path:
            return

        with open(key_path, "rb") as open_file:
            self.signing_key = serialization.load_pem_private_key(
                open_file.read(),
                password=self.password,
                backend=default_backend(),
            )

    def _self_signing_config_load(self, config_dic):
        """load configuriation options for self signing"""
        self.logger.debug("CAhandler._self_signing_config_load()")

        self._signing_cert_load(config_dic)

        if "password" in config_dic["CAhandler"]:
            self.password = convert_string_to_byte(config_dic["CAhandler"]["password"])

        self._signing_key_load(config_dic)

    def _global_config_load(self, config_dic):
        """load configuriation options for external signing script"""
        self.logger.debug("CAhandler._global_config_load()")

        if "soap_srv" in config_dic["CAhandler"]:
            self.soap_srv = config_dic["CAhandler"]["soap_srv"]
        else:
            self.logger.error(
                "SOAP server URL (soap_srv) is missing in configuration file."
            )

        self.ca_bundle = config_ca_bundle_load(
            self.logger, config_dic, current=self.ca_bundle
        )
        if self.ca_bundle is False:
            self.logger.warning("SOAP server certificate validation is disabled.")

        if "profilename" in config_dic["CAhandler"]:
            self.profilename = config_dic["CAhandler"]["profilename"]
        else:
            self.logger.error(
                "Profile name (profilename) is missing in configuration file."
            )

        if "email" in config_dic["CAhandler"]:
            self.email = config_dic["CAhandler"]["email"]
        else:
            self.logger.error("Email option is missing in configuration file.")

    def _config_load(self):
        # pylint: disable=R0912
        """ " load config from file"""
        self.logger.debug("CAhandler._config_load()")

        config_dic = load_config(self.logger, "CAhandler")

        if "CAhandler" in config_dic:

            # load global options needed for both configurations
            self._global_config_load(config_dic)

            if "signing_script" in config_dic["CAhandler"]:
                self.logger.debug(
                    "CAhandler._config_load(): CSR-signing by external script"
                )
                self._script_config_load(config_dic)
            else:
                self.logger.debug("CAhandler._config_load(): CSR-signing by CA handler")
                self._self_signing_config_load(config_dic)

        else:
            self.logger.error("CAhandler section is missing in configuration file.")

        self.logger.debug("CAhandler._config_load() ended")

    def _cert_decode(self, cert):
        self.logger.debug("CAhandler._cert_decode()")
        return decoder.decode(  # NOSONAR
            cert.public_bytes(serialization.Encoding.DER),
            asn1Spec=rfc2315.Certificate(),
        )

    def _sign(self, key, payload):
        """Signs the payload with the specified key"""

        signature_algorithm = rfc2314.AlgorithmIdentifier()

        if isinstance(key, rsa.RSAPrivateKey):
            # sha256WithRSAEncryption. MUST have ASN.1 NULL in the parameters field
            signature_algorithm.setComponentByName(
                "algorithm", (1, 2, 840, 113549, 1, 1, 11)
            )
            signature_algorithm.setComponentByName("parameters", "\x05\x00")
            signature = key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
        elif isinstance(key, ec.EllipticCurvePrivateKey):
            # ecdsaWithSHA256. MUST omit the parameters field
            signature_algorithm.setComponentByName(
                "algorithm", (1, 2, 840, 10045, 4, 3, 2)
            )
            signature = key.sign(payload, ec.ECDSA(hashes.SHA256()))
        else:
            signature = None
            signature_algorithm = None

        return signature, signature_algorithm

    def _pkcs7_create(self, cert, csr, private_key):
        """Creates the PKCS7 structure and signs it"""
        self.logger.debug("CAhandler._pkcs7_create()")
        content_info = rfc2315.ContentInfo()
        content_info.setComponentByName("contentType", rfc2315.data)
        content_info.setComponentByName(
            "content", encoder.encode(rfc2315.Data(csr))
        )  # NOSONAR

        issuer_and_serial = rfc2315.IssuerAndSerialNumber()
        issuer_and_serial.setComponentByName(
            "issuer", cert[0]["tbsCertificate"]["issuer"]
        )
        issuer_and_serial.setComponentByName(
            "serialNumber", cert[0]["tbsCertificate"]["serialNumber"]
        )

        raw_signature, _ = self._sign(private_key, csr)
        signature = rfc2314.univ.OctetString(
            hexValue=binascii.hexlify(raw_signature).decode("ascii")
        )

        # Microsoft adds parameters with ASN.1 NULL encoding here,
        # but according to rfc5754 they should be absent:
        # "Implementations MUST generate SHA2 AlgorithmIdentifiers with absent parameters."
        sha2 = rfc2315.AlgorithmIdentifier()
        sha2.setComponentByName("algorithm", (2, 16, 840, 1, 101, 3, 4, 2, 1))

        alg_from_cert = cert[0]["tbsCertificate"]["subjectPublicKeyInfo"]["algorithm"][
            "algorithm"
        ]
        digest_encryption_algorithm = rfc2315.AlgorithmIdentifier()
        digest_encryption_algorithm.setComponentByName("algorithm", alg_from_cert)
        digest_encryption_algorithm.setComponentByName("parameters", "\x05\x00")

        signer_info = rfc2315.SignerInfo()
        signer_info.setComponentByName("version", 1)
        signer_info.setComponentByName("issuerAndSerialNumber", issuer_and_serial)
        signer_info.setComponentByName("digestAlgorithm", sha2)
        signer_info.setComponentByName(
            "digestEncryptionAlgorithm", digest_encryption_algorithm
        )
        signer_info.setComponentByName("encryptedDigest", signature)

        signer_infos = rfc2315.SignerInfos().setComponents(signer_info)

        digest_algorithms = rfc2315.DigestAlgorithmIdentifiers().setComponents(sha2)

        extended_cert_or_cert = rfc2315.ExtendedCertificateOrCertificate()
        extended_cert_or_cert.setComponentByName("certificate", cert[0])

        extended_certs_and_cert = rfc2315.ExtendedCertificatesAndCertificates().subtype(
            implicitTag=rfc2315.tag.Tag(
                rfc2315.tag.tagClassContext, rfc2315.tag.tagFormatConstructed, 0
            )
        )
        extended_certs_and_cert.setComponents(extended_cert_or_cert)

        signed_data = rfc2315.SignedData()
        signed_data.setComponentByName("version", 1)
        signed_data.setComponentByName("digestAlgorithms", digest_algorithms)
        signed_data.setComponentByName("contentInfo", content_info)
        signed_data.setComponentByName("certificates", extended_certs_and_cert)
        signed_data.setComponentByName("signerInfos", signer_infos)

        outer_content_info = rfc2315.ContentInfo()
        outer_content_info.setComponentByName("contentType", rfc2315.signedData)
        outer_content_info.setComponentByName(
            "content", encoder.encode(signed_data)
        )  # NOSONAR

        error = None
        self.logger.debug("CAhandler._pkcs7_create() ended")
        return (error, encoder.encode(outer_content_info))  # NOSONAR

    def _soaprequest_build(self, pkcs7):
        """build soap request payload"""
        self.logger.debug("CAhandler._soaprequest_build()")
        data = f"""
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:aur="http://monetplus.cz/services/kb/aurora">
<soapenv:Header/>
<soapenv:Body>
    <aur:RequestCertificate>
        <aur:request>
            <aur:ProfileName>{self.profilename}</aur:ProfileName>
            <aur:CertificateRequestRaw>{pkcs7}</aur:CertificateRequestRaw>
            <aur:Email>{self.email}</aur:Email>
            <aur:ReturnCertificateCaChain>true</aur:ReturnCertificateCaChain>
        </aur:request>
    </aur:RequestCertificate>
</soapenv:Body>
</soapenv:Envelope>
"""
        return data

    def _soaprequest_send(self, payload):
        """forward csr to ca server"""
        self.logger.debug("CAhandler._soaprequest_send()")

        headers = CaseInsensitiveDict()
        headers["Content-Type"] = "application/soap+xml"

        b64_cert_bundle = None
        error = None

        senvelope_field_name = "s:Envelope"
        sbody_field_name = "s:Body"

        try:
            resp = requests.post(
                self.soap_srv,
                headers=headers,
                verify=self.ca_bundle,
                data=payload,
                timeout=20,
            )
            if resp.status_code == 200:
                soap_dic = xmltodict.parse(resp.text)
                try:
                    b64_cert_bundle = soap_dic[senvelope_field_name][sbody_field_name][
                        "RequestCertificateResponse"
                    ]["RequestCertificateResult"]["IssuedCertificate"]
                except Exception:
                    self.logger.error("XML parsing error in SOAP response from CA.")
                    self.logger.debug(
                        "CAhandler._soaprequest_send() xml2dict: %s", resp.text
                    )
                    error = "Parsing error"
            else:
                self.logger.error(
                    "CA server returned HTTP error status: %s",
                    resp.status_code,
                )
                error = "Server error"
                try:
                    soap_dic = xmltodict.parse(resp.text)
                    self.logger.error(
                        "SOAP response contains faultcode: %s",
                        soap_dic[senvelope_field_name][sbody_field_name]["s:Fault"][
                            "faultcode"
                        ],
                    )
                    self.logger.error(
                        "SOAP response contains faultstring: %s",
                        soap_dic[senvelope_field_name][sbody_field_name]["s:Fault"][
                            "faultstring"
                        ],
                    )
                except Exception:
                    self.logger.error(
                        "Unknown error while parsing SOAP response from CA."
                    )
                    self.logger.debug(
                        "CAhandler._soaprequest_send() unk: %s", resp.text
                    )

        except Exception as err:
            self.logger.error("SOAP request to CA failed: %s", err)
            error = "Connection error"
            payload = None  # lgtm [py/unused-local-variable]
            resp = None  # lgtm [py/unused-local-variable]

        return (error, b64_cert_bundle)

    def _get_certificate(self, signature_block_file):
        """Extracts a DER certificate from JAR Signature's "Signature Block File".

        :param signature_block_file: file bytes (as string) representing the
        certificate, as read directly out of the APK/ZIP

        :return: A binary representation of the certificate's public key,
        or None in case of error

        """
        content = decoder.decode(signature_block_file, asn1Spec=rfc2315.ContentInfo())[
            0
        ]  # NOSONAR
        if (
            content.getComponentByName("contentType") != rfc2315.signedData
        ):  # pragma: no cover
            return None  # pragma: no cover
        content = decoder.decode(
            content.getComponentByName("content"), asn1Spec=rfc2315.SignedData()
        )[
            0
        ]  # NOSONAR

        cert_list = []
        for cert in content.getComponentByName("certificates"):
            cert_obj = x509.load_der_x509_certificate(
                encoder.encode(cert), default_backend()
            )  # NOSONAR
            cert_pem = cert_obj.public_bytes(serialization.Encoding.PEM)
            cert_list.append(convert_byte_to_string(cert_pem))

        return cert_list

    def _certraw_get(self, pem_data):
        """get raw certificate as required by a2c"""
        self.logger.debug("CAhandler._certraw_get()")

        cert = x509.load_pem_x509_certificate(
            convert_string_to_byte(pem_data), default_backend()
        )
        # DER cert
        cert_val = cert.public_bytes(serialization.Encoding.DER)

        return b64_encode(self.logger, cert_val)

    def _pkcs7_signing_config_verify(self):
        """verify external signing configuration"""
        self.logger.debug("CAhandler._pkcs7_signing_config_verify")

        error = None
        signing_parameters = [
            "signing_script",
            "signing_alias",
            "signing_csr_path",
            "signing_config_variant",
        ]

        for ele in signing_parameters:
            if ele not in self.signing_script_dic:
                error = f"signing config incomplete: option {ele} is missing"
                break
            if ele == "signing_csr_path":
                if not os.path.isdir(self.signing_script_dic[ele]):
                    error = (
                        f"signing_csr_path {ele} does not exist or is not a directory"
                    )
                    break

        self.logger.debug(
            "CAhandler._pkcs7_signing_config_verify() returned with %s", error
        )
        return error

    def _signing_command_build(self, csr_unsigned, csr_signed):
        """build signing command"""
        self.logger.debug("CAhandler._signing_command_build(%s)", csr_unsigned)

        if "signing_script" in self.signing_script_dic:
            if "signing_user" in self.signing_script_dic:
                cmd_list = ["sudo", self.signing_script_dic["signing_user"]]
            else:
                cmd_list = []

            if "signing_interpreter" in self.signing_script_dic:
                cmd_list.append(self.signing_script_dic["signing_interpreter"])

            # build command
            cmd_list.append(self.signing_script_dic["signing_script"])
            cmd_list.extend([csr_unsigned, csr_signed])
            if (
                "signing_alias" in self.signing_script_dic
                and "signing_config_variant" in self.signing_script_dic
            ):
                cmd_list.extend(
                    [
                        self.signing_script_dic["signing_alias"],
                        self.signing_script_dic["signing_config_variant"],
                    ]
                )
        else:
            cmd_list = []

        self.logger.debug(
            "CAhandler._signing_command_build() ended with: %s", " ".join(cmd_list)
        )
        return cmd_list

    def _pkcs7_sign_external(self, csr):
        """sign csr by using an external script"""
        self.logger.debug("CAhandler._pkcs7_sign_external")

        # check external signing configuration
        signing_check = self._pkcs7_signing_config_verify()
        if signing_check:
            self.logger.error(
                "External signing configuration is incomplete: %s", signing_check
            )
            rcode = CONFIGURATION_ERROR_DETAIL
            pkcs7_bundle = None
        else:
            # define temporary filenames
            _fname = generate_random_string(self.logger, 12)
            unsigned_filename = (
                f'{self.signing_script_dic["signing_csr_path"]}/{_fname}.der'
            )
            signed_filename = (
                f'{self.signing_script_dic["signing_csr_path"]}/{_fname}_signed.der'
            )

            # build signing command
            signing_cmd = self._signing_command_build(
                unsigned_filename, signed_filename
            )

            # dump csr to file
            binary_write(self.logger, unsigned_filename, csr)

            # call signing script with parameters
            rcode = subprocess.call(signing_cmd)
            if not rcode:
                pkcs7_bundle = binary_read(self.logger, signed_filename)
            else:
                self.logger.error("Certificate enrollment aborted: %s", rcode)
                pkcs7_bundle = None

            # delete temporary files
            for ele in (unsigned_filename, signed_filename):
                if os.path.isfile(ele):
                    os.remove(ele)
        self.logger.debug(
            "CAhandler._pkcs7_sign_external() ended with error: %s", rcode
        )
        return (rcode, pkcs7_bundle)

    def enroll(self, csr):
        """enroll certificate"""
        self.logger.debug("CAhandler.enroll()")

        cert_bundle = None
        error = None
        cert_raw = None
        poll_indentifier = None

        # convert csr to DER format
        csr_der = b64_decode(self.logger, b64_url_recode(self.logger, csr))

        if self.signing_script_dic:
            # signing by external script
            error, pkcs7_bundle = self._pkcs7_sign_external(csr_der)
        else:
            # create pkcs7 bundle
            decoded_cert = self._cert_decode(self.signing_cert)
            # signing by handler
            error, pkcs7_bundle = self._pkcs7_create(
                decoded_cert, csr_der, self.signing_key
            )

        if not error:
            # build and soap request to be send to ca server
            payload = self._soaprequest_build(b64_encode(self.logger, pkcs7_bundle))
            error, b64_cert_bundle = self._soaprequest_send(payload)
        else:
            self.logger.error("CAhandler.enroll() aborted with error: %s", error)
            b64_cert_bundle = None  # lgtm [py/unused-local-variable]

        if not error and b64_cert_bundle:
            # extract certificates from pkcs7 bundle we got as response
            try:
                certificates = self._get_certificate(
                    b64_decode(self.logger, b64_cert_bundle)
                )
                ordered = csr_leaf_first(certificates or [], csr_der)
            except ValueError as err:
                self.logger.error("Invalid SOAP certificate response: %s", err)
                return "Invalid SOAP certificate response", None, None, None
            cert_bundle = "".join(ordered)
            cert_raw = self._certraw_get(ordered[0])
        else:
            if error:
                self.logger.error(
                    "SOAP request to CA failed: %s",
                    error,
                )
            else:
                self.logger.error(
                    "SOAP request to CA did not return a certificate bundle."
                )

        self.logger.debug("Certificate.enroll() ended")

        return (error, cert_bundle, cert_raw, poll_indentifier)

    def poll(self, _cert_name, poll_identifier, _csr):
        """poll status of pending CSR and download certificates"""
        self.logger.debug("CAhandler.poll()")

        error = None
        cert_bundle = None
        cert_raw = None
        rejected = False

        self.logger.debug("CAhandler.poll() ended")
        return (error, cert_bundle, cert_raw, poll_identifier, rejected)

    def revoke(self, _cert, _rev_reason, _rev_date):
        """revoke certificate"""
        self.logger.debug("CAhandler.revoke()")

        code = 500
        message = "urn:ietf:params:acme:error:serverInternal"
        detail = "Revocation is not supported."

        self.logger.debug("Certificate.revoke() ended")
        return (code, message, detail)

    def trigger(self, _payload):
        """process trigger message and return certificate"""
        self.logger.debug("CAhandler.trigger()")

        error = None
        cert_bundle = None
        cert_raw = None

        self.logger.debug("CAhandler.trigger() ended with error: %s", error)
        return (error, cert_bundle, cert_raw)
