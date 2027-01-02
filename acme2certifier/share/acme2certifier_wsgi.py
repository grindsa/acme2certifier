#!/usr/bin/python
# -*- coding: utf-8 -*-
# pylint: disable=E0401, R1705
"""wsgi based acme server"""

from __future__ import print_function
import io
import re
import json
import sys
from functools import wraps
from wsgiref.simple_server import make_server, WSGIRequestHandler
from acme2certifier.acme_srv.account import Account
from acme2certifier.acme_srv.acmechallenge import Acmechallenge
from acme2certifier.acme_srv.authorization import Authorization
from acme2certifier.acme_srv.certificate import Certificate
from acme2certifier.acme_srv.challenge import Challenge
from acme2certifier.acme_srv.directory import Directory
from acme2certifier.acme_srv.housekeeping import Housekeeping
from acme2certifier.acme_srv.nonce import Nonce
from acme2certifier.acme_srv.order import Order
from acme2certifier.acme_srv.renewalinfo import Renewalinfo
from acme2certifier.acme_srv.trigger import Trigger
from acme2certifier.acme_srv.helper import (
    get_url,
    log_response,
    config_check,
    acme_get_method_not_allowed_problem,
)
from acme2certifier.acme_srv.helpers.acme_http_boot import (
    CONTENT_TYPE_JSON,
    acme_request_content_type_check,
    acme_response_content_type,
    acme_unsupported_media_type_problem,
    boot_acme_http_stack,
)
from acme2certifier.acme_srv.helpers.otel import (
    acme_traced_request,
    is_otel_enabled,
    jws_trace_body_max_bytes,
    mark_http_status,
)
from acme2certifier.acme_srv.version import __version__

# HTTP reason phrases for ACME status lines (never KeyError on unknown codes).
HTTP_CODE_DIC = {
    200: "OK",
    201: "Created",
    202: "Accepted",
    204: "No Content",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    413: "Content Too Large",
    415: "Unsupported Media Type",
    429: "Too Many Requests",
    500: "Internal Server Error",
}


def http_status_line(code: int) -> str:
    """Build ``{code} {reason}`` without raising on unknown codes."""
    return f"{code} {HTTP_CODE_DIC.get(code, 'Error')}"


def unhandled_exception_response(start_response) -> list:
    """ACME problem + Replay-Nonce for unexpected handler failures."""
    LOGGER.exception("Unhandled exception in ACME request")
    headers = [("Content-Type", CONTENT_TYPE_JSON)]
    try:
        nonce = Nonce(DEBUG, LOGGER, config_dic=CONFIG).generate_and_add()
        headers.append(("Replay-Nonce", nonce))
    except Exception:  # pylint: disable=broad-except
        LOGGER.exception("Failed to issue Replay-Nonce for unhandled error")
    body = json.dumps(
        {
            "type": "urn:ietf:params:acme:error:serverInternal",
            "detail": "Internal Server Error",
            "status": 500,
        },
        indent=2,
    ).encode("utf-8")
    start_response(http_status_line(500), headers)
    return [body]


WRT_ERROR_MSG = json.dumps(
    {
        "status": 405,
        "message": HTTP_CODE_DIC[405],
        "detail": "Wrong request type. Expected POST.",
    },
    indent=2,
).encode("utf-8")
ACME_GET_ERROR_MSG = json.dumps(acme_get_method_not_allowed_problem(), indent=2).encode(
    "utf-8"
)
UNSUPPORTED_MEDIA_TYPE_MSG = json.dumps(
    acme_unsupported_media_type_problem(), indent=2
).encode("utf-8")
REQUEST_TOO_LARGE_MSG = json.dumps(
    {
        "type": "urn:ietf:params:acme:error:malformed",
        "detail": "Request body too large",
        "status": 413,
    },
    indent=2,
).encode("utf-8")
WSGI_INPUT = "wsgi.input"
# Cap on the request body: it is read and decoded in full before nonce and
# signature are verified. ACME requests are a few kB; 1 MiB is nginx's default
# client_max_body_size, which the packaged nginx configuration does not change.
MAX_REQUEST_BODY_SIZE = 1024 * 1024

_STACK = boot_acme_http_stack(log_startup_version=False)
CONFIG = _STACK.config
DEBUG = _STACK.debug
LOGGER = _STACK.logger
LEGACY_ACME_GET = _STACK.legacy_acme_get
TRIGGER_ENDPOINT_ENABLED = _STACK.trigger_endpoint_enabled
HOUSEKEEPING_CLI_ENABLED = _STACK.housekeeping_cli_enabled
URL_PREFIX = CONFIG.get("Directory", "url_prefix", fallback=None)


def err_wrong_request_method(start_response):
    """this is the error response for a wrong request method"""
    start_response(http_status_line(405), [("Content-Type", CONTENT_TYPE_JSON)])


def err_acme_get_not_allowed(start_response):
    """RFC 8555: plain GET on challenge/authz must use POST-as-GET"""
    start_response(
        http_status_line(405),
        [("Content-Type", CONTENT_TYPE_JSON), ("Allow", "POST")],
    )


def err_unsupported_media_type(start_response):
    """RFC 8555: JWS requests have to use the application/jose+json media type"""
    start_response(
        http_status_line(415), [("Content-Type", acme_response_content_type(415))]
    )


def require_jose_json(handler):
    """reject a POST whose media type is not application/jose+json with 415

    RFC 8555 section 6.2 requires that type for JWS requests. A form on a
    third-party web page can submit any other type from the browser of whoever
    opens it, and when address checks stand in for challenge validation the
    address of that browser would count as proof of control.
    """

    @wraps(handler)
    def wrapper(environ, start_response):
        if environ.get("REQUEST_METHOD") == "POST":
            if not acme_request_content_type_check(environ.get("CONTENT_TYPE")):
                err_unsupported_media_type(start_response)
                return [UNSUPPORTED_MEDIA_TYPE_MSG]
        return handler(environ, start_response)

    return wrapper


def handle_exception(exc_type, exc_value, exc_traceback):
    """exception handler"""
    if issubclass(exc_type, KeyboardInterrupt):
        sys.__excepthook__(exc_type, exc_value, exc_traceback)  # pragma: no cover
        return  # pragma: no cover

    LOGGER.exception(
        "Uncaught exception", exc_info=(exc_type, exc_value, exc_traceback)
    )


# examption handling via logger
sys.excepthook = handle_exception


def create_header(response_dic, add_json_header=True):
    """create header"""
    if add_json_header:
        headers = [
            ("Content-Type", acme_response_content_type(response_dic.get("code")))
        ]
    else:
        headers = []

    # enrich header
    if "header" in response_dic:
        for element, value in response_dic["header"].items():
            headers.append((element, value))

    return headers


def get_request_body_size(environ):
    """get size of the request body as announced by the client"""
    try:
        request_body_size = int(environ.get("CONTENT_LENGTH", 0))
    except (TypeError, ValueError):
        request_body_size = 0
    # read() takes a negative size as "everything until EOF" - treat it as empty
    return max(request_body_size, 0)


def get_request_body(environ):
    """get body from request data"""
    request_body_size = get_request_body_size(environ)
    if request_body_size > MAX_REQUEST_BODY_SIZE:
        # too large to buffer: read nothing, application() answers these with 413
        request_body_size = 0
    if WSGI_INPUT in environ:
        request_body = environ[WSGI_INPUT].read(request_body_size)
    else:
        request_body = None
    return request_body


def _bind_message_request_url(handler, environ) -> None:
    """Bind Message.check to the absolute HTTP request URL (RFC 8555 §6.4)."""
    handler.message.request_url = get_url(environ, include_path=True)


@require_jose_json
def acct(environ, start_response):
    """account handling"""
    with Account(DEBUG, get_url(environ), LOGGER, config_dic=CONFIG) as account:
        _bind_message_request_url(account, environ)
        request_body = get_request_body(environ)
        response_dic = account.parse(request_body)

        # create header
        headers = create_header(response_dic)
        start_response(http_status_line(response_dic["code"]), headers)

        # logging
        log_response(LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic)
        return [json.dumps(response_dic["data"]).encode("utf-8")]


def acmechallenge_serve(environ, start_response):
    """directory listing"""
    with Acmechallenge(DEBUG, get_url(environ), LOGGER) as acmechallenge:
        key_authorization = acmechallenge.lookup(environ["PATH_INFO"])
        if not key_authorization:
            key_authorization = "NOT FOUND"
            start_response(http_status_line(404), [("Content-Type", "text/html")])
        else:
            start_response(http_status_line(200), [("Content-Type", "text/html")])
        # logging
        log_response(LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], {})
        return [key_authorization.encode("utf-8")]


@require_jose_json
def authz(environ, start_response):
    """authorization handling"""
    if "REQUEST_METHOD" in environ and environ["REQUEST_METHOD"] == "POST":
        with Authorization(
            DEBUG, get_url(environ), LOGGER, config_dic=CONFIG
        ) as authorization:
            request_body = get_request_body(environ)
            _bind_message_request_url(authorization, environ)
            response_dic = authorization.new_post(request_body)

            # create header
            headers = create_header(response_dic)
            start_response(http_status_line(response_dic["code"]), headers)

            # logging
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )
            return [json.dumps(response_dic["data"]).encode("utf-8")]
    elif "REQUEST_METHOD" in environ and environ["REQUEST_METHOD"] == "GET":
        if not LEGACY_ACME_GET:
            err_acme_get_not_allowed(start_response)
            return [ACME_GET_ERROR_MSG]
        with Authorization(
            DEBUG, get_url(environ), LOGGER, config_dic=CONFIG
        ) as authorization:
            response_dic = authorization.new_get(get_url(environ, True))

            headers = create_header(response_dic)
            start_response(http_status_line(response_dic["code"]), headers)
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )
            return [json.dumps(response_dic["data"]).encode("utf-8")]
    else:
        err_wrong_request_method(start_response)
        return [WRT_ERROR_MSG]


@require_jose_json
def newaccount(environ, start_response):
    """create new account"""
    if environ["REQUEST_METHOD"] == "POST":

        with Account(DEBUG, get_url(environ), LOGGER, config_dic=CONFIG) as account:
            _bind_message_request_url(account, environ)
            request_body = get_request_body(environ)
            response_dic = account.new(request_body)

            # create header
            headers = create_header(response_dic)
            start_response(http_status_line(response_dic["code"]), headers)

            # logging
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )
            return [json.dumps(response_dic["data"]).encode("utf-8")]

    else:
        err_wrong_request_method(start_response)
        return [WRT_ERROR_MSG]


def directory(environ, start_response):
    """directory listing"""
    with Directory(DEBUG, get_url(environ), LOGGER, config_dic=CONFIG) as direct_tory:

        response_dic = direct_tory.directory_get()
        if "error" in response_dic:
            headers = create_header({"code": 403})
            start_response(http_status_line(403), headers)
            return [
                json.dumps(
                    {
                        "status": 403,
                        "message": HTTP_CODE_DIC[403],
                        "detail": response_dic["error"],
                    },
                    indent=2,
                ).encode("utf-8")
            ]
        else:
            headers = create_header({"code": 200})
            start_response("200 OK", headers)
            # logging
            log_response(LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], "")
            return [json.dumps(response_dic, indent=2).encode("utf-8")]


@require_jose_json
def cert(environ, start_response):
    """create new account"""
    with Certificate(DEBUG, get_url(environ), LOGGER, config_dic=CONFIG) as certificate:
        if environ["REQUEST_METHOD"] == "POST":
            _bind_message_request_url(certificate, environ)
            request_body = get_request_body(environ)
            response_dic = certificate.new_post(request_body)
            # create header
            headers = create_header(response_dic, False)
            start_response(http_status_line(response_dic["code"]), headers)

            # logging
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )
            return [response_dic["data"].encode("utf-8")]

        elif environ["REQUEST_METHOD"] == "GET":

            response_dic = certificate.new_get(get_url(environ, True))
            # create header
            headers = create_header(response_dic)
            # create the response
            start_response(http_status_line(response_dic["code"]), headers)

            # logging
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )
            # send response (wsgiref requires bytes)
            data = response_dic["data"]
            if isinstance(data, bytes):
                return [data]
            if isinstance(data, str):
                return [data.encode("utf-8")]
            return [json.dumps(data).encode("utf-8")]

        else:
            err_wrong_request_method(start_response)
            return [WRT_ERROR_MSG]


@require_jose_json
def chall(environ, start_response):
    """create new account"""
    with Challenge(
        debug=DEBUG,
        srv_name=get_url(environ),
        source=environ["REMOTE_ADDR"],
        logger=LOGGER,
        config_dic=CONFIG,
    ) as challenge:
        if environ["REQUEST_METHOD"] == "POST":

            _bind_message_request_url(challenge, environ)
            request_body = get_request_body(environ)
            response_dic = challenge.parse(request_body)

            # create header
            headers = create_header(response_dic)
            start_response(http_status_line(response_dic["code"]), headers)

            # logging
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )
            return [json.dumps(response_dic["data"]).encode("utf-8")]

        elif environ["REQUEST_METHOD"] == "GET":
            if not LEGACY_ACME_GET:
                err_acme_get_not_allowed(start_response)
                return [ACME_GET_ERROR_MSG]

            response_dic = challenge.get(get_url(environ, True))

            # generate header
            headers = [("Content-Type", CONTENT_TYPE_JSON)]
            # create the response
            start_response(http_status_line(response_dic["code"]), headers)

            # logging
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )
            # send response
            return [json.dumps(response_dic["data"]).encode("utf-8")]

        else:
            err_wrong_request_method(start_response)
            return [WRT_ERROR_MSG]


def newnonce(environ, start_response):
    """generate a new nonce"""
    if environ["REQUEST_METHOD"] in ["HEAD", "GET"]:
        nonce = Nonce(DEBUG, LOGGER, config_dic=CONFIG)
        # do housekeeping and expire old nonces
        nonce.expire_nonces()
        headers = [
            ("Content-Type", "text/plain"),
            ("Replay-Nonce", f"{nonce.generate_and_add()}"),
        ]
        status = "200 OK" if environ["REQUEST_METHOD"] == "HEAD" else "204 No content"
        start_response(status, headers)
        return []
    else:
        err_wrong_request_method(start_response)
        return [
            json.dumps(
                {
                    "status": 405,
                    "message": HTTP_CODE_DIC[405],
                    "detail": "Wrong request type. Expected HEAD or GET.",
                },
                indent=2,
            ).encode("utf-8")
        ]


@require_jose_json
def neworders(environ, start_response):
    """generate a new order"""
    if environ["REQUEST_METHOD"] == "POST":
        with Order(DEBUG, get_url(environ), LOGGER, config_dic=CONFIG) as norder:
            _bind_message_request_url(norder, environ)
            request_body = get_request_body(environ)
            response_dic = norder.new(request_body)

            # create header
            headers = create_header(response_dic)
            start_response(http_status_line(response_dic["code"]), headers)

            # logging
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )
            return [json.dumps(response_dic["data"]).encode("utf-8")]

    else:
        err_wrong_request_method(start_response)
        return [WRT_ERROR_MSG]


@require_jose_json
def order(environ, start_response):
    """order_handler"""
    if environ["REQUEST_METHOD"] == "POST":
        with Order(DEBUG, get_url(environ), LOGGER, config_dic=CONFIG) as eorder:
            _bind_message_request_url(eorder, environ)
            request_body = get_request_body(environ)
            response_dic = eorder.parse(request_body, environ)

            # create header
            headers = create_header(response_dic)
            start_response(http_status_line(response_dic["code"]), headers)

            # logging
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )
            return [json.dumps(response_dic["data"]).encode("utf-8")]

    else:
        err_wrong_request_method(start_response)
        return [WRT_ERROR_MSG]


@require_jose_json
def renewalinfo(environ, start_response):
    """renewalinfo handler"""
    with Renewalinfo(
        DEBUG, get_url(environ), LOGGER, config_dic=CONFIG
    ) as renewalinfo_:
        if environ["REQUEST_METHOD"] == "POST":
            _bind_message_request_url(renewalinfo_, environ)
            request_body = get_request_body(environ)
            response_dic = renewalinfo_.update(request_body)
            error_body = response_dic.get("code", 200) >= 400 and "data" in response_dic
            headers = create_header(response_dic, error_body)
            start_response(http_status_line(response_dic["code"]), headers)

            # logging
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )
            if error_body:
                return [json.dumps(response_dic["data"]).encode("utf-8")]
            return []

        elif environ["REQUEST_METHOD"] == "GET":

            response_dic = renewalinfo_.get(get_url(environ, True))
            # create header
            headers = create_header(response_dic)
            # create the response
            start_response(http_status_line(response_dic["code"]), headers)

            # logging
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )

            # send response
            if "data" in response_dic:
                return [json.dumps(response_dic["data"]).encode("utf-8")]
            else:
                return []

        else:
            err_wrong_request_method(start_response)
            return [WRT_ERROR_MSG]


@require_jose_json
def revokecert(environ, start_response):
    """revocation_handler"""
    if environ["REQUEST_METHOD"] == "POST":
        with Certificate(
            DEBUG, get_url(environ), LOGGER, config_dic=CONFIG
        ) as certificate:
            _bind_message_request_url(certificate, environ)
            request_body = get_request_body(environ)
            response_dic = certificate.revoke(request_body)

            # create header
            headers = create_header(response_dic)
            start_response(http_status_line(response_dic["code"]), headers)

            # logging
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )
            if "data" in response_dic:
                return [json.dumps(response_dic["data"]).encode("utf-8")]
            else:
                return []
    else:
        err_wrong_request_method(start_response)
        return [WRT_ERROR_MSG]


def trigger(environ, start_response):
    """ca trigger handler"""
    if environ["REQUEST_METHOD"] == "POST":
        if not TRIGGER_ENDPOINT_ENABLED:
            response_dic = {
                "code": 403,
                "data": {
                    "status": 403,
                    "message": HTTP_CODE_DIC[403],
                    "detail": "trigger endpoint disabled",
                },
            }
            headers = create_header(response_dic)
            start_response(http_status_line(403), headers)
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )
            return [json.dumps(response_dic["data"]).encode("utf-8")]
        with Trigger(DEBUG, get_url(environ), LOGGER, config_dic=CONFIG) as trigger_:
            request_body = get_request_body(environ)
            response_dic = trigger_.parse(request_body, headers=environ)

            # create header
            headers = create_header(response_dic)
            start_response(http_status_line(response_dic["code"]), headers)

            # logging
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )

            if "data" in response_dic:
                return [json.dumps(response_dic["data"]).encode("utf-8")]
            else:
                return []
    else:
        err_wrong_request_method(start_response)
        return [WRT_ERROR_MSG]


def housekeeping(environ, start_response):
    """cli housekeeping handler"""
    if environ["REQUEST_METHOD"] == "POST":
        if not HOUSEKEEPING_CLI_ENABLED:
            response_dic = {
                "code": 403,
                "data": {
                    "status": 403,
                    "message": HTTP_CODE_DIC[403],
                    "detail": "housekeeping CLI endpoint disabled",
                },
            }
            headers = create_header(response_dic)
            start_response(http_status_line(403), headers)
            log_response(
                LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], response_dic
            )
            return [json.dumps(response_dic["data"]).encode("utf-8")]
        with Housekeeping(DEBUG, LOGGER, config_dic=CONFIG) as housekeeping_:
            request_body = get_request_body(environ)
            response_dic = housekeeping_.parse(request_body)

            # create header
            headers = create_header(response_dic)
            start_response(http_status_line(response_dic["code"]), headers)

            # logging
            log_response(LOGGER, environ["REMOTE_ADDR"], environ["PATH_INFO"], "****")

            if "data" in response_dic:
                return [json.dumps(response_dic["data"]).encode("utf-8")]
            else:
                return []
    else:
        err_wrong_request_method(start_response)
        return [WRT_ERROR_MSG]


def not_found(_environ, start_response):
    """called if no URL matches"""
    start_response("404 NOT FOUND", [("Content-Type", "text/plain")])
    return [
        json.dumps(
            {"status": 404, "message": HTTP_CODE_DIC[404], "detail": "Not Found"},
            indent=2,
        ).encode("utf-8")
    ]


def request_too_large(_environ, start_response):
    """called if the request body exceeds MAX_REQUEST_BODY_SIZE"""
    start_response(
        http_status_line(413), [("Content-Type", acme_response_content_type(413))]
    )
    return [REQUEST_TOO_LARGE_MSG]


def redirect(environ, start_response):
    """redirect to directory ressource"""
    if URL_PREFIX:
        start_response("302 Found", [("Location", URL_PREFIX + "/directory")])
    else:
        # redirect to directory
        start_response("302 Found", [("Location", "/directory")])
    return []


# map urls to functions (resource routes require / or end-of-path)
URLS = [
    (r"^$", redirect),
    (r"^acme/acct(/.*)?$", acct),
    (r"^acme/authz(/.*)?$", authz),
    (r"^acme/cert(/.*)?$", cert),
    (r"^acme/chall(/.*)?$", chall),
    (r"^acme/directory$", directory),
    (r"^acme/key-change$", acct),
    (r"^acme/newaccount$", newaccount),
    (r"^acme/newnonce$", newnonce),
    (r"^acme/neworders$", neworders),
    (r"^acme/order(/.*)?$", order),
    (r"^acme/renewal-info(/.*)?$", renewalinfo),
    (r"^acme/revokecert$", revokecert),
    (r"^directory?$", directory),
]

if HOUSEKEEPING_CLI_ENABLED:
    URLS.append((r"^housekeeping(/.*)?$", housekeeping))

if TRIGGER_ENDPOINT_ENABLED:
    URLS.append((r"^trigger(/.*)?$", trigger))

if "CAhandler" in CONFIG and "acme_url" in CONFIG["CAhandler"]:
    URLS.append((r"^.well-known/acme-challenge/", acmechallenge_serve))


# Helper to extract path with prefix
def get_path_with_prefix(environ, config):
    path = environ.get("PATH_INFO") or ""
    # Collapse multiple leading slashes to one
    while path.startswith("//"):
        path = path[1:]
    prefix = ""
    if "Directory" in config and "url_prefix" in config["Directory"]:
        prefix = str(config["Directory"]["url_prefix"]).strip("/")
    if prefix:
        path_ = path.lstrip("/")
        if path_ == prefix:
            return ""
        if path_.startswith(prefix + "/"):
            # Remove the prefix and any leading slashes after
            return path_[len(prefix) :].lstrip("/")
        return path_
    return path.lstrip("/")


def _otel_peek_wsgi_body(environ):
    """Read and restore wsgi.input when OTEL setup-trace chaining is active.

    Skips peek when Content-Length exceeds the JWS tip-parse cap so large
    bodies are not buffered solely for tracing.
    """
    if not is_otel_enabled():
        return b""
    try:
        size = int(environ.get("CONTENT_LENGTH") or 0)
    except (TypeError, ValueError):
        size = 0
    if size <= 0 or WSGI_INPUT not in environ:
        return b""
    if size > jws_trace_body_max_bytes():
        return b""
    data = environ[WSGI_INPUT].read(size)
    environ[WSGI_INPUT] = io.BytesIO(data)
    return data


def application(environ, start_response):
    """The main WSGI application if nothing matches call the not_found function."""

    path = get_path_with_prefix(environ, CONFIG)
    method = environ.get("REQUEST_METHOD", "")
    body = _otel_peek_wsgi_body(environ) if method == "POST" else b""

    with acme_traced_request(method, path, body) as active:

        def _start_response(status, headers, exc_info=None):
            try:
                mark_http_status(active, int(str(status).split()[0]))
            except (TypeError, ValueError, IndexError, AttributeError):
                pass
            if exc_info is None:
                return start_response(status, headers)
            return start_response(status, headers, exc_info)

        try:
            if get_request_body_size(environ) > MAX_REQUEST_BODY_SIZE:
                return request_too_large(environ, _start_response)
            for regex, callback in URLS:
                match = re.search(regex, path)
                if match is not None:
                    environ["myapp.url_args"] = match.groups()
                    return callback(environ, _start_response)
            return not_found(environ, _start_response)
        except Exception:  # pylint: disable=broad-except
            return unhandled_exception_response(_start_response)


def get_handler_cls():
    """my handler to disable name resolution"""
    cls = WSGIRequestHandler

    # disable dns resolution in BaseHTTPServer.py
    class Acme2certiferhandler(cls, object):
        """source: https://review.opendev.org/#/c/79876/9/ceilometer/api/app.py"""

        def address_string(self):
            return self.client_address[0]  # pragma: no cover

    return Acme2certiferhandler


if __name__ == "__main__":

    LOGGER.info("Starting acme2certifier version %s", __version__)  # pragma: no cover

    # check configuration for parameters masked in ""
    config_check(LOGGER, CONFIG)  # pragma: no cover

    SRV = make_server(
        "0.0.0.0", 80, application, handler_class=get_handler_cls()
    )  # pragma: no cover
    SRV.serve_forever()  # pragma: no cover
