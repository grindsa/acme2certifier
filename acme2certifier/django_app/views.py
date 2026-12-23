# -*- coding: utf-8 -*-
"""acme app main view"""

from __future__ import unicode_literals, print_function
from functools import wraps
from django.http import HttpResponse, HttpResponseNotFound
from django.utils.html import escape
from django.views.decorators.http import require_http_methods
from acme2certifier.django_app.a2c_response import JsonResponse
from acme2certifier.acme_srv.authorization import Authorization
from acme2certifier.acme_srv.account import Account
from acme2certifier.acme_srv.certificate import Certificate
from acme2certifier.acme_srv.challenge import Challenge
from acme2certifier.acme_srv.directory import Directory
from acme2certifier.acme_srv.helper import (
    get_url,
    log_response,
    acme_get_method_not_allowed_problem,
)
from acme2certifier.acme_srv.helpers.acme_http_boot import (
    acme_request_content_type_check,
    acme_unsupported_media_type_problem,
    boot_acme_http_stack,
)
from acme2certifier.acme_srv.housekeeping import Housekeeping
from acme2certifier.acme_srv.nonce import Nonce
from acme2certifier.acme_srv.order import Order
from acme2certifier.acme_srv.renewalinfo import Renewalinfo
from acme2certifier.acme_srv.trigger import Trigger
from acme2certifier.acme_srv.acmechallenge import Acmechallenge

_STACK = boot_acme_http_stack(log_startup_version=True)
CONFIG = _STACK.config
DEBUG = _STACK.debug
LOGGER = _STACK.logger
TRIGGER_ENDPOINT_ENABLED = _STACK.trigger_endpoint_enabled
HOUSEKEEPING_CLI_ENABLED = _STACK.housekeeping_cli_enabled
LEGACY_ACME_GET = _STACK.legacy_acme_get


def _bind_message_request_url(handler, environ) -> None:
    """Bind Message.check to the absolute HTTP request URL (RFC 8555 §6.4)."""
    handler.message.request_url = get_url(environ, include_path=True)


METHOD_NOT_ALLOWED = "Method Not Allowed"
ERR_DATA_POST = {
    "status": 405,
    "message": METHOD_NOT_ALLOWED,
    "detail": "Wrong request type. Expected POST.",
}
ERR_TRIGGER_DISABLED = {
    "status": 403,
    "message": "Unauthorized",
    "detail": "trigger endpoint disabled",
}
ERR_HOUSEKEEPING_CLI_DISABLED = {
    "status": 403,
    "message": "Unauthorized",
    "detail": "housekeeping CLI endpoint disabled",
}
ERR_RESPONSE_POST = JsonResponse(status=405, data=ERR_DATA_POST)
ERR_RESPONSE_HEAD_GET = JsonResponse(
    status=400,
    data={
        "status": 405,
        "message": METHOD_NOT_ALLOWED,
        "detail": "Wrong request type. Expected HEAD or GET.",
    },
)
ERR_RESPONSE_ACME_GET = JsonResponse(
    status=405, data=acme_get_method_not_allowed_problem()
)
ERR_RESPONSE_ACME_GET["Allow"] = "POST"
ERR_RESPONSE_MEDIA_TYPE = JsonResponse(
    status=415, data=acme_unsupported_media_type_problem()
)


def require_jose_json(view):
    """reject a POST whose media type is not application/jose+json with 415

    RFC 8555 section 6.2 requires that type for JWS requests. A form on a
    third-party web page can submit any other type from the browser of whoever
    opens it, and when address checks stand in for challenge validation the
    address of that browser would count as proof of control.
    """

    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if request.method == "POST" and not acme_request_content_type_check(
            request.META.get("CONTENT_TYPE")
        ):
            return ERR_RESPONSE_MEDIA_TYPE
        return view(request, *args, **kwargs)

    return wrapper


def handle_exception(exc_type, exc_value, exc_traceback):
    """exception handler"""
    print("My Error Information")
    print("Type:", exc_type)
    print("Value:", exc_value)
    print("Traceback:", exc_traceback)


def pretty_request(request):
    """print request details for debugging"""
    headers = ""
    for header, value in request.META.items():
        if not header.startswith("HTTP"):
            continue
        header = "-".join([h.capitalize() for h in header[5:].lower().split("_")])
        headers += f"{header}: {value}\n"

    return (
        f"{request.method} HTTP/1.1\n"
        f'Content-Length: {request.META["CONTENT_LENGTH"]}\n'
        f'Content-Type: {request.META["CONTENT_TYPE"]}\n'
        f"{headers}\n\n"
        f"{request.body}"
    )


@require_http_methods(["GET"])
def directory(request):
    """get directory"""
    with Directory(DEBUG, get_url(request.META), LOGGER, config_dic=CONFIG) as cfg_dir:
        response = cfg_dir.directory_get()
        if "error" in response:
            return JsonResponse(
                status=403,
                data={
                    "status": 403,
                    "message": "Forbidden",
                    "detail": response["error"],
                },
            )
        else:
            return JsonResponse(cfg_dir.directory_get())


@require_jose_json
def newaccount(request):
    """new account"""
    if request.method == "POST":
        with Account(
            DEBUG, get_url(request.META), LOGGER, config_dic=CONFIG
        ) as account:
            _bind_message_request_url(account, request.META)
            response_dic = account.new(request.body)
            # create the response
            response = JsonResponse(
                status=response_dic["code"], data=response_dic["data"]
            )

            # generate additional header elements
            for element in response_dic["header"]:
                response[element] = response_dic["header"][element]

            # logging
            log_response(
                LOGGER,
                request.META["REMOTE_ADDR"],
                request.META["PATH_INFO"],
                response_dic,
            )
            # send response
            return response
    else:
        return ERR_RESPONSE_POST


def newnonce(request):
    """new nonce"""
    if request.method in ["HEAD", "GET"]:
        with Nonce(DEBUG, LOGGER, config_dic=CONFIG) as nonce:
            if request.method == "HEAD":
                response = HttpResponse("")
            else:
                response = HttpResponse(status=204)

            # do housekeeping and expire old nonces
            nonce.expire_nonces()

            # generate nonce
            response["Replay-Nonce"] = nonce.generate_and_add()

            # logging
            log_response(
                LOGGER,
                request.META["REMOTE_ADDR"],
                request.META["PATH_INFO"],
                {"header": {"Replay-Nonce": response["Replay-Nonce"]}},
            )
            # send response
            return response
    else:
        return ERR_RESPONSE_HEAD_GET


@require_http_methods(["GET"])
def servername_get(request):
    """get server name"""
    with Directory(DEBUG, get_url(request.META), LOGGER, config_dic=CONFIG) as cfg_dir:
        return JsonResponse({"server_name": escape(cfg_dir.servername_get())})


@require_http_methods(["POST"])
@require_jose_json
def acct(request):
    """xxxx command"""
    with Account(DEBUG, get_url(request.META), LOGGER, config_dic=CONFIG) as account:
        _bind_message_request_url(account, request.META)
        response_dic = account.parse(request.body)
        # create the response
        response = JsonResponse(status=response_dic["code"], data=response_dic["data"])

        # generate additional header elements
        for element in response_dic["header"]:
            response[element] = response_dic["header"][element]

        # logging
        log_response(
            LOGGER, request.META["REMOTE_ADDR"], request.META["PATH_INFO"], response_dic
        )
        # send response
        return response


@require_jose_json
def neworders(request):
    """new account"""
    if request.method == "POST":
        with Order(DEBUG, get_url(request.META), LOGGER, config_dic=CONFIG) as norder:
            _bind_message_request_url(norder, request.META)
            response_dic = norder.new(request.body)
            # create the response
            response = JsonResponse(
                status=response_dic["code"], data=response_dic["data"]
            )

            # generate additional header elements
            for element in response_dic["header"]:
                response[element] = response_dic["header"][element]

            if "Replay-Nonce" not in response:
                response["Replay-Nonce"] = ""

            # logging
            log_response(
                LOGGER,
                request.META["REMOTE_ADDR"],
                request.META["PATH_INFO"],
                {"header": {"Replay-Nonce": response["Replay-Nonce"]}},
            )
            # send response
            return response
    else:
        return ERR_RESPONSE_POST


@require_jose_json
def authz(request):
    """new-authz command"""
    if request.method == "POST":
        with Authorization(
            DEBUG, get_url(request.META), LOGGER, config_dic=CONFIG
        ) as authorization:
            _bind_message_request_url(authorization, request.META)
            response_dic = authorization.new_post(request.body)
            # create the response
            response = JsonResponse(
                status=response_dic["code"], data=response_dic["data"]
            )

            # generate additional header elements
            for element in response_dic["header"]:
                response[element] = response_dic["header"][element]

            # logging
            log_response(
                LOGGER,
                request.META["REMOTE_ADDR"],
                request.META["PATH_INFO"],
                response_dic,
            )
            # send response
            return response
    elif request.method == "GET":
        if not LEGACY_ACME_GET:
            return ERR_RESPONSE_ACME_GET
        with Authorization(
            DEBUG, get_url(request.META), LOGGER, config_dic=CONFIG
        ) as authorization:
            response_dic = authorization.new_get(request.build_absolute_uri())
            response = JsonResponse(
                status=response_dic["code"], data=response_dic["data"]
            )
            for element in response_dic["header"]:
                response[element] = response_dic["header"][element]
            log_response(
                LOGGER,
                request.META["REMOTE_ADDR"],
                request.META["PATH_INFO"],
                response_dic,
            )
            return response
    else:
        return ERR_RESPONSE_POST


@require_jose_json
def chall(request):
    """challenge command"""
    with Challenge(
        debug=DEBUG,
        srv_name=get_url(request.META),
        source=request.META["REMOTE_ADDR"],
        logger=LOGGER,
        config_dic=CONFIG,
    ) as challenge:
        # pylint: disable=R1705
        if request.method == "POST":
            _bind_message_request_url(challenge, request.META)
            response_dic = challenge.parse(request.body)
            # create the response
            response = JsonResponse(
                status=response_dic["code"], data=response_dic["data"]
            )
            # generate additional header elements
            for element in response_dic["header"]:
                response[element] = response_dic["header"][element]

            # logging
            log_response(
                LOGGER,
                request.META["REMOTE_ADDR"],
                request.META["PATH_INFO"],
                response_dic,
            )
            # send response
            return response
        elif request.method == "GET":
            if not LEGACY_ACME_GET:
                return ERR_RESPONSE_ACME_GET
            response_dic = challenge.get(request.build_absolute_uri())
            # create the response
            response = JsonResponse(
                status=response_dic["code"], data=response_dic["data"]
            )

            # send response
            return response
        else:
            return ERR_RESPONSE_POST


@require_jose_json
def order(request):
    """order request"""
    if request.method == "POST":
        with Order(DEBUG, get_url(request.META), LOGGER, config_dic=CONFIG) as eorder:
            _bind_message_request_url(eorder, request.META)
            response_dic = eorder.parse(request.body, request.META)
            # create the response
            response = JsonResponse(
                status=response_dic["code"], data=response_dic["data"]
            )
            # generate additional header elements
            for element in response_dic["header"]:
                response[element] = response_dic["header"][element]

            # logging
            log_response(
                LOGGER,
                request.META["REMOTE_ADDR"],
                request.META["PATH_INFO"],
                response_dic,
            )
            # send response
            return response
    else:
        return ERR_RESPONSE_POST


@require_jose_json
def cert(request):
    """cert request"""
    if request.method in ("POST", "GET"):
        with Certificate(
            DEBUG, get_url(request.META), LOGGER, config_dic=CONFIG
        ) as certificate:
            if request.method == "POST":
                _bind_message_request_url(certificate, request.META)
                response_dic = certificate.new_post(request.body)
            else:
                response_dic = certificate.new_get(request.build_absolute_uri())

            # create the response
            if response_dic["code"] == 200:
                response = HttpResponse(response_dic["data"])
                # generate additional header elements
                for element in response_dic["header"]:
                    response[element] = response_dic["header"][element]
            else:
                response = HttpResponse(status=response_dic["code"])

            # logging
            log_response(
                LOGGER,
                request.META["REMOTE_ADDR"],
                request.META["PATH_INFO"],
                response_dic,
            )
            # send response
            return response

    else:
        return ERR_RESPONSE_POST


@require_jose_json
def revokecert(request):
    """cert revocation"""
    if request.method == "POST":
        with Certificate(
            DEBUG, get_url(request.META), LOGGER, config_dic=CONFIG
        ) as certificate:
            _bind_message_request_url(certificate, request.META)
            response_dic = certificate.revoke(request.body)
            # create the response
            if "data" in response_dic:
                response = JsonResponse(
                    status=response_dic["code"], data=response_dic["data"]
                )
            else:
                response = HttpResponse(status=response_dic["code"])

            # generate additional header elements
            for element in response_dic["header"]:
                response[element] = response_dic["header"][element]

            # logging
            log_response(
                LOGGER,
                request.META["REMOTE_ADDR"],
                request.META["PATH_INFO"],
                response_dic,
            )
            # send response
            return response
    else:
        return ERR_RESPONSE_POST


def trigger(request):
    """ca trigger"""
    if request.method == "POST":
        if not TRIGGER_ENDPOINT_ENABLED:
            response_dic = {
                "header": {},
                "code": 403,
                "data": ERR_TRIGGER_DISABLED,
            }
            log_response(
                LOGGER,
                request.META["REMOTE_ADDR"],
                request.META["PATH_INFO"],
                response_dic,
            )
            return JsonResponse(status=403, data=ERR_TRIGGER_DISABLED)
        with Trigger(
            DEBUG, get_url(request.META), LOGGER, config_dic=CONFIG
        ) as trigger_:
            response_dic = trigger_.parse(request.body, headers=request.META)
            # create the response
            if "data" in response_dic:
                response = JsonResponse(
                    status=response_dic["code"], data=response_dic["data"]
                )
            else:
                response = HttpResponse(status=response_dic["code"])

            # generate additional header elements
            for element in response_dic["header"]:
                response[element] = response_dic["header"][element]

            # logging
            log_response(
                LOGGER,
                request.META["REMOTE_ADDR"],
                request.META["PATH_INFO"],
                response_dic,
            )
            # send response
            return response
    else:
        return ERR_RESPONSE_POST


def _copy_acme_headers(response, header_dic):
    """Copy ACME response headers onto a Django response."""
    for element in header_dic or {}:
        response[element] = header_dic[element]
    return response


def _renewalinfo_build_response(method: str, response_dic: dict):
    """Map Renewalinfo handler result to a Django HTTP response."""
    code = response_dic.get("code", 200)
    if code == 200 and method == "GET":
        response = JsonResponse(response_dic["data"])
        return _copy_acme_headers(response, response_dic.get("header"))
    if code >= 400 and response_dic.get("data"):
        response = JsonResponse(status=code, data=response_dic["data"])
        return _copy_acme_headers(response, response_dic.get("header"))
    return HttpResponse(status=code)


def _renewalinfo_dispatch(renewalinfo_, request):
    """Invoke GET get() or POST update() on the Renewalinfo handler."""
    if request.method == "POST":
        _bind_message_request_url(renewalinfo_, request.META)
        return renewalinfo_.update(request.body)
    return renewalinfo_.get(request.build_absolute_uri())


@require_jose_json
def renewalinfo(request):
    """renewal info"""
    if request.method not in ("POST", "GET"):
        return ERR_RESPONSE_POST

    with Renewalinfo(
        DEBUG, get_url(request.META), LOGGER, config_dic=CONFIG
    ) as renewalinfo_:
        response_dic = _renewalinfo_dispatch(renewalinfo_, request)
        response = _renewalinfo_build_response(request.method, response_dic)
        log_response(
            LOGGER,
            request.META["REMOTE_ADDR"],
            request.META["PATH_INFO"],
            response_dic,
        )
        return response


def housekeeping(request):
    """CLI housekeeping endpoint"""
    if request.method == "POST":
        if not HOUSEKEEPING_CLI_ENABLED:
            response_dic = {
                "header": {},
                "code": 403,
                "data": ERR_HOUSEKEEPING_CLI_DISABLED,
            }
            log_response(
                LOGGER,
                request.META["REMOTE_ADDR"],
                request.META["PATH_INFO"],
                response_dic,
            )
            return JsonResponse(status=403, data=ERR_HOUSEKEEPING_CLI_DISABLED)
        with Housekeeping(DEBUG, LOGGER, config_dic=CONFIG) as housekeeping_:
            response_dic = housekeeping_.parse(request.body)
            # create the response
            if "data" in response_dic:
                response = JsonResponse(
                    status=response_dic["code"], data=response_dic["data"], safe=False
                )
            else:
                response = HttpResponse(status=response_dic["code"])

            # generate additional header elements
            for element in response_dic["header"]:
                response[element] = response_dic["header"][element]

            # logging
            log_response(
                LOGGER, request.META["REMOTE_ADDR"], request.META["PATH_INFO"], "****"
            )
            # send response
            return response
    else:
        return JsonResponse(status=405, data=ERR_DATA_POST, safe=False)


@require_http_methods(["GET"])
def acmechallenge_serve(request):
    """serving acme challenges"""
    with Acmechallenge(DEBUG, get_url(request.META), LOGGER) as acmechallenge:
        key_authorization = acmechallenge.lookup(request.META["PATH_INFO"])
        # pylint:  disable=R1705
        if key_authorization:
            return HttpResponse(key_authorization)
        else:
            return HttpResponseNotFound("NOT FOUND")
