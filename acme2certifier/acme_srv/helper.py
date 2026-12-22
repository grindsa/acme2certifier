# -*- coding: utf-8 -*-
# pylint: disable=w0611
"""
Backwards compatibility layer for acme2certifier helper functions.
This file imports all functions from the modular helpers structure
to maintain compatibility with existing code.
"""

# Encoding and base64 operations
from .helpers.encoding import (
    B64_DECODE_ERROR,
    b64decode_pad,
    b64_decode,
    b64_encode,
    b64_url_encode,
    b64_url_recode,
    b64_url_decode,
    b64_wrap,
    build_pem_file,
    convert_byte_to_string,
    convert_string_to_byte,
)

# Certificate operations
from .helpers.certificates import (
    cert_aki_get,
    cert_load,
    cert_dates_get,
    cert_cn_get,
    cert_der2pem,
    cert_issued_by,
    cert_issuer_get,
    cert_pem2der,
    cert_raw_equal,
    cert_pubkey_get,
    cert_san_get,
    cert_bound_names_get,
    cert_ski_get,
    cert_extensions_get,
    cert_tnauthlist_extension_get,
    cert_acme_tls_alpn_extension_ok,
    cert_serial_get,
    pembundle_to_list,
    cert_chain_skip,
    cert_chain_append,
    certid_asn1_get,
    certid_hex_get,
    certid_check,
    pkcs7_to_pem,
)

# CSR operations
from .helpers.csr import (
    csr_load,
    csr_cn_get,
    csr_extra_cn_get,
    csr_subject_email_get,
    csr_subject_cn_only,
    csr_dn_get,
    csr_pubkey_get,
    csr_san_get,
    csr_bound_names_get,
    csr_san_byte_get,
    csr_extensions_get,
    csr_tnauthlist_extension_get,
    csr_ca_extensions_get,
    csr_subject_get,
    csr_cn_lookup,
    csr_unbound_content_get,
    csr_unbound_san_types,
    san_general_names_acme_bound,
    san_list_to_bound_names,
    warn_p256_csr_public_key,
)

# Cryptographic operations
from .helpers.crypto import (
    akp_jwk_supported,
    decode_deserialize,
    decode_message,
    generate_random_string,
    is_ecc_account_jwk,
    is_p256_account_jwk,
    jwk_thumbprint_get,
    sha256_hash,
    sha256_hash_hex,
    signature_check,
    string_sanitize,
    unsupported_jwk_detail,
    warn_p256_account_key,
)

# Date/time utilities
from .helpers.datetime_utils import (
    uts_now,
    uts_to_date_utc,
    date_to_uts_utc,
    date_to_datestr,
    datestr_to_date,
    duration_to_seconds,
)

# Validation functions
from .helpers.validation import (
    dkeys_lower,
    fqdn_in_san_check,
    validate_csr,
    validate_email,
    normalize_email_address,
    validate_identifier,
    validate_ip,
    validate_fqdn,
    ip_validate,
    ipv6_chk,
    cn_validate,
)

# Network operations
from .helpers.network import (
    _fqdn_resolve,
    fqdn_resolve,
    ptr_resolve,
    dns_server_list_load,
    patched_create_connection,
    proxy_check,
    url_get_with_own_dns,
    allowed_gai_family,
    url_get_with_default_dns,
    url_get,
    normalize_resolved_ips,
    filter_http01_target_ips,
    http01_redirect_target_validate,
    url_get_dns_pinned,
    txt_get,
    proxystring_convert,
    servercert_get,
    v6_adjust,
    header_info_get,
    get_url,
    normalize_request_url,
    protected_url_matches_request,
    configured_server_name_get,
    server_name_configuration_validate,
    parse_url,
    encode_url,
    request_operation,
    client_session_apply,
    ca_api_request,
    RedirectCredentialStripSession,
    resolve_request_session,
)

# Configuration
from .helpers.config import (
    config_check,
    config_profile_load,
    config_eab_profile_load,
    config_headerinfo_load,
    config_enroll_config_log_load,
    config_cert_chain_skip_list_load,
    config_cert_chain_append_load,
    config_cert_chain_link_check_load,
    config_cert_chain_append_matching_only_load,
    config_cert_chain_profile_load,
    config_option_load,
    config_kerberos_options_load,
    config_number_load,
    config_ca_bundle_load,
    config_allowed_header_values_load,
    config_allowed_templates_load,
    config_allowed_domainlist_load,
    config_cahandler_allowed_domainlist_load,
    config_allowed_iplist_load,
    config_shortname_denylist_load,
    warn_shortname_without_domainlist,
    config_async_mode_load,
    legacy_acme_get_load,
    challenge_type_configuration_validate,
    tnauthlist_configuration_validate,
    acme_get_method_not_allowed_problem,
    config_proxy_load,
    config_dns_server_list_load,
    config_dryrun_load,
    default_deploy_base_dir,
    default_wsgi_dbfile,
    resolve_config_path,
    load_config,
    load_config_cache_clear,
    load_config_section,
    resolve_config,
    log_loaded_acme_srv_cfg,
    header_info_jsonify,
    header_info_lookup,
    client_parameter_validate,
    profile_lookup,
    cahandler_lookup,
    enrollment_certificate_set,
    enrollment_certificate_reset,
)

# Logging utilities
from .helpers.logging_utils import (
    _logger_nonce_modify,
    _logger_certificate_modify,
    _logger_token_modify,
    _logger_challenges_modify,
    logger_keyauthorization_modify,
    apply_log_levels,
    config_debug_get,
    env_debug_get,
    log_response,
    logger_setup,
    print_debug,
    handle_exception,
)

# Optional OpenTelemetry facade (experimental; NoOp unless configured)
from .helpers.otel import (
    context_attach,
    context_capture,
    counter_add,
    get_trace_context_ids,
    histogram_record,
    http_request_span,
    init_otel,
    install_log_correlation,
    is_otel_enabled,
    mark_http_status,
    set_span_outcome,
    span,
)

# Plugin loaders
from .helpers.plugin_loader import (
    ca_handler_load,
    db_handler_load,
    eab_handler_load,
    hooks_load,
)
from .helpers.cahandler_registry import resolve_default_ca_handler

# Resource ownership
from .helpers.resource_ownership import (
    check_resource_ownership,
    resolve_resource_ownership,
)

# EAB functions
from .helpers.eab import (
    eab_profile_as_bool,
    eab_profile_header_info_check,
    eab_profile_subject_string_check,
    eab_profile_subject_check,
    eab_profile_revocation_check,
    eab_profile_check,
    eab_profile_list_check,
    eab_profile_string_check,
)
from .helpers.eab_profile import (
    chk_san_lists_get,
    cn_add,
    list_regex_check,
    wllist_check,
)

# Domain utilities
from .helpers.domain_utils import (
    encode_domain,
    wildcard_domain_check,
    pattern_check,
    is_domain_whitelisted,
    is_single_label_name,
    is_shortname_denied,
    shortname_covered_by_siblings,
    allowed_domainlist_check,
    sancheck_lists_create,
    is_ip_whitelisted,
)

# General utilities
from .helpers.utils import (
    error_dic_get,
    enrollment_config_log,
    kerberos_kinit_command_resolve,
    radomize_parameter_list,
    handler_config_check,
)
