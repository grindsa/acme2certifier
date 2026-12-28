<!-- markdownlint-disable  MD013 -->

<!-- wiki-title: Enrollment profiling via external account binding -->
<!-- wiki-category: Features -->

# Enrollment profiling via external account binding

Starting with version 0.34 acme2certifier supports the configuration of account specific enrollment configuration. Depending on the handler to be used the feature allows the definition of individual authentication credentials, enrollment profiles or certificate authorities.

When [multi-CAhandler mode](multi_cahandler.md) is enabled, a kid-level `cahandler_name` selects which registered handler serves that account (see the multi-handler doc for precedence vs `profile_cahandler` and domain routing).

Currently the following ca-handlers have been modified and support this feature:

- [generic ACME](acme_ca.md)
- [Digicert](digicert.md)
- [EJBCA](ejbca.md)
- [HARICA CertManager](harica.md)
- [Insta ActiveCMS](asa.md)
- [Insta certifier/NetGuard Certificate manager](certifier.md)
- [Microsoft Certificate Enrollment Web Services](mscertsrv.md)
- [Microsoft CEP/CES (MS-XCEP / MS-WSTEP)](mscepces.md)
- [Microsoft ICertPassage Remote Protocol (MS-ICPR) via SMB/DCE-RPC](msicpr.md)
- [OpenXPKI](openxpki.md)
- [Vault](vault.md)
- [XCA](xca.md)

In case you need support for a different ca-handler feel free to open an [issue](https://github.com/grindsa/acme2certifier/issues/new).

## Configuration

This feature requires [external account binding](eab.md) to be enabled and a specific EAB-handler to be configured.

```cfg
[EABhandler]
eab_handler_module: acme2certifier.eabhandlers.kid_profile_handler
key_file: volume/kid_profiles.json
eab_profiling: True
```

Profiles can also be stored in HashiCorp Vault or OpenBao via the [HashiCorp Vault / OpenBao EAB Handler](eab_hashicorp_vault.md) (`eab_handler_module: acme2certifier.eabhandlers.hashicorp_vault_handler`) instead of a local `key_file`.

The `key_file` allows the specification enrollment parameters per (external) acme-account. Main identifier is the key_id to be used during account registration. Any parameter used in the \[CAhandler\] configuration section of a handler can be customized. Starting from acme2certifier v0.38 challenge validation can be disabled for a specific eab-user.

Below is an example configuration to be used for [Insta Certifier](certifier.md) with some explanation:

```json
{
  "keyid_00": {
    "hmac": "hmac-key",
    "cahandler": {
      "profile_id": "profile_1",
      "allowed_domainlist": ["*.example.com", "*.example.org", "*.example.fi"],
      "ca_name": "non_default_ca",
      "api_user": "non_default_api_user",
      "api_password": "api_password"
    }
  },
  "keyid_01": {
    "hmac": "hmac-key",
    "cahandler": {
      "profile_id": ["profile_1", "profile_2", "profile_3"],
      "allowed_domainlist": ["*.example.fi", "*.acme"]
    },
    "challenge": {
      "challenge_validation_disable": "True"
    }
  },
  "keyid_02": {
    "hmac": "hmac-key",
    "order": {
      "profiles_check_disable": "True",
      "allow_shortname_from_fqdn": true,
      "allow_shortname_without_challenge_validation": true,
      "shortname_denylist": ["mail", "vpn", "www"]
    },
    "challenge": {
      "challenge_validation_disable": "True",
      "foward_address_check": "True",
      "reverse_address_check": "True",
      "fcrdns_check_disable": "False"
    }
  },
  "keyid_03": {
  "hmac": "hmac-key",
  "authorization": {
    "prevalidated_domainlist": ["www.example.fi", "*.acme"]
  },
  "keyid_04": {
    "hmac": "hmac-key",
    "challenge": {
      "http_01_support": "False",
      "tls_alpn_01_support": "False"
    }
  }
}
```

- ACME accounts created with keyid "keyid_00" will always use profile-id "profile_1" and specific api-user credentials for enrollment from certificate authority "non_default_ca". Further, the SANs/Common Names to be used in enrollment requests are restricted to the domains "example.com", "example.org" and "example.fi".
- ACME accounts created with keyid "keyid_01" and can specify 3 different profile_ids by using the [header_info feature](header_info.md). Enrollment requests having other profile_ids will be rejected. In case no profile_id get specified the first profile_id in the list ("profile_1") will be used. SAN/CNs to be used are restricted to "example.fi" and ".local" All other enrollment parameters will be taken from acme_srv.cfg. Furthermore the challenge validation got disabled for this user which means that acme2certifier will accept any CN/SAN matching the pattern "*.example.fi" or "*.acme".
- ACME accounts created with keyid "keyid_02" do not have any special enrollment configuration as all parameters will be taken from the \[CAhandler\] section in ´acme_srv.cfg´. Furthermore, challenge validation got disabled, ACME profile-name validation is skipped (`order.profiles_check_disable`), shortname-from-FQDN is enabled for that kid (`order.allow_shortname_from_fqdn` with optional `order.shortname_denylist`, and `order.allow_shortname_without_challenge_validation` which still requires `ACME2CERTIFIER_I_KNOW_THE_RISK=1` — see [Security break-glass gate](security_gate.md)), and both forward and reverse address checking gets activated.
- ACME accounts created with keyid "keyid_03" can use the [pre-validation domainlist](identifier_prevalidation.md) feature to enroll certificates for `www.example.fi` and `*.acme` without challenge-validation
- ACME accounts created with keyid "keyid_04" are restricted to [dns-01](https://tools.ietf.org/html/rfc8555#section-8.4) challenges only (`http_01_support` and `tls_alpn_01_support` disabled in the EAB profile), regardless of global `[Challenge]` settings

Starting from v0.36 acme2certifier does support profile configuration in yaml format. Below a configuration example providing the same level of functionality as the above JSON configuration

```yaml
---
keyid_00:
  hmac: "hmac-key"
  cahandler:
    profile_id: "profile_1"
    allowed_domainlist:
    - "*.example.com"
    - "*.example.org"
    - "*.example.fi"
    ca_name: "non_default_ca"
    api_user: "non_default_api_user"
    api_password: "api_password"

keyid_01:
  hmac: "hmac-key"
  cahandler:
    profile_id:
    - "profile_1"
    - "profile_2"
    - "profile_3"
    allowed_domainlist:
    - "*.example.fi"
    - "*.acme"
  challenge:
    challenge_validation_disable": True

keyid_02:
  hmac: "hmac-key"
  order:
    profiles_check_disable: True
    allow_shortname_from_fqdn: True
    allow_shortname_without_challenge_validation: True
    shortname_denylist:
    - mail
    - vpn
    - www
  challenge:
    challenge_validation_disable: True
    forward_address_check: True
    reverse_address_check: True
    fcrdns_check_disable: False

keyid_03:
  hmac: "hmac-key"
  authorization:
    prevalidated_domainlist:
    - "www.example.fi"
    - "*.acme"
keyid_04:
  hmac: "hmac-key"
  challenge:
    http_01_support: False
    tls_alpn_01_support: False
```

An optional desktop helper to create and edit `kid_profiles` YAML is available in the [a2c-eab-profile-editor](https://github.com/grindsa/a2c-eab-profile-editor) repository.

## Denied and constrained cahandler attributes

EAB profiling applies kid-profile `cahandler` keys onto the selected CA handler instance. A deny-list blocks overrides that would replace handler implementation objects, TLS verification flags, or **executable/script paths**:

- Exact denials include (non-exhaustive) `acme_keypath`, `ca_bundle`, `ssl_verify` / `verify`, `eab_handler`, `eab_profiling`, and `dns_update_script_variables`
- Suffix denials: `*_handler`, `*_module`, `*_bin`, `*_dic`, `*_store`, `*_script`, `*_shell` (covers `dns_update_script`, `acme_sh_script`, `acme_sh_shell`)

Denied keys are ignored with a warning; enrollment continues with the bound `acme_srv.cfg` values.

For the generic ACME CA handler, profile `acme_keyfile` (string or list, including URL-paired lists) is allowed only when the path resolves under the configured `acme_keypath`. Paths outside that directory are ignored with a warning.

**Credentials and endpoints** (`api_user`, `api_password`, `api_host`, `acme_url`, and similar) remain overridable by design so operators can select per-account CA credentials and upstreams without setting process-wide break-glass. A compromised or misconfigured kid profile can still substitute credentials or redirect enrollment traffic. Profile-store integrity and careful review of kid profiles are the control — the same trust model as unbounded EAB prevalidation lists.

## Subject Profiling

Starting from v0.36 the eab-profiling feature can be used to check and white-list the certificate subject DN.

By default, finalize rejects subject attributes other than the Common Name and the subject e-mail attributes (`[Certificate] csr_subject_strict`, see [`docs/acme_srv.md`](acme_srv.md)). A kid profile that contains a `subject` whitelist skips that reject for the enrolling account. The EAB subject check then remains in charge of the listed attributes and their values. A failed profile lookup keeps the strict reject. Handlers that do not run EAB profiling cannot use this exception; set `csr_subject_strict: False` if those deployments must accept extra subject attributes.

Attribute names must follow [RFC3039](https://www.rfc-editor.org/rfc/rfc3039.html#section-3.1.2); every RDN can be white-listed as:

- string - attribute in CSR DN must match this value
- list - attribute in CSR DN must match one of the list entries
- "\*" - any value matches as long as the attribute is present

A repeated attribute is checked value by value. Every value must match that whitelist entry, so `O=Other Org, O=Allowed Org` does not pass a profile that allows only `Allowed Org`. `OU=acme1, OU=acme2` passes when both values are allowed.

The below example configuration will only allow CSR matching the following criteria:

- serial number can be of any value but must be included
- organizationalUnitName must be one of "acme1" or "acme2"
- organizationName must be "acme corp"
- countryName must be "AC"
- additional CSR DN attributes such as localityName or stateOrProvinceName are not allowed

```json
...
{
  "keyid_00": {
    "hmac": "hmac-key",
    "cahandler": {
      "template_name": ["template", "acme"],
      "allowed_domainlist": ["www.example.com", "www.example.org", "*.acme"],
      "subject": {
        "serialNumber": "*",
        "organizationName": "acme corp",
        "organizationalUnitName": ["acme1", "acme2"],
        "countryName": "AC"
       }
    }
  }
}
...
```

## Profile verification

The key file can be checked for consistency with `python3 -m acme2certifier.tools.a2c_eab_chk` .

```bash
 python3 -m acme2certifier.tools.a2c_eab_chk --help
```

```bash
usage: a2c-eab-chk [-h] -c CONFIGFILE [-d] [-v] [-vv] [-k KEYID | -s]

a2c-eab-chk - verify eab keyfile

options:
  -h, --help            show this help message and exit
  -c CONFIGFILE, --configfile CONFIGFILE
                        configfile
  -d, --debug           debug mode
  -v, --verbose         verbose
  -vv, --veryverbose    show enrollment profile
  -k KEYID, --keyid KEYID
                        keyid to filter
  -s, --summary         summary
```

Below is an example output by using the above mentioned keyfile

- show a summary only

```bash
python3 -m acme2certifier.tools.a2c_eab_chk  -c /var/www/acme2certifier/acme_srv/acme_srv.cfg
```

```bash
Summary: 4 entries in kid_file
```

- show keyids and hmac

```bash
 python3 -m acme2certifier.tools.a2c_eab_chk  -c /var/www/acme2certifier/acme_srv/acme_srv.cfg -v
```

```bash
Summary: 4 entries in kid_file
keyid_00: V2VfbmVlZF9hbm90aGVyX3ZlcnkfX2xvbmdfaG1hY190b19jaGVja19lYWJfZm9yX2tleWlkXzAwX2FzX2xlZ29fZW5mb3JjZXNfYW5faG1hY19sb25nZXJfdGhhbl8yNTZfYml0cw
keyid_01: YW5vdXRoZXJfdmVyeV9sb25nX2htYWNfZm9yX2tleWlkXzAxX3doaWNoIHdpbGxfYmUgdXNlZF9kdXJpbmcgcmVncmVzc2lvbg
keyid_02: dGhpc19pc19hX3ZlcnlfbG9uZ19obWFjX3RvX21ha2Vfc3VyZV90aGF0X2l0c19tb3JlX3RoYW5fMjU2X2JpdHM
keyid_03: YW5kX2ZpbmFsbHlfdGhlX2xhc3RfaG1hY19rZXlfd2hpY2hfaXNfbG9uZ2VyX3RoYW5fMjU2X2JpdHNfYW5kX3Nob3VsZF93b3Jr
```

- show profiles

```bash
python3 -m acme2certifier.tools.a2c_eab_chk  -c /var/www/acme2certifier/acme_srv/acme_srv.cfg -vv
```

```bash
Summary: 4 entries in kid_file
keyid_00:
  cahandler:
    allowed_domainlist:
    - www.example.com
    - www.example.org
    - '*.example.fi'
    - '*.bar.local'
    profile_id:
    - '101'
    - '102'
    profile_name:
    - ACME_2
    - ACME
    template_name:
    - TLS_Server
    - acme
  hmac: V2VfbmVlZF9hbm90aGVyX3ZlcnkfX2xvbmdfaG1hY190b19jaGVja19lYWJfZm9yX2tleWlkXzAwX2FzX2xlZ29fZW5mb3JjZXNfYW5faG1hY19sb25nZXJfdGhhbl8yNTZfYml0cw
keyid_01:
  cahandler:
    allowed_domainlist:
    - '*.example.fi'
    - '*.acme'
    - '*.bar.local'
    profile_id: '101'
    profile_name: ACME_2
    template_name: TLS_Server
  hmac: YW5vdXRoZXJfdmVyeV9sb25nX2htYWNfZm9yX2tleWlkXzAxX3doaWNoIHdpbGxfYmUgdXNlZF9kdXJpbmcgcmVncmVzc2lvbg
keyid_02:
  cahandler:
    ca_name: RSA Root CA
  hmac: dGhpc19pc19hX3ZlcnlfbG9uZ19obWFjX3RvX21ha2Vfc3VyZV90aGF0X2l0c19tb3JlX3RoYW5fMjU2X2JpdHM
keyid_03:
  hmac: YW5kX2ZpbmFsbHlfdGhlX2xhc3RfaG1hY19rZXlfd2hpY2hfaXNfbG9uZ2VyX3RoYW5fMjU2X2JpdHNfYW5kX3Nob3VsZF93b3Jr
```

- filter output to a single keyid

```bash
python3 -m acme2certifier.tools.a2c_eab_chk  -c /var/www/acme2certifier/acme_srv/acme_srv.cfg -k keyid_01
```

```bash
Summary: 1 entries in kid_file
keyid_01:
  cahandler:
    allowed_domainlist:
    - '*.example.fi'
    - '*.acme'
    - '*.bar.local'
    profile_id: '101'
    profile_name: ACME_2
    template_name: TLS_Server
  hmac: YW5vdXRoZXJfdmVyeV9sb25nX2htYWNfZm9yX2tleWlkXzAxX3doaWNoIHdpbGxfYmUgdXNlZF9kdXJpbmcgcmVncmVzc2lvbg
```
