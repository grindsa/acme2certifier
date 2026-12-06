<!-- markdownlint-disable MD013 -->

<!-- wiki-title: Experimental ACME dns-persist-01 Challenge Support -->
<!-- wiki-category: Features -->

# Experimental ACME dns-persist-01 Challenge Support

## Overview

This ACME server supports the experimental `dns-persist-01` challenge type, as described in the IETF draft:

- [draft-ietf-acme-dns-persist](https://datatracker.ietf.org/doc/draft-ietf-acme-dns-persist/)

The feature is **not part of the official ACME RFC** and is subject to change as the draft evolves. It is disabled by default and must be explicitly enabled in the configuration.

## Enabling dns-persist-01

To enable support, set in your `[Challenge]` section:

```config
[Challenge]
dns_persist_01_support: True
```

With persist enabled, `GET /directory` advertises under `meta`:

- `issuerDomainNames` — names clients put in persistent TXT `issuer` fields
- `accountHashPrefix` — absolute URI prefix for draft-03 hashed `accounturi` values

### issuerDomainNames

Configure explicitly under `[Directory]`, or omit and let the server derive from `caaidentities`:

```config
[Directory]
caaidentities: ["ca.example", "ca2.example"]
# optional; if unset, the first 10 caaidentities entries are used
issuer_domain_names: ["ca.example"]
```

Rules when `dns_persist_01_support` is `True`:

- At least one of `issuer_domain_names` or `caaidentities` must be set (otherwise persist is disabled).
- If both are set, every `issuer_domain_names` entry must be in `caaidentities` (same normalization: lowercase A-label, no trailing dot).
- `issuer_domain_names` is capped at 10 entries.

### accountHashPrefix

Optional path **segment** only (default `account-hash`). Do not put a host or full URL here — those come from `DEFAULT.server_name` and `Directory.url_prefix`.

```config
[Challenge]
dns_persist_account_hash_prefix: account-hash
```

The advertised value is always:

`{server_name}{url_prefix}/acme/{segment}/`

Examples:

- empty `url_prefix` → `https://acme.example/acme/account-hash/`
- `url_prefix=/foo` → `https://acme.example/foo/acme/account-hash/`

Surrounding whitespace and `/` on the segment are stripped. Values that look like a URL (`://`), contain extra path segments, or include `?` `#` `@` / spaces disable dns-persist with an error log. This prefix is a comparison namespace for hashed account URIs; the CA need not serve it over HTTP.

## Challenge object

Pending `dns-persist-01` challenges use the same resolved `issuerDomainNames` list as directory `meta` (not raw `caaidentities`).

`[Challenge] dns_persist_draft01_fallback` (default `True`) gates both validation and challenge JSON:

**Compat on (`True`):**

- `issuerDomainNames` — camelCase (draft-03)
- `issuer-domain-names` — kebab-case (draft-01), same list
- `accounturi` — plaintext ACME account URL (draft-01 clients)

**Compat off (`False`):**

- `issuerDomainNames` only (no kebab, no challenge `accounturi`)

## Validation order

At `_validation-persist.<R>`, the CA:

1. Tries **draft-03 hashed** `accounturi` values first (`{accountHashPrefix}sha-256/<digest>`).
2. If no hash match and `dns_persist_draft01_fallback` is `True`, accepts **draft-01 plaintext** account URL.
3. If fallback is `False`, plaintext TXT values are ignored.

The digest is `SHA-256(length_of_domain ‖ domain_name ‖ key ‖ account_URL)` with `domain_name` = `R` or `*` (opt-out). Issuer match uses Simple String Comparison (no case-fold).

```config
[Challenge]
dns_persist_draft01_fallback: True
```

## Wildcard Policy Control

By default, wildcard and subdomain authorization via `policy=wildcard` is **disabled**. To enable it, set:

```config
[Challenge]
dns_persist_allow_policy_wildcard: True
```

This allows a single TXT record with `policy=wildcard` to authorize issuance for both the base domain and wildcard certificates (e.g., `acme.foo.bar` and `*.acme.foo.bar`).

## Just-In-Time (JIT) Validation

When `dns_persist_jit_validation` is enabled in the `[Challenge]` section, the server will attempt to validate a dns-persist-01 authorization immediately at authorization creation time:

- If a valid `_validation-persist.<domain>` TXT record is found and matches the requesting account, the authorization is returned as `valid` immediately (no challenge required).
- If no valid record is found, the normal challenge flow is used and the client must complete the dns-persist-01 challenge as usual.
- No ACME error is returned for JIT failure; fallback is transparent to the client.

This feature is experimental and should be used with care. It is useful for automation scenarios where DNS records are managed out-of-band and can be trusted to remain accurate.

**Configuration:**

```config
[Challenge]
dns_persist_jit_validation: True
```

**Security note:** JIT validation does not bypass any account or issuer checks. All security tradeoffs of dns-persist-01 still apply.

**See also:** [draft-ietf-acme-dns-persist §4.4](https://datatracker.ietf.org/doc/draft-ietf-acme-dns-persist/)

## Security Tradeoffs

Persistent DNS records are powerful: anyone who can set or modify them can authorize certificate issuance for the covered domains. Hence, use only in controlled environments or for specific automation scenarios.

**dns-persist-01 is less restrictive than dns-01**:

- **Persistence**: Authorization can be granted by a long-lived DNS TXT record, not just a short-lived challenge.
- **Scope Expansion**: With `policy=wildcard`, a single record can authorize many names (wildcard and subdomains), increasing risk if the record is compromised or not properly managed.
- **No automatic expiry**: Unless `persistUntil` is set, authorizations may remain valid indefinitely.
- **No proof of control freshness**: Unlike `dns-01`, there is no guarantee the party requesting the certificate currently controls the DNS zone.

**Enabling wildcard support further increases risk:**

- A single TXT record can enable issuance for all subdomains under a base domain.
- If an attacker can set or persistently control the TXT record, they can obtain wildcard certificates for the entire domain tree.

## Status

This feature is **experimental** and intended for testing, research, and closed/private deployments. Feedback and real-world experience are welcome.
