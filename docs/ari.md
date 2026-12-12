<!-- markdownlint-disable MD013 -->

<!-- wiki-title: ACME Renewal Information (ARI) -->
<!-- wiki-category: Features -->

# ACME Renewal Information (ARI)

acme2certifier implements [RFC 9773](https://www.rfc-editor.org/rfc/rfc9773). The directory advertises `renewalInfo`. Clients call `GET /acme/renewal-info/<certid>` for a suggested renewal window and `POST /acme/renewal-info` to report that a certificate was replaced.

Parameter names, types, and defaults are listed under `[Renewalinfo]` in [acme_srv.cfg](acme_srv.md). `acme_srv.cfg` is read when the worker starts. Restart the process after changing it. `renewal_force_file` is the exception: that file is reread when its modification time or size changes.

ARI is pull-based. A client learns about a new window on its next GET. A `Retry-After` value it already cached still delays that poll. Clients that do not implement ARI keep their own renewal schedule.

## Suggested window

For a certificate stored by acme2certifier, the window is built from `issue_uts` and `expire_uts`.

- `start` is `issue_uts` plus `renewalthreshold_pctg` percent of the lifetime. The default percentage is 85.
- `end` is `expire_uts`.
- `renewal_window_duration` (`3d`, `30min`, `3600`, …) caps the length. `end` becomes the earlier of the expiry and `start` plus that duration. Unset means no cap.
- The response `Retry-After` header is `retry_after_timeout` seconds. When the option is unset, the server uses 86400.

`renewalinfo_disable: True` omits `renewalInfo` from the directory. GET and POST on `/acme/renewal-info` return 404.

## Forced renewal

`renewal_force: True` puts the current time inside `suggestedWindow` for every certificate. The window starts about 365 days in the past and ends one day from now. `renewal_window_duration` is ignored while force is active. The certificate's stored expiry is not changed.

Clients that choose a random instant in that window renew on the next poll. Use it for a whole population. Use the force file below when only some certificates should move.

## Per-account overlay

With [EAB profiling](eab_profiling.md) enabled, a kid profile can override `[Renewalinfo]` for certificates issued to that account. The overlay is applied on the ARI request. It does not change enrollment. Accounts without an `eab_kid` keep the global values.

```yaml
keyid_00:
  hmac: "hmac-key"
  renewalinfo:
    renewal_force: true
    renewalthreshold_pctg: 50
    renewal_window_duration: 12h
    retry_after_timeout: 3600
```

Keys that are present replace the global value, including an explicit `renewal_force: false`. Omitted keys stay global. A bad value is logged and that key stays global. The ARI response is still returned.

`renewalinfo_disable`, `renewalinfo_lookup`, and `acme_url` are process-wide. A profile that sets them is logged and ignored.

The section title is matched case-insensitively (`Renewalinfo` and `renewalinfo`). The option names above are lowercase.

## Force file

`renewal_force_file` points at a YAML (`.yml` / `.yaml`) or JSON file. A relative path is resolved from the process working directory, the same way as `EABhandler.key_file`.

```cfg
[Renewalinfo]
renewal_force_file: volume/renewal_force.yml
```

```yaml
serials:
  - "serial=5AF3"
  - "5a:f3:00"
  - "0x05af300"
names:
  - "*.affected.example"
  - "vpn.affected.example"
```

Quote serials. Each serial is compared after stripping an optional `serial=` prefix, spaces, colons, a `0x` prefix, and leading zeros. A hit on the serial stored for the certificate is enough. When that field is empty, the serial in an `aki.serial` ARI URL is used.

A hit on the certificate CN or any DNS SAN is enough. Patterns use the same matching as domain allow lists. `*.affected.example` does not match the apex `affected.example`. An exact name does not match a wildcard SAN `*.affected.example`. A bare `*` is ignored. The certificate is parsed only when `names` is non-empty.

Other top-level keys are logged and ignored. A missing file or an empty list adds no force. The global flag and the kid overlay still apply. A file that cannot be parsed keeps the last good copy, and the ARI request still succeeds.

Precedence for `renewal_force` on one response:

1. Global `[Renewalinfo] renewal_force`.
2. The kid's `renewalinfo.renewal_force`, when that key is present.
3. A serial or name hit in the force file, which turns force on for that certificate.

A force-file hit wins over an EAB `renewal_force: false`. Threshold, window duration, and `retry_after_timeout` come only from the global config and the kid block.

## Upstream renewal info

`[CAhandler] renewalinfo_lookup` asks the upstream ACME server for the window. See the [generic ACME handler](acme_ca.md). The local `Retry-After` value is still sent.

A local force, from the kid block or the force file, replaces `suggestedWindow` and leaves the rest of the upstream document in place. Name matching and the kid overlay need the certificate in the local database. A serial rule can still match from the ARI URL when the stored serial is empty.

## Replaced

`POST /acme/renewal-info` takes `certid` and `replaced`. The account that signs the request must own the certificate. A successful call sets `replaced` on that certificate and does not change the suggested window.
