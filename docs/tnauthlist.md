<!-- markdownlint-disable MD013 -->

<!-- wiki-title: Support for TNAuthList Identifier and tkauth-01 Challenges -->
<!-- wiki-category: Features -->

# TNAuthList Support

Support for the **TNAuthList** identifier and **tkauth-01** challenges is currently **experimental**, as neither the identifier nor the challenge type has been fully standardized.

> [!WARNING]
> **tkauth-01 validation is not implemented.** acme2certifier does not verify the authority token presented by the client: there is no signature check against a trust anchor and no comparison of the token's `tktype`/`tkvalue` against the requested identifier. Accepting the challenge would therefore authorize any Service Provider Code the client cares to claim.
>
> As a consequence, tkauth-01 challenges are **rejected** and TNAuthList authorizations are marked `invalid`, so enrollment fails. Enabling `tnauthlist_support` alone does not change this; the server logs an error at startup to make that explicit.

## Accepting unverified authority tokens (testing only)

For interoperability testing you can make the server accept **any** authority token without verification by setting the break-glass environment variable for the acme2certifier process (`ACME2CERTIFIER_I_KNOW_THE_RISK=1`). Deployment-specific setup: [Security break-glass gate](security_gate.md).

This is the same acknowledgement used by `nonce_check_disable` and `signature_check_disable`. With it set, every accepted tkauth-01 challenge is logged at `CRITICAL`. **Never set this in production** — it allows any account to obtain certificates asserting authority over telephone number ranges it does not hold.

## Implementation

The current implementation follows these specifications:

- [RFC 9447 - Automated Certificate Management Environment (ACME) Challenges Using an Authority Token](https://www.rfc-editor.org/rfc/rfc9447)
- [RFC 9448 - TNAuthList Profile of Automated Certificate Management Environment (ACME) Authority Token](https://www.rfc-editor.org/rfc/rfc9448.html)
- [ATIS-1000080](https://atis.org/resources/signature-based-handling-of-asserted-information-using-tokens-shaken-governance-model-and-certificate-management-atis-1000080-v002/)

## Enabling TNAuthList Support

By default, TNAuthList support is **disabled**. To enable it, modify the **`Order`** section of the configuration file (`acme_srv.cfg`) and add:

```ini
[Order]
tnauthlist_support: True
```

## ACME Client Support

Currently, **no ACME client** officially supports the TNAuthList extension. However, for testing purposes, I have added support to a modified version of **[acme.sh](https://github.com/grindsa/acme.sh)**. These changes have **not yet been merged** into the main repository.

If you choose to use this modified version, please proceed **at your own risk** and provide feedback.

## Enrolling a Certificate with TNAuthList

To enroll a certificate that includes a **TNAuthList** certificate extension, use the following command:

```sh
acme.sh --server http://<server-name> --issue -d <fqdn>         --tnauth <TN Authorization List> --spctoken <Service Provider Code Token>         --standalone -w /tmp --debug 2 --output-insecure --force --log acme.log
```

`-d` is required by acme.sh because the client uses that name as the certificate home directory. The CSR must not include that DNS name unless it is also an order identifier (mixed order). This client currently overwrites the order to TNAuthList-only, so mixed orders are out of scope: the CSR is nameless and carries the TNAuthList extension.
