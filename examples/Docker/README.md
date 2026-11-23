<!-- markdownlint-disable MD013 -->

<!-- wiki-title: Containerized Installation Using Apache2 or Nginx as Web Server with WSGI or Django -->
<!-- wiki-category: Installation -->

# Containerized Installation Using Apache2 or Nginx as Web Server with WSGI or Django

This is the **fastest and most convenient** way to deploy **acme2certifier**. After installation, **acme2certifier** will run inside a **minimal Ubuntu 26.04 container**, using either **Apache2** or **Nginx** as the web server.

## Persistent Storage

**acme2certifier** requires persistent storage for:

- **Configuration File:** `acme_srv.cfg`
- **Customized CA Handlers or runtime data (files and directories) belonging to CA handlers:** `ca_handler.py`
- **Database:** `acme_srv.db` (in case of WSGI installations)
- **Django migration sets** (in case of Django based deployments)

By default, these files are stored in the **`data/`** folder and mounted inside the container at:

```plaintext
/var/www/acme2certifier/volume
```

The **data folder path** can be modified in [`docker-compose.yml`](https://github.com/grindsa/acme2certifier/blob/master/examples/Docker/docker-compose.yml) to match your setup.

## Database handler selection

Compose builds one image per webserver (`apache2` / `nginx`). Both WSGI and Django stacks are in-image; the entrypoint retargets Apache site conf or uWSGI module and runs the matching bootstrap.

| Setting | `ACME_SRV_DB_HANDLER` |
| --- | --- |
| compose `.env` / `docker run -e` / Hub `apache2`/`nginx` | `wsgi` (default) |
| Hub `*-django` alias | `django` (baked) |

Precedence matches the application:

1. `[DBhandler] handler_module` or `handler` in `acme_srv.cfg` (wins)
1. `ACME_SRV_DB_HANDLER` (compose/env, or image default)
1. default `wsgi`

Switching handlers needs a **container restart**. WSGI → Django data still requires a real migration; see [Migrate WSGI to Django](../../docs/migrate_wsgi_to_django.md).

## Ports

By default, **acme2certifier** exposes its web services on the following ports **inside the container**:

- **HTTP:** Port **80**
- **HTTPS:** Port **443** (optional, enabled if certificate and key are present)

You can map these internal ports to any available ports on your host system using Docker’s port mapping. For example, in `docker-compose.yml`:

```yaml
ports:
  - "22280:80"   # Maps host port 22280 to container port 80 (HTTP)
  - "22443:443"  # Maps host port 22443 to container port 443 (HTTPS)
```

You may also use the default ports:

```yaml
ports:
  - "80:80"
  - "443:443"
```

**Note:**

- The container does **not** expose ports 22280 or 22443 internally; these are just example host ports for mapping.
- HTTPS (port 443) will only be available if both `acme2certifier_cert.pem` and `acme2certifier_key.pem` are present in `/var/www/acme2certifier/volume`.

## Configuration via `.env`

The `.env` file allows customization, including:

- **Web Server:** `apache2` or `nginx` (selects Dockerfile / image name)
- **DB handler:** `ACME_SRV_DB_HANDLER=wsgi` or `django` (runtime; cfg wins if set)

Example `.env` file:

```ini
COMPOSE_PROJECT_NAME=acme2certifier
WEBSERVER=apache2
ACME_SRV_DB_HANDLER=wsgi
```

### Security break-glass (`ACME2CERTIFIER_I_KNOW_THE_RISK`)

Gated security-disable options in `acme_srv.cfg` require this variable in the **container** environment (not only on the host shell). Prefer a compose override or the service `env_file` (`./data/django.env`), then recreate:

```yaml
# docker-compose.override.yml
services:
  acme-srv:
    environment:
      ACME2CERTIFIER_I_KNOW_THE_RISK: "1"
```

Full matrix (Docker / pip / RPM / DEB / Apache2 / nginx): [Security break-glass gate](../../docs/security_gate.md).

______________________________________________________________________

## Building the Docker Image

Before `docker compose build`, the repository root (compose context) must contain:

1. The acme2certifier `.deb` (CI builds it first; locally run the Debian package build)
2. Companion packages from [grindsa/sbom](https://github.com/grindsa/sbom) `deb-repo/DEBs/ub26.04/`:
   - `python3-requests-gssapi_*.deb`
   - `python3-requests-pkcs12_*.deb`
   - `python3-cryptography_*_{amd64,arm64}.deb` (ML-DSA / cryptography 49)
   - `python3-openssl_*_all.deb` (pyOpenSSL 26.4; Allows cryptography 49)
   - `python3-jwcrypto_*_all.deb` (AKP / jwcrypto ≥1.5.9)

Fetch companions locally (uses a local sbom checkout or clones the repo):

```bash
./examples/install_scripts/fetch-sbom-debs.sh -t ub26.04 -d . \
  --local-sbom ~/Development/sbom
```

Then:

```bash
cd ~/acme2certifier/examples/Docker
docker-compose build --no-cache
```

Expected output:

```bash
Building srv
Step 1/17 : FROM ubuntu:26.04
 ---> 1d622ef86b13
Step 2/17 : LABEL maintainer="grindelsack@gmail.com"
 ---> Running in 03f043052bc9
Removing intermediate container 03f043052bc9
...
```

______________________________________________________________________

## Setting the Timezone

Containers default to **UTC**, which can make log correlation difficult. To set a custom timezone, create a `docker-compose.override.yml` file:

```yaml
version: '3.2'
services:
  acme-srv:
    environment:
      TZ: "Your/Timezone"
```

[List of Timezones](https://en.wikipedia.org/wiki/List_of_tz_database_time_zones)

______________________________________________________________________

## Mounting acme.sh

If you plan to use the ACME CA Handler to issue certificates using the DNS-01 challenge, a copy of [acme.sh](https://github.com/acmesh-official/acme.sh) needs to be present in the container. One can utilize the OCI volume driver in docker. This saves you from downloading and keeping acme.sh up-to-date outside of your container definition.

```yaml
version: '3.2'
services:
  acme-srv:
    volumes:
      - type: image
        source: docker.io/neilpang/acme.sh:latest
        target: /var/www/acme2certifier/volume/acmesh
        volume:
          subpath: acmebin
```

You can then tell acme_srv.cfg about these files like:

```ini
[CAhandler]
acme_sh_script: /var/www/acme2certifier/volume/acmesh/acme.sh
acme_sh_shell: /bin/bash
dns_update_script: /var/www/acme2certifier/volume/acmesh/dnsapi/dns_cf.sh
```

**Note:**

- Acme.sh is by default running with the HOME directory of the root user, and therefore wants to write files in a `/root/.acme.sh` directory inside the container. We can utilize `dns_update_script_variables` to override this location in acme_srv.cfg like so:

  ```ini
  dns_update_script_variables: {"LE_WORKING_DIR": "/var/www/acme2certifier/volume/acmehome"}
  ```

  The `acmehome` directory must already exist in your bind-mount for the volume

______________________________________________________________________

## Starting acme2certifier

```bash
docker-compose up -d
```

If you change `WEBSERVER`, rebuild. If you only change `ACME_SRV_DB_HANDLER`, recreate/restart:

```bash
docker compose up -d --force-recreate
```

During startup, the **entry-point script** checks for missing configuration files in `data/`:

- **Configuration file:** [`acme_srv.cfg`](../../examples/acme_srv.cfg)
- **Stub handler:** [`skeleton_ca_handler.py`](../../acme2certifier/share/skeletons/ca_handler/skeleton_ca_handler.py)

When the resolved DB handler is `django`, a **project-specific `settings.py`** is created/linked under `data/`. Django migration **files** ship in the image (not under `data/migrations`). The entrypoint does **not** write `handler: django` into `acme_srv.cfg`; set it in cfg or via `ACME_SRV_DB_HANDLER`. See [Upgrading — Docker (Django)](../../docs/upgrading.md#docker-django).

When the MariaDB or PostgreSQL server requires TLS, put the server CA on the volume as `db-ca.pem` and set `DATABASES['OPTIONS']` as described in [external database support](../../docs/external_database_support.md#encrypting-the-django-database-connection-tls).

______________________________________________________________________

## Verifying the Container

Check if the container is running:

```bash
docker-compose ps
```

Expected output:

```plaintext
        Name                      Command               State                       Ports
-------------------------------------------------------------------------------------------------------------
acme2certifier_srv_1   /docker-entrypoint.sh /usr ...   Up      0.0.0.0:22443->443/tcp, 0.0.0.0:22280->80/tcp
```

Test the **ACME directory endpoint**:

```bash
docker run -it --rm --network acme curlimages/curl http://acme-srv/directory | python -m json.tool
```

Expected output:

```json
{
    "6a01d6abe3a84de2831d24aa5451b3a2": "https://community.letsencrypt.org/t/adding-random-entries-to-the-directory/33417",
    "keyChange": "http://acme2certifier_srv_1/acme_srv/key-change",
    "meta": {
        "author": "grindsa <grindelsack@gmail.com>",
        "home": "https://github.com/grindsa/acme2certifier",
        "name": "acme2certifier",
        "version": "0.9-dev"
    },
    "newAccount": "http://acme2certifier_srv_1/acme_srv/newaccount",
    "newAuthz": "http://acme2certifier_srv_1/acme_srv/new-authz",
    "newNonce": "http://acme2certifier_srv_1/acme_srv/newnonce",
    "newOrder": "http://acme2certifier_srv_1/acme_srv/neworders",
    "revokeCert": "http://acme2certifier_srv_1/acme_srv/revokecert"
}
```

### Restarting the Container

If you modify `acme_srv.cfg`, `ca_handler.py`, or `settings.py`, restart the container:

```bash
docker-compose restart
```

______________________________________________________________________

## Enrolling a Certificate

Use your preferred **ACME client**. If enrollment fails:

1. **Check the CA handler configuration.**
1. **Review logs.**
1. **Enable [debug mode](../../docs/acme_srv.md) in acme2certifier.**

______________________________________________________________________

## Enabling TLS (Apache2)

To enable **TLS support**, place `acme2certifier.pem` in the volume. It must contain:

- Private key
- End-entity certificate
- Intermediate CA certificates (from **leaf to root**; do **not** include the root CA)

Example:

```pem
-----BEGIN RSA PRIVATE KEY-----
...
-----END RSA PRIVATE KEY-----
-----BEGIN CERTIFICATE-----
End-entity certificate data
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
Intermediate CA certificate(s)
-----END CERTIFICATE-----
```

______________________________________________________________________

## Enabling TLS (Nginx)

For **Nginx**, place the following files in the volume:

- **`acme2certifier_cert.pem`** – Certificate file
- **`acme2certifier_key.pem`** – Private key

Both must be in **PEM format**.

______________________________________________________________________

## Running acme2certifier Without Docker-Compose

You can run the **container manually** with:

```bash
docker run -d -p 22280:80 -p 22443:443 --rm --name=a2c-srv \
  -e ACME_SRV_DB_HANDLER=wsgi \
  -v "/home/grindsa/docker/a2c/data":/var/www/acme2certifier/volume/ \
  grindsa/acme2certifier:apache2
```

Legacy tags `apache2-wsgi` / `apache2-django` remain available during the transition.

This will:

- **Map internal port 80** to **external port 22280**.
- **Map internal port 443** to **external port 22443**.
- **Mount the `data/` directory** for persistent storage.

______________________________________________________________________

**Congratulations! acme2certifier is now running in a containerized environment.**
