FROM ubuntu:26.04
LABEL maintainer="grindelsack@gmail.com"

ENV APACHE_RUN_USER=www-data
ENV APACHE_RUN_GROUP=www-data
ENV APACHE_LOG_DIR=/var/log/apache2
# Default preserves Hub latest / *-wsgi behavior; override via cfg, -e, or --build-arg.
ARG ACME_SRV_DB_HANDLER=wsgi
ENV ACME_SRV_DB_HANDLER=${ACME_SRV_DB_HANDLER}
ENV ACME2CERTIFIER_BASE_DIR=/var/www/acme2certifier

COPY ./*.deb /tmp/
COPY ./examples/Docker/apache2/docker-entrypoint.sh /docker-entrypoint.sh
COPY ./examples/Docker/resolve_db_handler.sh /resolve_db_handler.sh

RUN apt-get update  && \
    DEBIAN_FRONTEND="noninteractive" apt-get install -y --no-install-recommends -y tzdata && \
    DEBIAN_FRONTEND="noninteractive" apt-get install --no-install-recommends -y \
    apache2 \
    apache2-data \
    curl \
    krb5-user \
    libapache2-mod-wsgi-py3 \
    libgssapi-krb5-2 \
    libkrb5-3 \
    python3-django \
    python3-django-environ \
    python3-gssapi \
    python3-impacket \
    python3-mssql-django \
    python3-mysqldb \
    python3-opentelemetry-api \
    python3-opentelemetry-exporter-otlp-proto-http \
    python3-opentelemetry-sdk \
    python3-psycopg2 \
    python3-pymysql \
    python3-pyodbc \
    python3-yaml  && \
    rm -rf /usr/lib/python3/dist-packages/impacket/examples && \
    rm -rf /usr/share/doc/python3-impacke/examples && \
    rm -rf /usr/share/impacket/script* && \
    rm -rf /usr/bin/impacket-* && \
    ARCH="$(dpkg --print-architecture)" && \
    DEBIAN_FRONTEND="noninteractive" apt-get install --no-install-recommends -y \
      /tmp/python3-cryptography_*_"${ARCH}".deb \
      /tmp/python3-openssl_*_all.deb \
      /tmp/python3-jwcrypto_*_all.deb \
      /tmp/python3-requests-gssapi_*.deb \
      /tmp/python3-requests-pkcs12_*.deb && \
    DEBIAN_FRONTEND="noninteractive" apt-get install --no-install-recommends -y /tmp/acme2*.deb && \
    # Pristine copy for entrypoint restore if a legacy volume symlink/whiteout hid package migrations
    cp -a /usr/lib/python3/dist-packages/acme2certifier/django_app/migrations \
        /usr/lib/python3/dist-packages/acme2certifier/django_app/migrations.image && \
    curl https://packages.microsoft.com/config/ubuntu/24.04/packages-microsoft-prod.deb --output /tmp/packages-microsoft-prod.deb && \
    dpkg -i /tmp/packages-microsoft-prod.deb && \
    rm /tmp/packages-microsoft-prod.deb && \
    apt-get update && \
    ACCEPT_EULA=Y apt-get install -y msodbcsql18 && \
    apt-get clean &&  \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/* /tmp/* && \
    mkdir -p /var/www/acme2certifier/volume && \
    mkdir -p /var/www/acme2certifier/examples /var/www/acme2certifier/examples/ && \
    # Site conf is applied at runtime from share/apache2/apache_{wsgi|django}.conf
    rm -f /etc/apache2/sites-enabled/acme2certifier.conf && \
    rm -rf /var/www/acme2certifier/examples/Docker && \
    rm -rf /var/www/acme2certifier/share/nginx && \
    rm -rf /var/www/acme2certifier/examples/acme_srv.db.example && \
    rm -f /var/www/acme2certifier/acme_srv.cfg /var/www/acme2certifier/acme_srv/acme_srv.cfg && \
    chown -R www-data:www-data /var/www/acme2certifier/ && \
    sed -i "s/default = default_sect/\default = default_sect\nlegacy = legacy_sect/g" /etc/ssl/openssl.cnf && \
    sed -i "s/\[default_sect\]/\[default_sect\]\nactivate = 1\n\[legacy_sect\]\nactivate = 1/g" /etc/ssl/openssl.cnf && \
    sed -i "s/\${APACHE_LOG_DIR}\/error.log/\/dev\/stderr/g" /etc/apache2/apache2.conf && \
    a2enmod ssl && \
    rm /etc/apache2/sites-enabled/000-default.conf && \
    chmod a+rx /docker-entrypoint.sh /resolve_db_handler.sh  # NOSONAR

WORKDIR /var/www/acme2certifier/

ENTRYPOINT ["/docker-entrypoint.sh"]
CMD ["/usr/sbin/apache2ctl", "-D", "FOREGROUND"]

EXPOSE 80 443
