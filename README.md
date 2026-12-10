# OWASP CRS Docker Image

[![Build Status](https://img.shields.io/endpoint.svg?url=https%3A%2F%2Factions-badge.atrox.dev%2Fcoreruleset%2Fmodsecurity-crs-docker%2Fbadge%3Fref%3Dmain&style=flat)](https://actions-badge.atrox.dev/coreruleset/modsecurity-crs-docker/goto?ref=main
) [![GitHub issues](https://img.shields.io/github/issues-raw/coreruleset/modsecurity-crs-docker.svg)](https://github.com/coreruleset/modsecurity-crs-docker/issues
) [![GitHub PRs](https://img.shields.io/github/issues-pr-raw/coreruleset/modsecurity-crs-docker.svg)](https://github.com/coreruleset/modsecurity-crs-docker/pulls
) [![License](https://img.shields.io/github/license/coreruleset/modsecurity-crs-docker.svg)](https://github.com/coreruleset/modsecurity-crs-docker/blob/master/LICENSE)

## What is the OWASP CRS

OWASP CRS is a set of generic attack detection rules for use with ModSecurity or compatible web application firewalls.
ModSecurity is an open source, cross platform web application firewall (WAF) engine for Apache, IIS and Nginx.

## Supported Tags

### Stable Tags

Stable Tags are composed of:
   * CRS version, in the format `<major>[.<minor>[.<patch]]`
   * web server variant
   * OS variant (optional, nginx only)
   * date, in the format `YYYYMMDDHHMM`

The stable tag format is `<CRS version>-<web server>[-<os>]-<date>`.
Examples (do not blindly copy these labels):
   * `4-nginx-202509051009`
   * `4.18-nginx-202509051009`
   * `4.18.0-nginx-202509051009`
Or for the previous major release:
   * `3-nginx-alpine-202509051009`
   * `3.3-nginx-alpine-202509051009`
   * `3.3.7-nginx-alpine-202509051009`

### Rolling Tags

Rolling tags are updated whenever a new stable tag release occurs. Rolling tags can be practical but should not be used in production.

Rolling Tags are composed of:
   * web server variant
   * OS variant (optional)

The rolling tag format is `<web server>[-<os>]`.
Examples:
   * `nginx`
   * `apache-alpine`

### LTS Tags

LTS (Long-Term Support) tags are stable tags pointing to a designated LTS release. They are updated less frequently than stable tags and are intended for users who prioritize stability over new features.

LTS Tags are composed of:
   * CRS version, in the format `<major>.<minor>` or `<major>.<minor>.<patch>`
   * web server variant
   * OS variant (optional)
   * `lts` suffix
   * optional date, in the format `YYYYMMDDHHMM`, appended before `-lts` for uniquely dated snapshots

The LTS tag format is `<CRS version>-<web server>[-<os>]-lts` and `<CRS version>-<web server>[-<os>]-<date>-lts`.
Examples:
   * `4.25-nginx-lts`
   * `4.25.0-nginx-lts`
   * `4.25-apache-lts`
   * `4.25.0-apache-alpine-lts`
   * `4.25-nginx-202509051009-lts`
   * `4.25.0-nginx-202509051009-lts`

## OS Variants

* nginx – *ModSecurity v3.0.17 on Nginx 1.30.9 official stable base image, and latest stable OWASP CRS 4.31.0*
   * [nginx](https://github.com/coreruleset/modsecurity-crs-docker/blob/master/nginx/Dockerfile)
   * [nginx-alpine](https://github.com/coreruleset/modsecurity-crs-docker/blob/master/nginx/Dockerfile-alpine)
* Apache httpd – *ModSecurity v2.9.15 on Apache 2.4.72 official stable base image, and latest stable OWASP CRS 4.31.0*
   * [apache](https://github.com/coreruleset/modsecurity-crs-docker/blob/master/apache/Dockerfile)
   * [apache-alpine](https://github.com/coreruleset/modsecurity-crs-docker/blob/master/apache/Dockerfile-alpine)

## Read-only Root Filesystem

> [!IMPORTANT]
> Read-only filesystem variants are not currently published. The `nginx-read-only` and
> `nginx-alpine-read-only` tags do not exist on Docker Hub or ghcr.io.

The root filesystem of our containers is writable. Support for running on a read-only
filesystem is still in the nginx images — the `READ_ONLY_FS` build argument and the
`0-move-writables.sh` entrypoint script — but the build targets that would produce those
images are disabled in `docker-bake.hcl`, so no such tags are pushed.

### Notes regarding Openresty version of this image

* The version was removed as no maintainer was found.

## Supported architectures

Our builds are based on the official Apache httpd, nginx and Openresty images, which means we can only support the architectures they support.

We currently provide images for the following architectures:

* linux/amd64
* linux/arm64

> [!WARNING]
> **Breaking change: `linux/i386` is no longer published.** Tags published from this change on (including the rolling tags such as `apache` and `nginx`) have no 32-bit x86 manifest, so a 32-bit x86 host cannot pull them.
>
> If you run on a 32-bit x86 host:
> * move to a 64-bit host (recommended), or
> * keep using an image published before this change, preferably pinned by digest, e.g. `docker pull owasp/modsecurity-crs@sha256:<digest>`. Find the digest of an older stable tag with `docker buildx imagetools inspect owasp/modsecurity-crs:<older stable tag>` and check that `linux/386` is listed.
>
> Pinned images do **not** receive updates, so they will not get security fixes for CRS, ModSecurity or the base image.

### Building

If you want to see the targets of the build, use:

```bash
docker buildx bake -f ./docker-bake.hcl --print
```

To build for any platforms of your choosing, just use this example:

```bash
docker buildx create --use --platform linux/amd64,linux/arm64
docker buildx bake -f docker-bake.hcl
```

To build a specific target for a single platform only (replace target and platform strings in the example with your choices):

```bash
docker buildx bake -f docker-bake.hcl --set "*.platform=linux/amd64" nginx-alpine-writable
```

Apache images enable PCRE2 JIT by default. To build the non-JIT Apache variants for regex interpreter testing, use:

```bash
docker buildx bake -f docker-bake.hcl apache-no-jit
```

### Notes regarding Openresty version of the image

Openresty image builds currently support only these architectures:

* linux/amd64
* linux/arm64

## Container Health Checks

🆕 We add healthchecks to the images, so that containers return HTTP status code 200 from the `/healthz` endpoint. When a container has a healthcheck specified, it has a _health status_ in addition to its normal status. This status is initially `starting`. Whenever a health check passes, it becomes `healthy` (whatever state it was previously in). After a certain number of consecutive failures, it becomes `unhealthy`. See <https://docs.docker.com/engine/reference/builder/#healthcheck> for more information.

## CRS Versions

> Hey, I used some specific git version with the containers? What happened?

You can achieve the same results just by getting any version you want, and using docker volumes. See this example:

```bash
git clone https://github.com/coreruleset/coreruleset.git myrules
cd myrules
git checkout ac2a0d1
docker run -p 8080:8080 -ti -e BLOCKING_PARANOIA=4 -v rules:/opt/owasp-crs/rules:ro --rm owasp/modsecurity-crs
```

## Quick reference

* **Where to get help**: the [OWASP CRS container repo](https://github.com/coreruleset/modsecurity-crs-docker), the [OWASP CRS Slack channel](https://owasp.org/slack/invite) (#coreruleset on owasp.slack.com), or [Stack Overflow](https://stackoverflow.com/questions/tagged/mod-security)

* **Where to file issues**: the [OWASP CRS container repo](https://github.com/coreruleset/modsecurity-crs-docker)

* **Maintained By**: The CRS project maintainers

## What is ModSecurity

ModSecurity is an open source, cross platform Web Application Firewall (WAF) engine for Apache, IIS and Nginx. It has a robust event-based programming language which provides protection from a range of attacks against web applications and allows for HTTP traffic monitoring, logging and real-time analysis.

## SSL files naming breaking change

`SSL` related variables have been renamed to highlight they are a path to a file, so docker doesn't complain about sensitive usage in the case of variables ending in `_KEY`.

### Nginx based images breaking change

| ⚠️ WARNING          |
|:---------------------------|
| Nginx based images are now based on upstream nginx. This changed the way the config file for nginx is generated.  |

If using the [Nginx environment variables](https://github.com/coreruleset/modsecurity-crs-docker#nginx-env-variables) is not enough for your use case, you can mount your own `nginx.conf` file as the new template for generating the base config.

An example can be seen in the [docker-compose](https://github.com/coreruleset/modsecurity-crs-docker/blob/master/docker-compose.yaml) file.

> 💬 What happens if I want to make changes in a different file, like `/etc/nginx/conf.d/default.conf`?
> You mount your local file, e.g. `nginx/default.conf` as the new template: `/etc/nginx/templates/conf.d/default.conf.template`. You can do this similarly with other files. Files in the templates directory will be copied and subdirectories will be preserved.

Both nginx and httpd containers now run with an **unprivileged user**. This means that we cannot bind to ports below 1024, so you might need to correct your `PORT` and `SSL_PORT` settings. Now the defaults for both nginx and httpd are `8080` and `8443`.

### Nginx `port_in_redirect` breaking change

> [!WARNING]
> [`port_in_redirect`](https://nginx.org/en/docs/http/ngx_http_core_module.html#port_in_redirect) is set to `off` via `NGINX_PORT_IN_REDIRECT` in the `http` block (applies globally, including any custom server blocks you mount).

Previously, nginx's default `port_in_redirect on` caused the internal listening port (e.g., `8080` or `8443`) to be included in redirect `Location` headers (e.g., when nginx adds a trailing slash: `/address` → `http://example.com:8080/address/`). This broke setups where the container is behind a reverse proxy and the external port differs from the internal port.

With `port_in_redirect off` (the default), nginx omits the port from redirect URLs, so clients follow redirects using the correct external port. **If you relied on the port being included in nginx-generated redirects, set `NGINX_PORT_IN_REDIRECT=on`.**

The explicit HTTP to HTTPS redirect (emitted when `SSL_VERIFY` is enabled or `*_ALWAYS_TLS_REDIRECT=on`) is not affected by `port_in_redirect`; it uses `SSL_REDIRECT_PORT`, which defaults to `SSL_PORT`. Set `SSL_REDIRECT_PORT` to the externally reachable TLS port when it differs from `SSL_PORT` (for example `SSL_REDIRECT_PORT=443` with `-p 443:8443`).

### Common ENV Variables

These variables are common to image variants and will set defaults based on the image name.
| Name | Description | httpd default | nginx / Openresty default (if different) |
| -- | -- | -- | -- |
| ACCESSLOG | Location of the custom log file | `/var/log/apache2/access.log` | `/var/log/nginx/access.log` |
| BACKEND | Partial URL for the remote server of the `ProxyPass` (httpd) and `proxy_pass` (nginx) directives | `http://localhost:80` | - |
| ERRORLOG | Location of the error log file | `/proc/self/fd/2` | - |
| LOGLEVEL | Minimum level for log messages to be logged to the error log | `warn` | - |
| METRICS_ALLOW_FROM | A single range of IP addresses that can access the metrics | `127.0.0.0/255.0.0.0 ::1/128` | `127.0.0.0/24` |
| METRICS_DENY_FROM | A range of IP addresses that cannot access the metrics | `All` | `all` |
| METRICSLOG | Location of metrics log file | `/dev/null` | - |
| PROXY_SSL_CA_CERT_FILE | A string indicating the path to the PEM-encoded list of accepted CA certificates for the proxied server | `/etc/ssl/certs/ca-certificates.crt` | `/etc/ssl/certs/ca-certificates.crt` |
| PROXY_SSL_CERT_FILE | A string indicating the path to the PEM-encoded client certificate the proxy presents to the backend when the backend requests client authentication ([mutual TLS](https://en.wikipedia.org/wiki/Mutual_authentication)). Only used when both this file and `PROXY_SSL_CERT_KEY_FILE` exist and `PROXY_SSL=on`; when the variables point at paths that do not both hold existing files, the container refuses to start (see [Mutual TLS between the proxy and the backend](#mutual-tls-between-the-proxy-and-the-backend)) | `/usr/local/apache2/conf/proxy.crt` | `/etc/nginx/conf/proxy.crt` |
| PROXY_SSL_CERT_KEY_FILE | A string indicating the path to the PEM-encoded private key of the client certificate the proxy presents to the backend (used only together with `PROXY_SSL_CERT_FILE`) | `/usr/local/apache2/conf/proxy.key` | `/etc/nginx/conf/proxy.key` |
| PROXY_SSL_CIPHERS| A string indicating the cipher suite to connect to the backend via TLS | `"ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384"` | - |
| PROXY_SSL_PROTOCOLS | TLS protocols to enable for the connection to the backend | `"all -SSLv3 -TLSv1 -TLSv1.1"` | `TLSv1.2 TLSv1.3` |
| PROXY_SSL  | SSL Proxy Engine Operation Switch | `off` | - |
| PROXY_SSL_VERIFY | A string value indicating the type of proxy server Certificate verification | `none` | `off` |
| PROXY_SSL_VERIFY_DEPTH | An integer value indicating the verification depth for the proxied server certificate chain | `1` | - |
| PROXY_TIMEOUT  | Number of seconds for proxied requests to time out | `60` | `60s` |
| SERVER_NAME | The server name | `localhost` | - |
| SSL_CERT_FILE | A string indicating the path to the PEM-encoded X.509 certificate data file or token identifier of the proxied server | `/usr/local/apache2/conf/server.crt` | `/etc/nginx/conf/server.crt` |
| SSL_CERT_KEY_FILE | A string indicating the path to the PEM-encoded private key file of the proxied server | `/usr/local/apache2/conf/server.key` | `/etc/nginx/conf/server.key` |
| SSL_CIPHERS| A string indicating the cipher suite for incoming TLS connections | `"ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384"` | - |
| SSL_CLIENT_CA_CERT_FILE | A string indicating the path to the PEM-encoded list of accepted CA certificates used to verify TLS client certificates ([mutual TLS](https://en.wikipedia.org/wiki/Mutual_authentication)). Required when `SSL_VERIFY` is set to anything other than `none` / `off`, except for `optional_no_ca` | `/usr/local/apache2/conf/ca.crt` | `/etc/nginx/ssl/ca.crt` |
| SSL_CLIENT_CA_REVOCATION_CHECK | A string indicating if and how TLS client certificates are checked against CRLs (see [SSLCARevocationCheck](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslcarevocationcheck) on httpd and [ssl_crl](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_crl) on nginx). Requires `SSL_CLIENT_CA_REVOCATION_FILE`, and when a revocation file is configured the check defaults to `chain` instead of `none`, so a configured CRL is never left unused. Allowed values differ: `none`, `leaf`, `chain` on httpd and `none`, `chain` on nginx (nginx's `ssl_crl` always checks the whole certificate chain and refuses `leaf`) | `none` | `none` |
| SSL_CLIENT_CA_REVOCATION_FILE | A string indicating the path to the PEM-encoded list of CRLs used to check TLS client certificates for revocation (see [SSLCARevocationFile](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslcarevocationfile) on httpd and [ssl_crl](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_crl) on nginx). Configuring it enables revocation checking (see `SSL_CLIENT_CA_REVOCATION_CHECK`) | - | - |
| SSL_CLIENT_HEADER_PREFIX | Prefix for the request headers forwarding the TLS client certificate subject DN (`${SSL_CLIENT_HEADER_PREFIX}Client-DN`) and verification result (`${SSL_CLIENT_HEADER_PREFIX}Client-Verify`) to the backend. The headers are only modified while client certificate verification is enabled; otherwise client-supplied values pass through | `X-SSL-` | `X-SSL-` |
| SSL_CLIENT_OCSP | A string enabling OCSP validation of the TLS client certificate chain (see [SSLOCSPEnable](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslocspenable)). nginx has no equivalent and ignores it. (Allowed values: `off`, `on`, `leaf`. Default: `off`) | `off` | - |
| SSL_OCSP_STAPLING | Enable / disable OCSP stapling | `On` | `on` |
| SSL_PROTOCOLS | TLS protocols to enable for the connection to the backend | `"all -SSLv3 -TLSv1 -TLSv1.1"` | `TLSv1.2 TLSv1.3` |
| SSL_REDIRECT_PORT | Port used in the HTTP to HTTPS redirect (`Location: https://<host>:<port>`) when `SSL_VERIFY` is enabled or `*_ALWAYS_TLS_REDIRECT` is `on`. Defaults to `SSL_PORT`; set it when the TLS listener is reachable on a different external port (port mapping or load balancer), for example `SSL_REDIRECT_PORT=443` with `-p 443:8443` | `SSL_PORT` | `SSL_PORT` |
| SSL_VERIFY | A string value indicating if the client certificates have to be verified. Maps to `SSLVerifyClient` (httpd) and `ssl_verify_client` (nginx), so the allowed values differ: `none`, `optional`, `require`, `optional_no_ca` on httpd and `off`, `optional`, `optional_no_ca`, `on` on nginx. Enabling it (any value other than `none` / `off`) requires TLS (`SSL_ENGINE=on` on httpd) and automatically enables the 301 redirect from HTTP (`PORT`) to HTTPS (`SSL_REDIRECT_PORT`, defaults to `SSL_PORT`). Unless the value is `none` / `off` or `optional_no_ca`, `SSL_CLIENT_CA_CERT_FILE` has to name a readable file, otherwise the container refuses to start | `none` | `off` |
| SSL_VERIFY_DEPTH | An integer value indicating the verification depth for the client certificate chain | `1` | - |

### Apache ENV Variables

| Name     | Description|
| -------- | ------------------------------------------------------------------- |
| APACHE_ALWAYS_TLS_REDIRECT | A string value indicating if http should redirect to https (to `https://<host>:<SSL_REDIRECT_PORT>`, which defaults to `SSL_PORT`); also enabled automatically when `SSL_VERIFY` is not `none` (Allowed values: `on`, `off`. Default: `off`) |
| APACHE_ERRORLOG_FORMAT | A string value indicating the `ErrorLogFormat` that Apache should use. (Default: `'"[%{u}t] [%-m:%l] [pid %P:tid %T] %7F: %E: [client\ %a] %M% ,\ referer\ %{Referer}i"'` |
| APACHE_LOGFORMAT | A string value indicating the LogFormat that apache should use. (Default: `'"%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-agent}i\""'` (combined). Tip: use single quotes outside your double quoted format string.) ⚠️ Do not add a `|` as part of the log format. It is used internally. ℹ️ See also `USE_FOLINIS_MODSEC_LOGFORMAT`. |
| APACHE_METRICS_LOGFORMAT | A string value indicating the LogFormat that the additional log apache metrics should use. (Default:'"%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-agent}i\""' (combined). Tip: use single quotes outside your double quoted format string.) ⚠️ Do not add a `|` as part of the log format. It is used internally.  |
| BACKEND_WS | A string indicating the IP/URL of the WebSocket service (Default: `ws://localhost:8081`) |
| H2_DIRECT | A string indicating whether unencrypted HTTP/2 connections are allowed without upgrading from HTTP/1.1. This mode is also called "prior knowledge. (Allowed values: `on`, `off`. Default: `on`) |
| H2_PROTOCOLS  | A string value indicating the protocols supported by the HTTP/2 module (Default: `h2 h2c http/1.1`) |
| HSTS_MAX_AGE | The `max-age` value, in seconds, of the [Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security) response header sent on HTTPS responses. Set to a number (e.g. `63072000` for 2 years) to opt in; the header is not sent at all while this is `off`. Only enable this once you are sure the site should never be served over plain HTTP again for the given duration. (Default: `off`) |
| MUTEX | Configure mutex and lock file directory for all specified mutexes (see [Mutex](https://httpd.apache.org/docs/2.4/mod/core.html#mutex)) (Default: `default`) |
| PORT | An int value indicating the port where the webserver is listening to | `8080` | - |
| PROXY_ERROR_OVERRIDE  | A string indicating that errors from the backend services should be overridden by this proxy server (see [ProxyErrorOverride](https://httpd.apache.org/docs/2.4/mod/mod_proxy.html#proxyerroroverride) directive). (Allowed values: `on`, `off`. Default: `on`) |
| PROXY_PRESERVE_HOST  | A string indicating the use of incoming Host HTTP request header for proxy request (Default: `on`) |
| PROXY_SSL_CHECK_PEER_NAME  | A string indicating if the host name checking for remote server certificates is to be enabled (Default: `on`) |
| REMOTEIP_INT_PROXY  | A string indicating the client intranet IP addresses trusted to present the RemoteIPHeader value (Default: `10.1.0.0/16`) |
| REMOTEIP_HEADER   | A string indicating the header to use for RemoteIPHeader value (Default: `X-Forwarded-For`)  |
| REQ_HEADER_FORWARDED_PROTO  | A string indicating the transfer protocol of the initial request (Default: `https`) |
| REQUEST_READ_TIMEOUT_BODY  | Number of seconds allowed to receive the request body (Default: `20`). See [RequestReadTimeout](https://httpd.apache.org/docs/2.4/mod/mod_reqtimeout.html) |
| REQUEST_READ_TIMEOUT_BODY_MIN_RATE  | Minimum data rate, in bytes per second, required while receiving the request body; the timeout is extended while this rate is maintained (Default: `500`). See [RequestReadTimeout](https://httpd.apache.org/docs/2.4/mod/mod_reqtimeout.html) |
| REQUEST_READ_TIMEOUT_HEADER  | Number of seconds allowed to receive the request headers, as a single value or `min-max` range (Default: `20-40`). See [RequestReadTimeout](https://httpd.apache.org/docs/2.4/mod/mod_reqtimeout.html) |
| REQUEST_READ_TIMEOUT_HEADER_MIN_RATE  | Minimum data rate, in bytes per second, required while receiving the request headers; the timeout is extended while this rate is maintained (Default: `500`). See [RequestReadTimeout](https://httpd.apache.org/docs/2.4/mod/mod_reqtimeout.html) |
| SERVER_ADMIN  | A string value indicating the address where problems with the server should be e-mailed (Default: `root@localhost`) |
| SERVER_SIGNATURE | A string value configuring the footer on server-generated documents (Allowed values: `On`, `Off`, `EMail`. Default: `Off`) |
| SERVER_TOKENS | Option defining the server information presented to clients in the `Server` HTTP response header. Also see `MODSEC_SERVER_SIGNATURE`. (Allowed values: `Full`, `Prod[uctOnly]`, `Major`, `Minor`, `Min[imal]`, `OS`. Default: `Prod`). |
| SSL_ECDH_CURVE | A string indicating the colon separated curves/groups used for ECDHE key exchange, passed as `Curves` via [SSLOpenSSLConfCmd](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd) (Default: `X25519MLKEM768:SecP384r1MLKEM1024:secp521r1:secp384r1:X25519:prime256v1`) |
| SSL_ENGINE  | A string indicating the SSL Engine Operation Switch (Default: `on`) |
| SSL_HONOR_CIPHER_ORDER | A string indicating if, when enabled, the server should honor its own cipher order defined by `SSLCipherSuite` [rather than the client's](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslhonorcipherorder) (Allowed values: `on`, `off`. Default: `on`) |
| SSL_PORT | Port number where the SSL enabled webserver is listening | `8443` | - |
| SSL_SESSION_TICKETS | A string to enable or disable the use of [TLS session tickets](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslsessiontickets) (RFC 5077). (Default: `off`) |
| TIMEOUT  | Number of seconds before receiving and sending timeout (Default: `60`) |
| USE_FOLINIS_MODSEC_LOGFORMAT | A boolean value to enable [Folini's log format](https://www.netnea.com/cms/apache-tutorial-5_extending-access-log/#step_4_configuring_the_new,_extended_log_format). When `true`, `APACHE_LOGFORMAT` is overridden with Folini's format that includes ModSecurity anomaly scores and other extended fields. (Allowed values: `true`, `false`. Default: `false`) |
| WORKER_CONNECTIONS  | Maximum number of MPM request worker processes (Default: `400`) |
| X_FRAME_OPTIONS | The value of the [X-Frame-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options) response header, sent on every response to mitigate clickjacking (Allowed values: `SAMEORIGIN`, `DENY`. Default: `SAMEORIGIN`) |

> [!NOTE]
> Apache access and metric logs can be disabled by exporting the `nologging=1` environment variable, or using `ACCESSLOG=/dev/null` and `METRICSLOG=/dev/null`.

### Nginx ENV Variables

| Name     | Description|
| -------- | ------------------------------------------------------------------- |
| CLIENT_BODY_TIMEOUT | Number of seconds nginx waits between successive read operations of the client request body; mitigates slow-body (e.g. slow-JSON-stream) attacks (Default: `10s`). See [client_body_timeout](https://nginx.org/en/docs/http/ngx_http_core_module.html#client_body_timeout) |
| CORS_HEADER_403_ALLOW_ORIGIN | The value of the [Access-Control-Allow-Origin](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Origin) header for `403` responses. Determines which origins can access the response. (Default: `"*"`). |
| CORS_HEADER_403_ALLOW_METHODS | The value of the [Access-Control-Request-Method](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Request-Method) header for `403` responses. Determines the allowed request methods for the resource. Default: `"GET, POST, PUT, DELETE, OPTIONS"` |
| CORS_HEADER_403_CONTENT_TYPE | The value of the  `Content-Type` header for `403` responses. Default: (`"text/html"`) |
| CORS_HEADER_403_MAX_AGE | The value of the [Access-Control-Max-Age](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Max-Age) header for `403` responses. The number of seconds that preflight requests for this resource may be cached by the browser. (Default: `3600`) |
| DNS_SERVER  | Deprecated. Use `RESOLVERS`.
| HTTP2 | A string value indicating whether HTTP/2 should be enabled (for all locations) (Allowed values: `on`, `off`. Default: `on`) |
| HTTP3 | A string value indicating whether HTTP/3 (QUIC) should be enabled on `SSL_PORT` (Allowed values: `on`, `off`. Default: `off`). This is independent of HTTP/2: enabling `HTTP3` does not enable HTTP/2, and `HTTP2=off` still disables HTTP/2 over TCP regardless of this setting. See `HTTP2` to control HTTP/2. QUIC runs over UDP, so the container's `SSL_PORT` must also be published as a UDP port (e.g. `-p 8443:8443/udp`) for clients to reach it. |
| HTTP3_ALT_SVC_PORT | The port advertised in the `Alt-Svc` response header for HTTP/3 clients, only used when `HTTP3=on` (Default: `SSL_PORT`). Set this when the externally reachable port differs from `SSL_PORT` (e.g. behind port remapping such as `-p 8444:8443/udp`), so clients are told the correct port to reach HTTP/3 on. |
| KEEPALIVE_TIMEOUT  | Number of seconds for a keep-alive client connection to stay open on the server side (Default: `60s`) |
| NGINX_ALWAYS_TLS_REDIRECT | A string value indicating if http should redirect to https (to `https://<host>:<SSL_REDIRECT_PORT>`, which defaults to `SSL_PORT`); also enabled automatically when `SSL_VERIFY` is not `off` (Allowed values: `on`, `off`. Default: `off`) |
| NGINX_PORT_IN_REDIRECT | Controls nginx's [`port_in_redirect`](https://nginx.org/en/docs/http/ngx_http_core_module.html#port_in_redirect) directive in the `http` block. When `off`, nginx omits the internal port (e.g., `8080`) from redirect URLs — correct for most reverse-proxy deployments. Set to `on` only if you need nginx to include its listening port in redirects. (Allowed values: `on`, `off`. Default: `off`) |
| NGINX_WORKER_PROCESSES | Controls nginx's [`worker_processes`](https://nginx.org/en/docs/ngx_core_module.html#worker_processes) directive. Set to `1` to avoid out-of-order log entries when relying on log markers for testing. (Default: `auto`) |
| NGINX_X_FORWARDED_PORT | A string indicating the port of the initial request, sent as the `X-Forwarded-Port` header to the upstream backend. Can be set to a fixed port (e.g., `443`) when the container is behind a reverse proxy. (Default: `$server_port`) |
| NGINX_X_FORWARDED_PROTO | A string indicating the transfer protocol of the initial request (Default: `$scheme`) |
| PORT | An int value indicating the port where the webserver is listening to | `8080` | We run as unprivileged user. |
| PROXY_HOST_HEADER | The value of the `Host` header sent to the backend. `$host` forwards the host the client asked for; `$proxy_host` sends the host from `BACKEND`, which is what httpd does with `PROXY_PRESERVE_HOST=off`; a literal name such as `example.com` sends that instead. (Default: `$host`) |
| PROXY_SSL_SERVER_NAME | Whether nginx sends the SNI TLS extension (`server_name`) when connecting to the backend, needed when the backend serves several names on one address to select the right certificate (Allowed values: `on`, `off`. Default: `off`) |
| REAL_IP_HEADER | Name of the header containing the real IP value(s) (Default: `X-REAL-IP`). See [real_ip_header](http://nginx.org/en/docs/http/ngx_http_realip_module.html#real_ip_header) |
| REAL_IP_PROXY_HEADER | Name of the header containing `$remote_addr` to be passed to proxy (Default: `X-REAL-IP`). See [proxy_set_header](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header) |
| REAL_IP_RECURSIVE | A string value indicating whether to use recursive replacement on addresses in `REAL_IP_HEADER` (Allowed values: `on`, `off`. Default: `on`). See [real_ip_recursive](http://nginx.org/en/docs/http/ngx_http_realip_module.html#real_ip_recursive) |
| RESOLVERS  | A string of one or more DNS server IP addresses (IPv4 or IPv6, space separated, with optional port number. See [nginx docs](https://nginx.org/en/docs/http/ngx_http_core_module.html#resolver)). The name servers are used to resolve names of upstream servers into addresses. If this variable is not set, the `nameserver` entry from `/etc/resolv.conf` will be used. For localhost backend the variable should not be set (Default: _not defined_) |
| RESOLVER_CONFIG  | A string of options for the `resolver` directive (see [nginx docs](https://nginx.org/en/docs/http/ngx_http_core_module.html#resolver)) (Default: `valid=5s`)
| SERVER_HEADER | The value of the `Server` response header, on every response. Set it to your own name to replace it, or to an empty value to drop the header entirely. `SERVER_TOKENS` only hides the nginx version, never the name. The value goes into an nginx directive, so `$name` is read as an nginx variable (`$hostname` yields the container hostname) and a value containing a quote makes nginx refuse to start. Note that nginx still writes `nginx` in the body of its own error pages; serve your own with `error_page` to change that. (Default: `nginx`) |
| SERVER_TOKENS | Controls how much server-identifying information is emitted in the `Server` HTTP response header and on error pages. It controls the level of detail, not whether nginx identifies itself: `off` still yields `Server: nginx`. `SERVER_HEADER` overrides the header, while this setting keeps governing the error page body. (Allowed values: `on`, `off`, `build`. Default: `off`). |
| SET_REAL_IP_FROM | A string of comma separated IP, CIDR, or UNIX domain socket addresses that are trusted to replace addresses in `REAL_IP_HEADER` (Default: `127.0.0.1`). See [set_real_ip_from](http://nginx.org/en/docs/http/ngx_http_realip_module.html#set_real_ip_from) |
| SSL_DH_BITS | A numeric value indicating the size (in bits) to use for the generated DH-params file (Default 2048) |
| SSL_ECDH_CURVE | A string indicating the curve(s) used for ECDHE key exchange, colon separated (see [ssl_ecdh_curve](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve)) (Default: `X25519MLKEM768:SecP384r1MLKEM1024:secp521r1:secp384r1:X25519:prime256v1`) |
| SSL_PORT | Port number where the SSL enabled webserver is listening | `8443` | We run as unprivileged user. |
| SSL_PREFER_CIPHERS | A string value indicating if the server ciphers should be preferred over client ciphers when using the SSLv3 and TLS protocols (Allowed values: `on`, `off`. Default: `off`)|
| WORKER_CONNECTIONS  | Maximum number of simultaneous connections that can be opened by a worker process (Default: `1024`) |

### Openresty ENV Variables

Openresty uses the same environment variables as the nginx version.

### ModSecurity ENV Variables

All these variables impact in configuration directives in the modsecurity engine running inside the container. The [reference manual](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)) has the extended documentation, and for your reference we list the specific directive we change when you modify the ENV variables for the container.

| Name     | Description|
| -------- | ------------------------------------------------------------------- |
| MODSEC_ARGUMENT_SEPARATOR | A character to use as the separator for `application/x-www-form-urlencoded` content. (Default: `&`). :warning: Do not touch unless you really know what you are doing. See [SecArgumentSeparator](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#secargumentseparator) |
| MODSEC_ARGUMENTS_LIMIT | An integer indicating the maximum number of arguments that can be processed before setting the `REQBODY_ERROR` variable (Default `1000`). See [SecArgumentsLimit](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#secargumentslimit)|
| MODSEC_AUDIT_ENGINE  | A string used to configure the audit engine, which logs complete transactions (Default: `RelevantOnly`). Accepted values: `On`, `Off`, `RelevantOnly`. See [SecAuditEngine](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#SecAuditEngine) for additional information. |
| MODSEC_AUDIT_LOG  | A string indicating the path to the main audit log file or the concurrent logging index file (Default: `/dev/stdout`) |
| MODSEC_AUDIT_LOG_FORMAT  | A string indicating the output format of the AuditLogs (Default: `JSON`). Accepted values: `JSON`, `Native`. See [SecAuditLogFormat](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#SecAuditLogFormat) for additional information. |
| MODSEC_AUDIT_LOG_PARTS  | A string that defines which parts of each transaction are going to be recorded in the audit log (Default: `'ABIJDEFHZ'`). See [SecAuditLogParts](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)#secauditlogparts) for the accepted values. |
| MODSEC_AUDIT_LOG_RELEVANT_STATUS | A regular expression string that defines the http error codes that are relevant for audit logging (Default: `"^(?:5|4(?!04))"`). See [SecAuditLogRelevantStatus](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#secauditlogrelevantstatus) |
| MODSEC_AUDIT_LOG_TYPE  | A string indicating the type of audit logging mechanism to be used (Default: `Serial`). Accepted values: `Serial`, `Concurrent` (`HTTPS` works only on Nginx - v3). See [SecAuditLogType](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#secauditlogtype) for additional information. |
| MODSEC_COOKIE_FORMAT | The cookie format used (Default: `0` use Netscape cookies) :warning: Do not touch unless you really know what you are doing. See [SecCookieFormat](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#seccookieformat). |
| MODSEC_AUDIT_STORAGE_DIR  | A string indicating the directory where concurrent audit log entries are to be stored (Default: `/var/log/modsecurity/audit/`) |
| MODSEC_DATA_DIR  | A string indicating the path where persistent data (e.g., IP address data, session data, and so on) is to be stored (Default: `/tmp/modsecurity/data`) |
| MODSEC_DEBUG_LOG  | A string indicating the path to the ModSecurity debug log file (Default: `/dev/null`) |
| MODSEC_DEBUG_LOGLEVEL  | An integer indicating the verboseness of the debug log data (Default: `0`). Accepted values: `0` - `9`. See [SecDebugLogLevel](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)#secdebugloglevel). |
| MODSEC_DEFAULT_PHASE1_ACTION | ModSecurity string with the contents for the default action in phase 1 (Default: `'phase:1,log,auditlog,pass,tag:\'\${MODSEC_TAG}\''`) |
| MODSEC_DEFAULT_PHASE2_ACTION | ModSecurity string with the contents for the default action in phase 2 (Default: `'phase:2,log,auditlog,pass,tag:\'\${MODSEC_TAG}\''`) |
| MODSEC_DISABLE_BACKEND_COMPRESSION  | A string indicating whether or not to disable backend compression (Default: `On`). Allowed values: `On`, `Off`. See [SecDisableBackendCompression](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)#secdisablebackendcompression) for more. Only supported in ModSecurity 2.x, will have no effect on 3.x |
| MODSEC_PCRE_MATCH_LIMIT  | An integer value indicating the limit for the number of internal executions in the PCRE function (Default: `100000`) (Only valid for Apache - v2). See [SecPcreMatchLimit](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)#SecPcreMatchLimit) |
| MODSEC_PCRE_MATCH_LIMIT_RECURSION  | An integer value indicating the limit for the depth of recursion when calling PCRE function (Default: `100000`) |
| MODSEC_REQ_BODY_ACCESS  | A string value allowing ModSecurity to access request bodies (Default: `On`). Allowed values: `On`, `Off`. See [SecRequestBodyAccess](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)#secrequestbodyaccess) for more information. |
| MODSEC_REQ_BODY_JSON_DEPTH_LIMIT | An integer value indicating the maximum JSON request depth (Default: `512`). See [SecRequestBodyJsonDepthLimit](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#SecRequestBodyJsonDepthLimit) for additional information. |
| MODSEC_REQ_BODY_LIMIT_ACTION  | A string value for the action when `SecRequestBodyLimit` is reached (Default: `Reject`). Accepted values: `Reject`, `ProcessPartial`. See [SecRequestBodyLimitAction](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)#secrequestbodylimitaction) for additional information. |
| MODSEC_REQ_BODY_LIMIT  | An integer value indicating the maximum request body size  accepted for buffering (Default: `13107200`). See [SecRequestBodyLimit](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)#secrequestbodylimit) for additional information. |
| MODSEC_REQ_BODY_NOFILES_LIMIT  | An integer indicating the maximum request body size ModSecurity will accept for buffering (Default: `131072`). See [SecRequestBodyNoFilesLimit](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)#secrequestbodynofileslimit) for more information. |
| MODSEC_RESP_BODY_ACCESS  | A string value allowing ModSecurity to access response bodies (Default: `On`). Allowed values: `On`, `Off`. See [SecResponseBodyAccess](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#secresponsebodyaccess) for more information. |
| MODSEC_RESP_BODY_LIMIT_ACTION  | A string value for the action when `SecResponseBodyLimit` is reached (Default: `ProcessPartial`). Accepted values: `Reject`, `ProcessPartial`. See [SecResponseBodyLimitAction](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)#secresponsebodylimitaction) for additional information. |
| MODSEC_RESP_BODY_LIMIT  | An integer value indicating the maximum response body size accepted for buffering (Default: `1048576`) |
| MODSEC_RESP_BODY_MIMETYPE  | A string with the list of mime types that will be analyzed in the response (Default: `'text/plain text/html text/xml'`). You might consider adding `application/json` documented [here](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-\(v2.x\)#secresponsebodymimetype). |
| MODSEC_RULE_ENGINE  | A string value enabling ModSecurity itself (Default: `On`). Accepted values: `On`, `Off`, `DetectionOnly`. See [SecRuleEngine](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#secruleengine) for additional information. |
| MODSEC_SERVER_SIGNATURE  | Sets the directive [SecServerSignature](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#secserversignature) and instructs ModSecurity to change the data presented in the "Server:" response header token when Apache `ServerTokens` directive is set to `Full`. Also see Apache `SERVER_TOKENS`. Only supported in ModSecurity 2.x, will have no effect on 3.x. (Default: `Apache`). |
| MODSEC_STATUS_ENGINE  | A string used to configure the status engine, which sends statistical information (Default: `Off`). Accepted values: `On`, `Off`. See [SecStatusEngine](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#SecStatusEngine) for additional information. |
| MODSEC_TAG  | A string indicating the default tag action, which will be inherited by the rules in the same configuration context (Default: `modsecurity`) |
| MODSEC_TMP_DIR  | A string indicating the path where temporary files will be created (Default: `/tmp/modsecurity/tmp`) |
| MODSEC_TMP_SAVE_UPLOADED_FILES  | A string indicating if temporary uploaded files are saved (Default: `On`) (only relevant in Apache - ModSecurity v2) |
| MODSEC_UNICODE_MAPPING | The unicode Code Point to use form the default file(Default: `20127`). See [SecUnicodeMapFile](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#secunicodemapfile) |
| MODSEC_UPLOAD_DIR  | A string indicating the path where intercepted files will be stored (Default: `/tmp/modsecurity/upload`) |
| MODSEC_UPLOAD_FILE_MODE | (Default: `0600`) |
| MODSEC_UPLOAD_KEEP_FILES | Configures whether or not the intercepted files will be kept after transaction is processed.  (Default: `RelevantOnly` on Apache, `Off` on nginx) Accepted values: `On`, `Off`, `RelevantOnly` (only modsec2). See [SecUploadKeepFiles](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29#secuploadkeepfiles) and [libmodsecurity3](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v3.x%29#secuploadkeepfiles)

### CRS specific

| Name     | Description|
| -------- | ------------------------------------------------------------------- |
| ALLOWED_HTTP_VERSIONS | A space-separated list of the allowed HTTP versions (Default: `HTTP/1.0 HTTP/1.1 HTTP/2 HTTP/2.0`). CRS 4.31.0 and later expect pipe-enclosed entries (`\|HTTP/1.1\| \|HTTP/2\|`). Space-separated values are converted to that format automatically, so they work with every image; prefer them over pipe-enclosed values, which break CRS versions before 4.31.0 |
| ALLOWED_METHODS | A space-separated list of the allowed HTTP methods (Default: `GET HEAD POST OPTIONS`). CRS 4.31.0 and later expect pipe-enclosed entries (`\|GET\| \|POST\|`). Space-separated values are converted to that format automatically, so they work with every image; prefer them over pipe-enclosed values, which break CRS versions before 4.31.0 |
| ALLOWED_REQUEST_CONTENT_TYPE | A string indicating the allowed_request_content_type (Default: `\|application/x-www-form-urlencoded\| \|multipart/form-data\| \|multipart/related\| \|text/xml\| \|application/xml\| \|application/soap+xml\| \|application/json\| \|application/cloudevents+json\| \|application/cloudevents-batch+json\|`) |
| ALLOWED_REQUEST_CONTENT_TYPE_CHARSET | A string indicating the allowed_request_content_type_charset (Default: `\|utf-8\| \|iso-8859-1\| \|iso-8859-15\| \|windows-1252\|`) |
| ANOMALY_INBOUND | An integer indicating the inbound_anomaly_score_threshold (Default: `5`) |
| ANOMALY_OUTBOUND | An integer indicating the outbound_anomaly_score_threshold (Default: `4`) |
| ARG_LENGTH | An integer indicating the arg_length (Default: `unlimited`) |
| ARG_NAME_LENGTH | An integer indicating the arg_name_length (Default: `unlimited`) |
| BLOCKING_PARANOIA | (:new: Replaces `PARANOIA` in CRSv4) An integer indicating the paranoia level (Default: `1`) |
| COMBINED_FILE_SIZES | An integer indicating the combined_file_sizes (Default: `unlimited`) |
| CRS_DISABLE_PLUGINS | A boolean indicating whether plugins will be **disabled** (Only from v4 and up. Default: `0`) |
| CRS_ENABLE_TEST_MARKER | A boolean indicating whether to write test markers to the log file (Used for running the CRS test suite. Default: `0`) |
| DETECTION_PARANOIA | (:new: Replaces `EXECUTING_PARANOIA` in CRSv4) An integer indicating the detection_paranoia_level (Default: `BLOCKING_PARANOIA`) |
| ENFORCE_BODYPROC_URLENCODED | A boolean indicating the enforce_bodyproc_urlencoded (Default: `0`) |
| EXECUTING_PARANOIA | An integer indicating the executing_paranoia_level (Default: `PARANOIA`) |
| MANUAL_MODE | A boolean indicating that you are providing your own `crs-setup.conf` file mounted as volume. (Default: `0` == automatic mode). ⚠️  None of the following variables are used if you set it to `1`. |
| MAX_FILE_SIZE | An integer indicating the max_file_size (Default: `unlimited`) |
| MAX_NUM_ARGS | An integer indicating the max_num_args (Default: `unlimited`) |
| PARANOIA | An integer from `1` through `4`, indicating the paranoia level (Default: `1`) |
| REPORTING_LEVEL | An integer from `0` through `5`, indicating the level of verbosity when reporting anomaly scores. See [rule 900115](https://github.com/coreruleset/coreruleset/blob/1a8f408ea730c7447e0dbb009ac3cef88368f74e/crs-setup.conf.example#L349) for details. (Default: `4`) |
| RESTRICTED_EXTENSIONS | A string indicating the restricted_extensions; embedded newlines are replaced by spaces (Default: `.asa/ .asax/ .ascx/ .axd/ .backup/ .bak/ .bat/ .cdx/ .cer/ .cfg/ .cmd/ .com/ .config/ .conf/ .cs/ .csproj/ .csr/ .dat/ .db/ .dbf/ .dll/ .dos/ .htr/ .htw/ .ida/ .idc/ .idq/ .inc/ .ini/ .key/ .licx/ .lnk/ .log/ .mdb/ .old/ .pass/ .pdb/ .pol/ .printer/ .pwd/ .rdb/ .resources/ .resx/ .sql/ .swp/ .sys/ .vb/ .vbs/ .vbproj/ .vsdisco/ .webinfo/ .xsd/ .xsx/`) |
| RESTRICTED_HEADERS_BASIC | A string indicating the restricted_headers_basic (Default: `/content-encoding/ /proxy/ /lock-token/ /content-range/ /if/ /x-http-method-override/ /x-http-method/ /x-method-override/`) |
| RESTRICTED_HEADERS_EXTENDED | A string indicating the restricted_headers_extended (Default: `/accept-charset/`) |
| SKIP_RESPONSE_ANALYSIS | A boolean indicating the crs_skip_response_analysis (Only from v4 and up. Default: `0`). Setting this to `1` skips all `RESPONSE-95x` rules (data leakage, web shells), which avoids the [Request Filter Denial of Service (RFDoS)](https://blog.sicuranext.com/response-filter-denial-of-service-a-new-way-to-shutdown-a-website/) risk on response bodies but disables that protection. See [rule 900500](https://github.com/coreruleset/coreruleset/blob/756f663e43c3e2454652b1c28921ae7f1ca0685e/crs-setup.conf.example#L899) for details. |
| STATIC_EXTENSIONS | A string indicating the static_extensions (Default: `/.jpg/ /.jpeg/ /.png/ /.gif/ /.js/ /.css/ /.ico/ /.svg/ /.webp/`) |
| TOTAL_ARG_LENGTH | An integer indicating the total_arg_length (Default: `unlimited`) |
| VALIDATE_UTF8_ENCODING | A boolean indicating the crs_validate_utf8_encoding (Default: `0`) |

## TLS/HTTPS

> [!IMPORTANT]  
> The default configuration generates a self signed certificate on first run. To use your own certificates (recommended) `COPY` or mount (`-v`) your `server.crt` and `server.key` into `/usr/local/apache2/conf/` or `/etc/nginx/conf/`. Remember to publish the HTTPS port when running the image.
>
> ```bash
> docker build -t my-modsec .
> docker run -p 8443:8443 my-modsec
> ```

TLS is configured on port `8443` and enabled by default.

We use sane intermediate defaults taken from the [Mozilla SSL config tool](https://ssl-config.mozilla.org/). Please review the defaults and choose the ones that best match your needs.

You can set the `*_ALWAYS_TLS_REDIRECT` environment variables to always redirect from `http` to `https`. Requests to `/.well-known/acme-challenge/` are never redirected, so that ACME clients (e.g., Let's Encrypt HTTP-01 validation) keep working. They are forwarded to `BACKEND` like any other request, using the protocol configured there, so `BACKEND` has to serve the challenge token; the container does not answer them itself.

## Mutual TLS with clients

TLS client certificate verification (mutual TLS) makes clients authenticate against a CA you control before their request is inspected and proxied. It is configured through `SSL_VERIFY` and `SSL_CLIENT_CA_CERT_FILE`; `SSL_VERIFY` maps directly to `SSLVerifyClient` (httpd) and `ssl_verify_client` (nginx), so the allowed values differ per variant:

| Setting | httpd | nginx |
| -- | -- | -- |
| `SSL_VERIFY` | `none`, `optional`, `require`, `optional_no_ca` | `off`, `optional`, `optional_no_ca`, `on` |
| require a valid client certificate | `SSL_VERIFY=require` | `SSL_VERIFY=on` |
| accept a certificate without verifying it | `SSL_VERIFY=optional_no_ca` | `SSL_VERIFY=optional_no_ca` |

> [!WARNING]
> **Breaking change for existing users of `SSL_VERIFY`:**
>
> - Enabling client certificate verification (any value other than `none` / `off`) now requires `SSL_CLIENT_CA_CERT_FILE` to name a readable file on both variants. On nginx, configurations that provided the CA through a custom `ssl_client_certificate` include have to set `SSL_CLIENT_CA_CERT_FILE` instead (or mount the CA at its default path, `/etc/nginx/ssl/ca.crt`); the container refuses to start until the CA is available.
> - While `SSL_VERIFY` is enabled, the plain HTTP listener always redirects to HTTPS (with a `301` response to `https://<host>:<SSL_REDIRECT_PORT>`), so requests cannot bypass client certificate verification over HTTP. `SSL_REDIRECT_PORT` defaults to `SSL_PORT`; set it when the TLS listener is reachable on a different external port (for example `SSL_REDIRECT_PORT=443` with `-p 443:8443`, or behind a load balancer). Deployments that must keep serving plain HTTP need to disable `SSL_VERIFY` and terminate TLS (including client certificate verification) in front of the container.
>
> Both changes only take effect while `SSL_VERIFY` is enabled. With client certificate verification disabled, the identity headers and the plain HTTP listener behave as before.

Generate a CA and a client certificate, mount the CA bundle into the container, and require the certificate (the mount paths below are the defaults of `SSL_CLIENT_CA_CERT_FILE`):

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
   -keyout ca.key -out ca.crt -subj "/CN=my-ca"
openssl req -newkey rsa:2048 -nodes \
   -keyout client.key -out client.csr -subj "/CN=my-client"
openssl x509 -req -days 365 -in client.csr -CA ca.crt -CAkey ca.key \
   -CAcreateserial -out client.crt

# Apache
docker run -p 8443:8443 \
   -e SSL_VERIFY=require \
   -v ./ca.crt:/usr/local/apache2/conf/ca.crt:ro \
   owasp/modsecurity-crs:apache

# nginx
docker run -p 8443:8443 \
   -e SSL_VERIFY=on \
   -v ./ca.crt:/etc/nginx/ssl/ca.crt:ro \
   owasp/modsecurity-crs:nginx

curl --insecure --cert client.crt --key client.key https://localhost:8443/
```

> [!NOTE]
> Enabling `SSL_VERIFY` (any value other than `none` / `off`) requires TLS (`SSL_ENGINE=on` on httpd, which is the default) and automatically enables a `301` redirect from the plain HTTP listener (`PORT`) to the HTTPS endpoint (`SSL_PORT`), so unauthenticated HTTP requests cannot bypass client certificate verification.
>
> With any `SSL_VERIFY` value other than `none` / `off`, `SSL_CLIENT_CA_CERT_FILE` has to name a readable file: the container refuses to start otherwise, because falling back silently would accept unauthenticated clients. The exception is `optional_no_ca`, which accepts client certificates without verifying them and does not need a CA. The mounted files have to be readable by the unprivileged user the container runs as.
>
> `--insecure` is only needed for this example because the image generated a self-signed server certificate on first run; real clients must validate the server certificate instead (e.g. `curl --cacert ...`).
>
> Do not mount the CA bundle into `${NGINX_HOME}/conf` on nginx images: that directory is where the server certificate is generated at startup, and when Docker creates it for the mount it does so as root, which the unprivileged user cannot write to. The default `/etc/nginx/ssl/ca.crt` is safe.
>
> Both the client ↔ WAF connection and the connection to the backend are configured independently: `SSL_VERIFY` and `SSL_CLIENT_CA_CERT_FILE` cover the client ↔ WAF connection, the `PROXY_SSL*` variables the WAF ↔ backend connection.

**Forwarding the client identity**: when a client presents a certificate, the proxy sends its subject DN and the verification result to the backend in the `${SSL_CLIENT_HEADER_PREFIX}Client-DN` and `${SSL_CLIENT_HEADER_PREFIX}Client-Verify` request headers (`SSL_CLIENT_HEADER_PREFIX` defaults to `X-SSL-`, yielding `X-SSL-Client-DN` and `X-SSL-Client-Verify`). `${SSL_CLIENT_HEADER_PREFIX}Client-DN` is only forwarded when the certificate verified successfully (`${SSL_CLIENT_HEADER_PREFIX}Client-Verify: SUCCESS`): the claimed subject of a certificate that was accepted without verification (`optional_no_ca`, reported as `GENEROUS` on httpd and `FAILED:...` on nginx) is not forwarded as an identity. Without a client certificate the headers are not sent, and client-supplied `${SSL_CLIENT_HEADER_PREFIX}Client-*` headers are removed before forwarding, so the forwarded identity cannot be forged. These headers are only touched while client certificate verification is enabled; with `SSL_VERIFY` disabled, client-supplied values pass through unchanged (e.g. when another proxy in front of the container already performs client certificate verification).

**Revocation**: set `SSL_CLIENT_CA_REVOCATION_FILE` to a PEM-encoded CRL bundle to reject revoked client certificates on both variants (httpd [`SSLCARevocationFile`](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslcarevocationfile), nginx [`ssl_crl`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_crl)). A configured revocation file always enables checking: `SSL_CLIENT_CA_REVOCATION_CHECK` selects the mode and defaults to `chain`, which checks the whole certificate chain; `leaf` limits the check to the client certificate itself and is httpd only, since nginx's `ssl_crl` always checks the whole chain. Selecting a mode without a revocation file makes the container refuse to start. On httpd, `SSL_CLIENT_OCSP=on` additionally validates the client certificate chain through OCSP.

## Proxy Configuration

The owasp/modsecurity-crs container images in their default configuration (i.e., without manual changes to / overrides of configuration files) act as reverse proxies and require a running backend at the address specified through the `BACKEND` environment variable.

> [!IMPORTANT]
> Make sure to set the `BACKEND` variable to an address where a web server is listening. Otherwise nothing useful will happen when you send requests to the owasp/modsecurity-crs container (at least not with the default configuration).

ModSecurity is often used in a reverse proxy setup with the following properties:
- reverse proxy acts as public end point
- reverse proxy performs TLS termination (necessary for ModSecurity to inspect content)
- ModSecurity runs on the reverse proxy to filter traffic
- only benign traffic is passed to the backend

This allows one to use ModSecurity without modifying the webserver hosting the underlying application and also protects web servers that ModSecurity cannot currently be embedded into.

Tips:
* the application web server (the one receiving traffic from the reverse proxy) should not listen on a public interface. Only the reverse proxy should be exposed to the public. With Docker, this could mean setting up a network for both containers and only exposing the reverse proxy with `-p 8080:8080`, for example. `docker compose` takes care of this automatically. See the `docker-compose.yaml` for an example setup.

```bash
docker build -t my-modsec . -f
docker run -p 8080:8080 -e BACKEND=http://example.com my-modsec
```

### Mutual TLS between the proxy and the backend

When `PROXY_SSL=on`, the connection to the backend is encrypted and the backend certificate is verified against the CAs in `PROXY_SSL_CA_CERT_FILE`: set `PROXY_SSL_VERIFY=require` on Apache or `PROXY_SSL_VERIFY=on` on nginx (the values differ per variant, because the settings map directly to `SSLProxyVerify` and `proxy_ssl_verify`). If the backend in turn wants to authenticate the proxy, set `PROXY_SSL_CERT_FILE` and `PROXY_SSL_CERT_KEY_FILE` to a PEM-encoded client certificate and its private key that the backend accepts. Mount both files into the container (they do not exist by default):

```bash
# Apache
docker run -p 8080:8080 \
   -e BACKEND=https://backend:8443 \
   -e PROXY_SSL=on \
   -e PROXY_SSL_VERIFY=require \
   -v ./proxy.crt:/usr/local/apache2/conf/proxy.crt:ro \
   -v ./proxy.key:/usr/local/apache2/conf/proxy.key:ro \
   owasp/modsecurity-crs:apache

# nginx
docker run -p 8080:8080 \
   -e BACKEND=https://backend:8443 \
   -e PROXY_SSL=on \
   -e PROXY_SSL_VERIFY=on \
   -e PROXY_SSL_SERVER_NAME=on \
   -v ./proxy.crt:/etc/nginx/conf/proxy.crt:ro \
   -v ./proxy.key:/etc/nginx/conf/proxy.key:ro \
   owasp/modsecurity-crs:nginx
```

The client certificate is used when both files exist. When neither of them exists at the configured paths, the proxy starts without a client certificate. When `PROXY_SSL_CERT_FILE` or `PROXY_SSL_CERT_KEY_FILE` points at paths that do not both hold existing files (a typo in a mount path, or only one of the two mounted), the container refuses to start instead of silently running without a client certificate.
Both variants log the decision at startup — including when the files are mounted but `PROXY_SSL` is not `on`.

The examples also verify the backend certificate: without `PROXY_SSL_VERIFY` the connection to the backend is encrypted but the backend is not authenticated. When the backend certificate is not issued by a CA from the system bundle, mount the backend CA and point `PROXY_SSL_CA_CERT_FILE` at it.
If the backend certificate is issued through an intermediate CA (e.g. Let's Encrypt), also raise the verification depth (e.g. `-e PROXY_SSL_VERIFY_DEPTH=2`), otherwise the chain cannot be verified and proxied requests fail.
On nginx, `PROXY_SSL_SERVER_NAME=on` (as shown) sends the backend name with SNI, which backends serving several names on one address need to select the right certificate.

> [!NOTE]
> On Apache the certificate and the key are served from a single file (`SSLProxyMachineCertificateFile`). The image concatenates `PROXY_SSL_CERT_FILE` and `PROXY_SSL_CERT_KEY_FILE` into one readable file at startup. On nginx both are configured separately through `proxy_ssl_certificate` and `proxy_ssl_certificate_key`.
>
> On Apache, `PROXY_SSL_CERT_FILE` has to contain only the leaf certificate: mod_ssl pairs the key with the certificate next to it in the combined file, so intermediate certificates in between break the pairing and httpd refuses to start. A full chain (e.g. `fullchain.pem`) is only supported on nginx, where `proxy_ssl_certificate` accepts it.
>
> Encrypted (passphrase-protected) private keys are not supported.
>
> The certificate and the key have to be readable by the unprivileged user the container runs as (`httpd` on the Apache images, `nginx` on the nginx images): a key mounted with `0600 root:root` makes the container fail to start. Relax the permissions if needed (e.g. `chmod 644 proxy.crt proxy.key`).
>
> On nginx images built for a read-only root filesystem (experimental, unpublished; see [Read-only Root Filesystem](#read-only-root-filesystem)), do not mount the certificates into `${NGINX_HOME}/conf`: that directory is populated from the bootstrap copy at startup. Mount them somewhere else and point `PROXY_SSL_CERT_FILE` and `PROXY_SSL_CERT_KEY_FILE` at the mounted paths instead.

### Standalone mode (no backend)

If you don't have a backend to proxy to (e.g. a quick demo, or protecting a plain static site), override `default.conf.template` to drop the `proxy_backend.conf` include and serve files directly instead. See [`examples/standalone-static`](examples/standalone-static) for a working `docker compose` setup.

## ServerName

It is often convenient to set your server name (set to `localhost` by default). To do this simply use the `SERVER_NAME` environment variable.

```bash
docker build -t modsec .
docker run -p 8080:8080 -e SERVER_NAME=myhost my-modsec
```

## ModSecurity CRS Tuning

There are two possible ways to pass ModSecurity CRS tuning rules to the container:

* To map the ModSecurity tuning file(s) via volumes into the container during the run command
* To copy the ModSecurity tuning file(s) into the created container and then start the container

### Map ModSecurity tuning file via volume

```bash
docker run -dti --rm \
   -p 8080:8080 \
   -v /path/to/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf \
   -v /path/to/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf:/etc/modsecurity.d/owasp-crs/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf \
   owasp/modsecurity-crs:apache
```

### Copy ModSecurity tuning file into created container

This example can be helpful when no volume mounts are possible (some CI pipelines).

```bash
docker create -ti --name modseccrs \
   -p 8080:8080 \
   owasp/modsecurity-crs:apache

docker cp /path/to/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf \
   modseccrs:/etc/modsecurity.d/owasp-crs/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf

docker start modseccrs
```

## Full docker run example of possible setup

The following example illustrates how to use `docker run` with some of the variables. Its purpose is illustration only and it should not be used to run a container in production.

Some important things to note:
- Error and audit logs are enabled and mapped to files on the host, so that their contents are accessible and don't pollute the container filesystem. Docker requires these files to exist, otherwise they would be created as directories, hence the use of the `touch ...` commands.
- For containers with read-only filesystems, the volumes might have to be specified differently, e.g., using `tmpfs`. Alternatively, if only one log output is required, the output could be redirected to `stdout` (`/proc/self/fd/2`).
- The example expects a backend web server to be running at `localhost:8081`.

```bash
touch /tmp/host-fs-auditlog.log
touch /tmp/host-fs-errorlog.log
docker run \
   -dti \
   -p 8080:8080 \
   --rm \
   -v /tmp/host-fs-auditlog.log:/var/log/modsec_audit.log \
   -v /tmp/host-fs-errorlog.log:/var/log/modsec_error.log \
   -e MODSEC_AUDIT_ENGINE=on \
   -e MODSEC_AUDIT_LOG=/var/log/modsec_audit.log \
   -e LOGLEVEL=warn \
   -e ERRORLOG=/var/log/modsec_error.log \
   -e BLOCKING_PARANOIA=2 \
   -e DETECTION_PARANOIA=2 \
   -e ENFORCE_BODYPROC_URLENCODED=1 \
   -e ANOMALY_INBOUND=10 \
   -e ANOMALY_OUTBOUND=5 \
   -e ALLOWED_METHODS="GET POST PUT" \
   -e ALLOWED_REQUEST_CONTENT_TYPE="text/xml|application/xml|text/plain" \
   -e ALLOWED_REQUEST_CONTENT_TYPE_CHARSET="utf-8|iso-8859-1" \
   -e ALLOWED_HTTP_VERSIONS="HTTP/1.1 HTTP/2 HTTP/2.0" \
   -e RESTRICTED_EXTENSIONS=".cmd/ .com/ .config/ .dll/" \
   -e RESTRICTED_HEADERS="/proxy/ /if/" \
   -e STATIC_EXTENSIONS="/.jpg/ /.jpeg/ /.png/ /.gif/" \
   -e MAX_NUM_ARGS=128 \
   -e ARG_NAME_LENGTH=50 \
   -e ARG_LENGTH=200 \
   -e TOTAL_ARG_LENGTH=6400 \
   -e MAX_FILE_SIZE=100000 \
   -e COMBINED_FILE_SIZES=1000000 \
   -e TIMEOUT=60 \
   -e SERVER_ADMIN=root@localhost \
   -e SERVER_NAME=localhost \
   -e PORT=8080 \
   -e MODSEC_RULE_ENGINE=on \
   -e MODSEC_REQ_BODY_ACCESS=on \
   -e MODSEC_REQ_BODY_LIMIT=13107200 \
   -e MODSEC_REQ_BODY_NOFILES_LIMIT=131072 \
   -e MODSEC_RESP_BODY_ACCESS=on \
   -e MODSEC_RESP_BODY_LIMIT=524288 \
   -e MODSEC_PCRE_MATCH_LIMIT=1000 \
   -e MODSEC_PCRE_MATCH_LIMIT_RECURSION=1000 \
   -e VALIDATE_UTF8_ENCODING=1 \
   -e CRS_ENABLE_TEST_MARKER=1 \
   -e BACKEND="http://localhost:8081" \
   owasp/modsecurity-crs:apache
```

## Kubernetes

:warning: If you see this error in your k8s deployment logs:

```
...
/docker-entrypoint.d/20-envsubst-on-templates.sh: 53: envsubst: Argument list too long
```

This happens because kubernetes is injecting service related environment variables. Adding `enableServiceLinks: false` in your pod spec, solves the problem:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: my-deployment
spec:
  replicas: 1
  template:
    spec:
      enableServiceLinks: false
      containers:
        - name: my-container
          image: owasp/modsecurity-crs:4.8.0-nginx-202411071011
```
