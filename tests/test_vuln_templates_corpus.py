"""Every shipped detection template, exercised positively AND negatively.

WHY THIS FILE EXISTS
--------------------
A template that only has a positive case proves that the matcher can fire on a body
somebody wrote to make it fire. It does not prove the matcher discriminates. The
failure mode that actually ships is a matcher so loose it fires on every normal site
-- `body_contains: "html"`, a header check that matches an absent header, a status
matcher alone -- and that failure mode is invisible until a customer sees 400
findings on their marketing page.

So each template in ``compliance_os/data/vuln_templates/`` has BOTH:
  * a positive response that must produce exactly one finding, and
  * a negative response that must produce none.

There are also two corpus-wide negatives for every template: the shared benign
baseline (a hardened 200 response) and, for the header-absence templates, the same
response with the security headers present. The negative cases are real responses,
not "the positive with a field deleted by a helper": the point is to encode what a
*healthy* target looks like for that specific check.

Everything runs through :func:`compliance_os.vuln_engine.run` with an injected
fetcher, so the code under test is the real matcher and the real finding builder,
not a reimplementation of them. No network access.
"""

from __future__ import annotations

import glob
import os
import sys
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import pytest
import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from compliance_os import vuln_engine as ve  # noqa: E402

TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "compliance_os", "data", "vuln_templates")

# A public IP literal: ssrf allows it without a DNS query, and the fetcher is injected
# so no packet is ever sent. Using a domain would add an unnecessary DNS dependency.
SCAN_HOST = "93.184.216.34"

LAB_ORIGIN = "https://kratossec-lab.example"


# --------------------------------------------------------------------- fixtures
class Resp:
    """One canned HTTP response. ``echo_origin`` makes the server reflect Origin,
    which is how a real permissive-CORS endpoint behaves and is what the reflection
    template is supposed to detect."""

    __slots__ = ("status", "headers", "body", "echo_origin")

    def __init__(self, status: int = 200, headers: Optional[Dict[str, str]] = None,
                 body: str = "", echo_origin: bool = False):
        self.status = status
        self.headers = dict(headers or {})
        self.body = body
        self.echo_origin = echo_origin

    def as_tuple(self, request_headers: Dict[str, str]) -> Tuple[int, Dict[str, str], str]:
        headers = dict(self.headers)
        if self.echo_origin:
            origin = ""
            for key, value in (request_headers or {}).items():
                if key.lower() == "origin":
                    origin = value
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
        return self.status, headers, self.body


def R(status: int = 200, headers: Optional[Dict[str, str]] = None, body: str = "",
      echo_origin: bool = False) -> Resp:
    return Resp(status, headers, body, echo_origin)


# A genuinely hardened response: every baseline header a healthy site should send,
# a versionless Server banner, and a body with no exposed-file or panel markers.
SAFE_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
    "Server": "nginx",
    "Allow": "GET, HEAD",
}
BENIGN_BODY = "<!doctype html><html><head><title>Acme</title></head><body><h1>Welcome</h1></body></html>"
BENIGN = R(200, SAFE_HEADERS, BENIGN_BODY)

# A session cookie that sets every attribute: the negative for the cookie templates.
HARDENED_COOKIE = {"Set-Cookie": "session=opaquevalue; Secure; HttpOnly; SameSite=Lax"}

DOTENV_BODY = "APP_ENV=production\nDB_HOST=db\nDB_PASSWORD=LabS3cretValue\n"
SECRET_JSON = ('{"propertySources":[{"name":"systemEnvironment","properties":'
               '{"SPRING_DATASOURCE_PASSWORD":{"value":"LabS3cretValue"}}}]}')

# ------------------------------------------------------- template id -> fixtures
CASES: Dict[str, Dict[str, Resp]] = {
    # ---------------------------------------------------------------- (a) exposure
    "exposed-git-config": {
        "positive": R(200, {}, '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n'
                               '[remote "origin"]\n\turl = https://github.com/acme/repo.git\n'),
        "negative": R(200, {}, BENIGN_BODY),
    },
    "exposed-git-head": {
        "positive": R(200, {}, "ref: refs/heads/main\n"),
        "negative": R(200, {}, BENIGN_BODY),
    },
    "exposed-git-logs-head": {
        "positive": R(200, {}, "0000000000000000000000000000000000000000 "
                               "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678 "
                               "Alice <alice@example.com> 1700000000 +0000\t"
                               "commit (initial): add app\n"),
        "negative": R(404, {}, "Not Found"),
    },
    "exposed-svn-entries": {
        "positive": R(200, {}, "12\ndir\n8\nhttps://svn.example.com/repo\n"),
        "negative": R(404, {}, "Not Found"),
    },
    "exposed-svn-wc-db": {
        "positive": R(200, {}, "SQLite format 3\x00\x00\x00\x00binary"),
        "negative": R(404, {}, "Not Found"),
    },
    "exposed-hg-requires": {
        "positive": R(200, {}, "revlogv1\nstore\ndotencode\n"),
        "negative": R(404, {}, "Not Found"),
    },
    "exposed-dotenv": {
        "positive": R(200, {}, DOTENV_BODY),
        "negative": R(200, {"Content-Type": "text/html"}, BENIGN_BODY),
    },
    "exposed-dotenv-local": {
        "positive": R(200, {}, "APP_ENV=local\nDB_PASSWORD=LabS3cretValue\n"),
        "negative": R(200, {}, BENIGN_BODY),
    },
    "exposed-dotenv-production": {
        "positive": R(200, {}, "APP_ENV=production\nJWT_SIGNING_KEY=LabS3cretValue\n"),
        "negative": R(200, {}, BENIGN_BODY),
    },
    "exposed-ds-store": {
        "positive": R(200, {}, "Bud1\x00\x00\x00\x05\x00\x00\x10\x00\x00\x00\x00\x00"),
        "negative": R(404, {}, "Not Found"),
    },
    "exposed-docker-compose": {
        "positive": R(200, {}, "services:\n  db:\n    image: postgres:16\n"
                               "    environment:\n      POSTGRES_PASSWORD: LabS3cretValue\n"),
        "negative": R(200, {}, "version: '3'\n"),
    },
    "exposed-dockerfile": {
        "positive": R(200, {}, "FROM python:3.12-slim\nRUN pip install -r requirements.txt\n"),
        "negative": R(200, {}, "server: nginx\n"),
    },
    "exposed-wp-config-backup": {
        "positive": R(200, {}, "<?php\ndefine('DB_NAME','wp');\ndefine('DB_USER','wp');\n"
                               "define('DB_PASSWORD','LabS3cretValue');\n"),
        "negative": R(404, {}, "Not Found"),
    },
    "exposed-aws-credentials": {
        "positive": R(200, {}, "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
                               "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/EXAMPLEKEY\n"),
        "negative": R(404, {}, "Not Found"),
    },
    "exposed-ssh-private-key": {
        "positive": R(200, {}, "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                               "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n"
                               "-----END OPENSSH PRIVATE KEY-----\n"),
        "negative": R(200, {}, "Keys are managed centrally.; no key material here.\n"),
    },
    "exposed-ssh-authorized-keys": {
        "positive": R(200, {}, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleMaterial "
                               "ci@build-host\n"),
        "negative": R(404, {}, "Not Found"),
    },
    "exposed-phpinfo": {
        "positive": R(200, {}, "<html><head><title>phpinfo()</title></head><body>"
                               "<h1>PHP Version 8.2.10</h1><table>"
                               "<tr><td>Loaded Configuration File</td>"
                               "<td>/etc/php/8.2/fpm/php.ini</td></tr></table></body></html>"),
        "negative": R(404, {}, "Not Found"),
    },
    "apache-server-status": {
        "positive": R(200, {}, "<html><head><title>Apache Server Status for localhost"
                               "</title></head><body><h1>Apache Server Status for localhost"
                               "</h1><p>2 requests currently being processed, 8 idle"
                               "</p></body></html>"),
        "negative": R(404, {}, "Not Found"),
    },
    "nginx-stub-status": {
        "positive": R(200, {}, "Active connections: 2 \nserver accepts handled requests\n"
                               " 100 100 200 \nReading: 0 Writing: 1 Waiting: 1 \n"),
        "negative": R(404, {}, "Not Found"),
    },
    "exposed-web-config": {
        "positive": R(200, {}, "<configuration><system.webServer><security>"
                               "<requestFiltering/></security></system.webServer>"
                               "<connectionStrings><add name=\"db\" connectionString=\"Server=db;"
                               "User Id=app;Password=LabS3cretValue\"/></connectionStrings>"
                               "</configuration>"),
        "negative": R(404, {}, "Not Found"),
    },
    "exposed-application-yml": {
        "positive": R(200, {}, "spring:\n  datasource:\n    url: jdbc:postgresql://db/app\n"
                               "    password: LabS3cretValue\n  jpa:\n    hibernate:\n"
                               "      ddl-auto: validate\n"),
        "negative": R(200, {}, "server:\n  port: 8080\n"),
    },
    "exposed-application-properties": {
        "positive": R(200, {}, "spring.datasource.url=jdbc:postgresql://db:5432/app\n"
                               "spring.datasource.password=LabS3cretValue\n"),
        "negative": R(200, {}, "spring.application.name=api\nserver.port=8080\n"),
    },
    "exposed-package-json": {
        "positive": R(200, {}, '{"name":"web","version":"1.2.3","dependencies":'
                               '{"react":"18.2.0","next":"14.0.0"}}'),
        "negative": R(200, {}, '{"name":"web"}'),
    },
    "exposed-composer-json": {
        "positive": R(200, {}, '{"require":{"monolog/monolog":"^3.0"},'
                               '"autoload":{"psr-4":{"App\\\\":"src/"}}}'),
        "negative": R(200, {}, '{"name":"acme/app","description":"a package"}'),
    },
    "security-txt-missing": {
        "positive": R(404, {}, "Not Found"),
        "negative": R(200, {}, "Contact: mailto:security@acme.example\n"
                               "Expires: 2026-12-31T00:00:00.000Z\n"
                               "Preferred-Languages: en, fr\n"),
    },

    # ----------------------------------------------------- (b) panels & debug APIs
    "spring-actuator-exposed": {
        "positive": R(200, {}, '{"_links":{"self":{"href":"http://localhost:8080/actuator"},'
                               '"health":{"href":"http://localhost:8080/actuator/health"}}}'),
        "negative": R(404, {}, '{"timestamp":"2026-01-01","status":404,"error":"Not Found"}'),
    },
    "actuator-env-exposed": {
        "positive": R(200, {}, SECRET_JSON),
        "negative": R(404, {}, '{"timestamp":"2026-01-01","status":404,"error":"Not Found"}'),
    },
    "actuator-heapdump-exposed": {
        "positive": R(200, {"Content-Type": "application/octet-stream"},
                      "JAVA PROFILE 1.0.2\x00\x00\x00\x08jvm-heap"),
        "negative": R(404, {}, "Not Found"),
    },
    "actuator-mappings-exposed": {
        "positive": R(200, {}, '{"contexts":{"application":{"mappings":{"dispatcherServlet":'
                               '[{"predicate":"/api/**","handler":"apiController"}]}}}}'),
        "negative": R(404, {}, '{"status":404}'),
    },
    "actuator-health-details": {
        "positive": R(200, {}, '{"status":"UP","components":{"db":{"status":"UP",'
                               '"details":{"database":"PostgreSQL"}}}}'),
        "negative": R(200, {}, '{"status":"UP"}'),
    },
    "swagger-ui-exposed": {
        "positive": R(200, {}, '<html><head><link rel="stylesheet" href="./swagger-ui.css">'
                               '</head><body><div id="swagger-ui"></div></body></html>'),
        "negative": R(404, {}, "Not Found"),
    },
    "openapi-json-exposed": {
        "positive": R(200, {}, '{"openapi":"3.1.0","info":{"title":"API"},'
                               '"paths":{"/api/clients":{"get":{"summary":"list"}}}}'),
        "negative": R(404, {}, '{"detail":"Not Found"}'),
    },
    "openapi-yaml-exposed": {
        "positive": R(200, {}, "openapi: 3.1.0\npaths:\n  /api/clients:\n    get: {}\n"),
        "negative": R(404, {}, "Not Found"),
    },
    "graphql-introspection-enabled": {
        "positive": R(200, {}, '{"data":{"__schema":{"queryType":{"name":"Query"}}}}'),
        "negative": R(200, {}, '{"errors":[{"message":"introspection is disabled"}]}'),
    },
    "prometheus-metrics-exposed": {
        "positive": R(200, {}, "# HELP http_requests_total Total requests\n"
                               "# TYPE http_requests_total counter\n"
                               "http_requests_total{path=\"/api\"} 42\n"),
        "negative": R(404, {}, "Not Found"),
    },
    "elasticsearch-cluster-health": {
        "positive": R(200, {}, '{"cluster_name":"prod","status":"yellow",'
                               '"number_of_nodes":3}'),
        "negative": R(401, {}, '{"error":{"type":"security_exception"},'
                               '"status":401}'),
    },
    "elasticsearch-cat-indices": {
        "positive": R(200, {}, "green open logs-2026.01 5 1 100 0 1mb 1mb\n"
                               "yellow open audit-2026 1 1 40 0 500kb 500kb\n"),
        "negative": R(401, {}, '{"error":{"type":"security_exception"},"status":401}'),
    },
    "docker-registry-catalog": {
        "positive": R(200, {}, '{"repositories":["app/api","app/worker"]}'),
        "negative": R(401, {}, '{"errors":[{"code":"UNAUTHORIZED",'
                               '"message":"authentication required"}]}'),
    },
    "docker-daemon-api-exposed": {
        "positive": R(200, {}, '{"Version":"24.0.7","ApiVersion":"1.43",'
                               '"GitCommit":"abc1234","Os":"linux"}'),
        "negative": R(404, {}, '{"message":"page not found"}'),
    },
    "kubernetes-apiserver-open": {
        "positive": R(200, {}, '{"kind":"APIVersions","versions":["v1"],'
                               '"serverAddressByClientCIDRs":[]}'),
        "negative": R(403, {}, '{"kind":"Status","status":"Failure","code":403,'
                               '"message":"forbidden"}'),
    },
    "kubelet-pods-exposed": {
        "positive": R(200, {}, '{"kind":"PodList","items":[{"metadata":{"name":"api",'
                               '"namespace":"prod"}}]}'),
        "negative": R(401, {}, '{"kind":"Status","code":401,"message":"Unauthorized"}'),
    },
    "jenkins-api-unauthenticated": {
        "positive": R(200, {}, '{"_class":"hudson.model.Hudson","jobs":[{"name":"deploy"}]}'),
        "negative": R(403, {}, '{"message":"Access denied"}'),
    },
    "grafana-api-health-exposed": {
        "positive": R(200, {}, '{"commit":"abc123","database":"ok","version":"10.2.0"}'),
        "negative": R(404, {}, '{"message":"Not found"}'),
    },
    "kibana-status-exposed": {
        "positive": R(200, {}, '{"name":"kibana","version":{"number":"8.11.1",'
                               '"build_hash":"abc"},"status":{"overall":'
                               '{"level":"available"}}}'),
        "negative": R(401, {}, '{"statusCode":401,"error":"Unauthorized"}'),
    },
    "sonarqube-version-exposed": {
        "positive": R(200, {}, "9.9.2.77730\n"),
        "negative": R(401, {}, '{"errors":[{"msg":"Insufficient privileges"}]}'),
    },
    "consul-agent-self": {
        "positive": R(200, {}, '{"Config":{"Datacenter":"dc1","NodeName":"node1"},'
                               '"Member":{"Name":"node1"}}'),
        "negative": R(403, {}, '{"error":"Permission denied"}'),
    },
    "etcd-version-exposed": {
        "positive": R(200, {}, '{"etcdserver":"3.5.9","etcdcluster":"3.5.0"}'),
        "negative": R(404, {}, "Not Found"),
    },
    "rabbitmq-management-exposed": {
        "positive": R(200, {}, '{"management_version":"3.12.0","rabbitmq_version":"3.12.0"}'),
        "negative": R(401, {}, '{"error":"not_authorised","reason":"Login failed"}'),
    },
    "traefik-dashboard-exposed": {
        "positive": R(200, {}, '{"routers":{"api@internal":{"entryPoints":["traefik"]}},'
                               '"services":{"api@internal":{}}}'),
        "negative": R(404, {}, "404 page not found"),
    },
    "harbor-api-exposed": {
        "positive": R(200, {}, '{"harbor_version":"v2.9.1","auth_mode":"db_auth",'
                               '"registry_url":"harbor.example.com"}'),
        "negative": R(401, {}, '{"errors":[{"code":"UNAUTHORIZED"}]}'),
    },
    "minio-console-exposed": {
        "positive": R(200, {}, '<html><head><title>MinIO Console</title></head>'
                               '<body><div id="root"></div></body></html>'),
        "negative": R(200, {}, "<html><head><title>Acme</title></head><body>hi</body></html>"),
    },
    "phpmyadmin-exposed": {
        "positive": R(200, {}, '<html><head><title>phpMyAdmin</title></head><body>'
                               '<form><input name="pma_username"></form></body></html>'),
        "negative": R(404, {}, "Not Found"),
    },
    "adminer-exposed": {
        "positive": R(200, {}, '<html><head><title>Adminer 4.8.1</title></head></html>'),
        "negative": R(404, {}, "Not Found"),
    },
    "solr-admin-exposed": {
        "positive": R(200, {}, '{"system":{"solr_home":"/var/solr/data","version":"9.3.0"}}'),
        "negative": R(401, {}, '{"error":{"msg":"Unauthorized"}}'),
    },

    # ---------------------------------------------- (c) configuration & transport
    "cors-wildcard-with-credentials": {
        "positive": R(200, {"Access-Control-Allow-Origin": "*",
                            "Access-Control-Allow-Credentials": "true"}),
        "negative": R(200, {"Access-Control-Allow-Origin": "*"}),
    },
    "cors-origin-reflection": {
        "positive": R(200, {"Access-Control-Allow-Credentials": "true"}, echo_origin=True),
        "negative": R(200, {"Access-Control-Allow-Origin": "https://app.example.com"},),
    },
    "cors-null-origin-allowed": {
        "positive": R(200, {"Access-Control-Allow-Origin": "null"}),
        "negative": R(200, {"Access-Control-Allow-Origin": "https://app.example.com"}),
    },
    "hsts-missing": {
        "positive": R(200, {}),
        "negative": BENIGN,
    },
    "hsts-weak-max-age": {
        "positive": R(200, {"Strict-Transport-Security": "max-age=300"}),
        "negative": BENIGN,
    },
    "x-frame-options-missing": {
        "positive": R(200, {}),
        "negative": BENIGN,
    },
    "nosniff-missing": {
        "positive": R(200, {}),
        "negative": BENIGN,
    },
    "referrer-policy-missing": {
        "positive": R(200, {}),
        "negative": BENIGN,
    },
    "permissions-policy-missing": {
        "positive": R(200, {}),
        "negative": BENIGN,
    },
    "security-headers-missing": {
        "positive": R(200, {}),
        "negative": BENIGN,
    },
    "cookie-missing-secure": {
        "positive": R(200, {"Set-Cookie": "session=opaquevalue; HttpOnly; SameSite=Lax"}),
        "negative": R(200, HARDENED_COOKIE),
    },
    "cookie-missing-httponly": {
        "positive": R(200, {"Set-Cookie": "session=opaquevalue; Secure; SameSite=Lax"}),
        "negative": R(200, HARDENED_COOKIE),
    },
    "cookie-missing-samesite": {
        "positive": R(200, {"Set-Cookie": "session=opaquevalue; Secure; HttpOnly"}),
        "negative": R(200, HARDENED_COOKIE),
    },
    "directory-listing": {
        "positive": R(200, {"Content-Type": "text/html; charset=utf-8"},
                      "<html><head><title>Index of /backup</title></head><body>"
                      "<h1>Index of /backup</h1><pre><a href=\"../\">../</a></pre>"
                      "</body></html>"),
        "negative": R(200, {"Content-Type": "text/html"}, BENIGN_BODY),
    },
    "django-debug-page": {
        "positive": R(500, {}, "<html><body><h1>Django Version: 5.0</h1>"
                               "<h2>Traceback (most recent call last):</h2></body></html>"),
        "negative": R(500, {}, "<html><body><h1>Server error</h1></body></html>"),
    },
    "laravel-debug-page": {
        "positive": R(500, {}, "<html><head><title>Whoops!</title></head><body>"
                               "<p>Laravel 10.2.0 - Illuminate\\Database\\QueryException"
                               "</p></body></html>"),
        "negative": R(500, {}, "<html><body><h1>Server error</h1></body></html>"),
    },
    "werkzeug-debugger-exposed": {
        "positive": R(500, {}, "<html><head><title>Werkzeug Debugger</title></head><body>"
                               "<script>var CONSOLE_ROOT = \"/console\";</script>"
                               "</body></html>"),
        "negative": R(500, {}, "<html><body><h1>Internal Server Error</h1></body></html>"),
    },
    "express-stack-trace": {
        "positive": R(500, {}, "TypeError: Cannot read properties of undefined\n"
                               "    at Object.<anonymous> "
                               "(/app/node_modules/express/lib/router/index.js:1:1)"),
        "negative": R(500, {}, '{"error":"Internal Server Error"}'),
    },
    "aspnet-stack-trace": {
        "positive": R(500, {}, "<html><body>Server Error. System.NullReferenceException: "
                               "Object reference not set to an instance of an object. "
                               "at ASP.Default_aspx.Page_Load(Object sender)</body></html>"),
        "negative": R(500, {}, "<html><body>An error occurred.</body></html>"),
    },
    "spring-whitelabel-error": {
        "positive": R(500, {}, "<html><body><h1>Whitelabel Error Page</h1>"
                               "<p>There was an unexpected error (type=Internal Server Error,"
                               " status=500).</p></body></html>"),
        "negative": R(200, {}, BENIGN_BODY),
    },
    "http-trace-method-advertised": {
        "positive": R(200, {"Allow": "GET, HEAD, OPTIONS, TRACE"}),
        "negative": R(200, {"Allow": "GET, HEAD"}),
    },
    "http-put-method-advertised": {
        "positive": R(200, {"Allow": "GET, HEAD, PUT, OPTIONS"}),
        "negative": R(200, {"Allow": "GET, HEAD"}),
    },
    "http-webdav-advertised": {
        "positive": R(200, {"Allow": "OPTIONS, GET, HEAD, PROPFIND, COPY, MOVE"}),
        "negative": R(200, {"Allow": "GET, HEAD"}),
    },
    "form-action-cleartext-http": {
        "positive": R(200, {"Content-Type": "text/html"},
                      '<html><body><form method="post" action="http://acme.example/login">'
                      '<input name="user"></form></body></html>'),
        "negative": R(200, {"Content-Type": "text/html"},
                      '<html><body><form method="post" action="/login">'
                      '<input name="user"></form></body></html>'),
    },
    "subdomain-takeover-s3": {
        "positive": R(404, {}, "<Error><Code>NoSuchBucket</Code><Message>The specified "
                               "bucket does not exist</Message></Error>"),
        "negative": R(404, {}, "<Error><Code>AccessDenied</Code></Error>"),
    },
    "subdomain-takeover-github-pages": {
        "positive": R(404, {}, "<html><body><h1>404</h1><p>There isn't a GitHub Pages "
                               "site here.</p></body></html>"),
        "negative": R(404, {}, "<html><body><h1>404 Not Found</h1></body></html>"),
    },
    "subdomain-takeover-heroku": {
        "positive": R(404, {}, "<html><body><h1>No such app</h1>"
                               "<p>There is no app configured at that hostname.</p>"
                               "</body></html>"),
        "negative": R(404, {}, "<html><body><h1>Not Found</h1></body></html>"),
    },
    "subdomain-takeover-azure": {
        "positive": R(404, {}, "<html><body><h1>404 Web Site not found</h1>"
                               "<p>The app service does not exist.</p></body></html>"),
        "negative": R(404, {}, "<html><body><h1>Not Found</h1></body></html>"),
    },
    "subdomain-takeover-fastly": {
        "positive": R(404, {}, "<html><body><h1>Fastly error: unknown domain</h1>"
                               "</body></html>"),
        "negative": R(404, {}, "<html><body><h1>Not Found</h1></body></html>"),
    },
    "subdomain-takeover-shopify": {
        "positive": R(404, {}, "<html><body><h1>Sorry, this shop is currently unavailable"
                               "</h1></body></html>"),
        "negative": R(404, {}, "<html><body><h1>Not Found</h1></body></html>"),
    },

    # ------------------------------------- (d) banners, versions and CVE fingerprints
    "apache-cve-2021-41773": {
        "positive": R(200, {"Server": "Apache/2.4.49 (Unix)"}),
        "negative": R(200, {"Server": "Apache/2.4.58 (Unix)"}),
    },
    "apache-cve-2021-42013": {
        "positive": R(200, {"Server": "Apache/2.4.50 (Unix)"}),
        "negative": R(200, {"Server": "Apache/2.4.58 (Unix)"}),
    },
    "openssh-regresshion-cve-2024-6387": {
        "positive": R(200, {}, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\n"),
        "negative": R(200, {}, "SSH-2.0-OpenSSH_9.8p1 Ubuntu-3ubuntu13.5\n"),
    },
    "nginx-version-disclosure": {
        "positive": R(200, {"Server": "nginx/1.24.0"}),
        "negative": R(200, {"Server": "nginx"}),
    },
    "php-version-disclosure": {
        "positive": R(200, {"X-Powered-By": "PHP/8.2.10"}),
        "negative": R(200, {"X-Powered-By": "Express"}),
    },
    "iis-version-disclosure": {
        "positive": R(200, {"Server": "Microsoft-IIS/10.0"}),
        "negative": R(200, {"Server": "nginx"}),
    },
    "tomcat-version-disclosure": {
        "positive": R(200, {"Server": "Apache-Coyote/1.1"}),
        "negative": R(200, {"Server": "nginx"}),
    },
    "jenkins-version-disclosure": {
        "positive": R(200, {"X-Jenkins": "2.426.1"}),
        "negative": R(200, {"X-Jenkins": ""}),
    },
    "server-version-disclosure": {
        "positive": R(200, {"Server": "nginx/1.24.0"}, "Server: nginx/1.24.0\n"),
        "negative": R(200, {"Server": "nginx"}, BENIGN_BODY),
    },
    "wordpress-user-enumeration": {
        "positive": R(200, {}, '[{"id":1,"name":"admin","slug":"admin"}]'),
        "negative": R(401, {}, '{"code":"rest_cannot_access","message":"Sorry"}'),
    },
    "wordpress-xmlrpc-enabled": {
        "positive": R(200, {}, "XML-RPC server accepts POST requests only."),
        "negative": R(404, {}, "Not Found"),
    },
    "confluence-version-exposure": {
        "positive": R(200, {}, '<meta name="ajs-version-number" content="8.5.4">'
                               "<title>Log in - Confluence</title>"),
        "negative": R(404, {}, "Not Found"),
    },
    "jira-version-exposure": {
        "positive": R(200, {}, '<meta name="ajs-version-number" content="9.12.0">'
                               "<title>Log in - Jira</title>"),
        "negative": R(404, {}, "Not Found"),
    },
    "gitlab-version-exposure": {
        "positive": R(200, {}, '{"version":"16.5.2-ee","revision":"abc123def",'
                               '"kas":{"enabled":true}}'),
        "negative": R(401, {}, '{"message":"401 Unauthorized"}'),
    },
    "citrix-gateway-fingerprint": {
        "positive": R(200, {"Set-Cookie": "NSC_AAABBBBCCCC=ffffffff; path=/"}),
        "negative": R(200, {}),
    },
    "fortinet-fortigate-fingerprint": {
        "positive": R(200, {}, '<html><body><img src="/remote/fgt_lang?lang=en">'
                               "<h1>FortiGate</h1></body></html>"),
        "negative": R(200, {}, "<html><body><h1>Sign in</h1></body></html>"),
    },
    "ivanti-connect-secure-fingerprint": {
        "positive": R(200, {}, '<html><head><link href="/dana-na/css/ds.css"></head>'
                               "<body><h1>Pulse Secure</h1></body></html>"),
        "negative": R(404, {}, "Not Found"),
    },
    "paloalto-globalprotect-fingerprint": {
        "positive": R(200, {"Content-Type": "text/html; charset=utf-8"},
                      "<html><head><title>GlobalProtect Portal</title></head></html>"),
        "negative": R(404, {}, "Not Found"),
    },
}


# --------------------------------------------------------------------- plumbing
def load_shipped() -> Dict[str, ve.Template]:
    """Every shipped template, validated by the real validator."""
    out: Dict[str, ve.Template] = {}
    for path in sorted(glob.glob(os.path.join(TEMPLATE_DIR, "*.yaml"))):
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
        t = ve.validate_template(raw)
        assert t.id not in out, "duplicate template id %s" % t.id
        out[t.id] = t
    return out


SHIPPED = load_shipped()


def make_fetcher(resp: Resp):
    """A fetcher that answers every path with one canned response and records calls."""
    calls: List[Dict[str, Any]] = []

    def _fetch(url: str, method: str, headers: Dict[str, str]):
        parsed = urlsplit(url)
        calls.append({"url": url, "method": method, "headers": dict(headers or {}),
                      "path": parsed.path,
                      "query": parsed.query})
        return resp.as_tuple(headers or {})

    _fetch.calls = calls  # type: ignore[attr-defined]
    return _fetch


def run_one(template_id: str, resp: Resp):
    template = SHIPPED[template_id]
    fetcher = make_fetcher(resp)
    result = ve.run(SCAN_HOST, [template], fetcher=fetcher)
    assert not result.errors, "%s: engine reported errors: %s" % (template_id, result.errors)
    assert result.requests_made >= 1, "%s: no request was made" % template_id
    return result, fetcher


# ------------------------------------------------------------------ the cases
@pytest.mark.parametrize("template_id", sorted(CASES))
def test_positive_case_produces_exactly_one_finding(template_id):
    """The crafted response must match -- and match once, not once per request."""
    result, _ = run_one(template_id, CASES[template_id]["positive"])
    assert len(result.findings) == 1, (
        "%s did not fire on its positive fixture (findings=%d)"
        % (template_id, len(result.findings))
    )
    finding = result.findings[0]
    assert finding.template_id == template_id
    assert finding.severity in {"info", "low", "medium", "high", "critical"}
    assert finding.remediation.strip(), "%s produced a finding with no remediation" % template_id
    assert finding.evidence.strip(), "%s produced a finding with no evidence" % template_id
    assert finding.evidence.startswith("HTTP "), finding.evidence
    assert finding.asset == SCAN_HOST


@pytest.mark.parametrize("template_id", sorted(CASES))
def test_negative_case_produces_no_finding(template_id):
    """A healthy response for this check must NOT match."""
    result, _ = run_one(template_id, CASES[template_id]["negative"])
    assert result.findings == [], (
        "%s fired on its negative fixture: %s"
        % (template_id, [f.template_id for f in result.findings])
    )


@pytest.mark.parametrize("template_id", sorted(CASES))
def test_benign_baseline_produces_no_finding(template_id):
    """Second, independent negative: a fully hardened 200 page.

    This catches the whole class of "fires on every normal site" mistakes -- a
    matcher on a ubiquitous word, a header check that matches absence, a status-only
    matcher -- which a targeted negative can miss because the targeted negative was
    written by the same person who wrote the matcher.
    """
    result, _ = run_one(template_id, BENIGN)
    assert result.findings == [], (
        "%s fired on the hardened baseline page (a false positive on normal traffic): %s"
        % (template_id, result.findings[0].evidence)
    )


def test_every_shipped_template_has_cases():
    missing = sorted(set(SHIPPED) - set(CASES))
    assert not missing, "shipped templates with no test fixture: %s" % missing


def test_no_orphan_cases():
    orphan = sorted(set(CASES) - set(SHIPPED))
    assert not orphan, "fixtures for templates that do not exist: %s" % orphan


def test_every_case_has_both_polarities():
    for tid, spec in CASES.items():
        assert set(spec) == {"positive", "negative"}, tid
        assert spec["positive"].status is not None


def test_corpus_size_meets_the_brief():
    assert len(SHIPPED) >= 80, "only %d templates shipped" % len(SHIPPED)


def test_corpus_covers_all_four_categories():
    cats = {}
    for t in SHIPPED.values():
        cats[t.category] = cats.get(t.category, 0) + 1
    assert set(cats) >= {"exposure", "panel", "configuration", "fingerprint"}, cats
    # Each bucket from the brief must be substantially covered, not token-filled.
    assert cats["exposure"] >= 20, cats
    assert cats["panel"] >= 25, cats
    assert cats["configuration"] >= 20, cats
    assert cats["fingerprint"] >= 15, cats


def test_cors_templates_actually_send_a_foreign_origin():
    """The CORS checks are only meaningful if the request carries an attacker Origin.

    Pinned because a CORS template whose request headers were dropped would still
    "pass" its positive fixture against a server that reflects nothing.
    """
    for tid in ("cors-origin-reflection", "cors-wildcard-with-credentials"):
        _, fetcher = run_one(tid, CASES[tid]["positive"])
        sent = [c["headers"] for c in fetcher.calls]
        assert any(h.get("Origin") == LAB_ORIGIN for h in sent), (
            "%s does not send the controlled Origin header" % tid)


def test_origin_reflection_is_observed_not_assumed():
    """Positive leg proves reflection; negative leg proves a fixed origin does not match.

    Without the second half, "ACAO equals the lab origin" could pass against a server
    that hard-codes that value, which would not be a reflection finding at all.
    """
    hit, _ = run_one("cors-origin-reflection", CASES["cors-origin-reflection"]["positive"])
    assert len(hit.findings) == 1
    miss, fetcher = run_one("cors-origin-reflection",
                            CASES["cors-origin-reflection"]["negative"])
    assert miss.findings == []
    # The negative served a different, fixed origin -- the discriminator is real.
    assert fetcher.calls


def test_evidence_is_redacted_for_secret_bearing_templates():
    """A detection for an exposed secret must not copy the secret into the finding."""
    secret = "LabS3cretValue"
    for tid in ("exposed-dotenv", "exposed-application-properties",
                "exposed-aws-credentials", "actuator-env-exposed"):
        result, _ = run_one(tid, CASES[tid]["positive"])
        assert len(result.findings) == 1, tid
        finding = result.findings[0]
        assert secret not in finding.evidence, (
            "%s stored the raw secret in its evidence: %r" % (tid, finding.evidence))
        assert "AKIAIOSFODNN7EXAMPLE" not in finding.evidence, tid
        assert finding.redactions >= 1, (
            "%s evidence carries a secret but reports no redaction" % tid)


def test_evidence_is_bounded():
    """A huge body cannot inflate the stored finding."""
    big = "A" * 200000
    template = ve.validate_template({
        "id": "bounded-evidence",
        "info": {"name": "bounded", "severity": "info"},
        "http": [{"method": "GET", "path": "/", "match": [{"kind": "status", "status": 200}]}],
    })
    result = ve.run(SCAN_HOST, [template], fetcher=lambda *a, **k: (200, {}, big))
    assert len(result.findings) == 1
    assert len(result.findings[0].evidence) <= 400


def test_every_template_is_read_only_get_or_head():
    """The whole corpus must be read-only by construction, not by convention."""
    for t in SHIPPED.values():
        assert t.safety == "read_only", t.id
        for request in t.requests:
            assert request.method in {"GET", "HEAD"}, (t.id, request.method)
            assert request.path.startswith("/") and "://" not in request.path, t.id


def test_every_template_has_remediation_and_controls():
    for t in SHIPPED.values():
        assert t.remediation.strip(), "%s has no remediation" % t.id
        assert t.controls, "%s cites no control" % t.id
        assert t.name and t.description.strip(), tid_error(t)


def tid_error(t: ve.Template) -> str:  # pragma: no cover - assertion helper
    return "%s has no name or description" % t.id


def test_positive_and_negative_fixtures_differ():
    """A "negative" identical to the positive would test nothing."""
    for tid, spec in CASES.items():
        pos, neg = spec["positive"], spec["negative"]
        same = (pos.status == neg.status and pos.body == neg.body
                and pos.headers == neg.headers and pos.echo_origin == neg.echo_origin)
        assert not same, "%s: negative fixture is identical to the positive" % tid
