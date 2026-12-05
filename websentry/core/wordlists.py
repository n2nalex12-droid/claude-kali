"""Built-in wordlists. Override any of them with --wordlists <dir> containing
<name>.txt files (one entry per line, # comments allowed)."""
from __future__ import annotations

import os

DIRS = [
    "admin", "admin.php", "admin.html", "administrator", "adminpanel", "api",
    "api/v1", "api/v2", "app", "assets", "auth", "backup", "backups", "bin",
    "blog", "cache", "cgi-bin", "cms", "config", "console", "css", "dashboard",
    "data", "db", "debug", "dev", "docs", "download", "downloads", "files",
    "forum", "grafana", "home", "images", "img", "includes", "install",
    "jenkins", "js", "json", "kibana", "lib", "login", "logs", "mail",
    "manager", "manager/html", "media", "member", "old", "panel", "phpmyadmin",
    "private", "public", "register", "rest", "scripts", "setup", "signin",
    "signup", "site", "solr", "src", "static", "stats", "status", "support",
    "swagger", "system", "temp", "test", "tests", "tmp", "tomcat", "tools",
    "uploads", "user", "users", "v1", "v2", "vendor", "webadmin", "webmail",
    "wp-admin", "wp-content", "wp-includes", ".well-known",
]

ADMIN_PATHS = [
    "admin", "admin.php", "admin.html", "admin/login", "admin/index.php",
    "administrator", "administrator/index.php", "adminpanel", "admin-panel",
    "admincp", "manage", "management", "manager", "manager/html", "dashboard",
    "controlpanel", "control-panel", "cpanel", "backend", "backoffice", "panel",
    "login", "signin", "wp-admin", "user/login", "jmx-console", "web-console",
    "jenkins", "kibana", "grafana/login", "phpmyadmin", "adminer.php",
    "console", "system/admin", "site/admin", "cms/admin", "moderator",
    "admin_area", "adminpanel.php", "admin/account", "admin/adminLogin.html",
]

PARAMS = [
    "id", "q", "url", "redirect", "file", "path", "cmd", "host", "name",
    "search", "view", "page", "template", "include", "lang", "user",
    "username", "email", "token", "callback", "data", "msg", "message",
    "query", "keyword", "cat", "category", "type", "sort", "order", "dir",
    "filter", "show", "display", "action", "do", "exec", "command", "run",
    "ip", "domain", "uri", "link", "return", "returnTo", "next", "dest",
    "destination", "target", "site", "goto", "filename", "filepath", "doc",
    "document", "tpl", "page_id", "locale", "theme", "module", "mod", "read",
    "source", "src", "img", "image", "avatar", "download", "load", "debug",
    "test", "admin", "key", "session", "format", "style", "ref", "route",
    "controller", "val", "value", "var", "size", "limit", "offset", "price",
]

API_PATHS = [
    "api", "api/v1", "api/v2", "api/v3", "api/v1/users", "api/v1/user",
    "api/v1/me", "api/v1/account", "api/v1/accounts", "api/v1/admin",
    "api/v1/admin/users", "api/v1/config", "api/v1/settings", "api/v1/status",
    "api/v1/health", "api/v1/healthz", "api/v1/info", "api/v1/version",
    "api/v1/debug", "api/v1/test", "api/v1/internal", "api/v1/tokens",
    "api/v1/auth", "api/v1/login", "api/v1/register", "api/v1/orders",
    "api/v1/products", "api/v1/payments", "api/v1/customers", "api/v1/reports",
    "api/v1/logs", "api/v1/files", "api/v1/upload", "api/v1/export",
    "api/v1/search", "api/v2/users", "api/v2/admin", "api/users", "api/user",
    "api/admin", "api/config", "api/status", "api/debug", "api/test", "rest",
    "rest/v1", "rest/v1/users", "v1/users", "v2/users", "graphql",
    "api/graphql", "api/graphql/v1", "swagger.json", "api/swagger.json",
    "openapi.json", "v2/api-docs", "v3/api-docs",
]

PASSWORDS = [
    "admin", "password", "123456", "admin123", "root", "toor", "passw0rd",
    "qwerty", "letmein", "welcome", "monkey", "dragon", "login", "abc123",
    "111111", "123456789", "password1", "admin@123", "Admin@123", "P@ssw0rd",
    "changeme", "default", "test", "guest", "master", "shadow", "batman",
    "trustno1", "sunshine", "princess",
]

JWT_SECRETS = [
    "secret", "jwt_secret", "changeme", "password", "key", "token", "test",
    "dev", "development", "supersecret", "s3cr3t", "mysecret",
    "your-256-bit-secret", "jwt", "auth", "app", "websentry", "default",
    "keyboard cat", "shhhh", "topsecret",
]

BACKUP_TARGETS = [
    "index.php", "index.html", "config.php", "app.py", "web.config",
    "wp-config.php", "settings.py", ".env", "database.php", "db.php",
    "config.inc.php", "application.properties", "main.py", "global.php",
]

BACKUP_SUFFIXES = [
    ".bak", ".old", ".orig", ".backup", "~", ".save", ".copy", ".inc",
    ".txt", ".dist",
]

_BUILTIN = {
    "dirs": DIRS,
    "admin_paths": ADMIN_PATHS,
    "params": PARAMS,
    "api_paths": API_PATHS,
    "passwords": PASSWORDS,
    "jwt_secrets": JWT_SECRETS,
    "backup_targets": BACKUP_TARGETS,
    "backup_suffixes": BACKUP_SUFFIXES,
}


def get(name: str, wordlists_dir: str = ""):
    """Return a wordlist by name, preferring <wordlists_dir>/<name>.txt."""
    if wordlists_dir:
        path = os.path.join(wordlists_dir, name + ".txt")
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="ignore") as fh:
                return [ln.strip() for ln in fh
                        if ln.strip() and not ln.strip().startswith("#")]
    return list(_BUILTIN[name])
