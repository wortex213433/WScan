#!/usr/bin/env python3

import base64
import codecs
import concurrent.futures as futures
import dataclasses
import datetime as dt
import functools
import getpass
import hashlib
import html
import http.client
import ipaddress
import itertools
import json
import math
import operator
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


@dataclasses.dataclass(frozen=True)
class Settings:
    name: str = "WScan"
    version: str = "2.0.0"
    watermark: str = "made by wortex213433"
    timeout: float = 2.0
    workers: int = 96
    max_workers: int = 1024
    max_ports: int = 65535
    max_body: int = 524288
    max_wordlist_bytes: int = 52428800
    max_headers: int = 40
    report_dir: str = "~/wscan_reports"
    report_listing: int = 50
    user_agent: str = "Mozilla/5.0 (compatible; WScan/2.0)"
    bar_width: int = 28
    expiry_warning_days: int = 30
    top_ports: tuple = (
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
        1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017,
    )
    security_headers: tuple = (
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    )
    default_paths: tuple = (
        "admin", "login", "dashboard", "api", "backup", "config", "uploads",
        "test", "dev", "old", "panel", "phpmyadmin", "wp-admin", "server-status",
        ".git/HEAD", ".env", "robots.txt", "sitemap.xml", ".well-known/security.txt",
    )
    default_subdomains: tuple = (
        "www", "mail", "ftp", "api", "dev", "staging", "test", "admin", "portal",
        "blog", "shop", "cdn", "vpn", "ns1", "ns2", "smtp", "imap", "git", "m", "beta",
    )
    record_types: tuple = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA")
    http_methods: frozenset = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
    body_methods: frozenset = frozenset({"POST", "PUT", "PATCH", "DELETE"})
    hit_statuses: frozenset = frozenset({200, 204, 301, 302, 307, 401, 403, 405, 500})
    strength_bands: tuple = ((28, "very weak"), (36, "weak"), (60, "fair"), (80, "strong"))
    password_length: tuple = (8, 256)


class WScanError(Exception):
    pass


class Palette:
    CODES = {
        "bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33",
        "blue": "34", "magenta": "35", "cyan": "36", "gray": "90", "white": "97",
    }

    def __init__(self, enabled):
        self.enabled = enabled

    def paint(self, text, *styles):
        codes = [self.CODES[style] for style in styles if style in self.CODES]
        if not self.enabled or not codes:
            return str(text)
        return f"\033[{';'.join(codes)}m{text}\033[0m"

    @staticmethod
    def detect():
        return sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM", "") != "dumb"


def detect_platform():
    prefix = os.environ.get("PREFIX", "")
    if "com.termux" in prefix or os.path.isdir("/data/data/com.termux"):
        return "Termux"
    return f"{platform.system()} {platform.machine()}".strip()


def clip(text, width):
    text = str(text)
    if width <= 0:
        return ""
    return text if len(text) <= width else text[: width - 1] + "…"


def format_value(value):
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value is None or value == "":
        return "none"
    if isinstance(value, (list, tuple, set, frozenset)):
        return ", ".join(format_value(item) for item in value) if value else "none"
    if isinstance(value, dict):
        return json.dumps(value, default=str)
    return str(value)


def printable(text, limit):
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "·", text)
    return cleaned if len(cleaned) <= limit else cleaned[:limit] + "\n…"


def parallel(function, items, workers):
    window = max(1, workers) * 4
    iterator = iter(items)
    with futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        pending = {pool.submit(function, item) for item in itertools.islice(iterator, window)}
        while pending:
            finished, pending = futures.wait(pending, return_when=futures.FIRST_COMPLETED)
            for future in finished:
                yield future.result()
            pending.update(pool.submit(function, item) for item in itertools.islice(iterator, len(finished)))


class Validator:
    LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

    @staticmethod
    def number(value, low, high, cast=int):
        try:
            number = cast(value)
        except (TypeError, ValueError):
            raise WScanError(f"not a valid number: {value}") from None
        if not low <= number <= high:
            raise WScanError(f"value must be between {low} and {high}")
        return number

    @classmethod
    def host(cls, value):
        raw = str(value or "").strip()
        if not raw:
            raise WScanError("host is empty")
        try:
            parsed = urllib.parse.urlsplit(raw if "://" in raw else f"//{raw}")
            candidate = (parsed.hostname or "").rstrip(".")
        except ValueError:
            raise WScanError(f"invalid host: {raw}") from None
        if not candidate:
            raise WScanError(f"invalid host: {raw}")
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            pass
        if len(candidate) > 253 or not all(cls.LABEL.fullmatch(label) for label in candidate.split(".")):
            raise WScanError(f"invalid host: {raw}")
        return candidate

    @classmethod
    def domain(cls, value):
        host = cls.host(value)
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return host
        raise WScanError("a domain name is required, not an IP address")

    @classmethod
    def url(cls, value):
        raw = str(value or "").strip()
        if not raw:
            raise WScanError("URL is empty")
        if "://" not in raw:
            raw = f"https://{raw}"
        parts = urllib.parse.urlsplit(raw)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise WScanError(f"invalid URL: {value}")
        cls.host(parts.hostname)
        return urllib.parse.urlunsplit(parts)

    @classmethod
    def port(cls, value):
        return cls.number(value, 1, 65535)

    @classmethod
    def ports(cls, spec, limit):
        selected = set()
        for part in str(spec or "").split(","):
            chunk = part.strip()
            if not chunk:
                continue
            low, separator, high = chunk.partition("-")
            start = cls.port(low.strip())
            end = cls.port(high.strip()) if separator else start
            if end < start:
                raise WScanError(f"descending range: {chunk}")
            selected.update(range(start, end + 1))
            if len(selected) > limit:
                raise WScanError("too many ports selected")
        if not selected:
            raise WScanError("no ports given")
        return sorted(selected)

    @classmethod
    def statuses(cls, spec):
        return frozenset(cls.number(part.strip(), 100, 599) for part in str(spec or "").split(",") if part.strip())


@dataclasses.dataclass(frozen=True)
class PortResult:
    port: int
    open: bool
    service: str = ""
    banner: str = ""


class PortScanner:
    def probe(self, host, port, timeout, banner):
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                text = self.read_banner(sock, timeout) if banner else ""
                return PortResult(port, True, self.service_name(port), text)
        except (OSError, ValueError):
            return PortResult(port, False)

    @staticmethod
    def read_banner(sock, timeout):
        sock.settimeout(min(timeout, 1.5))
        try:
            data = sock.recv(512)
            if not data:
                sock.sendall(b"\r\n")
                data = sock.recv(512)
        except OSError:
            return ""
        return re.sub(r"[^\x20-\x7e]", ".", data.decode("latin-1")).strip()[:120]

    @staticmethod
    def service_name(port):
        try:
            return socket.getservbyport(port, "tcp")
        except OSError:
            return "unknown"


@dataclasses.dataclass(frozen=True)
class HttpReply:
    url: str
    status: int
    headers: dict
    body: str
    elapsed: float
    error: str = ""


class HttpClient:
    def __init__(self, settings):
        self.settings = settings

    @staticmethod
    def context(verify):
        if verify:
            return None
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context

    def request(self, url, method="GET", headers=None, body=None, timeout=None, verify=True, read_limit=None):
        merged = {"User-Agent": self.settings.user_agent}
        merged.update(headers or {})
        payload = body.encode("utf-8") if isinstance(body, str) else body
        request = urllib.request.Request(url, data=payload, headers=merged, method=method)
        limit = read_limit or self.settings.max_body
        started = time.perf_counter()
        try:
            with urllib.request.urlopen(request, timeout=timeout or self.settings.timeout, context=self.context(verify)) as response:
                return self.build(response.geturl(), response.status, response.headers, response.read(limit), started)
        except urllib.error.HTTPError as exc:
            raw = exc.read(limit) if exc.fp else b""
            return self.build(url, exc.code, exc.headers, raw, started)
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            return HttpReply(url, 0, {}, "", time.perf_counter() - started, str(getattr(exc, "reason", exc)))

    @staticmethod
    def build(url, status, headers, raw, started):
        mapping = {key.lower(): value for key, value in headers.items()}
        cookies = headers.get_all("Set-Cookie") or []
        if cookies:
            mapping["set-cookie"] = "\n".join(cookies)
        return HttpReply(url, status, mapping, raw.decode("utf-8", errors="replace"), time.perf_counter() - started)


class WebAuditor:
    TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
    GENERATOR = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", re.IGNORECASE)

    def __init__(self, settings, client):
        self.settings = settings
        self.client = client

    def audit(self, url, verify=True):
        reply = self.client.request(url, verify=verify)
        if reply.error:
            raise WScanError(f"request failed: {reply.error}")
        headers = reply.headers
        title = self.TITLE.search(reply.body)
        generator = self.GENERATOR.search(reply.body)
        present = [name for name in self.settings.security_headers if name.lower() in headers]
        missing = [name for name in self.settings.security_headers if name.lower() not in headers]
        return {
            "final_url": reply.url,
            "status": reply.status,
            "response_ms": round(reply.elapsed * 1000),
            "server": headers.get("server", "not disclosed"),
            "powered_by": headers.get("x-powered-by", "not disclosed"),
            "generator": generator.group(1) if generator else "not disclosed",
            "title": " ".join(html.unescape(title.group(1)).split()) if title else "none",
            "security": {"present": present, "missing": missing},
            "cookies": self.cookie_flags(headers.get("set-cookie", "")),
        }

    @staticmethod
    def cookie_flags(raw):
        cookies = []
        for line in filter(None, raw.split("\n")):
            parts = [part.strip() for part in line.split(";")]
            attributes = {}
            for part in parts[1:]:
                key, _, value = part.partition("=")
                attributes[key.lower()] = value if value else True
            cookies.append({
                "name": parts[0].split("=", 1)[0],
                "secure": "secure" in attributes,
                "httponly": "httponly" in attributes,
                "samesite": str(attributes.get("samesite", "missing")),
            })
        return cookies


@dataclasses.dataclass(frozen=True)
class PathHit:
    url: str
    status: int
    response_ms: int
    size: int


class PathFuzzer:
    def __init__(self, client):
        self.client = client

    def probe(self, base, statuses, timeout, verify, word):
        url = urllib.parse.urljoin(base, word.lstrip("/"))
        reply = self.client.request(url, timeout=timeout, verify=verify, read_limit=1024)
        if reply.status not in statuses:
            return None
        length = reply.headers.get("content-length", "")
        size = int(length) if length.isdigit() else len(reply.body)
        return PathHit(url, reply.status, round(reply.elapsed * 1000), size)


class Wordlist:
    def __init__(self, limit):
        self.limit = limit

    def open(self, path):
        expanded = os.path.expanduser(path.strip())
        if not os.path.isfile(expanded):
            raise WScanError(f"no such file: {path}")
        if os.path.getsize(expanded) > self.limit:
            raise WScanError("wordlist exceeds the size limit")
        return self.lines(expanded)

    @staticmethod
    def lines(path):
        with open(path, encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                word = line.strip()
                if word and not word.startswith("#"):
                    yield word


class SubdomainFinder:
    @staticmethod
    def resolve(name):
        try:
            _, _, addresses = socket.gethostbyname_ex(name)
        except (OSError, ValueError):
            return name, ()
        return name, tuple(addresses)

    def wildcard_addresses(self, domain):
        return set(self.resolve(f"{secrets.token_hex(6)}.{domain}")[1])


class DnsLookup:
    def __init__(self, settings):
        self.settings = settings

    def lookup(self, target):
        try:
            ipaddress.ip_address(target)
        except ValueError:
            return self.forward(target)
        return self.reverse(target)

    def forward(self, name):
        report = {"name": name}
        try:
            infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
            report["addresses"] = sorted({info[4][0] for info in infos})
        except (OSError, UnicodeError) as exc:
            report["addresses"] = []
            report["resolve_error"] = str(exc)
        report["records"] = self.records(name)
        return report

    def records(self, name):
        try:
            import dns.resolver
        except ImportError:
            return {"note": "install dnspython to read MX, NS, TXT, SOA and CAA records"}
        resolver = dns.resolver.Resolver()
        resolver.lifetime = self.settings.timeout * 2
        results = {}
        for kind in self.settings.record_types:
            try:
                results[kind] = sorted(answer.to_text() for answer in resolver.resolve(name, kind))
            except Exception:
                results[kind] = []
        return results

    @staticmethod
    def reverse(address):
        try:
            name, aliases, _ = socket.gethostbyaddr(address)
        except (OSError, UnicodeError) as exc:
            return {"address": address, "ptr_error": str(exc)}
        return {"address": address, "ptr": name, "aliases": aliases}


class TlsInspector:
    def inspect(self, host, port, timeout):
        context = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    return self.summarize(tls, tls.getpeercert())
        except ssl.SSLCertVerificationError as exc:
            return {"verified": False, "reason": getattr(exc, "verify_message", str(exc))}
        except (OSError, ssl.SSLError, ValueError) as exc:
            return {"verified": False, "error": str(exc)}

    @staticmethod
    def summarize(tls, cert):
        subject = dict(pair[0] for pair in cert.get("subject", ()))
        issuer = dict(pair[0] for pair in cert.get("issuer", ()))
        expires = ssl.cert_time_to_seconds(cert["notAfter"])
        cipher = tls.cipher() or ("unknown",)
        return {
            "verified": True,
            "protocol": tls.version() or "unknown",
            "cipher": cipher[0],
            "subject": subject.get("commonName", "unknown"),
            "issuer": issuer.get("organizationName", issuer.get("commonName", "unknown")),
            "san": [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"],
            "expires": cert["notAfter"],
            "days_left": int((expires - time.time()) // 86400),
        }


class HashKit:
    ALGORITHMS = ("md5", "sha1", "sha256", "sha512")
    LENGTHS = {
        32: "MD5 or NTLM", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256 or BLAKE2s",
        96: "SHA-384", 128: "SHA-512 or BLAKE2b",
    }
    CHUNK = 1 << 20

    @staticmethod
    def text(value, algorithms):
        data = value.encode("utf-8")
        return {name: hashlib.new(name, data).hexdigest() for name in algorithms}

    def file(self, path, algorithms):
        hashers = {name: hashlib.new(name) for name in algorithms}
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(self.CHUNK), b""):
                for hasher in hashers.values():
                    hasher.update(chunk)
        return {name: hasher.hexdigest() for name, hasher in hashers.items()}

    def identify(self, value):
        candidate = value.strip().lower()
        if not re.fullmatch(r"[0-9a-f]+", candidate):
            return "not a hexadecimal digest"
        return self.LENGTHS.get(len(candidate), "unrecognized length")


class Codec:
    CODECS = {
        "base64": (
            lambda text: base64.b64encode(text.encode("utf-8")).decode("ascii"),
            lambda text: base64.b64decode(text.encode("ascii"), validate=True).decode("utf-8"),
        ),
        "hex": (
            lambda text: text.encode("utf-8").hex(),
            lambda text: bytes.fromhex(text).decode("utf-8"),
        ),
        "url": (
            lambda text: urllib.parse.quote(text, safe=""),
            urllib.parse.unquote,
        ),
        "rot13": (
            lambda text: codecs.encode(text, "rot13"),
            lambda text: codecs.encode(text, "rot13"),
        ),
        "binary": (
            lambda text: " ".join(format(byte, "08b") for byte in text.encode("utf-8")),
            lambda text: bytes(int(chunk, 2) for chunk in text.split()).decode("utf-8"),
        ),
    }
    SYMMETRIC = frozenset({"rot13"})

    def names(self):
        return tuple(self.CODECS)

    def encode(self, name, text):
        return self.CODECS[name][0](text)

    def decode(self, name, text):
        try:
            return self.CODECS[name][1](text)
        except (ValueError, TypeError) as exc:
            raise WScanError(f"{name} decode failed: {exc}") from None

    def decode_all(self, text):
        found = {}
        for name, (_, decoder) in self.CODECS.items():
            if name in self.SYMMETRIC:
                continue
            try:
                found[name] = decoder(text)
            except ValueError:
                continue
        return found


class PasswordKit:
    GROUPS = (
        ("lower", string.ascii_lowercase),
        ("upper", string.ascii_uppercase),
        ("digit", string.digits),
        ("symbol", string.punctuation),
    )

    def __init__(self, settings):
        self.settings = settings

    def generate(self, length, symbols):
        groups = [chars for name, chars in self.GROUPS if symbols or name != "symbol"]
        if length < len(groups):
            raise WScanError(f"length must be at least {len(groups)}")
        pool = "".join(groups)
        chars = [secrets.choice(group) for group in groups]
        chars.extend(secrets.choice(pool) for _ in range(length - len(chars)))
        secrets.SystemRandom().shuffle(chars)
        return "".join(chars)

    def strength(self, secret):
        present = set(secret)
        pool = sum(len(chars) for _, chars in self.GROUPS if not present.isdisjoint(chars))
        bits = round(len(secret) * math.log2(pool), 1) if pool else 0.0
        rating = next((label for limit, label in self.settings.strength_bands if bits < limit), "very strong")
        return {"length": len(secret), "character_pool": pool, "entropy_bits": bits, "rating": rating}


class ReportWriter:
    def __init__(self, settings):
        self.settings = settings
        self.directory = os.path.expanduser(settings.report_dir)

    def save(self, title, payload):
        os.makedirs(self.directory, exist_ok=True)
        now = dt.datetime.now()
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-") or "report"
        path = os.path.join(self.directory, f"{slug}-{now.strftime('%Y%m%d-%H%M%S')}.json")
        document = {
            "tool": self.settings.name,
            "version": self.settings.version,
            "watermark": self.settings.watermark,
            "title": title,
            "created": now.isoformat(timespec="seconds"),
            "data": payload,
        }
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2, ensure_ascii=False, default=str)
        return path

    def listing(self):
        if not os.path.isdir(self.directory):
            return []
        return sorted((name for name in os.listdir(self.directory) if name.endswith(".json")), reverse=True)


class Ui:
    def __init__(self, settings, palette):
        self.settings = settings
        self.paint = palette.paint
        self.pct = None

    def width(self):
        return max(48, min(shutil.get_terminal_size((80, 24)).columns, 100))

    def clear(self):
        if sys.stdout.isatty():
            sys.stdout.write("\033[2J\033[H")
            sys.stdout.flush()

    def line(self, text=""):
        print(text)

    def ok(self, text):
        self.line(f" {self.paint('✔', 'green', 'bold')} {text}")

    def warn(self, text):
        self.line(f" {self.paint('!', 'yellow', 'bold')} {text}")

    def err(self, text):
        self.line(f" {self.paint('✘', 'red', 'bold')} {text}")

    def info(self, text):
        self.line(f" {self.paint('•', 'blue')} {text}")

    def footer(self):
        self.line(self.paint(f" {self.settings.watermark}", "dim"))

    def rule(self, label):
        head = f"── {label} "
        self.line(self.paint(head + "─" * max(0, self.width() - len(head) - 1), "cyan"))

    def panel(self, lines):
        if not lines:
            return
        inner = min(self.width() - 4, max(len(text) for text in lines))
        edge = self.paint("─" * (inner + 2), "cyan")
        self.line(self.paint("╭", "cyan") + edge + self.paint("╮", "cyan"))
        for index, text in enumerate(lines):
            style = ("bold", "magenta") if index == 0 else ("dim",)
            body = self.paint(clip(text, inner).ljust(inner), *style)
            self.line(self.paint("│", "cyan") + " " + body + " " + self.paint("│", "cyan"))
        self.line(self.paint("╰", "cyan") + edge + self.paint("╯", "cyan"))

    def banner(self, platform_name):
        self.panel([
            f"W S C A N  ·  v{self.settings.version}",
            "web & security control panel",
            self.settings.watermark,
            f"platform: {platform_name}",
        ])
        self.line()

    def menu(self, entries):
        for index, (title, detail) in enumerate(entries, 1):
            number = self.paint(f"{index:>2}", "magenta", "bold")
            name = self.paint(f"{title:<18}", "bold")
            summary = self.paint(clip(detail, self.width() - 26), "dim")
            self.line(f"  {number}  {name} {summary}")

    def ask(self, label, default=None, required=False):
        suffix = f" [{default}]" if default not in (None, "") else ""
        prompt = self.paint(f" ❯ {label}{suffix}: ", "cyan", "bold")
        while True:
            try:
                raw = input(prompt).strip()
            except EOFError:
                raise SystemExit(0)
            if raw:
                return raw
            if default is not None:
                return str(default)
            if not required:
                return ""
            self.err("a value is required")

    def confirm(self, label, default=False):
        hint = "Y/n" if default else "y/N"
        raw = self.ask(f"{label} [{hint}]", default="").lower()
        if not raw:
            return default
        return raw in ("y", "yes")

    def choose(self, title, labels):
        self.rule(title)
        for index, label in enumerate(labels, 1):
            self.line(f"  {self.paint(str(index), 'magenta', 'bold')}  {label}")
        while True:
            raw = self.ask("choose", required=True)
            if raw.isdigit() and 1 <= int(raw) <= len(labels):
                return int(raw) - 1
            self.err("pick a number from the list")

    def pause(self):
        try:
            input(self.paint(" press enter to return to the menu ", "dim"))
        except EOFError:
            raise SystemExit(0)

    def kv(self, pairs, indent=0):
        if not pairs:
            return
        key_width = max(len(str(key)) for key, _ in pairs)
        pad = " " * indent
        for key, value in pairs:
            label = self.paint(str(key).ljust(key_width), "cyan")
            self.line(f"{pad}{label}  {format_value(value)}")

    def show(self, data, indent=0):
        self.kv([(key, value) for key, value in data.items() if not isinstance(value, dict)], indent)
        for key, value in data.items():
            if isinstance(value, dict):
                self.line(f"{' ' * indent}{self.paint(str(key), 'cyan', 'bold')}")
                self.show(value, indent + 2)

    def table(self, headers, rows, cap=36):
        if not rows:
            return self.warn("no rows")
        columns = len(headers)
        body = [
            tuple(format_value(cell) for cell in row[:columns]) + ("",) * (columns - len(row))
            for row in rows
        ]
        grid = [tuple(str(header) for header in headers)] + body
        widths = [min(cap, max(len(row[index]) for row in grid)) for index in range(columns)]

        def render(row, styles):
            cells = [self.paint(clip(cell, width).ljust(width), *styles) for cell, width in zip(row, widths)]
            return "  ".join(cells)

        self.line(render(grid[0], ("bold", "cyan")))
        self.line(self.paint("─" * min(self.width(), sum(widths) + 2 * (columns - 1)), "gray"))
        for row in body:
            self.line(render(row, ()))

    def progress(self, done, total=None):
        if total:
            pct = min(100, done * 100 // total)
            if pct == self.pct and done != total:
                return
            self.pct = pct
            filled = self.settings.bar_width * pct // 100
            bar = self.paint("█" * filled, "green") + self.paint("░" * (self.settings.bar_width - filled), "gray")
            self.status(f" {bar} {pct:>3}% {done}/{total}")
        else:
            self.status(f" checked {done}")

    def status(self, text):
        sys.stdout.write("\r\033[K" + text)
        sys.stdout.flush()

    def emit(self, text):
        sys.stdout.write("\r\033[K" + text + "\n")
        sys.stdout.flush()

    def release(self):
        self.pct = None
        sys.stdout.write("\n")
        sys.stdout.flush()


class Module:
    key = ""
    title = ""
    summary = ""

    def __init__(self, settings, ui, reports):
        self.settings = settings
        self.ui = ui
        self.reports = reports

    def run(self):
        raise NotImplementedError

    def offer_save(self, title, payload):
        if self.ui.confirm("save this as a report", default=False):
            self.ui.ok(f"saved {self.reports.save(title, payload)}")

    def timeout_input(self):
        return Validator.number(self.ui.ask("timeout (s)", default=self.settings.timeout), 0.1, 30.0, float)

    def workers_input(self, total):
        default = max(1, min(self.settings.workers, total))
        return Validator.number(self.ui.ask("workers", default=default), 1, self.settings.max_workers)

    def verify_input(self, default=True):
        return self.ui.confirm("verify TLS certificate", default=default)

    def load_words(self, builtin):
        if self.ui.confirm("use built-in wordlist", default=True):
            words = list(dict.fromkeys(builtin))
            return words, len(words)
        path = self.ui.ask("wordlist path", required=True)
        return Wordlist(self.settings.max_wordlist_bytes).open(path), None


class PortModule(Module):
    key = "ports"
    title = "Port scanner"
    summary = "ports · TCP connect scan with service names and banners"

    def run(self):
        ui = self.ui
        host = Validator.host(ui.ask("target host or IP", required=True))
        spec = ui.ask("ports (80,443 · 1-1024 · top)", default="top")
        ports = list(self.settings.top_ports) if spec.lower() == "top" else Validator.ports(spec, self.settings.max_ports)
        timeout = self.timeout_input()
        workers = self.workers_input(len(ports))
        banner = ui.confirm("grab banners", default=False)
        ui.info(f"{host} · {len(ports)} ports · {workers} workers")
        probe = functools.partial(PortScanner().probe, host, timeout=timeout, banner=banner)
        started = time.perf_counter()
        hits = []
        for done, result in enumerate(parallel(probe, ports, workers), 1):
            if result.open:
                hits.append(result)
                ui.emit(f" open  {result.port}/tcp  {result.service}")
            ui.progress(done, len(ports))
        ui.release()
        hits.sort(key=operator.attrgetter("port"))
        ui.table(["port", "service", "banner"], [(hit.port, hit.service, hit.banner) for hit in hits])
        ui.info(f"{len(hits)} open of {len(ports)} · {time.perf_counter() - started:.1f}s")
        self.offer_save(f"ports {host}", {
            "host": host,
            "scanned": len(ports),
            "open": [dataclasses.asdict(hit) for hit in hits],
        })


class WebModule(Module):
    key = "web"
    title = "Web auditor"
    summary = "web · headers, server hints, security posture, cookies"

    def run(self):
        ui = self.ui
        url = Validator.url(ui.ask("target URL", required=True))
        verify = self.verify_input()
        ui.info("fetching")
        report = WebAuditor(self.settings, HttpClient(self.settings)).audit(url, verify)
        cookies = report.pop("cookies")
        ui.show(report)
        if cookies:
            ui.rule("cookies")
            ui.table(
                ["name", "secure", "httponly", "samesite"],
                [(cookie["name"], cookie["secure"], cookie["httponly"], cookie["samesite"]) for cookie in cookies],
            )
        self.offer_save(f"web {url}", {**report, "cookies": cookies})


class FuzzModule(Module):
    key = "fuzz"
    title = "Path fuzzer"
    summary = "fuzz · discover hidden paths from a wordlist"

    def run(self):
        ui = self.ui
        base = Validator.url(ui.ask("base URL", required=True))
        base = base if base.endswith("/") else f"{base}/"
        words, total = self.load_words(self.settings.default_paths)
        default_statuses = ",".join(str(code) for code in sorted(self.settings.hit_statuses))
        statuses = Validator.statuses(ui.ask("status codes to report", default=default_statuses))
        timeout = self.timeout_input()
        workers = self.workers_input(total or self.settings.workers)
        verify = self.verify_input(default=False)
        probe = functools.partial(PathFuzzer(HttpClient(self.settings)).probe, base, statuses, timeout, verify)
        hits = []
        for done, hit in enumerate(parallel(probe, words, workers), 1):
            if hit is not None:
                hits.append(hit)
                ui.emit(f" {hit.status}  {hit.url}  {hit.size}b  {hit.response_ms}ms")
            ui.progress(done, total)
        ui.release()
        ui.table(
            ["status", "url", "size", "ms"],
            [(hit.status, hit.url, hit.size, hit.response_ms) for hit in hits],
        )
        ui.info(f"{len(hits)} hits")
        self.offer_save(f"paths {base}", {"base": base, "hits": [dataclasses.asdict(hit) for hit in hits]})


class SubdomainModule(Module):
    key = "subs"
    title = "Subdomain finder"
    summary = "subs · resolve subdomains with wildcard filtering"

    def run(self):
        ui = self.ui
        domain = Validator.domain(ui.ask("root domain", required=True))
        words, total = self.load_words(self.settings.default_subdomains)
        workers = self.workers_input(total or self.settings.workers)
        finder = SubdomainFinder()
        noise = finder.wildcard_addresses(domain)
        if noise:
            ui.warn(f"wildcard DNS detected · filtering {len(noise)} address(es)")
        candidates = (f"{word}.{domain}" for word in words)
        found = []
        for done, (name, addresses) in enumerate(parallel(finder.resolve, candidates, workers), 1):
            if addresses and not set(addresses) <= noise:
                found.append({"subdomain": name, "addresses": list(addresses)})
                ui.emit(f" {name}  {', '.join(addresses)}")
            ui.progress(done, total)
        ui.release()
        found.sort(key=operator.itemgetter("subdomain"))
        ui.table(["subdomain", "addresses"], [(item["subdomain"], item["addresses"]) for item in found])
        ui.info(f"{len(found)} live subdomains")
        self.offer_save(f"subdomains {domain}", {"domain": domain, "found": found})


class DnsModule(Module):
    key = "dns"
    title = "DNS lookup"
    summary = "dns · A/AAAA, reverse PTR, MX/NS/TXT with dnspython"

    def run(self):
        ui = self.ui
        target = Validator.host(ui.ask("domain or IP", required=True))
        result = DnsLookup(self.settings).lookup(target)
        ui.show(result)
        self.offer_save(f"dns {target}", result)


class TlsModule(Module):
    key = "tls"
    title = "TLS inspector"
    summary = "tls · certificate, protocol, cipher and expiry check"

    def run(self):
        ui = self.ui
        host = Validator.host(ui.ask("host", required=True))
        port = Validator.port(ui.ask("port", default=443))
        timeout = self.timeout_input()
        ui.info(f"handshake with {host}:{port}")
        report = TlsInspector().inspect(host, port, timeout)
        ui.show(report)
        days = report.get("days_left")
        if report.get("verified") is False:
            ui.warn("certificate did not verify")
        elif isinstance(days, int) and days < self.settings.expiry_warning_days:
            ui.warn(f"certificate expires in {days} days")
        elif days is not None:
            ui.ok("certificate is valid")
        self.offer_save(f"tls {host}:{port}", report)


class HttpModule(Module):
    key = "http"
    title = "HTTP client"
    summary = "http · craft requests with methods, headers and bodies"

    def run(self):
        ui = self.ui
        methods = ", ".join(sorted(self.settings.http_methods))
        method = ui.ask(f"method ({methods})", default="GET").upper()
        if method not in self.settings.http_methods:
            raise WScanError(f"unsupported method: {method}")
        url = Validator.url(ui.ask("URL", required=True))
        headers = self.collect_headers()
        body = ui.ask("body", default="") if method in self.settings.body_methods else ""
        verify = self.verify_input()
        timeout = self.timeout_input()
        reply = HttpClient(self.settings).request(
            url, method=method, headers=headers, body=body or None, timeout=timeout, verify=verify,
        )
        if reply.error:
            raise WScanError(f"request failed: {reply.error}")
        ui.show({"status": reply.status, "url": reply.url, "elapsed_ms": round(reply.elapsed * 1000)})
        ui.rule("response headers")
        ui.kv(sorted(reply.headers.items()))
        ui.rule("body preview")
        ui.line(printable(reply.body, 1200))
        self.offer_save(f"http {method} {url}", {
            "status": reply.status,
            "headers": reply.headers,
            "body_preview": reply.body[:4096],
        })

    def collect_headers(self):
        headers = {}
        while len(headers) < self.settings.max_headers:
            entry = self.ui.ask("header as Name: value (blank to finish)")
            if not entry:
                break
            name, separator, value = entry.partition(":")
            if not separator or not name.strip():
                self.ui.err("format must be Name: value")
                continue
            headers[name.strip()] = value.strip()
        return headers


class HashModule(Module):
    key = "hash"
    title = "Hash toolkit"
    summary = "hash · hash text or files, identify digests"

    def run(self):
        ui = self.ui
        kit = HashKit()
        choice = ui.choose("hash toolkit", ["hash text", "hash file", "identify a digest"])
        if choice == 0:
            digests = kit.text(ui.ask("text", required=True), kit.ALGORITHMS)
            ui.show(digests)
            self.offer_save("hash text", digests)
        elif choice == 1:
            path = os.path.expanduser(ui.ask("file path", required=True))
            if not os.path.isfile(path):
                raise WScanError(f"not a file: {path}")
            try:
                digests = kit.file(path, kit.ALGORITHMS)
            except OSError as exc:
                raise WScanError(f"cannot read file: {exc}") from None
            ui.show(digests)
            self.offer_save(f"hash {os.path.basename(path)}", {"file": path, **digests})
        else:
            digest = ui.ask("digest", required=True)
            ui.show({"length": len(digest), "guess": kit.identify(digest)})


class CodecModule(Module):
    key = "codec"
    title = "Encoder / decoder"
    summary = "codec · base64, hex, url, rot13, binary, auto-decode"

    def run(self):
        ui = self.ui
        codec = Codec()
        mode = ui.choose("codec", ["encode", "decode", "auto-decode every format"])
        text = ui.ask("input", required=True)
        if mode == 2:
            found = codec.decode_all(text)
            if not found:
                raise WScanError("no format decoded the input")
            ui.show(found)
            return
        names = codec.names()
        name = names[ui.choose("format", list(names))]
        output = codec.encode(name, text) if mode == 0 else codec.decode(name, text)
        ui.line(printable(output, 4000))


class PasswordModule(Module):
    key = "pass"
    title = "Password lab"
    summary = "pass · generate strong passwords, measure strength"

    def run(self):
        ui = self.ui
        kit = PasswordKit(self.settings)
        if ui.choose("password lab", ["generate", "check strength"]) == 0:
            length = Validator.number(ui.ask("length", default=20), *self.settings.password_length)
            symbols = ui.confirm("include symbols", default=True)
            ui.line(ui.paint(kit.generate(length, symbols), "green", "bold"))
            ui.info("shown once · nothing is stored")
        else:
            secret = getpass.getpass(" enter password (hidden): ")
            ui.show(kit.strength(secret))


class ReportsModule(Module):
    key = "reports"
    title = "Reports"
    summary = "reports · browse saved results"

    def run(self):
        names = self.reports.listing()
        self.ui.info(f"{len(names)} saved in {self.reports.directory}")
        self.ui.table(["file"], [(name,) for name in names[: self.settings.report_listing]])


class WScanApp:
    MODULE_TYPES = (
        PortModule, WebModule, FuzzModule, SubdomainModule, DnsModule,
        TlsModule, HttpModule, HashModule, CodecModule, PasswordModule, ReportsModule,
    )
    QUIT_TOKENS = frozenset({"q", "quit", "exit"})

    def __init__(self, settings=None):
        self.settings = settings or Settings()
        self.ui = Ui(self.settings, Palette(Palette.detect()))
        self.reports = ReportWriter(self.settings)
        self.modules = [cls(self.settings, self.ui, self.reports) for cls in self.MODULE_TYPES]

    def resolve(self, token):
        token = token.strip().lower()
        if token.isdigit():
            position = int(token)
            return self.modules[position - 1] if 1 <= position <= len(self.modules) else None
        return next((module for module in self.modules if module.key == token), None)

    def run(self):
        platform_name = detect_platform()
        while True:
            self.ui.clear()
            self.ui.banner(platform_name)
            self.ui.menu([(module.title, f"{module.summary}") for module in self.modules])
            self.ui.line()
            token = self.ui.ask("select (number or key · q to quit)", required=True)
            if token.lower() in self.QUIT_TOKENS:
                break
            module = self.resolve(token)
            if module is None:
                self.ui.err(f"unknown selection: {token}")
                self.ui.pause()
                continue
            self.execute(module)
        self.ui.footer()

    def execute(self, module):
        self.ui.clear()
        self.ui.rule(module.title.lower())
        try:
            module.run()
        except WScanError as exc:
            self.ui.release()
            self.ui.err(str(exc))
        except KeyboardInterrupt:
            self.ui.release()
            self.ui.warn("cancelled")
        except Exception as exc:
            self.ui.release()
            self.ui.err(f"unexpected {type(exc).__name__}: {exc}")
        self.ui.line()
        self.ui.pause()


def main():
    try:
        WScanApp().run()
    except (KeyboardInterrupt, EOFError, SystemExit):
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
