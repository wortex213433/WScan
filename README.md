# WScan

A terminal control panel for web developers and security testers. It runs on Linux and Termux (Android) and is a single file, `wscan.py`, with zero required dependencies: it uses only the Python 3 standard library.

```
╭──────────────────────────────────────────╮
│ W S C A N  ·  v2.0.0                     │
│ web & security control panel             │
│ made by wortex213433                     │
│ platform: Termux                         │
╰──────────────────────────────────────────╯

  1  Port scanner       ports · TCP connect scan with service names and banners
  2  Web auditor        web · headers, server hints, security posture, cookies
  3  Path fuzzer        fuzz · discover hidden paths from a wordlist
  4  Subdomain finder   subs · resolve subdomains with wildcard filtering
  5  DNS lookup         dns · A/AAAA, reverse PTR, MX/NS/TXT with dnspython
  6  TLS inspector      tls · certificate, protocol, cipher and expiry check
  7  HTTP client        http · craft requests with methods, headers and bodies
  8  Hash toolkit       hash · hash text or files, identify digests
  9  Encoder / decoder  codec · base64, hex, url, rot13, binary, auto-decode
 10  Password lab       pass · generate strong passwords, measure strength
 11  Reports            reports · browse saved results
```

## Features

| Tool               | What it does                                                                 |
| ------------------ | ---------------------------------------------------------------------------- |
| Port scanner       | Threaded TCP connect scan, `top` preset or custom ranges, optional banners   |
| Web auditor        | Status, server and framework hints, title, security headers, cookie flags    |
| Path fuzzer        | Hidden-path discovery from a built-in or custom wordlist, filtered by status |
| Subdomain finder   | Wordlist-based resolution with wildcard DNS detection and filtering          |
| DNS lookup         | Forward and reverse lookups, extra record types when dnspython is installed  |
| TLS inspector      | Certificate subject, issuer, SANs, protocol, cipher and days until expiry    |
| HTTP client        | Any method, custom headers, request bodies and a response preview            |
| Hash toolkit       | MD5, SHA-1, SHA-256 and SHA-512 for text or files; identify a digest         |
| Encoder / decoder  | Encode or decode base64, hex, URL, rot13 and binary; auto-decode everything  |
| Password lab       | Cryptographically secure generation and entropy-based strength checks        |
| Reports            | Every module can save its results as JSON, and this tool lists them          |

Everything runs in bounded thread pools, streams large wordlists line by line, and validates all input before touching the network.

## Installation

No packages are required. Download the file and run it:

```sh
python3 wscan.py
```

Optional, for extra DNS records:

```sh
pip install dnspython
```

### Termux

```sh
pkg install python
python wscan.py
```

### Linux

Python 3.8 or newer is recommended.

```sh
chmod +x wscan.py
cp wscan.py ~/.local/bin/wscan
wscan
```

## Usage

Start WScan, then type a tool's number or key (for example `1` or `ports`) and press Enter. Each tool asks for its inputs step by step, shows results as they arrive, and offers to save a JSON report at the end. Press Enter to return to the menu, or type `q` at the menu to quit.

| Input format     | Example                                |
| ---------------- | -------------------------------------- |
| Host or IP       | `example.com`, `10.0.0.5`, `[::1]`     |
| URL              | `https://example.com/app`              |
| Port list        | `80,443`, `1-1024`, `22,80-90`         |
| Status codes     | `200,301,403`                          |
| Header (HTTP)    | `Authorization: Bearer abc123`         |

Leave a prompt blank to accept the default shown in brackets. Press `Ctrl+C` at any time to cancel the current tool and return to the menu.

## Configuration

All defaults live in the `Settings` dataclass at the top of `wscan.py`, so nothing is hardcoded elsewhere. Useful fields:

| Field               | Default               | Purpose                                  |
| ------------------- | --------------------- | ---------------------------------------- |
| `timeout`           | `2.0`                 | Network timeout in seconds               |
| `workers`           | `96`                  | Default concurrency                      |
| `report_dir`        | `~/wscan_reports`     | Where JSON reports are saved             |
| `top_ports`         | 27 common ports       | Ports used by the `top` preset           |
| `default_paths`     | 19 common paths       | Built-in path fuzzer wordlist            |
| `default_subdomains`| 20 common labels      | Built-in subdomain wordlist              |
| `watermark`         | `made by wortex213433`| Shown in the banner, footer and reports  |

Reports are JSON files named after the tool and target, with a timestamp, so they are easy to parse and archive.

## Termux notes

- Termux runs WScan without changes. Reports are written under your Termux home directory.
- If colors look wrong, make sure `TERM` is not set to `dumb`. WScan also respects the `NO_COLOR` environment variable.
- Large port scans on mobile networks may be slower; lower the worker count when prompted.

## Known limits

- Wordlists are capped at 50 MB by default to keep memory usage predictable.
- The port scanner uses TCP connect scans only. It does not do SYN scans, UDP, or OS fingerprinting.
- Subdomain and DNS results depend on your system resolver and on the public DNS data available to it.
- The path fuzzer does not follow redirects into other hosts or handle authentication flows.

## Roadmap

- Full-screen curses layout as an alternative to the menu
- Non-interactive command-line mode for scripting
- Result diffing between two saved reports
- UDP port probes

## Responsible use

Only scan, fuzz, or test systems you own or have explicit permission to test. You are responsible for how you use this tool.

## Contributing

Contributions are welcome. Open an issue to report a bug or suggest a feature, or send a pull request with a focused change and a short description of what it does and why. Please keep the project dependency-free and keep changes compatible with both Linux and Termux.

## Issues

Found a bug or something that behaves unexpectedly on your device? Please open an issue and include your Python version, your platform (Linux distribution or Termux), and the steps to reproduce the problem.

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.

---

*made by wortex213433*
