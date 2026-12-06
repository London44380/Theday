# Theday

Web recon / misconfiguration scanner. Needs `requests`.

Checks a target for: missing security headers, version-disclosure headers
(`Server`, `X-Powered-By`...), cookies without `Secure`/`HttpOnly`, exposed
sensitive paths (`.git/config`, `.env`, backups, `wp-login.php`...), the
redirect chain (with loop detection), `robots.txt`/`sitemap.xml`, and the TLS
certificate's state (expiry, obsolete protocol). Can save the resources it
finds and force DNS resolution to a given IP to reach an origin server
directly (like `curl --resolve`), with Host/SNI/certificate check staying on
the real hostname.

![Demo: scan of a disposable local test server, fictitious pages](docs/demo.gif)

> **Authorized use only.** Only scan hosts you own or have explicit
> permission to test (pentest engagement, CTF, in-scope bug bounty).
> Unauthorized scanning of third-party systems can be illegal depending on
> your jurisdiction.

## Requirements

```
requests>=2.31
```

## Usage

```sh
pip install -r requirements.txt
python3 theday.py example.com
python3 theday.py https://example.com --download ./findings
python3 theday.py example.com --resolve 203.0.113.10
```

## Options

```
usage: theday.py [-h] [--timeout TIMEOUT] [--no-banner] [--download DIR]
                 [--resolve IP]
                 target

positional arguments:
  target             Target URL or hostname (must be authorized for testing)

options:
  -h, --help         show this help message and exit
  --timeout TIMEOUT  Request timeout in seconds
  --no-banner        Suppress ASCII banner
  --download DIR     Download exposed/redirected resources found during the
                     scan into DIR
  --resolve IP       Force DNS resolution of target's hostname to this IP
                     (like `curl --resolve`), e.g. to reach an origin server
                     directly, bypassing a CDN/WAF's DNS record. Host
                     header/SNI/cert check still use the real hostname from
                     `target`. Example: theday.py example.com --resolve
                     203.0.113.10
```

## What it checks

| Signal | Detail |
|---|---|
| Security headers | `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` |
| Version disclosure | `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator` |
| Cookies | Missing `Secure`/`HttpOnly` flags |
| Sensitive paths | `.git/config`, `.git/HEAD`, `.env`, `wp-config`/`config.php` backups, `docker-compose.yml`, `id_rsa`, `phpinfo.php`, `server-status`, `wp-login.php`... |
| Redirects | Full chain followed manually, loops detected |
| `robots.txt`/`sitemap.xml` | Reports the number of `Disallow` entries (potentially hidden paths) |
| TLS | Certificate expiry (or already expired), obsolete protocol (TLSv1/1.1) |

## License

All rights reserved. © 2026 London088. Source is published for review and
transparency; no license to use, copy, modify or redistribute is granted.
