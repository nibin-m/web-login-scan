# web-login-scan

Fast web service and login page discovery for infrastructure VAPT. Give it a list of IPs, hostnames or CIDRs and it finds which ones serve HTTP/HTTPS, grabs the basics, flags likely login pages, and can screenshot everything. Output is an Excel workbook ready to drop into a report.

> **Authorised use only.** Run this only against systems you own or have written permission to test. You are responsible for staying within your scope of engagement.

## Features

- Fast TCP pre-check, then threaded HTTP/HTTPS probing (HTTP and HTTPS are both tried on every port)
- Records status code, page title, `Server` and `X-Powered-By` headers, final URL and redirects
- Login detection with evidence:
  - **YES**: password input field, or `401` with `WWW-Authenticate`
  - **LIKELY**: login/admin/portal-style keyword in the title or URL
  - **NO**: neither
- Optional headless-browser screenshots (`-s`), which also catch JavaScript-rendered logins
- Excel output with three sheets: all results, login pages only, and embedded screenshot thumbnails
- CSV output as well

## Install

```bash
git clone https://github.com/<your-user>/web-login-scan.git
cd web-login-scan
pip install -r requirements.txt
playwright install chromium     # only needed for screenshots
```

If Google Chrome or Chromium is already installed, screenshots fall back to it automatically.

## Usage

```bash
python3 web_login_scan.py ips.txt                              # ports 80,443,8080,8443
python3 web_login_scan.py ips.txt -p 80                        # port 80 only
python3 web_login_scan.py ips.txt -p 80,443,8000,8080,8443,9090 -s -o client_x
python3 web_login_scan.py ips.txt -s --shots-login-only        # screenshot only login pages
```

Input file: one IP, hostname or CIDR per line (`#` for comments). See `ips.example.txt`.

| Option | Default | Description |
|---|---|---|
| `-p, --ports` | `80,443,8080,8443` | Comma-separated ports |
| `-t, --threads` | `100` | Parallel probes |
| `--timeout` | `5` | Connect/request timeout (seconds) |
| `-o, --out` | `web_scan_results` | Output base name |
| `-s, --screenshots` | off | Screenshot every live web service |
| `--shots-login-only` | off | With `-s`: only YES/LIKELY hosts |
| `--shot-threads` | `5` | Parallel browser pages |
| `--shot-timeout` | `15` | Page load timeout (seconds) |

## Output

- `<name>.xlsx`: **Web Services** (all results, filterable, with screenshot links), **Login Pages** (YES/LIKELY only), **Screenshots** (embedded thumbnails, login pages first)
- `<name>.csv`: same data as the first sheet
- `<name>_shots/`: full-size PNGs named `IP_port.png`

Keep the `.xlsx` and the `_shots` folder together so the links work.

## Limitations

- Only the landing page (`/`) is checked, so a login at `/admin` that the root doesn't link or redirect to is missed. Follow up with `nuclei -tags panel,login` or a content discovery tool.
- JavaScript-only login forms may show as NO in the HTML check. Use screenshots to catch them.
- Certificate errors are ignored by design, since this is a discovery tool.
- Detection is heuristic. Always verify findings manually before reporting.

## License

MIT, see [LICENSE](LICENSE).
