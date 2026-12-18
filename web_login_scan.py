#!/usr/bin/env python3
"""
web_login_scan.py - Fast HTTP/HTTPS + login page discovery for infra VAPT.

Usage:
    python3 web_login_scan.py ips.txt
    python3 web_login_scan.py ips.txt -p 80,443,8080,8443 -t 100 -o results

Input : text file, one IP / hostname / CIDR per line (# for comments).
Output: <o>.xlsx (colour-coded) and <o>.csv
        With --screenshots: <o>_shots/*.png, a Screenshot hyperlink column and a
        "Screenshots" sheet with embedded thumbnails (login pages first).

Only run against targets that are in your authorised scope.
Deps  : pip install requests openpyxl
        Screenshots: pip install playwright pillow && playwright install chromium
        (falls back to a locally installed Google Chrome / Chromium if present)
"""
import argparse, asyncio, csv, ipaddress, os, re, shutil, socket, sys
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import urllib3

urllib3.disable_warnings()

HTTPS_PORTS = {443, 8443, 9443, 4443, 10443}
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
PWD_RE = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.I)
FORM_RE = re.compile(r"<form", re.I)
KEYWORDS = ["login", "log in", "sign in", "signin", "logon", "admin", "portal",
            "authentication", "dashboard", "console", "webmail", "username",
            "password", "management", "manager", "controller"]
UA = {"User-Agent": "Mozilla/5.0 (VAPT-scan)"}


def expand_targets(path):
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                net = ipaddress.ip_network(line, strict=False)
                out.extend(str(h) for h in (net.hosts() if net.num_addresses > 1 else [net.network_address]))
            except ValueError:
                out.append(line)  # hostname
    return list(dict.fromkeys(out))


def port_open(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def probe(host, port, timeout):
    """Return list of result dicts for one host:port (tries the likely scheme first, then the other)."""
    if not port_open(host, port, timeout):
        return None
    schemes = ["https", "http"] if port in HTTPS_PORTS else ["http", "https"]
    for scheme in schemes:
        url = f"{scheme}://{host}:{port}/"
        try:
            r = requests.get(url, headers=UA, timeout=timeout, verify=False,
                             allow_redirects=True)
        except requests.exceptions.SSLError:
            continue
        except requests.exceptions.RequestException:
            continue
        body = r.text[:200000] if r.text else ""
        m = TITLE_RE.search(body)
        title = re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""
        has_pwd = bool(PWD_RE.search(body))
        basic = r.status_code == 401 and "www-authenticate" in r.headers
        kw_title = any(k in title.lower() for k in KEYWORDS)
        kw_url = any(k in r.url.lower() for k in ["login", "signin", "logon", "auth", "admin"])
        if has_pwd or basic:
            login = "YES"
        elif kw_title or kw_url:
            login = "LIKELY"
        else:
            login = "NO"
        evidence = []
        if has_pwd: evidence.append("password input field")
        if basic: evidence.append("HTTP auth: " + r.headers.get("www-authenticate", "")[:60])
        if kw_title: evidence.append("keyword in title")
        if kw_url: evidence.append("keyword in URL")
        return {
            "IP": host, "Port": port, "Scheme": scheme, "Status": r.status_code,
            "Title": title, "Server": r.headers.get("Server", ""),
            "Powered-By": r.headers.get("X-Powered-By", ""),
            "Final URL": r.url, "Redirected": "Yes" if r.history else "No",
            "Login Page": login, "Evidence": "; ".join(evidence),
            "Has Form": "Yes" if FORM_RE.search(body) else "No",
        }
    # port open but not HTTP(S)
    return {"IP": host, "Port": port, "Scheme": "", "Status": "", "Title": "",
            "Server": "", "Powered-By": "", "Final URL": "", "Redirected": "",
            "Login Page": "NO", "Evidence": "Port open, no HTTP/HTTPS response",
            "Has Form": ""}



def shot_name(r):
    return re.sub(r"[^A-Za-z0-9._-]", "_", f"{r['IP']}_{r['Port']}") + ".png"


def find_local_chrome():
    for n in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        p = shutil.which(n)
        if p:
            return p
    return None


async def _shoot_all(targets, outdir, concurrency, timeout):
    from playwright.async_api import async_playwright
    done = {}
    sem = asyncio.Semaphore(concurrency)
    async with async_playwright() as pw:
        try:
            browser = await pw.chromium.launch(headless=True, args=["--no-sandbox"])
        except Exception:
            exe = find_local_chrome()
            if not exe:
                raise
            browser = await pw.chromium.launch(headless=True, executable_path=exe, args=["--no-sandbox"])
        ctx = await browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 800},
                                        user_agent=UA["User-Agent"])

        async def one(key, url, path):
            async with sem:
                page = await ctx.new_page()
                try:
                    await page.goto(url, timeout=int(timeout * 1000), wait_until="load")
                    await page.wait_for_timeout(800)  # let JS-rendered logins appear
                    await page.screenshot(path=path)
                    done[key] = path
                except Exception as e:
                    # still try to capture whatever rendered (e.g. slow resources)
                    try:
                        await page.screenshot(path=path)
                        done[key] = path
                    except Exception:
                        print(f"[!] screenshot failed {url}: {str(e).splitlines()[0][:80]}")
                finally:
                    await page.close()

        await asyncio.gather(*(one(k, u, p) for k, u, p in targets))
        await browser.close()
    return done


def take_screenshots(rows, outdir, concurrency=5, timeout=15):
    os.makedirs(outdir, exist_ok=True)
    targets = []
    for r in rows:
        if r["Scheme"] and r["Status"] != "":
            url = f"{r['Scheme']}://{r['IP']}:{r['Port']}/"
            targets.append(((r["IP"], r["Port"]), url, os.path.join(outdir, shot_name(r))))
    if not targets:
        return {}
    print(f"[*] Taking {len(targets)} screenshots ({concurrency} parallel)...")
    try:
        done = asyncio.run(_shoot_all(targets, outdir, concurrency, timeout))
    except ImportError:
        print("[!] playwright not installed: pip install playwright pillow && playwright install chromium")
        return {}
    except Exception as e:
        print(f"[!] Screenshot step failed: {e}")
        return {}
    for r in rows:
        r["Screenshot"] = done.get((r["IP"], r["Port"]), "")
    print(f"[*] {len(done)}/{len(targets)} screenshots saved in {outdir}/")
    return done


def write_outputs(rows, base):
    cols = ["IP", "Port", "Scheme", "Status", "Title", "Server", "Powered-By",
            "Final URL", "Redirected", "Login Page", "Has Form", "Evidence", "Screenshot"]
    for r in rows:
        r.setdefault("Screenshot", "")
    with open(base + ".csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill
        from openpyxl.utils import get_column_letter
    except ImportError:
        print("[!] openpyxl missing - CSV only (pip install openpyxl)")
        return
    wb = Workbook()
    ws = wb.active
    ws.title = "Web Services"
    ws.append(cols)
    for c in ws[1]:
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = PatternFill("solid", fgColor="1F3864")
    fills = {"YES": "F8CBAD", "LIKELY": "FFE699"}
    for r in rows:
        ws.append([r[c] for c in cols])
        if r["Screenshot"]:
            cell = ws.cell(row=ws.max_row, column=cols.index("Screenshot") + 1)
            cell.hyperlink = os.path.relpath(r["Screenshot"], os.path.dirname(os.path.abspath(base + ".xlsx")))
            cell.value = os.path.basename(r["Screenshot"])
            cell.font = Font(color="0563C1", underline="single")
        fill = fills.get(r["Login Page"])
        if fill:
            ws.cell(row=ws.max_row, column=cols.index("Login Page") + 1).fill = PatternFill("solid", fgColor=fill)
    for i, c in enumerate(cols, 1):
        width = max(len(str(c)), *(len(str(r[c])) for r in rows)) if rows else len(c)
        ws.column_dimensions[get_column_letter(i)].width = min(width + 2, 60)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    # Login-only sheet
    ws2 = wb.create_sheet("Login Pages")
    ws2.append(["IP", "Port", "URL", "Status", "Title", "Login Page", "Evidence"])
    for c in ws2[1]:
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = PatternFill("solid", fgColor="1F3864")
    for r in rows:
        if r["Login Page"] in ("YES", "LIKELY"):
            ws2.append([r["IP"], r["Port"], r["Final URL"], r["Status"], r["Title"], r["Login Page"], r["Evidence"]])
    for i, w in enumerate([16, 7, 50, 8, 40, 11, 45], 1):
        ws2.column_dimensions[get_column_letter(i)].width = w
    shot_rows = [r for r in rows if r["Screenshot"]]
    if shot_rows:
        try:
            from PIL import Image as PILImage
            from openpyxl.drawing.image import Image as XLImage
            ws3 = wb.create_sheet("Screenshots")
            ws3.append(["IP:Port", "Login Page", "Title", "Screenshot"])
            for c in ws3[1]:
                c.font = Font(bold=True, color="FFFFFF")
                c.fill = PatternFill("solid", fgColor="1F3864")
            for i, w in enumerate([22, 11, 35, 60], 1):
                ws3.column_dimensions[get_column_letter(i)].width = w
            order = {"YES": 0, "LIKELY": 1, "NO": 2}
            thumbdir = os.path.join(os.path.dirname(shot_rows[0]["Screenshot"]), "_thumbs")
            os.makedirs(thumbdir, exist_ok=True)
            for r in sorted(shot_rows, key=lambda x: order[x["Login Page"]]):
                im = PILImage.open(r["Screenshot"]).convert("RGB")
                im.thumbnail((430, 270))
                tp = os.path.join(thumbdir, os.path.basename(r["Screenshot"]).replace(".png", ".jpg"))
                im.save(tp, "JPEG", quality=70)
                ws3.append([f"{r['IP']}:{r['Port']}", r["Login Page"], r["Title"]])
                row = ws3.max_row
                ws3.row_dimensions[row].height = im.height * 0.75 + 6
                ws3.add_image(XLImage(tp), f"D{row}")
                fill = fills.get(r["Login Page"])
                if fill:
                    ws3.cell(row=row, column=2).fill = PatternFill("solid", fgColor=fill)
        except ImportError:
            print("[!] Pillow missing - skipping thumbnail sheet (pip install pillow)")
    wb.save(base + ".xlsx")


def main():
    ap = argparse.ArgumentParser(description="HTTP/HTTPS + login page discovery")
    ap.add_argument("targets", help="file with IPs/hostnames/CIDRs, one per line")
    ap.add_argument("-p", "--ports", default="80,443,8080,8443",
                    help="comma-separated ports (default 80,443,8080,8443)")
    ap.add_argument("-t", "--threads", type=int, default=100)
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("-o", "--out", default="web_scan_results", help="output base name")
    ap.add_argument("-s", "--screenshots", action="store_true", help="screenshot every live web service")
    ap.add_argument("--shots-login-only", action="store_true", help="with -s: only screenshot YES/LIKELY login pages")
    ap.add_argument("--shot-threads", type=int, default=5, help="parallel browser pages (default 5)")
    ap.add_argument("--shot-timeout", type=float, default=15, help="per-page load timeout seconds")
    a = ap.parse_args()

    ports = [int(p) for p in a.ports.split(",") if p.strip()]
    hosts = expand_targets(a.targets)
    jobs = [(h, p) for h in hosts for p in ports]
    print(f"[*] {len(hosts)} hosts x {len(ports)} ports = {len(jobs)} checks, {a.threads} threads")

    rows = []
    with ThreadPoolExecutor(max_workers=a.threads) as ex:
        futs = {ex.submit(probe, h, p, a.timeout): (h, p) for h, p in jobs}
        for n, fut in enumerate(as_completed(futs), 1):
            try:
                res = fut.result()
            except Exception:
                res = None
            if res:
                rows.append(res)
                flag = f"  <-- LOGIN: {res['Login Page']}" if res["Login Page"] != "NO" else ""
                print(f"[+] {res['IP']}:{res['Port']} {res['Status']} {res['Title'][:50]!r}{flag}")
            if n % 200 == 0:
                print(f"    ...{n}/{len(jobs)} checked", file=sys.stderr)

    rows.sort(key=lambda r: (ipaddress.ip_address(r["IP"]) if re.match(r"^[\d.]+$", r["IP"]) else ipaddress.ip_address("255.255.255.255"), r["Port"]))
    if a.screenshots:
        subset = [r for r in rows if not a.shots_login_only or r["Login Page"] in ("YES", "LIKELY")]
        take_screenshots(subset, a.out + "_shots", a.shot_threads, a.shot_timeout)
    write_outputs(rows, a.out)
    logins = sum(1 for r in rows if r["Login Page"] in ("YES", "LIKELY"))
    print(f"\n[*] Done. {len(rows)} open web ports, {logins} login pages (YES/LIKELY).")
    print(f"[*] Saved {a.out}.xlsx and {a.out}.csv")


if __name__ == "__main__":
    main()
