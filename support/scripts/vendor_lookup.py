"""The passive lookups a vendor assessment may make against a vendor's own domain, and no others.

  python3 -I vendor_lookup.py <domain> <outdir>

Only what anyone's browser or mail server asks for, once each (references/tpra.md, section 3):
  dns-A, dns-MX, dns-NS, dns-TXT, dns-CAA   one `dig` question each
  tls-certificate                           one handshake with <domain>:443: subject, issuer, dates, names
  home-headers                              one GET of https://<domain>/: the status and response headers; the page is not kept
  security-txt                              one GET of https://<domain>/.well-known/security.txt
No redirect is followed (a redirect is recorded as the answer), nothing is retried, no other path, port or host is
asked, and nothing is sent but the request itself. This is not a scan and must never become one.
Writes <outdir>/lookup.json: each query is {"ok": true, "result": ...} or {"ok": false, "status": ...}. A query
that did not answer is never an empty result: it is named under "failed_queries" and the script exits 3, so the
part of the report built on it reads "not assessed". Exit 2: <domain> is not a plain host name; nothing is asked.
"""
import datetime as dt
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.request

TIMEOUT = 15


def tls():
    """Certificate checking always on. A Python with no authorities of its own (python.org's macOS build before its
    certificate step is run) is given the operating system's list; it is never told to skip the check."""
    ctx = ssl.create_default_context()
    if not ctx.cert_store_stats()["x509_ca"]:
        for bundle in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"):
            if os.path.isfile(bundle):
                ctx.load_verify_locations(bundle)
                break
    return ctx


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None  # the 3xx itself is the answer


def dig(domain, rtype):
    if not shutil.which("dig"):
        raise RuntimeError("dig is not installed")
    p = subprocess.run(["dig", "+noall", "+comments", "+answer", "+time=5", "+tries=1", domain, rtype],
                       capture_output=True, text=True, timeout=TIMEOUT)
    status = re.search(r"status: (\w+)", p.stdout)
    if p.returncode != 0 or not status or status.group(1) != "NOERROR":
        raise RuntimeError(status.group(1) if status else "no answer")
    return [" ".join(line.split()[4:]) for line in p.stdout.splitlines() if line and not line.startswith(";")]


def certificate(domain):
    with socket.create_connection((domain, 443), timeout=TIMEOUT) as raw:
        with tls().wrap_socket(raw, server_hostname=domain) as s:
            c = s.getpeercert()
    flat = lambda rdns: {k: v for rdn in rdns for k, v in rdn}  # noqa: E731
    return {"subject": flat(c.get("subject", ())), "issuer": flat(c.get("issuer", ())), "not_before": c.get("notBefore"),
            "not_after": c.get("notAfter"), "names": [v for k, v in c.get("subjectAltName", ()) if k == "DNS"]}


def get(url, keep_body):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (vendor assessment; one request)"})
    try:
        r = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=tls())).open(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as e:
        if keep_body and e.code in (404, 410):  # no security.txt is an answer about the file, said as such
            return {"status": e.code, "present": False}
        if e.code >= 500 or (keep_body and e.code >= 400):
            raise RuntimeError(f"HTTP {e.code}")  # the server did not answer the question: a failure, not "none"
        r = e
    out = {"status": r.status if hasattr(r, "status") else r.code, "headers": dict(r.headers.items())}
    if keep_body:
        out |= {"present": out["status"] == 200, "text": r.read(20000).decode("utf-8", "replace") if out["status"] == 200 else ""}
    return out


if __name__ == "__main__":
    domain, outdir = sys.argv[1].lower(), sys.argv[2]
    if not re.fullmatch(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain):
        print(f"vendor_lookup: {sys.argv[1]!r} is not a plain host name (no scheme, path or port); nothing was asked", file=sys.stderr)
        sys.exit(2)
    queries = {f"dns-{t}": (lambda t=t: dig(domain, t)) for t in ("A", "MX", "NS", "TXT", "CAA")}
    queries |= {"tls-certificate": lambda: certificate(domain),
                "home-headers": lambda: get(f"https://{domain}/", False),
                "security-txt": lambda: get(f"https://{domain}/.well-known/security.txt", True)}
    answers, failed = {}, []
    for name, ask in queries.items():
        try:
            answers[name] = {"ok": True, "result": ask()}
        except Exception as e:  # any reason it did not answer: recorded, never an empty result
            reason = str(getattr(e, "reason", e)) or type(e).__name__
            answers[name] = {"ok": False, "status": reason[:120]}
            failed.append(name)
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "lookup.json"), "w", encoding="utf-8") as f:
        json.dump({"domain": domain, "asked": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                   "queries": answers, "failed_queries": failed}, f, indent=1)
    for name in failed:
        print(f"NOT ASSESSED: {name} did not answer ({answers[name]['status']})", file=sys.stderr)
    print(f"vendor_lookup: {len(answers) - len(failed)} of {len(answers)} lookups answered for {domain}")
    sys.exit(3 if failed else 0)
