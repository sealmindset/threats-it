#!/usr/bin/env bash
# Every HTTPS request the scripts make checks the certificate, also on a Python with no certificate authorities of its
# own (python.org's macOS build run as `python3 -I`, owner, 2026-12-08). _common.tls() is the one place that builds
# the context: when Python has no authorities it loads the operating system's list, and it never turns checking off.
# Part 1: tls() picks the first system list that exists, with the machine's real files and authorities faked.
# Part 2: no script turns checking off, keeps its own tls(), or opens a URL without it.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
S=support/scripts
python3 -I - "$PWD/$S" <<'PY' || fail=1
import contextlib, io, os, ssl, sys, urllib.request
sys.path.insert(0, sys.argv[1])
import _common
bad = 0
BUNDLES = ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt")
loaded = []
class Ctx(ssl.SSLContext):  # a real client context whose authorities and loads are faked
    cas = 0
    def cert_store_stats(self): return {"x509": self.cas, "crl": 0, "x509_ca": self.cas}
    def load_verify_locations(self, cafile=None, capath=None, cadata=None): loaded.append(cafile)
def tls_with(cas, present):
    """tls() where Python's own context holds `cas` authorities and only the files in `present` exist."""
    loaded.clear()
    real_default, real_isfile = ssl.create_default_context, os.path.isfile
    def default(*a, **k):
        c = Ctx(ssl.PROTOCOL_TLS_CLIENT); c.cas = cas; return c
    ssl.create_default_context, os.path.isfile = default, (lambda p: p in present)
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            ctx = _common.tls()
    finally:
        ssl.create_default_context, os.path.isfile = real_default, real_isfile
    return ctx, list(loaded), err.getvalue()
checking = lambda c: c.verify_mode == ssl.CERT_REQUIRED and c.check_hostname is True
def case(name, test):
    global bad
    try:
        ok = test()
    except Exception as e:
        ok, name = False, f"{name} ({type(e).__name__}: {e})"
    print(("ok   " if ok else "FAIL ") + name); bad |= not ok
def first(present, want):
    c, l, _ = tls_with(0, present)
    return l == [want] and checking(c)
case("no authorities: the first list, /etc/ssl/cert.pem, is loaded when all three exist", lambda: first(BUNDLES, BUNDLES[0]))
case("no authorities: the Debian/Ubuntu list is loaded when it is the first that exists", lambda: first(BUNDLES[1:], BUNDLES[1]))
case("no authorities: the Red Hat list is loaded when it is the only one", lambda: first(BUNDLES[2:], BUNDLES[2]))
def own():
    c, l, e = tls_with(140, BUNDLES)
    return l == [] and e == "" and checking(c)
case("a Python with its own authorities keeps them, loads nothing and says nothing", own)
def none():
    c, l, e = tls_with(0, ())
    return l == [] and checking(c) and "no certificate authorities" in e and all(b in e for b in BUNDLES)
case("no authorities and no list: checking stays on, and it says why every request will fail", none)
case("the context tls() returns checks the certificate and the host name", lambda: checking(_common.tls()))
def opener():
    h = [x for x in _common._opener.handlers if isinstance(x, urllib.request.HTTPSHandler)]
    return len(h) == 1 and checking(h[0]._context) and h[0]._context.cert_store_stats()["x509_ca"] > 0
case("the opener every _common request uses checks certificates and holds authorities here", opener)
sys.exit(bad)
PY

say() { if "${@:2}"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
OFF='CERT_NONE|check_hostname *= *False|_create_unverified_context'
off="$(grep -rnE --include='*.py' "$OFF" "$S" | grep -v "^$S/extrahop.py:" || true)"
say "no script turns certificate checking off (extrahop.py's pinned certificate aside, below)" [ -z "$off" ]
# The one exception (owner, 2026-12-10, "Pin this certificate"): extrahop.py reads an appliance certificate that has
# expired without the CA check, and sends nothing on that connection unless expiry was the only fault and the
# certificate is exactly the pinned one. One line, proved end to end by test-threats-it-extrahop.sh.
say "extrahop.py turns checking off on one line only, its pinned-certificate read" [ "$(grep -cE "$OFF" "$S/extrahop.py")" = 1 ]
say "and that file has the pin rule the extrahop test proves" grep -q 'return verify_code == 10 and bool(pin) and fingerprint == pin' "$S/extrahop.py"
# The second exception (owner, 2026-12-10, RevealX 360 behind TLS inspection): the strict X.509 profile, and only it,
# is turned off for RevealX 360 after the strict check failed because a CA in the chain has no key usage extension. The
# chain and the name are still checked. One line, proved end to end by test-threats-it-revealx360.sh.
STRICT='VERIFY_X509_STRICT'
say "only extrahop.py names the strict X.509 profile" [ "$(grep -rlE --include='*.py' "$STRICT" "$S" || true)" = "$S/extrahop.py" ]
say "it turns it off on one line" [ "$(grep -cE "$STRICT" "$S/extrahop.py")" = 1 ]
say "and only for RevealX 360, after the strict check failed for a CA with no key usage" grep -q 'if why != KEY_USAGE:' "$S/extrahop.py"
own="$(grep -lE 'def tls\(' "$S"/*.py || true)"
say "tls() is defined in _common.py and nowhere else" [ "$own" = "$S/_common.py" ]
opens="$(grep -nE 'urlopen\(|build_opener\(' "$S"/*.py || true)"
without="$(printf '%s\n' "$opens" | grep -v 'tls()' || true)"
say "every urlopen( and build_opener( is given the tls() context" [ -z "$without" ]
say "the check above found the six places that open a URL" [ "$(printf '%s\n' "$opens" | grep -c 'tls()')" -ge 6 ]
[ -z "$without" ] || printf '%s\n' "$without" | sed 's/^/     /'
exit $fail
