#!/usr/bin/env python3
"""Headless Authentik login for lab tests: authorization-code + PKCE against the step-ca app.

usage: oidc-login.py USER PASSWORD [client_id]   -> prints the id_token on stdout
Env: ZT_HOST (default 192.168.0.214), AUTHENTIK_PORT_HTTPS (default 9443),
     ZT_ROOT_CERT (default ~/.step/certs/root_ca.crt; Authentik serves a lab-CA certificate)
"""
import base64, hashlib, http.cookiejar, json, os, secrets, ssl, sys, urllib.error, urllib.parse, urllib.request

user, password = sys.argv[1], sys.argv[2]
client = sys.argv[3] if len(sys.argv) > 3 else "step-ca"
base = f"https://{os.environ.get('ZT_HOST', '192.168.0.214')}:{os.environ.get('AUTHENTIK_PORT_HTTPS', '9443')}"
ctx = ssl.create_default_context(cafile=os.path.expanduser(os.environ.get("ZT_ROOT_CERT", "~/.step/certs/root_ca.crt")))
redirect = "http://127.0.0.1:10000"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=ctx))

def call(url, data=None):
    req = urllib.request.Request(url if url.startswith("http") else base + url)
    req.add_header("Accept", "application/json")
    for c in jar:
        if c.name == "authentik_csrf":
            req.add_header("X-authentik-CSRF", c.value)
    if data is not None:
        req.data = json.dumps(data).encode()
        req.add_header("Content-Type", "application/json")
    try:
        r = op.open(req)
    except urllib.error.HTTPError as e:
        r = e
    return r.status, r.headers, r.read()

def getj(url):
    st, h, b = call(url)
    while st in (301, 302, 303) and h["Location"].startswith("/api/v3/flows/executor"):
        st, h, b = call(h["Location"])
    return st, h, b

verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
qs = urllib.parse.urlencode({
    "client_id": client, "response_type": "code", "redirect_uri": redirect,
    "scope": "openid email", "state": secrets.token_urlsafe(8), "nonce": secrets.token_urlsafe(16),
    "code_challenge": challenge, "code_challenge_method": "S256"})

def run_flow(loc):
    path = urllib.parse.urlparse(loc)
    slug = path.path.strip("/").split("/")[-1]
    ex = f"/api/v3/flows/executor/{slug}/?query=" + urllib.parse.quote(path.query)
    st, h, body = getj(ex)
    for _ in range(20):
        ch = json.loads(body)
        comp = ch.get("component")
        if comp == "xak-flow-redirect":
            return
        if comp == "ak-stage-identification":
            payload = {"uid_field": user}
        elif comp == "ak-stage-password":
            payload = {"password": password}
        elif comp == "ak-stage-autosubmit" or comp == "ak-stage-consent":
            payload = {}
        else:
            sys.exit(f"unhandled flow component: {comp} {str(ch)[:300]}")
        st, h, pb = call(ex, payload)
        if st == 200 and pb and json.loads(pb).get("response_errors"):
            sys.exit(f"flow error: {json.loads(pb)['response_errors']}")
        st, h, body = getj(ex)

code = None
for _ in range(6):
    st, h, _b = call("/application/o/authorize/?" + qs)
    loc = h.get("Location", "")
    if loc.startswith(redirect):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
        code = q["code"][0] if "code" in q else sys.exit(f"authorize error: {q}")
        break
    while st in (301, 302, 303) and "/if/flow/" not in loc and not loc.startswith(redirect):
        st, h, _b = call(loc)
        loc = h.get("Location", "")
    if "/if/flow/" in loc:
        run_flow(loc)
if not code:
    sys.exit("no authorization code obtained")

data = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code, "redirect_uri": redirect,
                               "client_id": client, "code_verifier": verifier}).encode()
req = urllib.request.Request(base + "/application/o/token/", data=data)
try:
    tok = json.load(urllib.request.urlopen(req, context=ctx))
except urllib.error.HTTPError as e:
    sys.exit(f"token error {e.code}: {e.read().decode()[:300]}")
print(tok["id_token"])
