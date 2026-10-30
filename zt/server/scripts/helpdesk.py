#!/usr/bin/env python3
"""Headless Helpdesk session against the Policy API (lab only: the server certificate is not verified).

usage: helpdesk.py USER PASSWORD [ACTION ...]
  (no action)             log in and print the status of the login and of /ui
  get PATH                GET a UI page, print the HTML
  approve FP CODE [TAGS]  approve a pending Device (CODE is the approval code from the Peer)
  reject FP
  rule user|group SUBJECT DEVICE_FP TARGETS attended|unattended   (TARGETS: id:<ID>,tag:<tag>)
Env: ZT_HOST (default 192.168.0.214), AUTHENTIK_PORT_HTTP (9000), POLICY_API_PORT (21120)
"""
import http.cookiejar, json, os, re, ssl, sys, urllib.error, urllib.parse, urllib.request

user, password = sys.argv[1], sys.argv[2]
args = sys.argv[3:]
host = os.environ.get("ZT_HOST", "192.168.0.214")
ak = f"http://{host}:{os.environ.get('AUTHENTIK_PORT_HTTP', '9000')}"
api = f"https://{host}:{os.environ.get('POLICY_API_PORT', '21120')}"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
api_jar = http.cookiejar.CookieJar()
api_op = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(api_jar), urllib.request.HTTPSHandler(context=ctx))
ak_jar = http.cookiejar.CookieJar()
ak_op = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(ak_jar))


def fetch(op, url, data=None, headers=None):
    req = urllib.request.Request(url, data=data)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        r = op.open(req)
    except urllib.error.HTTPError as e:
        r = e
    return r.status, r.headers, r.read()


def ak_call(url, data=None):
    headers = {"Accept": "application/json"}
    for c in ak_jar:
        if c.name == "authentik_csrf":
            headers["X-authentik-CSRF"] = c.value
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    return fetch(ak_op, url if url.startswith("http") else ak + url, body, headers)


def ak_get(url):
    st, h, b = ak_call(url)
    while st in (301, 302, 303) and h["Location"].startswith("/api/v3/flows/executor"):
        st, h, b = ak_call(h["Location"])
    return st, h, b


def run_flow(loc):
    path = urllib.parse.urlparse(loc)
    slug = path.path.strip("/").split("/")[-1]
    ex = f"/api/v3/flows/executor/{slug}/?query=" + urllib.parse.quote(path.query)
    st, h, body = ak_get(ex)
    for _ in range(20):
        comp = json.loads(body).get("component")
        if comp == "xak-flow-redirect":
            return
        if comp == "ak-stage-identification":
            payload = {"uid_field": user}
        elif comp == "ak-stage-password":
            payload = {"password": password}
        elif comp in ("ak-stage-autosubmit", "ak-stage-consent"):
            payload = {}
        else:
            sys.exit(f"unhandled flow component: {comp}")
        st, h, pb = ak_call(ex, payload)
        if st == 200 and pb and json.loads(pb).get("response_errors"):
            sys.exit(f"flow error: {json.loads(pb)['response_errors']}")
        st, h, body = ak_get(ex)


def login():
    st, h, _ = fetch(api_op, api + "/auth/login")
    if st != 303:
        sys.exit(f"/auth/login returned {st}")
    url = h["Location"]
    callback = None
    for _ in range(6):
        st, h, _b = ak_call(url)
        loc = h.get("Location", "")
        if loc.startswith(api):
            callback = loc
            break
        while st in (301, 302, 303) and "/if/flow/" not in loc and not loc.startswith(api):
            st, h, _b = ak_call(loc)
            loc = h.get("Location", "")
        if loc.startswith(api):
            callback = loc
            break
        if "/if/flow/" in loc:
            run_flow(loc)
    if not callback:
        sys.exit("no redirect back to the Policy API")
    st, _h, body = fetch(api_op, callback)
    return st, body.decode(errors="replace")


def page(path):
    st, _h, body = fetch(api_op, api + path)
    return st, body.decode(errors="replace")


def csrf_of(html):
    m = re.search(r'name=csrf value="([^"]+)"', html)
    return m.group(1) if m else sys.exit("no CSRF token on the page (not logged in?)")


def post(path, fields):
    st, h, body = fetch(api_op, api + path, urllib.parse.urlencode(fields).encode(), {"Content-Type": "application/x-www-form-urlencoded"})
    return st, h.get("Location", ""), body.decode(errors="replace")


st, body = login()
print(f"login: HTTP {st}")
if st != 200:
    print(re.sub(r"<[^>]+>", " ", body).strip())
    sys.exit(1)
if not args:
    st, html = page("/ui")
    print(f"/ui: HTTP {st}")
elif args[0] == "get":
    st, html = page(args[1])
    print(f"HTTP {st}")
    print(html)
elif args[0] in ("approve", "reject"):
    fp = args[1]
    csrf = csrf_of(page("/ui")[1])
    fields = {"csrf": csrf}
    if args[0] == "approve":
        fields.update(code=args[2], tags=args[3] if len(args) > 3 else "")
    st, loc, body = post(f"/ui/devices/{fp}/{args[0]}", fields)
    print(f"{args[0]}: HTTP {st} {loc}", re.sub(r"<[^>]+>", " ", body).strip() if st != 303 else "")
elif args[0] == "rule":
    subject_type, subject, device, targets, access = args[1:6]
    csrf = csrf_of(page("/ui/rules")[1])
    fields = dict(csrf=csrf, subject_type=subject_type, subject=subject, device=device, targets=targets, access=access)
    st, loc, body = post("/ui/rules", fields)
    print(f"rule: HTTP {st} {loc}", re.sub(r"<[^>]+>", " ", body).strip() if st != 303 else "")
