# huami-token mit 2FA-Unterstuetzung fuer Xiaomi (sid=miothealth).
# 2FA-Ablauf portiert aus PiotrMachowski/Xiaomi-cloud-tokens-extractor.
# Aufruf: uvx --with huami-token python xiaomi_login_2fa.py -m xiaomi -e <ID> --bt_keys
import hashlib, json, re, sys, time
from urllib.parse import parse_qs, urlparse

import requests
import huami_token.xiaomi as x
from huami_token.constants import XIAOMI_HEADERS, XIAOMI_URLS
from huami_token.errors import AuthenticationError

SID = "miothealth"
UA = XIAOMI_HEADERS.SERVICE_LOGIN_AUTH2.value.get("User-Agent", "Android-7.1.1-1.0.0-ONEPLUS A3010-136-Mozilla/5.0")
HDRS = {"User-Agent": UA, "Content-Type": "application/x-www-form-urlencoded"}


def _authenticate(self, sign, qs, callback):
    s = requests.Session()
    for d in ("mi.com", "xiaomi.com"):
        s.cookies.set("deviceId", self.device_id, domain=d)
        s.cookies.set("sdkVersion", "accountsdk-18.8.15", domain=d)
    self._http = s
    payload = {
        "qs": qs, "callback": callback, "_json": "true", "_sign": sign,
        "user": self.username, "sid": SID, "_locale": "en_US",
        "hash": hashlib.md5(self.password.encode()).hexdigest().upper(),
    }
    r = s.post(XIAOMI_URLS.SERVICE_LOGIN_AUTH2.value, data=payload,
               headers=XIAOMI_HEADERS.SERVICE_LOGIN_AUTH2.value, allow_redirects=False)
    d = x._parse_xiaomi_json(r.text)
    if d.get("ssecurity") and d.get("location"):
        self._ssecurity, self._nonce = d["ssecurity"], d.get("nonce")
        self._user_id, self._c_user_id = str(d.get("userId", "")), d.get("cUserId")
        self._location = d["location"]
        return
    if d.get("captchaUrl"):
        raise AuthenticationError(code="captcha", message="Xiaomi verlangt ein Captcha – bitte spaeter erneut versuchen.")
    if not d.get("notificationUrl"):
        raise AuthenticationError(code="auth-failed", message=f"Login fehlgeschlagen: {d.get('code')} {d.get('description')}")
    self._2fa(d["notificationUrl"])


def _2fa(self, url):
    s = self._http
    s.get(url, headers=HDRS)
    ctx = parse_qs(urlparse(url).query)["context"][0]
    base = {"sid": SID, "context": ctx, "_locale": "en_US"}
    r = s.get("https://account.xiaomi.com/identity/list", params=base, headers=HDRS)

    method = input("2FA per [e]-Mail oder [p]hone/SMS? [e]: ").strip().lower() or "e"
    kind = "Phone" if method.startswith("p") else "Email"
    r = s.post(f"https://account.xiaomi.com/identity/auth/send{kind}Ticket",
               params={**base, "_dc": str(int(time.time() * 1000)), "mask": "0"},
               data={"retry": "0", "icode": "", "_json": "true", "ick": s.cookies.get("ick", "")},
               headers=HDRS)
    print(f"Code angefordert ({kind}), Antwort: {r.text[:200]}", file=sys.stderr)
    code = input("2FA-Code: ").strip()

    r = s.post(f"https://account.xiaomi.com/identity/auth/verify{kind}",
               params={**base, "_flag": "4" if kind == "Phone" else "8", "_json": "true", "mask": "0"},
               data={"_flag": "4" if kind == "Phone" else "8", "ticket": code, "trust": "true",
                     "_json": "true", "ick": s.cookies.get("ick", "")},
               headers=HDRS)
    finish = None
    try:
        jr = x._parse_xiaomi_json(r.text)
        if jr.get("code") not in (0, None):
            raise AuthenticationError(code="2fa-failed", message=f"Code abgelehnt: {jr}")
        finish = jr.get("location")
    except (ValueError, json.JSONDecodeError):
        finish = r.headers.get("Location")
        m = re.search(r'https://account\.xiaomi\.com/identity/result/check\?[^"\']+', r.text or "")
        finish = finish or (m.group(0) if m else None)
    if not finish:
        r0 = s.get("https://account.xiaomi.com/identity/result/check", params=base, headers=HDRS, allow_redirects=False)
        finish = r0.headers.get("Location")
    if not finish:
        raise AuthenticationError(code="2fa-no-finish", message="Kein Abschluss-Link nach 2FA erhalten")

    end_url = finish
    if "identity/result/check" in finish:
        end_url = s.get(finish, headers=HDRS, allow_redirects=False).headers.get("Location")
    r = s.get(end_url, headers=HDRS, allow_redirects=False)
    if r.status_code == 200 and "Tips" in r.text:
        r = s.get(end_url, headers=HDRS, allow_redirects=False)
    ep = json.loads(r.headers.get("extension-pragma") or "{}")
    self._ssecurity = ep.get("ssecurity")
    if not self._ssecurity:
        raise AuthenticationError(code="2fa-no-ssecurity", message="Kein ssecurity nach 2FA")
    sts = r.headers.get("Location")
    if not sts:
        m = re.search(r'https://sts[^"\']+', r.text or "")
        sts = m.group(0) if m else None
    if not sts:
        raise AuthenticationError(code="2fa-no-sts", message="Kein STS-Link nach 2FA")
    s.get(sts, headers=HDRS, allow_redirects=True)
    tok = next((c.value for c in s.cookies if c.name == "serviceToken"), None)
    if not tok:
        raise AuthenticationError(code="2fa-no-token", message="Kein serviceToken nach 2FA")
    self._service_token = tok
    self._user_id = next((c.value for c in s.cookies if c.name == "userId"), None) or self.username
    self._c_user_id = next((c.value for c in s.cookies if c.name == "cUserId"), None)
    self._did_2fa = True


_orig_gst = x.XiaomiSession._get_service_token


def _get_service_token(self):
    if getattr(self, "_did_2fa", False):
        return
    return _orig_gst(self)


x.XiaomiSession._authenticate = _authenticate
x.XiaomiSession._2fa = _2fa
x.XiaomiSession._get_service_token = _get_service_token


def probe():
    import getpass, argparse
    ap = argparse.ArgumentParser(); ap.add_argument("-e", required=True); a, _ = ap.parse_known_args()
    sess = x.XiaomiSession(username=a.e, password=getpass.getpass())
    sess.login()
    found = False
    for region in ("de", "ru", "sg", "us", "i2", "cn"):
        for host in ("hlth.io.mi.com", f"{region}.hlth.io.mi.com"):
            for status in (1, 2):
                cl = x.XiaomiClient(sess, region=region)
                try:
                    url = f"https://{host}/app/v1/source/get_source_list"
                    data = json.dumps({"page_size": 50, "status": status}, separators=(",", ":"))
                    res = cl.request("POST", url, params={"data": data}, path_prefix="")
                except Exception as ex:
                    print(f"[{region} {host} status={status}] Fehler: {str(ex)[:120]}"); continue
                lst = (res.get("result") or {}).get("list") or []
                print(f"[{region} {host} status={status}] code={res.get('code')} Eintraege={len(lst)}")
                for src in lst:
                    det = src.get("detail") or {}
                    if isinstance(det, str):
                        try: det = json.loads(det)
                        except Exception: det = {}
                    keys = {k: v for k, v in det.items() if "key" in k.lower() or "token" in k.lower()}
                    print(f"   -> {src.get('name','?').strip()} | model={src.get('model')} | Felder={sorted(det)}")
                    for k, v in keys.items():
                        found = True
                        print(f"      KEY {k} = {v}")
    if not found:
        print("Kein Key gefunden.")

if "--probe" in sys.argv:
    sys.argv.remove("--probe"); probe(); sys.exit(0)

from huami_token.cli import main
sys.exit(main())
