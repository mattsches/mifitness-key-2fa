# Zeigt die Xiaomi-Login-Antwort (ohne Geheimnisse), z.B. notificationUrl fuer 2FA
import json, sys
import huami_token.xiaomi as x
orig = x._parse_xiaomi_json
def patched(text):
    d = orig(text)
    if True:
        safe = {k: v for k, v in d.items() if k not in ("ssecurity", "passToken", "nonce", "_sign", "serviceToken")}
        print("\n=== Xiaomi-Antwort ===\n" + json.dumps(safe, indent=2, ensure_ascii=False), file=sys.stderr)
    return d
x._parse_xiaomi_json = patched
from huami_token.cli import main
sys.exit(main())
