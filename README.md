# Xiaomi-Band-Auth-Key per Mi-Fitness-Login auslesen

Kleine Hilfsskripte, um den Auth-Key eines Xiaomi-Bands (getestet mit dem **Xiaomi Smart Band 8 Pro**) aus der Xiaomi-Cloud zu holen – ohne Root und ohne Mi-Fitness-Logs. Mit dem Key lässt sich das Band anschließend mit [Gadgetbridge](https://gadgetbridge.org/) koppeln.

## Warum?

- Aktuelle Mi-Fitness-Versionen (ab ca. 3.57) schreiben den Key nicht mehr in ihre Logs.
- [huami-token](https://codeberg.org/argrento/huami-token) kann sich zwar bei Mi Fitness (`sid=miothealth`) anmelden, scheitert aber, wenn Xiaomi eine Zwei-Faktor-Bestätigung verlangt („Missing ssecurity or location in auth response“).
- Außerdem fragt huami-token die Geräteliste fest mit der Region `ru` ab.

Diese Skripte ergänzen huami-token um den 2FA-Ablauf (per E-Mail- oder SMS-Code direkt im Terminal) und probieren mehrere Regionen durch.

Der 2FA-Ablauf ist aus [Xiaomi-cloud-tokens-extractor](https://github.com/PiotrMachowski/Xiaomi-cloud-tokens-extractor) von Piotr Machowski übernommen und von dessen Mi-Home-Login (`sid=xiaomiio`) auf den Mi-Fitness-Login (`sid=miothealth`) umgestellt. Der Extractor selbst liefert nur Mi-Home-Geräte und findet Mi-Fitness-Wearables wie das Smart Band nicht.

## Voraussetzungen

- [uv](https://docs.astral.sh/uv/) (oder Python 3.10+ mit `pip install huami-token`)
- Ein Xiaomi-Konto, mit dem das Band in Mi Fitness gekoppelt wurde
- **Wichtig:** Das Band danach in Mi Fitness **nicht entkoppeln** – sonst wird der Key ungültig.

## Benutzung

Key suchen (empfohlen, probiert mehrere Regionen):

```bash
uvx --with huami-token python xiaomi_login_2fa.py --probe -e <XIAOMI-ID-ODER-MAIL>
```

Alternativ der normale huami-token-Ablauf mit 2FA-Unterstützung:

```bash
uvx --with huami-token python xiaomi_login_2fa.py -m xiaomi -e <XIAOMI-ID-ODER-MAIL> --bt_keys
```

Ablauf:

1. Xiaomi-Passwort eingeben (wird nicht angezeigt).
2. Falls Xiaomi eine Bestätigung verlangt: `e` für E-Mail oder `p` für SMS wählen und den erhaltenen Code eingeben.
3. Im `--probe`-Modus erscheint pro Region eine Zeile; beim gefundenen Band steht `KEY encrypt_key = …` bzw. `KEY auth_key = …`.

Den 32-stelligen Key trägst du in Gadgetbridge beim Gerät als „Auth Key“ ein (lange auf das gefundene Gerät tippen). Bei mehreren gefundenen Einträgen den mit der MAC-Adresse wählen, deren letzte vier Stellen zum Gerätenamen passen (z. B. `…:08:47` für „Smart Band 8 Pro 0847“).

### Diagnose

`xiaomi_login_debug.py` zeigt die Antworten des Xiaomi-Logins an (geheime Felder wie `ssecurity`, `passToken`, `serviceToken` werden ausgeblendet):

```bash
uvx --with huami-token python xiaomi_login_debug.py -m xiaomi -e <XIAOMI-ID-ODER-MAIL> --bt_keys
```

## Hinweise

- Inoffizielles Werkzeug, nicht von Xiaomi. Nutzung auf eigenes Risiko; die Skripte können jederzeit durch Änderungen bei Xiaomi kaputtgehen.
- Das Passwort wird nur per HTTPS an Xiaomi gesendet und nirgends gespeichert.
- Den Key nicht öffentlich teilen – er erlaubt die Verbindung zu deinem Band.

## Danksagung

- [huami-token](https://codeberg.org/argrento/huami-token) von Kirill Snezhko (MIT) – Login und API-Zugriff
- [Xiaomi-cloud-tokens-extractor](https://github.com/PiotrMachowski/Xiaomi-cloud-tokens-extractor) von Piotr Machowski (MIT) – Vorlage für den 2FA-Ablauf
- [Gadgetbridge](https://codeberg.org/Freeyourgadget/Gadgetbridge)

Die Skripte und diese README wurden mit Unterstützung von [Perplexity](https://www.perplexity.ai/) (KI-Assistent) erstellt und anschließend am eigenen Smart Band 8 Pro getestet.

## Lizenz

MIT, siehe [LICENSE](LICENSE).
