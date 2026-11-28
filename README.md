# saltcorn-smb-ablage 2.0.0

Generisches Saltcorn-Plugin: legt Dateien aus Dateifeldern einer beliebigen Tabelle strukturiert auf einer SMB-3-Freigabe ab (Windows-Server, Samba, NAS). Reines npm-Paket (`smb3-client`), keine Systempakete, kein Mounten im Container.

## Konfiguration (Einstellungen → Module → saltcorn-smb-ablage)

Server, Port (445), Domäne, Benutzer, Passwort (wird verschlüsselt gespeichert, leer = unverändert), Freigabe, Basisordner, Signierung und Verschlüsselung (`required` empfohlen).

## Aktionen

| Aktion | Zweck |
|---|---|
| `smb_ablegen` | Datei eines Dateifelds ablegen; bei geändertem Zielpfad verschieben. Zielordner und Dateiname aus Feld oder Formel, Ergebnis in ein Pfadfeld (optional Prüfsumme, Zeit, Fehler). Optionale Bedingung. Überschreibt nie: bei Namensgleichheit mit anderem Inhalt wird `_2`, `_3` … angehängt. |
| `smb_verbindung_testen` | Schreib-/Lese-/Löschtest im Basisordner |

Typischer Einsatz: Insert-/Update-Trigger auf der Tabelle oder Schaltfläche in einer Ansicht.

## API für andere Plugins

`getState().plugins["saltcorn-smb-ablage"].api` bzw. Modulexport `api`: `konfiguriert()`, `put(pfad, buffer)`, `move(alt, neu, sha256, buffer)`, `get(pfad)`, `test()`, `relPath(ordner, name)`, `ablegen(...)`. Wird von saltcorn-invoicedesk genutzt.

## Sicherheit

Das Passwort wird mit AES-256-GCM verschlüsselt (`enc:v1:`). Schlüssel: Umgebungsvariable `SALTCORN_PLUGIN_SECRET_KEY`, ersatzweise das Saltcorn-Sitzungsgeheimnis. Ändert sich der Schlüssel, Passwort neu eingeben. Pfade werden bereinigt (kein `..`, keine Laufwerksangaben).

Lizenz: MIT
