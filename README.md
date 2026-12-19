# saltcorn-smb-ablage 2.1.1

Generisches Saltcorn-Plugin: legt Dateien aus Dateifeldern einer beliebigen Tabelle strukturiert auf einer SMB-3-Freigabe ab (Windows-Server, Samba, NAS). Reines npm-Paket (`smb3-client`), keine Systempakete, kein Mounten im Container.

## Konfiguration (Einstellungen → Module → saltcorn-smb-ablage)

Server, Port (445), Domäne, Benutzer, Passwort (wird verschlüsselt gespeichert, leer = unverändert), Freigabe, Basisverzeichnis, Ablageverzeichnis, Signierung und Verschlüsselung (`required` empfohlen).

Ablagepfad: **Freigabe / Basisverzeichnis / Ablageverzeichnis / Ordner der Anwendung**

| Feld | Bedeutung |
|---|---|
| Freigabe | Name der SMB-Freigabe (`buero`; `\\server\buero` wird ebenfalls angenommen) |
| Basisverzeichnis | vorhandenes Verzeichnis innerhalb der Freigabe, beliebig tief (`dynamic/buero/organisation`). Wird nie angelegt; oberhalb genügen Durchgangsrechte. |
| Ablageverzeichnis | Verzeichnis unterhalb des Basisverzeichnisses, wird bei Bedarf angelegt (`Rechnungseingang`). Optional. |

Beispiel: Freigabe `buero` zeigt auf dem Server auf `/srv`, abgelegt werden soll in `/srv/dynamic/buero/organisation/Rechnungseingang` → Freigabe `buero`, Basisverzeichnis `dynamic/buero/organisation`, Ablageverzeichnis `Rechnungseingang`. Schreibrechte braucht der SMB-Benutzer nur im Basisverzeichnis. Der Verbindungstest meldet den Ablagepfad bzw. ab welcher Ebene ein Verzeichnis fehlt.

Gespeicherte Ablagepfade sind relativ zum Ablageverzeichnis. Basis- oder Ablageverzeichnis nach Inbetriebnahme nur ändern, wenn die vorhandenen Dateien mit verschoben werden.

## Aktionen

| Aktion | Zweck |
|---|---|
| `smb_ablegen` | Datei eines Dateifelds ablegen; bei geändertem Zielpfad verschieben. Zielordner und Dateiname aus Feld oder Formel, Ergebnis in ein Pfadfeld (optional Prüfsumme, Zeit, Fehler). Optionale Bedingung. Überschreibt nie: bei Namensgleichheit mit anderem Inhalt wird `_2`, `_3` … angehängt. |
| `smb_verbindung_testen` | Schreib-/Lese-/Löschtest im Basisordner |

Typischer Einsatz: Insert-/Update-Trigger auf der Tabelle oder Schaltfläche in einer Ansicht.

## API für andere Plugins

`getState().plugins["saltcorn-smb-ablage"].api` bzw. Modulexport `api`: `konfiguriert()`, `put(pfad, buffer)`, `move(alt, neu, sha256, buffer)`, `get(pfad)`, `remove(pfad, sha256)` (löscht nur, wenn der Inhalt der Prüfsumme entspricht), `test()`, `relPath(ordner, name)`, `ablegen(...)`. Wird von saltcorn-invoicedesk genutzt.

## Sicherheit

Das Passwort wird mit AES-256-GCM verschlüsselt (`enc:v1:`). Schlüssel: Umgebungsvariable `SALTCORN_PLUGIN_SECRET_KEY`, ersatzweise das Saltcorn-Sitzungsgeheimnis. Ändert sich der Schlüssel, Passwort neu eingeben. Pfade werden bereinigt (kein `..`, keine Laufwerksangaben).

Lizenz: MIT

## Änderungen

- 2.1.1: Nach Verschieben und Löschen werden leer gewordene Ordner unterhalb des Ablageverzeichnisses entfernt (nur leere Ordner; Basis- und Ablageverzeichnis bleiben).

- 2.1.0: API `remove(pfad, sha256)` zum gesicherten Löschen (nur bei übereinstimmender Prüfsumme, nur innerhalb des Ablageverzeichnisses).

- 2.0.2: Getrennte Felder Basisverzeichnis (vorhanden, beliebig tief, wird nicht angelegt) und Ablageverzeichnis (wird angelegt). Freigabe auch als `\\server\freigabe` oder `freigabe/unterordner`. Ordner werden nur unterhalb des Basisverzeichnisses geprüft und angelegt.

- 2.0.1: Vorhandene Ordner werden nur geprüft statt angelegt (Schreibrechte erst ab Basisordner nötig). Der Verbindungstest prüft den Basisordner schrittweise und meldet Pfad und Ursache (z. B. „Basisordner nicht gefunden … vermutlich ‚organisation‘“, „Ordner anlegen …: Zugriff verweigert“). Führende Schrägstriche und Backslashes im Basisordner werden normalisiert.
