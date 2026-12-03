# SSL Domain Checker

Deutsches Python-Programm mit grafischer Oberfläche zur wiederholten Prüfung von SSL/TLS-Zertifikaten beliebig vieler Domains. Entwicklung: [IT-Janz](https://it-janz.de), Michael Janz. [GitHub](https://github.com/MJnms1980/ssl-domain-checker).

## Starten ohne Python-Installation

Ein passendes Desktop-ZIP vollständig in einen beschreibbaren Ordner entpacken:
macOS-arm64 für Apple-Chips, macOS-x64 für Intel-Macs, Windows-x64 für 64-Bit-Windows.
Die macOS-App bzw. die Windows-EXE per Doppelklick öffnen.
Details und Hinweise zur Signatur stehen in [PAKET-HINWEISE.txt](PAKET-HINWEISE.txt).

## Starten aus dem Quellcode

Python 3.10 oder neuer mit Tkinter erforderlich. Unter Windows und macOS ist Tkinter bei der Installation von python.org enthalten; unter Debian/Ubuntu wird es über `python3-tk` bereitgestellt.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python ssl_domain_checker.py
```

Windows: virtuelle Umgebung mit `.venv\Scripts\activate` aktivieren. Wenn mehrere Python-Versionen installiert sind, Installation und Start mit demselben Interpreter ausführen.

Unter macOS bei einer Installation von python.org außerdem einmal `Install Certificates.command` im zugehörigen Python-Ordner unter Programme ausführen, falls der Python-Vertrauensspeicher noch nicht eingerichtet ist.

## Bedienung

Domains oder HTTPS-Adressen ins Eingabefeld einfügen, auch mehrere Zeilen gleichzeitig, und „Hinzufügen“ anklicken. Ein optionaler Port ist möglich, beispielsweise `example.org:8443`. Anschließend „Alle prüfen“ anklicken. Ausgewählte Domains sind durch ein Häkchen in der Spalte „Auswahl“, Fettschrift und eine kräftigere Statusfarbe markiert. „Auswahl entfernen“ zeigt die Anzahl der markierten Domains. Mit „Alle entfernen“ lässt sich nach einer Bestätigung die gesamte gespeicherte Liste leeren. Doppelte Einträge werden vermieden; internationale Domains werden unterstützt.

| Status | Bedeutung |
| --- | --- |
| Gültig | Erfolgreich validiert, mehr als 30 Tage verbleiben |
| Gültig (≤ 30 Tage) | Mehr als 7 bis einschließlich 30 Tage verbleiben |
| Bald am Ablaufen | Höchstens 7, aber mehr als 3 Tage verbleiben |
| Kritisch | Höchstens 3 Tage verbleiben, noch nicht abgelaufen |
| Ungültig | Abgelaufen oder noch nicht gültig (rot) |
| Prüfung fehlgeschlagen | Vertrauenskette oder Domainzuordnung nicht bestätigt (grau, Fehlerdetails beachten) |
| Nicht prüfbar | Zum Beispiel DNS-, Netzwerk- oder TLS-Verbindungsfehler |

Die vollständigen Zeilen zeigen diese Farbstufen:

| Restlaufzeit | Farbe |
| --- | --- |
| Mehr als 30 Tage | Grün |
| Mehr als 7 bis einschließlich 30 Tage | Hellgrün |
| Mehr als 3 bis einschließlich 7 Tage | Gelb |
| Mehr als 0 bis einschließlich 3 Tage | Orange |
| Abgelaufen oder noch nicht gültig | Rot |
| Nicht prüfbar oder Prüfung fehlgeschlagen | Grau |

Die Grenzen beziehen sich auf die genaue Restlaufzeit. Ein Klick auf eine Zeile schaltet deren Auswahl ein oder aus. Häkchen und Fettschrift kennzeichnen die Auswahl; die Statusfarbe bleibt sichtbar.

Ein Klick auf „Domain“ oder „Gültig bis (lokal)“ sortiert aufsteigend, ein weiterer Klick absteigend. Ablaufdaten werden chronologisch sortiert; unbekannte Daten stehen immer am Ende. Nach einer Prüfung wird die gewählte Sortierung erneut angewendet. „Tabelle exportieren“ speichert alle angezeigten Zeilen in derselben Reihenfolge als CSV-Tabelle (UTF-8 mit BOM, Semikolon als Trennzeichen), die sich in Excel und LibreOffice öffnen lässt.

Die Tabelle zeigt Ablaufdatum, Restlaufzeit beziehungsweise die Zeit seit Ablauf und den Prüfzeitpunkt. Ein Klick auf eine Zeile zeigt Fehlerdetails. Zeiten werden lokal angezeigt, Berechnungen erfolgen in UTC. Bei Vertrauens- oder Namensfehlern lässt sich der Beginn des Fehlers nicht aus dem Zertifikat ermitteln; die angezeigte Restlaufzeit ist dann nur der zeitliche Gültigkeitszeitraum.

Die Domainliste liegt ausschließlich in `domains.json` neben der entpackten App bzw. EXE. Beim Start aus dem Quellcode liegt sie im aktuellen Arbeitsverzeichnis. Fehlt die Datei, wird beim Start eine neue Datei mit einer leeren Liste (`[]`) angelegt. Beim Hinzufügen und Entfernen wird sie automatisch aktualisiert. Der Ordner muss beschreibbar sein; Speicherfehler werden angezeigt.

Es werden keine Domainlisten aus früheren Speicherorten übernommen. Für die Kundenauslieferung keine eigene `domains.json` mitliefern. Beim Start des Python-Skripts aus einem Terminal bestimmt dessen aktueller Ordner den Speicherort, auch wenn die Programmdatei in einem anderen Ordner liegt.

Prüfergebnisse werden nur während der Sitzung angezeigt und beim nächsten Start neu ermittelt. Es gibt keine feste Begrenzung der Domainanzahl; acht Domains werden gleichzeitig geprüft. Pro Netzwerkverbindung gilt ein Timeout von acht Sekunden; DNS-Auflösung kann betriebssystembedingt länger dauern. Die Oberfläche bleibt während der Prüfung bedienbar; Änderungen an der Liste sind bis zum Abschluss gesperrt.

## Prüfumfang und Datenschutz

Die Prüfung ergänzt den Python/OpenSSL-Vertrauensspeicher mit dem CA-Bündel von `certifi` und unter macOS zusätzlich `/etc/ssl/cert.pem`, sofern vorhanden. Für Updates des CA-Bündels `python -m pip install --upgrade certifi` ausführen. Beim Erstellen einer ausführbaren Anwendung muss `certifi` einschließlich seiner CA-Datei enthalten sein (PyInstaller: `--collect-data certifi`). Die Zertifikatsprüfung bleibt vollständig aktiviert. Verwendet werden SNI und HTTPS auf Port 443 beziehungsweise dem angegebenen Port. Zertifikatskette, Domainzuordnung und Gültigkeitszeitraum werden validiert. Ein zweiter, unverifizierter Handshake dient bei Zertifikatsfehlern ausschließlich dazu, das öffentliche Zertifikat für die Laufzeitanzeige zu lesen; es werden keine HTTP-Daten oder Zugangsdaten übertragen. Ein Server kann zwischen Verbindungen unterschiedliche Zertifikate ausliefern.

Keine Prüfung von OCSP-/CRL-Widerrufsstatus, allen IP-Adressen einer Domain, HTTP-Weiterleitungen, STARTTLS oder vollständiger Serversicherheit. Ein gültiges Zertifikat bestätigt keine allgemeine Vertrauenswürdigkeit einer Website. Die Prüfung benötigt eine korrekt eingestellte Systemuhr. Netzwerkprobleme gelten nicht als Beweis für ein ungültiges Zertifikat.

Domains werden lokal gespeichert. Die Prüfung kontaktiert DNS und den jeweiligen Zielserver. Keine Telemetrie. IT-Janz- und GitHub-Links öffnen sich erst nach einem Klick im Browser. Impressum ist über die gleichnamige Schaltfläche erreichbar.

## Tests

```sh
python -m unittest discover -s tests -v
```

## Desktop-Pakete bauen

Der GitHub-Actions-Workflow „Desktop-Pakete“ baut und testet ZIPs nativ
auf Windows x64, macOS Apple Silicon und macOS Intel. Die Pakete stehen
beim jeweiligen erfolgreichen Workflow-Lauf als Artefakte bereit.

## Lizenz

MIT, siehe [LICENSE](LICENSE). Freie Nutzung und Änderung, auch kommerziell.
