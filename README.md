# SSL Domain Checker

Deutsches Python-Programm mit grafischer Oberfläche zur wiederholten Prüfung von SSL/TLS-Zertifikaten beliebig vieler Domains. Entwicklung: [IT-Janz](https://it-janz.de), Michael Janz. [GitHub](https://github.com/MJnms1980/ssl-domain-checker).

## Starten

Python 3.10 oder neuer mit Tkinter erforderlich. Unter Windows und macOS ist Tkinter bei der Installation von python.org enthalten; unter Debian/Ubuntu wird es über `python3-tk` bereitgestellt.

```sh
python3 -m venv .venv
source .venv/bin/activate
python ssl_domain_checker.py
```

Windows: virtuelle Umgebung mit `.venv\Scripts\activate` aktivieren. Wenn mehrere Python-Versionen installiert sind, Installation und Start mit demselben Interpreter ausführen.

Unter macOS bei einer Installation von python.org außerdem einmal `Install Certificates.command` im zugehörigen Python-Ordner unter Programme ausführen, falls der Python-Vertrauensspeicher noch nicht eingerichtet ist.

## Bedienung

Domains oder HTTPS-Adressen ins Eingabefeld einfügen, auch mehrere Zeilen gleichzeitig, und „Hinzufügen“ anklicken. Ein optionaler Port ist möglich, beispielsweise `example.org:8443`. Anschließend „Alle prüfen“ anklicken. Ausgewählte Domains lassen sich entfernen. Doppelte Einträge werden vermieden; internationale Domains werden unterstützt.

| Status | Bedeutung |
| --- | --- |
| Gültig | Erfolgreich validiert, mehr als 7 Tage verbleiben |
| Bald am Ablaufen | Höchstens 7, aber mehr als 3 Tage verbleiben |
| Kritisch | Höchstens 3 Tage verbleiben, noch nicht abgelaufen |
| Ungültig | Abgelaufen, noch nicht gültig oder Zertifikatsprüfung fehlgeschlagen |
| Nicht prüfbar | Zum Beispiel DNS-, Netzwerk- oder TLS-Verbindungsfehler |

Die Tabelle zeigt Ablaufdatum, Restlaufzeit beziehungsweise die Zeit seit Ablauf und den Prüfzeitpunkt. Ein Klick auf eine Zeile zeigt Fehlerdetails. Zeiten werden lokal angezeigt, Berechnungen erfolgen in UTC. Bei Vertrauens- oder Namensfehlern lässt sich der Beginn des Fehlers nicht aus dem Zertifikat ermitteln; die angezeigte Restlaufzeit ist dann nur der zeitliche Gültigkeitszeitraum.

Die Domainliste wird beim Hinzufügen und Entfernen automatisch gespeichert:

- Windows: `%APPDATA%/ssl-domain-checker/domains.json`
- macOS: `~/Library/Application Support/ssl-domain-checker/domains.json`
- Linux: `$XDG_CONFIG_HOME/ssl-domain-checker/domains.json` oder `~/.config/ssl-domain-checker/domains.json`

Prüfergebnisse werden nur während der Sitzung angezeigt und beim nächsten Start neu ermittelt. Es gibt keine feste Begrenzung der Domainanzahl; acht Domains werden gleichzeitig geprüft. Pro Netzwerkverbindung gilt ein Timeout von acht Sekunden; DNS-Auflösung kann betriebssystembedingt länger dauern. Die Oberfläche bleibt während der Prüfung bedienbar; Änderungen an der Liste sind bis zum Abschluss gesperrt.

## Prüfumfang und Datenschutz

Die Prüfung verwendet den Python/OpenSSL-Vertrauensspeicher, SNI und HTTPS auf Port 443 beziehungsweise dem angegebenen Port. Zertifikatskette, Domainzuordnung und Gültigkeitszeitraum werden validiert. Ein zweiter, unverifizierter Handshake dient bei Zertifikatsfehlern ausschließlich dazu, das öffentliche Zertifikat für die Laufzeitanzeige zu lesen; es werden keine HTTP-Daten oder Zugangsdaten übertragen. Ein Server kann zwischen Verbindungen unterschiedliche Zertifikate ausliefern.

Keine Prüfung von OCSP-/CRL-Widerrufsstatus, allen IP-Adressen einer Domain, HTTP-Weiterleitungen, STARTTLS oder vollständiger Serversicherheit. Ein gültiges Zertifikat bestätigt keine allgemeine Vertrauenswürdigkeit einer Website. Die Prüfung benötigt eine korrekt eingestellte Systemuhr. Netzwerkprobleme gelten nicht als Beweis für ein ungültiges Zertifikat.

Domains werden lokal gespeichert. Die Prüfung kontaktiert DNS und den jeweiligen Zielserver. Keine Telemetrie. IT-Janz- und GitHub-Links öffnen sich erst nach einem Klick im Browser. Impressum ist über die gleichnamige Schaltfläche erreichbar.

## Tests

```sh
python -m unittest discover -s tests -v
```

## Lizenz

MIT, siehe [LICENSE](LICENSE). Freie Nutzung und Änderung, auch kommerziell.
