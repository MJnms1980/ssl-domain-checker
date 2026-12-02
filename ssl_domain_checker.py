"""SSL Domain Checker – MIT License, Michael Janz / IT-Janz."""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import queue
import socket
import ssl
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import urlsplit
import webbrowser

GITHUB_URL = 'https://github.com/MJnms1980/ssl-domain-checker'
WEBSITE = 'https://it-janz.de'
UTC = timezone.utc


def normalize_domain(value):
    value = value.strip()
    parsed = urlsplit(value if '://' in value else '//' + value)
    if parsed.scheme and parsed.scheme.lower() != 'https':
        raise ValueError('Bitte eine Domain oder HTTPS-Adresse angeben.')
    if parsed.username or parsed.password or not parsed.hostname:
        raise ValueError('Ungültige Domain.')
    host = parsed.hostname.rstrip('.').encode('idna').decode('ascii').lower()
    port = parsed.port or 443
    if not 1 <= port <= 65535:
        raise ValueError('Ungültiger Port.')
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or any(not part or len(part) > 63 or part.startswith('-') or part.endswith('-') or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789-' for c in part) for part in host.split('.')):
            raise ValueError('Ungültige Domain.')
    return (f'[{host}]' if ':' in host else host) + (f':{port}' if port != 443 else '')


def endpoint(domain):
    parsed = urlsplit('//' + domain)
    return parsed.hostname, parsed.port or 443


def classify(start, end, now, verified=True):
    if now < start:
        return 'Ungültig', 'Gültig erst in ' + duration((start - now).total_seconds())
    if now >= end:
        return 'Ungültig', 'Abgelaufen seit ' + duration((now - end).total_seconds())
    remaining = (end - now).total_seconds()
    if not verified:
        return 'Ungültig', 'Restlaufzeit: ' + duration(remaining)
    status = 'Gültig'
    if remaining <= 3 * 86400:
        status = 'Kritisch (≤ 3 Tage)'
    elif remaining <= 7 * 86400:
        status = 'Bald am Ablaufen (≤ 7 Tage)'
    return status, 'Noch ' + duration(remaining)


def duration(seconds):
    minutes = max(0, int(seconds // 60))
    days, minutes = divmod(minutes, 1440)
    hours, minutes = divmod(minutes, 60)
    return f'{days} Tage, {hours} Std., {minutes} Min.'


def certificate_dates(der):
    """Read the fixed X.509 validity field from DER; SSL performs validation."""
    def field(data, position):
        if position + 2 > len(data):
            raise ValueError('Unvollständiges DER-Zertifikat.')
        tag, length = data[position:position + 2]
        position += 2
        if length & 128:
            count = length & 127
            if not 1 <= count <= 4 or position + count > len(data):
                raise ValueError('Ungültige DER-Länge.')
            length = int.from_bytes(data[position:position + count], 'big')
            position += count
        end = position + length
        if end > len(data):
            raise ValueError('Unvollständiges DER-Feld.')
        return tag, data[position:end], end

    def sequence(data, position=0):
        tag, value, end = field(data, position)
        if tag != 0x30:
            raise ValueError('X.509-Sequenz erwartet.')
        return value, end

    outer, _ = sequence(der)
    tbs, _ = sequence(outer)
    position = 0
    if not tbs:
        raise ValueError('Leeres X.509-Zertifikat.')
    if tbs[0] == 0xa0:  # optional explicit version
        _, _, position = field(tbs, position)
    for _ in range(3):  # serial number, signature algorithm, issuer
        _, _, position = field(tbs, position)
    validity, _ = sequence(tbs, position)
    dates = []
    position = 0
    for _ in range(2):
        tag, value, position = field(validity, position)
        text = value.decode('ascii')
        if tag == 0x17:
            year = int(text[:2])
            text = str(1900 + year if year >= 50 else 2000 + year) + text[2:]
        elif tag != 0x18:
            raise ValueError('Ungültiges X.509-Zeitformat.')
        dates.append(datetime.strptime(text, '%Y%m%d%H%M%SZ').replace(tzinfo=UTC))
    return tuple(dates)


def check_domain(domain, timeout=8):
    host, port = endpoint(domain)
    now = datetime.now(UTC)
    result = dict(domain=domain, status='Nicht prüfbar', remaining='—', expires='—', details='', checked=now.astimezone().strftime('%d.%m.%Y %H:%M:%S'))
    def fetch(context):
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as connection:
                return connection.getpeercert(binary_form=True)
    try:
        verified = True
        try:
            certificate = fetch(ssl.create_default_context())
        except ssl.SSLCertVerificationError as error:
            verified = False
            result['details'] = f'Zertifikatsprüfung fehlgeschlagen: {error.verify_message}'
            # Unverifizierter zweiter Handshake ausschließlich zum Lesen der Laufzeit.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            try:
                certificate = fetch(context)
            except (OSError, ssl.SSLError) as fetch_error:
                result['status'] = 'Ungültig'
                result['details'] += f'; Laufzeit nicht lesbar: {fetch_error}'
                return result
        start, end = certificate_dates(certificate)
        status, remaining = classify(start, end, datetime.now(UTC), verified)
        result.update(status=status, remaining=remaining, expires=end.astimezone().strftime('%d.%m.%Y %H:%M:%S'))
        result['details'] = result['details'] or 'Vertrauenskette, Domainzuordnung und Gültigkeitszeitraum erfolgreich geprüft.'
    except (OSError, ssl.SSLError, ValueError) as error:
        result['details'] = f'{type(error).__name__}: {error}'
    return result


def data_path():
    if sys.platform == 'win32':
        base = Path(os.environ.get('APPDATA', str(Path.home())))
    elif sys.platform == 'darwin':
        base = Path.home() / 'Library' / 'Application Support'
    else:
        base = Path(os.environ.get('XDG_CONFIG_HOME', str(Path.home() / '.config')))
    return base / 'ssl-domain-checker' / 'domains.json'


def save_domains(path, domains):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(domains, ensure_ascii=False, indent=2), encoding='utf-8')
    temporary.replace(path)


def load_domains(path):
    if not path.exists():
        return []
    values = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
        raise ValueError('Die gespeicherte Domainliste hat ein ungültiges Format.')
    return list(dict.fromkeys(normalize_domain(item) for item in values))


class App:
    def __init__(self, root):
        import tkinter as tk
        from tkinter import ttk, messagebox
        self.tk, self.ttk, self.messagebox = tk, ttk, messagebox
        self.root, self.path = root, data_path()
        self.results, self.events = {}, queue.Queue()
        self.busy = False
        root.title('SSL Domain Checker | IT-Janz')
        root.geometry('1150x640')
        root.minsize(850, 480)
        frame = ttk.Frame(root, padding=18)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text='SSL Domain Checker', font=('', 22, 'bold')).pack(anchor='w')
        ttk.Label(frame, text='Zertifikate prüfen · Warnungen bei 7 und 3 Tagen · Abgelaufen ab 0').pack(anchor='w', pady=(3, 14))
        ttk.Label(frame, text='Domains oder HTTPS-Adressen (eine pro Zeile, optional mit Port):').pack(anchor='w')
        self.input = tk.Text(frame, height=3, wrap='word')
        self.input.pack(fill='x', pady=6)
        actions = ttk.Frame(frame)
        actions.pack(fill='x', pady=(0, 10))
        self.add = ttk.Button(actions, text='Hinzufügen', command=self.add_domains)
        self.add.pack(side='left')
        self.remove = ttk.Button(actions, text='Auswahl entfernen', command=self.remove_domains)
        self.remove.pack(side='left', padx=8)
        self.check = ttk.Button(actions, text='Alle prüfen', command=self.start)
        self.check.pack(side='right')
        box = ttk.Frame(frame)
        box.pack(fill='both', expand=True)
        columns = ('domain', 'status', 'remaining', 'expires', 'checked')
        self.table = ttk.Treeview(box, columns=columns, show='headings', selectmode='extended')
        for name, label, width in zip(columns, ('Domain', 'Status', 'Gültigkeitsdauer', 'Gültig bis (lokal)', 'Letzte Prüfung'), (210, 190, 250, 160, 160)):
            self.table.heading(name, text=label)
            self.table.column(name, width=width, minwidth=100)
        scroll = ttk.Scrollbar(box, orient='vertical', command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        self.table.pack(side='left', fill='both', expand=True)
        scroll.pack(side='right', fill='y')
        for tag, color in [('valid', '#dff1df'), ('warning', '#fff0bd'), ('critical', '#ffd6af'), ('invalid', '#ffd3d3'), ('error', '#e4e4e4')]:
            self.table.tag_configure(tag, background=color, foreground='#161616')
        self.table.bind('<<TreeviewSelect>>', self.show_details)
        self.detail = tk.StringVar(value='Wähle eine Domain für weitere Informationen.')
        ttk.Label(frame, textvariable=self.detail, wraplength=1050).pack(anchor='w', pady=10)
        self.progress = ttk.Progressbar(frame, mode='determinate')
        self.progress.pack(fill='x')
        self.status = tk.StringVar(value='Bereit. Die Domainliste wird automatisch gespeichert.')
        ttk.Label(frame, textvariable=self.status).pack(anchor='w', pady=6)
        footer = ttk.Frame(frame)
        footer.pack(fill='x')
        for label, command in [('IT-Janz', lambda: webbrowser.open(WEBSITE)), ('GitHub / Quellcode', lambda: webbrowser.open(GITHUB_URL)), ('Impressum', self.imprint)]:
            ttk.Button(footer, text=label, command=command).pack(side='left', padx=(0, 8))
        ttk.Label(footer, text='Michael Janz · MIT-Lizenz').pack(side='right')
        try:
            for domain in load_domains(self.path):
                self.table.insert('', 'end', iid=domain, values=(domain, 'Noch nicht geprüft', '—', '—', '—'))
        except (OSError, ValueError) as error:
            messagebox.showerror('Domainliste nicht geladen', f'{error}\nDie bestehende Datei wird nicht automatisch überschrieben.')
        root.protocol('WM_DELETE_WINDOW', self.close)
        root.after(100, self.poll)

    def persist(self):
        try:
            save_domains(self.path, list(self.table.get_children()))
            return True
        except OSError as error:
            self.messagebox.showerror('Speichern fehlgeschlagen', str(error))
            return False

    def add_domains(self):
        values = self.input.get('1.0', 'end').replace(',', '\n').replace(';', '\n').split()
        try:
            domains = [normalize_domain(value) for value in values]
        except ValueError as error:
            self.messagebox.showerror('Eingabe prüfen', str(error))
            return
        added = []
        for domain in domains:
            if not self.table.exists(domain):
                self.table.insert('', 'end', iid=domain, values=(domain, 'Noch nicht geprüft', '—', '—', '—'))
                added.append(domain)
        if self.persist():
            self.input.delete('1.0', 'end')
        else:
            for domain in added:
                self.table.delete(domain)

    def remove_domains(self):
        selected = self.table.selection()
        if selected and self.messagebox.askyesno('Domains entfernen', f'{len(selected)} ausgewählte Domain(s) entfernen?'):
            # Zuerst speichern, damit bei Fehlern keine Domains aus der Ansicht verschwinden.
            remaining = [domain for domain in self.table.get_children() if domain not in selected]
            try:
                save_domains(self.path, remaining)
            except OSError as error:
                self.messagebox.showerror('Speichern fehlgeschlagen', str(error))
                return
            for domain in selected:
                self.table.delete(domain)
                self.results.pop(domain, None)

    def start(self):
        domains = self.table.get_children()
        if self.busy or not domains:
            return
        self.busy = True
        for button in (self.add, self.remove, self.check):
            button.configure(state='disabled')
        self.progress.configure(maximum=len(domains), value=0)
        self.status.set(f'Prüfung läuft: 0 / {len(domains)}')
        def worker():
            with ThreadPoolExecutor(max_workers=8) as pool:
                futures = {pool.submit(check_domain, domain): domain for domain in domains}
                for future in as_completed(futures):
                    try:
                        self.events.put(('result', future.result()))
                    except Exception as error:
                        self.events.put(('result', dict(domain=futures[future], status='Nicht prüfbar', remaining='—', expires='—', checked='—', details=str(error))))
            self.events.put(('done', None))
        threading.Thread(target=worker, daemon=True).start()

    def poll(self):
        try:
            while True:
                kind, result = self.events.get_nowait()
                if kind == 'done':
                    self.busy = False
                    for button in (self.add, self.remove, self.check):
                        button.configure(state='normal')
                    self.status.set('Prüfung abgeschlossen. Ergebnisse gelten für den angegebenen Prüfzeitpunkt.')
                else:
                    domain, status = result['domain'], result['status']
                    self.results[domain] = result
                    tag = 'valid' if status == 'Gültig' else 'critical' if status.startswith('Kritisch') else 'warning' if status.startswith('Bald') else 'invalid' if status == 'Ungültig' else 'error'
                    self.table.item(domain, values=tuple(result[key] for key in ('domain', 'status', 'remaining', 'expires', 'checked')), tags=(tag,))
                    self.progress.configure(value=float(self.progress['value']) + 1)
                    self.status.set(f'Prüfung läuft: {int(self.progress["value"])} / {int(self.progress["maximum"])}')
                    self.show_details()
        except queue.Empty:
            pass
        self.root.after(100, self.poll)

    def show_details(self, event=None):
        selected = self.table.selection()
        result = self.results.get(selected[0]) if selected else None
        self.detail.set(result['details'] if result else 'Wähle eine geprüfte Domain für weitere Informationen.')

    def imprint(self):
        self.messagebox.showinfo('Impressum', 'SSL Domain Checker\nEntwicklung: IT-Janz\nMichael Janz\nKieler Str. 323\n24536 Neumünster\nDeutschland\n\nE-Mail: info@it-janz.de\nhttps://it-janz.de\n\nQuellcode: ' + GITHUB_URL + '\nLizenz: MIT\n\nDie Prüfung bewertet das aktuell ausgelieferte Zertifikat. Kein Nachweis einer vollständigen Sicherheitsprüfung; kein OCSP-/CRL-Widerrufscheck.')

    def close(self):
        if self.busy:
            self.messagebox.showinfo('Prüfung läuft', 'Bitte warte, bis die laufende Prüfung abgeschlossen ist.')
            return
        self.root.destroy()


def main():
    import tkinter as tk
    from tkinter import messagebox
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == '__main__':
    main()
