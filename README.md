# 🧭 Netzwerk-Topologie-Visualizer (Light)

Kleines, ausbildungsrelevantes Projekt für **Fachinformatiker: Systemintegration**.

**Features (MVP)**
- Subnetz scannen (Ping-Sweep)
- ARP-Tabelle einbinden (MAC-Adressen)
- Reverse-DNS (Hostname, wenn verfügbar)
- Tabelle + einfacher Topologie-Graph (Gateway ↔ Hosts)
- Export: CSV / JSON (letztes Ergebnis in `data/`)

## Schnellstart (Docker, empfohlen)
```bash
docker compose up -d
# UI: http://localhost:8601
```

> Hinweis: `network_mode: host` ist gesetzt, damit lokale Scans funktionieren.

## Lokal (ohne Docker)
```bash
cd app
pip install -r requirements.txt
streamlit run app.py --server.port=8601 --server.address=0.0.0.0
```

## Ordnerstruktur
```
netviz/
├─ app/
│  ├─ app.py
│  └─ requirements.txt
├─ data/              # Scan-Ergebnisse (CSV/JSON)
├─ docker-compose.yml
├─ .gitignore
└─ README.md
```

## Roadmap (optional)
- Hersteller-Erkennung (OUI)
- Nmap-Portscan (falls `nmap` vorhanden)
- Service-Checks (HTTP/SSH)
- Persistent History (SQLite)


---

## Feature-Pack: OUI + nmap

# Feature: OUI-Hersteller + Nmap-Portscan

Dieser Feature-Pack erweitert dein Netviz um:
- **OUI-Erkennung** (Hersteller anhand MAC, z. B. TP-Link, Apple)
- **Optionalen Nmap-Portscan** der gefundenen Hosts

## Nutzung
1. Pack entpacken und Dateien ins Repo kopieren (Branch `feature/oui-nmap`).
2. In der UI Häkchen setzen bei:
   - „Hersteller (OUI) ermitteln“
   - „Portscan (nmap) durchführen“ (benötigt `nmap` im System)

## OUI-Datenbank
- Beiliegend `data/oui_sample.csv` (Beispiel, Ausschnitt).
- Für bessere Erkennung: Lade dir eine aktuelle OUI-Liste (CSV) und ersetze die Datei:
  - Format: `prefix,vendor` (prefix = 6 Hex-Zeichen ohne Doppelpunkte, z. B. `A4C3F0,Apple, Inc.`)
  - Quellen: IEEE OUI, öffentliche Mirrors (manuell konvertieren).

## Sicherheit/Performance
- Portscan erfordert Zeit und Rechte. Scanne nur dein eigenes Netz.
- Du kannst Portliste und Timeout in der UI steuern.
