import os
import subprocess
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import List, Optional, Dict, Tuple

import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
import networkx as nx
from netaddr import IPNetwork

st.set_page_config(page_title="Netviz", page_icon="🧭", layout="wide")
st.title("🧭 Netzwerk-Topologie-Visualizer (Light) – OUI & Nmap")

SAVE_DIR = "data"
os.makedirs(SAVE_DIR, exist_ok=True)
SAVE_JSON = os.path.join(SAVE_DIR, "last_scan.json")
SAVE_CSV  = os.path.join(SAVE_DIR, "last_scan.csv")
OUI_CSV   = os.path.join(SAVE_DIR, "oui_sample.csv")  # ersetzbar durch volle DB

@dataclass
class Host:
    ip: str
    mac: Optional[str]
    hostname: Optional[str]
    reachable: bool
    rtt_ms: Optional[float]
    vendor: Optional[str] = None
    open_ports: Optional[str] = None  # z. B. "22,80,443"

def run_cmd(cmd: List[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

def ping(ip: str, timeout_ms: int = 800) -> Tuple[bool, Optional[float]]:
    try:
        res = run_cmd(["/bin/sh", "-lc", f"ping -c 1 -W {int(timeout_ms/1000)} {ip}"])
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                if "time=" in line:
                    try:
                        part = line.split("time=")[1].split()[0].replace("ms","")
                        return True, float(part)
                    except Exception:
                        return True, None
            return True, None
        return False, None
    except Exception:
        return False, None

def get_gateway_ip() -> Optional[str]:
    try:
        res = run_cmd(["/bin/sh", "-lc", "ip route show default | awk '/default/ {print $3; exit}'"])
        gw = res.stdout.strip().splitlines()[0] if res.stdout.strip() else None
        return gw or None
    except Exception:
        return None

def load_arp_table() -> Dict[str, str]:
    mapping: Dict[str, str] = {}
    try:
        res = run_cmd(["/bin/sh","-lc","ip -j neigh"])
        if res.returncode == 0 and res.stdout.strip():
            import json as _json
            for entry in _json.loads(res.stdout):
                ip = entry.get("dst")
                mac = entry.get("lladdr")
                state = entry.get("state")
                if ip and mac and state in ("REACHABLE","STALE","DELAY","PROBE","PERMANENT"):
                    mapping[ip] = mac
            if mapping:
                return mapping
    except Exception:
        pass
    try:
        res = run_cmd(["/bin/sh","-lc","arp -an || true"])
        for line in res.stdout.splitlines():
            if " at " in line and "(" in line and ")" in line:
                try:
                    ip = line.split("(")[1].split(")")[0]
                    mac = line.split(" at ")[1].split()[0]
                    if mac != "<incomplete>":
                        mapping[ip] = mac
                except Exception:
                    pass
    except Exception:
        pass
    return mapping

def rdns(ip: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None

def scan_subnet(cidr: str, max_workers: int = 128) -> List[Host]:
    gw = get_gateway_ip()
    if gw:
        st.info(f"Gateway erkannt: {gw}")

    ips = [str(ip) for ip in IPNetwork(cidr) if (int(ip) & 0xFF) not in (0, 255)]
    results: List[Host] = []

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(ping, ip): ip for ip in ips}
        for f in as_completed(futures):
            ip = futures[f]
            ok, rtt = f.result()
            results.append(Host(ip=ip, mac=None, hostname=None, reachable=ok, rtt_ms=rtt))

    # enrich ARP
    arp = load_arp_table()
    for h in results:
        if h.ip in arp:
            h.mac = arp[h.ip]

    # reverse DNS
    for h in results:
        if h.reachable and not h.hostname:
            h.hostname = rdns(h.ip)

    results.sort(key=lambda x: (not x.reachable, x.ip))
    return results

def load_oui_map(path: str) -> Dict[str, str]:
    if not os.path.exists(path):
        return {}
    try:
        df = pd.read_csv(path)
        m = {}
        for _, row in df.iterrows():
            prefix = str(row["prefix"]).strip().upper().replace(":", "").replace("-", "")
            vendor = str(row["vendor"]).strip()
            if len(prefix) == 6 and vendor:
                m[prefix] = vendor
        return m
    except Exception:
        return {}

def mac_to_vendor(mac: Optional[str], oui_map: Dict[str,str]) -> Optional[str]:
    if not mac:
        return None
    clean = mac.upper().replace(":", "").replace("-", "")
    if len(clean) < 6:
        return None
    return oui_map.get(clean[:6])

def nmap_available() -> bool:
    try:
        res = run_cmd(["/bin/sh","-lc","command -v nmap >/dev/null 2>&1; echo $?"])
        return res.stdout.strip() == "0"
    except Exception:
        return False

def nmap_scan(ip: str, ports: str, extra: str = "-Pn -T4") -> List[int]:
    """Return list of open ports using nmap. Requires nmap installed."""
    try:
        cmd = f"nmap {extra} -p {ports} {ip} | awk '/open/ {print $1}' | sed 's#/tcp##'"
        res = run_cmd(["/bin/sh","-lc", cmd])
        open_list = []
        for line in res.stdout.splitlines():
            line = line.strip().strip('/')
            if line.endswith("/tcp"):
                line = line.replace("/tcp","")
            try:
                p = int(line)
                open_list.append(p)
            except Exception:
                pass
        return sorted(set(open_list))
    except Exception:
        return []

def save_results(hosts: List[Host]):
    rows = [asdict(h) for h in hosts]
    df = pd.DataFrame(rows)
    df.to_csv(SAVE_CSV, index=False)
    import json as _json
    with open(SAVE_JSON, "w") as f:
        _json.dump({"ts": datetime.utcnow().isoformat(), "hosts": rows}, f, indent=2)

def load_results() -> Optional[pd.DataFrame]:
    if os.path.exists(SAVE_CSV):
        return pd.read_csv(SAVE_CSV)
    return None

# Sidebar Controls
st.sidebar.header("Scan-Parameter")
default_cidr = ""
try:
    res = subprocess.run(["/bin/sh","-lc","ip -o addr show | awk '/inet /{print $4}'"], capture_output=True, text=True)
    lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
    pref = [l for l in lines if l.startswith("192.168.") and l.endswith("/24")]
    default_cidr = pref[0] if pref else (lines[0] if lines else "192.168.1.0/24")
except Exception:
    default_cidr = "192.168.1.0/24"

cidr = st.sidebar.text_input("CIDR (z. B. 192.168.1.0/24)", value=default_cidr)
workers = st.sidebar.slider("Parallel-Threads", 16, 256, 128, step=16)
opt_oui = st.sidebar.checkbox("Hersteller (OUI) ermitteln", value=True)
opt_nmap = st.sidebar.checkbox("Portscan (nmap) durchführen", value=False)
ports = st.sidebar.text_input("Ports (z. B. 22,80,443,8000-8100)", value="22,80,443")
btn = st.sidebar.button("Scan starten")

col1, col2 = st.columns([3,2])

if btn:
    with st.spinner("Scanne Netzwerk..."):
        hosts = scan_subnet(cidr, max_workers=workers)
        # OUI
        if opt_oui:
            oui_map = load_oui_map(OUI_CSV)
            for h in hosts:
                h.vendor = mac_to_vendor(h.mac, oui_map)
        # Nmap
        if opt_nmap and nmap_available():
            for h in hosts:
                if h.reachable:
                    open_list = nmap_scan(h.ip, ports=ports)
                    h.open_ports = ",".join(map(str, open_list)) if open_list else ""
        elif opt_nmap:
            st.warning("nmap ist nicht installiert oder nicht verfügbar.")
        save_results(hosts)
    st.success("Scan abgeschlossen.")

df = load_results()
if df is not None and not df.empty:
    with col1:
        st.subheader("Ergebnisse")
        f_reach = st.checkbox("Nur erreichbare Hosts", value=True)
        view = df[df["reachable"] == True] if f_reach else df
        st.dataframe(view, use_container_width=True)
        st.download_button("CSV herunterladen", data=view.to_csv(index=False).encode("utf-8"),
                           file_name="netviz_hosts.csv", mime="text/csv")

    with col2:
        st.subheader("Topologie")
        fig, ax = plt.subplots()
        G = nx.Graph()
        gw = get_gateway_ip()
        if gw:
            G.add_node(gw, label="Gateway", color="tab:red")
        for _, row in view.iterrows():
            node = row["ip"]
            label = row["hostname"] if isinstance(row.get("hostname"), str) and row["hostname"] else node
            if isinstance(row.get("vendor"), str) and row["vendor"]:
                label = f"{label}\n({row['vendor']})"
            G.add_node(node, label=label, color="tab:blue")
            if gw and node != gw:
                G.add_edge(gw, node)
        pos = nx.spring_layout(G, seed=42)
        colors = [G.nodes[n].get("color", "tab:blue") for n in G.nodes]
        nx.draw(G, pos, with_labels=True, labels={n: G.nodes[n].get("label", n)}, node_color=colors, ax=ax)
        ax.set_title("Gateway-Topologie (mit optionalem Vendor-Label)")
        st.pyplot(fig)
else:
    st.info("Noch keine Scan-Ergebnisse. Starte links einen Scan.")
