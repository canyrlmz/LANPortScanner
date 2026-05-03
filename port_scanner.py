#!/usr/bin/env python3
# =============================================================================
#  LAN Port Scanner — Optimize Edilmiş UI ve Max Thread Mimarisi
#  Bağımlılık: Yalnızca Python standart kütüphanesi
# =============================================================================

import socket
import json
import ipaddress
import argparse
import sys
import os
import time
import threading
import select
from concurrent.futures import ThreadPoolExecutor, as_completed

# Windows terminallerinde ANSI renk ve kaçış dizilerini zorla aktifleştir
if os.name == 'nt':
    os.system('')

# ──────────────────────────────────────────────────────────────────────────────
# ANSI Renk Kodları
# ──────────────────────────────────────────────────────────────────────────────
class Color:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"

    @staticmethod
    def disable():
        for attr in [a for a in dir(Color) if not a.startswith('__') and a != 'disable']:
            setattr(Color, attr, "")

# ──────────────────────────────────────────────────────────────────────────────
# Dahili Zafiyet Veritabanı (Fallback)
# ──────────────────────────────────────────────────────────────────────────────
DEFAULT_VULN_DB = {
  "21": {"service": "FTP", "risk": "YÜKSEK", "vulnerabilities": ["Kimlik bilgileri açık metin iletilir.", "Anonim erişim olabilir."], "recommendation": "SFTP/FTPS kullanın."},
  "22": {"service": "SSH", "risk": "ORTA", "vulnerabilities": ["Zayıf şifre politikası brute-force'a açıktır.", "Eski protokoller açık içerebilir."], "recommendation": "Anahtar tabanlı kimlik doğrulama zorunlu kılın."},
  "23": {"service": "Telnet", "risk": "KRİTİK", "vulnerabilities": ["Trafik şifrelenmez.", "MITM saldırılarına açıktır."], "recommendation": "Derhal kapatın, SSH kullanın."},
  "80": {"service": "HTTP", "risk": "ORTA", "vulnerabilities": ["Trafik şifrelenmez.", "XSS/SQLi barındırabilir."], "recommendation": "HTTPS'e yönlendirin."},
  "139": {"service": "SMB", "risk": "KRİTİK", "vulnerabilities": ["EternalBlue açığı barındırabilir.", "Pass-the-Hash'e zemin hazırlar."], "recommendation": "İnternete kapatın, SMBv1'i devre dışı bırakın."},
  "445": {"service": "SMB Direct", "risk": "KRİTİK", "vulnerabilities": ["Ransomware için birincil hedeftir."], "recommendation": "İnternete KESİNLİKLE kapatın."},
  "631": {"service": "IPP", "risk": "ORTA", "vulnerabilities": ["CVE-2024-47176 RCE açığı."], "recommendation": "Erişimi sınırlandırın, güncelleyin."}
}

WELL_KNOWN_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    443: "https", 445: "smb", 3306: "mysql", 3389: "rdp", 8080: "http-proxy"
}

RISK_COLOR = {"KRİTİK": Color.RED, "YÜKSEK": Color.MAGENTA, "ORTA": Color.YELLOW, "DÜŞÜK": Color.GREEN}

# ──────────────────────────────────────────────────────────────────────────────
# Çekirdek Fonksiyonlar
# ──────────────────────────────────────────────────────────────────────────────
def load_vulnerability_db(json_path: str) -> dict:
    if not os.path.isfile(json_path):
        return DEFAULT_VULN_DB
    try:
        with open(json_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError:
        return DEFAULT_VULN_DB

def get_service_name(port: int, vuln_db: dict) -> str:
    # Zafiyet veritabanındaki uzun isimleri parçala (örn: "HTTP (HyperText...)" -> "http")
    vuln_info = vuln_db.get(str(port))
    if vuln_info and vuln_info.get("service"):
        raw_service = vuln_info["service"]
        return raw_service.split('(')[0].strip().lower()
    
    try:
        return socket.getservbyport(port)
    except OSError:
        pass
    
    return WELL_KNOWN_SERVICES.get(port, "unknown")

def grab_banner(sock: socket.socket, port: int) -> str:
    sock.settimeout(0.5)
    if port in [80, 443, 8080, 8443]:
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        except:
            pass
    try:
        data = sock.recv(1024)
        return data.decode("utf-8", errors="ignore").splitlines()[0].strip()[:80] if data else None
    except:
        return None

def scan_port(host: str, port: int, timeout: float, vuln_db: dict) -> dict:
    service_name = get_service_name(port, vuln_db)
    result = {"host": host, "port": port, "state": "closed", "service": service_name, "banner": None}
    
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setblocking(False)
            err = sock.connect_ex((host, port))
            
            if err == 0:
                result["state"] = "open"
                sock.setblocking(True)
                result["banner"] = grab_banner(sock, port)
                
            elif err in (10035, 115):  # WSAEWOULDBLOCK, EINPROGRESS
                _, writable, _ = select.select([], [sock], [], timeout)
                if writable:
                    err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if err == 0:
                        result["state"] = "open"
                        sock.setblocking(True)
                        result["banner"] = grab_banner(sock, port)
    except OSError:
        pass 
    return result

def expand_targets(target: str) -> list:
    try:
        network = ipaddress.ip_network(target, strict=False)
        return [str(h) for h in network.hosts()] or [str(network.network_address)]
    except ValueError:
        try:
            addr_info = socket.getaddrinfo(target, None, socket.AF_INET)
            return list(set(item[4][0] for item in addr_info))
        except socket.gaierror:
            sys.exit(1)

def parse_ports(port_str: str) -> list:
    ports = set()
    for part in port_str.split(","):
        if "-" in part:
            lo, hi = map(int, part.split("-", 1))
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    return sorted(ports)

# ──────────────────────────────────────────────────────────────────────────────
# Raporlama & UI Fonksiyonları
# ──────────────────────────────────────────────────────────────────────────────
def print_open_port(result: dict, vuln_db: dict):
    port, service, banner = result["port"], result["service"], result["banner"]
    print(f"\r\033[K{Color.GREEN}{Color.BOLD}[AÇIK]{Color.RESET} {result['host']}:{Color.CYAN}{port:<5}{Color.RESET} ({service})")
    if banner:
        print(f"       ↳ Banner : {Color.GRAY}{banner}{Color.RESET}")
    
    vuln_info = vuln_db.get(str(port))
    if vuln_info:
        risk = vuln_info.get("risk", "BİLİNMİYOR")
        r_color = RISK_COLOR.get(risk, Color.WHITE)
        print(f"       {r_color}⚠ Risk: {risk}{Color.RESET}")
        for v in vuln_info.get("vulnerabilities", []):
            print(f"         {Color.GRAY}-{Color.RESET} {v}")
        if rec := vuln_info.get("recommendation"):
            print(f"         {Color.GREEN}✔ Öneri: {rec}{Color.RESET}")
    print()

def scan_host(host: str, ports: list, timeout: float, workers: int, vuln_db: dict) -> list:
    open_ports = []
    total = len(ports)
    scanned = 0
    lock = threading.Lock()

    # İşletim sistemi file descriptor limitine (ulimit) dayanacak kadar agresifleş (Max 1000)
    # Bu, I/O beklemelerinin paralelleşmesini maksimize edip toplam süreyi düşürür
    safe_workers = min(workers, total, 1000)

    with ThreadPoolExecutor(max_workers=safe_workers) as executor:
        futures = {executor.submit(scan_port, host, p, timeout, vuln_db): p for p in ports}
        for future in as_completed(futures):
            result = future.result()
            with lock:
                scanned += 1
                pct = int(scanned / total * 40)
                sys.stdout.write(f"\r\033[K  {Color.CYAN}[{'█'*pct}{'░'*(40-pct)}]{Color.RESET} {scanned}/{total} Port: {futures[future]}")
                sys.stdout.flush()

                if result["state"] == "open":
                    open_ports.append(result)
                    print_open_port(result, vuln_db)
    
    sys.stdout.write("\r\033[K")
    sys.stdout.flush()
    return open_ports

# ──────────────────────────────────────────────────────────────────────────────
# Ana Yürütme Blogu
# ──────────────────────────────────────────────────────────────────────────────
def main():
    p = argparse.ArgumentParser()
    p.add_argument("target")
    p.add_argument("-p", "--ports", default="1-1024")
    # Worker limitini batch gecikmelerini önlemek için varsayılan olarak 1000'e çektik.
    p.add_argument("-w", "--workers", type=int, default=1000)
    p.add_argument("-t", "--timeout", type=float, default=0.5)
    p.add_argument("-V", "--vuln-db", default="vulnerabilities.json")
    args = p.parse_args()

    targets = expand_targets(args.target)
    ports = parse_ports(args.ports)
    vuln_db = load_vulnerability_db(args.vuln_db)

    print(f"\n{Color.BOLD}Hedef: {args.target} ({len(targets)} host) | Portlar: {len(ports)} | Timeout: {args.timeout}s{Color.RESET}\n")

    t_start = time.perf_counter()
    all_open = []

    for host in targets:
        all_open.extend(scan_host(host, ports, args.timeout, args.workers, vuln_db))

    print(f"{Color.BOLD}TARAMA ÖZETİ{Color.RESET}")
    print(f"{Color.CYAN}────────────────────────────────────────────────{Color.RESET}")
    for r in sorted(all_open, key=lambda x: (x["host"], x["port"])):
        print(f" {r['host']} - {r['port']:<5}/tcp  {r['service']:<15} {RISK_COLOR.get(vuln_db.get(str(r['port']), {}).get('risk', ''), '')}[{vuln_db.get(str(r['port']), {}).get('risk', 'BİLİNMİYOR')}]{Color.RESET}")
    
    print(f"\nToplam Bulunan: {len(all_open)} | Süre: {time.perf_counter() - t_start:.2f}s")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)