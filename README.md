# LAN Port Scanner — Zafiyet Eşleştirmeli Ağ Tarayıcı

Python standart kütüphanesiyle yazılmış, çok iş parçacıklı ve bloklamasız (non-blocking) bir TCP port tarayıcısı. Açık portları bulur, servis banner'larını yakalar ve yerel bir JSON veritabanı üzerinden bilinen zafiyetlerle eşleştirip risk raporu çıkarır.

## Teknik mimari

- **Bloklamasız soketler:** `select` ile soket yönetimi yapılır; zaman aşımına uğrayan bir bağlantı diğer iş parçacıklarını bekletmez.
- **Thread pool:** `concurrent.futures.ThreadPoolExecutor` ile 1000 iş parçacığına kadar paralel tarama. Yerel ağda 1024 portluk tarama ~1 saniye sürer.

## Özellikler

- **Zafiyet analizi:** `vulnerabilities.json` üzerinden port bazında kritiklik seviyesi, açıklama ve öneri.
- **Banner grabbing:** Açık portlardaki servislerden sürüm ve protokol bilgisi.
- **Esnek hedefleme:** Tekil IP, hostname veya CIDR bloğu (ör. `192.168.1.0/24`).
- **Terminal desteği:** Windows ve Linux'ta ANSI renkleri ve ilerleme çubuğu.

## Kurulum ve kullanım

Dış bağımlılık yok (nmap, scapy vb. gerekmez); yalnızca Python 3 yeterli.

```bash
git clone https://github.com/canyrlmz/LANPortScanner.git
cd LANPortScanner
python port_scanner.py <HEDEF> [SEÇENEKLER]
```

| Parametre | Açıklama | Varsayılan |
|---|---|---|
| `target` | IP adresi, CIDR bloğu veya hostname | — |
| `-p`, `--ports` | Port aralığı | `1-1024` |
| `-w`, `--workers` | İş parçacığı sayısı | `1000` |
| `-t`, `--timeout` | Soket zaman aşımı (sn) | `0.5` |
| `-V`, `--vuln-db` | Zafiyet veritabanı yolu | `vulnerabilities.json` |

Örnek:

```bash
python port_scanner.py 192.168.1.1 -p 1-1024 -w 1000 -t 0.5
```

## Örnek çıktı

- **Port 23 (Telnet):** KRİTİK — şifrelenmemiş trafik.
- **Port 22 (SSH):** ORTA — brute-force ve sürüm bilgisi sızıntısı.
- **Port 631 (IPP):** ORTA — CVE-2024-47176 (RCE).

## Sorumluluk reddi

Bu araç eğitim ve yetkili güvenlik testleri için geliştirilmiştir. Yalnızca sahibi olduğunuz veya test izniniz bulunan ağları tarayın; yetkisiz tarama yasa dışıdır.
