# 🔍 Network Port Scanner with GUI

A Python-based cybersecurity tool that scans TCP and UDP ports on any target IP, hostname, or CIDR range — featuring a dark terminal-themed Graphical User Interface built with Tkinter.

---

## ✨ Features

- **TCP & UDP Scanning** — Scan both protocols individually or simultaneously
- **Multi-threaded** — Concurrent scanning using `ThreadPoolExecutor` (up to 100+ threads)
- **Banner Grabbing** — Identifies service banners on open TCP ports
- **CIDR Range Support** — Scan entire subnets (e.g. `192.168.1.0/24`)
- **Common Services Detection** — Recognizes 60+ well-known services (SSH, HTTP, MySQL, Redis, etc.)
- **Real-time Progress** — Live progress bar and console output while scanning
- **Color-coded Results** — Open (green), Filtered (yellow), Closed (dim) port states
- **Export** — Save results to JSON or CSV for reporting
- **Dark GUI** — Professional terminal-themed Tkinter interface

---

## ⚙️ Requirements

- Python 3.10 or higher
- No external packages required — uses only Python standard library:
  - `socket`, `threading`, `concurrent.futures`
  - `tkinter`, `json`, `csv`, `ipaddress`

---

## 🖥️ Usage

### Running the GUI

```bash
python Scanner_GUI.py
```

> Make sure `Scanner.py` is in the same directory.

### Running via CLI

```bash
python Scanner.py <target> [options]
```

---

## 🖱️ GUI Overview

| Section        | Description                                              |
|----------------|----------------------------------------------------------|
| **Target**     | Enter IP address, hostname, or CIDR range                |
| **Ports**      | `common` for well-known ports, or custom like `1-1024`  |
| **Protocol**   | Select TCP, UDP, or both                                 |
| **Options**    | Toggle banner grabbing, show closed ports, set timeout   |
| **Export**     | Choose output paths for JSON and CSV files               |
| **Console**    | Live streaming output with color-coded states            |
| **Results**    | Table with Port, Protocol, State, Service, Latency, Banner |

---

## 🔧 CLI Options

| Flag               | Description                                        | Default   |
|--------------------|----------------------------------------------------|-----------|
| `target`           | Target IP, hostname, or CIDR range                 | required  |
| `-p, --ports`      | Port spec: `common`, `1-1024`, `22,80,443`         | `common`  |
| `--tcp`            | Enable TCP scanning                                | enabled   |
| `--udp`            | Enable UDP scanning                                | disabled  |
| `--banners`        | Attempt banner grabbing (TCP only)                 | off       |
| `--closed`         | Show closed ports in output                        | off       |
| `--timeout`        | Socket timeout in seconds                          | `1.0`     |
| `--threads`        | Thread pool size                                   | `100`     |
| `--export-json`    | Export results to a JSON file                      | —         |
| `--export-csv`     | Export results to a CSV file                       | —         |
| `-v, --verbose`    | Verbose output                                     | off       |

---

## 📤 Export Formats

### JSON
```json
{
  "target": "45.33.32.156",
  "hostname": "scanme.nmap.org",
  "scan_start": "2026-04-02T10:00:00",
  "scan_end": "2026-04-02T10:00:01",
  "duration_sec": 1.02,
  "total_ports_scanned": 3,
  "open_ports": [22, 80],
  "results": [
    { "port": 22, "protocol": "TCP", "state": "open", "service": "SSH", "banner": "", "latency_ms": 424.6 }
  ]
}
```

### CSV
```
target,hostname,port,protocol,state,service,banner,latency_ms
45.33.32.156,scanme.nmap.org,22,TCP,open,SSH,,424.6
45.33.32.156,scanme.nmap.org,80,TCP,open,HTTP,,410.4
```

---

## 🧰 Technologies Used

| Technology           | Purpose                                          |
|----------------------|--------------------------------------------------|
| Python 3             | Core language                                    |
| Tkinter              | GUI framework (built-in)                         |
| socket               | TCP/UDP port probing and banner grabbing         |
| ThreadPoolExecutor   | Multi-threaded concurrent scanning               |
| ipaddress            | CIDR range parsing and host enumeration          |
| json / csv           | Result export                                    |

---

## 💡 Examples

**Scan common ports on a public host:**
```bash
python Scanner.py scanme.nmap.org
```

**Scan specific ports:**
```bash
python Scanner.py 192.168.1.1 -p 22,80,443,8080
```

**Full scan with UDP and banner grabbing:**
```bash
python Scanner.py 10.0.0.1 -p 1-1024 --tcp --udp --banners
```

**Export results:**
```bash
python Scanner.py example.com --export-json results.json --export-csv results.csv
```

**Scan a subnet:**
```bash
python Scanner.py 192.168.1.0/24
```

---

## 📄 License

This project was developed as part of the AICTE Internship Program (March 2026).  
For educational use only. Do not scan networks you do not own or have permission to test.

---

