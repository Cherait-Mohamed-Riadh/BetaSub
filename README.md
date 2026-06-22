<div align="center">
  <h1>BetaSub v4.0 Enterprise Edition</h1>
  <p><b>Advanced Asynchronous Passive Subdomain Enumeration, Active Brute-Forcing & Comprehensive Attack Surface Management Framework</b></p>
  <p><i>Developed for Red Teams, Penetration Testers, and Enterprise Security Auditing</i></p>

  [![Python](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
  [![License](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
  [![Async](https://img.shields.io/badge/Engine-AsyncIO-lightgrey.svg)]()
</div>

---

**BetaSub** is a lightning-fast, highly resilient subdomain discovery tool designed to compete with the industry's top professional tools. It seamlessly aggregates hidden subdomains from premium OSINT sources, performs active dictionary brute-forcing, and rigorously validates them against DNS registries with advanced wildcard filtering to ensure you only spend time on active, exploitable targets.

**Author & Lead Developer:** **Cherait Mohamed Riadh**

---

## Key Features

- **Blazing Fast (Asynchronous Engine):** Powered by `asyncio` and `aiohttp`, BetaSub resolves and fetches data at unprecedented speeds, making over 500+ concurrent network requests without breaking a sweat.
- **Massive OSINT Intelligence:** Aggregates intelligence from 11+ Free and Premium APIs including `Shodan`, `VirusTotal`, `ProjectDiscovery Chaos`, `BufferOver`, `crt.sh`, `HackerTarget`, `AlienVault OTX`, `CertSpotter`, `URLScan`, `Anubis`, `SecurityTrails` and `WaybackMachine`.
- **Distributed Master/Worker Architecture:** Scale your scans infinitely by running a Master Node and multiple Worker Nodes across different environments.
- **Wayback URL Extraction & JS Secrets Scanning:** Automatically crawls the Wayback Machine for historic URLs and actively scans JavaScript files to uncover exposed API Keys and Secrets.
- **DNS Email Security Auditing:** Performs automated checks for DMARC and SPF misconfigurations to identify Domain Anti-Spoofing vulnerabilities.
- **Native Vulnerability Scanning Engine:** Executes targeted YAML-based template scans against active targets to identify zero-days, misconfigurations, and known CVEs.
- **Subdomain Takeover Detection:** Scans all discovered subdomains against a local database to detect highly critical **Subdomain Takeover vulnerabilities** (AWS S3, GitHub Pages, Heroku, etc.).
- **Interactive Enterprise HTML Reporting:** Generates premium, dark-mode, client-ready interactive HTML reports containing Chart.js graphs, advanced tables with filtering, and vulnerability summaries.
- **Continuous Monitoring & Webhooks (SIEM Ready):** Natively integrates with **Slack**, **Discord**, and enterprise **SIEMs** to send automated JSON notifications with full scan telemetry.
- **Live HTTP Probing & Missing Headers Check:** Built-in prober acts like `httpx` to actively connect to resolved subdomains, retrieving the **HTTP Status Code**, **Page Title**, and identifying **Missing Security Headers** (CSP, HSTS, X-Frame-Options).
- **Professional Enterprise UI:** Clean, emoji-free, dynamic terminal outputs powered by the `rich` library for an optimal professional experience.

---

## Architecture

```mermaid
graph TD
    CLI[betasub.cli] -->|Domain Input| Orchestrator[betasub.enumerator]
    Orchestrator -->|Async Queries| Sources[11+ OSINT APIs]
    CLI -->|Wordlist| BruteForce[betasub.bruteforce]
    Sources -->|Unique list| Aggregator[Aggregated Subdomains]
    BruteForce --> Aggregator
    Aggregator -->|Mutation Engine| Mutator[Permutation Generator]
    Mutator -->|Massive List| Resolver[betasub.resolver]
    Resolver -->|DNS Queries & Wildcard Filtering| DNS[DNS Servers]
    DNS -->|Validated IPs| Prober[betasub.prober]
    Prober -->|HTTP GET & Takeover Scan| WebServers[Target Web Servers]
    WebServers -->|Results| CLI
    CLI -->|Notifications| Webhooks[Slack / Discord]
    CLI -->|Saves / Displays| Output[Rich Table / JSON / CSV]
```

---

## Installation

**1. Clone the repository:**
Navigate to your preferred directory and clone the project.

**2. Install dependencies:**
BetaSub requires a few third-party libraries. Install them via `pip`:
```bash
pip install -r requirements.txt
```

**3. (Optional) Install BetaSub globally:**
For easier execution across your system, install it in editable mode:
```bash
pip install -e .
```

---

## Usage

BetaSub is designed to be intuitive. Simply provide a target domain and let the asynchronous engine do the heavy lifting.

```bash
python -m betasub.cli -d target.com --bruteforce --mutate --probe --notify
```

### Command-Line Arguments

| Flag | Long Argument | Description | Default |
| :--- | :--- | :--- | :--- |
| `-d` | `--domain` | Target base domain (e.g., `tesla.com`) | **Required** |
| `-t` | `--threads` | Number of concurrent async connections for DNS resolution | `500` |
| `-o` | `--output` | Output file path to save results (e.g., `results.json`) | `None` |
| `-f` | `--format` | Output display/save format (`table`, `json`, `csv`) | `table` |
| `-c` | `--config` | Path to YAML config file containing API keys | `config.yaml` |
| `-r` | `--resolvers` | Path to text file containing custom DNS resolvers | `resolvers.txt` |
| `-v` | `--verbose` | Enable detailed debug logging for troubleshooting | `False` |
| | `--no-resolve`| Skip the DNS validation phase and return all discovered subdomains | `False` |
| | `--bruteforce`| Enable Active Dictionary Brute Forcing | `False` |
| `-w` | `--wordlist` | Path to custom wordlist for brute forcing | `wordlists/subdomains.txt` |
| | `--mutate` | Enable Permutation Engine to discover hidden environments | `False` |
| | `--probe` | Enable active HTTP probing (Status Code & Title) | `False` |
| | `--takeover` | Enable Subdomain Takeover Vulnerability Engine | `False` |
| | `--notify` | Send completion notification via configured webhooks (Slack/Discord) | `False` |

### Example Commands

**Aggressive Enterprise Scan with Bruteforce, HTTP Probing & Full Extraction:**
```bash
python -m betasub.cli -d example.com --bruteforce --probe --extract --takeover --vuln --report-html report.html
```

**Distributed Scanning (Run a Master and submit from a Worker):**
```bash
# On Master Server (Runs Web GUI and Listens for Workers)
python -m betasub.cli --master --web-port 8000

# On Worker Node
python -m betasub.cli -d example.com --worker http://master_ip:8000
```

**Massive Scale Scan with 1000 concurrent threads, saved to JSON:**
```bash
python -m betasub.cli -d example.com -t 1000 -o results.json -f json
```

---

## Configuration & API Keys

To unlock the full potential of BetaSub, rename `config.yaml.example` to `config.yaml` and add your API keys. Missing API keys will gracefully skip the respective modules without crashing.

Supported premium sources and webhooks:
- **SecurityTrails**, **Shodan**, **VirusTotal**, **ProjectDiscovery Chaos**
- **Slack** & **Discord** Webhooks

---

<div align="center">
  <b>Developed by Cherait Mohamed Riadh</b> <br>
  <i>Empowering Security Professionals with Better Tools</i>
</div>
