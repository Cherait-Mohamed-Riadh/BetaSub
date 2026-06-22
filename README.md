<div align="center">
  <h1>BetaSub v2.0</h1>
  <p><b>Advanced Asynchronous Passive Subdomain Enumeration & DNS Validation Framework</b></p>
  <p><i>Developed with for Red Teams and Bug Bounty Hunters</i></p>

  [![Python](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
  [![License](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
  [![Async](https://img.shields.io/badge/Engine-AsyncIO-lightgrey.svg)]()
</div>

---

**BetaSub** is a lightning-fast, highly resilient passive subdomain discovery tool designed for professional penetration testers. It aggregates hidden subdomains from premium OSINT sources and rigorously validates them against DNS registries to ensure you only spend time on active, exploitable targets.

**Author & Lead Developer:** **Cherait Mohamed Riadh**

---

## Key Features

- **Blazing Fast (Asynchronous Engine):** Powered by `asyncio` and `aiohttp`, BetaSub resolves and fetches data at unprecedented speeds, making over 500+ concurrent network requests without breaking a sweat.
- **Resilient to Failure:** Built-in intelligent retry mechanisms (using `tenacity`) ensure that temporary network drops or API rate-limits (like `crt.sh` 502 errors) are handled gracefully without losing data.
- **Premium OSINT Sources:** Aggregates intelligence from `crt.sh`, `HackerTarget`, `AlienVault OTX`, `CertSpotter`, `URLScan`, `Anubis`, and `WaybackMachine`.
- **Active Discovery (Permutation Engine):** Includes an active mutation engine that generates unindexed candidate subdomains (e.g., `dev-`, `api-`) based on passively discovered results, drastically multiplying the discovery yield.
- **Vulnerability Scanner (Subdomain Takeover):** Scans all discovered subdomains against a local database (`signatures.json`) to detect highly critical **Subdomain Takeover vulnerabilities** (AWS S3, GitHub Pages, Heroku, etc.).
- **HTTP Probing (Live Web Detection):** Built-in HTTP prober acts like `httpx` to actively connect to resolved subdomains on port 80/443, retrieving the **HTTP Status Code** and **Page Title**.
- **False-Positive Reduction:** Implements active DNS `A` record resolution with Wildcard DNS detection to filter out dead or fake subdomains.
- **Beautiful & Clean UI:** Say goodbye to messy terminal outputs. BetaSub uses the `rich` library to provide live, dynamic progress bars and beautifully colored result tables.
- **Versatile Exports:** Easily pipe or save your results into raw `JSON` or structured `CSV` files for integration into broader automated pipelines.

---

## Architecture

```mermaid
graph TD
    CLI[betasub.cli] -->|Domain Input| Orchestrator[betasub.enumerator]
    Orchestrator -->|Async Queries| Sources[7+ OSINT Sources]
    Sources -->|Unique list| Aggregator[Aggregated Subdomains]
    Aggregator -->|Mutation Engine| Mutator[Permutation Generator]
    Mutator -->|Massive List| Resolver[betasub.resolver]
    Resolver -->|DNS Queries| DNS[DNS Servers]
    DNS -->|IP Responses| Prober[betasub.prober]
    Prober -->|HTTP GET| WebServers[Target Web Servers]
    WebServers -->|Status & Title| CLI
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
python -m betasub.cli -d target.com --mutate --probe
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
| | `--mutate` | Enable Permutation Engine to discover hidden environments | `False` |
| | `--probe` | Enable active HTTP probing (Status Code & Title) | `False` |
| | `--takeover` | Enable Subdomain Takeover Vulnerability Engine | `False` |

### Example Commands

**Standard Scan with beautiful table output:**
```bash
python -m betasub.cli -d example.com
```

**Aggressive Scan with 1000 concurrent threads, saved to JSON:**
```bash
python -m betasub.cli -d example.com -t 1000 -o results.json -f json
```

---

## Extension Guide (For Developers)

BetaSub's object-oriented architecture allows security researchers to add custom APIs in minutes.

To add a new passive OSINT source:
1. Create a new python file in `betasub/sources/`.
2. Inherit from the `BaseSource` class.
3. Implement the `async def fetch(self, session, domain: str) -> Set[str]` method.
4. Import and append your new class to the `self.sources` list inside `betasub/enumerator.py`.

---

<div align="center">
  <b>Developed by Cherait Mohamed Riadh</b> <br>
  <i>Empowering Security Professionals with Better Tools</i>
</div>
