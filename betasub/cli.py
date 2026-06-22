import argparse
import asyncio
import csv
import datetime
import json
import logging
import os
import re
import sys
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.logging import RichHandler

from betasub.enumerator import SubdomainEnumerator
from betasub.resolver import SubdomainResolver
from betasub.mutator import PermutationEngine
from betasub.bruteforce import BruteForceEngine
from betasub.prober import HttpProber
from betasub.takeover import TakeoverEngine
from betasub.webhooks import Notifier
from betasub.db import Database
from betasub.utils.resolvers import ResolversUpdater
from betasub.utils.asn import ASNLookup
from betasub.utils.bounty import BountyScopeFetcher
from betasub.extractor import UrlExtractor
from betasub.vuln_engine import VulnEngine
import aiohttp

console = Console()
silent_console = Console(stderr=True)

def setup_logging(verbose: bool, silent: bool):
    level = logging.DEBUG if verbose else logging.WARNING
    if silent:
        logging.basicConfig(level=logging.CRITICAL, stream=sys.stderr)
    else:
        logging.basicConfig(
            level=level,
            format="%(message)s",
            datefmt="[%X]",
            handlers=[RichHandler(console=console, rich_tracebacks=True, show_path=verbose)]
        )
    logging.getLogger("asyncio").setLevel(logging.CRITICAL)

def validate_domain(domain: str) -> bool:
    pattern = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}$"
    return bool(re.match(pattern, domain))

class UniqueQueue:
    def __init__(self, q: asyncio.Queue):
        self.q = q
        self.seen = set()

    async def put(self, item):
        if item not in self.seen:
            self.seen.add(item)
            await self.q.put(item)

async def run_pipeline_for_domain(target_domain: str, args, enumerator: SubdomainEnumerator, db: Database, notifier: Notifier):
    if not args.silent:
        console.print(f"\n[bold cyan][*] ========================================[/bold cyan]")
        console.print(f"[bold cyan][*] Scanning Target: {target_domain}[/bold cyan]")
        console.print(f"[bold cyan][*] ========================================[/bold cyan]\n")

    previous_subs = db.get_previous_subdomains(target_domain) if args.diff else set()
    
    subdomain_queue = asyncio.Queue()
    unique_sub_queue = UniqueQueue(subdomain_queue)
    resolved_queue = asyncio.Queue()
    
    resolved_data = {}
    
    resolver = None
    if not args.no_resolve:
        resolver = SubdomainResolver(threads=args.threads, resolvers_file=args.resolvers)

    async def output_worker():
        while True:
            item = await resolved_queue.get()
            if item is None:
                break
            
            sub = item["subdomain"]
            
            if args.diff and sub in previous_subs:
                resolved_queue.task_done()
                continue
                
            resolved_data[sub] = {"ips": item["ips"], "cnames": item["cnames"]}
            
            if args.silent:
                if args.format == "jsonl":
                    sys.stdout.write(json.dumps(item) + "\n")
                else:
                    sys.stdout.write(f"{sub}\n")
                sys.stdout.flush()
                
            resolved_queue.task_done()

    out_task = asyncio.create_task(output_worker())

    resolver_workers = []
    if resolver:
        for _ in range(args.threads):
            worker = asyncio.create_task(resolver.resolve_worker(subdomain_queue, resolved_queue, target_domain))
            resolver_workers.append(worker)

    enum_progress_cb = None
    if not args.silent:
        progress = Progress(
            SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
            BarColumn(), TaskProgressColumn(), console=console, transient=True
        )
        progress.start()
        enum_task_progress = progress.add_task("[yellow]Passive Enumeration...", total=len(enumerator.sources))
        def enum_progress_cb(source_name):
            progress.advance(enum_task_progress)

    discovered_passive = await enumerator.enumerate(target_domain, progress_callback=enum_progress_cb, out_queue=unique_sub_queue)
    
    if not args.silent:
        progress.stop()
        console.print(f"[bold green][+] Passive Enumeration complete. Found {len(discovered_passive)} subdomains.[/bold green]")

    discovered_all = set(discovered_passive)
    
    if args.mutate and discovered_passive:
        if not args.silent:
            console.print("[bold cyan][*] Running Permutation Engine...[/bold cyan]")
        engine = PermutationEngine(alterations_file=args.alterations)
        mutated = engine.mutate(discovered_passive, target_domain)
        for m in mutated:
            await unique_sub_queue.put(m)
        discovered_all.update(mutated)

    if args.bruteforce:
        if not args.silent:
            console.print("[bold cyan][*] Running Active Dictionary Brute Forcing...[/bold cyan]")
        bf_engine = BruteForceEngine(wordlist_path=args.wordlist)
        bf_engine.load_words()
        bf_candidates = bf_engine.generate(target_domain)
        for b in bf_candidates:
            await unique_sub_queue.put(b)
        discovered_all.update(bf_candidates)

    if not args.no_resolve:
        for _ in range(args.threads):
            await subdomain_queue.put(None)
        await asyncio.gather(*resolver_workers)
    else:
        for sub in discovered_all:
            if args.diff and sub in previous_subs:
                continue
            if args.silent:
                sys.stdout.write(f"{sub}\n")
                sys.stdout.flush()
            resolved_data[sub] = {"ips": [], "cnames": []}
            
    await resolved_queue.put(None)
    await out_task
    
    if args.recursive and not args.silent:
        console.print(f"[bold cyan][*] Starting Recursive Enumeration on active subdomains...[/bold cyan]")
        for sub in list(resolved_data.keys()):
            if sub != target_domain:
                recursive_subs = await enumerator.enumerate(sub, progress_callback=None)
                for r_sub in recursive_subs:
                    if args.diff and r_sub in previous_subs:
                        continue
                    if r_sub not in resolved_data:
                        resolved_data[r_sub] = {"ips": [], "cnames": []}

    db.save_subdomains(target_domain, set(resolved_data.keys()).union(previous_subs))

    probe_data = {}
    takeover_data = {}
    if (args.probe or args.takeover) and resolved_data:
        # Parse ports
        ports = [int(p.strip()) for p in args.ports.split(',')] if args.ports else [80, 443]
        prober = HttpProber(threads=args.threads, ports=ports)
        takeover_engine = TakeoverEngine() if args.takeover else None
        
        active_subs = list(resolved_data.keys())
        if not args.silent:
            console.print(f"[bold cyan][*] Running Port/HTTP Probing on {len(ports)} ports across {len(active_subs)} targets...[/bold cyan]")
            
        probe_data = await prober.probe_all(active_subs)
            
        if args.takeover:
            for sub, data in probe_data.items():
                cnames = resolved_data.get(sub, {}).get("cnames", [])
                vuln_service = takeover_engine.check_takeover(cnames, data.get("body", ""))
                if vuln_service:
                    takeover_data[sub] = vuln_service
        
        if not args.silent:
            console.print(f"[bold green][+] HTTP Probing & Analysis complete.[/bold green]")
            if args.takeover and takeover_data:
                console.print(f"[bold red][!] Found {len(takeover_data)} POTENTIAL SUBDOMAIN TAKEOVERS![/bold red]")

    # URL Extraction & Secret Scanning
    secret_findings = []
    if args.extract and resolved_data:
        extractor = UrlExtractor(threads=args.threads)
        if not args.silent:
            console.print(f"[bold cyan][*] Running Wayback URL Extraction & Secret Scanning...[/bold cyan]")
        urls = await extractor.get_urls(target_domain)
        if urls:
            secret_findings = await extractor.scan_secrets(urls)
            if not args.silent:
                console.print(f"[bold green][+] Extracted {len(urls)} URLs. Found {len(secret_findings)} exposed secrets in JS files.[/bold green]")

    # Native Vulnerability Scanning
    vuln_findings = []
    if args.vuln and resolved_data:
        vuln_engine = VulnEngine()
        active_targets = []
        for sub, data in probe_data.items():
            if data.get("status") != "ERR":
                port_str = ""
                # A simplistic way to guess URL for vuln engine based on active probes
                # Ideally, prober would return the full URL that succeeded, but we'll use https default
                active_targets.append(f"https://{sub}")
                
        if not active_targets:
            active_targets = list(resolved_data.keys())
            
        vuln_findings = await vuln_engine.scan(active_targets, threads=args.threads)
        if not args.silent and vuln_findings:
            console.print(f"[bold red][!] Vulnerability Engine found {len(vuln_findings)} potential issues![/bold red]")

    # Worker Node Submission
    if args.worker:
        master_url = args.worker.rstrip('/') + "/api/worker/submit"
        payload = {
            "target_domain": target_domain,
            "subdomains": list(resolved_data.keys())
        }
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(master_url, json=payload, timeout=10) as resp:
                    if resp.status == 200:
                        if not args.silent:
                            console.print(f"[bold green][+] Successfully submitted results to Master Node ({args.worker}).[/bold green]")
        except Exception as e:
            if not args.silent:
                console.print(f"[bold red][-] Failed to submit to Master Node: {e}[/bold red]")

    # DNS Email Security Audit
    dns_audit_results = {}
    if resolved_data and not args.no_resolve:
        from betasub.dns_audit import DnsAuditor
        if not args.silent:
            console.print(f"[bold cyan][*] Running DNS Email Security (SPF/DMARC) Audit...[/bold cyan]")
        try:
            auditor = DnsAuditor()
            dns_audit_results = await auditor.audit_domain(target_domain)
            if not args.silent:
                spf_status = dns_audit_results.get("spf", {}).get("status", "N/A")
                dmarc_status = dns_audit_results.get("dmarc", {}).get("status", "N/A")
                console.print(f"[bold green][+] DNS Audit Complete. SPF: {spf_status} | DMARC: {dmarc_status}[/bold green]")
        except Exception as e:
            if not args.silent:
                console.print(f"[bold red][-] DNS Audit failed: {e}[/bold red]")

    # Report Generation
    if args.report_html and resolved_data:
        from betasub.reporter import ReportGenerator
        if not args.silent:
            console.print(f"[bold cyan][*] Generating interactive HTML report: {args.report_html}...[/bold cyan]")
        try:
            reporter = ReportGenerator(
                target_domain=target_domain,
                resolved_data=resolved_data,
                probe_data=probe_data,
                takeover_data=takeover_data,
                secret_findings=secret_findings,
                vuln_findings=vuln_findings,
                dns_audit_results=dns_audit_results
            )
            reporter.generate_html(args.report_html)
            if not args.silent:
                console.print(f"[bold green][+] Report successfully saved to {args.report_html}[/bold green]")
        except Exception as e:
            if not args.silent:
                console.print(f"[bold red][-] Failed to generate report: {e}[/bold red]")

    if notifier:
        msg = f"[*] BetaSub Scan Completed for `{target_domain}`\n"
        if args.diff:
            msg += f"[+] NEW Discovered: **{len(resolved_data)}** subdomains\n"
        else:
            msg += f"[+] Discovered: **{len(discovered_all)}** subdomains\n"
            msg += f"[+] Active/Resolved: **{len(resolved_data)}** subdomains"
        if args.takeover and takeover_data:
            msg += f"\n[!] Potential Takeovers: **{len(takeover_data)}**"
        await notifier.send_notification(msg)

        # SIEM / JSON Webhook Integration
        siem_payload = {
            "target_domain": target_domain,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "summary": {
                "total_subdomains": len(discovered_all) if 'discovered_all' in locals() else len(resolved_data),
                "resolved_subdomains": len(resolved_data),
                "vulnerabilities_found": len(vuln_findings),
                "secrets_found": len(secret_findings),
                "takeover_risks": len(takeover_data)
            },
            "dns_audit": dns_audit_results,
            "subdomains": [
                {
                    "subdomain": sub,
                    "ips": data.get("ips", []),
                    "cnames": data.get("cnames", []),
                    "status_code": probe_data.get(sub, {}).get("status", "N/A"),
                    "title": probe_data.get(sub, {}).get("title", "N/A"),
                    "takeover_risk": takeover_data.get(sub, ""),
                    "missing_headers": probe_data.get(sub, {}).get("missing_headers", [])
                }
                for sub, data in resolved_data.items()
            ],
            "vulnerabilities": vuln_findings,
            "secrets": secret_findings
        }
        await notifier.send_siem_data(siem_payload)

    if not args.silent:
        table = Table(title=f"Results for {target_domain}" + (" (Diff Mode)" if args.diff else ""))
        table.add_column("Subdomain", style="cyan", no_wrap=True)
        table.add_column("Resolved IPs", style="blue")
        if args.probe or args.takeover:
            table.add_column("Status", style="green")
            table.add_column("Title", style="yellow")
        if args.takeover:
            table.add_column("Vulnerability", style="red", justify="center")

        for sub, res_dict in sorted(resolved_data.items()):
            ips = res_dict.get("ips", [])
            ip_str = "\n".join(ips) if ips else "[red]Not Resolved[/red]"
            row_data = [sub, ip_str]
            if args.probe or args.takeover:
                status = probe_data.get(sub, {}).get("status", "N/A")
                title = probe_data.get(sub, {}).get("title", "N/A")
                status_str = f"[bold green]{status}[/bold green]" if status == "200" else f"[yellow]{status}[/yellow]" if status != "ERR" else f"[red]{status}[/red]"
                row_data.extend([status_str, title])
            if args.takeover:
                row_data.append(f"[bold red on white] VULN: {takeover_data[sub]} [/bold red on white]" if sub in takeover_data else "-")
            table.add_row(*row_data)
        
        console.print(table)


async def async_main(args):
    if args.update_resolvers:
        updater = ResolversUpdater(args.resolvers)
        await updater.update()
        if not args.silent:
            console.print(f"[bold green][+] Resolvers updated.[/bold green]")

    target_domains = []
    if args.domain:
        target_domains.append(args.domain.strip().lower())
    if args.asn:
        asn_targets = await ASNLookup.get_domains(args.asn)
        target_domains.extend(asn_targets)
    if args.cidr:
        cidr_targets = await ASNLookup.get_domains(args.cidr)
        target_domains.extend(cidr_targets)
    if args.program:
        prog_targets = await BountyScopeFetcher.get_program_scope(args.program)
        target_domains.extend(prog_targets)

    target_domains = list(set([d for d in target_domains if validate_domain(d)]))

    if not target_domains:
        if not args.silent:
            console.print("[bold red]Error: No valid target domains provided or discovered from ASN/CIDR.[/bold red]")
        sys.exit(1)

    if not args.silent:
        console.print(f"[bold cyan][*] BetaSub Enterprise - The Throne Edition[/bold cyan]")
        console.print(f"[bold cyan][*] Loaded {len(target_domains)} Base Domains to Scan.[/bold cyan]")

    db = Database()
    notifier = Notifier(config_path=args.config) if args.notify else None
    enumerator = SubdomainEnumerator(config_path=args.config)

    for domain in target_domains:
        await run_pipeline_for_domain(domain, args, enumerator, db, notifier)

def main():
    parser = argparse.ArgumentParser(description="BetaSub - The Ultimate Subdomain Enumeration Framework")
    
    # Inputs
    parser.add_argument("-d", "--domain", help="Target domain (e.g., example.com)")
    parser.add_argument("--asn", help="Target ASN (e.g., AS15169) to discover associated domains")
    parser.add_argument("--cidr", help="Target CIDR (e.g., 104.16.0.0/24) to discover associated domains")
    parser.add_argument("--program", help="Target Bug Bounty program (e.g., yahoo) to fetch in-scope domains")
    
    # Core Engine
    parser.add_argument("-t", "--threads", type=int, default=500, help="Number of concurrent connections")
    parser.add_argument("-c", "--config", help="Path to YAML config file", default="config.yaml")
    parser.add_argument("-r", "--resolvers", help="Path to DNS resolvers", default="resolvers.txt")
    parser.add_argument("--update-resolvers", action="store_true", help="Download the latest trusted resolvers")
    parser.add_argument("--no-resolve", action="store_true", help="Skip DNS validation")
    parser.add_argument("--diff", action="store_true", help="Continuous Monitoring: output only new subdomains")
    parser.add_argument("--recursive", action="store_true", help="Run enumeration recursively")
    
    # Alteration & Bruteforce
    parser.add_argument("--mutate", action="store_true", help="Enable Advanced Permutation Engine")
    parser.add_argument("--alterations", help="Path to custom wordlist for Permutation/Alteration engine")
    parser.add_argument("--bruteforce", action="store_true", help="Enable Active Dictionary Brute Forcing")
    parser.add_argument("-w", "--wordlist", help="Path to wordlist for brute forcing", default="wordlists/subdomains.txt")
    
    # Probing & Vulnerabilities
    parser.add_argument("--probe", action="store_true", help="Enable HTTP/Port Probing")
    parser.add_argument("--ports", help="Comma-separated ports to probe (e.g., 80,443,8080)", default="80,443")
    parser.add_argument("--takeover", action="store_true", help="Enable Subdomain Takeover Detection")
    parser.add_argument("--extract", action="store_true", help="Extract URLs and scan JS files for secrets/API keys")
    parser.add_argument("--vuln", action="store_true", help="Enable Native Vulnerability Engine (YAML Templates)")
    
    # Web Dashboard & Distributed
    parser.add_argument("--web", action="store_true", help="Start the BetaSub Web GUI Dashboard")
    parser.add_argument("--master", action="store_true", help="Start the Web GUI as a Master Node for distributed scanning")
    parser.add_argument("--worker", help="URL of the Master Node to submit results to (e.g., http://master:8000)")
    parser.add_argument("--web-port", type=int, default=8000, help="Port for the Web GUI Dashboard / Master Node")
    
    # Output & Notify
    parser.add_argument("-o", "--output", help="Output file path (JSON or CSV based on extension)")
    parser.add_argument("-f", "--format", choices=["table", "jsonl"], default="table", help="Format for stdout")
    parser.add_argument("-s", "--silent", action="store_true", help="Silent mode (stdout is raw subdomains only)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose logging")
    parser.add_argument("--notify", action="store_true", help="Send webhooks notifications")
    parser.add_argument("--report-html", help="Path to save the interactive HTML report (e.g., report.html)")

    args = parser.parse_args()

    if args.web or args.master:
        setup_logging(args.verbose, False)
        from betasub.web import run_server
        run_server(port=args.web_port, master_mode=args.master)
        sys.exit(0)

    setup_logging(args.verbose, args.silent)
        
    try:
        asyncio.run(async_main(args))
    except KeyboardInterrupt:
        if not args.silent:
            console.print("\n[bold yellow][!] Interrupted by user. Exiting...[/bold yellow]")
        sys.exit(0)

if __name__ == "__main__":
    main()
