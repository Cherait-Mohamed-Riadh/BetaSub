import argparse
import asyncio
import csv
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

console = Console()

def setup_logging(verbose: bool):
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(console=console, rich_tracebacks=True, show_path=verbose)]
    )
    # Hide noisy third-party logs
    logging.getLogger("asyncio").setLevel(logging.CRITICAL)

def validate_domain(domain: str) -> bool:
    """
    Strict validation of base domain string structure.
    """
    pattern = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}$"
    return bool(re.match(pattern, domain))

def export_json(data: dict, filepath: str):
    try:
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=4)
        console.print(f"[bold green][+] Successfully exported JSON results to {filepath}[/bold green]")
    except IOError as e:
        console.print(f"[bold red][-] Error writing JSON output file: {e}[/bold red]")

def export_csv(data: dict, filepath: str):
    try:
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(["Subdomain", "IP Addresses"])
            for sub, ips in data.items():
                writer.writerow([sub, ", ".join(ips)])
        console.print(f"[bold green][+] Successfully exported CSV results to {filepath}[/bold green]")
    except IOError as e:
        console.print(f"[bold red][-] Error writing CSV output file: {e}[/bold red]")

async def async_main(args):
    target_domain = args.domain.strip().lower()
    
    console.print(f"[bold cyan][*] BetaSub v2.0.0 (Async) starting...[/bold cyan]")
    console.print(f"[bold cyan][*] Target Domain: {target_domain}[/bold cyan]")

    enumerator = SubdomainEnumerator(config_path=args.config)
    discovered = set()
    
    # Setup Progress for Enumeration
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        enum_task = progress.add_task("[yellow]Passive Enumeration...", total=len(enumerator.sources))
        
        def enum_progress_cb(source_name):
            progress.advance(enum_task)
            
        discovered = await enumerator.enumerate(target_domain, progress_callback=enum_progress_cb)

    if not discovered:
        console.print("[bold red][!] No subdomains found through passive sources.[/bold red]")
        sys.exit(0)
        
    console.print(f"[bold green][+] Passive Enumeration complete. Found {len(discovered)} unique subdomains.[/bold green]")

    if args.mutate:
        console.print("[bold cyan][*] Running Permutation Engine...[/bold cyan]")
        engine = PermutationEngine()
        mutated = engine.mutate(discovered, target_domain)
        discovered.update(mutated)
        console.print(f"[bold green][+] Mutated total candidate subdomains to resolve: {len(discovered)}[/bold green]")

    if args.bruteforce:
        console.print("[bold cyan][*] Running Active Dictionary Brute Forcing...[/bold cyan]")
        bf_engine = BruteForceEngine(wordlist_path=args.wordlist)
        bf_engine.load_words()
        bf_candidates = bf_engine.generate(target_domain)
        discovered.update(bf_candidates)
        console.print(f"[bold green][+] Total candidate subdomains including bruteforce: {len(discovered)}[/bold green]")


    resolved_data = {}
    if not args.no_resolve:
        resolver = SubdomainResolver(threads=args.threads, resolvers_file=args.resolvers)
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
            transient=True,
        ) as progress:
            res_task = progress.add_task("[cyan]DNS Resolution...", total=len(discovered))
            
            def res_progress_cb():
                progress.advance(res_task)
                
            resolved_data = await resolver.resolve_all(discovered, target_domain, progress_callback=res_progress_cb)
            
        console.print(f"[bold green][+] Active / Resolved Subdomains: {len(resolved_data)} / {len(discovered)}[/bold green]")
    else:
        resolved_data = {sub: [] for sub in discovered}

    # Optional HTTP Probing and Takeover Scan
    probe_data = {}
    takeover_data = {}
    if (args.probe or args.takeover) and resolved_data:
        prober = HttpProber(threads=args.threads)
        takeover_engine = TakeoverEngine() if args.takeover else None
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
            transient=True,
        ) as progress:
            active_subs = list(resolved_data.keys())
            probe_task = progress.add_task("[magenta]HTTP Probing & Analysis...", total=len(active_subs))
            
            def probe_progress_cb():
                progress.advance(probe_task)
                
            probe_data = await prober.probe_all(active_subs, progress_callback=probe_progress_cb)
            
            if args.takeover:
                for sub, data in probe_data.items():
                    cnames = resolved_data.get(sub, {}).get("cnames", [])
                    vuln_service = takeover_engine.check_takeover(cnames, data.get("body", ""))
                    if vuln_service:
                        takeover_data[sub] = vuln_service
        
        console.print(f"[bold green][+] HTTP Probing & Analysis complete.[/bold green]")
        if args.takeover:
            if takeover_data:
                console.print(f"[bold red][!] Found {len(takeover_data)} POTENTIAL SUBDOMAIN TAKEOVERS![/bold red]")
            else:
                console.print("[bold green][+] No subdomain takeovers detected.[/bold green]")

    # Notifications
    if args.notify:
        notifier = Notifier(config_path=args.config)
        msg = f"🔍 **BetaSub Scan Completed** for `{target_domain}`\n"
        msg += f"✅ Discovered: **{len(discovered)}** subdomains\n"
        msg += f"🌐 Active/Resolved: **{len(resolved_data)}** subdomains"
        if args.takeover and takeover_data:
            msg += f"\n🚨 Potential Takeovers: **{len(takeover_data)}**"
        
        await notifier.send_notification(msg)

    # Export Takeover JSON explicitly if requested
    if args.takeover and takeover_data:
        vuln_file = "vulnerable.json"
        export_json(takeover_data, vuln_file)
        console.print(f"[bold red][!] Wrote vulnerable subdomains to {vuln_file}[/bold red]")


    # Step 3: Export or Print Output
    if args.output:
        fmt = args.format
        if args.format == "table":
            _, ext = os.path.splitext(args.output)
            if ext.lower() == ".json":
                fmt = "json"
            elif ext.lower() == ".csv":
                fmt = "csv"
            else:
                fmt = "json"

        if fmt == "json":
            export_json(resolved_data, args.output)
        elif fmt == "csv":
            export_csv(resolved_data, args.output)
    else:
        if args.format == "json":
            output_json = {}
            for sub, ips in resolved_data.items():
                output_json[sub] = {"ips": ips}
                if args.probe and sub in probe_data:
                    output_json[sub].update(probe_data[sub])
            print(json.dumps(output_json, indent=4))
        elif args.format == "csv":
            if args.probe:
                print("Subdomain,IP Addresses,Status,Title")
                for sub, ips in resolved_data.items():
                    status = probe_data.get(sub, {}).get("status", "N/A")
                    title = probe_data.get(sub, {}).get("title", "N/A")
                    print(f"{sub},{';'.join(ips)},{status},{title}")
            else:
                print("Subdomain,IP Addresses")
                for sub, ips in resolved_data.items():
                    print(f"{sub},{';'.join(ips)}")
        else:
            table = Table(title="Resolved Subdomains")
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
                    if status == "200":
                        status_str = f"[bold green]{status}[/bold green]"
                    elif status == "ERR":
                        status_str = f"[red]{status}[/red]"
                    else:
                        status_str = f"[yellow]{status}[/yellow]"
                    
                    row_data.extend([status_str, title])
                    
                if args.takeover:
                    if sub in takeover_data:
                        row_data.append(f"[bold red on white] VULN: {takeover_data[sub]} [/bold red on white]")
                    else:
                        row_data.append("-")
                        
                table.add_row(*row_data)
            
            console.print(table)

def main():
    parser = argparse.ArgumentParser(
        description="BetaSub - A modular and extensible Passive Subdomain Enumeration & DNS Validation Tool.",
        epilog="Example: python -m betasub.cli -d example.com -o results.json"
    )
    parser.add_argument("-d", "--domain", required=True, help="Target domain (e.g., example.com)")
    parser.add_argument("-t", "--threads", type=int, default=500, help="Number of concurrent async DNS resolution connections (default: 500)")
    parser.add_argument("-o", "--output", help="Output file path")
    parser.add_argument("-f", "--format", choices=["json", "csv", "table"], default="table", help="Output format (default: table)")
    parser.add_argument("-c", "--config", help="Path to YAML config file containing API keys", default="config.yaml")
    parser.add_argument("-r", "--resolvers", help="Path to text file containing custom DNS resolvers", default="resolvers.txt")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose debug logging")
    parser.add_argument("--no-resolve", action="store_true", help="Skip DNS validation / resolution of discovered subdomains")
    parser.add_argument("--mutate", action="store_true", help="Enable Permutation Engine to generate and discover hidden subdomains")
    parser.add_argument("--bruteforce", action="store_true", help="Enable Active Dictionary Brute Forcing")
    parser.add_argument("-w", "--wordlist", help="Path to custom wordlist for brute forcing", default="wordlists/subdomains.txt")
    parser.add_argument("--probe", action="store_true", help="Enable HTTP Probing to check for live web servers (Status Code and Title)")
    parser.add_argument("--takeover", action="store_true", help="Enable Subdomain Takeover Vulnerability Engine")
    parser.add_argument("--notify", action="store_true", help="Send completion notification via configured webhooks (Slack/Discord)")

    args = parser.parse_args()

    setup_logging(args.verbose)

    target_domain = args.domain.strip().lower()
    if not validate_domain(target_domain):
        console.print(f"[bold red][-] Error: '{target_domain}' is not a valid domain name structure.[/bold red]")
        sys.exit(1)
        
    try:
        asyncio.run(async_main(args))
    except KeyboardInterrupt:
        console.print("\n[bold yellow][!] Interrupted by user. Exiting...[/bold yellow]")
        sys.exit(0)

if __name__ == "__main__":
    main()
