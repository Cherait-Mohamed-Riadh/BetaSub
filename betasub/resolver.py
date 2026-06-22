import asyncio
import logging
import random
import string
from typing import Dict, List, Set, Optional
import dns.resolver
import dns.exception

import os

logger = logging.getLogger("betasub")

class SubdomainResolver:
    """
    Validates subdomains using asynchronous thread pool wrapping sync DNS resolution.
    """

    def __init__(self, threads: int = 500, timeout: float = 3.0, resolvers_file: str = None):
        self.concurrency = threads
        self.timeout = timeout
        self.wildcard_ips: Set[str] = set()
        
        # Configure the global resolver
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout
        
        if resolvers_file and os.path.exists(resolvers_file):
            try:
                with open(resolvers_file, 'r') as f:
                    nameservers = [line.strip() for line in f if line.strip() and not line.startswith('#')]
                    if nameservers:
                        self.resolver.nameservers = nameservers
                        logger.debug(f"Loaded {len(nameservers)} custom DNS resolvers from {resolvers_file}")
            except Exception as e:
                logger.error(f"Failed to load resolvers file {resolvers_file}: {e}")

    def _sync_resolve(self, domain: str) -> Optional[List[str]]:
        try:
            answers = self.resolver.resolve(domain, 'A')
            return [rdata.to_text() for rdata in answers]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.DNSException):
            return None

    async def _detect_wildcard(self, domain: str):
        """
        Detect wildcard DNS by resolving multiple non-existent subdomains.
        """
        # Test multiple random subdomains to build a reliable wildcard IP set
        for _ in range(3):
            random_sub = ''.join(random.choices(string.ascii_lowercase + string.digits, k=15))
            test_domain = f"{random_sub}.{domain}"
            logger.debug(f"Testing wildcard DNS with {test_domain}")
            
            ips = await asyncio.to_thread(self._sync_resolve, test_domain)
            if ips:
                self.wildcard_ips.update(ips)
                
        if self.wildcard_ips:
            logger.warning(f"Wildcard DNS detected! IPs: {self.wildcard_ips}")
        else:
            logger.debug("No wildcard DNS detected.")

    async def _resolve_single(self, subdomain: str, semaphore: asyncio.Semaphore, progress_callback) -> tuple:
        """
        Resolve A and CNAME records for a single subdomain asynchronously.
        """
        async with semaphore:
            ips = []
            cnames = []
            try:
                # Run the synchronous DNS query in a thread pool
                answers = await asyncio.to_thread(self.resolver.resolve, subdomain, 'A')
                ips = [rdata.address for rdata in answers]
            except Exception:
                pass
                
            try:
                cname_answers = await asyncio.to_thread(self.resolver.resolve, subdomain, 'CNAME')
                cnames = [str(rdata.target) for rdata in cname_answers]
            except Exception:
                pass
                
            if progress_callback:
                progress_callback()
                
            valid_ips = [ip for ip in ips if ip not in self.wildcard_ips]
            return subdomain, valid_ips, cnames

    async def resolve_all(self, subdomains: Set[str], domain: str, progress_callback=None) -> Dict[str, dict]:
        """
        Concurrently resolve multiple subdomains.
        Returns Dict[subdomain, {"ips": [...], "cnames": [...]}]
        """
        results: Dict[str, dict] = {}
        if not subdomains:
            return results

        logger.info(f"Resolving {len(subdomains)} subdomains using {self.concurrency} concurrent queries...")

        await self._detect_wildcard(domain)

        semaphore = asyncio.Semaphore(self.concurrency)
        tasks = []

        for sub in subdomains:
            tasks.append(self._resolve_single(sub, semaphore, progress_callback))

        resolved_results = await asyncio.gather(*tasks)

        for subdomain, ips, cnames in resolved_results:
            if ips: # Only keep if it has active A records
                results[subdomain] = {"ips": ips, "cnames": cnames}

        return results
