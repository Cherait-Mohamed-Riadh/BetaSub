import logging
import asyncio
import aiohttp
from typing import List, Set
from betasub.config import Config
from betasub.sources.base import BaseSource
from betasub.sources.crtsh import CrtShSource
from betasub.sources.hackertarget import HackerTargetSource
from betasub.sources.alienvault import AlienVaultSource
from betasub.sources.certspotter import CertSpotterSource
from betasub.sources.urlscan import URLScanSource
from betasub.sources.wayback import WaybackSource
from betasub.sources.anubis import AnubisSource
from betasub.sources.securitytrails import SecurityTrailsSource

logger = logging.getLogger("betasub")

class SubdomainEnumerator:
    """
    Orchestrates the loading and querying of passive subdomain sources asynchronously.
    """

    def __init__(self, config_path: str = None):
        self.config = Config(config_path)
        
        # Instantiate free sources
        self.sources: List[BaseSource] = [
            CrtShSource(),
            HackerTargetSource(),
            AlienVaultSource(),
            CertSpotterSource(),
            URLScanSource(),
            AnubisSource(),
            WaybackSource()
        ]
        
        # Instantiate premium sources
        st_key = self.config.get_api_key("securitytrails")
        if st_key:
            self.sources.append(SecurityTrailsSource(st_key))

    async def enumerate(self, domain: str, progress_callback=None) -> Set[str]:
        """
        Query all registered sources concurrently for subdomains related to the target domain.
        """
        all_subdomains: Set[str] = set()

        logger.info(f"Starting async passive subdomain enumeration for target: {domain}")

        # Use ThreadedResolver which relies on OS getaddrinfo
        resolver = aiohttp.ThreadedResolver()
        connector = aiohttp.TCPConnector(resolver=resolver, use_dns_cache=False)
        async with aiohttp.ClientSession(connector=connector, trust_env=True) as session:
            tasks = []
            for source in self.sources:
                logger.debug(f"Queuing source: {source.name}")
                tasks.append(self._run_source(source, session, domain, progress_callback))
            
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            for result in results:
                if isinstance(result, Exception):
                    logger.error(f"Unexpected error during enumeration: {result}")
                elif isinstance(result, set):
                    all_subdomains.update(result)

        logger.info(f"Passive enumeration complete. Total unique subdomains discovered: {len(all_subdomains)}")
        return all_subdomains

    async def _run_source(self, source: BaseSource, session: aiohttp.ClientSession, domain: str, progress_callback) -> Set[str]:
        try:
            found = await source.fetch(session, domain)
            logger.info(f"Source {source.name} discovered {len(found)} subdomains.")
            if progress_callback:
                progress_callback(source.name)
            return found
        except Exception as e:
            logger.error(f"Error in source {source.name}: {e}")
            if progress_callback:
                progress_callback(source.name)
            return set()
