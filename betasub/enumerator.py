import logging
import asyncio
import aiohttp
from typing import List, Set
import os
import yaml
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type
from betasub.config import Config
from betasub.sources.base import BaseSource
from betasub.sources.yaml_engine import YamlSource
from betasub.sources.crtsh import CrtShSource
from betasub.sources.hackertarget import HackerTargetSource
from betasub.sources.alienvault import AlienVaultSource
from betasub.sources.certspotter import CertSpotterSource
from betasub.sources.urlscan import URLScanSource
from betasub.sources.wayback import WaybackSource
from betasub.sources.anubis import AnubisSource
from betasub.sources.securitytrails import SecurityTrailsSource
from betasub.sources.shodan import ShodanSource
from betasub.sources.virustotal import VirusTotalSource
from betasub.sources.chaos import ChaosSource
from betasub.sources.bufferover import BufferOverSource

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
            WaybackSource(),
            BufferOverSource()
        ]
        
        # Instantiate premium sources
        st_key = self.config.get_api_key("securitytrails")
        if st_key:
            self.sources.append(SecurityTrailsSource(st_key))
            
        shodan_key = self.config.get_api_key("shodan")
        if shodan_key:
            self.sources.append(ShodanSource(shodan_key))
            
        vt_key = self.config.get_api_key("virustotal")
        if vt_key:
            self.sources.append(VirusTotalSource(vt_key))
            
        chaos_key = self.config.get_api_key("chaos")
        if chaos_key:
            self.sources.append(ChaosSource(chaos_key))
            
        # Dynamically load YAML providers
        self._load_yaml_providers()

    def _load_yaml_providers(self):
        providers_dir = "providers"
        if not os.path.exists(providers_dir):
            return
            
        for filename in os.listdir(providers_dir):
            if filename.endswith(".yaml") or filename.endswith(".yml"):
                filepath = os.path.join(providers_dir, filename)
                try:
                    with open(filepath, 'r', encoding='utf-8') as f:
                        config = yaml.safe_load(f)
                        if config:
                            self.sources.append(YamlSource(config))
                            logger.debug(f"Loaded YAML provider: {config.get('name', filename)}")
                except Exception as e:
                    logger.error(f"Failed to load YAML provider {filename}: {e}")

    async def enumerate(self, domain: str, progress_callback=None, out_queue: asyncio.Queue = None) -> Set[str]:
        """
        Query all registered sources concurrently for subdomains related to the target domain.
        If out_queue is provided, streams discovered subdomains directly to the queue.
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
                tasks.append(self._run_source(source, session, domain, progress_callback, out_queue))
            
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            for result in results:
                if isinstance(result, Exception):
                    logger.error(f"Unexpected error during enumeration: {result}")
                elif isinstance(result, set):
                    all_subdomains.update(result)

        logger.info(f"Passive enumeration complete. Total unique subdomains discovered: {len(all_subdomains)}")
        return all_subdomains

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
        retry=retry_if_exception_type((aiohttp.ClientError, asyncio.TimeoutError)),
        reraise=False
    )
    async def _run_source(self, source: BaseSource, session: aiohttp.ClientSession, domain: str, progress_callback, out_queue: asyncio.Queue) -> Set[str]:
        try:
            found = await source.fetch(session, domain)
            logger.info(f"Source {source.name} discovered {len(found)} subdomains.")
            if out_queue:
                for sub in found:
                    await out_queue.put(sub)
            if progress_callback:
                progress_callback(source.name)
            return found
        except Exception as e:
            logger.error(f"Error in source {source.name}: {e}")
            if progress_callback:
                progress_callback(source.name)
            return set()
