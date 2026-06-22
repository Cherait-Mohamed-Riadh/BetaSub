import logging
from typing import Set
import aiohttp
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type
from betasub.sources.base import BaseSource

logger = logging.getLogger("betasub")

class CertSpotterSource(BaseSource):
    def __init__(self):
        super().__init__(name="CertSpotter")
        self.url_template = "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
        retry=retry_if_exception_type((aiohttp.ClientError, ValueError)),
        reraise=False
    )
    async def _fetch_with_retry(self, session: aiohttp.ClientSession, url: str) -> list:
        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) BetaSub/2.0"}
        async with session.get(url, headers=headers, timeout=15) as response:
            if response.status != 200:
                raise aiohttp.ClientResponseError(
                    response.request_info, response.history, status=response.status
                )
            return await response.json(content_type=None)

    async def fetch(self, session: aiohttp.ClientSession, domain: str) -> Set[str]:
        subdomains: Set[str] = set()
        url = self.url_template.format(domain=domain)
        try:
            data = await self._fetch_with_retry(session, url)
            if not data:
                return subdomains
            for entry in data:
                for name in entry.get("dns_names", []):
                    name = name.strip().lower()
                    if name.startswith("*."):
                        name = name[2:]
                    if name.endswith(domain) and name != domain:
                        subdomains.add(name)
        except Exception as e:
            logger.debug(f"Error querying CertSpotter: {e}")
        return subdomains
