import asyncio
import logging
import aiohttp
from bs4 import BeautifulSoup
from typing import Dict, List, Tuple

logger = logging.getLogger("betasub")

class HttpProber:
    """
    Actively probes resolved subdomains on port 80 and 443 to retrieve HTTP Status Codes
    and webpage titles, turning BetaSub into an all-in-one offensive framework.
    """
    def __init__(self, threads: int = 200, timeout: float = 5.0):
        self.concurrency = threads
        self.timeout = aiohttp.ClientTimeout(total=timeout)

    async def _probe_url(self, session: aiohttp.ClientSession, url: str) -> Tuple[str, str, str]:
        try:
            async with session.get(url, allow_redirects=True, ssl=False) as response:
                status = str(response.status)
                title = "N/A"
                body = ""
                if "text/html" in response.headers.get("Content-Type", ""):
                    html = await response.text()
                    if html:
                        body = html
                        soup = BeautifulSoup(html, "lxml")
                        if soup.title and soup.title.string:
                            title = soup.title.string.strip()[:60] # Truncate long titles
                return status, title, body
        except Exception:
            return "ERR", "N/A", ""

    async def _worker(self, session: aiohttp.ClientSession, queue: asyncio.Queue, results: Dict[str, dict], progress_callback):
        while True:
            subdomain = await queue.get()
            
            # Try HTTPS first
            https_url = f"https://{subdomain}"
            http_url = f"http://{subdomain}"
            
            status, title, body = await self._probe_url(session, https_url)
            
            # If HTTPS fails, fallback to HTTP
            if status == "ERR":
                status, title, body = await self._probe_url(session, http_url)
            
            results[subdomain] = {"status": status, "title": title, "body": body}
            
            if progress_callback:
                progress_callback()
                
            queue.task_done()

    async def probe_all(self, subdomains: List[str], progress_callback=None) -> Dict[str, dict]:
        results: Dict[str, dict] = {}
        if not subdomains:
            return results

        queue = asyncio.Queue()
        for sub in subdomains:
            queue.put_nowait(sub)

        # limit=0 avoids local socket exhaustion limits imposed by aiohttp
        connector = aiohttp.TCPConnector(limit=0, ssl=False)
        async with aiohttp.ClientSession(connector=connector, timeout=self.timeout) as session:
            tasks = []
            for _ in range(min(self.concurrency, len(subdomains))):
                task = asyncio.create_task(self._worker(session, queue, results, progress_callback))
                tasks.append(task)
            
            await queue.join()
            
            for task in tasks:
                task.cancel()
            
            await asyncio.gather(*tasks, return_exceptions=True)
            
        return results
