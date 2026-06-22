import aiohttp
import asyncio
import logging
import os

logger = logging.getLogger("betasub")

class ResolversUpdater:
    """
    Downloads and updates the list of public resolvers from trusted sources.
    """
    SOURCES = [
        "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt",
        "https://raw.githubusercontent.com/projectdiscovery/public-bugbounty-programs/master/chaos-bugbounty-list.json" # Not exactly resolvers but trickest is best
    ]

    def __init__(self, resolvers_path: str = "resolvers.txt"):
        self.resolvers_path = resolvers_path

    async def update(self):
        logger.info("[*] Downloading latest trusted public DNS resolvers...")
        
        # We'll just use the trickest trusted resolvers list as it's the industry standard
        url = "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt"
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=10) as response:
                    if response.status == 200:
                        text = await response.text()
                        with open(self.resolvers_path, "w") as f:
                            f.write(text)
                        
                        count = len([line for line in text.splitlines() if line.strip()])
                        logger.info(f"[+] Successfully downloaded {count} trusted resolvers to {self.resolvers_path}")
                    else:
                        logger.error(f"[-] Failed to download resolvers. HTTP Status: {response.status}")
        except Exception as e:
            logger.error(f"[-] Error downloading resolvers: {e}")
