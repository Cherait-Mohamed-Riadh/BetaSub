import logging
from typing import Set

logger = logging.getLogger("betasub")

class PermutationEngine:
    """
    Generates active permutations (mutations) of discovered passive subdomains
    to discover hidden unindexed environments (like dev, stage, v1, etc).
    """
    def __init__(self):
        # Top most common infrastructure words for permutations
        self.words = [
            "dev", "api", "test", "stage", "staging", "prod", "v1", "v2", 
            "beta", "admin", "corp", "intra", "internal", "web", "app", 
            "db", "sql", "vpn", "mail", "gw", "portal", "cloud", "demo",
            "uat", "ops", "sys", "auth", "login", "cdn", "static"
        ]

    def mutate(self, subdomains: Set[str], base_domain: str) -> Set[str]:
        mutated: Set[str] = set()
        for sub in subdomains:
            if sub == base_domain:
                continue

            # Extract the subdomain prefix (e.g., 'auth.eng' from 'auth.eng.example.com')
            prefix = sub.replace("." + base_domain, "")
            parts = prefix.split('.')
            
            for part in parts:
                # Avoid mutating very long parts to prevent explosion
                if len(part) > 15:
                    continue
                
                for word in self.words:
                    # Hyphenated permutations
                    mutated.add(f"{part}-{word}.{base_domain}")
                    mutated.add(f"{word}-{part}.{base_domain}")
                    # Concatenated permutations
                    mutated.add(f"{part}{word}.{base_domain}")
                    mutated.add(f"{word}{part}.{base_domain}")
                    # Dot separated permutations
                    mutated.add(f"{part}.{word}.{base_domain}")
                    mutated.add(f"{word}.{part}.{base_domain}")

        logger.debug(f"Permutation Engine generated {len(mutated)} new candidate subdomains.")
        return mutated
