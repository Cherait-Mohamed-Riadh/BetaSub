import json
import logging
import os
from typing import List, Dict, Optional

logger = logging.getLogger("betasub")

class TakeoverEngine:
    """
    Detects Subdomain Takeover vulnerabilities by matching HTTP responses
    and CNAME records against known cloud provider fingerprints.
    """
    def __init__(self, signatures_path: str = "signatures.json"):
        self.signatures: List[Dict] = []
        self._load_signatures(signatures_path)

    def _load_signatures(self, path: str):
        if not os.path.exists(path):
            logger.warning(f"Signatures file not found at {path}. Takeover engine disabled.")
            return
        try:
            with open(path, 'r', encoding='utf-8') as f:
                self.signatures = json.load(f)
            logger.debug(f"Loaded {len(self.signatures)} takeover signatures from {path}")
        except Exception as e:
            logger.error(f"Error parsing signatures file {path}: {e}")

    def check_takeover(self, cnames: List[str], http_response_body: str) -> Optional[str]:
        """
        Returns the name of the vulnerable service if a takeover is possible, else None.
        """
        if not self.signatures or not http_response_body:
            return None

        # To speed up checking, we only check bodies if the fingerprint string is inside it
        for sig in self.signatures:
            fingerprint = sig.get("fingerprint", "")
            if fingerprint and fingerprint in http_response_body:
                
                # Check if we should enforce CNAME matching
                required_cnames = sig.get("cname", [])
                if not required_cnames:
                    return sig.get("service")
                
                # If CNAMEs are defined in the signature, check if the subdomain actually points to them
                if cnames:
                    for required_cname in required_cnames:
                        for actual_cname in cnames:
                            if required_cname.lower() in actual_cname.lower():
                                return sig.get("service")
                                
                # Sometimes DNS resolution fails to grab the CNAME chain but the body still matches.
                # In aggressive takeover scanning, a body match is often enough to flag a potential issue.
                # However, for accuracy, we return the service anyway but flag it as potential.
                return sig.get("service") + " (Body Match)"

        return None
