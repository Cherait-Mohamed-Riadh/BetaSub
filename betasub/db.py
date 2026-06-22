import sqlite3
import os
import logging
from typing import Set

logger = logging.getLogger("betasub")

class Database:
    def __init__(self, db_path: str = "betasub.db"):
        self.db_path = db_path
        self._init_db()

    def _get_connection(self):
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.execute('PRAGMA journal_mode=WAL;')
        conn.execute('PRAGMA synchronous=NORMAL;')
        return conn

    def _init_db(self):
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS subdomains (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        base_domain TEXT,
                        subdomain TEXT UNIQUE,
                        discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_base_domain ON subdomains(base_domain)')
                conn.commit()
        except Exception as e:
            logger.error(f"Database initialization error: {e}")

    def get_previous_subdomains(self, base_domain: str) -> Set[str]:
        """Returns a set of previously discovered subdomains for the given base domain."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT subdomain FROM subdomains WHERE base_domain = ?', (base_domain,))
                rows = cursor.fetchall()
                return {row[0] for row in rows}
        except Exception as e:
            logger.error(f"Error reading from database: {e}")
            return set()

    def get_all_subdomains(self) -> dict:
        """Returns all domains and subdomains grouped by base domain for the Graph."""
        results = {}
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT base_domain, subdomain FROM subdomains')
                rows = cursor.fetchall()
                for base, sub in rows:
                    if base not in results:
                        results[base] = []
                    results[base].append(sub)
        except Exception as e:
            logger.error(f"Error reading from database: {e}")
        return results

    def get_stats(self) -> dict:
        """Returns statistics for the dashboard."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT COUNT(DISTINCT base_domain), COUNT(subdomain) FROM subdomains')
                row = cursor.fetchone()
                return {"base_domains": row[0] or 0, "subdomains": row[1] or 0}
        except Exception as e:
            return {"base_domains": 0, "subdomains": 0}

    def save_subdomains(self, base_domain: str, subdomains: Set[str]):
        """Saves a set of subdomains to the database, ignoring existing ones."""
        if not subdomains:
            return
            
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                # Use executemany for bulk insert
                data = [(base_domain, sub) for sub in subdomains]
                cursor.executemany('''
                    INSERT OR IGNORE INTO subdomains (base_domain, subdomain)
                    VALUES (?, ?)
                ''', data)
                conn.commit()
        except Exception as e:
            logger.error(f"Error writing to database: {e}")
