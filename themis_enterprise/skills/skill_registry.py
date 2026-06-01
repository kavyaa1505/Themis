"""
Skill Registry for Themis Enterprise.
Provides storage and retrieval of skills using SQLite with WAL mode.
"""

import sqlite3
import json
from typing import List, Optional, Dict, Any, Generator
from contextlib import contextmanager

class SkillRegistryError(Exception):
    """Exceptions for Skill Registry operations."""
    pass

class SkillRegistry:
    """Versioned skill repository."""

    def __init__(self, db_path: str = "skills.db"):
        self.db_path = db_path
        self._init_db()

    @contextmanager
    def _get_connection(self) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._get_connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS skills (
                    skill_id TEXT NOT NULL,
                    version TEXT NOT NULL,
                    status TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    signature TEXT,
                    author TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    metadata_json TEXT NOT NULL,
                    PRIMARY KEY (skill_id, version)
                )
            """)
            conn.commit()

    def save_skill(self, skill_id: str, version: str, status: str, content_hash: str, 
                   author: str, metadata: Dict[str, Any], signature: Optional[str] = None) -> None:
        """Saves or updates a skill in the registry."""
        metadata_str = json.dumps(metadata, sort_keys=True)
        try:
            with self._get_connection() as conn:
                conn.execute("""
                    INSERT INTO skills (skill_id, version, status, content_hash, signature, author, metadata_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(skill_id, version) DO UPDATE SET
                        status=excluded.status,
                        signature=excluded.signature,
                        metadata_json=excluded.metadata_json
                """, (skill_id, version, status, content_hash, signature, author, metadata_str))
                conn.commit()
        except sqlite3.Error as e:
            raise SkillRegistryError(f"Failed to save skill: {e}")

    def get_skill(self, skill_id: str, version: str) -> Optional[Dict[str, Any]]:
        """Retrieves a specific version of a skill."""
        with self._get_connection() as conn:
            cursor = conn.execute(
                "SELECT * FROM skills WHERE skill_id = ? AND version = ?",
                (skill_id, version)
            )
            row = cursor.fetchone()
            if row:
                return dict(row)
            return None

    def query_skills(self, skill_id: Optional[str] = None, 
                     status: Optional[str] = None) -> List[Dict[str, Any]]:
        """Queries skills by ID or status."""
        query = "SELECT * FROM skills WHERE 1=1"
        params = []
        if skill_id:
            query += " AND skill_id = ?"
            params.append(skill_id)
        if status:
            query += " AND status = ?"
            params.append(status)
            
        with self._get_connection() as conn:
            cursor = conn.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]
