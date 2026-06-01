"""
Schema Versioning and Migration System.
Handles structured migrations for both SQLite and PostgreSQL backends.
"""
import logging
import sqlite3
import psycopg2
from typing import List, Optional
from dataclasses import dataclass
from enum import Enum

logger = logging.getLogger(__name__)

class BackendType(Enum):
    SQLITE = "sqlite"
    POSTGRES = "postgres"

@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    up_sqlite: str
    up_postgres: str
    down_sqlite: Optional[str] = None
    down_postgres: Optional[str] = None

# Built-in migrations definitions
MIGRATIONS: List[Migration] = [
    Migration(
        version=1,
        name="initial_schema",
        up_sqlite="""
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                category TEXT NOT NULL,
                resource TEXT NOT NULL,
                action TEXT NOT NULL,
                payload TEXT NOT NULL,
                parent_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                signature TEXT NOT NULL
            );
        """,
        up_postgres="""
            CREATE TABLE IF NOT EXISTS audit_events (
                id SERIAL PRIMARY KEY,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                category TEXT NOT NULL,
                resource TEXT NOT NULL,
                action TEXT NOT NULL,
                payload JSONB NOT NULL,
                parent_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                signature TEXT NOT NULL
            );
        """
    ),
    Migration(
        version=2,
        name="enforce_append_only",
        up_sqlite="""
            CREATE TRIGGER IF NOT EXISTS prevent_update_audit_events
            BEFORE UPDATE ON audit_events
            BEGIN 
                SELECT RAISE(ABORT, 'Updates are not allowed on audit_events'); 
            END;
            
            CREATE TRIGGER IF NOT EXISTS prevent_delete_audit_events
            BEFORE DELETE ON audit_events
            BEGIN 
                SELECT RAISE(ABORT, 'Deletions are not allowed on audit_events'); 
            END;
        """,
        up_postgres="""
            CREATE OR REPLACE FUNCTION prevent_audit_modifications()
            RETURNS trigger AS $$
            BEGIN 
                RAISE EXCEPTION 'Modifications to audit_events are not allowed'; 
            END;
            $$ LANGUAGE plpgsql;

            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'prevent_update_audit_events') THEN
                    CREATE TRIGGER prevent_update_audit_events 
                    BEFORE UPDATE ON audit_events
                    FOR EACH ROW EXECUTE FUNCTION prevent_audit_modifications();
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'prevent_delete_audit_events') THEN
                    CREATE TRIGGER prevent_delete_audit_events 
                    BEFORE DELETE ON audit_events
                    FOR EACH ROW EXECUTE FUNCTION prevent_audit_modifications();
                END IF;
            END $$;
        """
    )
]

class MigrationManager:
    """Manages database schema migrations for both backends."""
    
    def __init__(self, connection_string: str, backend_type: BackendType):
        self.connection_string = connection_string
        self.backend = backend_type

    def _get_sqlite_conn(self):
        return sqlite3.connect(self.connection_string)
        
    def _get_postgres_conn(self):
        return psycopg2.connect(self.connection_string)

    def _init_migrations_table(self) -> None:
        """Create the schema_migrations table if it doesn't exist."""
        if self.backend == BackendType.SQLITE:
            with self._get_sqlite_conn() as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version INTEGER PRIMARY KEY,
                        name TEXT NOT NULL,
                        applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
        else:
            with self._get_postgres_conn() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        CREATE TABLE IF NOT EXISTS schema_migrations (
                            version INTEGER PRIMARY KEY,
                            name TEXT NOT NULL,
                            applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                        )
                    """)
                conn.commit()

    def get_current_version(self) -> int:
        """Retrieve the current database schema version."""
        self._init_migrations_table()
        
        if self.backend == BackendType.SQLITE:
            with self._get_sqlite_conn() as conn:
                cursor = conn.execute("SELECT MAX(version) FROM schema_migrations")
                row = cursor.fetchone()
                return row[0] if row and row[0] is not None else 0
        else:
            with self._get_postgres_conn() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("SELECT MAX(version) FROM schema_migrations")
                    row = cursor.fetchone()
                    return row[0] if row and row[0] is not None else 0

    def apply_migrations(self, target_version: Optional[int] = None) -> None:
        """Apply all pending migrations up to target_version."""
        current_version = self.get_current_version()
        
        sorted_migrations = sorted(MIGRATIONS, key=lambda m: m.version)
        
        for migration in sorted_migrations:
            if target_version is not None and migration.version > target_version:
                break
                
            if migration.version > current_version:
                logger.info(f"Applying migration {migration.version}: {migration.name}")
                self._apply_single(migration)

    def _apply_single(self, migration: Migration) -> None:
        """Apply a single migration to the database."""
        if self.backend == BackendType.SQLITE:
            with self._get_sqlite_conn() as conn:
                # sqlite module executes multiple statements via executescript
                conn.executescript(migration.up_sqlite)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name) VALUES (?, ?)",
                    (migration.version, migration.name)
                )
        else:
            with self._get_postgres_conn() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(migration.up_postgres)
                    cursor.execute(
                        "INSERT INTO schema_migrations (version, name) VALUES (%s, %s)",
                        (migration.version, migration.name)
                    )
                conn.commit()
