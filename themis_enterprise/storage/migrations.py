"""
Schema Versioning and Migration System.
Handles structured migrations for both SQLite and PostgreSQL backends.
"""
import logging
import sqlite3
import asyncpg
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
            CREATE SEQUENCE IF NOT EXISTS audit_log_seq START WITH 1;

            CREATE TABLE IF NOT EXISTS audit_log (
                id BIGSERIAL PRIMARY KEY,
                event_id UUID UNIQUE NOT NULL DEFAULT gen_random_uuid(),
                sequence BIGINT UNIQUE NOT NULL DEFAULT nextval('audit_log_seq'),
                timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                category VARCHAR(50) NOT NULL,
                actor VARCHAR(255) NOT NULL,
                action VARCHAR(255) NOT NULL,
                resource VARCHAR(255) NOT NULL,
                details JSONB NOT NULL DEFAULT '{}',
                result VARCHAR(50) NOT NULL DEFAULT 'success',
                rationale TEXT,
                compliance_check VARCHAR(255),
                regulation VARCHAR(255),
                content_hash VARCHAR(64) NOT NULL UNIQUE,
                parent_hash VARCHAR(64),
                signature VARCHAR(256) NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE INDEX IF NOT EXISTS idx_audit_log_actor ON audit_log(actor);
            CREATE INDEX IF NOT EXISTS idx_audit_log_category ON audit_log(category);
            CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp);
            CREATE INDEX IF NOT EXISTS idx_audit_log_resource ON audit_log(resource);
            CREATE INDEX IF NOT EXISTS idx_audit_log_sequence ON audit_log(sequence);

            CREATE TABLE IF NOT EXISTS skill_versions (
                id BIGSERIAL PRIMARY KEY,
                skill_id VARCHAR(255) NOT NULL,
                version INTEGER NOT NULL,
                content TEXT NOT NULL,
                created_by VARCHAR(255) NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                approval_status VARCHAR(50) NOT NULL DEFAULT 'draft',
                approved_by VARCHAR(255),
                approved_at TIMESTAMPTZ,
                rejection_reason TEXT,
                content_hash VARCHAR(64) NOT NULL,
                signature VARCHAR(256),
                UNIQUE(skill_id, version)
            );

            CREATE INDEX IF NOT EXISTS idx_skill_versions_skill_id ON skill_versions(skill_id);
            CREATE INDEX IF NOT EXISTS idx_skill_versions_status ON skill_versions(approval_status);

            CREATE TABLE IF NOT EXISTS roles (
                id BIGSERIAL PRIMARY KEY,
                name VARCHAR(255) UNIQUE NOT NULL,
                description TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS role_permissions (
                id BIGSERIAL PRIMARY KEY,
                role_id BIGINT NOT NULL REFERENCES roles(id),
                permission VARCHAR(255) NOT NULL,
                UNIQUE(role_id, permission)
            );

            CREATE TABLE IF NOT EXISTS user_roles (
                id BIGSERIAL PRIMARY KEY,
                user_id VARCHAR(255) NOT NULL,
                role_id BIGINT NOT NULL REFERENCES roles(id),
                assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE(user_id, role_id)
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
            CREATE OR REPLACE FUNCTION prevent_audit_log_update() RETURNS TRIGGER AS $$
            BEGIN
                IF TG_OP = 'UPDATE' THEN
                    RAISE EXCEPTION 'Audit log is immutable - updates not allowed';
                ELSIF TG_OP = 'DELETE' THEN
                    RAISE EXCEPTION 'Audit log is immutable - deletes not allowed';
                END IF;
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;

            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'audit_log_immutable') THEN
                    CREATE TRIGGER audit_log_immutable
                    BEFORE UPDATE OR DELETE ON audit_log
                    FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_update();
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
        
    async def _get_postgres_conn(self) -> asyncpg.Connection:
        return await asyncpg.connect(self.connection_string)

    async def _init_migrations_table(self) -> None:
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
            conn = await self._get_postgres_conn()
            try:
                await conn.execute("""
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version INTEGER PRIMARY KEY,
                        name TEXT NOT NULL,
                        applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
            except Exception as e:
                logger.error(f"Failed to initialize PostgreSQL migrations table: {e}")
                raise
            finally:
                await conn.close()

    async def get_current_version(self) -> int:
        """Retrieve the current database schema version."""
        await self._init_migrations_table()
        
        if self.backend == BackendType.SQLITE:
            with self._get_sqlite_conn() as conn:
                cursor = conn.execute("SELECT MAX(version) FROM schema_migrations")
                row = cursor.fetchone()
                return row[0] if row and row[0] is not None else 0
        else:
            conn = await self._get_postgres_conn()
            try:
                val = await conn.fetchval("SELECT MAX(version) FROM schema_migrations")
                return val if val is not None else 0
            except Exception as e:
                logger.error(f"Failed to query PostgreSQL schema version: {e}")
                raise
            finally:
                await conn.close()

    async def apply_migrations(self, target_version: Optional[int] = None) -> None:
        """Apply all pending migrations up to target_version."""
        current_version = await self.get_current_version()
        
        sorted_migrations = sorted(MIGRATIONS, key=lambda m: m.version)
        
        for migration in sorted_migrations:
            if target_version is not None and migration.version > target_version:
                break
                
            if migration.version > current_version:
                logger.info(f"Applying migration {migration.version}: {migration.name}")
                await self._apply_single(migration)

    async def _apply_single(self, migration: Migration) -> None:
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
            conn = await self._get_postgres_conn()
            try:
                async with conn.transaction():
                    await conn.execute(migration.up_postgres)
                    await conn.execute(
                        "INSERT INTO schema_migrations (version, name) VALUES ($1, $2)",
                        migration.version, migration.name
                    )
            except Exception as e:
                logger.error(f"Failed to apply migration {migration.version}: {e}")
                raise
            finally:
                await conn.close()
