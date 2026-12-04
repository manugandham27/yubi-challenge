"""SQLAlchemy engine and session lifecycle management."""

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from voxguard.database.models import Base


class DatabaseManager:
    """Manages SQLAlchemy Engine and Sessions for SQLite or PostgreSQL."""

    def __init__(
        self,
        database_url: str,
        pool_size: int = 10,
        max_overflow: int = 20,
    ) -> None:
        self.database_url = database_url
        self.is_sqlite = database_url.startswith("sqlite")

        if self.is_sqlite:
            self.engine: Engine = create_engine(
                database_url,
                connect_args={"check_same_thread": False, "timeout": 15.0},
                future=True,
            )

            @event.listens_for(self.engine, "connect")
            def _set_sqlite_pragmas(dbapi_conn, _connection_record) -> None:
                cursor = dbapi_conn.cursor()
                cursor.execute("PRAGMA journal_mode=WAL;")
                cursor.execute("PRAGMA synchronous=NORMAL;")
                cursor.execute("PRAGMA busy_timeout=10000;")
                cursor.execute("PRAGMA foreign_keys=ON;")
                cursor.close()
        else:
            self.engine = create_engine(
                database_url,
                pool_size=pool_size,
                max_overflow=max_overflow,
                pool_pre_ping=True,
                future=True,
            )

        self.session_factory = sessionmaker(
            bind=self.engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )

    def create_schema(self) -> None:
        """Create tables if they do not exist (used in local/test bootstrap)."""
        Base.metadata.create_all(bind=self.engine)

    @contextmanager
    def session(self) -> Iterator[Session]:
        """Provide a transactional SQLAlchemy session."""
        sess = self.session_factory()
        try:
            yield sess
            sess.commit()
        except Exception:
            sess.rollback()
            raise
        finally:
            sess.close()

    def healthcheck(self) -> bool:
        """Verify database connectivity."""
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return True
        except Exception:
            return False

    def dispose(self) -> None:
        """Dispose engine connection pool."""
        self.engine.dispose()
