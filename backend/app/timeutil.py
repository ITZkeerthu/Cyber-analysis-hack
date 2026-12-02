"""Time helpers shared across the backend."""
from datetime import datetime, timezone


def utc_now() -> datetime:
    """Current UTC time as a naive datetime.

    Drop-in replacement for ``datetime.utcnow()``, which is deprecated since
    Python 3.12. The result stays naive so it compares cleanly with the naive
    values already stored in the database's DateTime columns.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)
