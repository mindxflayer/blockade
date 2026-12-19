import structlog

from typing import Set, Any

logger = structlog.get_logger()

_taint_store: Set[str] = set()


def clear_taint():
    _taint_store.clear()


def mark_tainted(data: Any, source: str) -> None:
    if isinstance(data, str):
        if len(data) > 20:
            _taint_store.add(data)
            logger.info("Marked string as tainted", source=source, length=len(data))
    elif isinstance(data, dict):
        for v in data.values():
            mark_tainted(v, source)
    elif isinstance(data, list):
        for item in data:
            mark_tainted(item, source)


def _iter_strings(data: Any):
    if isinstance(data, str):
        yield data
    elif isinstance(data, dict):
        for v in data.values():
            yield from _iter_strings(v)
    elif isinstance(data, list):
        for item in data:
            yield from _iter_strings(item)


def check_taint(arguments: Any) -> bool:
    if not _taint_store:
        return False
    arg_str = "\n".join(_iter_strings(arguments))
    return any(tainted in arg_str for tainted in _taint_store)
