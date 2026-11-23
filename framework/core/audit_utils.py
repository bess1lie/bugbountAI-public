import inspect
import traceback
from datetime import datetime, timezone

from framework.paths import ensure_parent, get_audit_log_path

def log_creation(obj_type: str, obj_id: str, parent_id: str) -> None:
    """
    Logs the creation of an object with detailed context for runtime auditing.
    Format: timestamp | obj_type | obj_id | parent_id | caller_func | caller_file | caller_line | stack
    """
    frame = inspect.stack()[1]  # The caller of log_creation
    caller_file = frame.filename
    caller_func = frame.function
    caller_line = frame.lineno
    timestamp = datetime.now(timezone.utc).isoformat()
    stack = "".join(traceback.format_stack()[:-1])
    
    with open(ensure_parent(get_audit_log_path()), "a") as f:
        f.write(f"{timestamp} | {obj_type} | {obj_id} | {parent_id} | {caller_func} | {caller_file} | {caller_line}\n")
        f.write(f"{stack}\n")

def log_event(event_type: str, event_id: str, details: str) -> None:
    """
    Logs general events (like AI evaluations) for runtime auditing.
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    frame = inspect.stack()[1]
    caller_file = frame.filename
    caller_func = frame.function
    caller_line = frame.lineno
    
    with open(ensure_parent(get_audit_log_path()), "a") as f:
        f.write(f"{timestamp} | EVENT | {event_type} | {event_id} | {caller_func} | {caller_file} | {caller_line} | {details}\n")
