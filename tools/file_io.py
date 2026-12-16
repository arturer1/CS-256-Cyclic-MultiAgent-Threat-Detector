"""Bounded retries of atomic replacement for Windows access/sharing failures."""
import time
from pathlib import Path

VERSION='atomic_replace_retry_v1'
ATTEMPTS=8
DELAYS=(.025,.05,.1,.2,.25,.25,.25)


def policy():
    return {'version':VERSION,'maximum_replace_attempts':ATTEMPTS,'backoff_seconds':list(DELAYS),
        'retry_winerrors':[5,32,33],'scope':'Retry the same staged bytes only. Never rerun a model, truncate the old artifact, change permissions or hide permanent failure. On exhaustion the last valid destination and staged file are retained.'}


def replace_checkpoint(staged,destination):
    staged=Path(staged);destination=Path(destination)
    for attempt in range(ATTEMPTS):
        try:
            staged.replace(destination)
            return
        except PermissionError as error:
            if getattr(error,'winerror',None) not in (5,32,33) or attempt==ATTEMPTS-1:raise
            time.sleep(DELAYS[attempt])
