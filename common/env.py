"""The one rule for what environment TIP runs in.

Development conveniences (open API, default dashboard passwords, local and mock
data fallback) need an explicit ``APP_ENV=development``. Unset, empty or any other
value means production: fail closed.
"""

import os


def is_development() -> bool:
    return os.getenv("APP_ENV", "").strip().lower() == "development"
