"""Short-lived local-mode server with a disposable SQLite database for Playwright."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

# Disable python-dotenv before importing the API module. Browser tests must not
# inherit keys from the developer's .env file or initialize cloud services.
os.environ["PYTHON_DOTENV_DISABLED"] = "1"
os.environ["RECONMIND_MODE"] = "local"
for secret_name in (
    "OPENROUTER_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "SUPABASE_URL",
    "SUPABASE_ANON_KEY",
    "SUPABASE_PUBLISHABLE_KEY",
    "SUPABASE_SERVICE_ROLE_KEY",
    "DATABASE_URL",
    "RECONMIND_DATABASE_URL",
    "RECONMIND_SESSION_ENCRYPTION_KEY",
    "RECONMIND_TOKEN_ENCRYPTION_KEY",
):
    os.environ.pop(secret_name, None)

# Import after removing inherited secrets: the API module loads application configuration.
import uvicorn  # noqa: E402
from reconmind.api import create_app  # noqa: E402


def main() -> None:
    port = int(os.environ.get("RECONMIND_BROWSER_TEST_PORT", "18765"))
    if not 1024 <= port <= 65535:
        raise SystemExit("Browser-test server port must be between 1024 and 65535.")

    # The directory and SQLite file are deleted when this process exits.
    with tempfile.TemporaryDirectory(prefix="reconmind-playwright-") as temporary_data:
        database_path = Path(temporary_data) / "browser-tests.sqlite3"
        app = create_app(
            database_path=database_path,
            web_dir=ROOT / "web",
            mode="local",
        )
        uvicorn.run(
            app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            access_log=False,
        )


if __name__ == "__main__":
    main()
