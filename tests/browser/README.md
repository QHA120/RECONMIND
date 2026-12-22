# RECONMIND browser regression tests

These tests run the real dashboard in installed Google Chrome using Playwright.
The local test server is forced into `local` mode and uses a temporary SQLite
file that is deleted when the server exits. The server disables `python-dotenv`
and removes known AI/cloud credential variables before importing the API.

## Setup

From the repository root:

```bash
npm install --save-dev @playwright/test
```

Google Chrome must be installed. The project config uses Playwright's `chrome`
channel and does not download another browser.

## Run

```bash
npm run test:e2e
```

For a visible browser:

```bash
npm run test:e2e:headed
```

If the Python interpreter is not at `.venv/bin/python`, set
`RECONMIND_TEST_PYTHON` to its path. The test server binds only to
`127.0.0.1` on port `18765` by default. To use another port, set
`RECONMIND_BROWSER_TEST_PORT` consistently for the Playwright process.

The test harness does not use the normal RECONMIND database, cloud mode,
Supabase, OpenRouter, Gemini, or external AI requests. Do not change these
isolation settings to point tests at production data.
