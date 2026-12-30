# SecScan AI GitHub Action

Zero-dependency composite GitHub Action that triggers an authorized **SecScan AI** external attack-surface scan, downloads the **OASIS SARIF 2.1.0** security report for **GitHub Code Scanning**, and enforces a configurable severity CI/CD gate.

## Prerequisites

1. Verify domain ownership (`secscan-verify=...` DNS TXT record) in your SecScan AI Dashboard.
2. Create a least-privilege Scoped API Key under **Dashboard → API Keys** with scopes:
   - `scans:trigger`
   - `findings:read` (or `reports:read`)
3. Save the generated key as a GitHub Repository/Environment Secret named `SECSCAN_API_KEY`.

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `api-url` | Yes | — | Base URL of the SecScan AI API (e.g., `https://api.secscan.ai`) |
| `org-id` | Yes | — | Organization UUID |
| `domain-id` | Yes | — | Verified Domain UUID |
| `api-key` | Yes | — | Scoped SecScan API key (`scans:trigger` + `findings:read`) |
| `fail-on-severity` | No | `high` | Threshold that fails the workflow (`critical`, `high`, `medium`, `low`, `none`) |
| `poll-interval-seconds` | No | `5` | Polling interval in seconds while waiting for scan completion |
| `timeout-seconds` | No | `300` | Maximum wait time in seconds before failing with timeout |
| `sarif-output-path` | No | `secscan-results.sarif` | Output path for the downloaded OASIS SARIF 2.1.0 file |

## Outputs

| Output | Description |
|---|---|
| `scan-id` | Triggered scan job UUID |
| `security-score` | Final 0–100 security score |
| `findings-count` | Count of open findings in the SARIF report |
| `sarif-path` | Path to the written SARIF 2.1.0 file |
| `gate-status` | `passed` or `failed` |

## Example Workflow (`.github/workflows/secscan.yml`)

```yaml
name: SecScan AI External Security Gate

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  schedule:
    - cron: "0 4 * * 1" # Weekly Monday 04:00 UTC

permissions:
  contents: read
  security-events: write

jobs:
  secscan-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run SecScan AI External Scan & Gate
        id: secscan
        uses: ./actions/secscan-action
        with:
          api-url: ${{ vars.SECSCAN_API_URL }}
          org-id: ${{ vars.SECSCAN_ORG_ID }}
          domain-id: ${{ vars.SECSCAN_DOMAIN_ID }}
          api-key: ${{ secrets.SECSCAN_API_KEY }}
          fail-on-severity: high
          sarif-output-path: secscan-results.sarif

      - name: Upload SARIF 2.1.0 to GitHub Code Scanning
        if: always() && hashFiles('secscan-results.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.secscan.outputs.sarif-path }}
          category: secscan-ai-easm
```

## Security Guarantees

- **Zero external runtime dependencies**: runs strictly on Python 3.12 standard library.
- **Zero secret exposure**: `api-key` is passed via environment variables (never CLI argv) and scrubbed from stdout, stderr, `$GITHUB_OUTPUT`, and `$GITHUB_STEP_SUMMARY`.
- **Deterministic deduplication**: SARIF results include `partialFingerprints.primaryLocationLineHash` so GitHub Code Scanning deduplicates recurring alerts across pull requests.
