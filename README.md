# CyberShield | SOC Incident Management Lab

**Portfolio release v0.1.0 — synthetic local prototype, not production-ready.**

CyberShield demonstrates security operations workflows, role-based access, incident lifecycle management and durable investigation-note processing. It was developed with PHP 8.4, MySQL 8.4, PDO, JavaScript, CSS and PowerShell on a Windows local lab. All cases and accounts used in demonstrations are synthetic.

## Try the portable demonstration

Open `analytics/public/preview.html` in a browser for a static dashboard with case filtering, severity/status charts, analyst workload and aggregate JSON export. No database or credentials are needed.

For a session-only interactive PHP demo, from the repository root in PowerShell (PHP must be on PATH):

```powershell
$env:CYBERSHIELD_DEMO_CODE = (php -r 'echo bin2hex(random_bytes(24));')
Write-Host "Local demo code: $env:CYBERSHIELD_DEMO_CODE"
php -S 127.0.0.1:8088 -t demo/public
```

Open http://127.0.0.1:8088 in your own browser, enter the generated temporary code and select a synthetic role. Use only synthetic notes. Stop with Ctrl+C, then remove the environment variable with `Remove-Item Env:CYBERSHIELD_DEMO_CODE`. Do not share the code or expose the development server to a network. Demo roles are selectable, data resets on sign-out, and the demo is **not** the authenticated MySQL application.

## Architecture and security highlights

- Account-based authentication and server-resolved authorization in the integrated local lab.
- Normalized incident records, assignment management, investigation notes and timeline events.
- PDO transactions, authorization guards, version checks and atomic rollback.
- Durable request ledger, HMAC request verification and transactional outbox for the note operation.
- Windows DPAPI key persistence and idempotent note replay across two server processes.
- Dashboard analytics and aggregate-only report export.

## Run included portable tests

From the repository root:

```text
php demo/tests.php
php reference/composition_tests.php
node analytics/analytics_tests.js
```

Expected: 12 domain checks, 27 composition contract checks and 12 analytics checks. The contract suite uses test doubles, not live MySQL.

## What is included

- `demo/`: standalone session-only synthetic prototype.
- `analytics/`: standalone static dashboard and analytics tests.
- `reference/`: selected normalized application adapters and contract tests from the later lab; not a standalone production backend. Existing secure kernel dependencies and environment-specific connection factory are not bundled.
- `docs/`: architecture, reported local lab validation, limitations and portfolio/CV wording.

The complete local integration lab is not distributed here. This package contains no database dump, runtime keys, encrypted credentials, raw terminal logs, or machine-specific provisioning scripts. Local validation results in the documentation are reported from the project owner's terminal outputs and are not reproduced by the portable demo.

## Status

The local lab passed the selected final read-only review. Incident mutations other than durable note creation were disabled in the final note-enabled test configuration. The final outbox contains two pending deliveries; integrated delivery remains incomplete. Production deployment, full ledger coverage, permanent write launcher, and historical key recovery are not claimed.
