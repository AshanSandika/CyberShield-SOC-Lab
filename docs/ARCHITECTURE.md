# Architecture

## Integrated local lab (not the portable demo)

```mermaid
flowchart TD
    A[SOC dashboard] --> B[REST routes and session controls]
    B --> C[Server-resolved RBAC]
    C --> D[Normalized read adapter]
    C --> E[Fixed-operation kernel bridge]
    E --> F[Secure incident service kernels]
    E --> G[Durable note service]
    D --> H[(MySQL normalized schema)]
    F --> H
    G --> H
    K[DPAPI protected k2 key] --> G
    H --> I[Request ledger and event outbox]
    I -. separate lab validated; integrated delivery pending .-> J[Publisher and durable inbox]
```

The selected final note-enabled configuration permits note writes only; lifecycle, assignment, termination, severity and close routes are disabled. Those operations passed earlier live composition tests. The read-only dashboard uses a separate restricted account. Login-rate metadata may be updated in read-only dashboard mode.

## Note transaction

Current authorization and incident locking precede request lookup. A versioned HMAC verifies the request's content and identity. New requests create the note, linked timeline entry, request result and outbox entry within one owned transaction. Matching replay returns the stored result. A conflicting request is rejected. Missing historical keys fail closed; the old k1 key was not recovered. The k2 key was persisted using current-user DPAPI and validated across separate PHP server processes.

## Boundaries

The synthetic local lab uses loopback-only web servers, TLS-protected MySQL connections and restricted accounts. The portable demo in this repository is deliberately independent of that database. It has session-only state and selectable synthetic roles, not production authentication. No real SOC telemetry, SIEM ingestion or external broker is connected.
