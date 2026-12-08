# Selected local lab validation evidence

Source: project owner's reported terminal outputs and browser checks, December 8, 2026. These are historical selected tests, not an independent audit or a single comprehensive suite. Repeated regression runs are not counted as distinct capabilities.

| Workload | Reported result | Scope |
|---|---|---|
| 01-B4 | 13/13 | Seven positive services and six selected security tests; rollback, concurrent writes and observer denial |
| 02-A / 02-B | 16/16 / 12/12 | Ledger model and isolated live adapter |
| 02-C | 8/8 model; 9/9 live | Separate local publisher and durable inbox |
| 02-D / 02-E | 13/13 / 12/12 | Note integration model and live MySQL |
| 03-B | 15/15 auth; 12/12 domain | Offline candidate |
| 03-C | 14/14 | Live HTTP persistent JSON storage adapter |
| 03-D / 03-E1 | 22/22 each | Offline bridge and composition contracts |
| 03-E2 | 20/20 | Normalized live HTTP and six bridged operations |
| 04-A / 04-B1 | 12/12 analytics | Static dashboard and actual read-only metadata snapshot |
| 04-B2 | 22/22 contracts; launcher smoke passed | Authenticated read-only dashboard and controlled shutdown |
| 05-A | 8/8 model; continuity passed | DPAPI setup and subsequent VERIFY |
| 05-B | 27/27 contracts; 22/22 HTTP | Two PHP server processes; one new durable note and zero replay delta; 33 selected historical fingerprints preserved |
| 05-C | 27/27 composition; 12/12 analytics | Final read-only review; 15 web files and 189 replay dependencies pinned |

## Final selected state (05-C)

4 incidents, 3 notes, 21 timeline events, 2 ledger records, 2 outbox events, 0 pending ledger requests, 2 pending deliveries, 3/3 application accounts locked, 0 active runtime sessions, 0 database writes during review. Production ready: false.

## Remaining work

- Full ledger coverage across all incident mutations; final write configuration allows note creation only.
- Integrated outbox delivery (the separate publisher lab passed, but the two composed-app deliveries are pending).
- Historical k1 recovery is unavailable; replay fails closed.
- Permanent write-enabled launcher, full effective privilege review, production HTTPS, operational monitoring, deployment and exhaustive security testing.
- No performance, compliance certification, real SOC incident response or production-readiness claims.
