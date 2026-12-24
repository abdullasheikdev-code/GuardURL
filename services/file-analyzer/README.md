# GuardURL File & Attachment Intelligence (`services/file-analyzer`)

- **Owner Phase:** Competitive Upgrade Phase 7
- **Tech Stack:** Python 3.11, `pypdf`, `oletools`, `pefile` (pure static analysis only; files/macros are never executed)
- **Safety Controls:** 25 MB input ceiling, ZIP-bomb uncompressed-size & expansion-ratio guards, magic-byte MIME identification, and embedded URL extraction correlated back into GuardURL's URL threat scanner.
