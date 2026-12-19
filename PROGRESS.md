# Development record

- Started from an empty repository. Selected a single FastAPI process with SQLite WAL, React/TypeScript and a local Docker volume to minimize deployment steps and avoid database secrets. PostgreSQL is a future scale-out option.
- Pinned Fibratus v3.1.1 for review. Preserve local evaluation in detection mode. Use per-endpoint HTTPS Basic authentication because upstream masks password fields in configuration logs.
- Windows and external SIEM verification remain outstanding.
