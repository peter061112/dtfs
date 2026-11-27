# DTFS Web UI

React + TypeScript + MUI web client served by `dtfs-server` (`web_dir` config
option). See [DESIGN.md](DESIGN.md) for UI layout and component conventions.

## Development

Requires Node.js 22+ and `pnpm`:

```bash
pnpm install
pnpm dev      # Vite dev server (proxies API requests to http://127.0.0.1:8080)
pnpm build    # TypeScript check + production bundle in dist/
pnpm test     # Vitest unit tests
```

## Features

- Session authentication, directory browsing, file preview, rename, clone,
  unlink, and ACL inspection
- Resumable chunked uploads (1 MiB fixed parts with incremental SHA-256
  verification via `expected_digest`)
- Short-lived streaming download tickets (`/api/v1/download?ticket=...`)
- Snapshot creation, listing, deletion, and clone-based restore
