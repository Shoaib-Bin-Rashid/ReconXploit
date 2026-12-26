# ReconXploit dashboard (unfinished prototype)

A Next.js 16 / React 19 / Tailwind CSS dashboard for the ReconXploit API.

**It does not build from this repository.** The components import an API
client and shared types from `src/lib/api.ts` and `src/lib/types.ts`, and the
project needs a `tsconfig.json` (for the `@/` path alias); none of these were
committed. Several components also read response fields the API does not return
(for example `overview.live_hosts`, where the API returns `total_live_hosts`).

It is kept as a starting point and is not built, linted or tested in CI. The
API it was written against is documented by the backend at `/docs`.
