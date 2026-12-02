#!/usr/bin/env bash
set -euo pipefail

npm exec --yes --package pnpm@10.32.1 -- pnpm --dir frontend install --frozen-lockfile
VITE_API_URL=/api/v1 VITE_HIDE_DEMO_CREDENTIALS=true npm --prefix frontend run build -- --sourcemap false

mkdir -p public/assets
cp -R frontend/dist/assets/. public/assets/
