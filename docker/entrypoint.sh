#!/bin/sh
set -eu

node scripts/generate-keys.js

exec "$@"
