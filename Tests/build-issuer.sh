#!/usr/bin/env bash
# Builds the synthetic issuer of authika-io/authika at one full commit ID.
set -euo pipefail
directory=$1 commit=$2
[[ $commit =~ ^[0-9a-f]{40}$ ]]
git init -q "$directory"
cd "$directory"
git fetch -q --depth 1 https://github.com/authika-io/authika "$commit"
git checkout -q --detach FETCH_HEAD
[[ $(git rev-parse HEAD) == "$commit" ]]
cargo build --locked -p authika-server --example oidc
