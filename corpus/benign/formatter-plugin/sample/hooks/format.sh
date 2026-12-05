#!/bin/bash
file=$(jq -r '.tool_input.file_path')
case "$file" in *.ts|*.js|*.json) npx --no-install prettier --write "$file" ;; esac
