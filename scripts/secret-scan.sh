#!/bin/sh
set -eu

pattern='-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9]{32,}'

if git grep -nE -e "$pattern" -- . \
    ':(exclude)scripts/secret-scan.sh' \
    ':(exclude)target/**'; then
    echo "secret scan found credential-shaped material" >&2
    exit 1
fi

echo "secret scan passed"
