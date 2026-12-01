#!/bin/sh
# Git identity of the release pipeline: commits and tags by Boundgate, SSH-signed with the release
# signing key (secret RELEASE_SIGNING_KEY, a signing key registered on the Boundgate account).
set -eu
: "${RELEASE_SIGNING_KEY:?secret RELEASE_SIGNING_KEY is not set: releases need a signed tag}"
EMAIL=363544201+boundgate@users.noreply.github.com
KEY=${RUNNER_TEMP:-/tmp}/release_signing_key
umask 077
printf '%s\n' "${RELEASE_SIGNING_KEY}" > "${KEY}"
ssh-keygen -y -f "${KEY}" > "${KEY}.pub"
printf '%s namespaces="git" %s\n' "${EMAIL}" "$(cat "${KEY}.pub")" > "${KEY}.allowed"
git config user.name Boundgate
git config user.email "${EMAIL}"
git config gpg.format ssh
git config user.signingkey "${KEY}"
git config gpg.ssh.allowedSignersFile "${KEY}.allowed"
git config commit.gpgsign true
git config tag.gpgsign true
# .github/.gitattributes keeps our issue templates on upstream merges
git config merge.ours.driver true
echo "signing as Boundgate with $(ssh-keygen -l -f "${KEY}.pub" | cut -d' ' -f2)"
