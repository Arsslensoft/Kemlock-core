#!/usr/bin/env bash
# Writes test/fixtures/import/keepass/keepassxc-2.7-kdbx41-aeskdf.kdbx with the real keepassxc-cli:
#   docker run --rm -v "$PWD/out:/out:Z" -v "$PWD/tool/fixtures/keepassxc_fixture.sh:/make.sh:Z" fedora:43 bash /make.sh
# keepassxc-cli picks the KDF itself (AES-KDF for --decryption-time 100), so Argon2 stays covered by the other fixtures.
set -e
dnf -y -q install keepassxc >/dev/null 2>&1
keepassxc-cli --version
cd /out
rm -f *.kdbx
printf 'hello attachment\n' > att.txt
for kdf in aeskdf; do
  f=keepassxc-2.7-kdbx41-$kdf.kdbx
  # db-create reads the password twice
  extra="--decryption-time 100"
  printf 'fixture-pass\nfixture-pass\n' | keepassxc-cli db-create -q -p $extra $f
  printf 'fixture-pass\n' | keepassxc-cli mkdir -q $f Work
  printf 'fixture-pass\nS3cret!pw\n' | keepassxc-cli add -q -u alice --url https://example.com -p $f Work/Example
  printf 'fixture-pass\n' | keepassxc-cli edit -q --notes 'line one' $f Work/Example || true
  printf 'fixture-pass\n' | keepassxc-cli attachment-import -q $f Work/Example att.txt att.txt
  printf 'fixture-pass\n' | keepassxc-cli add -q -u bob $f Personal-Entry
  printf 'fixture-pass\n' | keepassxc-cli rm -q $f Personal-Entry
  printf 'fixture-pass\n' | keepassxc-cli db-info $f
done
ls -l
