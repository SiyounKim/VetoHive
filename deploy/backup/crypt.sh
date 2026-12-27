#!/usr/bin/env bash
# Encrypts and decrypts backups with GnuPG; nothing else here does (docs/recovery.md, ADR-0024). It reads
# standard input and writes standard output, so that no readable backup is ever on a disk.
#
#   crypt.sh new-keys DIRECTORY                              the keys of a deployment, four files
#   crypt.sh encrypt RECIPIENT SIGNING_KEY < dump > backup
#   crypt.sh decrypt RECOVERY_KEY < backup > dump
#
# There are two key pairs, because two things have to hold:
#   * Whoever gets hold of a backup, or of the server, cannot read what is in it. So the server only has what
#     encrypts (backup_recipient.asc), and the key that decrypts (recovery_key.asc) is kept elsewhere.
#   * Nobody else can make a backup. A dump is a program: restoring one that somebody planted would run their
#     commands as the database's superuser. So each is signed with a key that only the server has
#     (backup_signing_key.asc), and the recovery key's file also says who signs (backup_signer.asc).
set -euo pipefail
umask 077

die() { echo "crypt.sh: $*" >&2; exit 1; }

GNUPGHOME=$(mktemp -d)
export GNUPGHOME
cleanup() {
  gpgconf --kill all >/dev/null 2>&1 || true
  rm -rf "$GNUPGHOME"
}
trap cleanup EXIT

# No questions, no configuration of whoever runs this, and no opinion of GnuPG's on whom to trust: the files
# that are named say it.
gpg() { command gpg --batch --no-tty --quiet --no-options --no-auto-key-locate --trust-model always "$@"; }

# fingerprints --list-keys|--list-secret-keys: of the primary keys in the keyring, one a line.
fingerprints() {
  gpg --with-colons "$1" | awk -F: '$1 == "pub" || $1 == "sec" { wanted = 1 } $1 == "fpr" && wanted { print $10; wanted = 0 }' | sort
}

new_keys() {
  cd "$1"
  local recovery signer
  gpg --passphrase '' --quick-generate-key 'Honeybee recovery' ed25519 cert never
  recovery=$(fingerprints --list-secret-keys)
  gpg --passphrase '' --quick-add-key "$recovery" cv25519 encr never
  gpg --armor --export "$recovery" > backup_recipient.asc
  gpg --passphrase '' --quick-generate-key 'Honeybee backups' ed25519 sign never
  signer=$(fingerprints --list-secret-keys | grep -vx "$recovery")
  gpg --armor --export "$signer" > backup_signer.asc
  gpg --armor --export-secret-keys "$signer" > backup_signing_key.asc
  { gpg --armor --export-secret-keys "$recovery"; cat backup_signer.asc; } > recovery_key.asc
}

encrypt() {
  gpg --import "$2"
  local signer
  signer=$(fingerprints --list-secret-keys)
  [ -n "$signer" ] || die "$2 holds no private key"
  # Not compressed: a dump already is.
  gpg --compress-algo none --local-user "$signer" --recipient-file "$1" --sign --encrypt
}

decrypt() {
  gpg --import "$1"
  local signers signed='' wrong='' report=$GNUPGHOME/report said=$GNUPGHOME/said
  # A key in the file whose private part is not there is one that somebody else signs with: the server.
  signers=$(comm -23 <(fingerprints --list-keys) <(fingerprints --list-secret-keys))
  [ -n "$signers" ] || die "$1 does not say who signs the backups (add backup_signer.asc to it)"
  : > "$report"
  # Two things have to be so, and neither says the other. GnuPG is content with a file that nobody has signed:
  # only the line VALIDSIG of its report says that somebody did. And after a changed byte that report still says
  # DECRYPTION_OKAY: only the exit status tells.
  gpg --status-file "$report" --decrypt 2> "$said" || wrong=yes
  signed=$(awk '$2 == "VALIDSIG" { print $3, $5 }' "$report" | grep -F "$signers") || wrong=yes
  if [ -n "$wrong" ]; then
    cat "$said" >&2
    die "not a whole backup from the server that this recovery key belongs to: do not use what came out"
  fi
  echo "signed on $(date -u -d "@${signed##* }" '+%Y-%m-%d at %H:%M:%S UTC')" >&2
}

command=${1:-}
shift || true
case "$command:$#" in
  new-keys:1) new_keys "$@" ;;
  encrypt:2) encrypt "$@" ;;
  decrypt:1) decrypt "$@" ;;
  *) die "usage: crypt.sh new-keys DIRECTORY | encrypt RECIPIENT SIGNING_KEY | decrypt RECOVERY_KEY" ;;
esac
