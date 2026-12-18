#!/usr/bin/env bash
#
# Back up the Skerry database from outside the container.
#
#   scripts/backup.sh                  write a backup to ~/backups
#   scripts/backup.sh --dest DIR       write it somewhere else
#   scripts/backup.sh --keep DAYS      afterward, delete this tool's backups
#                                      in the destination older than DAYS
#   scripts/backup.sh --quiet          print nothing unless something fails
#
# Run on the Docker host, from anywhere, as a user who can run docker.
# Under sudo, ~/backups means the home of the user who ran sudo, and the
# file is handed back to that user.
#
# The copy is taken with SQLite's backup API inside the container, so it is
# consistent even while the app is writing. A plain cp of the live file is
# not. The copy is integrity-checked before it is kept. It holds password
# hashes and every stored finding, so it is written mode 600 in a folder
# only its owner can open. Restoring it needs the same SECRET_KEY: keep
# .env backed up too, somewhere else (ADMIN_GUIDE.md section 9).
#
# Exits non-zero on any failure, so cron mail or a monitor can catch it.

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAMP="$(date +%Y%m%d_%H%M%S)"
PREFIX="skerry_"

DEST=""
KEEP_DAYS=""
QUIET=0

usage() { sed -n '3,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

say()  { ((QUIET)) || printf '%s  %s\n' "$(date +%H:%M:%S)" "$*"; }
warn() { printf '%s  WARNING: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { printf '%s  BACKUP FAILED: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }

while (($#)); do
    case "$1" in
        --dest)     DEST="${2:-}"; shift; [[ -n "$DEST" ]] || { usage; exit 2; } ;;
        --keep)     KEEP_DAYS="${2:-}"; shift
                    [[ "$KEEP_DAYS" =~ ^[1-9][0-9]*$ ]] \
                        || die "--keep takes a whole number of days, 1 or more." ;;
        --quiet|-q) QUIET=1 ;;
        -h|--help)  usage; exit 0 ;;
        *)          usage; exit 2 ;;
    esac
    shift
done

# --- Where the backup goes ------------------------------------------------------
# Under sudo, $HOME is root's. The person typing expects their own ~/backups.
OWNER=""
if [[ "$(id -u)" == "0" && -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
    OWNER="$SUDO_USER"
    USER_HOME="$(eval echo "~$SUDO_USER")"
else
    USER_HOME="$HOME"
fi
DEST="${DEST:-$USER_HOME/backups}"

TMP_IN_CONTAINER=""
PARTIAL=""
cleanup() {
    if [[ -n "$PARTIAL" ]]; then rm -f "$PARTIAL"; fi
    if [[ -n "$TMP_IN_CONTAINER" ]]; then
        docker compose exec -T web rm -f "$TMP_IN_CONTAINER" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT
trap 'die "command failed at line $LINENO: $BASH_COMMAND"' ERR

# --- Helpers (same reading of .env and compose as scripts/upgrade.sh) -----------
env_get() {
    [[ -f "$ROOT/.env" ]] || return 0
    sed -n "s/^${1}=//p" "$ROOT/.env" | tail -n 1 | tr -d '\r' \
        | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}
cid_of()      { docker compose ps -a -q "$1" 2>/dev/null | head -n 1; }
running_cid() { docker compose ps -q "$1" 2>/dev/null | head -n 1; }

# Runs inside the container. Backs up, checks the copy, prints "ok <tables>".
PY_BACKUP='
import os, sqlite3, sys
src, dst = sys.argv[1], sys.argv[2]
if not os.path.exists(src):
    sys.exit("database not found: " + src)
try:
    s = sqlite3.connect(src, timeout=120)
    d = sqlite3.connect(dst)
    s.backup(d)
    s.close()
    check = d.execute("PRAGMA integrity_check").fetchone()[0]
    tables = d.execute("SELECT count(*) FROM sqlite_master WHERE type = ?", ("table",)).fetchone()[0]
    d.close()
except sqlite3.Error as exc:
    sys.exit("SQLite refused the copy (" + str(exc) + "). The live database may be damaged. "
             "Keep your existing backups; do not let them rotate out.")
os.chmod(dst, 0o600)
uid = os.environ.get("BACKUP_UID")
if uid:
    os.chown(dst, int(uid), int(os.environ["BACKUP_GID"]))
if check != "ok" or tables == 0:
    sys.exit("the copy failed its integrity check: " + str(check))
print(check, tables)
'

# --- Preflight -------------------------------------------------------------------
cd "$ROOT"
[[ -f docker-compose.yml ]] || die "no docker-compose.yml in $ROOT."
command -v docker >/dev/null 2>&1 || die "docker is not installed or not on PATH."
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 ('docker compose') is not available."
docker info >/dev/null 2>&1 \
    || die "cannot reach the Docker daemon. Run as a user in the docker group, or with sudo."

url="$(env_get DATABASE_URL)"
url="${url:-sqlite:////app/data/risk_register.db}"
case "$url" in
    sqlite:////app/data/*) DB_CPATH="${url#sqlite:///}" ;;
    *) die "DATABASE_URL is '$url'. This tool backs up SQLite under /app/data only." ;;
esac
DB_NAME="$(basename "$DB_CPATH" .db)"

WEB_CID="$(cid_of web)"
[[ -n "$WEB_CID" ]] || die "no Skerry web container exists in $ROOT. Is this the install folder?"

# --- Destination ---------------------------------------------------------------------
umask 077
mkdir -p "$DEST" || die "cannot create $DEST."
chmod 700 "$DEST" 2>/dev/null || warn "could not set $DEST to mode 700; check who else can read it."
[[ -w "$DEST" ]] || die "cannot write to $DEST."

FINAL="$DEST/${PREFIX}${DB_NAME}_${STAMP}.db"
PARTIAL="$FINAL.partial"
[[ ! -e "$FINAL" ]] || die "$FINAL already exists."

# --- Take the copy -----------------------------------------------------------------
if [[ -n "$(running_cid web)" ]]; then
    # Running: back up through the app's own container, then copy it out.
    TMP_IN_CONTAINER="/tmp/skerry-backup-$STAMP-$$.db"
    result="$(docker compose exec -T web python3 -c "$PY_BACKUP" "$DB_CPATH" "$TMP_IN_CONTAINER" 2>&1 | tr -d '\r')" \
        || die "${result:-the backup command gave no output}"
    docker cp "$WEB_CID:$TMP_IN_CONTAINER" "$PARTIAL" >/dev/null \
        || die "could not copy the backup out of the container."
    how="from the running container"
else
    # Stopped: nothing is writing. Use the same image against the same data
    # folder. Read-write, like upgrade.sh, so a journal left by a crash is
    # rolled back rather than refused. The container runs as root; the file
    # is handed to the host user before it leaves.
    image="$(docker inspect -f '{{.Image}}' "$WEB_CID")"
    data_src="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/app/data"}}{{.Source}}{{end}}{{end}}' "$WEB_CID")"
    data_src="${data_src:-$ROOT/data}"
    result="$(docker run --rm --network none --entrypoint python3 \
                -e BACKUP_UID="$(id -u)" -e BACKUP_GID="$(id -g)" \
                -v "$data_src:/app/data" -v "$DEST:/backup" \
                "$image" -c "$PY_BACKUP" "$DB_CPATH" "/backup/$(basename "$PARTIAL")" 2>&1)" \
        || die "${result:-the backup command gave no output}"
    how="with the stack stopped"
fi

[[ -s "$PARTIAL" ]] || die "the backup file is missing or empty."
chmod 600 "$PARTIAL"
mv "$PARTIAL" "$FINAL"
PARTIAL=""
if [[ -n "$OWNER" ]]; then
    chown "$OWNER:$(id -g "$OWNER")" "$DEST" "$FINAL" 2>/dev/null || warn "could not hand $FINAL to $OWNER."
fi

size="$(du -h "$FINAL" | awk '{print $1}')"
say "Backed up $DB_CPATH $how."
say "Wrote $FINAL ($size, integrity ok, $(awk '{print $2}' <<<"$result") tables)."

# --- Prune -------------------------------------------------------------------------------
# Only this tool's files, only in this folder, never the one just written,
# and only after a good backup.
if [[ -n "$KEEP_DAYS" ]]; then
    pruned=0
    while IFS= read -r old; do
        [[ "$old" == "$FINAL" ]] && continue
        rm -f "$old" && pruned=$((pruned + 1))
    done < <(find "$DEST" -maxdepth 1 -type f -name "${PREFIX}${DB_NAME}_*.db" -mtime +"$KEEP_DAYS")
    say "Removed $pruned backup(s) older than $KEEP_DAYS days from $DEST."
fi
