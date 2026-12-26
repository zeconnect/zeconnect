#!/usr/bin/env bash
# private-dir.sh DIR: makes DIR, a directory only the current user can enter
# (0700), or takes one that is there when nobody else can have written in
# it. Refuses, and changes nothing, when DIR is a symlink or not a
# directory, belongs to another user, or is writable by its group or by
# others. DIR's parent must be sticky or the user's own, as /tmp is: there
# another user can neither rename nor replace a directory of this user's.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: private-dir.sh DIR" >&2; exit 2; }
exec python3 -I - "$1" <<'PY'
import os, stat, sys
d = sys.argv[1]
try:
    os.mkdir(d, 0o700)
except FileExistsError:
    pass
s = os.lstat(d)
if stat.S_ISLNK(s.st_mode):
    why = "is a symlink"
elif not stat.S_ISDIR(s.st_mode):
    why = "is not a directory"
elif s.st_uid != os.geteuid():
    why = f"belongs to user {s.st_uid}, not to {os.geteuid()}"
elif s.st_mode & 0o022:
    why = f"is writable by its group or others (mode {stat.S_IMODE(s.st_mode):04o})"
else:
    os.chmod(d, 0o700)
    sys.exit(0)
sys.exit(f"{d} {why}: another user may have written in it; remove it (as root when it is not yours) and run again")
PY
