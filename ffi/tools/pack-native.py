"""Packs release files into a deterministic archive.

    pack-native.py OUT FILE...   (more FILEs, one per line, on stdin)

OUT ends in .tar.gz or .zip. FILEs are relative paths under the current
directory; directories are added for them. Entries are sorted by path; every
entry has the same time (1980-01-01T00:00:00Z), owner 0:0 with no names, and
mode 0755 (directories, and files with an execute bit) or 0644. The gzip
header carries no name and time 0. A symbolic link is packed as one when it
names, relatively, another packed path; any other link, and absolute or `..`
paths, are refused. Equal inputs and an equal zlib give equal bytes.
"""

import gzip
import os
import stat
import sys
import tarfile
import zipfile

EPOCH = 315532800  # 1980-01-01T00:00:00Z, the earliest time a zip entry holds


def entries(files):
    paths = set()
    for f in files:
        if os.path.isabs(f) or ".." in f.split("/") or f != os.path.normpath(f):
            sys.exit(f"pack-native: refused path {f!r}")
        if not os.path.islink(f) and not os.path.isfile(f):
            sys.exit(f"pack-native: not a regular file: {f}")
        paths.add(f)
        d = os.path.dirname(f)
        while d:
            paths.add(d + "/")
            d = os.path.dirname(d)
    for f in [p for p in paths if os.path.islink(p.rstrip("/"))]:
        # A link to a link (Versions/Current/X) is followed one name at a time.
        target = os.readlink(f)
        parts = os.path.normpath(os.path.join(os.path.dirname(f), target)).split("/")
        at = ""
        for part in parts:
            at = os.path.join(at, part)
            if at in paths and os.path.islink(at):
                at = os.path.normpath(os.path.join(os.path.dirname(at), os.readlink(at)))
        if os.path.isabs(target) or ".." in target.split("/") or os.path.islink(at) or not {at, at + "/"} & paths:
            sys.exit(f"pack-native: {f}: a link to {target!r}, which is not packed")
    return sorted(paths)


def mode(path):
    if path.endswith("/"):
        return 0o755
    if os.path.islink(path):
        return 0o777
    return 0o755 if os.stat(path).st_mode & 0o111 else 0o644


def pack_tar(out, paths):
    with open(out, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for p in paths:
                info = tarfile.TarInfo(p.rstrip("/"))
                info.mtime, info.uid, info.gid, info.uname, info.gname = EPOCH, 0, 0, "", ""
                info.mode = mode(p)
                if p.endswith("/"):
                    info.type = tarfile.DIRTYPE
                    tar.addfile(info)
                elif os.path.islink(p):
                    info.type, info.linkname = tarfile.SYMTYPE, os.readlink(p)
                    tar.addfile(info)
                else:
                    info.size = os.path.getsize(p)
                    with open(p, "rb") as f:
                        tar.addfile(info, f)


def pack_zip(out, paths):
    with zipfile.ZipFile(out, "w") as z:
        for p in paths:
            info = zipfile.ZipInfo(p, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3  # unix: external_attr carries the mode
            if p.endswith("/"):
                info.external_attr = (stat.S_IFDIR | mode(p)) << 16 | 0x10
                z.writestr(info, b"")
            elif os.path.islink(p):
                info.external_attr = (stat.S_IFLNK | 0o755) << 16
                z.writestr(info, os.readlink(p).encode())
            else:
                info.external_attr = (stat.S_IFREG | mode(p)) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                with open(p, "rb") as f:
                    z.writestr(info, f.read(), compresslevel=9)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    out = sys.argv[1]
    files = sys.argv[2:] + [line for line in sys.stdin.read().splitlines() if line]
    paths = entries(files)
    if out.endswith(".tar.gz"):
        pack_tar(out, paths)
    elif out.endswith(".zip"):
        pack_zip(out, paths)
    else:
        sys.exit(f"pack-native: {out}: not .tar.gz or .zip")


if __name__ == "__main__":
    main()
