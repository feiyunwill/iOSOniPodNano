#!/usr/bin/env python3
"""
Debugging helper for the iOS image (raw HFS+) without mounting it: lists a directory
(with mode bits and owners) or prints a small file.
Usage: hfs_inspect.py <image> ls <path> | cat <path>
"""
import struct, sys

def load(path):
    f = open(path, "rb")
    f.seek(1024); vh = f.read(512)
    assert vh[:2] in (b"H+", b"HX")
    blk = struct.unpack_from(">I", vh, 40)[0]
    def fork(off):
        size = struct.unpack_from(">Q", vh, off)[0]
        ext = [struct.unpack_from(">II", vh, off + 16 + i*8) for i in range(8)]
        return size, [(s, c) for s, c in ext if c]
    csize, cext = fork(272)
    cat = bytearray()
    for s, c in cext:
        f.seek(s*blk); cat += f.read(c*blk)
    return f, blk, bytes(cat[:csize])

def records(cat):
    node_size, _, total = struct.unpack_from(">HHI", cat, 32)
    for n in range(total):
        b = n*node_size
        if b + node_size > len(cat) or cat[b+8] != 0xFF: continue
        for r in range(struct.unpack_from(">H", cat, b+10)[0]):
            p = b + struct.unpack_from(">H", cat, b+node_size-2*(r+1))[0]
            klen = struct.unpack_from(">H", cat, p)[0]
            parent = struct.unpack_from(">I", cat, p+2)[0]
            nlen = struct.unpack_from(">H", cat, p+6)[0]
            name = cat[p+8:p+8+nlen*2].decode("utf-16-be", "replace")
            d = p + 2 + klen
            if d & 1: d += 1
            rt = struct.unpack_from(">H", cat, d)[0]
            if rt in (1, 2):
                yield parent, name, rt, d

def main():
    img, cmd, path = sys.argv[1], sys.argv[2], sys.argv[3]
    f, blk, cat = load(img)
    recs = list(records(cat))
    by_parent = {}
    for parent, name, rt, d in recs:
        by_parent.setdefault(parent, {})[name] = (rt, d)
    def info(rt, d):
        cnid = struct.unpack_from(">I", cat, d+8)[0]
        mtime = struct.unpack_from(">I", cat, d+16)[0]
        uid, gid = struct.unpack_from(">II", cat, d+32)
        mode = struct.unpack_from(">H", cat, d+42)[0]
        return cnid, mtime, uid, gid, mode
    cur = 2
    parts = [p for p in path.split("/") if p]
    for i, part in enumerate(parts):
        ent = by_parent.get(cur, {}).get(part)
        if not ent: sys.exit(f"not found: /{'/'.join(parts[:i+1])}")
        rt, d = ent
        if i == len(parts)-1 and cmd == "cat":
            size = struct.unpack_from(">Q", cat, d+88)[0]
            ext = [struct.unpack_from(">II", cat, d+88+16+j*8) for j in range(8)]
            data = b""
            for s, c in ext:
                if c: f.seek(s*blk); data += f.read(c*blk)
            sys.stdout.buffer.write(data[:size]); return
        cur = info(rt, d)[0]
    for name, (rt, d) in sorted(by_parent.get(cur, {}).items()):
        cnid, mtime, uid, gid, mode = info(rt, d)
        size = struct.unpack_from(">Q", cat, d+88)[0] if rt == 2 else 0
        print(f"{'d' if rt==1 else '-'} mode={mode:06o} uid={uid} gid={gid} mtime={mtime} size={size:8d}  {name}")

main()
