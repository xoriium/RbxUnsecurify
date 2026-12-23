#!/usr/bin/env python3
"""Kestrel manifest checker.

Expected values are not hardcoded here anymore: they are loaded from the
hash-bound anchors.json produced by freeze_anchors.py. The anchors are bound to
one reference image SHA-256; if a reference is supplied (--ref or KESTREL_REF)
and its SHA does not match anchors.ref_sha256, the checker refuses (FAIL) so
anchors frozen for one client can never silently bless another.

Checks literal expected values in an output image:
  - .text site anchors (bytes from anchors.json)
  - full 0x1000-byte bodies of the data pages
  - full 0x1000-byte bodies of the forced .text pages
  - tail bytes in the last .text page
  - section locks for sections that are 0-diff vs the reference
Exit code 0 = PASS, 1 = FAIL, 2 = usage/anchors missing.
"""
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_ANCHORS = os.path.join(HERE, 'anchors.json')


def secs(dd):
    e = struct.unpack_from('<I', dd, 0x3c)[0]
    ns = struct.unpack_from('<H', dd, e + 6)[0]
    o = struct.unpack_from('<H', dd, e + 20)[0]
    s = e + 24 + o
    out = []
    for i in range(ns):
        q = s + i * 40
        n = dd[q:q + 8].rstrip(b'\0').decode()
        vsz, va, rsz, rp = struct.unpack_from('<IIII', dd, q + 8)
        out.append((n, va, vsz, rsz, rp))
    return out


def page_of(img, S, rva):
    op = bytearray(0x1000)
    for n, va, vsz, rsz, rp in S:
        if va and rva >= va and rva < va + ((vsz + 0xfff) & ~0xfff):
            off = rva - va
            if off < vsz:
                nr = min(0x1000, vsz - off)
                o = rp + off
                if o + nr <= len(img):
                    op[:nr] = img[o:o + nr]
            break
    return bytes(op)


def ref_sha_of(ref_path):
    h = hashlib.sha256()
    with open(ref_path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest().upper()


def load_anchors(path=None):
    p = path or os.environ.get('KESTREL_ANCHORS') or DEFAULT_ANCHORS
    with open(p, 'r', encoding='utf-8') as f:
        d = json.load(f)
    if d.get('schema') != 1:
        raise ValueError('unsupported anchors schema %r' % (d.get('schema'),))
    for k in ('ref_sha256', 'sites', 'tail', 'forced_pages', 'data_pages', 'section_locks'):
        if k not in d:
            raise ValueError('anchors missing %s' % k)
    return d


def check(path, ref_path=None, anchors_path=None):
    try:
        A = load_anchors(anchors_path)
    except Exception as exc:
        print('FAIL anchors load: %r' % (exc,))
        print('MANIFEST CHECK FAIL: %s' % path)
        return 2

    # Bind the anchors to the reference image when one is available.
    ref_path = ref_path or os.environ.get('KESTREL_REF') or ''
    if ref_path and os.path.exists(ref_path):
        want_ref = A.get('ref_sha256')
        got_ref = ref_sha_of(ref_path)
        if got_ref != want_ref:
            print('FAIL anchors ref binding: ref_sha=%s anchors_ref_sha=%s' % (got_ref, want_ref))
            print('MANIFEST CHECK FAIL: %s' % path)
            return 1
    elif ref_path:
        # Explicit ref that does not exist is a hard failure (no silent unbound pass).
        print('FAIL anchors ref binding: reference image missing: %s' % ref_path)
        print('MANIFEST CHECK FAIL: %s' % path)
        return 1
    else:
        # No ref supplied: still require the anchors to carry a bound ref SHA.
        if not A.get('ref_sha256'):
            print('FAIL anchors ref binding: anchors have no ref_sha256')
            print('MANIFEST CHECK FAIL: %s' % path)
            return 1

    img = open(path, 'rb').read()
    S = secs(img)
    ok = True

    def rep(label, good, detail):
        nonlocal ok
        ok = ok and good
        print(('PASS' if good else 'FAIL'), label, detail)

    # site bytes in .text (rva -> section raw offset)
    text_sec = None
    for n, va, vsz, rsz, rp in S:
        if n == '.text':
            text_sec = (va, vsz, rsz, rp)
            break
    if text_sec is None:
        rep('text site anchors', False, '.text section missing')
    else:
        va, vsz, rsz, rp = text_sec
        for site in A['sites']:
            site_rva = int(site['rva'], 0)
            want = bytes.fromhex(site['hex'])
            off = rp + site_rva - va
            if not (va <= site_rva and site_rva + len(want) <= va + rsz and off + len(want) <= len(img)):
                rep('site 0x%x..0x%x' % (site_rva, site_rva + len(want) - 1),
                    False, 'outside raw .text bounds')
                continue
            got = img[off:off + len(want)]
            rep('site 0x%x..0x%x' % (site_rva, site_rva + len(want) - 1),
                got == want, 'got=%s want=%s' % (got.hex(), want.hex()))

    for rva_s, want in sorted(A['data_pages'].items(), key=lambda kv: int(kv[0], 0)):
        rva = int(rva_s, 0)
        got = hashlib.sha256(page_of(img, S, rva)).hexdigest().upper()
        rep('data page 0x%x full-body sha256' % rva, got == want, 'got=%s want=%s' % (got, want))

    for rva_s, want in sorted(A['forced_pages'].items(), key=lambda kv: int(kv[0], 0)):
        rva = int(rva_s, 0)
        got = hashlib.sha256(page_of(img, S, rva)).hexdigest().upper()
        rep('forced page 0x%x full-page sha256' % rva, got == want, 'got=%s want=%s' % (got, want))

    tail = A['tail']
    tail_rva = int(tail['rva'], 0)
    tail_bytes = bytes.fromhex(tail['hex'])
    t0 = tail_rva & 0xfff
    got_tail = page_of(img, S, tail_rva & ~0xfff)[t0:t0 + len(tail_bytes)]
    rep('tail 0x%x' % tail_rva, got_tail == tail_bytes,
        'got=%s want=%s' % (got_tail.hex(), tail_bytes.hex()))

    # Phase 3: section locks (sections already 0-diff vs ref)
    by_name = {n: (va, vsz, rsz, rp) for n, va, vsz, rsz, rp in S}
    for sname, lock in sorted(A['section_locks'].items()):
        want_vsz = lock['vsz']
        want_sha = lock['sha256']
        if sname not in by_name:
            rep('section %s' % sname, False, 'missing section')
            continue
        va, vsz, rsz, rp = by_name[sname]
        body = img[rp:rp + vsz] if rp + vsz <= len(img) else b''
        got = hashlib.sha256(body).hexdigest().upper()
        rep('section %s lock' % sname, vsz == want_vsz and got == want_sha,
            'vsz=%d got=%s want=%s' % (vsz, got, want_sha))

    print('MANIFEST CHECK %s: %s' % ('PASS' if ok else 'FAIL', path))
    return 0 if ok else 1


def main(argv):
    ref = None
    anchors = None
    paths = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == '--ref' and i + 1 < len(argv):
            ref = argv[i + 1]; i += 2
        elif a == '--anchors' and i + 1 < len(argv):
            anchors = argv[i + 1]; i += 2
        elif a == '--':
            paths.extend(argv[i + 1:]); break
        else:
            paths.append(a); i += 1
    if not paths:
        print('usage: check_manifest.py <image.exe> [...] [--ref REF] [--anchors anchors.json]')
        return 2
    rc = 0
    for p in paths:
        rc |= check(p, ref_path=ref, anchors_path=anchors)
    return rc


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
