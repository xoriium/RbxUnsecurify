#!/usr/bin/env python3
"""Derive the manifest anchors from the reference image into a hash-bound JSON.

The old check_manifest.py hardcoded expected bytes and hashes for one client.
This tool rebuilds all expected values from the reference image (plus the
verified run's force/patch logs for *which* sites to pin) and writes them to
anchors.json bound to the reference SHA-256. check_manifest.py only reads that
JSON and refuses it if the reference SHA it was frozen for does not match the
reference given at verification time.

Anchor selection:
  - sites: curated RVAs (the two known 6-byte INT3 patch anchors and one short
    jmp+CC site); expected bytes are read from the reference image.
  - tail: curated RVA/len in the last .text page; bytes read from reference.
  - forced pages: every `force 0x<rva> ... ok=1` page in the run's force log
    (excluding the 0x3000 control page which the log does not list as force).
  - data pages: the .rodata page and the first two .rdata pages, derived from
    the reference section table.
  - section locks: every section whose output bytes are byte-identical to the
    reference over its whole VirtualSize (so '.text', '.byfron', '.idata' are
    naturally excluded); vsz + sha256 are computed from the reference.

Generation refuses to write anchors unless the verified output image matches
the reference at every derived anchor.

Usage:
  freeze_anchors.py --ref <ref.exe> --run <run_dir> [--out anchors.json]
  freeze_anchors.py --check --ref <ref.exe> [--anchors anchors.json]
"""
import hashlib
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# Curated RVA/len selection (changes only when the anchor set is deliberately revised).
SITE_SPECS = (
    (0xbd62, 6),
    (0xbe8c, 6),
    (0x655e923, 3),
)
TAIL_SPEC = (0x6939b80, 20)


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
        out.append({'name': n, 'va': va, 'vsz': vsz, 'rsz': rsz, 'rp': rp})
    return out


def rva_to_off(S, rva):
    for s in S:
        if s['va'] <= rva < s['va'] + ((s['vsz'] + 0xfff) & ~0xfff):
            return s['rp'] + (rva - s['va'])
    return None


def page_of(img, S, rva):
    """Same 0x1000 page view check_manifest hashes (page base rva)."""
    op = bytearray(0x1000)
    for s in S:
        va, vsz, rp = s['va'], s['vsz'], s['rp']
        if va and va <= rva < va + ((vsz + 0xfff) & ~0xfff):
            off = rva - va
            if off < vsz:
                nr = min(0x1000, vsz - off)
                o = rp + off
                if o + nr <= len(img):
                    op[:nr] = img[o:o + nr]
            break
    return bytes(op)


def sha_page(img, S, rva):
    return hashlib.sha256(page_of(img, S, rva)).hexdigest().upper()


def derive(refraw, outraw, force_txt):
    Sref = secs(refraw)
    Sout = secs(outraw)
    ref_sha = hashlib.sha256(refraw).hexdigest().upper()
    out_sha = hashlib.sha256(outraw).hexdigest().upper()
    anchors = {
        'schema': 1,
        'ref_sha256': ref_sha,
        'verified_image_sha256': out_sha,
        'sites': [],
        'tail': {},
        'forced_pages': {},
        'data_pages': {},
        'section_locks': {},
    }
    problems = []

    # sites (bytes from ref, must match out)
    for rva, ln in SITE_SPECS:
        ro = rva_to_off(Sref, rva)
        oo = rva_to_off(Sout, rva)
        if ro is None or oo is None or ro + ln > len(refraw) or oo + ln > len(outraw):
            problems.append('site 0x%x outside mapped sections' % rva)
            continue
        want = refraw[ro:ro + ln]
        got = outraw[oo:oo + ln]
        if got != want:
            problems.append('site 0x%x image mismatch got=%s ref=%s'
                            % (rva, got.hex(), want.hex()))
        anchors['sites'].append({'rva': '0x%x' % rva, 'hex': want.hex()})

    # tail (bytes from ref, must match out)
    trva, tlen = TAIL_SPEC
    ro = rva_to_off(Sref, trva)
    oo = rva_to_off(Sout, trva)
    if ro is None or oo is None or ro + tlen > len(refraw) or oo + tlen > len(outraw):
        problems.append('tail 0x%x outside mapped sections' % trva)
    else:
        want = refraw[ro:ro + tlen]
        got = outraw[oo:oo + tlen]
        if got != want:
            problems.append('tail 0x%x mismatch got=%s ref=%s'
                            % (trva, got.hex(), want.hex()))
        anchors['tail'] = {'rva': '0x%x' % trva, 'hex': want.hex()}

    # forced pages from the force log (force 0x<rva> ... ok=1)
    forced = []
    for line in force_txt.splitlines():
        m = re.match(r'\s*force\s+0x([0-9a-fA-F]+)\b.*\bok=1\b', line)
        if not m:
            continue
        rva = int(m.group(1), 16)
        # Skip the small probe/control page below .text start (0x1000).
        if rva < 0x1000:
            continue
        if rva not in forced:
            forced.append(rva)
    if not forced:
        problems.append('no forced pages found in force log')
    for rva in sorted(forced):
        w = sha_page(refraw, Sref, rva)
        g = sha_page(outraw, Sout, rva)
        if g != w:
            problems.append('forced page 0x%x hash mismatch (got=%s want=%s)' % (rva, g, w))
        # The 0x3000 control page is a probe, and the last .text page is pinned by
        # the tail anchor; neither is one of the 7 forced-output page locks.
        if rva == 0x3000 or (rva & ~0xfff) == (trva & ~0xfff):
            continue
        anchors['forced_pages']['0x%x' % rva] = w
    if not anchors['forced_pages']:
        problems.append('no forced pages found after exclusions')

    # data pages: .rodata first page + first two .rdata pages (from ref section table)
    data_pages = []
    for name, count in (('.rodata', 1), ('.rdata', 2)):
        sec = next((s for s in Sref if s['name'] == name), None)
        if sec is None:
            problems.append('section %s missing in ref' % name)
            continue
        for k in range(count):
            data_pages.append(sec['va'] + k * 0x1000)
    for rva in data_pages:
        w = sha_page(refraw, Sref, rva)
        g = sha_page(outraw, Sout, rva)
        if g != w:
            problems.append('data page 0x%x hash mismatch' % rva)
        anchors['data_pages']['0x%x' % rva] = w

    # section locks: sections byte-identical out vs ref over full VirtualSize
    for rs in Sref:
        name = rs['name']
        if name == '.text' or rs['vsz'] == 0:
            continue
        os_ = next((s for s in Sout if s['name'] == name), None)
        if os_ is None or os_['vsz'] != rs['vsz']:
            continue
        rb = refraw[rs['rp']:rs['rp'] + rs['vsz']]
        ob = outraw[os_['rp']:os_['rp'] + rs['vsz']]
        if len(rb) != rs['vsz'] or len(ob) != os_['vsz']:
            continue
        if rb != ob:
            continue
        anchors['section_locks'][name] = {
            'vsz': rs['vsz'],
            'sha256': hashlib.sha256(rb).hexdigest().upper(),
        }
    if not anchors['section_locks']:
        problems.append('no zero-diff sections found')
    return anchors, problems


def write_anchors(anchors, path):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(anchors, f, indent=2, sort_keys=True)
        f.write('\n')
    os.replace(tmp, path)


def main(argv):
    ref = ''
    run = ''
    out = os.path.join(HERE, 'anchors.json')
    check_only = False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == '--ref' and i + 1 < len(argv):
            ref = argv[i + 1]; i += 2
        elif a == '--run' and i + 1 < len(argv):
            run = argv[i + 1]; i += 2
        elif a == '--out' and i + 1 < len(argv):
            out = argv[i + 1]; i += 2
        elif a == '--anchors' and i + 1 < len(argv):
            out = argv[i + 1]; i += 2
        elif a == '--check':
            check_only = True; i += 1
        else:
            i += 1
    if not ref:
        ref = os.environ.get('KESTREL_REF', '')
    if not run and not check_only:
        run = os.environ.get('KESTREL_RUN', os.path.join(HERE, 'P0', 'newver_run7'))
    if not ref or not os.path.exists(ref):
        print('freeze_anchors: missing --ref image')
        return 2
    refraw = open(ref, 'rb').read()
    if check_only:
        if not os.path.exists(out):
            print('freeze_anchors: anchors file missing: %s' % out)
            return 1
        d = json.load(open(out, 'r', encoding='utf-8'))
        want = hashlib.sha256(refraw).hexdigest().upper()
        ok = d.get('ref_sha256') == want
        print('ANCHORS CHECK %s: %s ref_sha=%s anchors_ref_sha=%s'
              % ('PASS' if ok else 'FAIL', out, want, d.get('ref_sha256')))
        return 0 if ok else 1
    img = os.path.join(run, 'image.exe')
    force = os.path.join(run, 'image.exe.force.txt')
    if not os.path.exists(img) or not os.path.exists(force):
        print('freeze_anchors: run dir needs image.exe and image.exe.force.txt: %s' % run)
        return 2
    outraw = open(img, 'rb').read()
    force_txt = open(force, 'r', encoding='utf-8', errors='replace').read()
    anchors, problems = derive(refraw, outraw, force_txt)
    if problems:
        print('freeze_anchors: REFUSED (%d problem(s)):' % len(problems))
        for p in problems[:20]:
            print('  ' + p)
        return 1
    write_anchors(anchors, out)
    print('freeze_anchors: wrote %s (ref_sha=%s image_sha=%s sites=%d forced=%d data=%d locks=%d)'
          % (out, anchors['ref_sha256'], anchors['verified_image_sha256'],
             len(anchors['sites']), len(anchors['forced_pages']),
             len(anchors['data_pages']), len(anchors['section_locks'])))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
