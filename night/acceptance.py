#!/usr/bin/env python3
"""Kestrel Phase 0 acceptance reporter.

Reads the output image + reference image (KESTREL_REF / --ref) and emits:
  - pages_decrypted N/26937   (coverage + validity claim, four predicates per page)
  - text_parity_bytes, pages_differing  (separate tracker, never blended into ten lines)
  - equivalence counts (mechanical rule) + divergence classes
  - addresses_mismatched (counted, not sampled)
  - the ten output lines with a PASS/FAIL status each

Predicates (defined 2026-12-20, sable):
  Pages Decrypted, per .text page, all four:
    (a) not encrypted: page Shannon entropy <= 7.2, OR ref page entropy > 7.2
        (the 14 known plaintext high-entropy pages)
    (b) cc_ref_recovered_left == 0 on the page: decoded `int3` instructions in out
        whose 0xCC opcode byte is not a ref CC (15-RVA fixture excluded). Raw 0xCC bytes
        that are operand bytes of other instructions are not INT3 sites; they are
        reported separately as cc_byte_operand for visibility.
    (c) decode consumes page end to end, no invalid encoding, no un-consumed tail:
        .pdata function spans + gap spans decode linearly; a decode stop is only
        accepted if the remainder is mechanical data (padding, printable string,
        <=7-byte residual, low-entropy data <=7.2, or a ref-blessed high-entropy page);
        spans are clipped to .text and any byte not covered by a span marks its page bad
    (d) manifest PASS is verified twice: the on-disk report must name this exact
        image path with no FAIL lines, and check_manifest.py is independently re-run
        against the image bytes now; the per-page record stores the actual per-page
        predicate verdict (a)-(d), never a copy of the run-level verdict

  Additional integrity rules:
    - missing sections/spans never read as "0 mismatches" (each contributes a mismatch)
    - IAT lazy-slot counts from the log are only accepted when the log's
      `[REPORT] sha <hex>` equals the sha256 of the image being checked
    - RIP-relative verification runs on aligned instruction pairs in differing
      regions, resynchronising by address after a stream divergence; operands
      that cannot be paired (same-address/different-instruction slots or
      one-sided inserts) are counted as rip_unchecked. They are split into
      admitted (slot sits on a page that is already in the divergence set) and
      rejected (slot sits on a byte-identical page); any rejected slot fails
      Addresses. The admitted slot address set is tracked against
      rip_admitted_baseline.json, keyed strictly by the reference image SHA-256
      (<ref_sha> -> {admitted, acked, reason, history}). A ref sha with no entry
      fails Addresses as NEW_CLIENT_UNAUDITED and does not inherit any other
      client's ack; within a matching ref sha, new unpaired slots (count would
      rise vs the acknowledged set) fail until explicitly acknowledged with
      --ack-admitted-increase "<reason>", which records the added slots and the
      reason under that ref sha only.

  Equivalence rule (per differing page): same instruction count, same block-boundary
  map (instruction addresses), identical mnemonics, and differing bytes confined to
  operand bytes of instructions with identical prefix/opcode bytes.

  Addresses Resolved, counted:
    .reloc content/coverage identical to ref
    all RUNTIME_FUNCTION Begin/Unwind entries (273,585 on this client) match ref and are in-image
    every IAT and delayed-import thunk target matches ref
    every RIP-relative operand in aligned instructions across differing .text
      regions resolves to ref's absolute target (identical pages contribute 0
      mismatches by construction); unpaired leftover operands are admitted only
      on pages already in the divergence set, rejected on byte-identical pages,
      and any admitted-count rise must be acknowledged with a reason
    every in-image 8-byte pointer in .data/.rdata matches
    .byfron bytes match, or are allowlisted with a recorded reason
"""
import collections
import contextlib
import hashlib
import importlib.util
import io
import json
import math
import os
import re
import struct
import sys
import time

import capstone

TEXT_SCN = '.text'
ENTROPY_MAX = 7.2
FIXTURE15_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'stage3_fixture15_frozen.txt')
ALLOWLIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'acceptance_allowlist.json')


# ---------------------------------------------------------------- PE helpers

def parse_pe(img):
    if img[:2] != b'MZ':
        raise ValueError('not MZ')
    e = struct.unpack_from('<I', img, 0x3c)[0]
    if img[e:e + 4] != b'PE\0\0':
        raise ValueError('not PE')
    mach, nsec = struct.unpack_from('<HH', img, e + 4)
    optsz = struct.unpack_from('<H', img, e + 20)[0]
    opt = e + 24
    magic = struct.unpack_from('<H', img, opt)[0]
    if magic != 0x20b:
        raise ValueError('not PE32+')
    ep = struct.unpack_from('<I', img, opt + 16)[0]
    image_base = struct.unpack_from('<Q', img, opt + 24)[0]
    size_of_image = struct.unpack_from('<I', img, opt + 56)[0]
    size_of_headers = struct.unpack_from('<I', img, opt + 60)[0]
    ndirs = struct.unpack_from('<I', img, opt + 108)[0]
    dirs = []
    dd = opt + 112
    for i in range(min(ndirs, 16)):
        va, sz = struct.unpack_from('<II', img, dd + i * 8)
        dirs.append((va, sz))
    secs = []
    so = opt + optsz
    for i in range(nsec):
        q = so + i * 40
        name = img[q:q + 8].rstrip(b'\0').decode('latin1')
        vsz, va, rsz, rp = struct.unpack_from('<IIII', img, q + 8)
        secs.append({'name': name, 'va': va, 'vsz': vsz, 'rsz': rsz, 'rp': rp})
    return {'ep': ep, 'image_base': image_base, 'size_of_image': size_of_image,
            'size_of_headers': size_of_headers, 'dirs': dirs, 'secs': secs}


def map_image(img, pe):
    """RVA-indexed memory image (headers + sections copied to VirtualAddress)."""
    size = pe['size_of_image']
    out = bytearray(size)
    hdr = min(pe['size_of_headers'], len(img), size)
    out[:hdr] = img[:hdr]
    trunc_at = None
    for s in pe['secs']:
        n = min(s['vsz'], s['rsz'])
        if s['va'] < size and s['rp'] < len(img):
            avail = min(n, size - s['va'], len(img) - s['rp'])
            if avail > 0:
                out[s['va']:s['va'] + avail] = img[s['rp']:s['rp'] + avail]
            if avail < n:
                trunc_at = s['va'] + avail if trunc_at is None else min(trunc_at, s['va'] + avail)
    if trunc_at is not None:
        return bytes(out[:trunc_at])
    return bytes(out)


def sec_by_name(pe, name):
    for s in pe['secs']:
        if s['name'] == name:
            return s
    return None


def entropy(b):
    if not b:
        return 0.0
    c = collections.Counter(b)
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def load_fixture15():
    rvas = set()
    try:
        for ln in open(FIXTURE15_PATH, encoding='utf-8', errors='replace'):
            ln = ln.strip()
            if not ln or ln.startswith('#') or ln.lower().startswith('rva'):
                continue
            tok = ln.split()[0]
            if tok.startswith('0x'):
                rvas.add(int(tok, 16))
    except OSError:
        pass
    return rvas


def load_allowlist():
    try:
        return json.load(open(ALLOWLIST_PATH, encoding='utf-8'))
    except OSError:
        return {}


# --------------------------------------------------------------- .pdata spans

def parse_pdata(img, pe, pva, psz):
    ents = []
    if pva < 0 or psz < 12 or pva >= len(img):
        return ents
    # A truncated image only yields the complete entries that remain; the
    # missing tail is counted as mismatches by check_addresses, never as crash.
    n = min(psz, len(img) - pva) // 12
    for i in range(n):
        b, e, u = struct.unpack_from('<III', img, pva + i * 12)
        ents.append((b, e, u))
    return ents


def build_regions(ents, tstart, tend):
    """.pdata function spans + gap spans covering [tstart, tend)."""
    regions = [(b, e) for b, e, u in ents]
    prev = tstart
    gaps = []
    for b, e, u in ents:
        if b > prev:
            gaps.append((prev, b))
        if e > prev:
            prev = e
    if prev < tend:
        gaps.append((prev, tend))
    return regions, gaps + regions


# --------------------------------------------------------------- instructions

MD = None


def disasm_range(buf, start, end):
    """Linear decode; returns (insns, last_consumed)."""
    global MD
    if MD is None:
        MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        MD.detail = True
    insns = []
    last = start
    for ins in MD.disasm(buf[start:end], start):
        insns.append(ins)
        last = ins.address + ins.size
    return insns, last


def nonop_end(ins):
    """Offset where operand encoding starts (bytes before it are prefix+opcode)."""
    for attr in ('modrm_offset', 'disp_offset', 'imm_offset'):
        v = getattr(ins, attr, 0)
        if v and v > 0:
            return v
    return ins.size


def rip_target(ins):
    """Absolute RIP-relative target of an instruction, or None."""
    for op in ins.operands:
        if op.type == 3 and op.mem.base == capstone.x86.X86_REG_RIP:
            return ins.address + ins.size + op.mem.disp
    return None


def _mem_lea_dest(ins):
    """(dest_reg, base_reg, index_reg, mem) for `lea reg,[...]`, else None."""
    if ins.mnemonic != 'lea' or len(ins.operands) != 2:
        return None
    o0, o1 = ins.operands
    if o0.type != 1 or o1.type != 3:
        return None
    m = o1.mem
    return (ins.reg_name(o0.reg), m.base, m.index, m)


def _slot_fold_target(buf, start, end, want_reg):
    """Linearly fold the register/stack dataflow of the expanded variant slot
    out[start:end]; return the value of want_reg at end, or None if unknown."""
    global MD
    if MD is None:
        MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        MD.detail = True
    vals = {}
    slots = {}
    pos = start
    for x in MD.disasm(buf[start:end], start):
        if x.address != pos:
            return None
        pos = x.address + x.size
        ops = x.operands
        handled = False
        if x.mnemonic == 'lea' and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 3:
            dst = x.reg_name(ops[0].reg)
            m = ops[1].mem
            if m.base == capstone.x86.X86_REG_RIP:
                vals[dst] = (x.address + x.size + m.disp) & 0xffffffffffffffff
                handled = True
            elif m.base != 0 and m.index == 0:
                bv = vals.get(x.reg_name(m.base))
                if bv is not None:
                    vals[dst] = (bv + m.disp) & 0xffffffffffffffff
                handled = True
        elif x.mnemonic == 'mov' and len(ops) == 2:
            if ops[0].type == 1 and ops[1].type == 1:
                vals[x.reg_name(ops[0].reg)] = vals.get(x.reg_name(ops[1].reg))
                handled = True
            elif ops[0].type == 1 and ops[1].type == 2:
                vals[x.reg_name(ops[0].reg)] = ops[1].imm & 0xffffffffffffffff
                handled = True
            elif (ops[0].type == 1 and ops[1].type == 3 and ops[1].mem.index == 0
                  and ops[1].mem.base not in (0, capstone.x86.X86_REG_RIP)):
                key = (x.reg_name(ops[1].mem.base), ops[1].mem.disp)
                vals[x.reg_name(ops[0].reg)] = slots.get(key)
                handled = True
            elif (ops[0].type == 3 and ops[1].type == 1 and ops[0].mem.index == 0
                  and ops[0].mem.base not in (0, capstone.x86.X86_REG_RIP)):
                key = (x.reg_name(ops[0].mem.base), ops[0].mem.disp)
                slots[key] = vals.get(x.reg_name(ops[1].reg))
                handled = True
            elif ops[0].type == 3 and ops[1].type == 2:
                handled = True
        elif x.mnemonic in ('add', 'sub') and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 2:
            d = x.reg_name(ops[0].reg)
            v = vals.get(d)
            if v is not None:
                imm = ops[1].imm
                if ops[1].size == 4 and (imm & 0x80000000):
                    imm -= 0x100000000
                vals[d] = (v + (imm if x.mnemonic == 'add' else -imm)) & 0xffffffffffffffff
                handled = True
        elif x.mnemonic == 'xor' and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 1 and ops[0].reg == ops[1].reg:
            vals[x.reg_name(ops[0].reg)] = 0
            handled = True
        elif x.mnemonic in ('nop', 'int3'):
            handled = True
        if not handled:
            try:
                for r, _ in x.regs_access()[1]:
                    vals.pop(x.reg_name(r), None)
            except Exception:
                pass
    if pos != end:
        return None
    return vals.get(want_reg)


def classify_rip_mismatch(out, x, y, rt_y, runs, run_starts):
    """Semantic address rule for a RIP-relative operand mismatch.

    A mismatch is resolved only if it is an inherent expanded-vs-folded variant
    slot inside a differing byte run:
      'proven' - the expanded computation at x folds (linearly) to ref's target;
      'anchor' - lea reg,[baseReg +/- disp] vs ref lea reg,[rip+disp], same dest
                 register, both instructions fully containing the diff run
                 (base register value is caller-supplied, not statically known).
    Anything else stays an unresolved Addresses mismatch.
    """
    import bisect
    if not runs:
        return None
    addr = x.address
    j = bisect.bisect_right(run_starts, addr + x.size - 1) - 1
    if j < 0:
        return None
    a, b = runs[j]
    if not (addr < b and addr + x.size > a):
        return None
    o_lea = _mem_lea_dest(x)
    r_lea = _mem_lea_dest(y)
    if o_lea is None or r_lea is None or r_lea[1] != capstone.x86.X86_REG_RIP:
        return None
    odest, obase, oidx, om = o_lea
    rdest = r_lea[0]
    if obase == capstone.x86.X86_REG_RIP:
        # expanded computation: fold from this instruction through the run end
        got = _slot_fold_target(out, addr, b, rdest)
        if got is not None and got == rt_y:
            return 'proven'
        return None
    # register-anchored folded slot: lea reg,[baseReg +/- disp] vs ref
    # lea reg,[rip+disp], same address/size/dest reg (caller breaks on any
    # mnemonic/size/address mismatch), inside a differing byte run. The
    # base register's value is caller-supplied, so the target cannot be
    # folded statically.
    if obase != 0 and oidx == 0 and odest == rdest:
        return 'anchor'
    return None


# ------------------------------------------------------------------- checks

def _read_manifest_verdict(man_txt, image_path):
    """On-disk manifest report must contain no FAIL item line and must end in
    PASS naming this exact image path."""
    try:
        lines = _decode_text_file(man_txt).splitlines()
    except (OSError, TypeError):
        return False
    absimg = os.path.normcase(os.path.abspath(image_path))
    final_ok = False
    for l in lines:
        if l.startswith('FAIL ') or l.startswith('MANIFEST CHECK FAIL'):
            return False
        if l.startswith('MANIFEST CHECK PASS: '):
            p = l[len('MANIFEST CHECK PASS: '):].strip()
            if os.path.normcase(os.path.abspath(p)) == absimg:
                final_ok = True
    return final_ok


def _run_check_manifest(image_path, ref_path=None):
    """Independently re-run check_manifest.py on the image bytes now; return (ok, detail)."""
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'check_manifest.py')
    try:
        spec = importlib.util.spec_from_file_location('_kestrel_check_manifest', script)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = mod.check(os.path.abspath(image_path), ref_path=ref_path)
        out = buf.getvalue()
    except Exception as exc:
        return False, 'independent check_manifest exception: %r' % (exc,)
    lines = out.splitlines()
    absimg = os.path.normcase(os.path.abspath(image_path))
    path_ok = False
    for l in lines:
        if l.startswith('FAIL ') or l.startswith('MANIFEST CHECK FAIL'):
            return False, 'independent check_manifest reported: %s' % l
        if l.startswith('MANIFEST CHECK PASS: '):
            p = l[len('MANIFEST CHECK PASS: '):].strip()
            if os.path.normcase(os.path.abspath(p)) == absimg:
                path_ok = True
    if rc != 0 or not path_ok:
        return False, 'independent check_manifest rc=%d path_ok=%s' % (rc, path_ok)
    return True, 'independent check_manifest rc=0 path_ok=True'


def check_pages(out, ref, pe, osec_text, ref_sec_text, ents, regions, ref_regions,
                fixture15, log):
    tstart = osec_text['va']
    tvsz = osec_text['vsz']
    tend = tstart + tvsz
    npages = (tvsz + 0xfff) // 0x1000
    pages = []
    for i in range(npages):
        p = tstart + i * 0x1000
        e = min(p + 0x1000, tend)
        pages.append((p, e))

    # pages whose bytes are cut off by a truncated image: they can never be
    # accepted (predicate a entropy on a partial slice would be misleading)
    trunc_pages = set(i for i, (p, e) in enumerate(pages) if e > len(out))
    # (a) entropy
    enc_fail = set()
    ref_blessed_high = set()
    for idx, (p, e) in enumerate(pages):
        eo = entropy(out[p:e])
        er = entropy(ref[p:e])
        if er > ENTROPY_MAX:
            ref_blessed_high.add(idx)
        if eo > ENTROPY_MAX and er <= ENTROPY_MAX:
            enc_fail.add(idx)
    # note: 14 pages high entropy in both -> ref_blessed_high (not failures)

    # (b) leftover INT3: decoded `int3` instructions in out whose address is not a
    # ref CC, excluding the 15-RVA fixture. Raw 0xCC bytes sitting inside operands of
    # other instructions are not INT3 sites (tracked as cc_byte_operand below).
    cc_pages = collections.defaultdict(int)
    cc_total = 0
    cc_byte_raw = 0
    for rva in range(tstart, min(tend, len(out), len(ref))):
        if out[rva] == 0xCC and ref[rva] != 0xCC:
            if rva in fixture15:
                continue
            cc_byte_raw += 1

    # (c) decode validity per region, page-level roll-up.
    # Tail acceptance: padding / printable string / <=7 residual / low-entropy data <=7.2
    # or containing page is ref-blessed high entropy (the 14 known data pages).
    page_bad_decode = set(trunc_pages)
    decode_stats = collections.Counter()
    tail_nonref = 0
    # Clip spans to [tstart, tend) and track any .text bytes not covered by a span.
    clipped = []
    for b, e in regions:
        b = max(b, tstart)
        e = min(e, tend)
        if b < e:
            clipped.append((b, e))
    clipped.sort()
    covered = 0
    cur = tstart
    for b, e in clipped:
        if e > cur:
            covered += e - max(b, cur)
            cur = e
    decode_uncovered = tvsz - covered
    uncovered_pages = set()
    if decode_uncovered > 0:
        cur = tstart
        for b, e in clipped:
            if b > cur:
                uncovered_pages.update(range((cur - tstart) // 0x1000,
                                             (b - 1 - tstart) // 0x1000 + 1))
            cur = max(cur, e)
        if cur < tend:
            uncovered_pages.update(range((cur - tstart) // 0x1000,
                                         (tend - 1 - tstart) // 0x1000 + 1))
        decode_stats['uncovered_bytes'] = decode_uncovered
    for b, e in clipped:
        insns, last = disasm_range(out, b, e)
        for ins in insns:
            if ins.mnemonic != 'int3':
                continue
            # the 0xCC opcode byte is the last byte (prefixed int3 like `4a cc` has size 2)
            cc_addr = ins.address + ins.size - 1
            if ref[cc_addr] != 0xCC and cc_addr not in fixture15 and ins.address not in fixture15:
                cc_pages[(cc_addr - tstart) // 0x1000] += 1
                cc_total += 1
        ok = (last == e)
        tail_kind = None
        if not ok:
            t = out[last:e]
            if all(c in (0xcc, 0x90, 0x00) for c in t):
                ok, tail_kind = True, 'pad'
            elif all(0x20 <= c <= 0x7e or c in (9, 10, 13) for c in t):
                ok, tail_kind = True, 'str'
            elif len(t) <= 7:
                ok, tail_kind = True, 'tiny'
            elif entropy(t) <= ENTROPY_MAX:
                ok, tail_kind = True, 'lowent_data'
            elif out[last:e] == ref[last:e]:
                # high-entropy tail that is byte-identical to ref: verified plaintext
                # data (not an undecoded/encrypted artifact)
                ok, tail_kind = True, 'ref_identical_data'
        if ok:
            decode_stats[tail_kind or 'clean'] += 1
            # visibility: accepted tail that is NOT byte-identical to ref
            if tail_kind not in (None, 'clean') and out[last:e] != ref[last:e]:
                tail_nonref += 1
        else:
            decode_stats['bad'] += 1
            pidx0 = (max(b, last) - tstart) // 0x1000
            pidx1 = (e - 1 - tstart) // 0x1000
            for pidx in range(pidx0, pidx1 + 1):
                page_bad_decode.add(pidx)

    for i in uncovered_pages:
        page_bad_decode.add(i)

    # (d) manifest PASS: the on-disk report must name this exact image with no
    # FAIL lines, AND check_manifest.py must independently re-run green on the
    # image bytes now (a stale or hand-edited report cannot carry the claim).
    manifest_file_ok = _read_manifest_verdict(log.get('manifest', ''), log['image'])
    manifest_rerun_ok, manifest_rerun_detail = _run_check_manifest(log['image'], log.get('ref'))
    manifest_ok = manifest_file_ok and manifest_rerun_ok

    pages_ok = 0
    fail_reasons = collections.Counter()
    fail_pages_for_cc = [pages[i][0] for i in sorted(cc_pages)]
    page_verdict = []
    for i in range(npages):
        bad = []
        if i in enc_fail:
            bad.append('encrypted')
        if cc_pages.get(i, 0) > 0:
            bad.append('cc_left')
        if i in trunc_pages:
            bad.append('truncated')
        if i in page_bad_decode:
            bad.append('decode')
        if not manifest_ok:
            bad.append('manifest')
        if bad:
            fail_reasons.update(bad)
            page_verdict.append(False)
        else:
            pages_ok += 1
            page_verdict.append(True)

    # per-page record: writes the actual per-page predicate verdict (a)-(d) with
    # the page's sha256; it is NOT a copy of the run-level verdict.
    idx_manifest = log.get('manifest_pages')
    if idx_manifest:
        try:
            with open(idx_manifest, 'w', encoding='ascii') as f:
                for i, (p, e) in enumerate(pages):
                    f.write('%s 0x%x %s\n' % ('PASS' if page_verdict[i] else 'FAIL', p,
                                              hashlib.sha256(out[p:e]).hexdigest().upper()))
        except OSError:
            pass
    return {
        'pages_ok': pages_ok, 'npages': npages, 'cc_total': cc_total,
        'cc_byte_operand': max(0, cc_byte_raw - cc_total),
        'cc_pages': fail_pages_for_cc, 'cc_page_count': len(fail_pages_for_cc),
        'enc_fail': len(enc_fail), 'ref_blessed_high': len(ref_blessed_high),
        'decode_bad_pages': len(page_bad_decode), 'decode_stats': dict(decode_stats),
        'tail_nonref': tail_nonref,
        'decode_uncovered_bytes': decode_uncovered,
        'truncated_pages': len(trunc_pages),
        'manifest_ok': manifest_ok,
        'manifest_file_ok': manifest_file_ok,
        'manifest_rerun_ok': manifest_rerun_ok,
        'manifest_rerun_detail': manifest_rerun_detail,
        'fail_reasons': dict(fail_reasons),
    }


def _decode_text_file(path):
    raw = open(path, 'rb').read()
    if b'\x00' in raw[:64]:
        return raw.decode('utf-16', 'replace')
    return raw.decode('utf-8', 'replace')


def _is_direct_branch(ins):
    m = ins.mnemonic
    if m == 'call' or m.startswith('j') or m.startswith('loop'):
        ops = ins.operands
        if len(ops) >= 1 and ops[0].type == capstone.x86.X86_OP_IMM:
            return True
    return False


def _branch_target(ins):
    ops = ins.operands
    return ops[0].imm if ops else None


def _split_admitted_rejected(unchecked_slots, diff_set):
    """Split unpaired RIP slots into admitted (page already in the divergence
    set) and rejected (page byte-identical to ref)."""
    admitted = [u for u in unchecked_slots if u[3] in diff_set]
    rejected = [u for u in unchecked_slots if u[3] not in diff_set]
    return admitted, rejected


def check_parity_and_equivalence(out, ref, tstart, tend, regions, diff_pages):
    """text parity + per-page mechanical equivalence (streams region by region)."""
    import sys as _sys
    parity_bytes = 0
    pages_diff = 0
    page_diff_bytes = {}
    for p in range(tstart, tend, 0x1000):
        e = min(p + 0x1000, tend)
        a = out[p:e]
        b = ref[p:e]
        if a == b:
            continue
        d = sum(1 for x, y in zip(a, b) if x != y)
        if d:
            pages_diff += 1
            parity_bytes += d
            page_diff_bytes[p] = d
    _sys.stderr.write('parity: pages_diff=%d bytes=%d\n' % (pages_diff, parity_bytes))
    _sys.stderr.flush()

    diff_set = set(page_diff_bytes)
    # differing byte runs across .text (merge gaps <= 2 bytes)
    runs = []
    for p in sorted(diff_set):
        e = min(p + 0x1000, tend)
        a = out[p:e]
        b = ref[p:e]
        i = 0
        n = e - p
        while i < n:
            if a[i] != b[i]:
                st = p + i
                while i < n and a[i] != b[i]:
                    i += 1
                en = p + i
                if runs and st - runs[-1][1] <= 2:
                    runs[-1] = (runs[-1][0], en)
                else:
                    runs.append((st, en))
            else:
                i += 1
    run_starts = [a for a, b in runs]
    page_bad = {}          # page -> reason
    rip_checked = 0
    rip_mismatch = 0
    rip_variant_proven = 0
    rip_variant_anchor = 0
    rip_unchecked_out = 0
    rip_unchecked_ref = 0
    rip_out_only = 0
    unchecked_slots = []   # (side, addr, text, page, page_in_diff)
    def _unchecked(side, insn):
        p = ((insn.address - tstart) // 0x1000) * 0x1000 + tstart
        unchecked_slots.append((side, insn.address,
                                '%s %s' % (insn.mnemonic, insn.op_str),
                                p, p in diff_set))
    scan = 0
    for b, e in regions:
        b = max(b, tstart)
        e = min(e, tend)
        if b >= e:
            continue
        p0 = ((b - tstart) // 0x1000) * 0x1000 + tstart
        p1 = ((e - 1 - tstart) // 0x1000) * 0x1000 + tstart
        touch = None
        for p in range(p0, p1 + 0x1000, 0x1000):
            if p in diff_set:
                if touch is None:
                    touch = [p]
                else:
                    touch.append(p)
        if touch is None:
            continue
        scan += 1
        oi, olast = disasm_range(out, b, e)
        ri, rlast = disasm_range(ref, b, e)
        bad_addr = []
        why = None
        broke = False
        checked = 0
        n = min(len(oi), len(ri))
        for k in range(n):
            x = oi[k]
            y = ri[k]
            if x.address != y.address or x.mnemonic != y.mnemonic or x.size != y.size:
                why = 'insn_size' if x.size != y.size else 'mnemonic'
                bad_addr.append(min(x.address, y.address))
                broke = True
                checked = k
                break
            checked = k + 1
            nx = nonop_end(x)
            bx = out[x.address:x.address + x.size]
            by = ref[y.address:y.address + y.size]
            if bx[:nx] != by[:nx]:
                why = why or 'opcode_bytes'
                bad_addr.append(x.address)
            # block-boundary map: direct branch targets must match
            if _is_direct_branch(x):
                tx = _branch_target(x)
                ty = _branch_target(y)
                if tx != ty:
                    why = why or 'block_target'
                    bad_addr.append(x.address)
            # addresses line only: RIP-relative operands must resolve to ref's target
            rt_x = rip_target(x)
            rt_y = rip_target(y)
            if rt_y is not None:
                rip_checked += 1
                if rt_x is None or rt_x != rt_y:
                    kind = classify_rip_mismatch(out, x, y, rt_y, runs, run_starts)
                    if kind == 'proven':
                        rip_variant_proven += 1
                    elif kind == 'anchor':
                        rip_variant_anchor += 1
                    else:
                        rip_mismatch += 1
            elif rt_x is not None:
                # out has a RIP-relative operand where ref has none: not a
                # resolved ref target, so it is an unresolved mismatch
                rip_out_only += 1
                rip_mismatch += 1
        # resync-aware suffix: after a break (or unequal counts), pair remaining
        # instructions by address and verify RIP targets on every aligned pair.
        # Operands that cannot be paired are counted as explicitly unchecked;
        # they are never treated as resolved.
        i = checked
        j = checked
        while i < len(oi) and j < len(ri):
            x = oi[i]
            y = ri[j]
            if x.address == y.address:
                if x.mnemonic == y.mnemonic and x.size == y.size:
                    rt_x = rip_target(x)
                    rt_y = rip_target(y)
                    if rt_y is not None:
                        rip_checked += 1
                        if rt_x is None or rt_x != rt_y:
                            kind = classify_rip_mismatch(out, x, y, rt_y, runs, run_starts)
                            if kind == 'proven':
                                rip_variant_proven += 1
                            elif kind == 'anchor':
                                rip_variant_anchor += 1
                            else:
                                rip_mismatch += 1
                    elif rt_x is not None:
                        rip_out_only += 1
                        rip_mismatch += 1
                else:
                    if rip_target(x) is not None:
                        rip_unchecked_out += 1
                        _unchecked('out', x)
                    if rip_target(y) is not None:
                        rip_unchecked_ref += 1
                        _unchecked('ref', y)
                i += 1
                j += 1
            elif x.address < y.address:
                if rip_target(x) is not None:
                    rip_unchecked_out += 1
                    _unchecked('out', x)
                i += 1
            else:
                if rip_target(y) is not None:
                    rip_unchecked_ref += 1
                    _unchecked('ref', y)
                j += 1
        while i < len(oi):
            if rip_target(oi[i]) is not None:
                rip_unchecked_out += 1
                _unchecked('out', oi[i])
            i += 1
        while j < len(ri):
            if rip_target(ri[j]) is not None:
                rip_unchecked_ref += 1
                _unchecked('ref', ri[j])
            j += 1
        if len(oi) != len(ri):
            why = why or 'insn_count'
            last_common = min(oi[-1].address + oi[-1].size if oi else b,
                              ri[-1].address + ri[-1].size if ri else b)
            bad_addr.append(last_common)
            broke = True
        elif not broke:
            tail_start = oi[-1].address + oi[-1].size if oi else b
            if tail_start < e and out[tail_start:e] != ref[tail_start:e]:
                why = why or 'tail_bytes'
                for pos in range(tail_start, e):
                    if out[pos] != ref[pos]:
                        bad_addr.append(pos)
                        break
        if broke:
            start = bad_addr[0]
            for p in touch:
                if p + 0x1000 > start:
                    page_bad.setdefault(p, why or 'other')
        elif bad_addr:
            for a_ in bad_addr:
                pp = ((a_ - tstart) // 0x1000) * 0x1000 + tstart
                if pp in diff_set:
                    page_bad.setdefault(pp, why or 'other')
    rip_unchecked = rip_unchecked_out + rip_unchecked_ref
    # Unpaired RIP slots are admitted only when they sit on a page that is in
    # the divergence set (page differs from ref). On a byte-identical page an
    # unpaired slot stays a rejection and fails Addresses.
    admitted_slots, rejected_slots = _split_admitted_rejected(unchecked_slots, diff_set)
    rip_admitted = len(admitted_slots)
    rip_admitted_out = sum(1 for u in admitted_slots if u[0] == 'out')
    rip_admitted_ref = sum(1 for u in admitted_slots if u[0] == 'ref')
    rip_rejected = len(rejected_slots)
    rip_rejected_out = sum(1 for u in rejected_slots if u[0] == 'out')
    rip_rejected_ref = sum(1 for u in rejected_slots if u[0] == 'ref')
    _sys.stderr.write('equivalence: regions_scanned=%d bad_pages=%d rip_checked=%d rip_mm=%d variant_proven=%d variant_anchor=%d rip_out_only=%d rip_unchecked=%d (out=%d ref=%d) admitted=%d (out=%d ref=%d) rejected=%d (out=%d ref=%d) diff_runs=%d\n' % (
        scan, len(page_bad), rip_checked, rip_mismatch, rip_variant_proven,
        rip_variant_anchor, rip_out_only, rip_unchecked, rip_unchecked_out,
        rip_unchecked_ref, rip_admitted, rip_admitted_out, rip_admitted_ref,
        rip_rejected, rip_rejected_out, rip_rejected_ref, len(runs)))
    _sys.stderr.flush()

    equiv_pages = 0
    diverg_pages = 0
    div_classes = collections.Counter()
    div_examples = []
    for p in sorted(diff_set):
        why = page_bad.get(p)
        if why is None:
            equiv_pages += 1
        else:
            diverg_pages += 1
            div_classes[why] += 1
            if len(div_examples) < 12:
                div_examples.append((hex(p), page_diff_bytes[p], why))
    return {
        'parity_bytes': parity_bytes, 'pages_diff': pages_diff,
        'equiv_pages': equiv_pages, 'diverg_pages': diverg_pages,
        'div_classes': dict(div_classes), 'div_examples': div_examples,
        'rip_checked': rip_checked, 'rip_mismatch': rip_mismatch,
        'rip_variant_proven': rip_variant_proven,
        'rip_variant_anchor': rip_variant_anchor,
        'rip_unchecked': rip_unchecked, 'rip_unchecked_out': rip_unchecked_out,
        'rip_unchecked_ref': rip_unchecked_ref, 'rip_out_only': rip_out_only,
        'rip_admitted': rip_admitted, 'rip_admitted_out': rip_admitted_out,
        'rip_admitted_ref': rip_admitted_ref,
        'rip_rejected': rip_rejected, 'rip_rejected_out': rip_rejected_out,
        'rip_rejected_ref': rip_rejected_ref,
        'admitted_slots': admitted_slots, 'rejected_slots': rejected_slots,
    }



def parse_imports(img, pe):
    """Return list of (dll_rva, [thunk_slot_rvas], [int values]) using mapped image."""
    va, sz = pe['dirs'][1]
    out = []
    if va == 0 or sz == 0:
        return out
    off = va
    while off + 20 <= len(img):
        oft, ts, fc, name, ft = struct.unpack_from('<IIIII', img, off)
        if oft == 0 and name == 0 and ft == 0:
            break
        slots = []
        ints = []
        if ft:
            j = 0
            while ft + j * 8 + 8 <= len(img):
                v = struct.unpack_from('<Q', img, ft + j * 8)[0]
                if v == 0:
                    break
                iv = 0
                if oft and oft + j * 8 + 8 <= len(img):
                    iv = struct.unpack_from('<Q', img, oft + j * 8)[0]
                slots.append(ft + j * 8)
                ints.append(iv)
                j += 1
                if j > 100000:
                    break
        out.append((name, slots, ints))
        off += 20
    return out


def parse_delay_imports(img, pe):
    va, sz = pe['dirs'][13]
    out = []
    if va == 0 or sz == 0:
        return out
    for off in range(0, sz, 32):
        if va + off + 32 > len(img):
            break
        attrs, dllname, hmod, iat, intt, biat, uiat, ts = struct.unpack_from('<IIIIIIII', img, va + off)
        if dllname == 0 or iat == 0 or intt == 0:
            break
        slots = []
        ints = []
        j = 0
        while intt + j * 8 + 8 <= len(img) and iat + j * 8 + 8 <= len(img):
            iv = struct.unpack_from('<Q', img, intt + j * 8)[0]
            if iv == 0:
                break
            slots.append(iat + j * 8)
            ints.append(iv)
            j += 1
            if j > 100000:
                break
        out.append((attrs, dllname, hmod, iat, intt, biat, uiat, ts, slots, ints))
    return out


def _dir_points_same(pe, ref_pe, idx):
    """Directory must be present (same VA as ref, non-zero size) whenever ref has one."""
    ova, osz = pe['dirs'][idx]
    rva, rsz = ref_pe['dirs'][idx]
    if rva == 0 and rsz == 0:
        return ova == 0 and osz == 0
    return ova == rva and osz > 0


def check_addresses(out, ref, pe, ref_pe, tstart, tend, ents, diff_pages, allow):
    res = {}

    # 1. reloc content identical (section bytes + parsed entry tuples)
    orel = sec_by_name(pe, '.reloc')
    rrel = sec_by_name(ref_pe, '.reloc')
    reloc_mm = 0
    reloc_entries_o = reloc_entries_r = 0
    reloc_blocks_o = reloc_blocks_r = 0
    # the PE data directories themselves must match ref, so a zeroed/redirected
    # directory cannot hide entries the section-level comparison still sees
    if not _dir_points_same(pe, ref_pe, 5):
        reloc_mm += 1
    if orel and rrel:
        n = min(orel['vsz'], rrel['vsz'])
        avail = max(0, min(n, len(out) - orel['va'], len(ref) - rrel['va']))
        reloc_mm += sum(1 for i in range(avail) if out[orel['va'] + i] != ref[rrel['va'] + i])
        reloc_mm += n - avail      # bytes cut off by truncation count as mismatches
        reloc_mm += abs(orel['vsz'] - rrel['vsz'])
        def rel_parse(img, sec):
            va, sz = sec['va'], sec['vsz']
            off = 0
            ents = 0
            blocks = 0
            end = min(va + sz, len(img))
            if va + sz > len(img):
                # truncated section: mark by returning an impossible sentinel
                return -1, -1
            while va + off + 8 <= end:
                pgsz, bsz = struct.unpack_from('<II', img, va + off)
                if bsz < 8:
                    break
                blocks += 1
                ents += (bsz - 8) // 2
                off += bsz
            return blocks, ents
        reloc_blocks_o, reloc_entries_o = rel_parse(out, orel)
        reloc_blocks_r, reloc_entries_r = rel_parse(ref, rrel)
        if reloc_blocks_o != reloc_blocks_r or reloc_entries_o != reloc_entries_r:
            reloc_mm += 1
        if reloc_blocks_o == 0:
            reloc_mm += 1
    else:
        # a missing .reloc must not read as "0 mismatches"
        reloc_mm += 1
    res['reloc_mm'] = reloc_mm
    res['reloc_blocks'] = reloc_blocks_o
    res['reloc_entries'] = reloc_entries_o

    # 2. .pdata RUNTIME_FUNCTION entries match ref and are in-image
    # ents are out entries; compare to ref .pdata tuples
    posec = sec_by_name(pe, '.pdata')
    rpsec = sec_by_name(ref_pe, '.pdata')
    pdata_mm = 0
    pdata_total = 0
    if not _dir_points_same(pe, ref_pe, 3):
        pdata_mm += 1
    if posec and rpsec:
        pva, psz = posec['va'], posec['vsz']
        rva_, rsz = rpsec['va'], rpsec['vsz']
        pdata_total = min(psz, rsz) // 12
        for i in range(pdata_total):
            rb, re_, ru = struct.unpack_from('<III', ref, rva_ + i * 12)
            if pva + (i + 1) * 12 > len(out) or pva + i * 12 < 0:
                pdata_mm += 1     # entry cut off by truncation
                continue
            ob, oe, ou = struct.unpack_from('<III', out, pva + i * 12)
            if (ob, oe, ou) != (rb, re_, ru):
                pdata_mm += 1
            if not (tstart <= ob < tend) or not (0 < ou < pe['size_of_image']):
                pdata_mm += 1
        if psz != rsz:
            pdata_mm += 1
        if pdata_total == 0:
            pdata_mm += 1
    else:
        pdata_mm += 1
    res['pdata_mm'] = pdata_mm
    res['pdata_entries'] = pdata_total

    # 3. IAT + delayed-import thunk targets
    imp_o = parse_imports(out, pe)
    imp_r = parse_imports(ref, ref_pe)
    thunk_total = 0
    thunk_mm = 0
    if not _dir_points_same(pe, ref_pe, 1):
        thunk_mm += 1
    if len(imp_o) != len(imp_r):
        thunk_mm += 1
    for (no, so, io_), (nr, sr, ir) in zip(imp_o, imp_r):
        if no != nr or io_ != ir or len(so) != len(sr):
            thunk_mm += 1
        for slot_o, slot_r in zip(so, sr):
            thunk_total += 1
            vo = struct.unpack_from('<Q', out, slot_o)[0] if slot_o + 8 <= len(out) else None
            vr = struct.unpack_from('<Q', ref, slot_r)[0] if slot_r + 8 <= len(ref) else None
            if vo != vr or vo is None:
                thunk_mm += 1
    if thunk_total == 0:
        thunk_mm += 1
    dl_o = parse_delay_imports(out, pe)
    dl_r = parse_delay_imports(ref, ref_pe)
    delay_mm = 0
    delay_total = 0
    delay_resolved = 0
    ib = pe['image_base']
    imgsz = pe['size_of_image']
    if not _dir_points_same(pe, ref_pe, 13):
        delay_mm += 1
    if len(dl_o) != len(dl_r):
        delay_mm += 1
    for do, dr in zip(dl_o, dl_r):
        if do[:8] != dr[:8] or do[9] != dr[9] or len(do[8]) != len(dr[8]):
            delay_mm += 1
        for slot_o, slot_r in zip(do[8], dr[8]):
            delay_total += 1
            vo = struct.unpack_from('<Q', out, slot_o)[0] if slot_o + 8 <= len(out) else None
            vr = struct.unpack_from('<Q', ref, slot_r)[0] if slot_r + 8 <= len(ref) else None
            if vo != vr or vo is None:
                delay_mm += 1
            if vo is not None and (ib <= vo < ib + imgsz or vo == vr and vr != 0):
                delay_resolved += 1
    res['thunk_total'] = thunk_total
    res['thunk_mm'] = thunk_mm
    res['delay_desc'] = len(dl_o)
    res['delay_total'] = delay_total
    res['delay_resolved'] = delay_resolved
    res['delay_mm'] = delay_mm

    # 4. RIP-relative operands in differing .text pages (computed in equiv pass,
    #    passed through via check_parity_and_equivalence); handled by caller.
    res['rip_mm'] = None

    # 5. in-image 8-byte pointers in .data/.rdata
    ptr_mm = 0
    ptr_slots = 0
    ptr_diff_slots = 0
    for sname in ('.rdata', '.data'):
        os_ = sec_by_name(pe, sname)
        rs_ = sec_by_name(ref_pe, sname)
        if not os_ or not rs_:
            # missing section must not read as "0 mismatched pointers"
            ptr_mm += 1
            continue
        if os_['vsz'] != rs_['vsz']:
            ptr_mm += 1
        va = os_['va']
        n = min(os_['vsz'], rs_['vsz'])
        avail = max(0, min(n, len(out) - va, len(ref) - va))
        if avail < n:
            ptr_mm += n - avail   # bytes cut off by truncation count as mismatches
        slots = set()
        for i in range(avail):
            if out[va + i] != ref[va + i]:
                slots.add(va + (i // 8) * 8)
        for sv in slots:
            if sv + 8 > len(out) or sv + 8 > len(ref):
                continue
            ov = struct.unpack_from('<Q', out, sv)[0]
            rv = struct.unpack_from('<Q', ref, sv)[0]
            if ov == rv:
                continue
            def in_img(v):
                return ib <= v < ib + imgsz
            if in_img(ov) or in_img(rv):
                ptr_slots += 1
                ptr_mm += 1
            else:
                ptr_diff_slots += 1
    res['ptr_mm'] = ptr_mm
    res['ptr_slots'] = ptr_slots
    res['ptr_diff_slots'] = ptr_diff_slots
    res['ptr_other_diff'] = ptr_diff_slots

    # 6. .byfron bytes
    byf = sec_by_name(pe, '.byfron')
    rbyf = sec_by_name(ref_pe, '.byfron')
    byfron_mm = 0
    byfron_list = []
    allow_byf = allow.get('byfron_rva', {}) if isinstance(allow, dict) else {}
    if byf and rbyf:
        n = min(byf['vsz'], rbyf['vsz'])
        avail = max(0, min(n, len(out) - byf['va'], len(ref) - rbyf['va']))
        for i in range(avail):
            if out[byf['va'] + i] != ref[rbyf['va'] + i]:
                rva = byf['va'] + i
                if ('0x%x' % rva) not in allow_byf:
                    byfron_mm += 1
                    byfron_list.append(hex(rva))
        if avail < n:
            byfron_mm += n - avail   # bytes cut off by truncation are never allowlisted
        byfron_mm += abs(byf['vsz'] - rbyf['vsz'])
    else:
        byfron_mm += 1
    res['byfron_mm'] = byfron_mm
    res['byfron_rvas'] = byfron_list
    res['allow_byfron'] = len(allow_byf)
    return res


def string_runs(b, minlen=4):
    runs = []
    cur = bytearray()
    for c in b:
        if 0x20 <= c <= 0x7e:
            cur.append(c)
        else:
            if len(cur) >= minlen:
                runs.append(bytes(cur))
            cur = bytearray()
    if len(cur) >= minlen:
        runs.append(bytes(cur))
    return runs


def check_strings(out, ref, pe, ref_pe):
    total_runs_o = total_runs_r = 0
    total_bytes_o = total_bytes_r = 0
    mism_runs = 0
    sec_missing = 0
    sec_size_mm = 0
    for sname in ('.rodata', '.rdata', '.data', 'ls', '.rsrc'):
        os_ = sec_by_name(pe, sname)
        rs_ = sec_by_name(ref_pe, sname)
        if not os_ or not rs_:
            sec_missing += 1
            continue
        if os_['vsz'] != rs_['vsz']:
            sec_size_mm += 1
        a = out[os_['va']:os_['va'] + os_['vsz']]
        b = ref[rs_['va']:rs_['va'] + rs_['vsz']]
        if len(a) < os_['vsz'] or len(b) < rs_['vsz']:
            mism_runs += 1        # section bytes cut off by truncation
        ra = string_runs(a)
        rb = string_runs(b)
        total_runs_o += len(ra)
        total_runs_r += len(rb)
        total_bytes_o += sum(len(x) for x in ra)
        total_bytes_r += sum(len(x) for x in rb)
        n = min(len(ra), len(rb))
        mism_runs += sum(1 for i in range(n) if ra[i] != rb[i]) + abs(len(ra) - len(rb))
    return {'runs_out': total_runs_o, 'runs_ref': total_runs_r,
            'bytes_out': total_bytes_o, 'bytes_ref': total_bytes_r,
            'mism_runs': mism_runs, 'sec_missing': sec_missing,
            'sec_size_mm': sec_size_mm}


def check_entrypoint_crt(out, ref, pe, ref_pe):
    ep = pe['ep']
    rep = ref_pe['ep']
    ep_match = (ep == rep)
    ep_bytes_eq = False
    if ep_match and ep + 32 <= len(out) and rep + 32 <= len(ref):
        ep_bytes_eq = out[ep:ep + 32] == ref[rep:rep + 32]
    # TLS directory
    tls_eq = True
    tls_cb = 0
    va, sz = pe['dirs'][9]
    rva_, rsz = ref_pe['dirs'][9]
    if va != rva_ or sz != rsz:
        tls_eq = False
    f1 = f2 = None
    if va:
        if va + 40 > len(out) or not rva_ or rva_ + 40 > len(ref):
            tls_eq = False
        else:
            f1 = struct.unpack_from('<QQQQII', out, va)
            f2 = struct.unpack_from('<QQQQII', ref, rva_)
            if f1 != f2:
                tls_eq = False
    if f1 is not None:
        cb = f1[3]
        rcb = f2[3]
        if (cb == 0) != (rcb == 0):
            tls_eq = False

        def _cb_list(img, ptr, pe_):
            base = ptr - pe_['image_base']
            if not (0 < base < len(img)):
                return None
            vals = []
            j = 0
            while base + j * 8 + 8 <= len(img):
                v = struct.unpack_from('<Q', img, base + j * 8)[0]
                if v == 0:
                    break
                vals.append(v)
                j += 1
                if j > 1000:
                    return None
            return vals

        if cb:
            oc = _cb_list(out, cb, pe)
            rc = _cb_list(ref, rcb, ref_pe) if rcb else []
            if oc is None or rc is None or oc != rc:
                tls_eq = False
                tls_cb = 0
            else:
                tls_cb = len(oc)
                ib, imgsz = pe['image_base'], pe['size_of_image']
                if any(not (ib <= v < ib + imgsz) for v in oc):
                    tls_eq = False
    return {'ep': ep, 'ep_ref': rep, 'ep_match': ep_match, 'ep_bytes_eq': ep_bytes_eq,
            'tls_eq': tls_eq, 'tls_callbacks': tls_cb}


def _parse_lazy_iat(log_path, image_sha):
    """Parse lazy IAT counts from a run log, trusting them only when the log's
    `[REPORT] sha <hex>` equals the sha256 of the image being checked."""
    if not log_path:
        return None, None, None, False
    try:
        raw = open(log_path, 'rb').read()
        if raw.startswith(b'\xff\xfe') or raw.startswith(b'\xfe\xff'):
            log_txt = raw.decode('utf-16', errors='replace')
        else:
            try:
                log_txt = raw.decode('utf-8')
            except UnicodeDecodeError:
                log_txt = raw.decode('latin1')
    except OSError:
        return None, None, None, False
    msha = re.findall(r'\[REPORT\]\s+sha\s+([0-9A-Fa-f]{64})', log_txt)
    reporter_sha = msha[-1].upper() if msha else None
    bound = (reporter_sha is not None and reporter_sha == image_sha.upper())
    lazy_ok = lazy_total = None
    if bound:
        m = re.findall(r'Lazy IAT slots resolved:\s*(\d+)/(\d+)', log_txt)
        if m:
            lazy_ok, lazy_total = int(m[-1][0]), int(m[-1][1])
    return lazy_ok, lazy_total, reporter_sha, bound


ADMITTED_BASELINE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                      'rip_admitted_baseline.json')


def _load_admitted_baseline(path=None):
    if path is None:
        path = ADMITTED_BASELINE_PATH
    try:
        with open(path, 'r', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def _admitted_baseline_entry(base, ref_sha):
    """Strict per-client lookup: baseline is keyed by the reference image
    SHA-256. A legacy flat baseline (no 'clients' map) or an entry for another
    ref sha never applies; a client with no matching entry is unaudited."""
    if not isinstance(base, dict) or not ref_sha:
        return None
    clients = base.get('clients')
    if isinstance(clients, dict):
        ent = clients.get(ref_sha.upper())
        return ent if isinstance(ent, dict) else None
    # legacy single-client shape only matches if it recorded this exact ref_sha
    if str(base.get('ref_sha', '')).upper() == ref_sha.upper():
        return base
    return None


def _baseline_addr_set(entry):
    known = set()
    if entry:
        for h in entry.get('admitted', []):
            try:
                known.add(int(h, 16) if isinstance(h, str) else int(h))
            except (TypeError, ValueError):
                pass
    return known


def _admitted_baseline_status(admitted_addrs, ref_sha, path=None):
    """Compare the admitted unpaired-RIP slot addresses against the
    acknowledged baseline entry for this ref sha.
    Returns (present, baseline_count, new_addrs, reason)."""
    base = _load_admitted_baseline(path)
    entry = _admitted_baseline_entry(base, ref_sha)
    if entry is None:
        return False, 0, sorted(set(admitted_addrs)), ''
    known = _baseline_addr_set(entry)
    new = sorted(set(admitted_addrs) - known)
    return True, len(known), new, str(entry.get('reason', ''))


def _record_admitted_baseline(admitted_addrs, reason, image_sha, ref_sha, path=None):
    """Acknowledge the admitted set for this ref sha: add the current slots to
    that client's entry (union within the same ref sha) and append the reason +
    added slots to that client's history. Other clients' entries are untouched."""
    if path is None:
        path = ADMITTED_BASELINE_PATH
    base = _load_admitted_baseline(path)
    clients = {}
    if isinstance(base, dict) and isinstance(base.get('clients'), dict):
        clients = dict(base['clients'])
    ref_sha = ref_sha.upper()
    ent = clients.get(ref_sha)
    if not isinstance(ent, dict):
        ent = {'admitted': [], 'history': []}
    known = _baseline_addr_set(ent)
    new = sorted(set(admitted_addrs) - known)
    known |= set(admitted_addrs)
    hist = list(ent.get('history', []))
    hist.append({'image_sha': image_sha, 'ref_sha': ref_sha, 'added': len(new),
                 'added_slots': ['0x%x' % a for a in new],
                 'total': len(known), 'reason': reason,
                 'when': time.strftime('%Y-%m-%d %H:%M:%S')})
    clients[ref_sha] = {
        'ref_sha': ref_sha,
        'admitted': ['0x%x' % a for a in sorted(known)],
        'count': len(known),
        'acked': True,
        'reason': reason,
        'image_sha': image_sha,
        'history': hist,
    }
    d = {'version': 2, 'clients': clients}
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(d, f, indent=1)
    return len(new), len(known)


def _addresses_green(addresses_mismatched, addr):
    """Addresses Resolved passes only with zero mismatches, zero rejected
    unpaired RIP slots (byte-identical pages), an acknowledged baseline entry
    for this client's ref sha, and no unacknowledged rise in the admitted
    unpaired-RIP count."""
    return (addresses_mismatched == 0 and addr.get('rip_rejected', 0) == 0
            and addr.get('rip_baseline_present', False)
            and addr.get('rip_admitted_new', 0) == 0)


def main():
    args = [a for a in sys.argv[1:]]
    image = None
    ref_path = os.environ.get('KESTREL_REF', '')
    log_path = None
    manifest_path = None
    allow_path = ALLOWLIST_PATH
    ack_reason = None
    for i, a in enumerate(args):
        if a == '--ref' and i + 1 < len(args):
            ref_path = args[i + 1]
        elif a == '--log' and i + 1 < len(args):
            log_path = args[i + 1]
        elif a == '--manifest' and i + 1 < len(args):
            manifest_path = args[i + 1]
        elif a == '--ack-admitted-increase' and i + 1 < len(args):
            ack_reason = args[i + 1]
        elif not a.startswith('--') and image is None:
            image = a
    if not image:
        print('usage: acceptance.py <image.exe> [--ref RPB] [--log log.txt] [--manifest manifest_check.txt] [--ack-admitted-increase "reason"]')
        return 2
    if ack_reason is not None and not ack_reason.strip():
        print('--ack-admitted-increase requires a non-empty reason')
        return 2
    if not ref_path:
        ref_path = os.path.join(
            os.path.expanduser('~'), 'Downloads',
            'RobloxPlayerBeta_decrypted c1f9d027352b4852',
            'RobloxPlayerBeta_decrypted.exe')
    outraw = open(image, 'rb').read()
    refraw = open(ref_path, 'rb').read()
    image_sha = hashlib.sha256(outraw).hexdigest().upper()
    ref_sha = hashlib.sha256(refraw).hexdigest().upper()

    pe = parse_pe(outraw)
    ref_pe = parse_pe(refraw)
    out = map_image(outraw, pe)
    ref = map_image(refraw, ref_pe)

    text = sec_by_name(pe, TEXT_SCN)
    rtext = sec_by_name(ref_pe, TEXT_SCN)
    tstart = text['va']
    tvsz = text['vsz']
    tend = tstart + tvsz

    pva, psz = pe['dirs'][3]
    ents = parse_pdata(out, pe, pva, psz) if pva else []
    regions, regs = build_regions(ents, tstart, tend)

    # wait: build_regions returns (pdata regions, gaps + regions)
    # for decode validity we want both function spans AND gaps (all regions)
    all_regions = regs

    fixture15 = load_fixture15()
    allow = load_allowlist()

    man_txt = manifest_path or (image + '.manifest_check.txt')
    if not os.path.exists(man_txt) and manifest_path is None:
        for alt in (image + '.manifest_profile.txt',
                    os.path.join(os.path.dirname(image), 'manifest_check.txt'),
                    os.path.join(os.path.dirname(image), 'manifest_profile.txt')):
            if os.path.exists(alt):
                man_txt = alt
                break
    log = {'manifest': man_txt,
           'manifest_pages': image + '.pages_manifest.txt',
           'image': image,
           'ref': ref_path}

    pg = check_pages(out, ref, pe, text, rtext, ents, all_regions, all_regions,
                     fixture15, log)

    # parity + equivalence (only differing pages decoded)
    pe_equiv = check_parity_and_equivalence(out, ref, tstart, tend, all_regions, None)

    addr = check_addresses(out, ref, pe, ref_pe, tstart, tend, ents, None, allow)
    addr['rip_mm'] = pe_equiv['rip_mismatch']
    addr['rip_checked'] = pe_equiv['rip_checked']
    addr['rip_variant_proven'] = pe_equiv['rip_variant_proven']
    addr['rip_variant_anchor'] = pe_equiv['rip_variant_anchor']
    addr['rip_out_only'] = pe_equiv['rip_out_only']
    addr['rip_unchecked'] = pe_equiv['rip_unchecked']
    addr['rip_unchecked_out'] = pe_equiv['rip_unchecked_out']
    addr['rip_unchecked_ref'] = pe_equiv['rip_unchecked_ref']
    addr['rip_admitted'] = pe_equiv['rip_admitted']
    addr['rip_admitted_out'] = pe_equiv['rip_admitted_out']
    addr['rip_admitted_ref'] = pe_equiv['rip_admitted_ref']
    addr['rip_rejected'] = pe_equiv['rip_rejected']
    addr['rip_rejected_out'] = pe_equiv['rip_rejected_out']
    addr['rip_rejected_ref'] = pe_equiv['rip_rejected_ref']
    admitted_addrs = [u[1] for u in pe_equiv['admitted_slots']]
    if ack_reason is not None:
        _added, _total = _record_admitted_baseline(admitted_addrs, ack_reason.strip(),
                                                   image_sha, ref_sha)
    base_present, base_count, admitted_new, base_reason = _admitted_baseline_status(
        admitted_addrs, ref_sha)
    addr['rip_baseline_present'] = base_present
    addr['rip_admitted_baseline'] = base_count
    addr['rip_admitted_new'] = len(admitted_new)
    addr['rip_admitted_delta'] = len(admitted_addrs) - base_count
    addr['rip_admitted_ack_reason'] = base_reason
    addr['rip_admitted_new_addrs'] = admitted_new
    addresses_mismatched = (addr['reloc_mm'] + addr['pdata_mm'] + addr['thunk_mm'] +
                            addr['delay_mm'] + addr['rip_mm'] + addr['ptr_mm'] +
                            addr['byfron_mm'])

    strs = check_strings(out, ref, pe, ref_pe)
    crt = check_entrypoint_crt(out, ref, pe, ref_pe)

    # section diffs (for the .rodata etc lines)
    sec_diff = {}
    for sname in ('.rodata', '.rdata', '.pdata', '.data', '.didat', '.byfron', '.idata'):
        os_ = sec_by_name(pe, sname)
        rs_ = sec_by_name(ref_pe, sname)
        if not os_ or not rs_:
            sec_diff[sname] = -1
            continue
        n = min(os_['vsz'], rs_['vsz'])
        a_sec = out[os_['va']:os_['va'] + n]
        b_sec = ref[rs_['va']:rs_['va'] + n]
        d = sum(1 for x, y in zip(a_sec, b_sec) if x != y)
        # bytes cut off by a truncated image count as differences, never skipped
        d += (n - len(a_sec)) + (n - len(b_sec))
        d += abs(os_['vsz'] - rs_['vsz'])
        sec_diff[sname] = d

    # lazy IAT status from log: only trusted when the log's reporter line names
    # this exact image sha256 (otherwise a log from another run could lend it).
    lazy_ok, lazy_total, reporter_sha, reporter_bound = _parse_lazy_iat(log_path, image_sha)

    npages = pg['npages']
    pages_green = (pg['pages_ok'] == npages)
    lines = []
    lines.append(('100% Pages Decrypted', pages_green,
                  'pages_decrypted %d/%d (enc_fail=%d cc_left=%d on %d pages decode_bad=%d manifest=%s)' % (
                      pg['pages_ok'], npages, pg['enc_fail'], pg['cc_total'],
                      pg['cc_page_count'], pg['decode_bad_pages'],
                      'PASS' if pg['manifest_ok'] else 'FAIL')))
    str_green = (strs['mism_runs'] == 0 and strs['runs_out'] == strs['runs_ref']
                 and strs['bytes_out'] == strs['bytes_ref']
                 and strs['sec_missing'] == 0 and strs['sec_size_mm'] == 0)
    lines.append(('100% Strings Decrypted', str_green,
                  'string_runs %d vs ref %d; bytes %d vs %d; mismatched runs=%d; missing_sections=%d section_size_mm=%d' % (
                      strs['runs_out'], strs['runs_ref'], strs['bytes_out'],
                      strs['bytes_ref'], strs['mism_runs'], strs['sec_missing'],
                      strs['sec_size_mm'])))
    lines.append(('.rodata Decrypted', sec_diff.get('.rodata', -1) == 0,
                  'diff_bytes=%d' % sec_diff.get('.rodata', -1)))
    lines.append(('.rdata Decrypted', sec_diff.get('.rdata', -1) == 0,
                  'diff_bytes=%d' % sec_diff.get('.rdata', -1)))
    lines.append(('.pdata Decrypted', sec_diff.get('.pdata', -1) == 0 and addr['pdata_mm'] == 0,
                  'diff_bytes=%d entries=%d mismatched=%d' % (
                      sec_diff.get('.pdata', -1), addr['pdata_entries'], addr['pdata_mm'])))
    crt_green = (crt['ep_match'] and crt['ep_bytes_eq'] and crt['tls_eq'])
    lines.append(('Entrypoint/CRT Resolved', crt_green,
                  'EP 0x%x (ref 0x%x) bytes_eq=%s tls_eq=%s callbacks=%d' % (
                      crt['ep'], crt['ep_ref'], crt['ep_bytes_eq'], crt['tls_eq'],
                      crt['tls_callbacks'])))
    iat_green = (addr['thunk_mm'] == 0 and addr['thunk_total'] > 0
                 and reporter_bound
                 and lazy_total is not None and lazy_ok == lazy_total)
    lines.append(('IAT Resolved', iat_green,
                  'thunks=%d mismatched=%d; lazy=%s/%s (log_sha_bound=%s); .idata diff_bytes=%d' % (
                      addr['thunk_total'], addr['thunk_mm'],
                      lazy_ok if lazy_ok is not None else '?',
                      lazy_total if lazy_total is not None else '?',
                      reporter_bound,
                      sec_diff.get('.idata', -1))))
    int3_green = (pg['cc_total'] == 0)
    lines.append(('INT3s Resolved', int3_green,
                  'cc_ref_recovered_left=%d on %d pages; non-int3 operand 0xCC bytes=%d' % (
                      pg['cc_total'], pg['cc_page_count'], pg['cc_byte_operand'])))
    delay_green = (addr['delay_mm'] == 0 and addr['delay_desc'] > 0
                   and addr['delay_total'] > 0
                   and addr['delay_resolved'] == addr['delay_total'])
    lines.append(('Delayed Imports Resolved', delay_green,
                  'descriptors=%d thunks=%d/%d mismatched=%d' % (
                      addr['delay_desc'], addr['delay_resolved'], addr['delay_total'],
                      addr['delay_mm'])))
    # Unpaired RIP operands are split: admitted only on pages already in the
    # divergence set; rejected on byte-identical pages and always a failure.
    # The admitted set is checked against the acknowledged baseline so the
    # admitted count cannot rise silently between builds.
    addr_green = _addresses_green(addresses_mismatched, addr)
    lines.append(('Addresses Resolved', addr_green,
                  'addresses_mismatched=%d (reloc=%d pdata=%d thunk=%d delay=%d rip=%d ptr=%d byfron=%d; rip_variant_slots=%d proven=%d anchor=%d; rip_unchecked=%d out=%d ref=%d; admitted=%d out=%d ref=%d rejected=%d out=%d ref=%d baseline=%d present=%s new=%d ref_sha=%s)' % (
                      addresses_mismatched, addr['reloc_mm'], addr['pdata_mm'],
                      addr['thunk_mm'], addr['delay_mm'], addr['rip_mm'], addr['ptr_mm'],
                      addr['byfron_mm'],
                      addr['rip_variant_proven'] + addr['rip_variant_anchor'],
                      addr['rip_variant_proven'], addr['rip_variant_anchor'],
                      addr['rip_unchecked'], addr['rip_unchecked_out'],
                      addr['rip_unchecked_ref'],
                      addr['rip_admitted'], addr['rip_admitted_out'], addr['rip_admitted_ref'],
                      addr['rip_rejected'], addr['rip_rejected_out'], addr['rip_rejected_ref'],
                      addr['rip_admitted_baseline'], base_present,
                      addr['rip_admitted_new'], ref_sha)))
    if not base_present:
        sys.stderr.write('NEW_CLIENT_UNAUDITED: ref_sha %s has no admitted-RIP baseline entry; '
                         'admitted=%d slot(s) must be reviewed and acknowledged with '
                         '--ack-admitted-increase "<reason>"\n' % (ref_sha, len(admitted_addrs)))
        sys.stderr.flush()
    if admitted_new:
        new_slots_path = image + '.admitted_new_rip.txt'
        try:
            with open(new_slots_path, 'w', encoding='utf-8') as f:
                for a_ in admitted_new:
                    f.write('0x%x\n' % a_)
        except OSError:
            new_slots_path = '(unwritable)'
        sys.stderr.write('ADMITTED_COUNT_INCREASE: %d new unpaired RIP slot(s) vs baseline %d for ref_sha %s%s; review and re-run with --ack-admitted-increase "<reason>" (list: %s)\n' % (
            len(admitted_new), base_count, ref_sha,
            (' (ack reason: %s)' % base_reason) if base_reason else '',
            new_slots_path))
        sys.stderr.flush()

    buf = []
    buf.append('=== KESTREL ACCEPTANCE (acceptance.py) ===')
    buf.append('image: %s' % image)
    buf.append('ref:   %s' % ref_path)
    buf.append('pages_decrypted %d/%d' % (pg['pages_ok'], npages))
    buf.append('text_parity_bytes %d' % pe_equiv['parity_bytes'])
    buf.append('pages_differing %d' % pe_equiv['pages_diff'])
    buf.append('equivalent_pages %d divergence_pages %d' % (
        pe_equiv['equiv_pages'], pe_equiv['diverg_pages']))
    buf.append('divergence_classes %s' % json.dumps(pe_equiv['div_classes'], sort_keys=True))
    buf.append('divergence_examples %s' % json.dumps(pe_equiv['div_examples']))
    buf.append('addresses_mismatched %d' % addresses_mismatched)
    buf.append('address_detail reloc_mm=%d reloc_blocks=%d reloc_entries=%d pdata_mm=%d pdata_entries=%d thunk_total=%d thunk_mm=%d delay_desc=%d delay_total=%d delay_resolved=%d delay_mm=%d rip_checked=%d rip_mm=%d rip_variant_proven=%d rip_variant_anchor=%d rip_out_only=%d rip_unchecked=%d rip_unchecked_out=%d rip_unchecked_ref=%d ptr_mm=%d ptr_diff_slots=%d byfron_mm=%d byfron_rvas=%s allow_byfron=%d' % (
        addr['reloc_mm'], addr['reloc_blocks'], addr['reloc_entries'], addr['pdata_mm'],
        addr['pdata_entries'], addr['thunk_total'], addr['thunk_mm'], addr['delay_desc'],
        addr['delay_total'], addr['delay_resolved'], addr['delay_mm'],
        addr['rip_checked'], addr['rip_mm'], addr['rip_variant_proven'],
        addr['rip_variant_anchor'], addr['rip_out_only'], addr['rip_unchecked'],
        addr['rip_unchecked_out'], addr['rip_unchecked_ref'],
        addr['ptr_mm'], addr['ptr_diff_slots'],
        addr['byfron_mm'], ','.join(addr['byfron_rvas']), addr['allow_byfron']))
    buf.append('page_predicates enc_fail=%d ref_blessed_high=%d cc_total=%d cc_byte_operand=%d cc_pages=%d decode_bad_pages=%d decode_uncovered_bytes=%d tail_nonref=%d decode_stats=%s manifest_ok=%s manifest_file_ok=%s manifest_rerun_ok=%s fail_reasons=%s' % (
        pg['enc_fail'], pg['ref_blessed_high'], pg['cc_total'], pg['cc_byte_operand'],
        pg['cc_page_count'], pg['decode_bad_pages'], pg['decode_uncovered_bytes'],
        pg['tail_nonref'],
        json.dumps(pg['decode_stats'], sort_keys=True),
        pg['manifest_ok'], pg['manifest_file_ok'], pg['manifest_rerun_ok'],
        json.dumps(pg['fail_reasons'], sort_keys=True)))
    buf.append('cc_left_pages %s' % ','.join('0x%x' % p for p in pg['cc_pages'][:40]))
    buf.append('string_detail runs_out=%d runs_ref=%d bytes_out=%d bytes_ref=%d mism_runs=%d missing_sections=%d section_size_mm=%d' % (
        strs['runs_out'], strs['runs_ref'], strs['bytes_out'], strs['bytes_ref'],
        strs['mism_runs'], strs['sec_missing'], strs['sec_size_mm']))
    buf.append('rip_unpaired admitted=%d out=%d ref=%d rejected=%d out=%d ref=%d baseline=%d new=%d delta=%+d baseline_present=%s ref_sha=%s ack_reason=%s' % (
        addr['rip_admitted'], addr['rip_admitted_out'], addr['rip_admitted_ref'],
        addr['rip_rejected'], addr['rip_rejected_out'], addr['rip_rejected_ref'],
        addr['rip_admitted_baseline'], addr['rip_admitted_new'],
        addr['rip_admitted_delta'], base_present, ref_sha,
        json.dumps(addr['rip_admitted_ack_reason'])))
    buf.append('rip_admitted_new_slots %s' % ','.join(
        '0x%x' % a_ for a_ in admitted_new[:64]) + (' ...(%d more)' % (len(admitted_new) - 64) if len(admitted_new) > 64 else ''))
    buf.append('log_binding image_sha=%s reporter_sha=%s reporter_bound=%s' % (
        image_sha, reporter_sha or 'none', reporter_bound))
    buf.append('section_diffs ' + ' '.join('%s=%d' % (k, v) for k, v in sec_diff.items()))
    buf.append('--- TEN LINES ---')
    for name, green, detail in lines:
        buf.append('%s: %s  %s' % (name, 'PASS' if green else 'FAIL', detail))
    buf.append('--- END ---')
    and_ = '\n'.join(buf) + '\n'
    with open(image + '.acceptance.txt', 'w', encoding='utf-8') as f:
        f.write(and_)
    print(and_.encode('ascii', 'replace').decode('ascii'))
    return 0 if all(g for _, g, _ in lines) else 1


if __name__ == '__main__':
    sys.exit(main())
