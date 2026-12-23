"""Kestrel acceptance honesty negative-test suite.

Parameterised by --run (directory holding image.exe, run.log,
image.exe.manifest_check.txt) and --ref (reference image). Defaults to the
current client (newver_run7 + version-c1f9d027352b4852 reference) so the suite
never goes stale when the client changes.

Exit code 0 = all cases pass, 1 = any case failed.
"""
import hashlib
import json
import os
import random
import re
import shutil
import struct
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import acceptance as A
import check_manifest as CM

argv = sys.argv[1:]
RUN = os.environ.get('KESTREL_RUN', os.path.join(ROOT, 'P1', 'probe10'))
REF = os.environ.get('KESTREL_REF', '')
i = 0
while i < len(argv):
    if argv[i] == '--run' and i + 1 < len(argv):
        RUN = argv[i + 1]
    elif argv[i] == '--ref' and i + 1 < len(argv):
        REF = argv[i + 1]
    elif argv[i] == '--out' and i + 1 < len(argv):
        RUN = argv[i + 1]
    i += 1
if not REF:
    REF = os.path.join(
        os.path.expanduser('~'), 'Downloads',
        'RobloxPlayerBeta_decrypted c1f9d027352b4852',
        'RobloxPlayerBeta_decrypted.exe')

IMG = os.path.join(RUN, 'image.exe')
LOG = os.path.join(RUN, 'run.log')
MAN = IMG + '.manifest_check.txt'
NEG = os.path.join(os.environ.get('TEMP', '.'), 'negdir')
os.makedirs(NEG, exist_ok=True)

results = []


def chk(name, cond, detail=''):
    ok = bool(cond)
    results.append((name, ok))
    print(('NEGTEST PASS ' if ok else 'NEGTEST FAIL ') + name
          + ((' :: ' + detail) if detail else ''))
    sys.stdout.flush()


raw = open(IMG, 'rb').read()
refraw = open(REF, 'rb').read()
pe = A.parse_pe(raw)
ref_pe = A.parse_pe(refraw)
ref = A.map_image(refraw, ref_pe)
out0 = bytearray(A.map_image(raw, pe))
t = A.sec_by_name(pe, '.text')
tstart, tend = t['va'], t['va'] + t['vsz']
pva, psz = pe['dirs'][3]
ents = A.parse_pdata(out0, pe, pva, psz)
allow = A.load_allowlist()
image_sha = hashlib.sha256(raw).hexdigest().upper()
ref_sha = hashlib.sha256(refraw).hexdigest().upper()


def sec(name, pel=pe):
    return A.sec_by_name(pel, name)


# ---------------- manifest disk verdict / independent rerun
chk('manifest_disk baseline', A._read_manifest_verdict(MAN, IMG) is True)
mtxt = A._decode_text_file(MAN)
_ml = next(l for l in mtxt.splitlines() if l.startswith('MANIFEST CHECK PASS: '))
_mp = _ml[len('MANIFEST CHECK PASS: '):].strip()
m_bad_path = os.path.join(NEG, 'man_badpath.txt')
open(m_bad_path, 'w', encoding='utf-8').write(
    mtxt.replace(_mp, r'X:\elsewhere\image.exe'))
chk('manifest_disk wrong path rejected', A._read_manifest_verdict(m_bad_path, IMG) is False)
m_bad_fail = os.path.join(NEG, 'man_failline.txt')
open(m_bad_fail, 'w', encoding='utf-8').write(
    mtxt.replace('MANIFEST CHECK PASS', 'MANIFEST CHECK FAIL'))
chk('manifest_disk FAIL verdict rejected', A._read_manifest_verdict(m_bad_fail, IMG) is False)
m_inject = os.path.join(NEG, 'man_injected.txt')
open(m_inject, 'w', encoding='utf-8').write('FAIL site 0xbd62 got=00 want=0f\n' + mtxt)
chk('manifest_disk injected FAIL line rejected', A._read_manifest_verdict(m_inject, IMG) is False)
chk('manifest_disk missing file rejected',
    A._read_manifest_verdict(os.path.join(NEG, 'nope.txt'), IMG) is False)

chk('manifest_rerun baseline', A._run_check_manifest(IMG)[0] is True)
TAM = os.path.join(NEG, 'tamper.exe')
shutil.copyfile(IMG, TAM)
chk('manifest_rerun tamper baseline', A._run_check_manifest(TAM)[0] is True)

tam = bytearray(raw)


def rewrite_tam():
    with open(TAM, 'wb') as f:
        f.write(tam)


ro = sec('.rodata')
o_ro = ro['rp']
tam[o_ro] ^= 0xff
rewrite_tam()
chk('manifest_rerun tampered .rodata fails', A._run_check_manifest(TAM)[0] is False)
tam[o_ro] ^= 0xff

def rva_off(rva):
    for s in pe['secs']:
        if s['va'] <= rva < s['va'] + ((s['vsz'] + 0xfff) & ~0xfff):
            return s['rp'] + (rva - s['va'])
    return rva

fp = rva_off(0x145000 + 0x10)
orig = tam[fp]; tam[fp] ^= 0xff; rewrite_tam()
chk('manifest_rerun tampered forced page fails', A._run_check_manifest(TAM)[0] is False)
tam[fp] = orig

so = rva_off(0xbd62)
orig = tam[so]; tam[so] ^= 0xff; rewrite_tam()
chk('manifest_rerun tampered .text site fails', A._run_check_manifest(TAM)[0] is False)
tam[so] = orig

dp = rva_off(0x693b000 + 0x20)
orig = tam[dp]; tam[dp] ^= 0xff; rewrite_tam()
chk('manifest_rerun tampered data page fails', A._run_check_manifest(TAM)[0] is False)
tam[dp] = orig
rewrite_tam()

# force tamper.exe back to pristine; make TAM2 with a .rodata byte flipped
shutil.copyfile(IMG, TAM)
TAM2 = os.path.join(NEG, 'tamper2.exe')
shutil.copyfile(IMG, TAM2)
with open(TAM2, 'r+b') as f:
    f.seek(o_ro); f.write(bytes([raw[o_ro] ^ 0xff]))

# ---------------- check_entrypoint_crt
crt = A.check_entrypoint_crt(out0, ref, pe, ref_pe)
chk('crt baseline green', crt['ep_match'] and crt['ep_bytes_eq'] and crt['tls_eq'], str(crt))
ep = pe['ep']
out0[ep] ^= 0xff
crt = A.check_entrypoint_crt(out0, ref, pe, ref_pe)
chk('crt tampered EP byte fails', not crt['ep_bytes_eq'])
out0[ep] ^= 0xff
pe_bad_ep = dict(pe); pe_bad_ep['ep'] = pe['ep'] + 1
crt = A.check_entrypoint_crt(out0, ref, pe_bad_ep, ref_pe)
chk('crt EP mismatch fails', not crt['ep_match'])
pe_oob = dict(pe); pe_oob['ep'] = len(out0) - 5
pe_oob_ref = dict(ref_pe); pe_oob_ref['ep'] = len(ref) - 5
crt = A.check_entrypoint_crt(out0, ref, pe_oob, pe_oob_ref)
chk('crt OOB EP no crash and not bytes_eq', crt['ep_match'] and not crt['ep_bytes_eq'])
tva = pe['dirs'][9][0]
if tva:
    out0[tva + 0x10] ^= 0xff
    crt = A.check_entrypoint_crt(out0, ref, pe, ref_pe)
    chk('crt tampered TLS struct fails', not crt['tls_eq'])
    out0[tva + 0x10] ^= 0xff
pe_tls0 = dict(pe); dirs = list(pe['dirs']); dirs[9] = (0, 0); pe_tls0['dirs'] = dirs
crt = A.check_entrypoint_crt(out0, ref, pe_tls0, ref_pe)
chk('crt missing TLS directory fails', not crt['tls_eq'])

# synthetic TLS callback checks
ib = 0x10000000
fout = bytearray(0x4000); fref = bytearray(0x4000)
fpe = {'ep': 0, 'image_base': ib, 'size_of_image': 0x4000, 'size_of_headers': 0,
       'dirs': [(0, 0)] * 16, 'secs': []}
dirs = list(fpe['dirs']); dirs[9] = (0x100, 40); fpe['dirs'] = dirs
fpe_ref = json.loads(json.dumps(fpe))
struct.pack_into('<QQQQII', fout, 0x100, 0, 0, 0, ib + 0x200, 0, 0)
struct.pack_into('<QQQQII', fref, 0x100, 0, 0, 0, ib + 0x200, 0, 0)
struct.pack_into('<QQ', fout, 0x200, ib + 0x300, 0)
struct.pack_into('<QQ', fref, 0x200, ib + 0x300, 0)
crt = A.check_entrypoint_crt(bytes(fout), bytes(fref), fpe, fpe_ref)
chk('crt synthetic callbacks baseline green',
    crt['ep_match'] and crt['tls_eq'] and crt['tls_callbacks'] == 1, str(crt))
struct.pack_into('<Q', fout, 0x200, ib + 0x310)
crt = A.check_entrypoint_crt(bytes(fout), bytes(fref), fpe, fpe_ref)
chk('crt callback array mismatch fails', not crt['tls_eq'] and crt['tls_callbacks'] == 0)
struct.pack_into('<Q', fout, 0x200, ib + 0x9000)
struct.pack_into('<Q', fref, 0x200, ib + 0x9000)
crt = A.check_entrypoint_crt(bytes(fout), bytes(fref), fpe, fpe_ref)
chk('crt out-of-image callback fails', not crt['tls_eq'])

# ---------------- lazy IAT helper
ok, tot, rsha, bound = A._parse_lazy_iat(LOG, image_sha)
chk('lazy baseline bound (all slots resolved)', bound and ok == tot and ok is not None,
    '%s/%s %s' % (ok, tot, bound))
ltxt = A._decode_text_file(LOG)
m = ltxt.rfind('[REPORT] sha ')
bad_log = os.path.join(NEG, 'log_badsha.txt')
open(bad_log, 'w', encoding='utf-16').write(
    ltxt[:m] + '[REPORT] sha ' + '0' * 64 + ltxt[ltxt.find('\n', m):])
ok, tot, rsha, bound = A._parse_lazy_iat(bad_log, image_sha)
chk('lazy wrong log SHA not bound', (not bound) and ok is None and tot is None)
no_rep = re.sub(r'\[REPORT\]\s+sha\s+[0-9A-Fa-f]{64}', '[REPORT] no sha', ltxt)
norep_log = os.path.join(NEG, 'log_noreport.txt')
open(norep_log, 'w', encoding='utf-16').write(no_rep)
ok, tot, rsha, bound = A._parse_lazy_iat(norep_log, image_sha)
chk('lazy missing REPORT SHA not bound', (not bound) and ok is None)
m_lazy = re.search(r'Lazy IAT slots resolved:\s*(\d+)/(\d+)', ltxt)
if m_lazy:
    lk, lt = int(m_lazy.group(1)), int(m_lazy.group(2))
    shrunk = ltxt.replace(m_lazy.group(0),
                          'Lazy IAT slots resolved: %d/%d' % (lk, lt + 1))
    shrunk_log = os.path.join(NEG, 'log_shrunk.txt')
    open(shrunk_log, 'w', encoding='utf-16').write(shrunk)
    ok, tot, rsha, bound = A._parse_lazy_iat(shrunk_log, image_sha)
    chk('lazy partial resolution is not all resolved',
        bound and ok == lk and tot == lt + 1 and ok != tot)
else:
    chk('lazy found Lazy IAT line in log', False)
ok, tot, rsha, bound = A._parse_lazy_iat(os.path.join(NEG, 'nope.log'), image_sha)
chk('lazy missing log file not bound', not bound and ok is None)

# ---------------- check_strings
st = A.check_strings(out0, ref, pe, ref_pe)
chk('strings baseline clean',
    st['mism_runs'] == 0 and st['sec_missing'] == 0 and st['sec_size_mm'] == 0
    and st['runs_out'] == st['runs_ref'])
pe_norod = json.loads(json.dumps(pe))
pe_norod['secs'] = [s for s in pe_norod['secs'] if s['name'] != '.rodata']
st = A.check_strings(out0, ref, pe_norod, ref_pe)
chk('strings missing section counted', st['sec_missing'] == 1)
pe_sz = json.loads(json.dumps(pe))
for s in pe_sz['secs']:
    if s['name'] == '.rodata':
        s['vsz'] += 1
st = A.check_strings(out0, ref, pe_sz, ref_pe)
chk('strings section size mismatch counted', st['sec_size_mm'] == 1)
ro_va = ro['va']
pos = next(i for i in range(ro_va, ro_va + ro['vsz'] - 3)
           if all(0x21 <= out0[i + k] <= 0x7e for k in range(4)))
orig = out0[pos]; out0[pos] = 0x21 if out0[pos] != 0x21 else 0x22
st = A.check_strings(out0, ref, pe, ref_pe)
chk('strings tampered printable byte fails', st['mism_runs'] > 0,
    'mism=%d' % st['mism_runs'])
out0[pos] = orig

# ---------------- check_addresses
a0 = A.check_addresses(out0, ref, pe, ref_pe, tstart, tend, ents, None, allow)
chk('addresses baseline zero',
    all(a0[k] == 0 for k in ('reloc_mm', 'pdata_mm', 'thunk_mm', 'delay_mm', 'ptr_mm', 'byfron_mm')),
    str({k: a0[k] for k in ('reloc_mm', 'pdata_mm', 'thunk_mm', 'delay_mm', 'ptr_mm', 'byfron_mm')}))


def addr_with(pel=pe, img=None):
    return A.check_addresses(img if img is not None else out0, ref, pel, ref_pe,
                             tstart, tend, ents, None, allow)


pe_nr = json.loads(json.dumps(pe)); pe_nr['secs'] = [s for s in pe_nr['secs'] if s['name'] != '.reloc']
chk('addresses missing .reloc fails', addr_with(pe_nr)['reloc_mm'] > 0)
pe_npd = json.loads(json.dumps(pe)); pe_npd['secs'] = [s for s in pe_npd['secs'] if s['name'] != '.pdata']
chk('addresses missing .pdata fails', addr_with(pe_npd)['pdata_mm'] > 0)
pe_nrd = json.loads(json.dumps(pe)); pe_nrd['secs'] = [s for s in pe_nrd['secs'] if s['name'] != '.rdata']
chk('addresses missing .rdata fails', addr_with(pe_nrd)['ptr_mm'] > 0)
pe_nbyf = json.loads(json.dumps(pe)); pe_nbyf['secs'] = [s for s in pe_nbyf['secs'] if s['name'] != '.byfron']
chk('addresses missing .byfron fails', addr_with(pe_nbyf)['byfron_mm'] > 0)
pe_d3 = json.loads(json.dumps(pe)); dd = list(pe_d3['dirs']); dd[3] = (0, 0); pe_d3['dirs'] = dd
chk('addresses zeroed .pdata directory fails', addr_with(pe_d3)['pdata_mm'] > 0)
pe_d1 = json.loads(json.dumps(pe)); dd = list(pe_d1['dirs']); dd[1] = (0, 0); pe_d1['dirs'] = dd
chk('addresses zeroed import directory fails', addr_with(pe_d1)['thunk_mm'] > 0)
pe_dm = json.loads(json.dumps(pe)); dd = list(pe_dm['dirs']); dd[13] = (0, 0); pe_dm['dirs'] = dd
chk('addresses zeroed delay directory fails', addr_with(pe_dm)['delay_mm'] > 0)

rel = sec('.reloc')
o = rel['va']
out0[o] ^= 0xff
chk('addresses tampered .reloc byte fails', addr_with()['reloc_mm'] > 0)
out0[o] ^= 0xff

out0[pva + 0x10] ^= 0xff
chk('addresses tampered .pdata entry fails', addr_with()['pdata_mm'] > 0)
out0[pva + 0x10] ^= 0xff

imp_o = A.parse_imports(bytes(out0), pe)
slot = imp_o[0][1][0]
out0[slot] ^= 0xff
chk('addresses tampered IAT slot fails', addr_with()['thunk_mm'] > 0)
out0[slot] ^= 0xff

dl = A.parse_delay_imports(bytes(out0), pe)
dslot = dl[0][8][0]
out0[dslot] ^= 0xff
chk('addresses tampered delay-import slot fails', addr_with()['delay_mm'] > 0)
out0[dslot] ^= 0xff

rd = sec('.rdata')
ib, imgsz = pe['image_base'], pe['size_of_image']
pslot = None
for i in range(rd['va'], min(rd['va'] + rd['vsz'] - 8, rd['va'] + 0x400000), 8):
    v = struct.unpack_from('<Q', out0, i)[0]
    if ib <= v < ib + imgsz:
        pslot = i; break
if pslot is not None:
    out0[pslot] ^= 0x01
    chk('addresses tampered in-image .rdata pointer fails', addr_with()['ptr_mm'] > 0)
    out0[pslot] ^= 0x01
else:
    chk('addresses found in-image pointer for test', False)

byf = sec('.byfron')
allow_byf = allow.get('byfron_rva', {})
bi = next(i for i in range(byf['va'], byf['va'] + byf['vsz']) if ('0x%x' % i) not in allow_byf)
out0[bi] ^= 0xff
chk('addresses tampered non-allowlisted .byfron byte fails', addr_with()['byfron_mm'] > 0)
out0[bi] ^= 0xff

# ---------------- check_pages focused synthetic single page
PAGEFILE = os.path.join(NEG, 'neg_pages_manifest.txt')
NB = bytearray(b'\x90' * 0x2000)
NB_REF = bytes(b'\x90' * 0x2000)
PEFT = {'name': '.text', 'va': 0x1000, 'vsz': 0x1000, 'rsz': 0x1000, 'rp': 0x1000}


def pages_case(outbuf, refbuf, regions, man=MAN, image_path=IMG):
    log = {'image': image_path, 'manifest': man, 'manifest_pages': PAGEFILE}
    return A.check_pages(bytes(outbuf), refbuf, pe, PEFT, PEFT, [], regions, regions, set(), log)


pg0 = pages_case(NB, NB_REF, [(0x1000, 0x2000)])
chk('pages synthetic baseline green', pg0['pages_ok'] == 1 and pg0['manifest_ok'],
    str(pg0['fail_reasons']))
chk('pages per-page record PASS', open(PAGEFILE).readline().startswith('PASS 0x1000 '))
nb = bytearray(NB); nb[0x1100] = 0xCC
pg = pages_case(nb, NB_REF, [(0x1000, 0x2000)])
chk('pages INT3 in out fails', pg['cc_total'] > 0 and pg['pages_ok'] == 0,
    'cc_total=%d' % pg['cc_total'])
chk('pages per-page record FAIL for INT3 page', open(PAGEFILE).readline().startswith('FAIL 0x1000 '))
nb2 = bytearray(b'\x00' * 0x1000) + bytearray(bytes(range(256)) * 16)
pg = pages_case(nb2, NB_REF, [(0x1000, 0x2000)])
chk('pages high-entropy page fails', pg['enc_fail'] == 1 and pg['pages_ok'] == 0)
nonprint = list(range(0, 0x20)) + list(range(0x7f, 0x100))
rr = random.Random(2)
rnd = bytes(rr.choice(nonprint) for _ in range(0xfff))
nb3 = bytearray(b'\x90' * 0x1000 + bytes([0x06]) + rnd)
pg = pages_case(nb3, NB_REF, [(0x1000, 0x2000)])
chk('pages undecodable high-entropy tail fails',
    pg['decode_bad_pages'] > 0 and pg['pages_ok'] == 0, str(pg['decode_stats']))
pg = pages_case(NB, NB_REF, [(0x1000, 0x1800)])
chk('pages uncovered bytes fails', pg['decode_uncovered_bytes'] == 0x800 and pg['pages_ok'] == 0,
    'uncovered=%d' % pg['decode_uncovered_bytes'])
pg = pages_case(NB, NB_REF, [(0x1000 - 0x10, 0x2000)])
chk('pages out-of-range span clipped not skipped',
    pg['decode_uncovered_bytes'] == 0 and pg['pages_ok'] == 1,
    'uncovered=%d' % pg['decode_uncovered_bytes'])
pg = pages_case(NB, NB_REF, [(0x1000, 0x2000)], man=m_bad_fail)
chk('pages manifest FAIL file fails',
    (not pg['manifest_ok']) and pg['pages_ok'] == 0 and pg['fail_reasons'].get('manifest'))
pg = pages_case(NB, NB_REF, [(0x1000, 0x2000)], man=m_bad_path)
chk('pages manifest wrong-path file fails',
    (not pg['manifest_file_ok']) and pg['pages_ok'] == 0)
pg = pages_case(NB, NB_REF, [(0x1000, 0x2000)], image_path=TAM2)
chk('pages manifest independent rerun on tampered image fails',
    (not pg['manifest_rerun_ok']) and pg['pages_ok'] == 0)
stale = os.path.join(NEG, 'stale_pass.txt')
open(stale, 'w', encoding='utf-8').write(
    'PASS site ok\nMANIFEST CHECK PASS: %s\n' % os.path.abspath(TAM2))
pg = pages_case(NB, NB_REF, [(0x1000, 0x2000)], man=stale, image_path=TAM2)
chk('pages stale PASS report vs tampered image fails',
    pg['manifest_file_ok'] and (not pg['manifest_rerun_ok']) and pg['pages_ok'] == 0)

# ---------------- truncation tamper (cut a region, not a byte flip)
trunc_cuts = {
    'mid_reloc': sec('.reloc')['rp'] + 0x10000,
    'mid_text': 0x4000000,
    'mid_pdata': sec('.pdata')['rp'] + 0x10000,
}
TAMT = os.path.join(NEG, 'trunc.exe')
_regions_nt, regs = A.build_regions(ents, tstart, tend)


def expect_pdata_len(cut):
    psec = sec('.pdata')
    prp = psec['rp']
    if prp >= cut or psz < 12:
        return 0
    return min(psz, cut - prp) // 12


for tname, cut in trunc_cuts.items():
    tb_raw = raw[:cut]
    tb = A.map_image(tb_raw, pe)
    try:
        en = A.parse_pdata(tb, pe, pva, psz)
        chk('trunc %s parse_pdata no crash, complete entries only' % tname,
            len(en) == expect_pdata_len(cut))
    except Exception as e:
        chk('trunc %s parse_pdata no crash, complete entries only' % tname, False, 'CRASH %r' % (e,))
    st = A.check_strings(tb, ref, pe, ref_pe)
    str_cut = any(s['rp'] + min(s['vsz'], s['rsz']) > cut for s in pe['secs']
                  if s['name'] in ('.rodata', '.rdata', '.data', 'ls', '.rsrc'))
    chk('trunc %s strings counted' % tname,
        (st['mism_runs'] > 0) if str_cut else (st['mism_runs'] == 0),
        'mism=%d str_cut=%s' % (st['mism_runs'], str_cut))
    ar = A.check_addresses(tb, ref, pe, ref_pe, tstart, tend, ents, None, allow)
    any_mm = (ar['reloc_mm'] > 0 or ar['pdata_mm'] > 0 or ar['thunk_mm'] > 0 or
              ar['delay_mm'] > 0 or ar['ptr_mm'] > 0 or ar['byfron_mm'] > 0)
    chk('trunc %s addresses mismatch no crash' % tname, any_mm,
        str({k: ar[k] for k in ('reloc_mm', 'pdata_mm', 'thunk_mm', 'delay_mm', 'ptr_mm', 'byfron_mm')}))
    with open(TAMT, 'wb') as f:
        f.write(tb_raw)
    try:
        pg = A.check_pages(tb, ref, pe, sec('.text'), sec('.text', ref_pe), ents, regs, regs,
                           A.load_fixture15(),
                           {'manifest': MAN, 'manifest_pages': PAGEFILE, 'image': TAMT})
        text_cut = cut < sec('.text')['rp'] + min(sec('.text')['vsz'], sec('.text')['rsz'])
        chk('trunc %s pages rejected' % tname,
            pg['pages_ok'] == 0 and (
                (pg['truncated_pages'] > 0 and pg['fail_reasons'].get('truncated')) if text_cut
                else (pg['truncated_pages'] == 0 and pg['manifest_ok'] is False)),
            'truncated=%d pages_ok=%d manifest_ok=%s' % (
                pg['truncated_pages'], pg['pages_ok'], pg['manifest_ok']))
    except Exception as e:
        chk('trunc %s pages rejected' % tname, False, 'CRASH %r' % (e,))
with open(TAMT, 'wb') as f:
    f.write(raw[:trunc_cuts['mid_reloc']])
chk('trunc manifest rerun not green', A._run_check_manifest(TAMT)[0] is False)
os.remove(TAMT)

# ---------------- unpaired RIP admission: identical page rejects, diff page admits
ref_t = bytearray(b'\x90' * 0x3000)
pat = bytes.fromhex('488d0510000000')
ref_t[0x2000:0x2f00] = (pat * ((0x2f00 - 0x2000) // 7 + 1))[:0x2f00 - 0x2000]
out_t = bytearray(ref_t)
out_t[0x1fff] = 0x66
r_id = A.check_parity_and_equivalence(bytes(out_t), bytes(ref_t), 0x1000, 0x3000,
                                      [(0x1000, 0x3000)], None)
chk('rip unpaired on byte-identical page is rejected',
    r_id['rip_rejected'] > 0 and r_id['rip_admitted'] > 0 and r_id['rip_rejected_ref'] == 1,
    'admitted=%d rejected=%d' % (r_id['rip_admitted'], r_id['rip_rejected']))
out_t2 = bytearray(out_t)
out_t2[0x2fff] ^= 0x01
r_df = A.check_parity_and_equivalence(bytes(out_t2), bytes(ref_t), 0x1000, 0x3000,
                                      [(0x1000, 0x3000)], None)
chk('rip unpaired on diff-set page is admitted',
    r_df['rip_rejected'] == 0 and r_df['rip_admitted'] == r_df['rip_unchecked'] and r_df['rip_admitted'] > 0,
    'admitted=%d rejected=%d' % (r_df['rip_admitted'], r_df['rip_rejected']))
chk('rip unpaired on identical page (no diff page) all rejected',
    all(u[3] not in {0x1000} for u in r_id['rejected_slots'])
    and len(r_id['rejected_slots']) == r_id['rip_rejected'])

# ---------------- admitted baseline helpers (strict per ref sha)
BL = os.path.join(NEG, 'bl_test.json')
if os.path.exists(BL):
    os.remove(BL)
RA = 'A' * 64
RB = 'B' * 64
present, cnt, new, reason = A._admitted_baseline_status([0x10, 0x20], RA, BL)
chk('baseline missing (new client) -> unaudited, all slots new',
    (not present) and cnt == 0 and new == [0x10, 0x20])
chk('addresses gate: unaudited new client fails',
    not A._addresses_green(0, {'rip_rejected': 0, 'rip_baseline_present': False, 'rip_admitted_new': 0}))
A._record_admitted_baseline([0x10, 0x20], 'unit test reason', 'SHA1', RA, BL)
present, cnt, new, reason = A._admitted_baseline_status([0x10, 0x20], RA, BL)
chk('baseline recorded for ref sha -> present, no new',
    present and cnt == 2 and new == [] and reason == 'unit test reason')
present, cnt, new, reason = A._admitted_baseline_status([0x10, 0x20, 0x30], RA, BL)
chk('baseline detects admitted-count rise', present and cnt == 2 and new == [0x30])
A._record_admitted_baseline([0x10, 0x20, 0x30], 'second reason', 'SHA2', RA, BL)
d = json.load(open(BL, 'r', encoding='utf-8'))
ent = d['clients'][RA]
chk('baseline history records added slots and reason',
    len(ent['history']) == 2 and ent['history'][-1]['added'] == 1
    and ent['history'][-1]['added_slots'] == ['0x30']
    and ent['history'][-1]['reason'] == 'second reason'
    and ent['reason'] == 'second reason' and ent.get('acked') is True)
chk('baseline shrunk set still has no new slots vs union',
    A._admitted_baseline_status([0x10, 0x30], RA, BL)[2] == [])
# drop then rise above ack
A._record_admitted_baseline([0x10], 'drop ack', 'SHA3', RA, BL)
present, cnt, new, reason = A._admitted_baseline_status([0x10, 0x20], RA, BL)
chk('baseline drop-then-rise within ack -> no new',
    present and new == [] and cnt == 3)
present, cnt, new, reason = A._admitted_baseline_status([0x10, 0x20, 0x40], RA, BL)
chk('baseline drop-then-rise above ack -> new slot flagged',
    present and new == [0x40])
# wrong-hash entry present: only current hash counts
present_b, cnt_b, new_b, _ = A._admitted_baseline_status([0x10, 0x20], RB, BL)
chk('baseline wrong-hash entry does not apply -> unaudited',
    (not present_b) and cnt_b == 0 and new_b == [0x10, 0x20])
A._record_admitted_baseline([0x20], 'ref B reason', 'SHAB', RB, BL)
d = json.load(open(BL, 'r', encoding='utf-8'))
chk('baseline recording ref B keeps ref A entry untouched',
    d['clients'][RA]['count'] == 3 and d['clients'][RB]['count'] == 1
    and d['clients'][RB]['admitted'] == ['0x20'])
present_a, cnt_a, new_a, _ = A._admitted_baseline_status([0x10, 0x20, 0x30], RA, BL)
chk('baseline ref A still matches after ref B ack', present_a and cnt_a == 3 and new_a == [])
# legacy flat baseline (no clients map, no ref_sha) never applies
legacy = os.path.join(NEG, 'bl_legacy.json')
json.dump({'admitted': ['0x10', '0x20'], 'count': 2, 'reason': 'legacy'}, open(legacy, 'w'))
present_l, cnt_l, new_l, _ = A._admitted_baseline_status([0x10], RA, legacy)
chk('legacy flat baseline ignored (unaudited)', (not present_l) and cnt_l == 0 and new_l == [0x10])
chk('addresses gate: rejected slot fails',
    not A._addresses_green(0, {'rip_rejected': 1, 'rip_baseline_present': True, 'rip_admitted_new': 0}))
chk('addresses gate: unacked admitted increase fails',
    not A._addresses_green(0, {'rip_rejected': 0, 'rip_baseline_present': True, 'rip_admitted_new': 1}))
chk('addresses gate: acked admitted + zero rejected passes',
    A._addresses_green(0, {'rip_rejected': 0, 'rip_baseline_present': True, 'rip_admitted_new': 0}))
chk('addresses gate: mismatch fails regardless',
    not A._addresses_green(1, {'rip_rejected': 0, 'rip_baseline_present': True, 'rip_admitted_new': 0}))

# ---------------- freeze_anchors: derived, hash-bound anchors
import freeze_anchors as FA

ANCH = os.path.join(ROOT, 'anchors.json')
anch = json.load(open(ANCH, 'r', encoding='utf-8'))
chk('anchors bound to current ref + image sha',
    anch.get('ref_sha256') == ref_sha and anch.get('verified_image_sha256') == image_sha,
    'ref=%s img=%s' % (anch.get('ref_sha256'), anch.get('verified_image_sha256')))
chk('anchors reproduce pinned sets (3 sites, 7 forced, 3 data, 13 locks)',
    len(anch['sites']) == 3 and len(anch['forced_pages']) == 7
    and len(anch['data_pages']) == 3 and len(anch['section_locks']) == 13,
    'sites=%d forced=%d data=%d locks=%d' % (
        len(anch['sites']), len(anch['forced_pages']),
        len(anch['data_pages']), len(anch['section_locks'])))
# reference bytes at each pinned site/tail equal the anchors (anchors derived from ref)
_Sref = FA.secs(refraw)
_site_ok = all(
    refraw[FA.rva_to_off(_Sref, int(s['rva'], 0)):FA.rva_to_off(_Sref, int(s['rva'], 0)) + len(bytes.fromhex(s['hex']))]
    == bytes.fromhex(s['hex']) for s in anch['sites'])
_t = anch['tail']
_to = FA.rva_to_off(_Sref, int(_t['rva'], 0))
chk('anchor site/tail bytes are reference bytes', _site_ok and refraw[_to:_to + len(bytes.fromhex(_t['hex']))] == bytes.fromhex(_t['hex']))
chk('freeze_anchors --check accepts bound ref', FA.main(['--check', '--ref', REF, '--anchors', ANCH]) == 0)

# derive matches anchor JSON on the verified run
_force = open(IMG + '.force.txt', 'r', encoding='utf-8', errors='replace').read()
_fa, _fp = FA.derive(refraw, raw, _force)
chk('freeze_anchors derive is clean on verified run', not _fp, '; '.join(_fp[:3]))
chk('freeze_anchors derive reproduces anchor JSON', _fa == anch,
    '' if _fa == anch else 'derived keys differ')

# tampering any anchored output byte makes derive refuse
_Sout = FA.secs(raw)
def _derive_tamper(rva, ln=1):
    b = bytearray(raw)
    off = FA.rva_to_off(_Sout, rva)
    b[off] ^= 0xff
    a, p = FA.derive(refraw, bytes(b), _force)
    return len(p) > 0
chk('freeze_anchors refuses tampered site', _derive_tamper(0xbd62))
chk('freeze_anchors refuses tampered tail', _derive_tamper(0x6939b80))
chk('freeze_anchors refuses tampered forced page', _derive_tamper(0x145000 + 0x20))
chk('freeze_anchors refuses tampered data page', _derive_tamper(0x693b000 + 0x20))
# tampering a section lock body (outside pinned data pages) drops it from locks instead of blessing it
b = bytearray(raw)
_rd = next(s for s in _Sout if s['name'] == '.reloc')
b[_rd['rp'] + 0x100] ^= 0xff
_a2, _p2 = FA.derive(refraw, bytes(b), _force)
chk('freeze_anchors does not lock a differing section',
    (not _p2) and '.reloc' not in _a2['section_locks'] and len(_a2['section_locks']) == 12)

# check_manifest refuses wrong-ref anchors, missing ref, missing anchors, bad schema
badanch = os.path.join(NEG, 'anchors_wrongref.json')
d = dict(anch); d['ref_sha256'] = '0' * 64
json.dump(d, open(badanch, 'w', encoding='utf-8'))
import contextlib, io as _io
def _cm(path, refp=None, ap=None):
    buf = _io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = CM.check(path, ref_path=refp, anchors_path=ap)
    return rc, buf.getvalue()
_rc, _out = _cm(IMG, refp=REF, ap=badanch)
chk('check_manifest rejects anchors bound to a different ref',
    _rc != 0 and 'anchors ref binding' in _out, 'rc=%d' % _rc)
_rc, _out = _cm(IMG, refp=os.path.join(NEG, 'no_such_ref.exe'), ap=ANCH)
chk('check_manifest rejects missing reference when ref required', _rc != 0)
_rc, _out = _cm(IMG, refp=REF, ap=os.path.join(NEG, 'no_such_anchors.json'))
chk('check_manifest fails when anchors file missing', _rc != 0 and 'anchors load' in _out)
badschema = os.path.join(NEG, 'anchors_badschema.json')
d = dict(anch); d['schema'] = 99
json.dump(d, open(badschema, 'w', encoding='utf-8'))
_rc, _out = _cm(IMG, refp=REF, ap=badschema)
chk('check_manifest rejects unsupported anchors schema', _rc != 0 and 'anchors load' in _out)
chk('freeze_anchors --check rejects wrong-ref anchors',
    FA.main(['--check', '--ref', REF, '--anchors', badanch]) != 0)
_rc, _out = _cm(IMG, refp=REF, ap=ANCH)
chk('check_manifest default-bound rerun passes on verified image',
    _rc == 0 and 'MANIFEST CHECK PASS' in _out)

bad = [n for n, ok in results if not ok]
print('NEGTEST SUMMARY total=%d passed=%d failed=%d' % (len(results), len(results) - len(bad), len(bad)))
if bad:
    print('FAILED:', bad)
sys.exit(1 if bad else 0)
