#!/usr/bin/env python3
"""Analyze eboot.elf: discover all ARM/Thumb functions, exports, and resolved imports."""
import json
import os
import struct
import capstone

OUT_DIR = "/root/.gemini/antigravity-cli/scratch/toir-android-port"
ELF_PATH = os.path.join(OUT_DIR, "eboot.elf")
IMPORTS_TSV = os.path.join(OUT_DIR, "imports_resolved.tsv")

with open(ELF_PATH, "rb") as f:
    elf = f.read()

CODE_START = 0x81000000
CODE_END = 0x81000000 + 0x16E3D8
DATA_START = 0x8116F000
DATA_END = 0x8116F000 + 0x5C64

def vaddr_to_off(v):
    if CODE_START <= v < CODE_END:
        return 0x1000 + (v - CODE_START)
    if DATA_START <= v < DATA_END:
        return 0x170000 + (v - DATA_START)
    return None

# 1. Load resolved NID names
nid_map = {}
with open(IMPORTS_TSV, "r") as f:
    for line in f:
        parts = line.rstrip("\n").split("\t")
        if len(parts) >= 3:
            nid_map[(parts[0], int(parts[1], 16))] = parts[2]

# 2. Parse imports with stub addresses
mod_off = 0x1000 + 0x145488
gp, ent_top, ent_end, stub_top, stub_end = struct.unpack_from("<IIIII", elf, mod_off + 0x20)

imports = []
stub_addrs = set()
pos = stub_top
while pos < stub_end:
    off = 0x1000 + pos
    size, lver, lflags, nfuncs, nvars, ntls, _, lib_nid, lib_name_va, _, fnid_va, fentry_va = struct.unpack_from("<HHHHHHIIIIII", elf, off)
    no = vaddr_to_off(lib_name_va)
    lname = elf[no:no+64].split(b"\x00", 1)[0].decode("ascii", "replace")
    fnid_off = vaddr_to_off(fnid_va)
    fe_off = vaddr_to_off(fentry_va)
    for i in range(nfuncs):
        nid = struct.unpack_from("<I", elf, fnid_off + i * 4)[0]
        stub_va = struct.unpack_from("<I", elf, fe_off + i * 4)[0]
        fname = nid_map.get((lname, nid), f"nid_{nid:08x}")
        imports.append({
            "stub": stub_va & ~1,
            "lib_nid": lib_nid,
            "nid": nid,
            "kind": 0,
            "lib": lname,
            "name": fname,
        })
        stub_addrs.add(stub_va & ~1)
    pos += size

STUB_MIN = min(stub_addrs)

# 3. Scan for Thumb/ARM function prologues + BL/BLX targets in 0x81000000 .. STUB_MIN
md_thumb = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md_arm = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)

funcs = {0x811373e1}  # module_start

# Scan 16-bit/32-bit Thumb prologues: push {..., lr} (0xb5xx) and push.w {..., lr} (0xe92d 4xxx / 0xe92d xxxx with bit 14 set)
code_bytes = elf[0x1000 : 0x1000 + (STUB_MIN - CODE_START)]
for off in range(0, len(code_bytes) - 4, 2):
    va = CODE_START + off
    hw1 = struct.unpack_from("<H", code_bytes, off)[0]
    if (hw1 & 0xFF00) == 0xB500:
        funcs.add(va | 1)
    elif hw1 == 0xE92D:
        hw2 = struct.unpack_from("<H", code_bytes, off + 2)[0]
        if hw2 & 0x4000:  # LR in register list
            funcs.add(va | 1)

# Scan 32-bit ARM prologues: stmdb sp!, {..., lr} (cond 0xE92Dxxxx with bit 14 set)
for off in range(0, len(code_bytes) - 4, 4):
    va = CODE_START + off
    w = struct.unpack_from("<I", code_bytes, off)[0]
    if (w & 0xFFFF4000) == 0xE92D4000:
        funcs.add(va)

# Also scan 32-bit pointers in rodata/data (full CODE_START..CODE_END + DATA_START..DATA_END) that point to Thumb/ARM code
for seg_va, seg_off, seg_sz in [(CODE_START, 0x1000, CODE_END - CODE_START), (DATA_START, 0x170000, 0x5C64)]:
    for off in range(0, seg_sz - 4, 4):
        val = struct.unpack_from("<I", elf, seg_off + off)[0]
        v_clean = val & ~1
        if CODE_START <= v_clean < STUB_MIN and (val & 1):
            t_off = vaddr_to_off(v_clean)
            if list(md_thumb.disasm(elf[t_off:t_off+4], v_clean, count=1)):
                funcs.add(val)

# Harvest all BL/BLX immediate targets and movw+movt register pairs from Thumb code
movw_regs = {}
for ins in md_thumb.disasm(code_bytes, CODE_START):
    if ins.id in (capstone.arm.ARM_INS_BL, capstone.arm.ARM_INS_BLX):
        op_s = ins.op_str.strip()
        if op_s.startswith("#"):
            try:
                tgt = int(op_s[1:], 0)
                if CODE_START <= (tgt & ~1) < STUB_MIN:
                    key = tgt | (0 if ins.id == capstone.arm.ARM_INS_BLX else 1)
                    funcs.add(key)
            except ValueError:
                pass
    elif ins.mnemonic == "movw":
        parts = [p.strip() for p in ins.op_str.split(",")]
        if len(parts) == 2 and parts[1].startswith("#"):
            try:
                movw_regs[parts[0]] = (ins.address, int(parts[1][1:], 0) & 0xFFFF)
            except ValueError:
                pass
    elif ins.mnemonic == "movt":
        parts = [p.strip() for p in ins.op_str.split(",")]
        if len(parts) == 2 and parts[1].startswith("#") and parts[0] in movw_regs:
            w_addr, lo = movw_regs[parts[0]]
            if ins.address - w_addr <= 16:
                try:
                    hi = int(parts[1][1:], 0) & 0xFFFF
                    val = (hi << 16) | lo
                    v_clean = val & ~1
                    if CODE_START <= v_clean < STUB_MIN and (val & 1):
                        t_off = vaddr_to_off(v_clean)
                        if list(md_thumb.disasm(elf[t_off:t_off+4], v_clean, count=1)):
                            funcs.add(val)
                except ValueError:
                    pass

sorted_funcs = sorted(funcs)
print(f"Imports: {len(imports)}, Stub start: {STUB_MIN:#x}")
print(f"Discovered candidate functions: {len(sorted_funcs)}")
print(f"  Thumb: {sum(1 for f in sorted_funcs if f & 1)}, ARM: {sum(1 for f in sorted_funcs if not (f & 1))}")

out = {
    "module_name": "toi_psp2",
    "module_start": 0x811373e1,
    "process_param": 0x81174c24,
    "code_start": CODE_START,
    "code_end": CODE_END,
    "stub_min": STUB_MIN,
    "imports": imports,
    "functions": sorted_funcs,
}
with open(os.path.join(OUT_DIR, "analysis.json"), "w") as f:
    json.dump(out, f, indent=2)
print("Saved analysis.json")
