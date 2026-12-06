#!/usr/bin/env python3
"""Static ARM32/Thumb-2 -> C recompiler targeting VitaRT's arc.h / arc_abi.h ABI."""
import json
import os
import struct
import capstone
from capstone.arm import *
from collections import Counter

OUT_DIR = "/root/.gemini/antigravity-cli/scratch/toir-android-port"
GEN_DIR = os.path.join(OUT_DIR, "gen")
ELF_PATH = os.path.join(OUT_DIR, "eboot.elf")
ANALYSIS_PATH = os.path.join(OUT_DIR, "analysis.json")

with open(ELF_PATH, "rb") as f:
    elf = f.read()
with open(ANALYSIS_PATH, "r") as f:
    analysis = json.load(f)

CODE_START = analysis["code_start"]
CODE_END = analysis["code_end"]
STUB_MIN = analysis["stub_min"]
DATA_START = 0x8116F000
DATA_END = DATA_START + 0x5C64

def vaddr_to_off(v):
    if CODE_START <= v < CODE_END:
        return 0x1000 + (v - CODE_START)
    if DATA_START <= v < DATA_END:
        return 0x170000 + (v - DATA_START)
    return None

stub_set = {imp["stub"] for imp in analysis["imports"]}
func_list = analysis["functions"]
func_set = set(func_list)
func_clean_set = {f & ~1 for f in func_list}

# Build sorted clean addresses to bound linear/BB scan
sorted_clean = sorted(func_clean_set)
next_func_map = {}
for i, a in enumerate(sorted_clean):
    nxt = sorted_clean[i + 1] if i + 1 < len(sorted_clean) else STUB_MIN
    next_func_map[a] = min(nxt, STUB_MIN)

md_thumb = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md_arm = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
md_thumb.detail = True
md_arm.detail = True

REG_MAP = {
    ARM_REG_R0: "ctx->r[0]", ARM_REG_R1: "ctx->r[1]", ARM_REG_R2: "ctx->r[2]", ARM_REG_R3: "ctx->r[3]",
    ARM_REG_R4: "ctx->r[4]", ARM_REG_R5: "ctx->r[5]", ARM_REG_R6: "ctx->r[6]", ARM_REG_R7: "ctx->r[7]",
    ARM_REG_R8: "ctx->r[8]", ARM_REG_R9: "ctx->r[9]", ARM_REG_R10: "ctx->r[10]", ARM_REG_R11: "ctx->r[11]",
    ARM_REG_R12: "ctx->r[12]", ARM_REG_SP: "ctx->r[13]", ARM_REG_LR: "ctx->r[14]", ARM_REG_PC: "ctx->r[15]",
    ARM_REG_SB: "ctx->r[9]", ARM_REG_SL: "ctx->r[10]", ARM_REG_FP: "ctx->r[11]", ARM_REG_IP: "ctx->r[12]",
}

CC_MAP = {
    ARM_CC_EQ: "ctx->z",
    ARM_CC_NE: "!ctx->z",
    ARM_CC_HS: "ctx->c",
    ARM_CC_LO: "!ctx->c",
    ARM_CC_MI: "ctx->n",
    ARM_CC_PL: "!ctx->n",
    ARM_CC_VS: "ctx->v",
    ARM_CC_VC: "!ctx->v",
    ARM_CC_HI: "(ctx->c && !ctx->z)",
    ARM_CC_LS: "(!ctx->c || ctx->z)",
    ARM_CC_GE: "(ctx->n == ctx->v)",
    ARM_CC_LT: "(ctx->n != ctx->v)",
    ARM_CC_GT: "(!ctx->z && ctx->n == ctx->v)",
    ARM_CC_LE: "(ctx->z || ctx->n != ctx->v)",
    ARM_CC_AL: "1",
}

def reg_idx(r):
    s = REG_MAP.get(r)
    if not s:
        return None
    return int(s[7:-1])

def shift_expr(base, stype, sval):
    if stype == ARM_SFT_INVALID or sval == 0:
        return base
    if stype == ARM_SFT_ASR:
        return f"ARC_SHIFT_ASR({base}, {sval})"
    if stype == ARM_SFT_LSL:
        return f"ARC_SHIFT_LSL({base}, {sval})"
    if stype == ARM_SFT_LSR:
        return f"ARC_SHIFT_LSR({base}, {sval})"
    if stype == ARM_SFT_ROR:
        return f"ARC_SHIFT_ROR({base}, {sval})"
    if stype == ARM_SFT_RRX:
        return f"((({base}) >> 1) | (ctx->c << 31))"
    if stype == ARM_SFT_ASR_REG:
        return f"ARC_SHIFT_ASR({base}, {REG_MAP[sval]})"
    if stype == ARM_SFT_LSL_REG:
        return f"ARC_SHIFT_LSL({base}, {REG_MAP[sval]})"
    if stype == ARM_SFT_LSR_REG:
        return f"ARC_SHIFT_LSR({base}, {REG_MAP[sval]})"
    if stype == ARM_SFT_ROR_REG:
        return f"ARC_SHIFT_ROR({base}, {REG_MAP[sval]})"
    return base

def op_expr(op, ins_pc_val):
    if op.type == ARM_OP_IMM:
        return f"{op.imm & 0xFFFFFFFF:#x}u"
    if op.type == ARM_OP_REG:
        base = f"{ins_pc_val:#x}u" if op.reg == ARM_REG_PC else REG_MAP.get(op.reg, "0u")
        if op.shift.type != ARM_SFT_INVALID:
            return shift_expr(base, op.shift.type, op.shift.value)
        return base
    return "0u"

def mem_addr(op, ins_pc_val):
    base = f"{ins_pc_val:#x}u" if op.mem.base == ARM_REG_PC else REG_MAP[op.mem.base]
    if op.mem.base == ARM_REG_PC:
        # ARM/Thumb PC-relative aligned down to 4 bytes
        base = f"{(ins_pc_val & ~3):#x}u"
    parts = [base]
    if op.mem.index != ARM_REG_INVALID:
        idx = REG_MAP[op.mem.index]
        if op.shift.type != ARM_SFT_INVALID:
            idx = shift_expr(idx, op.shift.type, op.shift.value)
        elif op.mem.lshift:
            idx = f"({idx} << {op.mem.lshift})"
        parts.append(f"(-{idx})" if op.subtracted else idx)
    if op.mem.disp != 0:
        d = op.mem.disp
        parts.append(f"((uint32_t)({d}))")
    return "(" + " + ".join(parts) + ")"

unimpl_counts = Counter()
total_insns = 0
translated_insns = 0

def translate_insn(ins, is_thumb, bb_addrs, func_start_clean):
    global total_insns, translated_insns
    total_insns += 1
    pc = ins.address
    pc_val = pc + (4 if is_thumb else 8)
    mn = ins.mnemonic.split(".")[0]
    ops = ins.operands
    cc = ins.cc
    cond = CC_MAP.get(cc, "1")
    lines = []

    def emit(stmt):
        lines.append(stmt)

    # Check if this is a branch inside current function
    def branch_target(tgt_va):
        if tgt_va in bb_addrs:
            return f"goto L_{tgt_va:08x};"
        t_clean = tgt_va & ~1
        if t_clean in stub_set:
            return f"arc_dispatch(ctx, {t_clean:#x}u, {pc:#x}u); return;"
        if tgt_va in func_set or (tgt_va | (1 if is_thumb else 0)) in func_set:
            key = tgt_va if tgt_va in func_set else (tgt_va | (1 if is_thumb else 0))
            return f"fn_{key:08x}(ctx); return;"
        return f"arc_dispatch(ctx, {tgt_va | (1 if is_thumb else 0):#x}u, {pc:#x}u); return;"

    ok = True
    if mn in ("nop", "it", "ite", "itt", "itee", "itet", "itte", "ittt", "iteee", "itett", "pld", "dmb", "dsb", "isb"):
        pass
    elif mn in ("mov", "movs", "movw"):
        rd = REG_MAP[ops[0].reg]
        val = op_expr(ops[1], pc_val)
        if ops[0].reg == ARM_REG_PC:
            emit(f"arc_dispatch(ctx, {val}, {pc:#x}u); return;")
        else:
            emit(f"{rd} = {val};")
            if ins.update_flags or mn == "movs":
                emit(f"ARC_SET_NZ({rd});")
    elif mn == "movt":
        rd = REG_MAP[ops[0].reg]
        imm = ops[1].imm & 0xFFFF
        emit(f"{rd} = ({rd} & 0xFFFFu) | ({imm << 16:#x}u);")
    elif mn in ("mvn", "mvns"):
        rd = REG_MAP[ops[0].reg]
        val = f"(~({op_expr(ops[1], pc_val)}))"
        emit(f"{rd} = {val};")
        if ins.update_flags or mn == "mvns":
            emit(f"ARC_SET_NZ({rd});")
    elif mn in ("add", "adds", "addw"):
        rd = REG_MAP[ops[0].reg]
        a = op_expr(ops[1], pc_val)
        b = op_expr(ops[2], pc_val) if len(ops) > 2 else a
        if len(ops) == 2:
            a, b = rd, op_expr(ops[1], pc_val)
        if ins.update_flags or mn == "adds":
            emit(f"ARC_ADD_FLAGS({rd}, {a}, {b});")
        else:
            emit(f"{rd} = ({a}) + ({b});")
        if ops[0].reg == ARM_REG_PC:
            emit(f"arc_dispatch(ctx, {rd}, {pc:#x}u); return;")
    elif mn in ("adc", "adcs"):
        rd = REG_MAP[ops[0].reg]
        a = op_expr(ops[1], pc_val) if len(ops) > 2 else rd
        b = op_expr(ops[2], pc_val) if len(ops) > 2 else op_expr(ops[1], pc_val)
        if ins.update_flags or mn == "adcs":
            emit(f"ARC_ADC_FLAGS({rd}, {a}, {b});")
        else:
            emit(f"{rd} = ({a}) + ({b}) + ctx->c;")
    elif mn in ("sub", "subs", "subw"):
        rd = REG_MAP[ops[0].reg]
        a = op_expr(ops[1], pc_val) if len(ops) > 2 else rd
        b = op_expr(ops[2], pc_val) if len(ops) > 2 else op_expr(ops[1], pc_val)
        if ins.update_flags or mn == "subs":
            emit(f"ARC_SUB_FLAGS({rd}, {a}, {b});")
        else:
            emit(f"{rd} = ({a}) - ({b});")
        if ops[0].reg == ARM_REG_PC:
            emit(f"arc_dispatch(ctx, {rd}, {pc:#x}u); return;")
    elif mn in ("sbc", "sbcs"):
        rd = REG_MAP[ops[0].reg]
        a = op_expr(ops[1], pc_val) if len(ops) > 2 else rd
        b = op_expr(ops[2], pc_val) if len(ops) > 2 else op_expr(ops[1], pc_val)
        if ins.update_flags or mn == "sbcs":
            emit(f"ARC_SBC_FLAGS({rd}, {a}, {b});")
        else:
            emit(f"{rd} = ({a}) - ({b}) - (1u - ctx->c);")
    elif mn in ("rsb", "rsbs"):
        rd = REG_MAP[ops[0].reg]
        a = op_expr(ops[1], pc_val) if len(ops) > 2 else rd
        b = op_expr(ops[2], pc_val) if len(ops) > 2 else op_expr(ops[1], pc_val)
        if ins.update_flags or mn == "rsbs":
            emit(f"ARC_SUB_FLAGS({rd}, {b}, {a});")
        else:
            emit(f"{rd} = ({b}) - ({a});")
    elif mn in ("and", "ands"):
        rd = REG_MAP[ops[0].reg]
        a = op_expr(ops[1], pc_val) if len(ops) > 2 else rd
        b = op_expr(ops[2], pc_val) if len(ops) > 2 else op_expr(ops[1], pc_val)
        emit(f"{rd} = ({a}) & ({b});")
        if ins.update_flags or mn == "ands":
            emit(f"ARC_SET_NZ({rd});")
    elif mn in ("orr", "orrs"):
        rd = REG_MAP[ops[0].reg]
        a = op_expr(ops[1], pc_val) if len(ops) > 2 else rd
        b = op_expr(ops[2], pc_val) if len(ops) > 2 else op_expr(ops[1], pc_val)
        emit(f"{rd} = ({a}) | ({b});")
        if ins.update_flags or mn == "orrs":
            emit(f"ARC_SET_NZ({rd});")
    elif mn in ("orn", "orns"):
        rd = REG_MAP[ops[0].reg]
        a = op_expr(ops[1], pc_val) if len(ops) > 2 else rd
        b = op_expr(ops[2], pc_val) if len(ops) > 2 else op_expr(ops[1], pc_val)
        emit(f"{rd} = ({a}) | ~({b});")
        if ins.update_flags or mn == "orns":
            emit(f"ARC_SET_NZ({rd});")
    elif mn in ("eor", "eors"):
        rd = REG_MAP[ops[0].reg]
        a = op_expr(ops[1], pc_val) if len(ops) > 2 else rd
        b = op_expr(ops[2], pc_val) if len(ops) > 2 else op_expr(ops[1], pc_val)
        emit(f"{rd} = ({a}) ^ ({b});")
        if ins.update_flags or mn == "eors":
            emit(f"ARC_SET_NZ({rd});")
    elif mn in ("bic", "bics"):
        rd = REG_MAP[ops[0].reg]
        a = op_expr(ops[1], pc_val) if len(ops) > 2 else rd
        b = op_expr(ops[2], pc_val) if len(ops) > 2 else op_expr(ops[1], pc_val)
        emit(f"{rd} = ({a}) & ~({b});")
        if ins.update_flags or mn == "bics":
            emit(f"ARC_SET_NZ({rd});")
    elif mn in ("lsl", "lsls", "lsr", "lsrs", "asr", "asrs", "ror", "rors"):
        rd = REG_MAP[ops[0].reg]
        a = op_expr(ops[1], pc_val) if len(ops) > 2 else rd
        b = op_expr(ops[2], pc_val) if len(ops) > 2 else op_expr(ops[1], pc_val)
        opname = mn[:3].upper()
        if ins.update_flags or mn.endswith("s"):
            emit(f"ctx->c = ARC_SHIFT_CO_{opname}({a}, {b}, ctx->c);")
            emit(f"{rd} = ARC_SHIFT_{opname}({a}, {b});")
            emit(f"ARC_SET_NZ({rd});")
        else:
            emit(f"{rd} = ARC_SHIFT_{opname}({a}, {b});")
    elif mn in ("mul", "muls"):
        rd = REG_MAP[ops[0].reg]
        a = op_expr(ops[1], pc_val) if len(ops) > 2 else rd
        b = op_expr(ops[2], pc_val) if len(ops) > 2 else op_expr(ops[1], pc_val)
        emit(f"{rd} = ({a}) * ({b});")
        if ins.update_flags or mn == "muls":
            emit(f"ARC_SET_NZ({rd});")
    elif mn == "mla":
        rd = REG_MAP[ops[0].reg]
        emit(f"{rd} = ({op_expr(ops[1], pc_val)}) * ({op_expr(ops[2], pc_val)}) + ({op_expr(ops[3], pc_val)});")
    elif mn == "mls":
        rd = REG_MAP[ops[0].reg]
        emit(f"{rd} = ({op_expr(ops[3], pc_val)}) - ({op_expr(ops[1], pc_val)}) * ({op_expr(ops[2], pc_val)});")
    elif mn == "umull":
        rlo, rhi = REG_MAP[ops[0].reg], REG_MAP[ops[1].reg]
        emit(f"{{ uint64_t t = (uint64_t)({op_expr(ops[2], pc_val)}) * (uint64_t)({op_expr(ops[3], pc_val)}); {rlo} = (uint32_t)t; {rhi} = (uint32_t)(t >> 32); }}")
    elif mn == "smull":
        rlo, rhi = REG_MAP[ops[0].reg], REG_MAP[ops[1].reg]
        emit(f"{{ int64_t t = (int64_t)(int32_t)({op_expr(ops[2], pc_val)}) * (int64_t)(int32_t)({op_expr(ops[3], pc_val)}); {rlo} = (uint32_t)t; {rhi} = (uint32_t)((uint64_t)t >> 32); }}")
    elif mn == "sdiv":
        rd = REG_MAP[ops[0].reg]
        emit(f"{rd} = ARC_SDIV({op_expr(ops[1], pc_val)}, {op_expr(ops[2], pc_val)});")
    elif mn == "udiv":
        rd = REG_MAP[ops[0].reg]
        emit(f"{rd} = ARC_UDIV({op_expr(ops[1], pc_val)}, {op_expr(ops[2], pc_val)});")
    elif mn == "cmp":
        a, b = op_expr(ops[0], pc_val), op_expr(ops[1], pc_val)
        emit(f"{{ uint32_t _t; ARC_SUB_FLAGS(_t, {a}, {b}); }}")
    elif mn == "cmn":
        a, b = op_expr(ops[0], pc_val), op_expr(ops[1], pc_val)
        emit(f"{{ uint32_t _t; ARC_ADD_FLAGS(_t, {a}, {b}); }}")
    elif mn == "tst":
        a, b = op_expr(ops[0], pc_val), op_expr(ops[1], pc_val)
        emit(f"{{ uint32_t _t = ({a}) & ({b}); ARC_SET_NZ(_t); }}")
    elif mn == "teq":
        a, b = op_expr(ops[0], pc_val), op_expr(ops[1], pc_val)
        emit(f"{{ uint32_t _t = ({a}) ^ ({b}); ARC_SET_NZ(_t); }}")
    elif mn in ("uxtb", "uxth", "sxtb", "sxth"):
        rd = REG_MAP[ops[0].reg]
        val = op_expr(ops[1], pc_val)
        cast = {"uxtb": "(uint32_t)(uint8_t)", "uxth": "(uint32_t)(uint16_t)", "sxtb": "(uint32_t)(int32_t)(int8_t)", "sxth": "(uint32_t)(int32_t)(int16_t)"}[mn]
        emit(f"{rd} = {cast}({val});")
    elif mn in ("ubfx", "sbfx"):
        rd = REG_MAP[ops[0].reg]
        rn = op_expr(ops[1], pc_val)
        lsb = ops[2].imm
        w = ops[3].imm
        mask = (1 << w) - 1
        if mn == "ubfx":
            emit(f"{rd} = (({rn}) >> {lsb}) & {mask:#x}u;")
        else:
            emit(f"{rd} = (uint32_t)(((int32_t)(({rn}) << {32 - lsb - w})) >> {32 - w});")
    elif mn == "bfi":
        rd = REG_MAP[ops[0].reg]
        rn = op_expr(ops[1], pc_val)
        lsb = ops[2].imm
        w = ops[3].imm
        mask = ((1 << w) - 1) << lsb
        emit(f"{rd} = ({rd} & ~{mask:#x}u) | ((({rn}) & {(1<<w)-1:#x}u) << {lsb});")
    elif mn == "bfc":
        rd = REG_MAP[ops[0].reg]
        lsb = ops[1].imm
        w = ops[2].imm
        mask = ((1 << w) - 1) << lsb
        emit(f"{rd} &= ~{mask:#x}u;")
    elif mn == "clz":
        rd = REG_MAP[ops[0].reg]
        emit(f"{rd} = ARC_CLZ({op_expr(ops[1], pc_val)});")
    elif mn == "rev":
        rd = REG_MAP[ops[0].reg]
        emit(f"{rd} = __builtin_bswap32({op_expr(ops[1], pc_val)});")
    elif mn in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh"):
        fn_map = {"ldr": "ARC_LW", "ldrb": "ARC_LBU", "ldrh": "ARC_LHU", "ldrsb": "ARC_LB", "ldrsh": "ARC_LH"}
        rd_op, mem_op = ops[0], ops[1]
        addr = mem_addr(mem_op, pc_val)
        if ins.writeback and len(ops) == 2:
            # pre-indexed writeback
            emit(f"{{ uint32_t _a = {addr}; {REG_MAP[mem_op.mem.base]} = _a; {REG_MAP[rd_op.reg]} = {fn_map[mn]}(_a); }}")
        elif len(ops) == 3:
            # post-indexed
            inc = op_expr(ops[2], pc_val)
            emit(f"{{ uint32_t _a = {REG_MAP[mem_op.mem.base]}; {REG_MAP[rd_op.reg]} = {fn_map[mn]}(_a); {REG_MAP[mem_op.mem.base]} = _a + ({inc}); }}")
        else:
            if rd_op.reg == ARM_REG_PC:
                emit(f"arc_dispatch(ctx, {fn_map[mn]}({addr}), {pc:#x}u); return;")
            else:
                emit(f"{REG_MAP[rd_op.reg]} = {fn_map[mn]}({addr});")
    elif mn in ("str", "strb", "strh"):
        fn_map = {"str": "ARC_SW", "strb": "ARC_SB", "strh": "ARC_SH"}
        rs_op, mem_op = ops[0], ops[1]
        val = op_expr(rs_op, pc_val)
        addr = mem_addr(mem_op, pc_val)
        if ins.writeback and len(ops) == 2:
            emit(f"{{ uint32_t _a = {addr}; {REG_MAP[mem_op.mem.base]} = _a; {fn_map[mn]}(_a, {val}); }}")
        elif len(ops) == 3:
            inc = op_expr(ops[2], pc_val)
            emit(f"{{ uint32_t _a = {REG_MAP[mem_op.mem.base]}; {fn_map[mn]}(_a, {val}); {REG_MAP[mem_op.mem.base]} = _a + ({inc}); }}")
        else:
            emit(f"{fn_map[mn]}({addr}, {val});")
    elif mn == "ldrd":
        r1, r2 = REG_MAP[ops[0].reg], REG_MAP[ops[1].reg]
        addr = mem_addr(ops[2], pc_val)
        emit(f"{{ uint32_t _a = {addr}; {r1} = ARC_LW(_a); {r2} = ARC_LW(_a + 4u); }}")
        if ins.writeback:
            emit(f"{REG_MAP[ops[2].mem.base]} = {addr};")
    elif mn == "strd":
        r1, r2 = REG_MAP[ops[0].reg], REG_MAP[ops[1].reg]
        addr = mem_addr(ops[2], pc_val)
        emit(f"{{ uint32_t _a = {addr}; ARC_SW(_a, {r1}); ARC_SW(_a + 4u, {r2}); }}")
        if ins.writeback:
            emit(f"{REG_MAP[ops[2].mem.base]} = {addr};")
    elif mn == "push":
        regs = [op.reg for op in ops]
        n = len(regs)
        emit(f"ctx->r[13] -= {n * 4}u;")
        for i, r in enumerate(regs):
            val = f"{pc_val:#x}u" if r == ARM_REG_PC else REG_MAP[r]
            emit(f"ARC_SW(ctx->r[13] + {i * 4}u, {val});")
    elif mn == "pop":
        regs = [op.reg for op in ops]
        n = len(regs)
        has_pc = ARM_REG_PC in regs
        for i, r in enumerate(regs):
            if r == ARM_REG_PC:
                emit(f"(void)ARC_LW(ctx->r[13] + {i * 4}u);")
            else:
                emit(f"{REG_MAP[r]} = ARC_LW(ctx->r[13] + {i * 4}u);")
        emit(f"ctx->r[13] += {n * 4}u;")
        if has_pc:
            emit("return; /* pop pc */")
    elif mn in ("ldm", "ldmia", "ldmdb"):
        base_op = ops[0]
        base = REG_MAP[base_op.reg]
        regs = [op.reg for op in ops[1:]]
        n = len(regs)
        db = (mn == "ldmdb")
        emit(f"{{ uint32_t _a = {base}{' - ' + str(n*4) + 'u' if db else ''};")
        for i, r in enumerate(regs):
            if r == ARM_REG_PC:
                emit(f"  uint32_t _ret = ARC_LW(_a + {i * 4}u);")
            else:
                emit(f"  {REG_MAP[r]} = ARC_LW(_a + {i * 4}u);")
        if ins.writeback:
            emit(f"  {base} = _a{'' if db else ' + ' + str(n*4) + 'u'};")
        emit("}")
        if ARM_REG_PC in regs:
            emit("return;")
    elif mn in ("stm", "stmia", "stmdb"):
        base_op = ops[0]
        base = REG_MAP[base_op.reg]
        regs = [op.reg for op in ops[1:]]
        n = len(regs)
        db = (mn == "stmdb")
        emit(f"{{ uint32_t _a = {base}{' - ' + str(n*4) + 'u' if db else ''};")
        for i, r in enumerate(regs):
            emit(f"  ARC_SW(_a + {i * 4}u, {REG_MAP[r]});")
        if ins.writeback:
            emit(f"  {base} = _a{'' if db else ' + ' + str(n*4) + 'u'};")
        emit("}")
    elif ins.id == ARM_INS_B:
        tgt = ops[0].imm & 0xFFFFFFFF
        emit(branch_target(tgt))
    elif mn == "vmov":
        if len(ops) == 2 and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_REG:
            r0, r1 = ops[0].reg, ops[1].reg
            if ARM_REG_S0 <= r0 <= ARM_REG_S31 and ARM_REG_S0 <= r1 <= ARM_REG_S31:
                emit(f"ARC_SSB(ctx, {r0 - ARM_REG_S0}, ARC_GSB(ctx, {r1 - ARM_REG_S0}));")
            elif ARM_REG_D0 <= r0 <= ARM_REG_D31 and ARM_REG_D0 <= r1 <= ARM_REG_D31:
                emit(f"ctx->d[{r0 - ARM_REG_D0}] = ctx->d[{r1 - ARM_REG_D0}];")
            elif ARM_REG_S0 <= r0 <= ARM_REG_S31 and r1 in REG_MAP:
                emit(f"ARC_SSB(ctx, {r0 - ARM_REG_S0}, {REG_MAP[r1]});")
            elif r0 in REG_MAP and ARM_REG_S0 <= r1 <= ARM_REG_S31:
                emit(f"{REG_MAP[r0]} = ARC_GSB(ctx, {r1 - ARM_REG_S0});")
            else:
                ok = False; unimpl_counts[mn] += 1; emit(f"arc_unimpl(ctx, {pc:#x}u); /* {mn} {ins.op_str} */")
        elif len(ops) == 2 and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_FP:
            r0 = ops[0].reg
            if ARM_REG_S0 <= r0 <= ARM_REG_S31:
                emit(f"ARC_SS(ctx, {r0 - ARM_REG_S0}, {ops[1].fp!r}f);")
            elif ARM_REG_D0 <= r0 <= ARM_REG_D31:
                emit(f"ARC_SD(ctx, {r0 - ARM_REG_D0}, {ops[1].fp!r});")
            else:
                ok = False; unimpl_counts[mn] += 1; emit(f"arc_unimpl(ctx, {pc:#x}u); /* {mn} {ins.op_str} */")
        else:
            ok = False; unimpl_counts[mn] += 1; emit(f"arc_unimpl(ctx, {pc:#x}u); /* {mn} {ins.op_str} */")
    elif mn in ("vldr", "vstr"):
        r0 = ops[0].reg
        addr = mem_addr(ops[1], pc_val)
        if ARM_REG_S0 <= r0 <= ARM_REG_S31:
            idx = r0 - ARM_REG_S0
            emit(f"ARC_SSB(ctx, {idx}, ARC_LW({addr}));" if mn == "vldr" else f"ARC_SW({addr}, ARC_GSB(ctx, {idx}));")
        elif ARM_REG_D0 <= r0 <= ARM_REG_D31:
            idx = r0 - ARM_REG_D0
            emit(f"ctx->d[{idx}] = ARC_L64({addr});" if mn == "vldr" else f"ARC_S64({addr}, ctx->d[{idx}]);")
        else:
            ok = False; unimpl_counts[mn] += 1; emit(f"arc_unimpl(ctx, {pc:#x}u); /* {mn} {ins.op_str} */")
    elif mn in ("vadd", "vsub", "vmul", "vdiv") and len(ops) == 3:
        r0, r1, r2 = ops[0].reg, ops[1].reg, ops[2].reg
        op_c = {"vadd": "+", "vsub": "-", "vmul": "*", "vdiv": "/"}[mn]
        if ARM_REG_S0 <= r0 <= ARM_REG_S31:
            emit(f"ARC_SS(ctx, {r0 - ARM_REG_S0}, ARC_GS(ctx, {r1 - ARM_REG_S0}) {op_c} ARC_GS(ctx, {r2 - ARM_REG_S0}));")
        elif ARM_REG_D0 <= r0 <= ARM_REG_D31:
            emit(f"ARC_SD(ctx, {r0 - ARM_REG_D0}, ARC_GD(ctx, {r1 - ARM_REG_D0}) {op_c} ARC_GD(ctx, {r2 - ARM_REG_D0}));")
        else:
            ok = False; unimpl_counts[mn] += 1; emit(f"arc_unimpl(ctx, {pc:#x}u); /* {mn} {ins.op_str} */")
    elif mn in ("vcmp", "vcmpe"):
        r0 = ops[0].reg
        if ARM_REG_S0 <= r0 <= ARM_REG_S31:
            b_expr = "0.0" if ops[1].type == ARM_OP_FP else f"(double)ARC_GS(ctx, {ops[1].reg - ARM_REG_S0})"
            emit(f"ctx->fpscr = (ctx->fpscr & 0x0fffffffu) | arc_vcmp_flags((double)ARC_GS(ctx, {r0 - ARM_REG_S0}), {b_expr});")
        elif ARM_REG_D0 <= r0 <= ARM_REG_D31:
            b_expr = "0.0" if ops[1].type == ARM_OP_FP else f"ARC_GD(ctx, {ops[1].reg - ARM_REG_D0})"
            emit(f"ctx->fpscr = (ctx->fpscr & 0x0fffffffu) | arc_vcmp_flags(ARC_GD(ctx, {r0 - ARM_REG_D0}), {b_expr});")
        else:
            ok = False; unimpl_counts[mn] += 1; emit(f"arc_unimpl(ctx, {pc:#x}u); /* {mn} {ins.op_str} */")
    elif mn == "vmrs" and len(ops) == 2 and ops[0].reg == ARM_REG_APSR_NZCV:
        emit("ctx->n = (ctx->fpscr >> 31) & 1; ctx->z = (ctx->fpscr >> 30) & 1; ctx->c = (ctx->fpscr >> 29) & 1; ctx->v = (ctx->fpscr >> 28) & 1;")
    elif mn in ("vcvt", "vcvtr") and len(ops) == 2:
        parts = ins.mnemonic.split(".")
        dst_t, src_t = (parts[1], parts[2]) if len(parts) >= 3 else ("", "")
        r0, r1 = ops[0].reg, ops[1].reg
        def v_rd_s(r): return r - ARM_REG_S0
        def v_rd_d(r): return r - ARM_REG_D0
        rmode = "((ctx->fpscr >> 22) & 3u)" if mn == "vcvtr" else "3u"
        if dst_t == "f32" and src_t == "f64":
            emit(f"ARC_SS(ctx, {v_rd_s(r0)}, arc_cvt_s_d(ARC_GD(ctx, {v_rd_d(r1)})));")
        elif dst_t == "f64" and src_t == "f32":
            emit(f"ARC_SD(ctx, {v_rd_d(r0)}, arc_cvt_d_s(ARC_GS(ctx, {v_rd_s(r1)})));")
        elif dst_t == "f32" and src_t == "s32":
            emit(f"ARC_SS(ctx, {v_rd_s(r0)}, (float)(int32_t)ARC_GSB(ctx, {v_rd_s(r1)}));")
        elif dst_t == "f32" and src_t == "u32":
            emit(f"ARC_SS(ctx, {v_rd_s(r0)}, (float)ARC_GSB(ctx, {v_rd_s(r1)}));")
        elif dst_t == "f64" and src_t == "s32":
            emit(f"ARC_SD(ctx, {v_rd_d(r0)}, (double)(int32_t)ARC_GSB(ctx, {v_rd_s(r1)}));")
        elif dst_t == "f64" and src_t == "u32":
            emit(f"ARC_SD(ctx, {v_rd_d(r0)}, (double)ARC_GSB(ctx, {v_rd_s(r1)}));")
        elif dst_t == "s32" and src_t == "f32":
            emit(f"ARC_SSB(ctx, {v_rd_s(r0)}, arc_f2s32((double)ARC_GS(ctx, {v_rd_s(r1)}), {rmode}));")
        elif dst_t == "u32" and src_t == "f32":
            emit(f"ARC_SSB(ctx, {v_rd_s(r0)}, arc_f2u32((double)ARC_GS(ctx, {v_rd_s(r1)}), {rmode}));")
        elif dst_t == "s32" and src_t == "f64":
            emit(f"ARC_SSB(ctx, {v_rd_s(r0)}, arc_f2s32(ARC_GD(ctx, {v_rd_d(r1)}), {rmode}));")
        elif dst_t == "u32" and src_t == "f64":
            emit(f"ARC_SSB(ctx, {v_rd_s(r0)}, arc_f2u32(ARC_GD(ctx, {v_rd_d(r1)}), {rmode}));")
        else:
            ok = False; unimpl_counts[mn] += 1; emit(f"arc_unimpl(ctx, {pc:#x}u); /* {mn} {ins.op_str} */")
    elif mn == "vpush":
        regs = [op.reg for op in ops]
        if regs and ARM_REG_D0 <= regs[0] <= ARM_REG_D31:
            emit(f"ctx->r[13] -= {len(regs) * 8}u;")
            for i, r in enumerate(regs):
                emit(f"ARC_S64(ctx->r[13] + {i * 8}u, ctx->d[{r - ARM_REG_D0}]);")
        else:
            emit(f"ctx->r[13] -= {len(regs) * 4}u;")
            for i, r in enumerate(regs):
                emit(f"ARC_SW(ctx->r[13] + {i * 4}u, ARC_GSB(ctx, {r - ARM_REG_S0}));")
    elif mn == "vpop":
        regs = [op.reg for op in ops]
        if regs and ARM_REG_D0 <= regs[0] <= ARM_REG_D31:
            for i, r in enumerate(regs):
                emit(f"ctx->d[{r - ARM_REG_D0}] = ARC_L64(ctx->r[13] + {i * 8}u);")
            emit(f"ctx->r[13] += {len(regs) * 8}u;")
        else:
            for i, r in enumerate(regs):
                emit(f"ARC_SSB(ctx, {r - ARM_REG_S0}, ARC_LW(ctx->r[13] + {i * 4}u));")
            emit(f"ctx->r[13] += {len(regs) * 4}u;")
    elif mn in ("vmla", "vmls") and len(ops) == 3:
        r0, r1, r2 = ops[0].reg, ops[1].reg, ops[2].reg
        op_c = "+" if mn == "vmla" else "-"
        if ARM_REG_S0 <= r0 <= ARM_REG_S31:
            d, a, b = r0 - ARM_REG_S0, r1 - ARM_REG_S0, r2 - ARM_REG_S0
            emit(f"ARC_SS(ctx, {d}, ARC_GS(ctx, {d}) {op_c} (ARC_GS(ctx, {a}) * ARC_GS(ctx, {b})));")
        elif ARM_REG_D0 <= r0 <= ARM_REG_D31:
            d, a, b = r0 - ARM_REG_D0, r1 - ARM_REG_D0, r2 - ARM_REG_D0
            emit(f"ARC_SD(ctx, {d}, ARC_GD(ctx, {d}) {op_c} (ARC_GD(ctx, {a}) * ARC_GD(ctx, {b})));")
        else:
            ok = False; unimpl_counts[mn] += 1; emit(f"arc_unimpl(ctx, {pc:#x}u); /* {mn} {ins.op_str} */")
    elif mn == "vneg" and len(ops) == 2:
        r0, r1 = ops[0].reg, ops[1].reg
        if ARM_REG_S0 <= r0 <= ARM_REG_S31:
            emit(f"ARC_SS(ctx, {r0 - ARM_REG_S0}, -ARC_GS(ctx, {r1 - ARM_REG_S0}));")
        elif ARM_REG_D0 <= r0 <= ARM_REG_D31:
            emit(f"ARC_SD(ctx, {r0 - ARM_REG_D0}, -ARC_GD(ctx, {r1 - ARM_REG_D0}));")
        else:
            ok = False; unimpl_counts[mn] += 1; emit(f"arc_unimpl(ctx, {pc:#x}u); /* {mn} {ins.op_str} */")
    elif mn in ("tbb", "tbh") and ops[0].type == ARM_OP_MEM:
        base_va = pc_val if ops[0].mem.base == ARM_REG_PC else None
        idx_reg = REG_MAP[ops[0].mem.index]
        if base_va is not None:
            if mn == "tbh":
                tgt_expr = f"({base_va:#x}u + (ARC_LHU({base_va:#x}u + ({idx_reg} << 1)) << 1))"
            else:
                tgt_expr = f"({base_va:#x}u + (ARC_LBU({base_va:#x}u + {idx_reg}) << 1))"
            cases = " ".join(f"case {a:#x}u: goto L_{a:08x};" for a in sorted(bb_addrs) if a > pc)
            emit(f"{{ uint32_t _t = {tgt_expr}; switch (_t) {{ {cases} default: arc_dispatch(ctx, _t | 1u, {pc:#x}u); return; }} }}")
        else:
            ok = False; unimpl_counts[mn] += 1; emit(f"arc_unimpl(ctx, {pc:#x}u); /* {mn} {ins.op_str} */")
    elif mn == "bl":
        tgt = ops[0].imm & 0xFFFFFFFF
        t_key = tgt | (1 if is_thumb else 0)
        if (tgt & ~1) in stub_set:
            emit(f"arc_dispatch(ctx, {tgt & ~1:#x}u, {pc:#x}u);")
        elif t_key in func_set:
            emit(f"fn_{t_key:08x}(ctx);")
        else:
            emit(f"arc_dispatch(ctx, {t_key:#x}u, {pc:#x}u);")
    elif mn == "blx":
        if ops[0].type == ARM_OP_IMM:
            tgt = ops[0].imm & 0xFFFFFFFF
            t_key = tgt | (0 if is_thumb else 1)
            if (tgt & ~1) in stub_set:
                emit(f"arc_dispatch(ctx, {tgt & ~1:#x}u, {pc:#x}u);")
            elif t_key in func_set:
                emit(f"fn_{t_key:08x}(ctx);")
            else:
                emit(f"arc_dispatch(ctx, {t_key:#x}u, {pc:#x}u);")
        else:
            emit(f"arc_dispatch(ctx, {REG_MAP[ops[0].reg]}, {pc:#x}u);")
    elif mn == "bx":
        if ops[0].reg == ARM_REG_LR:
            emit("return;")
        else:
            emit(f"arc_dispatch(ctx, {REG_MAP[ops[0].reg]}, {pc:#x}u); return;")
    elif mn == "cbz":
        emit(f"if ({REG_MAP[ops[0].reg]} == 0) {branch_target(ops[1].imm & 0xFFFFFFFF)}")
    elif mn == "cbnz":
        emit(f"if ({REG_MAP[ops[0].reg]} != 0) {branch_target(ops[1].imm & 0xFFFFFFFF)}")
    else:
        ok = False
        unimpl_counts[mn] += 1
        emit(f"arc_unimpl(ctx, {pc:#x}u); /* {mn} {ins.op_str} */")

    if ok:
        translated_insns += 1

    if cc != ARM_CC_AL and mn not in ("it", "ite", "itt", "itee", "itet", "itte", "ittt", "iteee", "itett", "b") and lines:
        return f"  if ({cond}) {{ " + " ".join(lines) + " }"
    elif cc != ARM_CC_AL and ins.id == ARM_INS_B:
        return f"  if ({cond}) {{ " + " ".join(lines) + " }"
    return "  " + " ".join(lines) if lines else None

os.makedirs(GEN_DIR, exist_ok=True)

# Write common header
with open(os.path.join(GEN_DIR, "toir_common.h"), "w") as f:
    f.write("""#ifndef TOIR_COMMON_H
#define TOIR_COMMON_H
#include "arc.h"
#define ARC_SET_NZ(v) do { uint32_t _x = (uint32_t)(v); ctx->n = _x >> 31; ctx->z = (_x == 0); } while (0)
#define ARC_ADD_FLAGS(rd, a, b) do { uint32_t _a = (uint32_t)(a), _b = (uint32_t)(b); uint64_t _s = (uint64_t)_a + _b; uint32_t _r = (uint32_t)_s; (rd) = _r; ctx->n = _r >> 31; ctx->z = (_r == 0); ctx->c = (uint32_t)(_s >> 32); ctx->v = ((~(_a ^ _b) & (_a ^ _r)) >> 31); } while (0)
#define ARC_ADC_FLAGS(rd, a, b) do { uint32_t _a = (uint32_t)(a), _b = (uint32_t)(b); uint64_t _s = (uint64_t)_a + _b + ctx->c; uint32_t _r = (uint32_t)_s; (rd) = _r; ctx->n = _r >> 31; ctx->z = (_r == 0); ctx->c = (uint32_t)(_s >> 32); ctx->v = ((~(_a ^ _b) & (_a ^ _r)) >> 31); } while (0)
#define ARC_SUB_FLAGS(rd, a, b) do { uint32_t _a = (uint32_t)(a), _b = (uint32_t)(b); uint32_t _r = _a - _b; (rd) = _r; ctx->n = _r >> 31; ctx->z = (_r == 0); ctx->c = (_a >= _b); ctx->v = (((_a ^ _b) & (_a ^ _r)) >> 31); } while (0)
#define ARC_SBC_FLAGS(rd, a, b) do { uint32_t _a = (uint32_t)(a), _b = (uint32_t)(b); uint64_t _s = (uint64_t)_a + (uint64_t)(~_b) + ctx->c; uint32_t _r = (uint32_t)_s; (rd) = _r; ctx->n = _r >> 31; ctx->z = (_r == 0); ctx->c = (uint32_t)(_s >> 32); ctx->v = (((_a ^ _b) & (_a ^ _r)) >> 31); } while (0)
void arc_dispatch(arc_ctx *ctx, uint32_t target, uint32_t from);
void arc_trap(arc_ctx *ctx, uint32_t pc);
void arc_unimpl(arc_ctx *ctx, uint32_t pc);
""")
    for fkey in func_list:
        f.write(f"void fn_{fkey:08x}(arc_ctx *ctx);\n")
    f.write("#endif\n")

# Recompile functions in chunks of 1000
CHUNK = 1000
for c_idx in range(0, len(func_list), CHUNK):
    chunk_funcs = func_list[c_idx : c_idx + CHUNK]
    c_path = os.path.join(GEN_DIR, f"toir_funcs_{c_idx // CHUNK}.c")
    with open(c_path, "w") as cf:
        cf.write('#include "toir_common.h"\n\n')
        for fkey in chunk_funcs:
            is_thumb = bool(fkey & 1)
            fva = fkey & ~1
            f_end = min(next_func_map[fva], fva + 8192)
            md = md_thumb if is_thumb else md_arm
            off = vaddr_to_off(fva)
            insns = list(md.disasm(elf[off : off + (f_end - fva)], fva))
            bb_addrs = {ins.address for ins in insns}
            cf.write(f"void fn_{fkey:08x}(arc_ctx *ctx) {{\n")
            for ins in insns:
                cf.write(f"L_{ins.address:08x}:\n")
                stmt = translate_insn(ins, is_thumb, bb_addrs, fva)
                if stmt:
                    cf.write(stmt + "\n")
            cf.write("}\n\n")

# Emit toir_module.c
with open(os.path.join(GEN_DIR, "toir_module.c"), "w") as mf:
    mf.write('#include "toir_common.h"\n\n')
    seg0_bytes = elf[0x1000 : 0x1000 + 0x16E3D8]
    seg1_bytes = elf[0x170000 : 0x170000 + 0x5C64]
    def write_bytes_array(name, b):
        mf.write(f"static const uint8_t {name}[] = {{\n")
        for i in range(0, len(b), 16):
            mf.write("  " + ",".join(f"0x{x:02x}" for x in b[i:i+16]) + ",\n")
        mf.write("};\n\n")
    write_bytes_array("seg0_data", seg0_bytes)
    write_bytes_array("seg1_data", seg1_bytes)
    mf.write(f"""const arc_segment arc_segments[] = {{
  {{ 0x81000000u, 0x16e3d8u, 0x16e3d8u, seg0_data }},
  {{ 0x8116f000u, 0x005c64u, 0x0151fcu, seg1_data }},
}};
const unsigned arc_segment_count = 2;
const uint32_t arc_entry = 0x811373e1u;

const arc_func_entry arc_func_table[] = {{
""")
    for fkey in func_list:
        mf.write(f'  {{ {fkey:#x}u, fn_{fkey:08x}, "fn_{fkey:08x}" }},\n')
    mf.write(f"""}};
const unsigned arc_func_count = {len(func_list)}u;

static const arc_import_entry toir_imports[] = {{
""")
    for imp in analysis["imports"]:
        mf.write(f'  {{ {imp["stub"]:#x}u, {imp["lib_nid"]:#x}u, {imp["nid"]:#x}u, 0u, "{imp["lib"]}", "{imp["name"]}" }},\n')
    mf.write(f"""}};

static const arc_export_entry toir_exports[] = {{
  {{ 0u, 0x935cd196u, 0x811373e1u, 0u, "toi_psp2", "module_start" }},
}};

const arc_module_info arc_module = {{
  "toi_psp2",
  0x811373e1u, 0u,
  0u, 0u, 0u,
  0x81174c24u,
  0x81000000u, 0x81000000u,
  toir_imports, {len(analysis["imports"])}u,
  toir_exports, 1u,
}};
""")

pct = (translated_insns / total_insns * 100.0) if total_insns else 0.0
print(f"Recompiled {len(func_list)} functions | {translated_insns}/{total_insns} insns ({pct:.1f}% translated)")
print("Top 15 unimplemented mnemonics:", unimpl_counts.most_common(15))
