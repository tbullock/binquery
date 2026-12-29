"""Conservative instruction forms; no privilege or implicit runtime state."""

import capstone

from .model import Unsupported

ALLOWED = set(
    "mov movabs movzx movsx lea add sub cmp inc dec and or xor push pop call ret jmp "
    "ja jae jb jbe je jne jg jge jl jle js jns jo jno jp jnp nop".split()
)
AMD64_ADDITIONS = {
    "seto",
    "setno",
    "setb",
    "setae",
    "sete",
    "setne",
    "setbe",
    "seta",
    "sets",
    "setns",
    "setp",
    "setnp",
    "setl",
    "setge",
    "setle",
    "setg",
}
REAL_ADDITIONS = {
    "cld",
    "std",
    "test",
    "not",
    "neg",
    "mul",
    "imul",
    "div",
    "idiv",
    "shl",
    "shr",
    "adc",
    "sbb",
    "sar",
    "xchg",
}
SEGMENTS = set("cs ds ss es fs gs".split())
GENERAL16 = set("ax bx cx dx si di bp sp al ah bl bh cl ch dl dh".split())
GENERAL64 = GENERAL16 | set(
    "rax rbx rcx rdx rsi rdi rbp rsp eax ebx ecx edx esi edi ebp esp sil dil bpl spl".split()
)
GENERAL64 |= {f"r{i}{suffix}" for i in range(8, 16) for suffix in ("", "d", "w", "b")}


def _amd64_word_mov(ins):
    """Admit one 0x66 prefix and optional REX for selected word MOV forms."""
    if (
        ins.mnemonic != "mov"
        or list(ins.prefix) != [0, 0, 0x66, 0]
        or len(ins.operands) != 2
        or any(op.size != 2 for op in ins.operands)
    ):
        return False
    reg, mem, imm = (
        capstone.x86.X86_OP_REG,
        capstone.x86.X86_OP_MEM,
        capstone.x86.X86_OP_IMM,
    )
    form = tuple(op.type for op in ins.operands)
    # Capstone normalizes repeated prefixes; check the actual encoding too.
    prefix = b"\x66" + (bytes([ins.rex]) if ins.rex else b"")
    raw = bytes(ins.bytes)
    if not raw.startswith(prefix):
        return False
    encoding = raw[len(prefix) :]
    if encoding[0] in {0x89, 0x8B}:
        return form in {(reg, reg), (reg, mem), (mem, reg)}
    return (
        encoding[0] == 0xC7
        and encoding[1] & 0x38 == 0  # C7 /0, not another group operation.
        and form == (mem, imm)
    )


# Capstone 5 reports 32-bit names and implicit registers even in mode 16.
# Only these exact unprefixed bytes use the 16-bit SLEIGH semantics below.
_REAL_SIGN_EXTEND = {b"\x98": "cbw", b"\x99": "cwd"}


def mnemonic(ins, real):
    if real:
        return _REAL_SIGN_EXTEND.get(bytes(ins.bytes), ins.mnemonic)
    return ins.mnemonic


def _qualify_les(ins):
    # Capstone describes the memory operand as one word, omits the implicit
    # ES write and can hide redundant prefixes. Check the actual C4 encoding.
    encoding = bytes(ins.bytes)
    if encoding[0] in {0x26, 0x2E, 0x36, 0x3E}:
        encoding = encoding[1:]
    if (
        len(encoding) < 2
        or encoding[0] != 0xC4
        or encoding[1] >= 0xC0
        or ins.addr_size != 2
        or len(ins.operands) != 2
        or ins.operands[0].type != capstone.x86.X86_OP_REG
        or ins.operands[0].size != 2
        or ins.reg_name(ins.operands[0].reg) not in GENERAL16
        or ins.operands[1].type != capstone.x86.X86_OP_MEM
    ):
        raise Unsupported(
            "LES requires r16,m16:16 with at most one CS/DS/ES/SS override"
        )


def qualify(ins, real):
    if real:
        if ins.mnemonic == "les":
            return _qualify_les(ins)
        if bytes(ins.bytes) in _REAL_SIGN_EXTEND:
            return
        from .transfers import qualify_far

        if qualify_far(ins):
            return
    if ins.mnemonic not in ALLOWED | (REAL_ADDITIONS if real else AMD64_ADDITIONS):
        raise Unsupported(f"Instruction {ins.mnemonic} is not qualified")
    # 83 /3 with mod=3 and imm8=0 propagates a borrow to the high word.
    if ins.mnemonic == "sbb" and (
        len(ins.bytes) != 3
        or ins.bytes[0] != 0x83
        or not 0xD8 <= ins.bytes[1] <= 0xDF
        or ins.bytes[2] != 0
        or len(ins.operands) != 2
        or ins.operands[0].type != capstone.x86.X86_OP_REG
        or ins.operands[0].size != 2
        or ins.operands[1].type != capstone.x86.X86_OP_IMM
    ):
        raise Unsupported("Only unprefixed SBB reg16, 0 (83 /3) is qualified")
    # F7 /5, mod=3. Capstone can hide a repeat prefix on this form.
    if ins.mnemonic == "imul" and (
        len(ins.bytes) != 2
        or ins.bytes[0] != 0xF7
        or not 0xE8 <= ins.bytes[1] <= 0xEF
        or len(ins.operands) != 1
        or ins.operands[0].type != capstone.x86.X86_OP_REG
        or ins.operands[0].size != 2
    ):
        raise Unsupported("Only unprefixed one-operand IMUL r16 is qualified")
    # F7 /6 or /7 with ModR/M.mod = 3. The engine checks for #DE per path.
    if ins.mnemonic in {"div", "idiv"} and (
        len(ins.bytes) != 2
        or ins.bytes[0] != 0xF7
        or ins.bytes[1] < 0xF0
        or len(ins.operands) != 1
        or ins.operands[0].type != capstone.x86.X86_OP_REG
        or ins.operands[0].size != 2
    ):
        raise Unsupported("Only unprefixed 16-bit register DIV/IDIV is qualified")
    if ins.mnemonic == "xchg" and any(
        op.type != capstone.x86.X86_OP_REG for op in ins.operands
    ):
        raise Unsupported("Only register XCHG is qualified")
    if ins.mnemonic == "neg" and any(
        op.type != capstone.x86.X86_OP_REG for op in ins.operands
    ):
        raise Unsupported("NEG memory effects are not qualified")
    # REX is separate from legacy prefix[] and allowed in the AMD64 profile.
    if any(ins.prefix):
        # An ordinary real16 memory override selects the actual contract-owned
        # segment; operand/address size, repeat and lock prefixes stay excluded.
        overrides = {0x26: "es", 0x2E: "cs", 0x36: "ss", 0x3E: "ds"}
        selected = overrides.get(ins.prefix[1])
        memory = [op for op in ins.operands if op.type == capstone.x86.X86_OP_MEM]
        real_override = (
            real
            and selected
            and not any(ins.prefix[i] for i in (0, 2, 3))
            and (memory or ins.mnemonic == "cmp")
            and all(ins.reg_name(op.mem.segment) == selected for op in memory)
        )
        if not (real_override or (not real and _amd64_word_mov(ins))):
            raise Unsupported("Legacy instruction prefixes are not qualified")
    registers = (
        GENERAL16 | {"ip", "flags", "eflags", "cs", "ds", "ss", "es"}
        if real
        else GENERAL64 | {"rip", "rflags", "eflags"}
    )
    # Capstone reports implicit near CALL state as EIP/ESP even in mode 16.
    # Explicit 32 bit operands still fail the separate operand check below.
    implicit = registers | {"eip", "esp"} if real else registers
    reads, writes = ins.regs_access()
    for reg in set(reads) | set(writes):
        name = ins.reg_name(reg)
        if name not in implicit:
            raise Unsupported(f"Unmodeled register {name}")
    segment_writes = {ins.reg_name(reg) for reg in writes} & SEGMENTS
    if segment_writes and (
        not real
        or ins.mnemonic not in {"mov", "pop"}
        or not segment_writes <= {"ds", "es"}
    ):
        raise Unsupported("Only real mode MOV/POP updates to DS/ES are qualified")
    for op in ins.operands:
        if op.type == capstone.x86.X86_OP_REG:
            names = [ins.reg_name(op.reg)]
        elif op.type == capstone.x86.X86_OP_MEM:
            names = [
                ins.reg_name(r)
                for r in (op.mem.base, op.mem.index, op.mem.segment)
                if r
            ]
            if op.size not in (1, 2, 4, 8) or (real and op.size > 2):
                raise Unsupported("Memory operand width is not qualified")
        elif op.type == capstone.x86.X86_OP_IMM:
            names = []
        else:
            raise Unsupported("Operand form is not qualified")
        if any(name not in registers for name in names):
            raise Unsupported(f"Unmodeled operand registers {names}")
