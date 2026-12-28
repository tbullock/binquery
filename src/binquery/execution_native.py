"""Analysis-only real-mode protocols and explicit device inputs.

Ordinary instructions continue through the existing SLEIGH engine. Interrupt
frames use the architecture's IVT and real stack, never host service stubs.
"""

import capstone
from angr import claripy

from .engine import FLAGS, concrete
from .flags import require_defined, require_known, saved_flag, unknown_symbols
from .model import Unsupported
from .realmode import RealModeEngine
from .transfers import linear


class ObservedRealModeEngine(RealModeEngine):
    def _execute_load(self):
        segment = self.state.globals.get("xlat_segment")
        if segment is None:
            return super()._execute_load()
        # Pinned SLEIGH XLAT computes the wrapped BX+AL offset but omits
        # its segment base. Repair that address; keep the lifter's operation.
        op = self._current_op
        if op.inputs[0].getSpaceFromConst().name != "ram" or op.output.size != 1:
            raise Unsupported("Unexpected XLAT p-code load")
        offset = self._get_value(op.inputs[1])
        address = linear(getattr(self.state.regs, segment), offset[15:0])
        self._set_value(op.output, self.state.memory.load(address, 1))

    def _execute_callother(self):
        op = self._current_op
        name = op.inputs[0].getUserDefinedOpName()
        if name not in ("in", "out"):
            return super()._execute_callother()
        state = self.state
        port = concrete(state, self._get_value(op.inputs[1]))
        width = op.output.size if name == "in" else op.inputs[2].size
        rule = next(
            (
                p
                for p in state.globals["ports"]
                if (p["port"], p["width"]) == (port, width)
            ),
            None,
        )
        if rule is None:
            raise Unsupported(f"Undeclared {name} port {port:#x}, width {width}")
        counts = dict(state.globals.get("port_counts", {}))
        key = (port, width)
        index = counts.get(key, 0)
        if name == "in":
            if "reads" in rule:
                if index >= len(rule["reads"]):
                    raise Unsupported(f"Port {port:#x} response sequence exhausted")
                value = claripy.BVV(rule["reads"][index], width * 8)
            elif "domain" in rule:
                value = claripy.BVS(
                    f"port_{port:x}_{width}_{index}", width * 8, explicit_name=True
                )
                state.add_constraints(claripy.Or(*(value == v for v in rule["domain"])))
            else:
                raise Unsupported(f"Port {port:#x} has no declared read responses")
            counts[key] = index + 1
            state.globals["port_counts"] = counts
            self._set_value(op.output, value)
        else:
            if not rule.get("write", False):
                raise Unsupported(f"Port {port:#x} writes are not declared")
            value = self._get_value(op.inputs[2])
            require_known(state, value, "port output")
        state.globals["io"] += (
            {
                "step": len(state.globals["path"]),
                "kind": "port-" + name,
                "instruction": state.globals["path"][-1],
                "port": port,
                "size": width,
                "value": value,
            },
        )


# Check the exact encoding. Capstone normalizes redundant prefixes.
REPEATED_STRINGS = {b"\xf2\xae", b"\xf3\xa4", b"\xf3\xa5"}
STRING_STEPS = REPEATED_STRINGS | {b"\xa4"}


def qualify_extra(ins):
    if bytes(ins.bytes) in STRING_STEPS:
        return True
    if ins.mnemonic not in {
        "in",
        "out",
        "cli",
        "sti",
        "loop",
        "loope",
        "loopne",
        "jcxz",
        "int",
        "iret",
        "pushf",
        "popf",
        "stosb",
        "stosw",
        "lodsb",
        "lodsw",
        "xlatb",
    }:
        return False
    allowed_segment = ins.mnemonic in {"lodsb", "lodsw", "xlatb"} and ins.prefix[1] in {
        0,
        0x26,
        0x2E,
        0x36,
        0x3E,
    }
    if (
        any(ins.prefix[i] for i in (0, 2, 3))
        or (ins.prefix[1] and not allowed_segment)
        or any(o.size > 2 for o in ins.operands)
    ):
        raise Unsupported("Native protocol requires unprefixed 16-bit operands")
    return True


def string_step(state, ins):
    """Keep each transfer or comparison independently bounded and resumable."""
    raw = bytes(ins.bytes)
    state.globals["path"] += (ins.address,)
    fallthrough = claripy.BVV(ins.address + ins.size, 32)
    successors = []
    repeated = raw in REPEATED_STRINGS
    if repeated:
        require_known(state, state.regs.cx, "string count")
        empty = state.regs.cx == 0
        if state.solver.satisfiable(extra_constraints=[empty]):
            # An empty repeat neither touches memory nor consumes DF.
            skipped = state.copy()
            skipped.add_constraints(empty)
            skipped.regs.ip = fallthrough
            successors.append(skipped)
            if not state.solver.satisfiable(extra_constraints=[~empty]):
                return successors
            state.add_constraints(~empty)

    require_defined(state, {"df"})
    width = 2 if raw == b"\xf3\xa5" else 1
    delta = claripy.If(
        state.regs.df == 0, claripy.BVV(width, 16), claripy.BVV(-width, 16)
    )
    scanning = raw == b"\xf2\xae"
    if scanning:
        _scan_byte(state)
    else:
        source = linear(state.regs.ds, state.regs.si)
        destination = linear(state.regs.es, state.regs.di)
        require_known(state, source, "copy source")
        require_known(state, destination, "copy destination")
        if width == 2 and state.solver.satisfiable(
            extra_constraints=[
                claripy.Or(state.regs.si == 0xFFFF, state.regs.di == 0xFFFF)
            ]
        ):
            raise Unsupported("MOVSW word crosses the 16-bit segment limit")
        # The next saved step decodes the opcode again. If a repeating
        # store rewrites it, that would assume a CPU-specific refetch rule.
        if repeated and state.solver.satisfiable(
            extra_constraints=[
                state.regs.cx != 1,
                destination < ins.address + ins.size,
                destination + width > ins.address,
            ]
        ):
            raise Unsupported("Repeated copy may overwrite its own instruction")
        # Overlap observes the previous iteration's write, just like the CPU.
        value = state.memory.load(source, width, endness="Iend_LE")
        state.memory.store(destination, value, endness="Iend_LE")
        state.regs.si += delta
    state.regs.di += delta

    if repeated:
        state.regs.cx -= 1
        repeat = state.regs.cx != 0
        if scanning:
            repeat = claripy.And(repeat, state.regs.zf == 0)
        state.regs.ip = claripy.If(repeat, claripy.BVV(ins.address, 32), fallthrough)
    else:
        state.regs.ip = fallthrough
    successors.append(state)
    return successors


def _scan_byte(state):
    address = linear(state.regs.es, state.regs.di)
    require_known(state, address, "scan address")
    byte = state.memory.load(address, 1)
    al = state.regs.ax[7:0]
    result = al - byte
    require_known(state, result, "scan comparison")

    # SCASB sets the same six flags as CMP AL, ES:[DI].
    parity = result[0]
    for bit in range(1, 8):
        parity ^= result[bit]
    flags = {
        "cf": claripy.If(claripy.ULT(al, byte), claripy.BVV(1, 1), claripy.BVV(0, 1)),
        "pf": ~parity,
        "af": (al ^ byte ^ result)[4],
        "zf": claripy.If(result == 0, claripy.BVV(1, 1), claripy.BVV(0, 1)),
        "sf": result[7],
        "of": ((al ^ byte) & (al ^ result))[7],
    }
    for name, bit in flags.items():
        width = getattr(state.regs, name).size()
        setattr(state.regs, name, claripy.ZeroExt(width - 1, bit))
    for key in ("undefined_flags", "pending_flag_bits"):
        state.globals[key] = state.globals.get(key, {}) | dict.fromkeys(
            flags, claripy.BoolV(False)
        )


def native_transfer(state, ins, vectors):
    """Correct segmented CALL/RET and real-mode INT/IRET frames."""

    def push(value):
        state.regs.sp -= 2
        state.memory.store(
            linear(state.regs.ss, state.regs.sp), value, endness="Iend_LE"
        )

    def pop():
        value = state.memory.load(
            linear(state.regs.ss, state.regs.sp), 2, endness="Iend_LE"
        )
        state.regs.sp += 2
        return value

    def flags():
        value = claripy.BVV(2, 16)
        for name, bit in (FLAGS | {"af": 4}).items():
            v = saved_flag(state, name)
            value |= claripy.ZeroExt(16 - v.size(), v) << bit
        return value

    def setflags(value):
        if state.solver.satisfiable(extra_constraints=[value & ~0xED7 != 0]):
            raise Unsupported("Restored flags require unsupported processor state")
        for name, bit in (FLAGS | {"af": 4}).items():
            dest = getattr(state.regs, name)
            setattr(state.regs, name, claripy.ZeroExt(dest.size() - 1, value[bit:bit]))
        state.globals["undefined_flags"] = {
            name: claripy.BoolV(bool(unknown_symbols(state, getattr(state.regs, name))))
            for name in (FLAGS | {"af": 4})
        }
        state.globals["pending_flag_bits"] = {
            name: claripy.BoolV(False) for name in FLAGS | {"af": 4}
        }

    if ins.mnemonic == "int":
        vector = ins.operands[0].imm
        if vector not in vectors:
            raise Unsupported(f"Interrupt {vector:#x} handler/schedule is not supplied")
        f = flags()
        push(f)
        push(state.regs.cs)
        push(
            claripy.BVV(
                (ins.address + ins.size - concrete(state, state.regs.cs) * 16) & 65535,
                16,
            )
        )
        state.regs.cs = state.memory.load(vector * 4 + 2, 2, endness="Iend_LE")
        offset = state.memory.load(vector * 4, 2, endness="Iend_LE")
        setattr(state.regs, "if", 0)
        return linear(state.regs.cs, offset)
    if ins.mnemonic == "iret":
        offset, segment, f = pop(), pop(), pop()
        state.regs.cs = segment
        setflags(f)
        return linear(segment, offset)
    if ins.mnemonic == "pushf":
        push(flags())
        return claripy.BVV(ins.address + ins.size, 32)
    if ins.mnemonic == "popf":
        setflags(pop())
        return claripy.BVV(ins.address + ins.size, 32)
    if ins.mnemonic == "ret":
        offset = pop()
        state.regs.sp += ins.operands[0].imm if ins.operands else 0
        return linear(state.regs.cs, offset)
    if ins.mnemonic == "call":
        op = ins.operands[0]
        if op.type == capstone.x86.X86_OP_IMM:
            offset = (
                ins.address
                + ins.size
                - concrete(state, state.regs.cs) * 16
                + int.from_bytes(bytes(ins.bytes)[-2:], "little", signed=True)
            ) & 65535
            target = linear(state.regs.cs, claripy.BVV(offset, 16))
        elif op.type == capstone.x86.X86_OP_REG:
            target = linear(state.regs.cs, getattr(state.regs, ins.reg_name(op.reg)))
        else:
            mem = op.mem
            at = claripy.BVV(mem.disp & 65535, 16)
            for reg in (mem.base, mem.index):
                if reg:
                    at += getattr(state.regs, ins.reg_name(reg))
            seg = (
                ins.reg_name(mem.segment)
                if mem.segment
                else ("ss" if ins.reg_name(mem.base) == "bp" else "ds")
            )
            offset = state.memory.load(
                linear(getattr(state.regs, seg), at), 2, endness="Iend_LE"
            )
            target = linear(state.regs.cs, offset)
        push(
            claripy.BVV(
                (ins.address + ins.size - concrete(state, state.regs.cs) * 16) & 65535,
                16,
            )
        )
        return target
    raise Unsupported("Unknown native transfer")
