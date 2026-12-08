"""Bytecode detectors: precompile calls, signature selectors and proxies.

A precompile call is reported only when its address operand is a constant the
detector can follow on a symbolic stack: within one basic block, and then from
the entry point through every jump to a known target. That keeps a `PUSH1 0x01`
that is only a number, or a `PUSH20` that is only text, from being reported as
a call.
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field

# Precompiles that verify or compute on a curve, by address.
PRECOMPILES = {
    0x01: "ecrecover",
    0x05: "modexp",
    0x06: "bn254-add",
    0x07: "bn254-mul",
    0x08: "bn254-pairing",
    0x0A: "kzg-point-evaluation",
    0x0B: "bls12-381-g1-add",
    0x0C: "bls12-381-g1-msm",
    0x0D: "bls12-381-g2-add",
    0x0E: "bls12-381-g2-msm",
    0x0F: "bls12-381-pairing",
    0x10: "bls12-381-map-fp-to-g1",
    0x11: "bls12-381-map-fp2-to-g2",
    0x100: "p256verify",
}

# Selectors of signature-checking interfaces.
SELECTORS = {
    0x1626BA7E: "isValidSignature(bytes32,bytes)",
    0x20C13B0B: "isValidSignature(bytes,bytes)",
    0xD505ACCF: "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
    0x19822F7C: "validateUserOp (EntryPoint v0.7)",
    0x3A871CDD: "validateUserOp (EntryPoint v0.6)",
}

# Storage slots that hold a proxy's implementation (or beacon).
PROXY_SLOTS = {
    0x360894A13BA1A3210667C828492DB98DCA3E2076CC3735A920A3CA505D382BBC: "eip1967",
    0xA3F0AD74E5423AEBFD80D3EF4346578335A9A72AEAEE59FF6CB3582B35133D50: "eip1967-beacon",
    0xC5F16F0FCC639FA48A6947836D9850F504798523BF8C9A3A87D5876CF622BCF7: "eip1822",
    0x7050C9E0F4CA769C69BD3A8EF740BC37934F8E2C036E5A723FD8EE048ED3F8C3: "zeppelinos",
}

CALLS = {0xF1: "CALL", 0xF2: "CALLCODE", 0xF4: "DELEGATECALL", 0xFA: "STATICCALL"}

# (pops, pushes) for every defined opcode except PUSH, DUP and SWAP.
_ARITY = {
    0x00: (0, 0), 0x01: (2, 1), 0x02: (2, 1), 0x03: (2, 1), 0x04: (2, 1), 0x05: (2, 1), 0x06: (2, 1),
    0x07: (2, 1), 0x08: (3, 1), 0x09: (3, 1), 0x0A: (2, 1), 0x0B: (2, 1),
    0x10: (2, 1), 0x11: (2, 1), 0x12: (2, 1), 0x13: (2, 1), 0x14: (2, 1), 0x15: (1, 1), 0x16: (2, 1),
    0x17: (2, 1), 0x18: (2, 1), 0x19: (1, 1), 0x1A: (2, 1), 0x1B: (2, 1), 0x1C: (2, 1), 0x1D: (2, 1),
    0x20: (2, 1),
    0x30: (0, 1), 0x31: (1, 1), 0x32: (0, 1), 0x33: (0, 1), 0x34: (0, 1), 0x35: (1, 1), 0x36: (0, 1),
    0x37: (3, 0), 0x38: (0, 1), 0x39: (3, 0), 0x3A: (0, 1), 0x3B: (1, 1), 0x3C: (4, 0), 0x3D: (0, 1),
    0x3E: (3, 0), 0x3F: (1, 1),
    0x40: (1, 1), 0x41: (0, 1), 0x42: (0, 1), 0x43: (0, 1), 0x44: (0, 1), 0x45: (0, 1), 0x46: (0, 1),
    0x47: (0, 1), 0x48: (0, 1), 0x49: (1, 1), 0x4A: (0, 1),
    0x50: (1, 0), 0x51: (1, 1), 0x52: (2, 0), 0x53: (2, 0), 0x54: (1, 1), 0x55: (2, 0), 0x56: (1, 0),
    0x57: (2, 0), 0x58: (0, 1), 0x59: (0, 1), 0x5A: (0, 1), 0x5B: (0, 0), 0x5C: (1, 1), 0x5D: (2, 0),
    0x5E: (3, 0), 0x5F: (0, 1),
    0xA0: (2, 0), 0xA1: (3, 0), 0xA2: (4, 0), 0xA3: (5, 0), 0xA4: (6, 0),
    0xF0: (3, 1), 0xF1: (7, 1), 0xF2: (7, 1), 0xF3: (2, 0), 0xF4: (6, 1), 0xF5: (4, 1), 0xFA: (6, 1),
    0xFD: (2, 0), 0xFE: (0, 0), 0xFF: (1, 0),
}
_ENDS = {0x00, 0x56, 0x57, 0xF3, 0xFD, 0xFE, 0xFF}
_M = (1 << 256) - 1
_FOLD = {
    0x01: lambda a, b: (a + b) & _M,
    0x02: lambda a, b: (a * b) & _M,
    0x03: lambda a, b: (a - b) & _M,
    0x04: lambda a, b: a // b if b else 0,
    0x16: lambda a, b: a & b,
    0x17: lambda a, b: a | b,
    0x18: lambda a, b: a ^ b,
    0x1B: lambda a, b: (b << a) & _M if a < 256 else 0,
    0x1C: lambda a, b: b >> a if a < 256 else 0,
}

_MINIMAL_PROXY = re.compile(
    r"^(?:363d3d373d3d3d363d73|365f5f375f5f365f73)([0-9a-f]{40})5af43d"
)


@dataclass(frozen=True)
class Instr:
    pc: int
    op: int
    arg: int | None = None


def disassemble(code: bytes) -> list[Instr]:
    out, i, n = [], 0, len(code)
    while i < n:
        op = code[i]
        if 0x60 <= op <= 0x7F:
            size = op - 0x5F
            out.append(Instr(i, op, int.from_bytes(code[i + 1:i + 1 + size].ljust(size, b"\0"), "big")))
            i += 1 + size
        else:
            out.append(Instr(i, op))
            i += 1
    return out


def blocks(instrs: list[Instr]) -> list[list[Instr]]:
    out, cur = [], []
    for ins in instrs:
        if ins.op == 0x5B and cur:
            out.append(cur)
            cur = []
        cur.append(ins)
        defined = ins.op in _ARITY or 0x5F <= ins.op <= 0x9F
        if ins.op in _ENDS or not defined:
            out.append(cur)
            cur = []
    if cur:
        out.append(cur)
    return out


@dataclass(frozen=True)
class Call:
    pc: int
    opcode: str
    address: int
    precompile: str


def _keeper(dests: frozenset[int]):
    """Keep only the constants that can be a jump target, a precompile address or a mask.

    Forgetting every other value (memory offsets, lengths, amounts), and not
    folding arithmetic other than masks, keeps a loop counter or a buffer
    offset from making each pass a new state.
    """
    keep = dests | frozenset(PRECOMPILES)

    def k(v: int | None) -> int | None:
        if v is None or v in keep or v & (v + 1) == 0:
            return v
        return None
    return k


def _jumpdests(instrs: list[Instr]) -> frozenset[int]:
    return frozenset(i.pc for i in instrs if i.op == 0x5B)


def _run(block: list[Instr], stack: list[int | None], found: list[Call], _keep) -> tuple[list[int | None], bool]:
    """Execute one block on a symbolic stack, in place.

    Returns its jump targets (None for one the stack does not know) and whether
    it falls through to the next block.
    """

    def need(n: int) -> None:
        if len(stack) < n:
            stack[:0] = [None] * (n - len(stack))

    for ins in block:
        op = ins.op
        if 0x5F <= op <= 0x7F:
            stack.append(_keep(0 if op == 0x5F else ins.arg))
        elif 0x80 <= op <= 0x8F:
            k = op - 0x7F
            need(k)
            stack.append(stack[-k])
        elif 0x90 <= op <= 0x9F:
            k = op - 0x8F
            need(k + 1)
            stack[-1], stack[-1 - k] = stack[-1 - k], stack[-1]
        elif op in _ARITY:
            pops, pushes = _ARITY[op]
            need(pops)
            if op in CALLS:
                addr = stack[-2]
                if addr is not None and addr in PRECOMPILES:
                    found.append(Call(ins.pc, CALLS[op], addr, PRECOMPILES[addr]))
            if op == 0x56:
                return [stack.pop()], False
            if op == 0x57:
                target = stack.pop()
                stack.pop()
                return [target], True
            args = stack[len(stack) - pops:] if pops else []
            del stack[len(stack) - pops:]
            if pushes:
                value = None
                if op in (0x16, 0x17) and None not in args:
                    value = _keep(_FOLD[op](args[-1], args[-2]))
                stack.append(value)
            if op in _ENDS:
                return [], False
        else:
            return [], False
    return [], True


def _calls_in(block: list[Instr], keep) -> list[Call]:
    """One block on its own: anything from before the block is unknown."""
    found: list[Call] = []
    _run(block, [], found, keep)
    return found


def _explore(instrs: list[Instr], budget: int) -> tuple[list[Call], bool, bool]:
    """Follow constants across blocks from the entry point, through every jump to a known target.

    Return addresses of internal functions are constants pushed by the caller,
    so following them reaches code that a single block cannot see. States are
    (block, stack); the search stops after `budget` blocks. Returns the calls
    found, whether the search finished within the budget, and whether it met
    no jump to an unknown target (such as a function pointer from memory), so
    that what it did not reach is unreachable.
    """
    bl = blocks(instrs)
    by_start = {b[0].pc: b for b in bl}
    starts = [b[0].pc for b in bl]
    nxt = dict(zip(starts, starts[1:]))
    dests = _jumpdests(instrs)
    keep = _keeper(dests)
    found: dict[int, Call] = {}
    seen: set[tuple[int, tuple[int | None, ...]]] = set()
    # Breadth first: every external function is reached before any is searched deeply.
    work: deque[tuple[int, tuple[int | None, ...]]] = deque([(0, ())] if 0 in by_start else [])
    steps = 0
    blind = False
    while work:
        start, st = work.popleft()
        if (start, st) in seen:
            continue
        if steps >= budget:
            return list(found.values()), False, False
        seen.add((start, st))
        steps += 1
        stack = list(st)
        calls: list[Call] = []
        targets, falls = _run(by_start[start], stack, calls, keep)
        for c in calls:
            found.setdefault(c.pc, c)
        if len(stack) > 1024:
            continue
        after = tuple(stack)
        for t in targets:
            if t is None:
                blind = True
            elif t in dests:
                work.append((t, after))
        if falls and start in nxt:
            work.append((nxt[start], after))
    return list(found.values()), True, not blind


@dataclass
class CodeFindings:
    size: int
    calls: list[Call] = field(default_factory=list)
    selectors: dict[int, str] = field(default_factory=dict)  # selector -> "dispatch" or "use"
    proxy: str | None = None
    implementation: str | None = None  # from the code itself (minimal proxies)
    delegatecall: bool = False
    selfdestruct: bool = False
    explored: bool | None = None  # whether the cross-block search finished within its budget
    unreached: list[Call] = field(default_factory=list)  # in code nothing jumps to, e.g. embedded creation code

    @property
    def precompiles(self) -> list[str]:
        return sorted({c.precompile for c in self.calls})


def analyse(code_hex: str, budget: int = 20000) -> CodeFindings:
    h = code_hex[2:] if code_hex.startswith("0x") else code_hex
    h = h.lower()
    code = bytes.fromhex(h)
    f = CodeFindings(size=len(code))
    m = _MINIMAL_PROXY.match(h)
    if m and len(code) <= 64:
        f.proxy, f.implementation = "eip1167", "0x" + m.group(1)
        return f
    instrs = disassemble(code)
    for i, ins in enumerate(instrs):
        if ins.op == 0x63 and ins.arg in SELECTORS:
            nxt = instrs[i + 1].op if i + 1 < len(instrs) else None
            nxt2 = instrs[i + 2].op if i + 2 < len(instrs) else None
            kind = "dispatch" if nxt == 0x14 or (nxt is not None and 0x80 <= nxt <= 0x9F and nxt2 == 0x14) else "use"
            if f.selectors.get(ins.arg) != "dispatch":
                f.selectors[ins.arg] = kind
        elif ins.op == 0x7F and ins.arg in PROXY_SLOTS and f.proxy is None:
            f.proxy = PROXY_SLOTS[ins.arg]
        elif ins.op == 0xF4:
            f.delegatecall = True
        elif ins.op == 0xFF:
            f.selfdestruct = True
    keep = _keeper(_jumpdests(instrs))
    local = {c.pc: c for b in blocks(instrs) for c in _calls_in(b, keep)}
    reached: dict[int, Call] = {}
    if budget:
        calls, f.explored, complete = _explore(instrs, budget)
        reached = {c.pc: c for c in calls}
    if f.explored and complete:
        # The search reached everything reachable, so a call that only one block
        # shows sits in code nothing jumps to: most often a child contract's
        # creation code that a factory carries as data.
        by_pc = reached
        f.unreached = [local[pc] for pc in sorted(local.keys() - reached.keys())]
    else:
        by_pc = {**local, **reached}
    f.calls = [by_pc[pc] for pc in sorted(by_pc)]
    if f.proxy is None and f.delegatecall and len(code) < 400 and any(
            i.op == 0x7F and i.arg == _SAFE_MASTER_COPY for i in instrs):
        f.proxy = "safe"  # Safe proxy: answers masterCopy() from slot 0
    return f


_SAFE_MASTER_COPY = 0xA619486E << 224
