"""Compile a patch behavior C function to VulGate Shadow-VM bytecode.

The behavior is the C subset accepted by runtime.dsl.parser: declarations,
assignments, map updates, if/else, a bounded for loop, and return. A return
statement intercepts and supplies the caller-visible value. Falling off the
end of the function lets the original function run. The program returns
SHADOW_PASS or SHADOW_BLOCK.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct

from runtime.dsl import parser as dsl_parser

OP_MOV_K64 = 0xB7
OP_MOV_X64 = 0xBF
OP_ADD_X64 = 0x0F
OP_SUB_X64 = 0x1F
OP_MUL_X64 = 0x2F
OP_OR_X64 = 0x4F
OP_AND_X64 = 0x5F
OP_LSH_X64 = 0x6F
OP_RSH_X64 = 0x7F
OP_XOR_X64 = 0xAF
OP_JEQ_X = 0x1D
OP_JGT_X = 0x2D
OP_JGE_X = 0x3D
OP_JNE_X = 0x5D
OP_JA = 0x05
OP_CALL = 0x85
OP_EXIT = 0x95

HELPER_GET_ARG = 1
HELPER_READ_U8 = 2
HELPER_GET_REG = 3
HELPER_READ_U16 = 4
HELPER_READ_U32 = 5
HELPER_READ_U64 = 6
HELPER_MAP_SET = 9
HELPER_MAP_GET = 10
HELPER_MAP_PRESENT = 11
HELPER_SET_REG = 13
HELPER_SCRATCH_LOAD = 7
HELPER_SCRATCH_STORE = 8
OP_SUB_K64 = 0x17
OP_JGT_K = 0x25
MAX_LOOP_ITERATIONS = 256

READ_HELPERS = {
    'vg_read_u8': HELPER_READ_U8,
    'vg_read_u16': HELPER_READ_U16,
    'vg_read_u32': HELPER_READ_U32,
    'vg_read_u64': HELPER_READ_U64,
    'vg_read_pointer': HELPER_READ_U64,
    'vg_read_s8': HELPER_READ_U8,
    'vg_read_s16': HELPER_READ_U16,
    'vg_read_s32': HELPER_READ_U32,
    'vg_read_s64': HELPER_READ_U64,
}

class ExprError(ValueError):
    pass


class Assembler:
    def __init__(self):
        self.code: list[list[int]] = []
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str]] = []
        self.counter = 0

    def label(self, prefix='L') -> str:
        name = f'{prefix}_{self.counter}'
        self.counter += 1
        return name

    def mark(self, name: str) -> None:
        self.labels[name] = len(self.code)

    def emit(self, op: int, dst: int = 0, src: int = 0, imm: int = 0,
             target: str | None = None) -> None:
        if target is not None:
            self.fixups.append((len(self.code), target))
        raw = int(imm) & 0xFFFFFFFF
        if raw >= 0x80000000:
            raw -= 0x100000000
        self.code.append([op, ((src & 0xF) << 4) | (dst & 0xF), 0, raw])

    def jump(self, target: str) -> None:
        self.emit(OP_JA, target=target)

    def const(self, dst: int, value: int) -> None:
        value &= (1 << 64) - 1
        if value <= 0xFFFFFFFF:
            self.emit(OP_MOV_K64, dst, imm=value if value < 0x80000000 else value - (1 << 32))
            return
        high = (value >> 32) & 0xFFFFFFFF
        low = value & 0xFFFFFFFF
        self.const(dst, high)
        self.emit(0x67, dst, imm=32)  # lsh64
        if low:
            self.emit(0xB4, 5, imm=low if low < 0x80000000 else low - (1 << 32))
            self.emit(OP_OR_X64, dst, 5)

    def finalize(self) -> bytes:
        for pc, target in self.fixups:
            if target not in self.labels:
                raise ExprError('unresolved label: ' + target)
            offset = self.labels[target] - pc - 1
            if not -32768 <= offset <= 32767:
                raise ExprError('jump offset out of range')
            self.code[pc][2] = offset
        if len(self.code) > 4096:
            raise ExprError('VM instruction budget exceeded')
        return b''.join(struct.pack('<BBhi', *row) for row in self.code)


class Compiler:
    def __init__(self, selectors: dict[str, object], globals_: dict[str, int],
                 overrides: dict[str, int] | None = None, map_state=None,
                 local_slots: dict[str, int] | None = None,
                 fields: dict[str, int] | None = None):
        self.selectors = selectors
        self.globals = globals_
        self.fields = fields or {}
        self.overrides = overrides or {}
        self.map_state = map_state
        self.local_slots = local_slots or {}
        self.vars: dict[str, int] = {}
        self.asm = Assembler()
        self.scratch_next = 0
        self.temp_depth = 0
        self.in_loop = False
        self.read_point = False
        self.action = None

    def _tmp_slot(self) -> int:
        """A scratch slot for an expression temporary, from the top down.

        Locals grow from slot 0; expression temporaries grow from slot 31 so a
        spilled operand cannot collide with a caller's variable.
        """
        slot = 31 - self.temp_depth
        if slot <= self.scratch_next:
            raise ExprError('expression too deeply nested')
        self.temp_depth += 1
        return slot

    def _release_tmp(self) -> None:
        self.temp_depth -= 1

    def _operands(self, left, right) -> None:
        """Evaluate left/right leaving them in r6/r7, clobbering neither.

        Right is spilled first because compiling left may reuse r7 for its own
        temporaries (and helper calls always clobber r1/r0).
        """
        self.value(right, 7)
        slot = self._tmp_slot()
        try:
            self.scratch_store(slot, 7)
            self.value(left, 6)
            self.scratch_load(slot, 7)
        finally:
            self._release_tmp()

    def value(self, node, dst: int = 6) -> None:
        kind = node[0]
        if kind == 'const':
            self.asm.const(dst, node[1])
        elif kind == 'arg':
            self.asm.emit(OP_MOV_K64, 1, imm=node[1])
            self.asm.emit(OP_CALL, imm=HELPER_GET_ARG)
            self.asm.emit(OP_MOV_X64, dst, 0)
        elif kind == 'sel':
            if node[1] in self.overrides:
                self.asm.const(dst, self.overrides[node[1]])
            elif node[1] not in self.selectors:
                raise ExprError('unknown selector: ' + node[1])
            else:
                self.value(self.selectors[node[1]], dst)
        elif kind == 'global':
            if node[1] not in self.globals:
                raise ExprError('global address not resolved: ' + node[1])
            self.asm.const(dst, self.globals[node[1]])
        elif kind == 'field':
            key = node[1] + '::' + node[2]
            if key not in self.fields:
                raise ExprError('field offset not resolved: ' + key)
            self.asm.const(dst, int(self.fields[key]))
        elif kind == 'mapget':
            if self.map_state is None:
                raise ExprError('map used without a map declaration')
            map_id = self.map_state.map_id(node[1])
            key_node = node[2]
            consume = bool(node[3]) if len(node) > 3 else False
            self.map_key(node[1], key_node, 2)
            self.asm.emit(OP_MOV_K64, 1, imm=map_id)
            self.asm.emit(OP_MOV_K64, 3, imm=1 if consume else 0)
            self.asm.emit(OP_CALL, imm=HELPER_MAP_GET)
            self.asm.emit(OP_MOV_X64, dst, 0)
        elif kind == 'mappresent':
            if self.map_state is None:
                raise ExprError('map used without a map declaration')
            map_id = self.map_state.map_id(node[1])
            self.map_key(node[1], node[2], 2)
            self.asm.emit(OP_MOV_K64, 1, imm=map_id)
            self.asm.emit(OP_CALL, imm=HELPER_MAP_PRESENT)
            self.asm.emit(OP_MOV_X64, dst, 0)
        elif kind == 'local':
            if node[1] not in self.local_slots:
                raise ExprError('local not resolved: ' + node[1])
            self.asm.emit(OP_MOV_K64, 1, imm=self.local_slots[node[1]])
            self.asm.emit(OP_CALL, imm=HELPER_GET_REG)
            self.asm.emit(OP_MOV_X64, dst, 0)
        elif kind == 'var':
            if node[1] not in self.vars:
                raise ExprError('unknown variable: ' + node[1])
            self.asm.emit(OP_MOV_K64, 1, imm=self.vars[node[1]])
            self.asm.emit(OP_CALL, imm=HELPER_SCRATCH_LOAD)
            self.asm.emit(OP_MOV_X64, dst, 0)
        elif kind == 'read':
            self.value(node[2], 1)
            self.asm.emit(OP_CALL, imm=READ_HELPERS[node[1]])
            self.asm.emit(OP_MOV_X64, dst, 0)
        elif kind == 'unary':
            operator, operand = node[1], node[2]
            if operator == '-':
                self.value(operand, 6)
                self.asm.emit(OP_MOV_K64, 7, imm=0)
                self.asm.emit(OP_SUB_X64, 7, 6)
                if dst != 7:
                    self.asm.emit(OP_MOV_X64, dst, 7)
            elif operator == '~':
                self.value(operand, 6)
                self.asm.const(7, 0xFFFFFFFFFFFFFFFF)
                self.asm.emit(OP_XOR_X64, 6, 7)
                if dst != 6:
                    self.asm.emit(OP_MOV_X64, dst, 6)
            else:
                self.condition(node, self.asm.label('true'), self.asm.label('false'))
        elif kind == 'bin':
            operator, left, right = node[1], node[2], node[3]
            if operator in ('==', '!=', '<', '<=', '>', '>='):
                yes, no = self.asm.label('cmp'), self.asm.label('cmp')
                self.condition(node, yes, no)
                self.asm.mark(yes)
                self.asm.const(dst, 1)
                self.asm.jump(no)  # placeholder patched below? incorrect
            else:
                opcode = {
                    '+': OP_ADD_X64, '-': OP_SUB_X64, '*': OP_MUL_X64,
                    '&': OP_AND_X64, '|': OP_OR_X64, '^': OP_XOR_X64,
                    '<<': OP_LSH_X64, '>>': OP_RSH_X64,
                }.get(operator)
                if opcode is None:
                    raise ExprError('unsupported operator: ' + operator)
                self._operands(left, right)
                self.asm.emit(opcode, 6, 7)
                if dst != 6:
                    self.asm.emit(OP_MOV_X64, dst, 6)
        else:
            raise ExprError('unsupported expression node: ' + kind)

    def condition(self, node, yes: str, no: str) -> None:
        kind = node[0]
        if kind == 'const':
            self.asm.jump(yes if node[1] else no)
            return
        if kind == 'unary' and node[1] == '!':
            self.condition(node[2], no, yes)
            return
        if kind == 'bin' and node[1] in ('&&', '||'):
            operator, left, right = node[1], node[2], node[3]
            middle = self.asm.label('bool')
            if operator == '&&':
                self.condition(left, middle, no)
                self.asm.mark(middle)
                self.condition(right, yes, no)
            else:
                self.condition(left, yes, middle)
                self.asm.mark(middle)
                self.condition(right, yes, no)
            return
        if kind == 'bin' and node[1] in ('==', '!=', '<', '<=', '>', '>='):
            operator, left, right = node[1], node[2], node[3]
            self._operands(left, right)
            if operator == '==':
                self.asm.emit(OP_JEQ_X, 6, 7, target=yes)
            elif operator == '!=':
                self.asm.emit(OP_JNE_X, 6, 7, target=yes)
            elif operator == '<':
                self.asm.emit(OP_JGT_X, 7, 6, target=yes)
            elif operator == '<=':
                self.asm.emit(OP_JGE_X, 7, 6, target=yes)
            elif operator == '>':
                self.asm.emit(OP_JGT_X, 6, 7, target=yes)
            else:
                self.asm.emit(OP_JGE_X, 6, 7, target=yes)
            self.asm.jump(no)
            return
        self.value(node, 6)
        self.asm.emit(OP_MOV_K64, 7, imm=0)
        self.asm.emit(OP_JNE_X, 6, 7, target=yes)
        self.asm.jump(no)

    def map_key(self, map_name: str, key_node, dst: int) -> None:
        if key_node[0] == 'string':
            self.asm.emit(OP_MOV_K64, dst,
                          imm=self.map_state.key_id(map_name, key_node[1]))
        else:
            self.value(key_node, dst)

    def map_set(self, map_name: str, key_node, value_node) -> None:
        if self.map_state is None:
            raise ExprError('map used without a map declaration')
        map_id = self.map_state.map_id(map_name)
        self.map_key(map_name, key_node, 9)
        self.value(value_node, 3)
        self.asm.emit(OP_MOV_K64, 1, imm=map_id)
        self.asm.emit(OP_MOV_X64, 2, 9)
        self.asm.emit(OP_CALL, imm=HELPER_MAP_SET)

    def slot_for(self, name: str) -> int:
        if name not in self.vars:
            if self.scratch_next >= 32:
                raise ExprError('too many local variables')
            self.vars[name] = self.scratch_next
            self.scratch_next += 1
        return self.vars[name]

    def scratch_store(self, slot: int, src: int) -> None:
        self.asm.emit(OP_MOV_K64, 1, imm=slot)
        self.asm.emit(OP_MOV_X64, 2, src)
        self.asm.emit(OP_CALL, imm=HELPER_SCRATCH_STORE)

    def scratch_load(self, slot: int, dst: int) -> None:
        self.asm.emit(OP_MOV_K64, 1, imm=slot)
        self.asm.emit(OP_CALL, imm=HELPER_SCRATCH_LOAD)
        self.asm.emit(OP_MOV_X64, dst, 0)

    def store_named(self, name: str, expr) -> None:
        slot = self.slot_for(name)
        if name in self.overrides:
            self.asm.const(6, int(self.overrides[name]))
        else:
            self.value(expr, 6)
        self.scratch_store(slot, 6)

    def compile_return(self, expr) -> None:
        if self.read_point:
            raise ExprError('a read function cannot return')
        self._check_return(expr)
        self.asm.emit(OP_MOV_K64, 0, imm=1)
        self.asm.emit(OP_EXIT)

    def _check_return(self, expr) -> None:
        action = self.action
        if action is None:
            raise ExprError('intercept is missing a return value')
        if action.return_type == 'void':
            if expr is None or expr == ('const', 0):
                return
            raise ExprError('void function must use return;')
        if expr is None:
            raise ExprError('return needs a value')
        if action.return_type == 'string':
            if expr[0] != 'string' or expr[1] != action.value:
                raise ExprError('return value does not match the mount return')
            return
        if action.value is None:
            if expr != ('const', 0):
                raise ExprError('return value does not match null')
            return
        if expr[0] != 'const' or int(expr[1]) != int(action.value):
            raise ExprError('return value does not match the mount return')

    def compile_if(self, condition, then, other) -> bool:
        yes = self.asm.label('yes')
        no = self.asm.label('no')
        end = self.asm.label('end')
        self.condition(condition, yes, no)
        self.asm.mark(yes)
        then_exits = self.compile_stmt(then)
        if not then_exits:
            self.asm.jump(end)
        self.asm.mark(no)
        if other is None:
            self.asm.mark(end)
            return False
        else_exits = self.compile_stmt(other)
        if not else_exits:
            self.asm.jump(end)
        self.asm.mark(end)
        return then_exits and else_exits

    def compile_for(self, variable: str, start: int, bound: int, body) -> None:
        count = bound - start
        if start < 0 or count < 1 or count > MAX_LOOP_ITERATIONS:
            raise ExprError('loop bound must be a constant in 1..%d' %
                            MAX_LOOP_ITERATIONS)
        if self.in_loop:
            raise ExprError('nested loops are not supported: ' + variable)
        slot = self.slot_for(variable)
        self.asm.const(6, start)
        self.scratch_store(slot, 6)
        self.asm.const(4, count)
        target = self.asm.label('loop')
        self.asm.mark(target)
        self.in_loop = True
        try:
            self.compile_stmt(body)
        finally:
            self.in_loop = False
        self.asm.emit(OP_MOV_K64, 1, imm=slot)
        self.asm.emit(OP_CALL, imm=HELPER_SCRATCH_LOAD)
        self.asm.emit(OP_MOV_X64, 2, 0)
        self.asm.emit(OP_MOV_K64, 8, imm=1)
        self.asm.emit(OP_ADD_X64, 2, 8)
        self.asm.emit(OP_MOV_K64, 1, imm=slot)
        self.asm.emit(OP_CALL, imm=HELPER_SCRATCH_STORE)
        self.asm.emit(OP_SUB_K64, 4, imm=1)
        self.asm.emit(OP_JGT_K, 4, imm=0, target=target)

    def compile_stmt(self, stmt) -> bool:
        kind = stmt[0]
        if kind == 'block':
            exited = False
            for item in stmt[1]:
                if exited:
                    break
                exited = self.compile_stmt(item)
            return exited
        if kind in ('decl', 'assign'):
            self.store_named(stmt[1], stmt[2])
            return False
        if kind == 'mapset':
            self.map_set(stmt[1], stmt[2], stmt[3])
            return False
        if kind == 'if':
            return self.compile_if(stmt[1], stmt[2], stmt[3])
        if kind == 'for':
            self.compile_for(stmt[1], stmt[2], stmt[3], stmt[4])
            return False
        if kind == 'return':
            self.compile_return(stmt[1])
            return True
        if kind == 'expr':
            self.value(stmt[1], 6)
            return False
        raise ExprError('unsupported statement: ' + kind)

    def compile_body(self, statements) -> bytes:
        exited = False
        for stmt in statements:
            if exited:
                break
            exited = self.compile_stmt(stmt)
        if not exited:
            self.asm.emit(OP_MOV_K64, 0, imm=0)
            self.asm.emit(OP_EXIT)
        return self.asm.finalize()


@dataclass
class VMMount:
    id: str
    module: str | None
    symbol: str
    offset: int | None
    args: list[str]
    return_type: str
    code: bytes
    action_id: str | None
    nature: str = 'intercept'
    locals: list[dict] = None


@dataclass
class VMPatch:
    mounts: list[VMMount]
    globals_: dict[str, int]
    maps: list[dict]


class MapState:
    def __init__(self, declarations: dict):
        self.order: list[str] = list(declarations)
        self.ids = {name: index for index, name in enumerate(self.order)}
        self.decls = declarations
        self.keys: dict[str, dict[str, int]] = {name: {} for name in self.order}

    def map_id(self, name: str) -> int:
        if name not in self.ids:
            raise ExprError('unknown map: ' + name)
        return self.ids[name]

    def key_id(self, map_name: str, key: str) -> int:
        table = self.keys[map_name]
        if key not in table:
            table[key] = len(table)
        return table[key]

    def export(self) -> list[dict]:
        return [{'id': name, 'capacity': int(self.decls[name].capacity),
                 'keys': {str(value): key for key, value in sorted(self.keys[name].items(),
                                                                   key=lambda item: item[1])}}
                for name in self.order]


def compile_patch(patch: dsl_parser.PatchSpec,
                  global_addresses: dict[str, int] | None = None,
                  overrides: dict[str, int] | None = None,
                  field_offsets: dict[str, int] | None = None) -> VMPatch:
    global_addresses = global_addresses or {}
    field_offsets = dict(field_offsets or {})
    for mount in patch.mounts:
        field_offsets.update(getattr(mount, 'field_offsets', {}) or {})
    state = MapState(patch.maps)
    mounts: list[VMMount] = []
    for mount in patch.mounts:
        if mount.function is None:
            raise ExprError('mount has no behavior function: ' + mount.id)
        read_point = mount.nature == 'read'
        local_slots = {name: index for index, name in enumerate(mount.local_recipes)}
        compiler = Compiler({}, global_addresses, overrides, state, local_slots,
                            field_offsets)
        compiler.read_point = read_point
        compiler.action = None if read_point else patch.actions.get(mount.id)
        if not read_point and compiler.action is None:
            raise ExprError('unknown action: ' + mount.id)
        code = compiler.compile_body(mount.function.body)
        mounts.append(VMMount(
            mount.id, mount.module, mount.symbol, mount.offset, list(mount.args),
            mount.return_type, code, None if read_point else mount.id, mount.nature,
            [{'name': name, 'slot': slot, 'recipe': mount.local_recipes[name]}
             for name, slot in local_slots.items()]))
    return VMPatch(mounts, dict(global_addresses), state.export())



def compile_text(text: str, global_addresses: dict[str, int] | None = None,
                 overrides: dict[str, int] | None = None) -> VMPatch:
    return compile_patch(dsl_parser.parse(text), global_addresses, overrides)


