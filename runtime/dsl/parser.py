"""Parser for VulGate patch JSON.

A patch is one JSON object. Each mount has location, type, and a behavior
written as a C function:

    {
      "mounts": [
        {
          "id": "check",
          "location": "target_fn",
          "type": "intercept",
          "behavior": "int64_t check(void *request, uint64_t length) {\\n    if (length != 0)\\n        return -1;\\n}"
        }
      ]
    }

type is intercept or read. An intercept return statement is the value the
caller receives. A read mount records values and does not replace the
original return.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path


TYPE_WORDS = frozenset({
    'void', 'int', 'char', 'short', 'long', 'signed', 'unsigned', 'float',
    'double', 'const', 'int8_t', 'uint8_t', 'int16_t', 'uint16_t', 'int32_t',
    'uint32_t', 'int64_t', 'uint64_t', 'size_t', 'ssize_t', 'uintptr_t',
    'intptr_t', 'uint', 'uint64', 'int64', 'pointer',
})

PRECEDENCE = {
    '||': 1, '&&': 2, '|': 3, '^': 4, '&': 5,
    '==': 6, '!=': 6, '<': 7, '<=': 7, '>': 7, '>=': 7,
    '<<': 8, '>>': 8, '+': 9, '-': 9, '*': 10, '/': 10, '%': 10,
}


@dataclass
class MapSpec:
    id: str
    capacity: int = 1024


@dataclass
class ActionSpec:
    id: str
    return_type: str = 'int'
    value: object = 0
    errno: int | None = None
    writes: list[dict] = field(default_factory=list)


@dataclass
class CFunction:
    return_type: str
    name: str
    params: list[tuple[str, str]]
    body: list
    global_names: list[str] = field(default_factory=list)
    local_names: list[str] = field(default_factory=list)


@dataclass
class MountSpec:
    id: str
    module: str | None
    symbol: str
    args: list[str]
    return_type: str
    nature: str
    body: str
    offset: int | None = None
    location_kind: str = 'symbol'
    caller: str | None = None
    callee: str | None = None
    file: str | None = None
    line: int | None = None
    local_recipes: dict = field(default_factory=dict)
    global_names: list[str] = field(default_factory=list)
    local_names: list[str] = field(default_factory=list)
    field_names: list[tuple[str, str]] = field(default_factory=list)
    field_offsets: dict[str, int] = field(default_factory=dict)
    function: CFunction | None = None


@dataclass
class PatchSpec:
    actions: dict[str, ActionSpec]
    mounts: list[MountSpec]
    maps: dict[str, MapSpec] = field(default_factory=dict)


class DSLParseError(ValueError):
    pass


def _abi_type(words: list[str], stars: int) -> str:
    if stars:
        return 'pointer'
    kinds = [word for word in words if word != 'const']
    text = ' '.join(kinds)
    if text == 'void':
        return 'void'
    if text == 'float':
        return 'float'
    if text == 'double':
        return 'double'
    if text in ('uint64_t', 'unsigned long', 'unsigned long long', 'size_t',
                'uintptr_t', 'uint64'):
        return 'uint64'
    if text in ('int64_t', 'long', 'long long', 'signed long', 'signed long long',
                'ssize_t', 'intptr_t', 'int64'):
        return 'int64'
    if text in ('unsigned', 'unsigned int', 'uint32_t', 'uint16_t', 'uint8_t', 'uint'):
        return 'uint'
    return 'int'


def _tokenize(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char.isspace():
            index += 1
            continue
        if char == '/' and index + 1 < length and text[index + 1] == '/':
            index = text.find('\n', index)
            if index < 0:
                break
            continue
        if char == '/' and index + 1 < length and text[index + 1] == '*':
            end = text.find('*/', index + 2)
            if end < 0:
                raise DSLParseError('unterminated comment')
            index = end + 2
            continue
        if char == '"':
            cursor = index + 1
            chars: list[str] = []
            while cursor < length and text[cursor] != '"':
                if text[cursor] == '\\' and cursor + 1 < length:
                    chars.append(text[cursor + 1])
                    cursor += 2
                    continue
                chars.append(text[cursor])
                cursor += 1
            if cursor >= length:
                raise DSLParseError('unterminated string')
            tokens.append(('string', ''.join(chars)))
            index = cursor + 1
            continue
        if char.isdigit():
            if text.startswith(('0x', '0X'), index):
                cursor = index + 2
                while cursor < length and text[cursor] in '0123456789abcdefABCDEF':
                    cursor += 1
                if cursor == index + 2:
                    raise DSLParseError('bad hex literal')
            else:
                cursor = index + 1
                while cursor < length and text[cursor].isdigit():
                    cursor += 1
            tokens.append(('number', text[index:cursor]))
            index = cursor
            continue
        if char.isalpha() or char == '_':
            cursor = index + 1
            while cursor < length and (text[cursor].isalnum() or text[cursor] == '_'):
                cursor += 1
            tokens.append(('name', text[index:cursor]))
            index = cursor
            continue
        pair = text[index:index + 2]
        if pair in ('==', '!=', '<=', '>=', '&&', '||', '<<', '>>', '++', '--'):
            tokens.append(('op', pair))
            index += 2
            continue
        if char in '()[]{},;+-*/%&|^!<>~=':
            tokens.append(('op', char))
            index += 1
            continue
        raise DSLParseError('unexpected character in behavior: ' + char)
    return tokens


class _CParser:
    def __init__(self, text: str):
        self.tokens = _tokenize(text)
        self.index = 0

    def peek(self) -> tuple[str, str] | None:
        if self.index >= len(self.tokens):
            return None
        return self.tokens[self.index]

    def take(self, value: str | None = None) -> tuple[str, str]:
        token = self.peek()
        if token is None:
            raise DSLParseError('unexpected end of behavior')
        if value is not None and token[1] != value:
            raise DSLParseError(f'expected {value!r}, got {token[1]!r}')
        self.index += 1
        return token

    def looking_at_type(self) -> bool:
        token = self.peek()
        return token is not None and token[0] == 'name' and token[1] in TYPE_WORDS

    def parse_type(self) -> str:
        if not self.looking_at_type():
            raise DSLParseError('expected a type')
        words = []
        while self.looking_at_type():
            words.append(self.take()[1])
        stars = 0
        while self.peek() and self.peek()[1] == '*':
            self.take('*')
            stars += 1
        return _abi_type(words, stars)

    def parse_function(self) -> CFunction:
        return_type = self.parse_type()
        name = self.take()[1]
        if self.tokens[self.index - 1][0] != 'name':
            raise DSLParseError('expected a function name')
        self.take('(')
        params: list[tuple[str, str]] = []
        if not (self.peek() and self.peek()[1] == ')'):
            if not (self.peek() and self.peek()[1] == 'void' and
                    self.index + 1 < len(self.tokens) and self.tokens[self.index + 1][1] == ')'):
                while True:
                    param_type = self.parse_type()
                    param = self.peek()
                    if param is None or param[0] != 'name':
                        raise DSLParseError('parameter needs a name')
                    params.append((param_type, self.take()[1]))
                    if self.peek() and self.peek()[1] == ',':
                        self.take(',')
                        continue
                    break
            elif self.peek() and self.peek()[1] == 'void':
                self.take('void')
        self.take(')')
        self.take('{')
        body = self.parse_statements()
        self.take('}')
        if self.peek() is not None:
            raise DSLParseError('trailing tokens after behavior function')
        return CFunction(return_type, name, params, body)

    def parse_statements(self) -> list:
        statements = []
        while self.peek() and self.peek()[1] != '}':
            statements.append(self.parse_statement())
        return statements

    def parse_statement(self):
        token = self.peek()
        if token is None:
            raise DSLParseError('unexpected end of behavior')
        if token[1] == '{':
            self.take('{')
            body = self.parse_statements()
            self.take('}')
            return ('block', body)
        if token[1] == ';':
            self.take(';')
            return ('block', [])
        if token[0] == 'name' and token[1] == 'if':
            return self.parse_if()
        if token[0] == 'name' and token[1] == 'for':
            return self.parse_for()
        if token[0] == 'name' and token[1] == 'return':
            return self.parse_return()
        if self.looking_at_declaration():
            self.parse_type()
            name = self.take()[1]
            self.take('=')
            expr = self.parse_expression()
            self.take(';')
            return ('decl', name, expr)
        if token[0] == 'name' and self.index + 1 < len(self.tokens) and self.tokens[self.index + 1][1] == '=':
            name = self.take()[1]
            self.take('=')
            expr = self.parse_expression()
            self.take(';')
            return ('assign', name, expr)
        if token[0] == 'name' and self.index + 1 < len(self.tokens) and self.tokens[self.index + 1][1] == '[':
            name = self.take()[1]
            self.take('[')
            key = self.parse_expression()
            self.take(']')
            if self.peek() and self.peek()[1] == '=':
                self.take('=')
                value = self.parse_expression()
                self.take(';')
                return ('mapset', name, key, value)
            self.take(';')
            return ('expr', ('index', ('name', name), key))
        expr = self.parse_expression()
        self.take(';')
        return ('expr', expr)

    def looking_at_declaration(self) -> bool:
        saved = self.index
        try:
            if not self.looking_at_type():
                return False
            self.parse_type()
            token = self.peek()
            if token is None or token[0] != 'name' or token[1] in TYPE_WORDS:
                return False
            self.take()
            nxt = self.peek()
            return nxt is not None and nxt[1] in ('=', ';')
        finally:
            self.index = saved

    def parse_if(self):
        self.take('if')
        self.take('(')
        condition = self.parse_expression()
        self.take(')')
        then = self.parse_statement()
        other = None
        nxt = self.peek()
        if nxt and nxt[0] == 'name' and nxt[1] == 'else':
            self.take('else')
            other = self.parse_statement()
        return ('if', condition, then, other)

    def parse_for(self):
        self.take('for')
        self.take('(')
        if self.looking_at_declaration():
            self.parse_type()
        name_token = self.take()
        if name_token[0] != 'name':
            raise DSLParseError('for loop needs a variable')
        name = name_token[1]
        self.take('=')
        start = int(self.take()[1], 0)
        self.take(';')
        again = self.take()
        if again[1] != name:
            raise DSLParseError('for loop condition must test ' + name)
        self.take('<')
        bound = int(self.take()[1], 0)
        self.take(';')
        step = self.take()
        if step[1] != name:
            raise DSLParseError('for loop must increment ' + name)
        self.take('++')
        self.take(')')
        body = self.parse_statement()
        return ('for', name, start, bound, body)

    def parse_return(self):
        self.take('return')
        if self.peek() and self.peek()[1] == ';':
            self.take(';')
            return ('return', None)
        expr = self.parse_expression()
        self.take(';')
        return ('return', expr)

    def parse_expression(self, minimum: int = 0):
        left = self.parse_unary()
        while True:
            token = self.peek()
            if token is None or token[0] != 'op' or token[1] not in PRECEDENCE:
                break
            if PRECEDENCE[token[1]] < minimum:
                break
            operator = self.take()[1]
            right = self.parse_expression(PRECEDENCE[operator] + 1)
            left = ('bin', operator, left, right)
        return left

    def parse_unary(self):
        token = self.peek()
        if token and token[1] in ('!', '-', '~'):
            operator = self.take()[1]
            return ('unary', operator, self.parse_unary())
        return self.parse_postfix()

    def parse_postfix(self):
        expr = self.parse_primary()
        while self.peek() and self.peek()[1] == '[':
            self.take('[')
            key = self.parse_expression()
            self.take(']')
            expr = ('index', expr, key)
        return expr

    def parse_primary(self):
        token = self.peek()
        if token is None:
            raise DSLParseError('unexpected end of expression')
        if token[0] == 'number':
            self.take()
            return ('const', int(token[1], 0))
        if token[0] == 'string':
            self.take()
            return ('string', token[1])
        if token[1] == '(':
            saved = self.index
            self.take('(')
            if self.looking_at_type():
                try:
                    self.parse_type()
                    if self.peek() and self.peek()[1] == ')':
                        self.take(')')
                        return ('cast', self.parse_unary())
                except DSLParseError:
                    self.index = saved
            else:
                self.index = saved
            self.take('(')
            expr = self.parse_expression()
            self.take(')')
            return expr
        if token[0] == 'name':
            name = self.take()[1]
            if self.peek() and self.peek()[1] == '(':
                self.take('(')
                arguments = []
                if not (self.peek() and self.peek()[1] == ')'):
                    arguments.append(self.parse_expression())
                    while self.peek() and self.peek()[1] == ',':
                        self.take(',')
                        arguments.append(self.parse_expression())
                self.take(')')
                return ('call', name, arguments)
            return ('name', name)
        raise DSLParseError('unexpected token in expression: ' + token[1])


def _fold_const(expr):
    if expr is None:
        return None
    if expr[0] == 'unary' and expr[1] == '-' and expr[2][0] == 'const':
        return ('const', -int(expr[2][1]))
    return expr


def _map_name(node, maps: set[str]) -> str:
    if node[0] == 'string':
        return node[1]
    if node[0] == 'name' and node[1] in maps:
        return node[1]
    raise DSLParseError('map operation needs a map name')


def _bind(expr, params: dict[str, int], declared: set[str], loop_vars: set[str],
          maps: set[str], callsite: bool, globals_out: list[str], locals_out: list[str]):
    if expr is None:
        return None
    kind = expr[0]
    if kind == 'const' or kind == 'string':
        return expr
    if kind == 'name':
        name = expr[1]
        if name == 'NULL':
            return ('const', 0)
        if name == 'true':
            return ('const', 1)
        if name == 'false':
            return ('const', 0)
        if name in params:
            return ('arg', params[name])
        if name in declared or name in loop_vars:
            return ('var', name)
        if name in maps:
            raise DSLParseError('map ' + name + ' needs an index or map call')
        if callsite:
            if name not in locals_out:
                locals_out.append(name)
            return ('local', name)
        if name not in globals_out:
            globals_out.append(name)
        return ('global', name)
    if kind == 'unary':
        return ('unary', expr[1], _bind(expr[2], params, declared, loop_vars, maps,
                                         callsite, globals_out, locals_out))
    if kind == 'bin':
        return ('bin', expr[1],
                _bind(expr[2], params, declared, loop_vars, maps, callsite, globals_out, locals_out),
                _bind(expr[3], params, declared, loop_vars, maps, callsite, globals_out, locals_out))
    if kind == 'cast':
        return _bind(expr[1], params, declared, loop_vars, maps, callsite, globals_out, locals_out)
    if kind == 'index':
        base = expr[1]
        key = _bind(expr[2], params, declared, loop_vars, maps, callsite, globals_out, locals_out)
        return ('mapget', _map_name(base, maps), key, False)
    if kind == 'call':
        name = expr[1]
        raw_args = expr[2]
        if name in ('map_present', 'map_take', 'map_get'):
            if len(raw_args) != 2:
                raise DSLParseError(name + ' needs a map and a key')
            map_name = _map_name(raw_args[0], maps)
            key = _bind(raw_args[1], params, declared, loop_vars, maps, callsite, globals_out, locals_out)
            if name == 'map_present':
                return ('mappresent', map_name, key)
            return ('mapget', map_name, key, name == 'map_take')
        args = [_bind(item, params, declared, loop_vars, maps, callsite, globals_out, locals_out)
                for item in raw_args]
        if name == 'global':
            if len(args) != 1 or args[0][0] != 'string':
                raise DSLParseError('global("symbol") needs one string')
            symbol = args[0][1]
            if symbol not in globals_out:
                globals_out.append(symbol)
            return ('global', symbol)
        if name == 'local':
            if len(args) != 1 or args[0][0] != 'string':
                raise DSLParseError('local("name") needs one string')
            symbol = args[0][1]
            if symbol not in locals_out:
                locals_out.append(symbol)
            return ('local', symbol)
        if name == 'field':
            if len(args) != 2 or args[0][0] != 'string' or args[1][0] != 'string':
                raise DSLParseError('field("Struct", "member") needs two strings')
            return ('field', args[0][1], args[1][1])
        if name.startswith('vg_read_'):
            if len(args) != 1:
                raise DSLParseError(name + ' needs one argument')
            return ('read', name, args[0])
        raise DSLParseError('unsupported call: ' + name)
    raise DSLParseError('unsupported expression')


def _bind_stmt(stmt, params, declared, loop_vars, maps, callsite, globals_out, locals_out):
    kind = stmt[0]
    if kind == 'block':
        return ('block', [_bind_stmt(item, params, declared, loop_vars, maps, callsite,
                                      globals_out, locals_out) for item in stmt[1]])
    if kind == 'decl':
        expr = _bind(stmt[2], params, declared, loop_vars, maps, callsite, globals_out, locals_out)
        declared.add(stmt[1])
        return ('decl', stmt[1], expr)
    if kind == 'assign':
        expr = _bind(stmt[2], params, declared, loop_vars, maps, callsite, globals_out, locals_out)
        if stmt[1] not in declared and stmt[1] not in loop_vars:
            raise DSLParseError('assignment to undeclared variable: ' + stmt[1])
        return ('assign', stmt[1], expr)
    if kind == 'mapset':
        if stmt[1] not in maps:
            raise DSLParseError('unknown map: ' + stmt[1])
        key = _bind(stmt[2], params, declared, loop_vars, maps, callsite, globals_out, locals_out)
        value = _bind(stmt[3], params, declared, loop_vars, maps, callsite, globals_out, locals_out)
        return ('mapset', stmt[1], key, value)
    if kind == 'if':
        condition = _bind(stmt[1], params, declared, loop_vars, maps, callsite, globals_out, locals_out)
        then = _bind_stmt(stmt[2], params, declared, loop_vars, maps, callsite, globals_out, locals_out)
        other = None
        if stmt[3] is not None:
            other = _bind_stmt(stmt[3], params, declared, loop_vars, maps, callsite,
                               globals_out, locals_out)
        return ('if', condition, then, other)
    if kind == 'for':
        if stmt[1] in params:
            raise DSLParseError('loop variable hides a parameter: ' + stmt[1])
        added = stmt[1] not in loop_vars
        loop_vars.add(stmt[1])
        try:
            body = _bind_stmt(stmt[4], params, declared, loop_vars, maps, callsite,
                              globals_out, locals_out)
        finally:
            if added:
                loop_vars.remove(stmt[1])
        return ('for', stmt[1], stmt[2], stmt[3], body)
    if kind == 'return':
        return ('return', _fold_const(_bind(stmt[1], params, declared, loop_vars, maps,
                                             callsite, globals_out, locals_out)))
    if kind == 'expr':
        return ('expr', _bind(stmt[1], params, declared, loop_vars, maps, callsite,
                              globals_out, locals_out))
    raise DSLParseError('unsupported statement')


def _collect_fields(node, found: list) -> None:
    if not isinstance(node, tuple):
        return
    if node and node[0] == 'field':
        item = (node[1], node[2])
        if item not in found:
            found.append(item)
        return
    for item in node[1:]:
        if isinstance(item, tuple):
            _collect_fields(item, found)
        elif isinstance(item, list):
            for sub in item:
                _collect_fields(sub, found)


def _bind_function(function: CFunction, callsite: bool, maps: set[str]) -> CFunction:
    params = {name: index for index, (_kind, name) in enumerate(function.params)}
    declared: set[str] = set()
    globals_out: list[str] = []
    locals_out: list[str] = []
    body = [_bind_stmt(stmt, params, declared, set(), maps, callsite, globals_out, locals_out)
            for stmt in function.body]
    function.body = body
    function.global_names = globals_out
    function.local_names = locals_out
    return function


def _parse_location(value, function_name: str):
    caller = callee = file_name = None
    line = None
    offset = None
    module = None
    if isinstance(value, str):
        if '!' in value:
            module, symbol = value.split('!', 1)
        else:
            symbol = value
        return module, symbol, 'symbol', caller, callee, file_name, line, offset
    if not isinstance(value, dict):
        raise DSLParseError('location must be a string or an object')
    module = value.get('module')
    offset = value.get('offset')
    if offset is not None:
        offset = int(offset)
    caller = value.get('caller')
    callee = value.get('callee')
    file_name = value.get('file')
    line = value.get('line')
    if line is not None:
        line = int(line)
    if caller and callee and 'symbol' not in value:
        symbol = caller
        return module, symbol, 'callsite', caller, callee, file_name, line, offset
    if file_name and line is not None and 'symbol' not in value and not caller:
        return module, file_name, 'line', caller, callee, file_name, line, offset
    symbol = value.get('symbol') or function_name
    return module, symbol, 'symbol', caller, callee, file_name, line, offset


def _walk_returns(stmt, found: list) -> None:
    kind = stmt[0]
    if kind == 'block':
        for item in stmt[1]:
            _walk_returns(item, found)
    elif kind == 'if':
        _walk_returns(stmt[2], found)
        if stmt[3] is not None:
            _walk_returns(stmt[3], found)
    elif kind == 'for':
        _walk_returns(stmt[4], found)
    elif kind == 'return':
        found.append(stmt[1])


def _canonical_return(abi: str, expr):
    if abi == 'void':
        if expr is None or expr == ('const', 0):
            return ('void', 0)
        raise DSLParseError('void function must use return;')
    if expr is None:
        raise DSLParseError('return needs a value')
    if expr[0] == 'string':
        return ('string', expr[1])
    if expr[0] != 'const':
        raise DSLParseError('return must be a constant')
    number = int(expr[1])
    if abi == 'pointer' and number == 0:
        return ('pointer', None)
    if abi == 'pointer':
        return ('pointer', number)
    if abi in ('float', 'double'):
        return (abi, float(number))
    kind = abi if abi in ('int', 'uint', 'int64', 'uint64') else 'int'
    return (kind, number)


def _action_from_function(mount_id: str, function: CFunction, errno: int | None) -> ActionSpec:
    found: list = []
    for stmt in function.body:
        _walk_returns(stmt, found)
    if not found:
        abi = function.return_type
        if abi == 'void':
            return ActionSpec(mount_id, 'void', 0, errno)
        if abi == 'pointer':
            return ActionSpec(mount_id, 'pointer', None, errno)
        kind = abi if abi in ('int', 'uint', 'int64', 'uint64', 'float', 'double') else 'int'
        return ActionSpec(mount_id, kind, 0.0 if kind in ('float', 'double') else 0, errno)
    keys = [_canonical_return(function.return_type, expr) for expr in found]
    first = keys[0]
    if any(item != first for item in keys[1:]):
        raise DSLParseError('return values disagree')
    return ActionSpec(mount_id, first[0], first[1], errno)


def _parse_mount(item: dict, maps: set[str]) -> tuple[MountSpec, ActionSpec | None]:
    if not isinstance(item, dict):
        raise DSLParseError('mount must be an object')
    if 'return' in item:
        raise DSLParseError('return is part of the behavior function')
    behavior = item.get('behavior')
    if not isinstance(behavior, str) or not behavior.strip():
        raise DSLParseError('mount needs a behavior function')
    try:
        function = _CParser(behavior).parse_function()
    except DSLParseError:
        raise
    except Exception as error:
        raise DSLParseError('cannot parse behavior: ' + str(error)) from error
    nature = item.get('type', 'intercept')
    if nature not in ('intercept', 'read'):
        raise DSLParseError('type must be intercept or read: ' + str(nature))
    location = item.get('location')
    if location is None:
        raise DSLParseError('mount needs a location')
    module, symbol, kind, caller, callee, file_name, line, offset = _parse_location(
        location, function.name)
    function = _bind_function(function, kind == 'callsite', maps)
    field_names: list = []
    _collect_fields(('block', function.body), field_names)
    mount_id = item.get('id') or function.name
    errno = item.get('errno')
    if errno is not None:
        errno = int(errno)
    action = None
    if nature == 'intercept':
        action = _action_from_function(mount_id, function, errno)
    mount = MountSpec(
        mount_id, module, symbol, [kind for kind, _name in function.params],
        function.return_type, nature, behavior, offset, kind, caller, callee,
        file_name, line, global_names=list(function.global_names),
        local_names=list(function.local_names),
        field_names=field_names, function=function)
    return mount, action


def parse(text: str) -> PatchSpec:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        raise DSLParseError('patch must be JSON: ' + error.msg) from error
    if not isinstance(data, dict):
        raise DSLParseError('patch must be a JSON object')
    maps: dict[str, MapSpec] = {}
    for item in data.get('maps') or []:
        if not isinstance(item, dict) or 'name' not in item:
            raise DSLParseError('map needs a name')
        name = str(item['name'])
        maps[name] = MapSpec(name, int(item.get('capacity', 1024)))
    raw_mounts = data.get('mounts')
    if not isinstance(raw_mounts, list) or not raw_mounts:
        raise DSLParseError('patch needs mounts')
    actions: dict[str, ActionSpec] = {}
    mounts: list[MountSpec] = []
    known = set(maps)
    for item in raw_mounts:
        mount, action = _parse_mount(item, known)
        mounts.append(mount)
        if action is not None:
            actions[action.id] = action
    return PatchSpec(actions, mounts, maps)


def load(path: Path | str) -> PatchSpec:
    return parse(Path(path).read_text(encoding='utf-8'))
