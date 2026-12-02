"""Resolve a DWARF struct member path to a byte offset.

`field("BrotliDecoderStateStruct", "ringbuffer")` in a patch is resolved at
install time against the target module, so the patch carries a field name
instead of a hard-coded offset.

Dotted paths follow nested struct members (`br.next_in`).  A pointer or array
member ends the path: `ringbuffer.data` is not a member chain, it needs a
separate `vg_read_pointer(...)` in the patch.
"""
from __future__ import annotations

from pathlib import Path

from runtime.dsl.x86 import ResolveError

_TYPE_TAGS = ('DW_TAG_structure_type', 'DW_TAG_union_type', 'DW_TAG_class_type')
_WRAPPER_TAGS = ('DW_TAG_typedef', 'DW_TAG_const_type', 'DW_TAG_volatile_type')
_CU_RELATIVE_FORMS = (
    'DW_FORM_ref1',
    'DW_FORM_ref2',
    'DW_FORM_ref4',
    'DW_FORM_ref8',
    'DW_FORM_ref_udata',
)


def _name(die):
    attr = die.attributes.get('DW_AT_name')
    if attr is None:
        return None
    return attr.value.decode() if isinstance(attr.value, bytes) else str(attr.value)


def _referenced_die(dwarf, owner, attr):
    """Resolve a DW_AT_type reference, honouring the attribute's encoding.

    DW_FORM_ref1/2/4/8/ref_udata are offsets from the owning compile unit;
    DW_FORM_ref_addr is an absolute section offset.  Treating the former as
    absolute lands on an unrelated DIE, which is what broke nested members.
    """
    value = int(attr.value) if isinstance(attr.value, int) else int(attr.value)
    cu = getattr(owner, 'cu', None)
    if attr.form in _CU_RELATIVE_FORMS:
        if cu is None:
            raise ResolveError('type reference without compile unit')
        return cu.get_DIE_from_refaddr(cu.cu_offset + value)
    if attr.form == 'DW_FORM_ref_addr':
        candidates = []
        if cu is not None:
            candidates.append(cu)
        candidates.extend(cu2 for cu2 in dwarf.iter_CUs() if cu2 is not cu)
        for candidate in candidates:
            try:
                return candidate.get_DIE_from_refaddr(value)
            except Exception:
                continue
        raise ResolveError('dangling absolute type reference')
    if attr.form in ('DW_FORM_ref_sig8', 'DW_FORM_ref_sup4', 'DW_FORM_ref_sup8'):
        raise ResolveError('type reference form is unsupported: ' + attr.form)
    if cu is not None:
        try:
            return cu.get_DIE_from_refaddr(value)
        except Exception:
            pass
    raise ResolveError('unsupported type reference form: ' + str(attr.form))


def _strip(die, dwarf=None):
    """Follow typedef/const/volatile wrappers to the underlying type DIE."""
    for _ in range(8):
        if die is None:
            return None
        if die.tag in _WRAPPER_TAGS:
            attr = die.attributes.get('DW_AT_type')
            if attr is None:
                return None
            die = _referenced_die(dwarf, die, attr)
            continue
        return die
    return None


def _type_of(dwarf, owner):
    attr = owner.attributes.get('DW_AT_type')
    if attr is None:
        return None
    return _referenced_die(dwarf, owner, attr)


def _find_type(dwarf, name):
    """Find a struct/union by its tag name or by a typedef that names it."""
    typedef = None
    for cu in dwarf.iter_CUs():
        stack = [cu.get_top_DIE()]
        while stack:
            die = stack.pop()
            if die.tag in _TYPE_TAGS and _name(die) == name:
                size = die.attributes.get('DW_AT_byte_size')
                if size is not None:
                    return die
            elif die.tag == 'DW_TAG_typedef' and _name(die) == name and typedef is None:
                typedef = die
            stack.extend(die.iter_children())
    if typedef is not None:
        target = _strip(_type_of(dwarf, typedef), dwarf)
        if target is not None and target.tag in _TYPE_TAGS:
            if target.attributes.get('DW_AT_byte_size') is not None:
                return target
    return None


def _member_of(dwarf, struct_die, struct_name, part):
    for child in struct_die.iter_children():
        if child.tag == 'DW_TAG_member' and _name(child) == part:
            return child
    for child in struct_die.iter_children():
        if child.tag != 'DW_TAG_member':
            continue
        declaration = child.attributes.get('DW_AT_declaration')
        if declaration is not None and declaration.value:
            outer = _strip(_type_of(dwarf, child), dwarf)
            if outer is not None and outer.tag in _TYPE_TAGS:
                found = _member_of(dwarf, outer, struct_name, part)
                if found is not None:
                    return found
    raise ResolveError('no member %s in %s' % (part, struct_name))


def member_offset(binary: Path, struct_name: str, member_path: str) -> int:
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as error:
        raise ResolveError('pyelftools missing') from error
    with Path(binary).open('rb') as stream:
        elf = ELFFile(stream)
        dwarf = elf.get_DWARF_info() if hasattr(elf, 'get_DWARF_info') else elf.get_dwarf_info()
        die = _find_type(dwarf, struct_name)
        if die is None:
            raise ResolveError('struct not found in DWARF: ' + struct_name)
        parts = member_path.split('.')
        offset = 0
        for index, part in enumerate(parts):
            member = _member_of(dwarf, die, struct_name, part)
            location = member.attributes.get('DW_AT_data_member_location')
            if location is None:
                bit = member.attributes.get('DW_AT_data_bit_offset')
                if bit is None:
                    bit = member.attributes.get('DW_AT_bit_offset')
                if bit is None:
                    raise ResolveError('member %s has no byte offset' % part)
                # A bit-field has no byte offset of its own; the containing byte
                # is what a vg_read_u8() needs, and the caller masks the bit.
                offset += int(bit.value) // 8
                if index == len(parts) - 1:
                    continue
                raise ResolveError('%s.%s is a bit-field and cannot be followed'
                                   % (struct_name, part))
            offset += int(location.value)
            if index == len(parts) - 1:
                continue
            member_type = _strip(_type_of(dwarf, member), dwarf)
            if member_type is None:
                raise ResolveError('%s.%s has no type' % (struct_name, part))
            if member_type.tag not in _TYPE_TAGS:
                raise ResolveError(
                    '%s.%s is not a struct/union; a pointer or array member needs '
                    'a separate vg_read_* step' % (struct_name, part))
            die = member_type
        return offset
