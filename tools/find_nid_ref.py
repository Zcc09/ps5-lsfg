"""Find code referencing a string in a 52 MB PS5 ELF using capstone.

Locates the NID string, computes its virtual address, disassembles .text and
prints every instruction whose RIP-relative operand points at it, with context.
"""
import sys
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

path = r"C:\Users\Zcc09\AppData\Local\hermes\cache\scratch\eboot\eboot.bin"
needle = b"rKBUtgRrtbk"

with open(path, "rb") as fh:
    elf = ELFFile(fh)
    # 1. find the string in file, map to VA
    fh.seek(0)
    blob = fh.read()
    off = blob.find(needle)
    if off < 0:
        print("string not found"); sys.exit(1)
    va = None
    for sec in elf.iter_sections():
        s_off = sec['sh_offset']; s_size = sec['sh_size']; s_addr = sec['sh_addr']
        if s_off <= off < s_off + s_size:
            va = s_addr + (off - s_off)
            print(f"string in {sec.name} file_off={off:#x} va={va:#x}")
            break
    if va is None:
        print("no section for offset"); sys.exit(1)

    text = elf.get_section_by_name(".text")
    if text is None:
        print("no .text"); sys.exit(1)
    code = text.data()
    base = text['sh_addr']
    print(f".text va={base:#x} size={len(code):#x}")

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

hits = []
for insn in md.disasm(code, base):
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            target = insn.address + insn.size + op.mem.disp
            if target == va:
                hits.append(insn.address)

print("hits:", len(hits))
for h in hits:
    print(f"\n--- ref at {h:#x} ---")
    start = max(base, h - 0x80)
    for insn in md.disasm(code[start - base: h - base + 0x40], start):
        mark = ">>" if insn.address == h else "  "
        print(f"{mark} {insn.address:#x}: {insn.mnemonic} {insn.op_str}")
