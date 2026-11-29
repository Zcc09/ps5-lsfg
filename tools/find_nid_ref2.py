"""Scan a PS5 SELF for code that references a NID string.

Handles the SELF wrapper: finds an embedded ELF header, uses its program
headers (absolute file offsets), maps the string's file offset to a virtual
address via the containing PT_LOAD, then disassembles executable segments
looking for a RIP-relative reference to it.
"""
import struct, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

PATH = r"C:\Users\Zcc09\AppData\Local\hermes\cache\scratch\eboot\eboot.bin"
NEEDLE = b"rKBUtgRrtbk"

blob = open(PATH, "rb").read()
print("file", len(blob))
str_off = blob.find(NEEDLE)
print("string at file", hex(str_off))

# collect candidate ELF headers
cands = []
start = 0
while True:
    i = blob.find(b"\x7fELF", start)
    if i < 0: break
    start = i + 1
    if i + 64 > len(blob): continue
    ei_class = blob[i+4]
    if ei_class != 2: continue
    e_type, e_machine = struct.unpack_from("<HH", blob, i+16)
    e_phoff = struct.unpack_from("<Q", blob, i+32)[0]
    e_phnum = struct.unpack_from("<H", blob, i+56)[0]
    e_shoff = struct.unpack_from("<Q", blob, i+40)[0]
    cands.append((i, e_phoff, e_phnum, e_type, e_machine, e_shoff))

print("ELF candidates:", [(hex(c[0]), c[2], c[3]) for c in cands])

def load_ok(phoff, phnum):
    phs = []
    for k in range(phnum):
        o = phoff + k*56
        if o + 56 > len(blob): return None
        p_type, p_flags = struct.unpack_from("<II", blob, o)
        p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from("<QQQQQ", blob, o+8)
        if p_offset > len(blob) or p_offset + p_filesz > len(blob):
            return None
        phs.append((p_type, p_flags, p_offset, p_vaddr, p_filesz))
    return phs

best = None
for (i, phoff, phnum, etype, mach, shoff) in cands:
    phs = load_ok(phoff, phnum)
    if not phs: continue
    loads = [p for p in phs if p[0] == 1]
    if not loads: continue
    span = max(p[3] + p[4] for p in loads) - min(p[3] for p in loads)
    if best is None or span > best[0]:
        best = (span, i, phs)
if not best:
    print("no usable ELF"); sys.exit(1)

span, elf_off, phs = best
print(f"picked ELF at {elf_off:#x}, {len(phs)} phdrs, span {span:#x}")

# map string file offset -> VA
va = None
for (p_type, p_flags, p_offset, p_vaddr, p_filesz) in phs:
    if p_type == 1 and p_offset <= str_off < p_offset + p_filesz:
        va = p_vaddr + (str_off - p_offset)
        print(f"string VA {va:#x} (segment off {p_offset:#x} vaddr {p_vaddr:#x})")
        break
if va is None:
    print("string not in a PT_LOAD"); sys.exit(1)

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

hits = []
for (p_type, p_flags, p_offset, p_vaddr, p_filesz) in phs:
    if p_type != 1 or not (p_flags & 1):   # PF_X
        continue
    code = blob[p_offset:p_offset+p_filesz]
    print(f"scanning segment vaddr={p_vaddr:#x} size={len(code):#x}")
    for insn in md.disasm(code, p_vaddr):
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                if insn.address + insn.size + op.mem.disp == va:
                    hits.append(insn.address)

print("hits:", len(hits))
for h in hits:
    print(f"\n--- ref {h:#x} ---")
    for (p_type, p_flags, p_offset, p_vaddr, p_filesz) in phs:
        if p_type == 1 and (p_flags & 1) and p_vaddr <= h < p_vaddr + p_filesz:
            code = blob[p_offset:p_offset+p_filesz]
            s = max(0, h - p_vaddr - 0x80)
            for insn in md.disasm(code[s: s + 0xC0], p_vaddr + s):
                mark = ">>" if insn.address == h else "  "
                print(f"{mark} {insn.address:#x}: {insn.mnemonic} {insn.op_str}")
