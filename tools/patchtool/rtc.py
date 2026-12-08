#!/usr/bin/env python
# -*- coding: utf-8 -*-

# Copyright 2025 David Guillen Fandos <david@davidgf.net>

# Automatic RTC patch detector and genertor.
# We aim to detect certain functions that handle the SII (S-3511A)
# RTC device, mapped via GPIO registers.
#
# We use some emulation and detect writes to GPIO ports.
#
# Use pypy to run this, it's 20x faster than regular python :)

import struct, re, hashlib
import patchtool.arm as arm

RTC_STRING = b"SIIRTC_V001"
ROM_ADDR = 0x08000000
EMU_STCK = 0x02008000             # Use some "reasonable" and plausible SP
DATA_RANGE = 1024
PROLOGUE_SIZE = 3

def is_func_prologue(bseq, numargs=0, maxcnt=PROLOGUE_SIZE):
  # Finds a push instruction and allows for some "mov" before that.
  VALID_MOVS = [0x46]   # Allow movs
  # Allow for non-arg regs to be written before the push too
  VALID_MOVS += [0x20 | i for i in range(numargs, 4)]   # Add, mov, sub (+imm)
  VALID_MOVS += [0x30 | i for i in range(numargs, 4)]
  VALID_MOVS += [0x80 | i for i in range(numargs, 4)]
  insts = [struct.unpack("<H", bseq[i*2:i*2+2])[0] for i in range(maxcnt)]

  for inst in insts:
    if (inst & 0xFE00) == 0xB400:
      return True    # Found push inst
    elif (inst >> 8) not in VALID_MOVS:
      return False

  return False

def decode_thumb_bl(baseaddr, rombytes):
  lo, hi = struct.unpack("<HH", rombytes)
  if (lo & 0xF800) == 0xF000 and (hi & 0xF800) == 0xF800:
    hioff = (lo & 0x7FF) << 12
    if hioff & 0x400000:
      hioff -= (1 << 23)

    off = baseaddr + 4 + hioff + (hi & 0x7FF) * 2
    # Ensure the function starts with a push
    return off
  return None

# Finds the function end (the offset past its last return instruction).
# Similar to the gpsp block recog: find end insts but continue if we see a branch.
def find_fn_end(rom, start):
  targets = set()
  while start < len(rom) - 4:
    inst = struct.unpack("<H", rom[start:start+2])[0]
    if (inst & 0xF000) == 0xD000 and (inst & 0x0F00) < 0x0E00:   # bcc
      off = (inst & 0xFF) << 1
      targets.add(start + 4 + (off - 0x200 if off & 0x100 else off))
    elif (inst & 0xF800) == 0xE000:          # b label
      off = (inst & 0x7FF) << 1
      targets.add(start + 4 + (off - 0x1000 if off & 0x800 else off))

    if ((inst & 0xFF87) == 0x4700 or       # bx rN
        (inst & 0xFF87) == 0x4687 or       # mov pc, rN
        (inst & 0xFF00) == 0xBD00 or       # pop {..., pc}
        (inst & 0xF800) == 0xE000):        # b label
      later = [t for t in targets if t > start]
      if not later:
        return start + 2
      start = min(later)
    else:
      start += 2

  return 0

def constant_in_range(rom, offset, drange, constant):
  for i in range(offset - drange, offset + drange, 4):
    if i >= 0 and i + 4 <= len(rom):
      data = struct.unpack("<I", rom[i:i+4])[0]
      if data == constant:
        return True
  return False

# Resolves Thumb to Thumb long branch veneers (as emitted by ld):
#   bx pc; (pad); ldr ip, [pc]; bx ip; .word target|1
def veneer_target(rom, off):
  # Always word aligned since the ARM code requires it
  if off % 4 == 0 and off + 16 <= len(rom):
    bxpc, _, ldr, bxip, tgt = struct.unpack("<HHIII", rom[off:off+16])
    if (bxpc == 0x4778 and ldr == 0xE59FC000 and bxip == 0xE12FFF1C and
        (tgt & 0xFE000001) == 0x08000001 and (tgt & 0x1FFFFFE) + 16 <= len(rom)):
      return tgt & 0x1FFFFFE
  return off

def find_rom_funcs(rom, check_push=4):
  # Find thumb  branch instructions and record addresses.
  thfuncs = set()
  for i in range(0, len(rom)-4, 2):
    off = decode_thumb_bl(i, rom[i:i+4])
    if off is not None and off > 0 and off < len(rom):
      off = veneer_target(rom, off)
      if check_push:
        if is_func_prologue(rom[off:off+16], 0, check_push):
          thfuncs.add(off)
      else:
        thfuncs.add(off)

  return thfuncs

# SiiRTC (S-3511) command bytes are 0110CCCR (C: command, R: read)
RTC_CMDS = {
  0x60: "reset",
  0x62: "setstatus",
  0x63: "getstatus",
  0x64: "setdatetime",
  0x65: "getdatetime",
  0x66: "settime",
  0x67: "gettime",
  0x68: "getalarm",
  0x69: "setalarm",
}

# Emulates a function looking for SiiRTC hallmarks. Returns the GPIO write
# sequence progress, the calls made with an RTC command as first argument
# (r0), and any "mov rX, #cmd" instructions found.
def emulate_rtc_func(rom, start, end):
  def readrom(addr):
    romaddr = (addr & 0x1FFFFFF)
    if romaddr + 4 <= len(rom):
      return struct.unpack("<I", rom[romaddr: romaddr+4])[0]
    return None

  usr_data = {"seq": 0, "mov": [], "calls": []}

  def store_hook_callback(write_size, instr, address, value):
    if not address.known() or not value.known():
      return

    addr = address.uint()
    uval = value.uint()
    if addr == 0x080000C4 and uval == 0x1 and usr_data["seq"] == 0:
      usr_data["seq"] = 1
    elif addr == 0x080000C4 and uval == 0x5 and usr_data["seq"] == 1:
      usr_data["seq"] = 2
    elif addr == 0x080000C6 and uval == 0x7 and usr_data["seq"] == 2:
      usr_data["seq"] = 3

  def call_hook_callback(instr, regs):
    # Called on the second BL half, decode the full BL
    bladdr = (instr.pc() & 0x1FFFFFF) - 2
    target = decode_thumb_bl(bladdr, rom[bladdr:bladdr+4])
    if target is not None and regs[0].known() and regs[0].uint() in RTC_CMDS:
      usr_data["calls"].append((target, regs[0].uint()))

  cpust = arm.CPUState(EMU_STCK - 128)
  ex = arm.InstExecutor(cpust, store_cb=store_hook_callback,
                        call_cb=call_hook_callback)
  for j in range(start, end, 2):
    op = struct.unpack("<H", rom[j:j+2])[0]
    ex.addinst(arm.ThumbInst(ex, ROM_ADDR + j, op, readrom))
    # Inst mov rX, 0x6Y  (2XII)
    if op & 0xF8F0 == 0x2060 and (op & 0xFF) in RTC_CMDS:
      usr_data["mov"].append(op & 0xFF)
  ex.execute()
  return usr_data

def find_rtc_func(rom):
  thfuncs = find_rom_funcs(rom)

  # Emulate all the functions that use the GPIO registers.
  cands = {}
  for c in thfuncs:
    if (constant_in_range(rom, c, DATA_RANGE, 0x080000C4) and
        constant_in_range(rom, c, DATA_RANGE, 0x080000C6)):
      fnend = find_fn_end(rom, c)
      info = emulate_rtc_func(rom, c, fnend)
      if info["seq"] >= 2:
        cands[c] = (fnend, info)

  # All SiiRTC functions call a "send command" routine, that takes the RTC
  # command as first argument. Find it as any function called with several
  # (distinct) RTC commands (there might be more than one driver copy).
  sentcmds = {}
  for fnend, info in cands.values():
    for target, cmd in info["calls"]:
      sentcmds.setdefault(target, set()).add(cmd)
  senders = set(t for t, cmds in sentcmds.items() if len(cmds) >= 2)

  # Iterate in address order so that the result is deterministic if the
  # driver is present more than once (last one wins).
  ret = {}
  for c, (fnend, info) in sorted(cands.items()):
    if senders:
      # Identify functions by the command they send.
      cmds = set(cmd for target, cmd in info["calls"] if target in senders)
    else:
      # Fallback, if the routine is inlined: look for command constants.
      cmds = info["mov"]

    # This can be several SiiRTC functions, we identify them by command ID.
    ops = [RTC_CMDS[x] for x in cmds]
    if len(ops) > 1:
      if "reset" in ops and "setstatus" in ops:
        ops = ["reset"]    # Reset calls set status, might be inlined
      else:
        ops = []

    if ops:
      ret[c] = (ops[0], fnend - c)

  # Find RTC probe, usually calls getstatus, reset, and gettime
  for c in thfuncs:
    fnend = find_fn_end(rom, c)

    missing = set({"getstatus", "reset", "gettime"})
    for i in range(c, fnend-4, 2):
      off = decode_thumb_bl(i, rom[i:i+4])
      if off is not None and off > 0 and off < len(rom):
        if off in ret:
          if ret[off][0] in missing:
            missing.remove(ret[off][0])

    if len(missing) <= 1:
      ret[c] = ("probe", fnend - c)

  return {v[0]: (k, v[1]) for k,v in ret.items()}

def has_gpio_literals(rom):
  found = 0
  for (w,) in struct.iter_unpack("<I", rom[:len(rom) & ~3]):
    if (w & ~2) == 0x080000C4:
      found |= 1 << ((w >> 1) & 1)
      if found == 3:
        return True
  return False

def process_rom(rom, **kwargs):
  # Add ROM and index by gamecode/version
  gcode = rom[0x0AC: 0x0B0].decode("ascii")
  grev = rom[0x0BC]

  # Find GPIO relevant constants, seems some modern ROMs dont have the string
  if RTC_STRING not in rom and not has_gpio_literals(rom):
    return None

  fns = find_rtc_func(rom)
  fns = {k: {"addr": hex(v[0]), "size": v[1]} for k,v in fns.items()}

  # Reset might just call setstatus (no reset command)
  if ("reset" in fns or "setstatus" in fns) and "getdatetime" in fns and "getstatus" in fns:
    targets = {
      "getstatus_fn": fns["getstatus"],
      "gettimedate_fn": fns["getdatetime"],
      "gettime_fn": fns["gettime"],
    }
    if "reset" in fns:
      targets["reset_fn"] = fns["reset"]
    if "setstatus" in fns:
      targets["setstatus_fn"] = fns["setstatus"]
    if "setdatetime" in fns:
      targets["settimedate_fn"] = fns["setdatetime"]
    if "settime" in fns:
      targets["settime_fn"] = fns["settime"]
    if "probe" in fns:
      targets["probe_fn"] = fns["probe"]

    return ({
      "filesize": len(rom),
      "sha256": hashlib.sha256(rom).hexdigest(),
      "sha1": hashlib.sha1(rom).hexdigest(),
      "md5": hashlib.md5(rom).hexdigest(),
      "game-code": gcode,
      "game-version": grev,
      "targets": {
        "rtc": targets
      }
    })


