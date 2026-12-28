#!/usr/bin/env python3
"""FlutterPatch - single-file, one-command Flutter TLS-unpinning patcher for Android (non-root).

Everything is in this one file: no vendor folder, no cloned repos, no bundled
config files. The only third-party dependency is the Capstone disassembler
(`python -m pip install capstone`).

Usage:
    python flutter_patch.py com.example.app            # pull + patch + sign + reinstall
    python flutter_patch.py C:/path/app.apk            # local APK: build patched APK only
    python flutter_patch.py C:/path/app.apk --install  # local APK: also reinstall
    python flutter_patch.py C:/path/splits/            # folder of split APKs
    python flutter_patch.py C:/path/app.xapk           # .apks / .xapk / .apkm archive

What one run does:
  1. Pulls the installed base APK + all splits over adb (or reads a local
     APK / split folder / archive) and keeps pulled originals under
     out/<package>/original/.
  2. In every APK containing libflutter.so, locates BoringSSL's
     ssl_verify_peer_cert from the binary itself (BoringSSL error-string /
     call-site fingerprinting + Capstone disassembly) and overwrites its entry
     with a "return ssl_verify_ok" stub. This disables Flutter's built-in TLS
     certificate verification.
  3. Replaces the app's networkSecurityConfig XML (detected by its
     "network-security-config" content marker; binary AXML or plain-text XML)
     with a permissive config that trusts system + user CAs and allows
     cleartext. The permissive configs are embedded in this file.
  4. Removes stale v1 signature files, runs zipalign (-P 16 4), signs every APK
     with a local key (.keys/flutterpatch.keystore, created on first use), and
     verifies the result with apksigner and zipalign.
  5. With a package name (or --install), uninstalls the original app and runs
     adb install-multiple with the patched APKs.

Requirements: Python 3.9+, capstone; Android SDK build-tools (zipalign,
apksigner, aapt2) + platform-tools (adb); a JDK with keytool; USB debugging.

Attribution (MIT License, Copyright (c) 2026 Aditya Telange):
  - Flutter/TLS patch logic adapted from
    https://github.com/adityatelange/patch-libflutter-tls
    (which is based on NVISOsecurity/disable-flutter-tls-verification)
  - Network security config patch idea/format adapted from
    https://github.com/adityatelange/patch-netsec-conf

Only use this on apps you own or are explicitly authorised to test.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
IS_WIN = os.name == "nt"
KEY_ALIAS = "androiddebugkey"
KEY_PASS = "android"
KEYSTORE_NAME = "flutterpatch.keystore"
PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")

# Permissive network security config (cleartext allowed; trusts system + user CAs).
# Embedded as base64 so the tool is a single file. Binary AXML is used when the
# target entry is binary AXML, plain XML when the target entry is plain text.
PERMISSIVE_BINARY_AXML = base64.b64decode(
(
    "AwAIADACAAABABwAwAAAAAkAAAAAAAAAAAEAAEAAAAAAAAAAAAAAABoAAAAoAAAARAAAAEsAAABb"
    "AAAAagAAAHAAAAB5AAAAFxduZXR3b3JrLXNlY3VyaXR5LWNvbmZpZwALC2Jhc2UtY29uZmlnABkZ"
    "Y2xlYXJ0ZXh0VHJhZmZpY1Blcm1pdHRlZAAEBHRydWUADQ10cnVzdC1hbmNob3JzAAwMY2VydGlm"
    "aWNhdGVzAAMDc3JjAAYGc3lzdGVtAAQEdXNlcgACARAAJAAAAAEAAAD//////////wAAAAAUABQA"
    "AAAAAAAAAAACARAAOAAAAAIAAAD//////////wEAAAAUABQAAQAAAAAAAAD/////AgAAAAMAAAAI"
    "AAADAwAAAAIBEAAkAAAAAwAAAP//////////BAAAABQAFAAAAAAAAAAAAAIBEAA4AAAABAAAAP//"
    "////////BQAAABQAFAABAAAAAAAAAP////8GAAAABwAAAAgAAAMHAAAAAwEQABgAAAAEAAAA////"
    "//////8FAAAAAgEQADgAAAAFAAAA//////////8FAAAAFAAUAAEAAAAAAAAA/////wYAAAAIAAAA"
    "CAAAAwgAAAADARAAGAAAAAUAAAD//////////wUAAAADARAAGAAAAAYAAAD//////////wQAAAAD"
    "ARAAGAAAAAcAAAD//////////wEAAAADARAAGAAAAAgAAAD//////////wAAAAA="
)
)
PERMISSIVE_PLAIN_XML = base64.b64decode(
(
    "PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0idXRmLTgiPz4KPG5ldHdvcmstc2VjdXJpdHkt"
    "Y29uZmlnPgogICAgPGJhc2UtY29uZmlnIGNsZWFydGV4dFRyYWZmaWNQZXJtaXR0ZWQ9InRydWUi"
    "PgogICAgICAgIDx0cnVzdC1hbmNob3JzPgogICAgICAgICAgICA8Y2VydGlmaWNhdGVzIHNyYz0i"
    "c3lzdGVtIi8+CiAgICAgICAgICAgIDxjZXJ0aWZpY2F0ZXMgc3JjPSJ1c2VyIi8+CiAgICAgICAg"
    "PC90cnVzdC1hbmNob3JzPgogICAgPC9iYXNlLWNvbmZpZz4KPC9uZXR3b3JrLXNlY3VyaXR5LWNv"
    "bmZpZz4K"
)
)


# ===========================================================================
# Part 1 - Flutter TLS verification patch (inlined and self-contained)
# Adapted from https://github.com/adityatelange/patch-libflutter-tls (MIT).
# The target is found semantically, per libflutter.so:
#   1. parse BoringSSL's reason-code table / error strings from the ELF,
#   2. disassemble .text with Capstone and find ERR_put_error call sites that
#      reference ssl/handshake.cc,
#   3. pick the function that raises CERTIFICATE_VERIFY_FAILED + OCSP_CB_ERROR,
#   4. overwrite its entry with a hand-encoded "return ssl_verify_ok (0)" stub.
# All four ABIs found in APKs are supported: arm64-v8a, armeabi-v7a, x86, x86_64.
# ===========================================================================

try:
    from capstone import (
        Cs,
        CS_ARCH_ARM,
        CS_ARCH_ARM64,
        CS_ARCH_X86,
        CS_MODE_32,
        CS_MODE_64,
        CS_MODE_ARM,
        CS_MODE_LITTLE_ENDIAN,
        CS_MODE_THUMB,
    )
    HAS_CAPSTONE = True
except Exception:
    HAS_CAPSTONE = False


EM_TO_ARCH = {
    3: "x86",        # EM_386
    62: "x64",       # EM_X86_64
    40: "arm",       # EM_ARM
    183: "arm64",    # EM_AARCH64
}


RETVAL_OK = 0


ERR_LIB_SSL = 16


REASON_HINTS = {
    "CERTIFICATE_VERIFY_FAILED": 125,
    "OCSP_CB_ERROR": 289,
    "SERVER_CERT_CHANGED": 273,
}


PATCH_SPAN = 16


class ElfImage(object):
    """Just enough ELF to read section headers, sections and strings."""

    def __init__(self, data):
        if len(data) < 52 or data[:4] != b"\x7fELF":
            raise ValueError("not an ELF image")
        self.data = data
        self.is64 = data[4] == 2
        self.e_machine = struct.unpack_from("<H", data, 18)[0]
        if self.is64:
            e_shoff, = struct.unpack_from("<Q", data, 0x28)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
        else:
            e_shoff, = struct.unpack_from("<I", data, 0x20)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x2E)
        self.sections = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if self.is64:
                name, typ, flags, addr, soff, size = struct.unpack_from("<IIQQQQ", data, off)
            else:
                name, typ, flags, addr, soff, size = struct.unpack_from("<IIIIII", data, off)
            self.sections.append(dict(name_off=name, type=typ, flags=flags,
                                      addr=addr, offset=soff, size=size, name=""))
        if not self.sections or e_shstrndx == 0 or e_shstrndx >= len(self.sections):
            raise ValueError("no section name table")
        strtab = self.sections[e_shstrndx]["offset"]
        for sec in self.sections:
            end = data.find(b"\x00", strtab + sec["name_off"])
            sec["name"] = data[strtab + sec["name_off"]:end].decode("latin1", "replace")
        self.by_name = dict((s["name"], s) for s in self.sections)

    def section(self, name):
        return self.by_name.get(name)

    def section_data(self, name):
        sec = self.by_name.get(name)
        if sec is None:
            return b""
        return self.data[sec["offset"]:sec["offset"] + sec["size"]]

    def vaddr_to_offset(self, addr):
        for sec in self.sections:
            if sec["type"] == 0 or sec["size"] == 0:
                continue
            if sec["addr"] <= addr < sec["addr"] + sec["size"]:
                return sec["offset"] + (addr - sec["addr"])
        return None

    def read_cstring(self, addr, limit=512):
        if addr is None or addr < 0:
            return None
        off = self.vaddr_to_offset(addr)
        if off is None:
            return None
        end = self.data.find(b"\x00", off, off + limit)
        if end <= off:
            return None
        raw = self.data[off:end]
        if not all(32 <= c < 127 for c in raw):
            return None
        return raw.decode("latin1")


def _ranges_from_eh_frame_hdr(elf):
    sec = elf.by_name.get(".eh_frame_hdr")
    if sec is None or sec["size"] < 12:
        return []
    data = elf.data
    off = sec["offset"]
    base = sec["addr"]
    if data[off] != 1:
        return []
    ptr_enc, cnt_enc, tab_enc = data[off + 1], data[off + 2], data[off + 3]

    def read(pos, enc, rel_base):
        fmt = enc & 0x0F
        if fmt == 0x03:      # udata4
            return struct.unpack_from("<I", data, pos)[0], pos + 4
        if fmt == 0x0B:      # sdata4
            return struct.unpack_from("<i", data, pos)[0] + rel_base, pos + 4
        if fmt == 0x1B:      # pcrel sdata4
            return struct.unpack_from("<i", data, pos)[0] + pos + rel_base, pos + 4
        if fmt == 0x04:      # udata8
            return struct.unpack_from("<Q", data, pos)[0], pos + 8
        if fmt == 0x0C:      # sdata8
            return struct.unpack_from("<q", data, pos)[0] + rel_base, pos + 8
        if fmt == 0x1C:      # pcrel sdata8
            return struct.unpack_from("<q", data, pos)[0] + pos + rel_base, pos + 8
        raise ValueError("unsupported DW_EH_PE encoding 0x%x" % enc)

    try:
        pos = off + 4
        _, pos = read(pos, ptr_enc, base)
        count, pos = read(pos, cnt_enc, base)
        starts = []
        for _ in range(count):
            pc, pos = read(pos, tab_enc, base)
            _, pos = read(pos, tab_enc, base)
            starts.append(pc)
    except Exception:
        return []
    return _starts_to_ranges(sorted(set(starts)), elf)


def _ranges_from_arm_exidx(elf):
    sec = elf.by_name.get(".ARM.exidx")
    if sec is None or sec["size"] < 8:
        return []
    data = elf.data
    starts = []
    for i in range(sec["size"] // 8):
        off = sec["offset"] + i * 8
        entry_addr = sec["addr"] + i * 8
        word = struct.unpack_from("<I", data, off)[0]
        if word == 1:      # EXIDX_CANTUNWIND
            continue
        prel = word & 0x7FFFFFFF
        if word & 0x80000000:
            prel -= 0x80000000
        starts.append(entry_addr + prel)
    return _starts_to_ranges(sorted(set(starts)), elf)


def _starts_to_ranges(starts, elf):
    text = elf.by_name.get(".text")
    hi = text["addr"] + text["size"] if text else (starts[-1] + 0x10000 if starts else 0)
    out = []
    for i, s in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else hi
        if end > s:
            out.append((s, end))
    return out


def function_ranges(elf):
    """Best-effort list of (start, end) function ranges, sorted by start."""
    ranges = _ranges_from_eh_frame_hdr(elf)
    if not ranges:
        ranges = _ranges_from_arm_exidx(elf)
    return ranges


def parse_reason_codes(elf, verbose=False):
    """Recover BoringSSL's reason-name -> code map for the SSL library.

    ``kOpenSSLReasonValues`` is a sorted array of uint32 packed as
    ``lib << 26 | key << 15 | offset``, where ``offset`` indexes the
    NUL-separated ``kOpenSSLReasonStringData`` blob.  The blob start is not
    known ahead of time, so it is derived from a string whose address *is*
    known: the literal "CERTIFICATE_VERIFY_FAILED" in .rodata.  For every
    ``lib == ERR_LIB_SSL`` entry the implied blob start is ``cert_addr - rel``;
    the pairing is accepted if the whole run then decodes to strictly
    increasing, valid reason names.
    """
    ro = elf.section(".rodata")
    if ro is None:
        return {}
    base = ro["addr"]
    blob = elf.section_data(".rodata")

    cert_name = b"CERTIFICATE_VERIFY_FAILED\x00"
    idx = blob.find(cert_name)
    if idx < 0:
        return {}
    cert_addr = base + idx

    # All packed words that claim to belong to ERR_LIB_SSL.
    entries = []
    for off in range(0, len(blob) - 3, 4):
        word = struct.unpack_from("<I", blob, off)[0]
        if (word >> 26) != ERR_LIB_SSL:
            continue
        entries.append((base + off, (word >> 15) & 0x7FF, word & 0x7FFF))
    if not entries:
        return {}

    # A run is a maximal sequence of adjacent words with ascending keys.
    word_runs, cur = [], [entries[0]]
    for e in entries[1:]:
        if e[0] == cur[-1][0] + 4 and e[1] == cur[-1][1] + 1:
            cur.append(e)
        else:
            word_runs.append(cur)
            cur = [e]
    word_runs.append(cur)

    def string_at(addr):
        off = elf.vaddr_to_offset(addr)
        if off is None:
            return None
        end = elf.data.find(b"\x00", off)
        if end <= off or end - off > 64:
            return None
        raw = elf.data[off:end]
        if not all(("A" <= chr(c) <= "Z") or ("0" <= chr(c) <= "9") or c == 95 for c in raw):
            return None
        return raw.decode("ascii")

    best = None
    blob_start = None
    for wr in word_runs:
        if len(wr) < 20:
            continue
        for _addr, _key, rel in wr:
            start = cert_addr - rel
            if string_at(start + rel) != "CERTIFICATE_VERIFY_FAILED":
                continue
            names = []
            prev = None
            ok = True
            for _a, key, r in wr:
                s = string_at(start + r)
                if s is None or (prev is not None and s <= prev):
                    ok = False
                    break
                prev = s
                names.append((key, s))
            if ok and len(names) >= 20:
                blob_start = start
                best = names
                break
        if blob_start is not None:
            break

    if blob_start is None:
        return {}

    # Decode every remaining ERR_LIB_SSL run against the blob we just found.
    codes = dict((name, key) for key, name in (best or []))
    for wr in word_runs:
        if len(wr) < 5:
            continue
        names = []
        prev = None
        ok = True
        for _a, key, r in wr:
            s = string_at(blob_start + r)
            if s is None or (prev is not None and s <= prev):
                ok = False
                break
            prev = s
            names.append((key, s))
        if ok:
            for key, s in names:
                codes[s] = key

    if verbose:
        print("    [*] Recovered %d SSL reason codes from kOpenSSLReasonValues" % len(codes))
    return codes


def _alias(reg):
    """Fold wN/xN and eN/rN pairs onto one canonical spelling."""
    if not reg:
        return reg
    r = reg.lower().strip()
    if r.startswith("w") and r[1:].isdigit():
        return "x" + r[1:]
    if r.startswith("e") and r[1:].isdigit():
        return "r" + r[1:]
    return r


def _int_literal(text):
    """Parse a plain integer literal (``0x10``, ``16``); None if not one."""
    t = text.strip()
    if not t:
        return None
    try:
        return int(t, 0)
    except ValueError:
        return None


class ArchSpec(object):
    def __init__(self, name, cs_arch, cs_mode, arg_regs, lib_reg, reason_reg,
                 file_reg, line_reg, branch, stack_args):
        self.name = name
        self.cs_arch = cs_arch
        self.cs_mode = cs_mode
        self.arg_regs = arg_regs
        self.lib_reg = lib_reg
        self.reason_reg = reason_reg
        self.file_reg = file_reg
        self.line_reg = line_reg
        self.branch = branch
        self.stack_args = stack_args


def arch_spec(name):
    if name == "arm64":
        return ArchSpec("arm64", CS_ARCH_ARM64, CS_MODE_ARM,
                        ("x0", "x1", "x2", "x3"), "w0", "w1", "x2", "w3",
                        set(["b", "cbz", "cbnz", "tbz", "tbnz", "ret", "br"]), False)
    if name == "arm":
        return ArchSpec("arm", CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN,
                        ("r0", "r1", "r2", "r3"), "r0", "r1", "r2", "r3",
                        set(["b", "beq", "bne", "bls", "bhi", "bcc", "bcs", "bmi",
                             "bpl", "bvs", "bvc", "bge", "blt", "bgt", "ble",
                             "cbz", "cbnz", "ret", "bx"]), False)
    if name == "x64":
        return ArchSpec("x64", CS_ARCH_X86, CS_MODE_64,
                        ("rdi", "rsi", "rdx", "rcx", "r8"), "rdi", "rsi", "rdx", "rcx",
                        set(["call", "jmp", "ret"]), False)
    return ArchSpec("x86", CS_ARCH_X86, CS_MODE_32,
                    ("eax", "ebx", "ecx", "edx"), "eax", None, None, None,
                    set(["call", "jmp", "ret"]), True)


class Locator(object):
    """Locate ssl_verify_peer_cert inside one libflutter.so."""

    MAX_HELPER_DEPTH = 2
    MAX_HELPER_SIZE = 96

    def __init__(self, data, arch, verbose=False):
        self.data = data
        self.verbose = verbose
        self.elf = ElfImage(data)
        self.arch = arch
        self.spec = arch_spec(arch)
        self.ranges = function_ranges(self.elf)
        self.range_end = dict(self.ranges)
        self.md = Cs(self.spec.cs_arch, self.spec.cs_mode)
        self.md.detail = False
        self.md.skipdata = True
        self.text = self.elf.section(".text")
        self._helper_cache = {}

    def log(self, msg):
        if self.verbose:
            print("    [*] " + msg)

    def function_of(self, addr):
        lo, hi = 0, len(self.ranges)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.ranges[mid][0] <= addr:
                lo = mid + 1
            else:
                hi = mid
        if lo == 0:
            return None
        start, end = self.ranges[lo - 1]
        return (start, end) if addr < end else None

    def _insns(self, start, end):
        if end - start <= 0 or end - start > 32 * 1024 * 1024:
            return
        off = self.elf.vaddr_to_offset(start)
        if off is None:
            return
        for ins in self.md.disasm(self.data[off:off + (end - start)], start):
            yield ins

    # -- constant propagation -------------------------------------------
    def _clobber(self, vals, op):
        if not op:
            return
        reg = op.split(",")[0].strip()
        if not reg or reg[0] not in "xwre":
            return
        if reg in ("sp", "lr", "pc", "xzr", "wzr"):
            return
        vals.pop(_alias(reg), None)

    def _step(self, ins, vals, stack):
        """Update the constant map (and cdecl push stack) for one instruction."""
        m, o = ins.mnemonic, ins.op_str
        if m == "adrp":
            parts = [p.strip() for p in o.split(",")]
            if len(parts) == 2 and parts[1].startswith("#"):
                try:
                    vals[_alias(parts[0])] = int(parts[1][1:], 0)
                except ValueError:
                    vals.pop(_alias(parts[0]), None)
            return
        if m in ("add", "adds", "add.w"):
            parts = [p.strip() for p in o.split(",")]
            if len(parts) == 2 and parts[1] == "pc":
                cur = vals.get(_alias(parts[0]))
                if isinstance(cur, tuple):
                    _tag, _pool_addr, word = cur
                    # The register form `add rD, pc` uses PC = insn_addr + 4
                    # (no Align(PC,4), unlike LDR-literal).
                    pc = ins.address + 4
                    vals[_alias(parts[0])] = (pc + word) & 0xFFFFFFFF
                else:
                    vals.pop(_alias(parts[0]), None)
                return
            if len(parts) == 3 and parts[2].startswith("#"):
                dst, src = _alias(parts[0]), _alias(parts[1])
                try:
                    imm = int(parts[2][1:], 0)
                except ValueError:
                    imm = None
                if imm is not None and isinstance(vals.get(src), int):
                    vals[dst] = (vals[src] + imm) & 0xFFFFFFFFFFFFFFFF
                    return
            if parts:
                vals.pop(_alias(parts[0]), None)
            return
        if m in ("mov", "movs", "movz", "movw", "mov.w", "movt"):
            parts = [p.strip() for p in o.split(",")]
            if len(parts) >= 2:
                dst = _alias(parts[0])
                src = parts[1]
                lit = None
                if src.startswith("#"):
                    lit = _int_literal(src[1:])
                else:
                    lit = _int_literal(src)
                if lit is not None:
                    vals[dst] = lit
                else:
                    vals.pop(dst, None)
            return
        if m in ("ldr", "ldr.w", "ldur") and "[" not in o:
            parts = [p.strip() for p in o.split(",")]
            if len(parts) == 2 and parts[1].startswith("#"):
                try:
                    vals[_alias(parts[0])] = int(parts[1][1:], 0)
                except ValueError:
                    vals.pop(_alias(parts[0]), None)
                return
        if m in ("ldr", "ldr.w") and "[pc," in o.replace(" ", ""):
            # arm32 literal-pool load; remember the slot, 'add rD, pc' resolves it
            m_pc = re.search(r"\[pc(?:,\s*#?\s*(0x[0-9a-fA-F]+|\d+))?\]", o)
            dst = _alias(o.split(",")[0])
            if m_pc is None:
                vals.pop(dst, None)
                return
            try:
                imm = int(m_pc.group(1), 0) if m_pc.group(1) else 0
                pc = (ins.address + 4) & ~3
                pool_off = self.elf.vaddr_to_offset(pc + imm)
                word = struct.unpack_from("<i", self.data, pool_off)[0]
            except Exception:
                vals.pop(dst, None)
                return
            vals[dst] = ("pool", pc + imm, word)
            return
        if m == "lea" and "rip" in o:
            parts = [p.strip() for p in o.split(",")]
            dst = _alias(parts[0])
            try:
                tail = parts[1].split("rip", 1)[1].strip()
                sign = -1 if tail.startswith("-") else 1
                disp = int(tail.lstrip("+-").strip().rstrip("]"), 0)
                vals[dst] = ins.address + ins.size + sign * disp
            except Exception:
                vals.pop(dst, None)
            return
        if m == "push" and self.spec.stack_args:
            stack.append(self._operand(o, vals))
            return
        if m in ("cmp", "cmn", "tst", "ccmp"):
            return
        self._clobber(vals, o)

    def _operand(self, op, vals):
        op = op.strip()
        if op.startswith("#"):
            try:
                return int(op[1:], 0)
            except ValueError:
                return None
        if op.startswith("["):
            return None
        lit = _int_literal(op)
        if lit is not None:
            return lit
        v = vals.get(_alias(op))
        return v if isinstance(v, int) else None

    def _simulate(self, start, end, depth):
        vals = {}
        stack = []
        for ins in self._insns(start, end):
            m, o = ins.mnemonic, ins.op_str
            if m == "ret" or (m == "bx" and o.strip() == "lr"):
                break
            if m == "pop" and "pc" in o:
                break
            if m in ("bl", "blx", "call"):
                target = self._direct_target(ins)
                for r in self.spec.arg_regs:
                    vals.pop(_alias(r), None)
                if target is not None and depth < self.MAX_HELPER_DEPTH:
                    vals.update(self._simulate_call(target, depth + 1))
                continue
            self._step(ins, vals, stack)
        return vals

    def _simulate_call(self, target, depth):
        cached = self._helper_cache.get(target)
        if cached is not None:
            return cached
        end = self.range_end.get(target)
        if end is None or end - target > self.MAX_HELPER_SIZE:
            self._helper_cache[target] = {}
            return {}
        result = self._simulate(target, end, depth)
        self._helper_cache[target] = result
        return result

    def _direct_target(self, ins):
        o = ins.op_str.strip().lstrip("#")
        try:
            return int(o, 16)
        except ValueError:
            return None

    # -- call-site collection -------------------------------------------
    def _snapshot(self, vals, stack):
        if self.spec.stack_args:
            if len(stack) < 5:
                return {}
            return {"lib": stack[-1], "reason": stack[-3],
                    "file": stack[-4], "line": stack[-5]}
        return {
            "lib": vals.get(_alias(self.spec.lib_reg)) if self.spec.lib_reg else None,
            "reason": vals.get(_alias(self.spec.reason_reg)) if self.spec.reason_reg else None,
            "file": vals.get(_alias(self.spec.file_reg)) if self.spec.file_reg else None,
            "line": vals.get(_alias(self.spec.line_reg)) if self.spec.line_reg else None,
        }

    def collect_calls(self):
        """Return [(insn_addr, callee, {lib,reason,file,line})] for every call."""
        text = self.text
        calls = []
        vals = {}
        stack = []
        for ins in self._insns(text["addr"], text["addr"] + text["size"]):
            m = ins.mnemonic
            if m in ("bl", "blx", "call"):
                target = self._direct_target(ins)
                calls.append((ins.address, target, self._snapshot(vals, stack)))
                for r in self.spec.arg_regs:
                    vals.pop(_alias(r), None)
                stack = []
                if target is not None:
                    vals.update(self._simulate_call(target, 1))
                continue
            if m in self.spec.branch:
                vals.clear()
                stack = []
                continue
            self._step(ins, vals, stack)
        return calls

    def _source_string(self, addr):
        if not isinstance(addr, int):
            return None
        s = self.elf.read_cstring(addr)
        if not s:
            return None
        if s.endswith((".cc", ".c", ".h", ".inc", ".cpp", ".hpp")) or "boringssl/" in s:
            return s
        return None

    def find_err_put_error(self, calls):
        """ERR_put_error is the callee of the many `__FILE__`-carrying calls."""
        counts = {}
        for _addr, target, args in calls:
            if target is None:
                continue
            if self._source_string(args.get("file")) is None:
                continue
            counts[target] = counts.get(target, 0) + 1
        if not counts:
            return None, 0
        best = max(counts.items(), key=lambda kv: kv[1])
        return best[0], best[1]

    def _has_indirect_call(self, start, end):
        for ins in self._insns(start, min(end, start + 8192)):
            m, o = ins.mnemonic, ins.op_str.strip()
            if m == "blr":
                return True
            if m == "blx" and not o.startswith("#"):
                return True
            if m == "call" and not o.startswith("0x"):
                return True
        return False

    def _looks_like_entry(self, addr):
        insns = []
        for ins in self._insns(addr, addr + 8):
            insns.append(ins)
            if len(insns) >= 2:
                break
        if not insns:
            return False
        m = insns[0].mnemonic
        if self.arch == "arm64":
            return m in ("stp", "str", "sub", "paciasp", "bti", "mov", "adrp", "ldr",
                         "and", "nop")
        if self.arch == "arm":
            return m in ("push", "push.w", "stmdb", "sub", "str", "mov", "mov.w",
                         "movs", "add", "ldr", "nop")
        if self.arch == "x64":
            return m in ("push", "sub", "endbr64", "mov", "lea", "and", "nop", "test", "xor")
        return m in ("push", "sub", "mov", "lea", "and", "nop", "endbr32", "xor")

    def locate(self):
        if self.text is None:
            return {"ok": False, "why": "no .text section"}
        if not self.ranges:
            return {"ok": False, "why": "no unwind tables (.eh_frame_hdr/.ARM.exidx): "
                                        "cannot determine function boundaries"}
        self.reasons = parse_reason_codes(self.elf, self.verbose)
        codes = dict(REASON_HINTS)
        codes.update(self.reasons)
        cert = codes.get("CERTIFICATE_VERIFY_FAILED")
        ocsp = codes.get("OCSP_CB_ERROR")
        scc = codes.get("SERVER_CERT_CHANGED")

        self.log("disassembling %s (.text at 0x%X, %d functions)" % (
            self.arch, self.text["addr"], len(self.ranges)))
        calls = self.collect_calls()
        err_addr, err_count = self.find_err_put_error(calls)
        if err_addr is None:
            return {"ok": False, "why": "could not identify ERR_put_error"}
        self.log("ERR_put_error @ 0x%X (%d __FILE__-carrying call sites)" % (err_addr, err_count))

        sites = []
        for addr, target, args in calls:
            if target != err_addr:
                continue
            sites.append(dict(addr=addr, func=self.function_of(addr),
                              lib=args.get("lib"), reason=args.get("reason"),
                              line=args.get("line"),
                              file=self._source_string(args.get("file"))))
        self.log("%d ERR_put_error call sites resolved" % len(sites))

        scored = []
        for f in sorted(set(s["func"] for s in sites if s["func"])):
            fsites = [s for s in sites if s["func"] == f]
            reasons = set(s["reason"] for s in fsites if s["reason"] is not None)
            hs = [s for s in fsites if s["file"] and "ssl/handshake.cc" in s["file"]]
            score = 0
            if cert is not None and cert in reasons:
                score += 4
            if ocsp is not None and ocsp in reasons:
                score += 4
            if scc is not None and scc in reasons:
                score += 2
            if hs:
                score += 2
            if len(hs) >= 2:
                score += 1
            if len(fsites) >= 3:
                score += 1
            if self._has_indirect_call(f[0], f[1]):
                score += 1
            scored.append((score, f, fsites, reasons, hs))

        if not scored:
            return {"ok": False, "why": "no ERR_put_error call site mapped to a function"}
        scored.sort(key=lambda t: -t[0])

        best_score, best_func, best_sites, best_reasons, best_hs = scored[0]
        strong = ((cert is not None and cert in best_reasons) and
                  (ocsp is not None and ocsp in best_reasons))
        if strong:
            if best_score < 8:
                return {"ok": False,
                        "why": "best match scores only %d" % best_score,
                        "candidates": scored[:3]}
        else:
            # Without reason-code evidence, fall back to the weaker fingerprint:
            # at least two ssl/handshake.cc error sites plus an indirect call.
            if best_score < 4 or not best_hs or not self._has_indirect_call(*best_func):
                return {"ok": False,
                        "why": "no function matched the ssl_verify_peer_cert fingerprint "
                               "(best score %d)" % best_score,
                        "candidates": scored[:3]}
        ties = [t for t in scored if t[0] == best_score]
        if len(ties) > 1:
            return {"ok": False,
                    "why": "%d functions share the best score %d" % (len(ties), best_score),
                    "candidates": ties[:3]}
        if any(s["lib"] not in (None, ERR_LIB_SSL) for s in best_sites):
            return {"ok": False,
                    "why": "candidate raises errors outside ERR_LIB_SSL",
                    "candidates": scored[:3]}
        if not self._looks_like_entry(best_func[0]):
            return {"ok": False,
                    "why": "candidate at 0x%X does not look like a function entry" % best_func[0],
                    "candidates": scored[:3]}

        return {"ok": True, "addr": best_func[0], "func": best_func,
                "score": best_score, "sites": best_sites, "reasons": best_reasons,
                "handshake_sites": best_hs, "strong": strong,
                "codes": {"CERTIFICATE_VERIFY_FAILED": cert,
                          "OCSP_CB_ERROR": ocsp,
                          "SERVER_CERT_CHANGED": scc},
                "err_put_error": err_addr}


def read_elf_machine(data):
    """Return ELF e_machine value (None if not ELF)."""
    if len(data) < 20 or data[0:4] != b'\x7fELF':
        return None
    return struct.unpack_from('<H', data, 18)[0]


def assemble_patch(arch_key, retval=RETVAL_OK, thumb=False):
    """Build a `return retval` stub for the given architecture.

    The instruction bytes are encoded by hand so that no external assembler
    (keystone-engine) is needed.  Only retval == 0 (ssl_verify_ok) is used.
    """
    if retval != 0:
        raise ValueError("only retval=0 stubs are supported")
    if arch_key == "x86":
        return b'\xB8\x00\x00\x00\x00\xC3'                 # mov eax, 0; ret
    if arch_key == "x64":
        return b'\x31\xc0\xC3'                             # xor eax, eax; ret
    if arch_key == "arm":
        if thumb:
            return b'\x00\x20\x70\x47'                     # movs r0, #0; bx lr (Thumb)
        return b'\x00\x00\xa0\xe3\x1e\xff\x2f\xe1'         # mov r0, #0; bx lr (ARM)
    if arch_key == "arm64":
        return b'\x00\x00\x80\x52\xc0\x03\x5f\xd6'         # mov w0, #0; ret
    raise ValueError("Unsupported arch key: %r" % arch_key)


def arch_nop_bytes(arch_key, thumb=False):
    """NOP encoding for the architecture (little-endian)."""
    if arch_key in ("x86", "x64"):
        return b'\x90'
    if arch_key == "arm":
        return b'\x00\xbf' if thumb else b'\x00\x00\xa0\xe1'
    if arch_key == "arm64":
        return b'\x1f\x20\x03\xd5'
    return b'\x00'


def apply_patches(patched, patched_ranges, targets, arch_key, thumb=False):
    """Patch (file_offset, retval, span) targets, NOP-padding each stub.

    Returns the number of patches applied.  Overlapping targets are skipped.
    """
    applied = 0
    is_thumb = thumb or arch_key == "arm"
    for off, retval, span in targets:
        end = off + span
        if end > len(patched):
            print("    [!] Target at 0x%X runs past EOF; skipping." % off)
            continue
        if any(off < r_end and end > r_start for r_start, r_end in patched_ranges):
            print("    [!] Target at 0x%X overlaps an already-patched region; skipping." % off)
            continue
        try:
            stub = assemble_patch(arch_key, retval=retval, thumb=is_thumb)
        except Exception as e:
            print("    [!] Cannot assemble patch for arch %s: %s" % (arch_key, e))
            continue
        if len(stub) > span:
            print("    [!] Stub (%d bytes) does not fit in %d bytes at 0x%X"
                  % (len(stub), span, off))
            continue
        patched[off:off + len(stub)] = stub
        pad = span - len(stub)
        if pad > 0:
            nop = arch_nop_bytes(arch_key, thumb=is_thumb)
            patched[off + len(stub):off + span] = (nop * (pad // len(nop) + 1))[:pad]
        patched_ranges.append((off, off + span))
        applied += 1
    return applied


def patch_span(arch_key, func_start, func_end):
    """Bytes to overwrite at a function entry: enough for the stub, never past the function."""
    return max(4, min(PATCH_SPAN, func_end - func_start))


def patch_data_bytes(data, force_arch=None, thumb=False, path=None,
                     verbose=False):
    """Patch a bytes object containing a libflutter.so ELF image.

    Returns (patched_bytes, stats).
    """
    stats = {"matches": 0, "patches": 0, "mode": None, "target": None, "arch": None}
    e_machine = read_elf_machine(data)
    if force_arch:
        arch_key = force_arch
        print("    [*] Forcing arch key %s%s" % (arch_key, (" for %s" % path) if path else ""))
    else:
        if e_machine is None:
            print("    [!] Input not recognized as ELF - defaulting to x64.")
            arch_key = "x64"
        else:
            arch_key = EM_TO_ARCH.get(e_machine)
            if arch_key is None:
                print("    [!] Unknown ELF machine %d; defaulting to x64." % e_machine)
                arch_key = "x64"
            else:
                print("    [*] Detected architecture %s%s"
                      % (arch_key, (" for %s" % path) if path else ""))
    stats["arch"] = arch_key
    is_thumb = thumb or arch_key == "arm"

    patched = bytearray(data)
    patched_ranges = []
    targets = []

    if not HAS_CAPSTONE:
        print("    [!] Capstone not installed - automatic detection requires it "
              "(pip install capstone).")
        return bytes(patched), stats

    locator = None
    try:
        locator = Locator(data, arch_key, verbose=verbose)
        result = locator.locate()
    except Exception as e:
        result = {"ok": False, "why": "locator error: %s" % e}
    if result.get("ok"):
        addr = result["addr"]
        span = patch_span(arch_key, addr, result["func"][1])
        # `addr` is a virtual address from the disassembly, but patches are
        # applied to the raw file bytes, so translate it to a file offset.
        file_off = locator.elf.vaddr_to_offset(addr)
        print("    [+] ssl_verify_peer_cert located at 0x%X (score %d)" % (addr, result["score"]))
        names = []
        for name in ("CERTIFICATE_VERIFY_FAILED", "OCSP_CB_ERROR", "SERVER_CERT_CHANGED"):
            code = result["codes"].get(name)
            if code is not None and code in result["reasons"]:
                names.append("%s (%d)" % (name, code))
        if names:
            print("        BoringSSL reasons referenced: %s" % ", ".join(names))
        if not result.get("strong"):
            print("        note: reason codes unavailable, matched on __FILE__ + call shape")
        for s in result["sites"][:6]:
            print("        call site 0x%X: reason=%s line=%s %s"
                  % (s["addr"], s["reason"], s["line"],
                     s["file"] or "<outlined __FILE__ helper>"))
        if file_off is None:
            print("    [!] Cannot map target VMA 0x%X to a file offset." % addr)
        else:
            targets.append((file_off, RETVAL_OK, span))
            stats["mode"] = "auto"
            stats["target"] = addr
    else:
        print("    [!] Automatic detection failed: %s" % result.get("why"))
        for cand in result.get("candidates", [])[:3]:
            print("        candidate 0x%X (score %d)" % (cand[1][0], cand[0]))

    stats["patches"] = apply_patches(patched, patched_ranges, targets, arch_key, thumb=is_thumb)
    return bytes(patched), stats


# ===========================================================================
# Part 2 - Network Security Config patch (self-contained, no external assets)
# Adapted from https://github.com/adityatelange/patch-netsec-conf (MIT,
# Copyright (c) 2026 Aditya Telange).
# ===========================================================================

AXML_MAGIC = b"\x03\x00\x08\x00"
NETSEC_MARKERS = (
    b"network-security-config",
    "network-security-config".encode("utf-16le"),
)


def _is_binary_axml(data):
    return data.startswith(AXML_MAGIC)


def _is_plaintext_xml(data):
    if not data:
        return False
    for encoding in ("utf-8-sig", "utf-16", "utf-16le", "utf-16be"):
        try:
            text = data.decode(encoding)
        except UnicodeDecodeError:
            continue
        if text.lstrip().startswith("<"):
            return True
    return False


def pick_permissive_config(original):
    """Return a permissive network security config in the same format as the target entry."""
    if _is_binary_axml(original):
        log("[+] Target format detected: binary AXML")
        return PERMISSIVE_BINARY_AXML
    if _is_plaintext_xml(original):
        log("[+] Target format detected: plain-text XML")
        return PERMISSIVE_PLAIN_XML
    raise ValueError("not Android binary AXML and not plain-text XML")


def detect_netsec_entry(names, read_entry):
    """Find the networkSecurityConfig XML entry by its content markers.

    Returns (entry_name or None, note or None).
    """
    hits = []
    for name in names:
        if name.startswith("res/") and name.endswith(".xml"):
            data = read_entry(name)
            if any(marker in data for marker in NETSEC_MARKERS):
                hits.append(name)
    if len(hits) == 1:
        return hits[0], None
    if len(hits) > 1:
        named = [h for h in hits
                 if any(k in h.lower() for k in ("network", "netsec", "security"))]
        if len(named) == 1:
            return named[0], f"multiple candidate XMLs found; picked {named[0]}"
        return None, ("multiple network-security-config candidates: "
                      + ", ".join(sorted(hits)) + "; pass --xml-path to choose one")
    return None, None


def _is_signature_file(name):
    """True for stale v1 (JAR) signature files under META-INF/."""
    if not name.startswith("META-INF/") or "/" in name[len("META-INF/"):]:
        return False
    upper = name.upper()
    return upper == "META-INF/MANIFEST.MF" or upper.endswith((".SF", ".RSA", ".DSA", ".EC"))


# ===========================================================================
# Part 3 - one-command pipeline: pull -> patch -> align -> sign -> install
# ===========================================================================

def log(msg=""):
    print(msg, flush=True)


def die(msg, code=1):
    print(f"[!] {msg}", file=sys.stderr, flush=True)
    sys.exit(code)


def sanitize(name):
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return name or "app"


def ver_key(text):
    return tuple(int(x) for x in re.findall(r"\d+", text))


def run(cmd, check=True, timeout=None, env=None):
    """Run a command (list) and capture its output, hiding the console window on Windows."""
    cmd = [str(c) for c in cmd]
    if IS_WIN and cmd and Path(cmd[0]).suffix.lower() in (".bat", ".cmd"):
        cmd = ["cmd", "/c"] + cmd
    kwargs = dict(capture_output=True, text=True, encoding="utf-8",
                  errors="replace", timeout=timeout, env=env)
    if IS_WIN:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(cmd, **kwargs)
    except FileNotFoundError as exc:
        raise RuntimeError(f"Executable not found: {cmd[0]} ({exc})") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Command timed out after {timeout}s: {' '.join(cmd[:3])}") from exc
    if check and proc.returncode != 0:
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd[:4])}\n{out[-1500:]}")
    return proc


def _find_in_dir(directory, names):
    for n in names:
        p = directory / n
        if p.is_file():
            return p
    return None


# --------------------------------------------------------------------------
# tool discovery
# --------------------------------------------------------------------------
def find_sdk():
    env = os.environ
    candidates = []
    for key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if env.get(key):
            candidates.append(Path(env[key]))
    if env.get("LOCALAPPDATA"):
        candidates.append(Path(env["LOCALAPPDATA"]) / "Android" / "Sdk")
    candidates += [
        Path.home() / "Android" / "Sdk",
        Path.home() / "Library" / "Android" / "sdk",
        Path("/usr/lib/android-sdk"),
    ]
    for c in candidates:
        try:
            if (c / "build-tools").is_dir():
                return c
        except OSError:
            pass
    return None


def find_keytool():
    kt = shutil.which("keytool")
    if kt:
        return kt

    homes = []
    if os.environ.get("JAVA_HOME"):
        homes.append(os.environ["JAVA_HOME"])
    java = shutil.which("java")
    if java:
        try:
            proc = run([java, "-XshowSettings:properties", "-version"], check=False, timeout=30)
            text = (proc.stderr or "") + (proc.stdout or "")
            m = re.search(r"^\s*java\.home\s*=\s*(.+?)\s*$", text, re.M)
            if m:
                homes.append(m.group(1))
        except Exception:
            pass
    exe = "keytool.exe" if IS_WIN else "keytool"
    for h in homes:
        cand = Path(h) / "bin" / exe
        if cand.is_file():
            return str(cand)
    return None


def find_tools(args):
    sdk = Path(args.sdk).expanduser() if args.sdk else find_sdk()

    # --- build-tools: zipalign + apksigner + aapt2 -------------------------
    candidates = []
    if args.build_tools:
        candidates = [Path(args.build_tools).expanduser()]
    elif sdk and (sdk / "build-tools").is_dir():
        candidates = sorted((sdk / "build-tools").iterdir(),
                            key=lambda p: ver_key(p.name), reverse=True)

    chosen = None
    for c in candidates:
        if not c.is_dir():
            continue
        zipalign = _find_in_dir(c, ["zipalign.exe", "zipalign"])
        apksigner = _find_in_dir(c, ["apksigner.bat", "apksigner"])
        aapt2 = _find_in_dir(c, ["aapt2.exe", "aapt2"])
        if zipalign and apksigner and aapt2:
            chosen = (c, zipalign, apksigner, aapt2)
            break
    if not chosen:
        die("Android build-tools not found (need zipalign, apksigner and aapt2).\n"
            "    Install them with Android SDK Manager (SDK Tools / Build-Tools) or pass "
            "--build-tools <dir> and --sdk <dir>.")

    bt_dir, zipalign, apksigner, aapt2 = chosen

    # --- adb ---------------------------------------------------------------
    adb = None
    if args.adb:
        adb = Path(args.adb).expanduser()
        if not adb.is_file() and shutil.which(args.adb):
            adb = Path(shutil.which(args.adb))
    else:
        if sdk:
            adb = sdk / "platform-tools" / ("adb.exe" if IS_WIN else "adb")
            if not adb.is_file():
                adb = None
        if adb is None:
            which = shutil.which("adb")
            adb = Path(which) if which else None

    return {
        "sdk": sdk,
        "build_tools": bt_dir,
        "zipalign": zipalign,
        "apksigner": apksigner,
        "aapt2": aapt2,
        "adb": adb,
        "keytool": find_keytool(),
    }


# --------------------------------------------------------------------------
# adb
# --------------------------------------------------------------------------
def get_device(adb, serial=None):
    if not adb or not Path(adb).is_file():
        raise RuntimeError("adb not found. Install Android platform-tools or pass --adb <path>.")
    proc = run([adb, "devices"], check=True, timeout=60)
    devices = []
    for line in (proc.stdout or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            devices.append((parts[0], parts[1]))

    if serial:
        match = [d for d in devices if d[0] == serial]
        if not match:
            raise RuntimeError(f"device {serial!r} not found. Connected: "
                               + (", ".join(f"{s} [{st}]" for s, st in devices) or "none"))
        if match[0][1] != "device":
            hint = " (accept the 'Allow USB debugging' prompt on the phone)" if match[0][1] == "unauthorized" else ""
            raise RuntimeError(f"device {serial!r} is {match[0][1]}{hint}")
        return serial

    ready = [s for s, st in devices if st == "device"]
    if not ready:
        extra = ""
        if devices:
            extra = "\n    Connected but not ready: " + ", ".join(f"{s} [{st}]" for s, st in devices)
        raise RuntimeError(
            "no ready Android device found via adb.\n"
            "    Connect the phone by USB with USB debugging enabled, unlock it and accept the RSA prompt."
            + extra)
    if len(ready) > 1:
        raise RuntimeError("multiple devices connected: " + ", ".join(ready)
                           + ". Choose one with --serial <id>.")
    return ready[0]


def pull_installed(adb, serial, package, dest_dir):
    proc = run([adb, "-s", serial, "shell", "pm", "path", package], check=True, timeout=60)
    remotes = []
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if line.startswith("package:"):
            remotes.append(line[len("package:"):].strip())
    if not remotes:
        raise RuntimeError(f"package {package!r} is not installed on device {serial}.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    apks = []
    used = set()
    for i, remote in enumerate(remotes):
        name = remote.rsplit("/", 1)[-1] or f"apk-{i}.apk"
        if name in used:
            name = f"{i}-{name}"
        used.add(name)
        local = dest_dir / name
        log(f"[*] Pulling {remote}")
        proc = run([adb, "-s", serial, "pull", remote, str(local)], check=False, timeout=300)
        if proc.returncode != 0 or not local.is_file() or local.stat().st_size == 0:
            out = ((proc.stdout or "") + (proc.stderr or "")).strip()
            raise RuntimeError(f"adb pull failed for {remote}: {out[-500:]}")
        apks.append(local)
    return apks


def install_apks(adb, serial, package, apks, uninstall_first=True):
    if uninstall_first and package:
        log(f"[*] Uninstalling original {package} (its app data will be removed) ...")
        proc = run([adb, "-s", serial, "uninstall", package], check=False, timeout=180)
        out = ((proc.stdout or "") + (proc.stderr or "")).strip()
        if proc.returncode != 0 and "not installed" not in out.lower():
            log(f"[!] adb uninstall: {out[-400:]}")

    log(f"[*] Installing {len(apks)} patched APK(s) on {serial} ...")
    proc = run([adb, "-s", serial, "install-multiple", *[str(a) for a in apks]],
               check=False, timeout=900)
    out = ((proc.stdout or "") + (proc.stderr or "")).strip()
    if proc.returncode != 0 or "Success" not in out:
        hint = ""
        if "UPDATE_INCOMPATIBLE" in out or "signatures do not match" in out:
            hint = ("\n    The original app is probably still installed with its old signature. "
                    "Re-run without --no-uninstall, or run: adb uninstall " + (package or "<package>"))
        raise RuntimeError("adb install-multiple failed:\n    " + out[-1200:].replace("\n", "\n    ") + hint)
    log("[+] Installed successfully.")


# --------------------------------------------------------------------------
# input handling
# --------------------------------------------------------------------------
def classify_target(raw):
    p = Path(raw).expanduser()
    if p.exists():
        if p.is_dir():
            return "dir", p
        suffix = p.suffix.lower()
        if suffix == ".apk":
            return "apk", p
        if suffix in (".apks", ".xapk", ".apkm", ".zip"):
            return "archive", p
        return "unknown", p
    if PKG_RE.match(raw):
        return "package", raw
    return "missing", p


def extract_archive(archive, dest_dir):
    dest_dir.mkdir(parents=True, exist_ok=True)
    apks = []
    used = set()
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.lower().endswith(".apk"):
                continue
            base = Path(info.filename).name
            name = base
            n = 1
            while name in used:
                name = f"{Path(base).stem}-{n}{Path(base).suffix}"
                n += 1
            used.add(name)
            out = dest_dir / name
            with zf.open(info) as src, open(out, "wb") as dst:
                shutil.copyfileobj(src, dst)
            apks.append(out)
    if not apks:
        raise RuntimeError(f"no .apk files found inside {archive.name}")
    return apks


def collect_local_apks(kind, path, work_tmp):
    if kind == "apk":
        return [path]
    if kind == "dir":
        apks = sorted(p for p in path.iterdir() if p.is_file() and p.suffix.lower() == ".apk")
        if not apks:
            apks = sorted(p for p in path.rglob("*.apk") if p.is_file())
        if not apks:
            raise RuntimeError(f"no .apk files found in folder {path}")
        return apks
    return extract_archive(path, work_tmp / "input")


def detect_package(aapt2, apks):
    """Return (package_name, label) using aapt2 dump badging on any APK."""
    for apk in apks:
        proc = run([aapt2, "dump", "badging", apk], check=False, timeout=60)
        text = proc.stdout or ""
        m = re.search(r"package:\s+name='([^']+)'", text)
        if not m:
            continue
        label = ""
        lm = re.search(r"application-label(?:-[^:]+)?:'([^']*)'", text)
        if lm:
            label = lm.group(1)
        return m.group(1), label
    return None, ""


# --------------------------------------------------------------------------
# patching one APK
# --------------------------------------------------------------------------
def clone_zip_info(zi):
    """Copy entry metadata (compression, timestamps, attrs) but drop stale extra fields."""
    ni = zipfile.ZipInfo(zi.filename, zi.date_time)
    ni.compress_type = zi.compress_type
    ni.comment = zi.comment
    ni.create_system = zi.create_system
    ni.create_version = zi.create_version
    ni.extract_version = zi.extract_version
    ni.external_attr = zi.external_attr
    ni.internal_attr = zi.internal_attr
    ni.volume = zi.volume
    return ni


def patch_one_apk(src, raw_dst, do_flutter, do_netsec, xml_path, verbose):
    """Patch one APK into raw_dst. Returns a summary dict."""
    rep = {
        "name": src.name,
        "flutter_found": 0,
        "flutter_patched": 0,
        "flutter_abis": [],
        "netsec": None,
        "notes": [],
    }

    with zipfile.ZipFile(src) as zin:
        names = zin.namelist()
        flutter_entries = [n for n in names if Path(n).name == "libflutter.so"]
        rep["flutter_found"] = len(flutter_entries)

        # --- decide which entry (if any) is the network security config ---
        netsec_target = None
        if do_netsec:
            if xml_path:
                if xml_path in names:
                    netsec_target = xml_path
                else:
                    rep["notes"].append(f"--xml-path {xml_path} is not an entry in this APK")
            else:
                netsec_target, note = detect_netsec_entry(names, zin.read)
                if note:
                    rep["notes"].append(note)

        with zipfile.ZipFile(raw_dst, "w") as zout:
            for zi in zin.infolist():
                name = zi.filename
                if _is_signature_file(name):
                    continue  # stale v1 signature, re-signed later

                data = zin.read(name)

                if do_flutter and Path(name).name == "libflutter.so":
                    log(f"  [*] {src.name}: analysing {name} ({len(data)} bytes)")
                    patched, stats = patch_data_bytes(data, path=name, verbose=verbose)
                    if stats.get("patches"):
                        data = patched
                        rep["flutter_patched"] += 1
                        rep["flutter_abis"].append(name)
                    else:
                        rep["notes"].append(f"ssl_verify_peer_cert not patched in {name}")
                elif netsec_target and name == netsec_target:
                    try:
                        data = pick_permissive_config(data)
                    except ValueError as exc:
                        rep["notes"].append(f"network security config skipped: {exc}")
                    else:
                        rep["netsec"] = netsec_target
                        log(f"  [+] {src.name}: replaced {netsec_target} with permissive config")

                zout.writestr(clone_zip_info(zi), data)

    if do_flutter and rep["flutter_found"] and not rep["flutter_patched"]:
        rep["notes"].append("libflutter.so present but no TLS patch applied "
                            "(unsupported Flutter build or already patched?)")
    return rep


def align_and_sign(raw_apk, final_apk, tools, keystore, work):
    aligned = work / (final_apk.stem + ".aligned.apk")
    if aligned.exists():
        aligned.unlink()

    try:
        run([tools["zipalign"], "-P", "16", "-f", "4", raw_apk, aligned], timeout=300)
    except RuntimeError:
        # Older zipalign builds do not support -P <pagesize>.
        run([tools["zipalign"], "-f", "4", raw_apk, aligned], timeout=300)

    if final_apk.exists():
        final_apk.unlink()
    run([tools["apksigner"], "sign",
         "--ks", keystore,
         "--ks-pass", f"pass:{KEY_PASS}",
         "--ks-key-alias", KEY_ALIAS,
         "--key-pass", f"pass:{KEY_PASS}",
         "--in", aligned,
         "--out", final_apk], timeout=300)

    ver = run([tools["apksigner"], "verify", final_apk], check=False, timeout=120)
    if ver.returncode != 0:
        out = ((ver.stdout or "") + "\n" + (ver.stderr or "")).strip()
        raise RuntimeError(f"apksigner verify failed for {final_apk.name}:\n{out[-800:]}")
    chk = run([tools["zipalign"], "-c", "-P", "16", "4", final_apk], check=False, timeout=120)
    if chk.returncode != 0:
        raise RuntimeError(f"zipalign check failed for {final_apk.name}")
    aligned.unlink(missing_ok=True)


def ensure_keystore(keytool):
    ks_dir = HERE / ".keys"
    ks = ks_dir / KEYSTORE_NAME
    if ks.is_file():
        return ks
    if not keytool:
        raise RuntimeError("keytool not found. Install a JDK (or add keytool to PATH) so the "
                           "patched APKs can be signed.")
    ks_dir.mkdir(parents=True, exist_ok=True)
    run([keytool, "-genkeypair", "-keystore", ks,
         "-storepass", KEY_PASS, "-keypass", KEY_PASS,
         "-alias", KEY_ALIAS, "-keyalg", "RSA", "-keysize", "2048",
         "-validity", "10000", "-dname", "CN=FlutterPatch Debug,O=Android,C=US",
         "-noprompt"], timeout=120)
    if not ks.is_file():
        raise RuntimeError("keytool did not create the keystore")
    log(f"[*] Created local signing key: {ks}")
    return ks


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(
        prog="flutter-patch",
        description="Single-file, one-command Flutter TLS-unpinning patcher for Android (non-root). "
                    "Patches libflutter.so + networkSecurityConfig, re-signs and reinstalls.",
    )
    ap.add_argument("target",
                    help="Installed package name (e.g. com.example.app), a local .apk, "
                         "a folder of split APKs, or a .apks/.xapk/.apkm archive")
    ap.add_argument("-s", "--serial", help="adb device serial (needed when several devices are connected)")
    ap.add_argument("--install", action="store_true",
                    help="Local file/folder/archive input: also uninstall the original and install the result")
    ap.add_argument("--no-install", action="store_true",
                    help="Package input: only build the patched APKs, do not touch the device")
    ap.add_argument("--no-uninstall", action="store_true",
                    help="Do not uninstall the original app before installing (only works if it is already gone)")
    ap.add_argument("--no-flutter", action="store_true", help="Skip the libflutter.so TLS verification patch")
    ap.add_argument("--no-netsec", action="store_true", help="Skip the networkSecurityConfig patch")
    ap.add_argument("--xml-path", help="Explicit networkSecurityConfig entry name, e.g. res/xml/network_security_config.xml")
    ap.add_argument("--out", help="Output folder (default: out/ next to this script)")
    ap.add_argument("--sdk", help="Android SDK folder (default: ANDROID_HOME or standard location)")
    ap.add_argument("--build-tools", help="Android build-tools folder (default: newest in SDK)")
    ap.add_argument("--adb", help="adb executable path")
    ap.add_argument("--keep-work", action="store_true", help="Keep temporary working files")
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose libflutter.so analysis output")
    args = ap.parse_args()

    if not HAS_CAPSTONE:
        die("Python package 'capstone' is required.\n"
            "    Install it with:  python -m pip install capstone")
    if args.install and args.no_install:
        die("--install and --no-install cannot be used together")

    log("FlutterPatch - single-file Flutter TLS unpinning patcher (for authorised testing only)")
    log("")

    tools = find_tools(args)
    log(f"[*] build-tools: {tools['build_tools']}")
    log(f"[*] adb        : {tools['adb'] or 'not found'}")

    kind, val = classify_target(args.target)
    if kind == "unknown":
        die(f"unsupported input file type: {val} (expected .apk, .apks, .xapk, .apkm, .zip or a folder)")
    if kind == "missing":
        die(f"not found: {val}\n    (and it does not look like a package name such as com.example.app)")

    work_root = Path(args.out).expanduser() if args.out else HERE / "out"
    work_tmp = Path(tempfile.mkdtemp(prefix="flutterpatch-"))
    device_serial = None
    orig_dir = None
    pkg = None
    label = ""

    try:
        # ---------------- gather input APKs ----------------
        if kind == "package":
            pkg = val
            device_serial = get_device(tools["adb"], args.serial)
            out_dir = work_root / sanitize(pkg)
            orig_dir = out_dir / "original"
            if orig_dir.exists():
                shutil.rmtree(orig_dir)
            log(f"[*] Device: {device_serial}; package: {pkg}")
            input_apks = pull_installed(tools["adb"], device_serial, pkg, orig_dir)
            do_install = not args.no_install
        else:
            input_apks = collect_local_apks(kind, val, work_tmp)
            slug = sanitize(val.name if kind == "dir" else val.stem)
            out_dir = work_root / slug
            do_install = args.install

        out_dir.mkdir(parents=True, exist_ok=True)
        patched_dir = out_dir / "patched"
        if patched_dir.exists():
            shutil.rmtree(patched_dir)
        patched_dir.mkdir(parents=True)

        if pkg is None:
            pkg, label = detect_package(tools["aapt2"], input_apks)
            if pkg is None:
                log("[!] Could not read the package name from the APK (aapt2)")

        # ---------------- patch + align + sign ----------------
        keystore = ensure_keystore(tools["keytool"])
        reports = []
        out_apks = []

        for i, src in enumerate(input_apks):
            src = Path(src)
            log("")
            log(f"[*] ({i + 1}/{len(input_apks)}) Processing {src.name}")
            raw = work_tmp / f"{i:02d}-raw-{src.name}"
            rep = patch_one_apk(src, raw, not args.no_flutter, not args.no_netsec,
                                args.xml_path, args.verbose)
            reports.append(rep)

            final = patched_dir / src.name
            n = 1
            while final in out_apks:
                final = patched_dir / f"{src.stem}-{n}{src.suffix}"
                n += 1
            align_and_sign(raw, final, tools, keystore, work_tmp)
            out_apks.append(final)
            raw.unlink(missing_ok=True)
            log(f"  [+] Signed {final.name}")

        # ---------------- summary ----------------
        log("")
        log("================ SUMMARY ================")
        if pkg:
            log(f"  Package         : {pkg}" + (f"  ({label})" if label else ""))
        log(f"  Patched APKs    : {patched_dir}")
        if orig_dir:
            log(f"  Original APKs   : {orig_dir}")
        any_flutter = False
        any_netsec = False
        for rep in reports:
            if rep["flutter_found"]:
                any_flutter = True
                abis = ", ".join(rep["flutter_abis"]) if rep["flutter_abis"] else "none"
                log(f"  - {rep['name']}: libflutter.so patched {rep['flutter_patched']}/{rep['flutter_found']}  [{abis}]")
            else:
                log(f"  - {rep['name']}: no libflutter.so")
            if rep["netsec"]:
                any_netsec = True
                log(f"      networkSecurityConfig replaced: {rep['netsec']}")
            for note in rep["notes"]:
                log(f"      note: {note}")

        if not args.no_netsec and not any_netsec:
            log("  networkSecurityConfig: not patched (none detected in these APKs; "
                "use --xml-path if the app has one)")

        if not any_flutter and not args.no_flutter:
            log("")
            log("[!] No libflutter.so was found in these APKs. This may not be a Flutter app,")
            log("    or the native libs live in a split that was not included (use the full split set).")

        # ---------------- install ----------------
        if do_install:
            if not out_apks:
                raise RuntimeError("nothing to install")
            if pkg is None and not args.no_uninstall:
                raise RuntimeError("package name unknown; re-run with --no-uninstall after manually removing the old app")
            serial = device_serial or get_device(tools["adb"], args.serial)
            try:
                install_apks(tools["adb"], serial, pkg, out_apks,
                             uninstall_first=not args.no_uninstall)
            except Exception as exc:
                print(f"[!] {exc}", file=sys.stderr)
                print(f"[!] Patched APKs are kept in: {patched_dir}", file=sys.stderr)
                if orig_dir:
                    print(f"[!] Original APKs are kept in: {orig_dir}", file=sys.stderr)
                return 4
        else:
            log("")
            log("[*] Install step skipped. Manual install:")
            if pkg:
                log(f"      adb uninstall {pkg}")
            files = " ".join(f'"{a}"' for a in out_apks)
            log(f"      adb install-multiple {files}")

        log("")
        log("[*] Reminder: Flutter apps usually ignore the Wi-Fi proxy. Route the device's traffic")
        log("    through a VPN-based MITM tool (or capture VPN) so the app reaches your proxy.")
        log("[*] Apps with Play Integrity / signature checks may refuse to run after re-signing.")
        log("[+] Done.")
        return 0
    finally:
        if not args.keep_work:
            shutil.rmtree(work_tmp, ignore_errors=True)
        else:
            log(f"[*] Working files kept in: {work_tmp}")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Interrupted.", file=sys.stderr)
        sys.exit(130)
    except RuntimeError as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        sys.exit(2)
