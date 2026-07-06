# coding=utf-8
"""
deletionAnalysis.py

Deletion safety analysis before ShrinkCore.deleteTransformation().

This module follows the style of the original CCR/shrink codebase:
  - plain classes instead of dataclass;
  - explicit helper methods;
  - logging-based diagnostics;
  - no type annotations;
  - ranges are half-open intervals [start, end).

Current goal:
  Infer pointer-closed deletion regions from .rand/ShrinkCore metadata.

Main workflow:
  1. Build ShrinkCore using the same front-half logic as shrink.py.
  2. Extract BB layout.
  3. Extract metadata-derived references/fixups.
  4. Compute protected closure from roots and non-code references.
  5. Treat the remaining BBs as pointer-closed deletion candidates.
  6. Merge adjacent candidate BBs into final deletion ranges.
  7. Optionally emit inferred ranges to JSON for shrink.py.

For test_closed_region, expected result:
  [0x400560, 0x4005e0)

This file does NOT perform binary rewriting.
"""

import logging
import constants as C
import json
import os
from bisect import bisect_left, bisect_right  # wjw-add 6.26


class Reference(object):
    """Normalized reference extracted from CCR/PointerScope fixup metadata."""

    def __init__(self, srcVA=None, srcSec=None, targetVA=None, targetSec=None,
                 kind="Unknown", policy="reject_if_deleted", fixup=None,
                 srcBB=None, targetBB=None):
        self.srcVA = srcVA
        self.srcSec = srcSec
        self.targetVA = targetVA
        self.targetSec = targetSec
        self.kind = kind
        self.policy = policy
        self.fixup = fixup
        self.srcBB = srcBB
        self.targetBB = targetBB

    def _hex(self, v):
        return "None" if v is None else "0x%x" % v

    def __repr__(self):
        srcBBIdx = self.srcBB.idx if self.srcBB else None
        targetBBIdx = self.targetBB.idx if self.targetBB else None
        return "<Ref %s %s:%s -> %s:%s srcBB=%s targetBB=%s>" % (
            self.kind,
            self.srcSec,
            self._hex(self.srcVA),
            self.targetSec,
            self._hex(self.targetVA),
            srcBBIdx,
            targetBBIdx,
        )


class DeletionCertificate(object):
    """A diagnostic record explaining why a deletion range is rejected."""

    def __init__(self, delRange, reason, ref=None, extra=None):
        self.delRange = delRange
        self.reason = reason
        self.ref = ref
        self.extra = extra if extra else {}

    def __repr__(self):
        s, e = self.delRange
        msg = "[REJECT] range=[0x%x,0x%x) reason=%s" % (s, e, self.reason)
        if self.ref:
            msg += "\n    %s" % self.ref
        if self.extra:
            kvs = []
            for k in sorted(self.extra.keys()):
                v = self.extra[k]
                if isinstance(v, int):
                    kvs.append("%s=0x%x" % (k, v))
                else:
                    kvs.append("%s=%s" % (k, str(v)))
            msg += "\n    " + ", ".join(kvs)
        return msg


class DeletionPlanner(object):
    """
    Pointer-closed deletion planner.

    Compared with single-BBL analysis, this can discover closed cold regions:
        cold_dispatch -> cold_A / cold_B
    where cold_A and cold_B are individually referenced, but all references are
    internal to the cold region.
    """

    def __init__(self, shrinkCore, binPath=None):
        self.SC = shrinkCore
        self.EI = self.SC.getReorderInfo()
        self.EP = self.SC.getELFParser()
        self.BBLs = self.SC.getBasicBlocks()
        self.references = []
        self.binPath = os.path.abspath(binPath) if binPath else None

        # Cached inference results.
        # These are used by --emit-ranges so shrink.py can consume a stable JSON file.
        self.inferredDeleteRanges = []
        self.lastProtectedReasons = {}
        self.lastCandidateBBs = []
        self.lastViolationCerts = []

        self.SEC_TEXT = getattr(C, "SEC_TEXT", ".text")
        self.SEC_RODATA = getattr(C, "SEC_RODATA", ".rodata")
        self.SEC_DATA = getattr(C, "SEC_DATA", ".data")
        self.SEC_DATA_REL = getattr(C, "SEC_DATA_REL", ".data.rel.ro")
        self.SEC_INIT_ARR = getattr(C, "SEC_INIT_ARR", ".init_array")
        self.SEC_FINI_ARR = getattr(C, "SEC_FINI_ARR", ".fini_array")
        self.SEC_GOT = getattr(C, "SEC_GOT", ".got")
        self.SEC_INIT = getattr(C, "SEC_INIT", ".init")
        self.SEC_FINI = getattr(C, "SEC_FINI", ".fini")
        self.SEC_PLT = getattr(C, "SEC_PLT", ".plt")

        try:
            self.textVA = self.EP.getSectionVA(self.SEC_TEXT)
            textSec = self.EP.elf.get_section_by_name(self.SEC_TEXT)
            self.textEndVA = self.textVA + textSec['sh_size']
        except Exception:
            self.textVA = None
            self.textEndVA = None

        self._section_va_index = None  # wjw-add 6.26
        self._bb_va_index = None  # wjw-add 6.26
        self._sorted_bbls_cache = None  # wjw-add 6.26
        self._bb_idx_map_cache = None  # wjw-add 6.26
        self._next_bb_map_cache = None  # wjw-add 6.26
        self._symbol_value_index = None  # wjw-add 6.26
        self._symbol_range_name_cache = {}  # wjw-add 6.26
        self._protected_adjacency_cache = None  # wjw-add 6.26
        self._dynsym_text_root_cache = None  # wjw-add 7.3

    # ------------------------------------------------------------
    # Basic range helpers
    # ------------------------------------------------------------
    def _inRange(self, x, r):
        if x is None:
            return False
        return r[0] <= x < r[1]

    def _overlap(self, r1, r2):
        return max(r1[0], r2[0]) < min(r1[1], r2[1])

    def _normalizeRanges(self, ranges):
        """
        Merge half-open ranges. Touching ranges are merged.

        Example:
          [0x10,0x20), [0x20,0x30) -> [0x10,0x30)
        """
        if not ranges:
            return []

        rs = sorted((int(s), int(e)) for s, e in ranges if int(e) > int(s))
        out = []
        for s, e in rs:
            if not out:
                out.append([s, e])
                continue

            if s <= out[-1][1]:
                out[-1][1] = max(out[-1][1], e)
            else:
                out.append([s, e])

        return [(s, e) for s, e in out]

    def _removedBytesBefore(self, x, ranges):
        total = 0
        for s, e in ranges:
            if x < s:
                break
            if s <= x < e:
                return None
            total += e - s
        return total

    def _shiftAddr(self, x, ranges):
        rb = self._removedBytesBefore(x, ranges)
        if rb is None:
            return None
        return x - rb

    # ------------------------------------------------------------
    # ELF / BB helpers
    # ------------------------------------------------------------
    # Original implementation kept for reference.  # wjw-mod 6.26
#     def _getSectionByVA(self, va):
#         if va is None:
#             return None
#
#         if hasattr(self.EP, 'getSectionByVA'):
#             try:
#                 return self.EP.getSectionByVA(va)
#             except Exception:
#                 pass
#
#         try:
#             for i in range(1, self.EP.elf.num_sections()):
#                 sec = self.EP.elf.get_section(i)
#                 start = sec['sh_addr']
#                 end = start + sec['sh_size']
#                 if sec['sh_size'] > 0 and start <= va < end:
#                     return sec.name
#         except Exception:
#             pass
#
#         return None
#

    def _getSectionByVA_slow(self, va):  # wjw-add 6.26
        if va is None:
            return None

        if hasattr(self.EP, 'getSectionByVA'):
            try:
                return self.EP.getSectionByVA(va)
            except Exception:
                pass

        try:
            for i in range(1, self.EP.elf.num_sections()):
                sec = self.EP.elf.get_section(i)
                start = sec['sh_addr']
                end = start + sec['sh_size']
                if sec['sh_size'] > 0 and start <= va < end:
                    return sec.name
        except Exception:
            pass

        return None

    def _buildSectionVAIndex(self):  # wjw-add 6.26
        cached = self._section_va_index
        if cached is not None:
            return cached

        sections = []

        try:
            for i in range(1, self.EP.elf.num_sections()):
                sec = self.EP.elf.get_section(i)
                start = int(sec['sh_addr'])
                size = int(sec['sh_size'])
                if size <= 0:
                    continue

                sections.append((start, start + size, i, sec.name))
        except Exception:
            self._section_va_index = ('linear', None, None, None)
            return self._section_va_index

        if not sections:
            self._section_va_index = ('binary', [], [], [])
            return self._section_va_index

        sections.sort(key=lambda x: (x[0], x[1], x[2]))

        for i in range(len(sections) - 1):
            cur_s, cur_e, _, _ = sections[i]
            next_s, _, _, _ = sections[i + 1]
            if cur_e > next_s:
                logging.warning(
                    '[analysis] overlapping ELF section VA ranges detected; fallback to linear section lookup'
                )
                self._section_va_index = ('linear', None, None, None)
                return self._section_va_index

        starts = [x[0] for x in sections]
        ends = [x[1] for x in sections]
        names = [x[3] for x in sections]

        self._section_va_index = ('binary', starts, ends, names)
        return self._section_va_index

    def _getSectionByVA(self, va):  # wjw-mod 6.26
        if va is None:
            return None

        mode, starts, ends, names = self._buildSectionVAIndex()

        if mode == 'linear':
            return self._getSectionByVA_slow(va)

        if not starts:
            return None

        idx = bisect_right(starts, va) - 1
        if idx < 0 or idx >= len(starts):
            return None

        if starts[idx] <= va < ends[idx]:
            return names[idx]

        return None

    # Original implementation kept for reference.  # wjw-mod 6.26
#     def _findBBByVA(self, va):
#         if va is None:
#             return None
#
#         if hasattr(self.SC, '_findBBByAddr_linear'):
#             return self.SC._findBBByAddr_linear(va)
#
#         for BBL in self.BBLs:
#             if BBL.VA <= va < BBL.VA + BBL.size:
#                 return BBL
#
#         return None
#

    def _findBBByVA_slow(self, va):  # wjw-add 6.26
        if va is None:
            return None

        if hasattr(self.SC, '_findBBByAddr_linear'):
            return self.SC._findBBByAddr_linear(va)

        for BBL in self.BBLs:
            if BBL.VA <= va < BBL.VA + BBL.size:
                return BBL

        return None

    def _buildBBVAIndex(self):  # wjw-add 6.26
        cached = self._bb_va_index
        if cached is not None:
            return cached

        intervals = []

        for order, BBL in enumerate(self.BBLs):
            start = int(BBL.VA)
            size = int(BBL.size)
            if size <= 0:
                continue

            intervals.append((start, start + size, order, BBL))

        if not intervals:
            self._bb_va_index = ('binary', [], [], [])
            return self._bb_va_index

        intervals.sort(key=lambda x: (x[0], x[1], x[2]))

        for i in range(len(intervals) - 1):
            cur_s, cur_e, _, cur_bb = intervals[i]
            next_s, next_e, _, next_bb = intervals[i + 1]
            if cur_e > next_s:
                logging.warning(
                    '[analysis] overlapping BB ranges detected: BB#%d [0x%x,0x%x) overlaps BB#%d [0x%x,0x%x); fallback to linear BB lookup',
                    cur_bb.idx, cur_s, cur_e, next_bb.idx, next_s, next_e
                )
                self._bb_va_index = ('linear', None, None, None)
                return self._bb_va_index

        starts = [x[0] for x in intervals]
        ends = [x[1] for x in intervals]
        bbs = [x[3] for x in intervals]

        self._bb_va_index = ('binary', starts, ends, bbs)
        return self._bb_va_index

    def _findBBByVA(self, va):  # wjw-mod 6.26
        if va is None:
            return None

        mode, starts, ends, bbs = self._buildBBVAIndex()

        if mode == 'linear':
            return self._findBBByVA_slow(va)

        if not starts:
            return None

        idx = bisect_right(starts, va) - 1
        if idx < 0 or idx >= len(starts):
            return None

        if starts[idx] <= va < ends[idx]:
            return bbs[idx]

        return None

    def _getBBRange(self, BBL):
        return (BBL.VA, BBL.VA + BBL.size)

    # Original implementation kept for reference.  # wjw-mod 6.26
#     def _getSortedBBLs(self):
#         return sorted(self.BBLs, key=lambda b: b.VA)
#

    def _getSortedBBLs(self):  # wjw-mod 6.26
        if self._sorted_bbls_cache is None:
            self._sorted_bbls_cache = sorted(self.BBLs, key=lambda b: b.VA)
        return self._sorted_bbls_cache

    # Original implementation kept for reference.  # wjw-mod 6.26
#     def _getBBByIdx(self, idx):
#         for BBL in self.BBLs:
#             if BBL.idx == idx:
#                 return BBL
#         return None
#

    def _buildBBIdxMap(self):  # wjw-add 6.26
        if self._bb_idx_map_cache is not None:
            return self._bb_idx_map_cache

        idxMap = {}
        for BBL in self.BBLs:
            if BBL.idx not in idxMap:
                idxMap[BBL.idx] = BBL

        self._bb_idx_map_cache = idxMap
        return self._bb_idx_map_cache

    def _getBBByIdx(self, idx):  # wjw-mod 6.26
        return self._buildBBIdxMap().get(idx, None)

    # Original implementation kept for reference.  # wjw-mod 6.26
#     def _getNextBB(self, BBL):
#         """
#         Return the next BBL in layout order if it belongs to the same function.
#         This is only used for fall-through propagation.
#         """
#         bbList = self._getSortedBBLs()
#
#         for i, cur in enumerate(bbList):
#             if cur.idx != BBL.idx:
#                 continue
#
#             if i + 1 >= len(bbList):
#                 return None
#
#             nxt = bbList[i + 1]
#
#             curF = getattr(cur, 'parent', None)
#             nxtF = getattr(nxt, 'parent', None)
#             if curF is not None and nxtF is not None:
#                 if getattr(curF, 'idx', None) != getattr(nxtF, 'idx', None):
#                     return None
#
#             return nxt
#
#         return None
#

    def _buildNextBBMap(self):  # wjw-add 6.26
        if self._next_bb_map_cache is not None:
            return self._next_bb_map_cache

        nextMap = {}
        bbList = self._getSortedBBLs()

        for i, cur in enumerate(bbList):
            nxt = None

            if i + 1 < len(bbList):
                candidate = bbList[i + 1]

                curF = getattr(cur, 'parent', None)
                nxtF = getattr(candidate, 'parent', None)
                if curF is not None and nxtF is not None:
                    if getattr(curF, 'idx', None) == getattr(nxtF, 'idx', None):
                        nxt = candidate
                else:
                    nxt = candidate

            if cur.idx not in nextMap:
                nextMap[cur.idx] = nxt

        self._next_bb_map_cache = nextMap
        return self._next_bb_map_cache

    def _getNextBB(self, BBL):  # wjw-mod 6.26
        """
        Return the next BBL in layout order if it belongs to the same function.
        This is only used for fall-through propagation.
        """
        return self._buildNextBBMap().get(BBL.idx, None)

    # Original implementation kept for reference.  # wjw-mod 6.26
#     def _getSymbolNamesInRange(self, start, end):
#         names = []
#
#         for secName in ('.symtab', '.dynsym'):
#             sec = self.EP.elf.get_section_by_name(secName)
#             if sec is None:
#                 continue
#
#             try:
#                 for sym in sec.iter_symbols():
#                     val = int(sym['st_value'])
#                     if start <= val < end and sym.name:
#                         names.append(sym.name)
#             except Exception:
#                 continue
#
#         return names
#

    def _buildSymbolValueIndex(self):  # wjw-add 6.26
        if self._symbol_value_index is not None:
            return self._symbol_value_index

        index = {}

        for secName in ('.symtab', '.dynsym'):
            sec = self.EP.elf.get_section_by_name(secName)
            entries = []

            if sec is not None:
                try:
                    ordinal = 0
                    for sym in sec.iter_symbols():
                        val = int(sym['st_value'])
                        if sym.name:
                            entries.append((val, ordinal, sym.name))
                        ordinal += 1
                except Exception:
                    pass

            entriesByValue = sorted(entries, key=lambda x: (x[0], x[1]))
            values = [x[0] for x in entriesByValue]
            index[secName] = (values, entriesByValue)

        self._symbol_value_index = index
        return self._symbol_value_index

    def _getSymbolNamesInRange(self, start, end):  # wjw-mod 6.26
        key = (int(start), int(end))
        if key in self._symbol_range_name_cache:
            return list(self._symbol_range_name_cache[key])

        names = []
        index = self._buildSymbolValueIndex()

        for secName in ('.symtab', '.dynsym'):
            values, entriesByValue = index.get(secName, ([], []))
            if not values:
                continue

            left = bisect_left(values, start)
            right = bisect_left(values, end)

            # Preserve original per-section iter_symbols() order for matched symbols.
            matched = entriesByValue[left:right]
            matched.sort(key=lambda x: x[1])

            for _, _, name in matched:
                names.append(name)

        self._symbol_range_name_cache[key] = tuple(names)
        return names

    def _bbLabel(self, BBL):
        names = self._getSymbolNamesInRange(BBL.VA, BBL.VA + BBL.size)
        if names:
            return '%s/BB#%d' % (names[0], BBL.idx)

        F = getattr(BBL, 'parent', None)
        fname = getattr(F, 'name', None)
        if fname:
            return '%s/BB#%d' % (fname, BBL.idx)

        return 'BB#%d' % BBL.idx

    def _mergeBBsToRanges(self, bbs):
        """
        Merge adjacent candidate BBLs into deletion ranges.

        This function intentionally converts BBLs to raw ranges first and then
        calls _normalizeRanges(), because _normalizeRanges() already merges
        touching ranges.
        """
        if not bbs:
            return []

        rawRanges = []
        for BBL in sorted(bbs, key=lambda b: b.VA):
            rawRanges.append((BBL.VA, BBL.VA + BBL.size))

        return self._normalizeRanges(rawRanges)

    # ------------------------------------------------------------
    # Fixup list helpers
    # ------------------------------------------------------------
    def _iterAllFixupLists(self):
        """
        Prefer ShrinkCore._iterAllFixupLists() if available.
        """
        if hasattr(self.SC, '_iterAllFixupLists'):
            for secName, fixups in self.SC._iterAllFixupLists():
                if fixups:
                    yield secName, fixups
            return

        pairs = []

        if hasattr(self.SC, 'getFixupsText'):
            pairs.append((self.SEC_TEXT, self.SC.getFixupsText()))
        if hasattr(self.SC, 'getFixupsOrphan'):
            pairs.append((self.SEC_TEXT, self.SC.getFixupsOrphan()))
        if hasattr(self.SC, 'getFixupsSpecial'):
            pairs.append((self.SEC_TEXT, self.SC.getFixupsSpecial()))
        if hasattr(self.SC, 'getFixupsRodata'):
            pairs.append((self.SEC_RODATA, self.SC.getFixupsRodata()))
        if hasattr(self.SC, 'getFixupsData'):
            pairs.append((self.SEC_DATA, self.SC.getFixupsData()))
        if hasattr(self.SC, 'getFixupsDataRel'):
            pairs.append((self.SEC_DATA_REL, self.SC.getFixupsDataRel()))
        if hasattr(self.SC, 'getFixupsInitArray'):
            pairs.append((self.SEC_INIT_ARR, self.SC.getFixupsInitArray()))
        if hasattr(self.SC, 'getFixupsFiniArray'):
            pairs.append((self.SEC_FINI_ARR, self.SC.getFixupsFiniArray()))
        if hasattr(self.SC, 'getFixupsGOT'):
            pairs.append((self.SEC_GOT, self.SC.getFixupsGOT()))
        if hasattr(self.SC, 'getFixupsINIT'):
            pairs.append((self.SEC_INIT, self.SC.getFixupsINIT()))
        if hasattr(self.SC, 'getFixupsFINI'):
            pairs.append((self.SEC_FINI, self.SC.getFixupsFINI()))
        if hasattr(self.SC, 'getFixupsPLT'):
            pairs.append((self.SEC_PLT, self.SC.getFixupsPLT()))

        for secName, fixups in pairs:
            if fixups:
                yield secName, fixups

    def _getFixupSourceVA(self, FI, secName):
        if hasattr(FI, 'VA') and isinstance(FI.VA, int):
            return FI.VA

        if hasattr(FI, 'offset') and isinstance(FI.offset, int):
            try:
                return self.EP.getSectionVA(secName) + FI.offset
            except Exception:
                return None

        return None


    def _getRelocTypeNum(self, FI):  # wjw-add 7.2
        """
        Return the numeric x86-64 relocation id when it can be recovered from
        the metadata.  This helper is intentionally conservative: failure
        returns None rather than inventing a type.
        """
        if hasattr(FI, 'reloc_type_num'):
            try:
                return int(FI.reloc_type_num)
            except Exception:
                pass

        if hasattr(FI, 'type_bits'):
            try:
                return (int(FI.type_bits) >> 16) & 0xffff
            except Exception:
                pass

        return None

    def _getFixupDerefSize(self, FI):  # wjw-add 7.2
        """
        Return the encoded operand width of a fixup.

        Normal existing metadata is preferred.  If the size is absent, use the
        relocation-size table only when the project constants explicitly provide
        one.  Unknown relocations remain unknown; this avoids activating bogus
        fixups during analysis.
        """
        try:
            sz = int(getattr(FI, 'derefSz', 0) or 0)
            if sz in (1, 2, 4, 8):
                return sz
        except Exception:
            pass

        relocNum = self._getRelocTypeNum(FI)
        if relocNum is None:
            return None

        table = getattr(C, 'X64_RELOC_DEREF_SIZE_NUM', None)
        if isinstance(table, dict):
            try:
                sz = int(table.get(relocNum, 0) or 0)
                if sz in (1, 2, 4, 8):
                    return sz
            except Exception:
                pass

        return None

    def _toSignedBySize(self, val, size):  # wjw-add 7.2
        """Interpret val as a signed little-endian integer of size bytes."""
        try:
            val = int(val)
            size = int(size)
        except Exception:
            return None

        if size not in (1, 2, 4, 8):
            return None

        bits = size * 8
        mask = (1 << bits) - 1
        val &= mask
        sign = 1 << (bits - 1)
        if val & sign:
            val -= (1 << bits)
        return val

    def _isMappedVA(self, va):  # wjw-add 7.2
        """
        True if va belongs to one of the ELF sections indexed by VA.
        This deliberately uses section membership, matching the rest of this
        analysis file.
        """
        try:
            va = int(va)
        except Exception:
            return False

        if va <= 0:
            return False

        return self._getSectionByVA(va) is not None

    def _recoverPCRelativeTargetVA(self, FI, secName=None, srcVA=None):  # wjw-add 7.2
        """
        Recover the real target of a PC-relative fixup when shrinkInfo metadata
        did not classify it as RELA/PC-relative.

        For x86-64 rel32 and RIP-relative operands, the encoded value is a
        signed displacement relative to the end of the operand:
            target = source_va + deref_size + signed_displacement

        This helper only returns a target when the recovered address maps to an
        ELF section.  Otherwise it returns None, preserving the old unknown-target
        behavior.
        """
        if srcVA is None:
            srcVA = self._getFixupSourceVA(FI, secName)

        if srcVA is None:
            return None

        if not hasattr(FI, 'derefVal'):
            return None

        derefSz = self._getFixupDerefSize(FI)
        if derefSz is None:
            return None

        signedDisp = self._toSignedBySize(getattr(FI, 'derefVal'), derefSz)
        if signedDisp is None:
            return None

        try:
            targetVA = int(srcVA) + int(derefSz) + int(signedDisp)
        except Exception:
            return None

        if not self._isMappedVA(targetVA):
            return None

        # Mark the fixup for diagnostics/classification only.  The metadata
        # value itself is not mutated in a way that affects rewriting.  # wjw-add 7.2
        try:
            FI._wjw_recovered_pcrel_target = targetVA
            FI._wjw_recovered_pcrel = True
        except Exception:
            pass

        return targetVA

    # ------------------------------------------------------------
    # Original _getFixupTargetVA kept for reference.  # wjw-mod 7.2 target
    # ------------------------------------------------------------
#     def _getFixupTargetVA(self, FI):  # wjw-mod 7.2 target original kept commented
#         if hasattr(FI, 'refTo') and isinstance(FI.refTo, int):
#             return FI.refTo
#
#         if hasattr(FI, 'refBB') and FI.refBB:
#             return FI.refBB.VA
#
#         if hasattr(FI, 'derefVal') and isinstance(FI.derefVal, int):
#             return FI.derefVal
#
#         if hasattr(FI, 'newRefTo') and isinstance(FI.newRefTo, int):
#             return FI.newRefTo
#
#         return None
#

    def _getFixupTargetVA(self, FI, secName=None, srcVA=None):  # wjw-mod 7.2
        """
        Resolve a fixup target VA for deletion-safety analysis.

        Original behavior is preserved for normal already-resolved targets.
        New behavior only applies when the old target is missing, negative, or
        not mapped to any ELF section: in that case we conservatively try to
        recover an x86-64 PC-relative target from FI.derefVal.
        """
        if srcVA is None:
            srcVA = self._getFixupSourceVA(FI, secName)

        # Prefer a valid mapped refTo from shrinkInfo.  # wjw-mod 7.2
        if hasattr(FI, 'refTo') and isinstance(FI.refTo, int):
            if self._isMappedVA(FI.refTo):
                return FI.refTo

            recovered = self._recoverPCRelativeTargetVA(FI, secName, srcVA)
            if recovered is not None:
                return recovered

            # Keep the original behavior for non-mapped positive values only
            # when no better PC-relative target can be recovered.  This avoids
            # treating negative rel32 displacements as absolute VAs.  # wjw-mod 7.2
            if FI.refTo > 0:
                return FI.refTo

            return None

        if hasattr(FI, 'refBB') and FI.refBB:
            try:
                if self._isMappedVA(FI.refBB.VA):
                    return FI.refBB.VA
            except Exception:
                pass

        recovered = self._recoverPCRelativeTargetVA(FI, secName, srcVA)
        if recovered is not None:
            return recovered

        if hasattr(FI, 'derefVal') and isinstance(FI.derefVal, int):
            if self._isMappedVA(FI.derefVal):
                return FI.derefVal

            # Preserve old absolute-data behavior for positive non-mapped values.
            # Negative values are commonly signed PC-relative displacements and
            # must not be treated as VAs.  # wjw-mod 7.2
            if FI.derefVal > 0:
                return FI.derefVal

        if hasattr(FI, 'newRefTo') and isinstance(FI.newRefTo, int):
            if self._isMappedVA(FI.newRefTo):
                return FI.newRefTo
            if FI.newRefTo > 0:
                return FI.newRefTo

        return None

    def _getRelocTypeName(self, FI):
        if hasattr(FI, 'reloc_type') and FI.reloc_type:
            return str(FI.reloc_type)

        if hasattr(FI, 'reloc_type_num'):
            try:
                return 'reloc#%d' % int(FI.reloc_type_num)
            except Exception:
                return None

        if hasattr(FI, 'type_bits'):
            try:
                return 'reloc#%d' % ((FI.type_bits >> 16) & 0xffff)
            except Exception:
                return None

        return None

    # ------------------------------------------------------------
    # Original _classifyFixup kept for reference.  # wjw-mod 7.2 classify
    # ------------------------------------------------------------
#     def _classifyFixup(self, FI, secName, targetSec):  # wjw-mod 7.2 classify original kept commented
#         relocType = self._getRelocTypeName(FI)
#         suffix = relocType if relocType else 'type=%s' % str(getattr(FI, 'type', 'Unknown'))
#
#         if getattr(FI, 'numJTEntries', 0) > 0:
#             return 'JumpTable:%s' % suffix
#
#         if secName == self.SEC_TEXT:
#             if targetSec == self.SEC_TEXT:
#                 if getattr(FI, 'isRela', False):
#                     return 'TextPCRelCodeRef:%s' % suffix
#                 return 'TextAbsCodeRef:%s' % suffix
#             return 'TextDataRef:%s' % suffix
#
#         if secName in (self.SEC_RODATA, self.SEC_DATA, self.SEC_DATA_REL):
#             if targetSec == self.SEC_TEXT:
#                 return 'DataToCodeRef:%s' % suffix
#             return 'DataRef:%s' % suffix
#
#         if secName in (self.SEC_INIT_ARR, self.SEC_FINI_ARR):
#             return 'ArrayCodeRef:%s' % suffix
#
#         if secName in (self.SEC_INIT, self.SEC_FINI):
#             return 'RuntimeCodeRef:%s' % suffix
#
#         if secName in (self.SEC_GOT, self.SEC_PLT):
#             return 'LoaderRef:%s' % suffix
#
#         return 'UnknownRef:%s' % suffix
#
#     # ------------------------------------------------------------
#     # Reference extraction
#     # ------------------------------------------------------------

    def _classifyFixup(self, FI, secName, targetSec):  # wjw-mod 7.2
        relocType = self._getRelocTypeName(FI)
        suffix = relocType if relocType else 'type=%s' % str(getattr(FI, 'type', 'Unknown'))

        if getattr(FI, 'numJTEntries', 0) > 0:
            return 'JumpTable:%s' % suffix

        if secName == self.SEC_TEXT:
            if targetSec == self.SEC_TEXT:
                if getattr(FI, 'isRela', False) or getattr(FI, '_wjw_recovered_pcrel', False):
                    return 'TextPCRelCodeRef:%s' % suffix
                return 'TextAbsCodeRef:%s' % suffix
            return 'TextDataRef:%s' % suffix

        if secName in (self.SEC_RODATA, self.SEC_DATA, self.SEC_DATA_REL):
            if targetSec == self.SEC_TEXT:
                return 'DataToCodeRef:%s' % suffix
            return 'DataRef:%s' % suffix

        if secName in (self.SEC_INIT_ARR, self.SEC_FINI_ARR):
            return 'ArrayCodeRef:%s' % suffix

        if secName in (self.SEC_INIT, self.SEC_FINI):
            return 'RuntimeCodeRef:%s' % suffix

        if secName in (self.SEC_GOT, self.SEC_PLT):
            return 'LoaderRef:%s' % suffix

        return 'UnknownRef:%s' % suffix

    # ------------------------------------------------------------
    # Original extractReferences kept for reference.  # wjw-mod 7.2 extract
    # ------------------------------------------------------------
#     def extractReferences(self, includeNonText=True):  # wjw-mod 7.2 extract original kept commented
#         if self.references:
#             return self.references
#
#         refs = []
#         unknownTargets = 0
#
#         for secName, fixups in self._iterAllFixupLists():
#             for FI in fixups:
#                 srcVA = self._getFixupSourceVA(FI, secName)
#                 targetVA = self._getFixupTargetVA(FI)
#
#                 if targetVA is None:
#                     unknownTargets += 1
#                     continue
#
#                 srcSec = self._getSectionByVA(srcVA) or secName
#                 targetSec = self._getSectionByVA(targetVA)
#
#                 if (not includeNonText) and targetSec != self.SEC_TEXT:
#                     continue
#
#                 srcBB = self._findBBByVA(srcVA)
#                 targetBB = self._findBBByVA(targetVA)
#                 kind = self._classifyFixup(FI, secName, targetSec)
#
#                 refs.append(Reference(srcVA, srcSec, targetVA, targetSec,
#                                       kind, 'reject_if_deleted', FI,
#                                       srcBB, targetBB))
#
#         self.references = refs
#
#         textRefs = [r for r in refs if r.targetSec == self.SEC_TEXT]
#         logging.info('[analysis] extracted references: %d', len(refs))
#         logging.info('[analysis] references targeting .text: %d', len(textRefs))
#         if unknownTargets:
#             logging.warning('[analysis] fixups with unknown target: %d', unknownTargets)
#
#         return refs
#
#     # ------------------------------------------------------------
#     # Manual range diagnostics
#     # ------------------------------------------------------------

    def extractReferences(self, includeNonText=True):  # wjw-mod 7.2
        if self.references:
            return self.references

        refs = []
        unknownTargets = 0
        recoveredPCRelTargets = 0  # wjw-add 7.2

        for secName, fixups in self._iterAllFixupLists():
            for FI in fixups:
                srcVA = self._getFixupSourceVA(FI, secName)
                beforeRecovered = bool(getattr(FI, '_wjw_recovered_pcrel', False))
                targetVA = self._getFixupTargetVA(FI, secName, srcVA)
                afterRecovered = bool(getattr(FI, '_wjw_recovered_pcrel', False))

                if afterRecovered and not beforeRecovered:
                    recoveredPCRelTargets += 1

                if targetVA is None:
                    unknownTargets += 1
                    continue

                srcSec = self._getSectionByVA(srcVA) or secName
                targetSec = self._getSectionByVA(targetVA)

                if (not includeNonText) and targetSec != self.SEC_TEXT:
                    continue

                srcBB = self._findBBByVA(srcVA)
                targetBB = self._findBBByVA(targetVA)
                kind = self._classifyFixup(FI, secName, targetSec)

                refs.append(Reference(srcVA, srcSec, targetVA, targetSec,
                                      kind, 'reject_if_deleted', FI,
                                      srcBB, targetBB))

        self.references = refs

        textRefs = [r for r in refs if r.targetSec == self.SEC_TEXT]
        logging.info('[analysis] extracted references: %d', len(refs))
        logging.info('[analysis] references targeting .text: %d', len(textRefs))
        if recoveredPCRelTargets:
            logging.info('[analysis] recovered PC-relative targets: %d', recoveredPCRelTargets)
        if unknownTargets:
            logging.warning('[analysis] fixups with unknown target: %d', unknownTargets)

        return refs

    def _sourceInAnyRange(self, ref, ranges):
        if ref.srcVA is None:
            return False

        for r in ranges:
            if self._inRange(ref.srcVA, r):
                return True

        return False

    def _checkBBAlignment(self, ranges):
        certs = []

        for r in ranges:
            for BBL in self.BBLs:
                bbRange = (BBL.VA, BBL.VA + BBL.size)
                if not self._overlap(r, bbRange):
                    continue

                if not (r[0] <= bbRange[0] and bbRange[1] <= r[1]):
                    certs.append(DeletionCertificate(
                        r,
                        'range partially overlaps a BB; deletion is not BB-aligned',
                        None,
                        {
                            'bb_idx': BBL.idx,
                            'bb_start': BBL.VA,
                            'bb_end': BBL.VA + BBL.size,
                        }
                    ))

        return certs

    def diagnoseRanges(self, ranges):
        """
        Manual checker for user-supplied ranges.
        This is not the main automatic inference path.
        """
        ranges = self._normalizeRanges(ranges)
        if not ranges:
            return [], []

        self.extractReferences()

        rejectedByRange = {}
        for r in ranges:
            rejectedByRange[r] = []

        for cert in self._checkBBAlignment(ranges):
            if cert.delRange not in rejectedByRange:
                rejectedByRange[cert.delRange] = []
            rejectedByRange[cert.delRange].append(cert)

        for r in ranges:
            for ref in self.references:
                if not self._inRange(ref.targetVA, r):
                    continue

                if self._sourceInAnyRange(ref, ranges):
                    continue

                rejectedByRange[r].append(DeletionCertificate(
                    r,
                    'external reference points into deleted range',
                    ref
                ))

        aliasCerts = self._detectAddressShiftAlias(ranges)
        for cert in aliasCerts:
            if cert.delRange in rejectedByRange and rejectedByRange[cert.delRange]:
                rejectedByRange[cert.delRange].append(cert)

        accepted = []
        rejected = []
        for r in ranges:
            if rejectedByRange[r]:
                rejected.extend(rejectedByRange[r])
            else:
                accepted.append(r)

        logging.info('[analysis] accepted ranges: %d', len(accepted))
        logging.info('[analysis] rejected certificates: %d', len(rejected))
        return accepted, rejected

    def filterUserRanges(self, ranges, failOnRejected=False):
        safeRanges, rejected = self.diagnoseRanges(ranges)

        for cert in rejected:
            logging.warning('%s', cert)

        if failOnRejected and rejected:
            raise RuntimeError('Unsafe deletion ranges detected: %d certificates' % len(rejected))

        return safeRanges, rejected

    # ------------------------------------------------------------
    # Old single-BBL inference, kept for comparison
    # ------------------------------------------------------------
    def _isRootBB(self, BBL):
        """
        Conservative root test.

        Protect:
          - BB containing ELF entry point, if represented in .rand;
          - BB containing main/_start/common startup symbols.
        """
        start = BBL.VA
        end = BBL.VA + BBL.size

        try:
            entry = int(self.EP.elf.header['e_entry'])
            if start <= entry < end:
                return True, 'contains ELF entry point 0x%x' % entry
        except Exception:
            pass

        names = self._getSymbolNamesInRange(start, end)
        rootNames = set([
            '_start',
            'main',
            '__libc_csu_init',
            '__libc_csu_fini',
        ])

        for n in names:
            if n in rootNames:
                return True, 'contains root symbol %s' % n

        return False, None

    def _hasExternalIncomingRef(self, BBL):
        """
        Old single-BBL helper. Useful for comparison/debugging.
        """
        self.extractReferences()
        r = (BBL.VA, BBL.VA + BBL.size)
        refs = []

        for ref in self.references:
            if not self._inRange(ref.targetVA, r):
                continue

            if ref.srcVA is not None and self._inRange(ref.srcVA, r):
                continue

            refs.append(ref)

        return refs

    def _hasFallthroughPredecessor(self, BBL):
        prevBB = getattr(BBL, 'prev', None)
        if prevBB is None:
            return False, None

        if getattr(prevBB, 'hasFallThrough', False):
            return True, prevBB

        return False, None

    def inferBBDeleteRanges(self, merge=True):
        """
        Old single-BBL inference. Useful only for comparison.

        It may output overly conservative results because internal references
        inside a cold region are treated as external to each individual BBL.
        """
        self.extractReferences()

        candidateRanges = []
        rejected = []

        for BBL in self.BBLs:
            r = (BBL.VA, BBL.VA + BBL.size)
            certs = []

            isRoot, rootReason = self._isRootBB(BBL)
            if isRoot:
                certs.append(DeletionCertificate(
                    r,
                    'root/basic startup code is not deletable: %s' % rootReason,
                    None,
                    {'bb_idx': BBL.idx}
                ))

            incoming = self._hasExternalIncomingRef(BBL)
            for ref in incoming:
                certs.append(DeletionCertificate(
                    r,
                    'external reference points to this BBL',
                    ref,
                    {'bb_idx': BBL.idx}
                ))

            hasFallthroughPred, predBB = self._hasFallthroughPredecessor(BBL)
            if hasFallthroughPred:
                certs.append(DeletionCertificate(
                    r,
                    'fall-through predecessor enters this BBL',
                    None,
                    {
                        'bb_idx': BBL.idx,
                        'pred_bb': predBB.idx,
                        'pred_va': predBB.VA,
                    }
                ))

            if certs:
                rejected.extend(certs)
            else:
                candidateRanges.append(r)

        if merge:
            candidateRanges = self._normalizeRanges(candidateRanges)

        logging.info('[analysis] inferred single-BBL candidate ranges: %d', len(candidateRanges))
        logging.info('[analysis] rejected single-BBL certificates: %d', len(rejected))

        return candidateRanges, rejected

    # ------------------------------------------------------------
    # Closed-region inference
    # ------------------------------------------------------------

    def _iterDynsymDefinedTextSymbolRanges(self):  # wjw-add 7.3
        """
        Yield defined .dynsym function-symbol intervals that overlap .text.

        Why this belongs in analysis:
          A dynamic symbol is an externally visible loader/debugger boundary.
          Protecting it after range inference as a bash-level post-filter can
          break pointer-closure: it may keep a source BB while leaving its
          target BB in the delete set.  Therefore these symbols must be roots
          before protected-closure propagation.
        """
        try:
            dynsym = self.EP.elf.get_section_by_name('.dynsym')
        except Exception:
            dynsym = None

        if dynsym is None:
            return

        if self.textVA is None or self.textEndVA is None:
            return

        try:
            for idx, sym in enumerate(dynsym.iter_symbols()):
                try:
                    shndx = sym['st_shndx']
                    if shndx == 'SHN_UNDEF':
                        continue

                    val = int(sym['st_value'] or 0)
                    if val == 0:
                        continue

                    info = sym['st_info']
                    typ = info['type']
                    bind = info['bind']

                    # Match the intended benchmark filter semantics: protect
                    # defined dynamic function-like symbols in .text.  STT_FUNC
                    # is the normal case; STT_GNU_IFUNC is included for safety.
                    if typ not in ('STT_FUNC', 'STT_GNU_IFUNC'):
                        continue

                    size = int(sym['st_size'] or 0)
                    end = val + max(size, 1)

                    # Only protect text-overlapping intervals.  Non-text dynamic
                    # symbols are not deletion ranges for this analysis.
                    start = max(val, self.textVA)
                    stop = min(end, self.textEndVA)
                    if start >= stop:
                        continue

                    yield {
                        'idx': idx,
                        'name': sym.name or '',
                        'type': typ,
                        'bind': bind,
                        'start': start,
                        'end': stop,
                        'sym_start': val,
                        'sym_end': end,
                    }
                except Exception:
                    continue
        except Exception:
            return

    def _getBBsOverlappingRange(self, start, end):  # wjw-add 7.3
        """Return BBLs whose half-open ranges overlap [start,end)."""
        out = []
        if start is None or end is None or end <= start:
            return out

        # The number of dynamic symbols is small, so a linear scan over cached
        # sorted BBLs is simple and safe.  Break after BBL.VA >= end because the
        # list is sorted by VA.
        for BBL in self._getSortedBBLs():
            bbStart = int(BBL.VA)
            bbEnd = bbStart + int(BBL.size)

            if bbEnd <= start:
                continue
            if bbStart >= end:
                break

            if bbStart < end and start < bbEnd:
                out.append(BBL)

        return out

    def _collectDynsymProtectedBBs(self):  # wjw-add 7.3
        """
        Convert defined .dynsym text symbol ranges into initial protected BBLs.

        This replaces the old benchmark-bash post-filter approach.  By adding
        these BBLs as roots before closure propagation, their outgoing text
        references and fall-through edges are also protected, preserving the
        pointer-closed property of the final delete set.
        """
        cached = self._dynsym_text_root_cache
        if cached is not None:
            return cached

        roots = {}
        symCount = 0

        for symInfo in self._iterDynsymDefinedTextSymbolRanges():
            symCount += 1
            for BBL in self._getBBsOverlappingRange(symInfo['start'], symInfo['end']):
                reason = (
                    'overlaps defined .dynsym text symbol idx=%d name=%s '
                    'type=%s bind=%s sym=[0x%x,0x%x) overlap=[0x%x,0x%x)'
                    % (
                        symInfo['idx'],
                        symInfo['name'],
                        symInfo['type'],
                        symInfo['bind'],
                        symInfo['sym_start'],
                        symInfo['sym_end'],
                        symInfo['start'],
                        symInfo['end'],
                    )
                )
                roots.setdefault(BBL.idx, []).append(reason)

        logging.info(
            '[analysis] .dynsym text root symbols: %d, protected BBLs from .dynsym: %d',
            symCount,
            len(roots),
        )

        self._dynsym_text_root_cache = roots
        return roots

    # ------------------------------------------------------------
    # Original _collectInitialProtectedBBs kept for reference.  # wjw-mod 7.3
    # ------------------------------------------------------------
#     def _collectInitialProtectedBBs(self):
#         """
#         Initial protected set for closed-region inference.
#
#         A BBL is initially protected if:
#           1. it is a root/startup/main BBL;
#           2. it is the target of a reference whose source is not represented by
#              a randomized BBL, e.g., .data -> code, _start -> main,
#              init/fini/runtime metadata -> code.
#         """
#         self.extractReferences()
#
#         protected = set()
#         reasons = {}
#
#         for BBL in self.BBLs:
#             isRoot, rootReason = self._isRootBB(BBL)
#             if isRoot:
#                 protected.add(BBL.idx)
#                 reasons.setdefault(BBL.idx, []).append(rootReason)
#
#         for ref in self.references:
#             if ref.targetBB is None:
#                 continue
#
#             if ref.srcBB is None:
#                 protected.add(ref.targetBB.idx)
#                 reasons.setdefault(ref.targetBB.idx, []).append(
#                     'target of external/non-BBL reference: %s' % ref
#                 )
#                 continue
#
#             if ref.srcSec != self.SEC_TEXT:
#                 protected.add(ref.targetBB.idx)
#                 reasons.setdefault(ref.targetBB.idx, []).append(
#                     'target of non-text reference: %s' % ref
#                 )
#
#         return protected, reasons
#
#     # Original implementation kept for reference.  # wjw-mod 6.26
# #     def _propagateProtectedClosure(self, protected, reasons):
# #         """
# #         Compute closure from protected BBLs through:
# #           - metadata text references;
# #           - fall-through edges.
# #         """
# #         self.extractReferences()
# #
# #         changed = True
# #         while changed:
# #             changed = False
# #
# #             for ref in self.references:
# #                 if ref.srcBB is None or ref.targetBB is None:
# #                     continue
# #
# #                 if ref.srcBB.idx in protected and ref.targetBB.idx not in protected:
# #                     protected.add(ref.targetBB.idx)
# #                     reasons.setdefault(ref.targetBB.idx, []).append(
# #                         'reachable from protected BB#%d through %s' %
# #                         (ref.srcBB.idx, ref)
# #                     )
# #                     changed = True
# #
# #             for idx in list(protected):
# #                 BBL = self._getBBByIdx(idx)
# #                 if BBL is None:
# #                     continue
# #
# #                 if not getattr(BBL, 'hasFallThrough', False):
# #                     continue
# #
# #                 nxt = self._getNextBB(BBL)
# #                 if nxt is None:
# #                     continue
# #
# #                 if nxt.idx not in protected:
# #                     protected.add(nxt.idx)
# #                     reasons.setdefault(nxt.idx, []).append(
# #                         'fall-through from protected BB#%d' % BBL.idx
# #                     )
# #                     changed = True
# #
# #         return protected, reasons
# #
#

    def _collectInitialProtectedBBs(self):  # wjw-mod 7.3
        """
        Initial protected set for closed-region inference.

        A BBL is initially protected if:
          1. it is a root/startup/main BBL;
          2. it overlaps a defined .dynsym text symbol;
          3. it is the target of a reference whose source is not represented by
             a randomized BBL, e.g., .data -> code, _start -> main,
             init/fini/runtime metadata -> code.

        Modification:
          .dynsym protection is moved from benchmark bash post-filtering into
          deletionAnalysis itself.  This preserves pointer closure, because
          dynsym-protected BBLs are roots before reference/fall-through closure
          propagation.
        """
        self.extractReferences()

        protected = set()
        reasons = {}

        for BBL in self.BBLs:
            isRoot, rootReason = self._isRootBB(BBL)
            if isRoot:
                protected.add(BBL.idx)
                reasons.setdefault(BBL.idx, []).append(rootReason)

        # Protect dynamic-symbol text intervals as initial roots, not as a
        # post-hoc range filter.  # wjw-add 7.3
        dynsymRoots = self._collectDynsymProtectedBBs()  # wjw-add 7.3
        for bbIdx in dynsymRoots:  # wjw-add 7.3
            protected.add(bbIdx)  # wjw-add 7.3
            for reason in dynsymRoots[bbIdx]:  # wjw-add 7.3
                reasons.setdefault(bbIdx, []).append(reason)  # wjw-add 7.3

        for ref in self.references:
            if ref.targetBB is None:
                continue

            if ref.srcBB is None:
                protected.add(ref.targetBB.idx)
                reasons.setdefault(ref.targetBB.idx, []).append(
                    'target of external/non-BBL reference: %s' % ref
                )
                continue

            if ref.srcSec != self.SEC_TEXT:
                protected.add(ref.targetBB.idx)
                reasons.setdefault(ref.targetBB.idx, []).append(
                    'target of non-text reference: %s' % ref
                )

        return protected, reasons

    def _buildProtectedAdjacency(self):  # wjw-add 6.26
        if self._protected_adjacency_cache is not None:
            return self._protected_adjacency_cache

        self.extractReferences()

        adj = {}

        for ref in self.references:
            if ref.srcBB is None or ref.targetBB is None:
                continue

            # Store the ref object and format the diagnostic reason only when
            # the target is first discovered. This preserves the protected set
            # while avoiding eager string formatting for every edge.
            adj.setdefault(ref.srcBB.idx, []).append((
                ref.targetBB.idx,
                ('ref', ref.srcBB.idx, ref)
            ))

        for BBL in self.BBLs:
            if not getattr(BBL, 'hasFallThrough', False):
                continue

            nxt = self._getNextBB(BBL)
            if nxt is None:
                continue

            adj.setdefault(BBL.idx, []).append((
                nxt.idx,
                ('fallthrough', BBL.idx, None)
            ))

        self._protected_adjacency_cache = adj
        return self._protected_adjacency_cache

    def _propagateProtectedClosure(self, protected, reasons):  # wjw-mod 6.26
        """
        Compute closure from protected BBLs through:
          - metadata text references;
          - fall-through edges.

        Optimized as graph reachability. This preserves the protected set computed
        by the original fixed-point loop, but avoids scanning all references and
        all protected BBLs repeatedly.
        """
        adj = self._buildProtectedAdjacency()

        worklist = list(protected)
        seen = set(protected)
        head = 0

        while head < len(worklist):
            srcIdx = worklist[head]
            head += 1

            for dstIdx, reasonInfo in adj.get(srcIdx, []):
                if dstIdx in seen:
                    continue

                kind, src, ref = reasonInfo
                if kind == 'ref':
                    reason = 'reachable from protected BB#%d through %s' % (src, ref)
                else:
                    reason = 'fall-through from protected BB#%d' % src

                seen.add(dstIdx)
                protected.add(dstIdx)
                reasons.setdefault(dstIdx, []).append(reason)
                worklist.append(dstIdx)

        return protected, reasons

    def _validateClosedCandidateSet(self, candidateSet):
        """
        Validate that no surviving reference/fall-through enters the candidate set.
        """
        self.extractReferences()

        certs = []
        rangesByBB = {}

        for BBL in self.BBLs:
            rangesByBB[BBL.idx] = (BBL.VA, BBL.VA + BBL.size)

        for ref in self.references:
            if ref.targetBB is None:
                continue

            if ref.targetBB.idx not in candidateSet:
                continue

            if ref.srcBB is not None and ref.srcBB.idx in candidateSet:
                continue

            certs.append(DeletionCertificate(
                rangesByBB[ref.targetBB.idx],
                'closed-region violation: surviving reference enters candidate region',
                ref,
                {'target_bb': ref.targetBB.idx}
            ))

        for BBL in self.BBLs:
            if BBL.idx not in candidateSet:
                continue

            prevBB = getattr(BBL, 'prev', None)
            if prevBB is None:
                continue

            if prevBB.idx in candidateSet:
                continue

            if getattr(prevBB, 'hasFallThrough', False):
                certs.append(DeletionCertificate(
                    (BBL.VA, BBL.VA + BBL.size),
                    'closed-region violation: surviving fall-through enters candidate region',
                    None,
                    {
                        'target_bb': BBL.idx,
                        'pred_bb': prevBB.idx,
                        'pred_va': prevBB.VA,
                    }
                ))

        return certs

    # ------------------------------------------------------------
    # Original inferClosedRegionRanges kept for reference.  # wjw-mod 7.2 closure
    # ------------------------------------------------------------
#     def inferClosedRegionRanges(self, merge=True):  # wjw-mod 7.2 closure original kept commented
#         """
#         Infer pointer-closed deletion regions.
#
#         Return:
#           (ranges, protectedReasons, candidateBBs, violationCerts)
#         """
#         self.extractReferences()
#
#         protected, protectedReasons = self._collectInitialProtectedBBs()
#         protected, protectedReasons = self._propagateProtectedClosure(protected, protectedReasons)
#
#         candidateBBs = []
#         for BBL in self._getSortedBBLs():
#             if BBL.idx not in protected:
#                 candidateBBs.append(BBL)
#
#         candidateSet = set([b.idx for b in candidateBBs])
#         violationCerts = self._validateClosedCandidateSet(candidateSet)
#
#         if violationCerts:
#             for cert in violationCerts:
#                 bbIdx = cert.extra.get('target_bb', None)
#                 if bbIdx is not None:
#                     protected.add(bbIdx)
#                     protectedReasons.setdefault(bbIdx, []).append(cert.reason)
#
#             protected, protectedReasons = self._propagateProtectedClosure(protected, protectedReasons)
#
#             candidateBBs = []
#             for BBL in self._getSortedBBLs():
#                 if BBL.idx not in protected:
#                     candidateBBs.append(BBL)
#
#             candidateSet = set([b.idx for b in candidateBBs])
#             violationCerts = self._validateClosedCandidateSet(candidateSet)
#
#         if merge:
#             ranges = self._mergeBBsToRanges(candidateBBs)
#         else:
#             ranges = [(b.VA, b.VA + b.size) for b in candidateBBs]
#
#         # Cache inference result for --emit-ranges.
#         self.inferredDeleteRanges = list(ranges)
#         self.lastProtectedReasons = protectedReasons
#         self.lastCandidateBBs = list(candidateBBs)
#         self.lastViolationCerts = list(violationCerts)
#
#         logging.info('[analysis] merge candidate ranges: %s', str(merge))
#         logging.info('[analysis] inferred closed-region ranges: %d', len(ranges))
#         logging.info('[analysis] protected BBLs: %d', len(protected))
#         logging.info('[analysis] candidate BBLs: %d', len(candidateBBs))
#
#         return ranges, protectedReasons, candidateBBs, violationCerts
#

    def inferClosedRegionRanges(self, merge=True):  # wjw-mod 7.2
        """
        Infer pointer-closed deletion regions.

        Return:
          (ranges, protectedReasons, candidateBBs, violationCerts)

        Modification:
          The old version repaired closed-region violations only once.  For
          large C++ programs, protecting one newly discovered target may expose
          further references/fall-through edges.  Iterate until the candidate set
          is closed or a hard iteration cap is reached.
        """
        self.extractReferences()

        protected, protectedReasons = self._collectInitialProtectedBBs()
        protected, protectedReasons = self._propagateProtectedClosure(protected, protectedReasons)

        allViolationCerts = []  # wjw-add 7.2
        maxIters = max(8, len(self.BBLs) + 1)  # wjw-add 7.2
        iteration = 0  # wjw-add 7.2

        while True:
            iteration += 1

            candidateBBs = []
            for BBL in self._getSortedBBLs():
                if BBL.idx not in protected:
                    candidateBBs.append(BBL)

            candidateSet = set([b.idx for b in candidateBBs])
            violationCerts = self._validateClosedCandidateSet(candidateSet)

            if not violationCerts:
                break

            allViolationCerts.extend(violationCerts)

            newlyProtected = 0
            for cert in violationCerts:
                bbIdx = cert.extra.get('target_bb', None)
                if bbIdx is None:
                    continue

                if bbIdx not in protected:
                    newlyProtected += 1

                protected.add(bbIdx)
                protectedReasons.setdefault(bbIdx, []).append(cert.reason)

            if newlyProtected == 0:
                break

            protected, protectedReasons = self._propagateProtectedClosure(protected, protectedReasons)

            if iteration >= maxIters:
                raise RuntimeError(
                    '[analysis] closed-region validation did not converge after %d iterations'
                    % iteration
                )

        # Rebuild final candidate set after the last propagation step.  # wjw-mod 7.2
        candidateBBs = []
        for BBL in self._getSortedBBLs():
            if BBL.idx not in protected:
                candidateBBs.append(BBL)

        candidateSet = set([b.idx for b in candidateBBs])
        violationCerts = self._validateClosedCandidateSet(candidateSet)

        if merge:
            ranges = self._mergeBBsToRanges(candidateBBs)
        else:
            ranges = [(b.VA, b.VA + b.size) for b in candidateBBs]

        # Cache inference result for --emit-ranges.
        self.inferredDeleteRanges = list(ranges)
        self.lastProtectedReasons = protectedReasons
        self.lastCandidateBBs = list(candidateBBs)
        self.lastViolationCerts = list(violationCerts)

        logging.info('[analysis] merge candidate ranges: %s', str(merge))
        logging.info('[analysis] inferred closed-region ranges: %d', len(ranges))
        logging.info('[analysis] protected BBLs: %d', len(protected))
        logging.info('[analysis] candidate BBLs: %d', len(candidateBBs))
        if allViolationCerts:
            logging.info('[analysis] closed-region violation repairs: %d', len(allViolationCerts))
        if violationCerts:
            logging.warning('[analysis] remaining closed-region violations: %d', len(violationCerts))

        return ranges, protectedReasons, candidateBBs, violationCerts

    def inferSafeDeleteRanges(self, merge=True):
        ranges, protectedReasons, candidateBBs, violationCerts = \
            self.inferClosedRegionRanges(merge=merge)
        return ranges, violationCerts

    def inferDeleteCandidates(self, merge=True):
        return self.inferSafeDeleteRanges(merge)

    def dumpClosedRegionRanges(self, merge=True):
        ranges, protectedReasons, candidateBBs, violationCerts = \
            self.inferClosedRegionRanges(merge=merge)

        logging.info('==== Inferred Pointer-Closed Delete Ranges ====')
        if ranges:
            for s, e in ranges:
                logging.info('[CANDIDATE-REGION] [0x%x,0x%x) size=0x%x', s, e, e - s)
        else:
            logging.info('[CANDIDATE-REGION] <none>')

        logging.info('==== Candidate BBLs ====')
        if candidateBBs:
            for BBL in candidateBBs:
                logging.info('[CANDIDATE-BB] idx=%d range=[0x%x,0x%x) label=%s',
                             BBL.idx, BBL.VA, BBL.VA + BBL.size, self._bbLabel(BBL))
        else:
            logging.info('[CANDIDATE-BB] <none>')

        logging.info('==== Protected BBLs / Reasons ====')
        for idx in sorted(protectedReasons.keys()):
            BBL = self._getBBByIdx(idx)
            if BBL is None:
                continue

            logging.info('[PROTECTED] idx=%d range=[0x%x,0x%x) label=%s',
                         BBL.idx, BBL.VA, BBL.VA + BBL.size, self._bbLabel(BBL))

            for reason in protectedReasons[idx]:
                logging.info('    reason=%s', reason)

        if violationCerts:
            logging.info('==== Closed-region Violations ====')
            for cert in violationCerts:
                logging.info('%s', cert)

        return ranges, protectedReasons, candidateBBs, violationCerts

    def dumpInferredRanges(self, merge=True):
        return self.dumpClosedRegionRanges(merge=merge)

    def dumpBBInferredRanges(self, merge=True):
        candidates, rejected = self.inferBBDeleteRanges(merge)

        logging.info('==== Single-BBL Candidate Delete Ranges ====')
        if candidates:
            for s, e in candidates:
                logging.info('[CANDIDATE-BB-RANGE] [0x%x,0x%x) size=0x%x', s, e, e - s)
        else:
            logging.info('[CANDIDATE-BB-RANGE] <none>')

        logging.info('==== Single-BBL Rejected Reasons ====')
        if rejected:
            for cert in rejected:
                logging.info('%s', cert)
        else:
            logging.info('[REJECT] <none>')

        return candidates, rejected

    def dumpDeleteCandidates(self, merge=True):
        return self.dumpInferredRanges(merge)

    # ------------------------------------------------------------
    # JSON export for shrink.py
    # ------------------------------------------------------------
    def getInferredDeleteRanges(self):
        return getattr(self, "inferredDeleteRanges", [])

    def _refToJson(self, ref):
        if ref is None:
            return None

        return {
            "src_va": None if ref.srcVA is None else hex(ref.srcVA),
            "src_sec": ref.srcSec,
            "target_va": None if ref.targetVA is None else hex(ref.targetVA),
            "target_sec": ref.targetSec,
            "kind": ref.kind,
            "policy": ref.policy,
            "src_bb": None if ref.srcBB is None else ref.srcBB.idx,
            "target_bb": None if ref.targetBB is None else ref.targetBB.idx,
            "repr": str(ref),
        }

    def _certToJson(self, cert):
        if cert is None:
            return None

        s, e = cert.delRange
        extra = {}
        for k in cert.extra:
            v = cert.extra[k]
            if isinstance(v, int):
                extra[k] = hex(v)
            else:
                extra[k] = v

        return {
            "range": {
                "start": hex(s),
                "end": hex(e),
                "size": hex(e - s),
            },
            "reason": cert.reason,
            "ref": self._refToJson(cert.ref),
            "extra": extra,
            "repr": str(cert),
        }

    def _bbToJson(self, BBL):
        if BBL is None:
            return None

        return {
            "idx": BBL.idx,
            "start": hex(BBL.VA),
            "end": hex(BBL.VA + BBL.size),
            "size": hex(BBL.size),
            "label": self._bbLabel(BBL),
            "fall_through": bool(getattr(BBL, 'hasFallThrough', False)),
        }

    def _protectedReasonsToJson(self):
        out = []

        for idx in sorted(self.lastProtectedReasons.keys()):
            BBL = self._getBBByIdx(idx)
            if BBL is None:
                continue

            out.append({
                "bb": self._bbToJson(BBL),
                "reasons": list(self.lastProtectedReasons[idx]),
            })

        return out

    def dumpInferredDeleteRangesJson(self, outPath, merge=True):
        """
        Emit a stable JSON file consumed by shrink.py.

        This is intentionally more structured than parsing logging output.
        shrink.py only needs data["ranges"], but the extra fields are useful
        for debugging and for a future deletion certificate.
        """
        if not self.getInferredDeleteRanges():
            self.inferClosedRegionRanges(merge=merge)

        rangesJson = []
        for s, e in self.getInferredDeleteRanges():
            rangesJson.append({
                "start": hex(s),
                "end": hex(e),
                "size": hex(e - s),
            })

        data = {
            "binary": self.binPath,
            "range_semantics": "virtual-address-half-open",
            "ranges": rangesJson,
            "candidate_bbls": [self._bbToJson(b) for b in self.lastCandidateBBs],
            "protected_bbls": self._protectedReasonsToJson(),
            "violations": [self._certToJson(c) for c in self.lastViolationCerts],
        }

        outDir = os.path.dirname(os.path.abspath(outPath))
        if outDir and not os.path.exists(outDir):
            os.makedirs(outDir)

        with open(outPath, "w") as f:
            json.dump(data, f, indent=2, sort_keys=True)

        logging.info('[analysis] wrote inferred delete ranges to %s', outPath)
        logging.info('[analysis] emitted ranges: %d', len(rangesJson))

        return data

    # ------------------------------------------------------------
    # Address-shift alias diagnostics
    # ------------------------------------------------------------
    def _isBBFullyDeleted(self, BBL, ranges):
        bbStart = BBL.VA
        bbEnd = BBL.VA + BBL.size

        for r in ranges:
            if r[0] <= bbStart and bbEnd <= r[1]:
                return True

        return False

    def _detectAddressShiftAlias(self, ranges):
        shifted = {}
        certs = []

        for BBL in self.BBLs:
            if self._isBBFullyDeleted(BBL, ranges):
                continue

            newVA = self._shiftAddr(BBL.VA, ranges)
            if newVA is not None:
                shifted[newVA] = BBL

        for r in ranges:
            for BBL in self.BBLs:
                if not self._isBBFullyDeleted(BBL, [r]):
                    continue

                alias = shifted.get(BBL.VA, None)
                if alias and alias.idx != BBL.idx:
                    certs.append(DeletionCertificate(
                        r,
                        'address-shift alias risk: deleted address is reoccupied by surviving code',
                        None,
                        {
                            'deleted_bb': BBL.idx,
                            'deleted_va': BBL.VA,
                            'alias_bb': alias.idx,
                            'alias_old_va': alias.VA,
                            'alias_new_va': BBL.VA,
                        }
                    ))

        return certs

    # ------------------------------------------------------------
    # Debug reports
    # ------------------------------------------------------------
    def dumpTextReferences(self, ranges=None):
        ranges = self._normalizeRanges(ranges)
        self.extractReferences()

        for ref in self.references:
            if ref.targetSec != self.SEC_TEXT:
                continue

            if ranges:
                hit = False
                for r in ranges:
                    if self._inRange(ref.targetVA, r):
                        hit = True
                        break

                if not hit:
                    continue

            logging.info('[TEXT-REF] %s', ref)

    def dumpAllReferences(self, maxNum=50):
        self.extractReferences()
        logging.info('[analysis] Dump references, max=%d', maxNum)

        cnt = 0
        for ref in self.references:
            logging.info('[REF] %s', ref)
            cnt += 1
            if cnt >= maxNum:
                break

        if len(self.references) > maxNum:
            logging.info('[analysis] ... %d more references not shown',
                         len(self.references) - maxNum)

    def dumpBasicBlocks(self, maxNum=80):
        logging.info('[analysis] Dump basic blocks, max=%d', maxNum)

        cnt = 0
        for BBL in self.BBLs:
            F = getattr(BBL, 'parent', None)
            fname = getattr(F, 'name', None)

            logging.info(
                '[BBL] idx=%d VA=0x%x size=0x%x end=0x%x fallThrough=%s func=%s',
                BBL.idx,
                BBL.VA,
                BBL.size,
                BBL.VA + BBL.size,
                str(getattr(BBL, 'hasFallThrough', None)),
                fname,
            )

            cnt += 1
            if cnt >= maxNum:
                break

        if len(self.BBLs) > maxNum:
            logging.info('[analysis] ... %d more BBLs not shown',
                         len(self.BBLs) - maxNum)

    def dumpAddressFocus(self, addr):
        self.extractReferences()

        BBL = self._findBBByVA(addr)
        logging.info('[focus] address=0x%x', addr)

        if BBL:
            logging.info(
                '[focus] containing BBL: idx=%d range=[0x%x,0x%x) size=0x%x fallThrough=%s',
                BBL.idx,
                BBL.VA,
                BBL.VA + BBL.size,
                BBL.size,
                str(getattr(BBL, 'hasFallThrough', None))
            )

            F = getattr(BBL, 'parent', None)
            if F:
                logging.info(
                    '[focus] containing Function: idx=%s range=[0x%x,0x%x) size=0x%x name=%s',
                    str(getattr(F, 'idx', None)),
                    getattr(F, 'VA', 0),
                    getattr(F, 'VA', 0) + getattr(F, 'size', 0),
                    getattr(F, 'size', 0),
                    str(getattr(F, 'name', None))
                )
        else:
            logging.info('[focus] no BBL contains 0x%x', addr)

        if BBL:
            bbRange = (BBL.VA, BBL.VA + BBL.size)
            logging.info('[focus] recommended BB-aligned range: [0x%x,0x%x)',
                         bbRange[0], bbRange[1])

            incoming = []
            outgoing = []

            for ref in self.references:
                if ref.targetVA is not None and self._inRange(ref.targetVA, bbRange):
                    incoming.append(ref)
                if ref.srcVA is not None and self._inRange(ref.srcVA, bbRange):
                    outgoing.append(ref)

            logging.info('[focus] incoming refs to this BBL: %d', len(incoming))
            for ref in incoming:
                logging.info('    [incoming] %s', ref)

            logging.info('[focus] outgoing refs from this BBL: %d', len(outgoing))
            for ref in outgoing:
                logging.info('    [outgoing] %s', ref)

    def showSummary(self):
        self.extractReferences()
        textRefs = [r for r in self.references if r.targetSec == self.SEC_TEXT]

        logging.info('[analysis] Summary')
        logging.info('\tFixup references : %d', len(self.references))
        logging.info('\tText targets     : %d', len(textRefs))
        logging.info('\tBasic blocks     : %d', len(self.BBLs))


# ------------------------------------------------------------
# Standalone test entry
# ------------------------------------------------------------
def _setupLogging(targetPath, debug=False):
    try:
        import shrink
        # return shrink.setup_logging(targetPath, debug)
        return shrink.setup_logging(targetPath + ".analysis", debug)
    except Exception:
        import util

        level = logging.DEBUG if debug else logging.INFO
        logging.basicConfig(level=level)

        rootLogger = logging.getLogger()

        hasConsole = False
        for h in rootLogger.handlers:
            if isinstance(h, logging.StreamHandler):
                hasConsole = True
                break

        if not hasConsole:
            consoleHandler = logging.StreamHandler()
            try:
                consoleHandler.setFormatter(util.ColorFormatter())
            except Exception:
                pass
            rootLogger.addHandler(consoleHandler)

        return None


def _buildShrinkCore(targetPath, hasRandSection=False, granularity=1):
    import report
    import shrinkEngine
    import shuffleInfoReader

    shrinkInfoData = shuffleInfoReader.read(targetPath, hasRandSection)
    target = os.path.abspath(targetPath)
    shrinkInfoData['bin_info']['bin_path'] = target

    reportObj = report.Report()
    reportObj.target = target
    reportObj.granularity = granularity

    logging.info('Building up the layout for analysis...')
    engine = shrinkEngine.ShrinkCore(shrinkInfoData, reportObj)

    return engine


def _runStandaloneTest():
    import optparse
    import sys

    usage = 'Usage: %prog [options] <ELF_FilePath>'
    parser = optparse.OptionParser(usage=usage, version=C.VERSION)

    parser.add_option('--has-rand-section',
                      dest='hasRandSection',
                      action='store_true',
                      default=False,
                      help='Read metadata from embedded .rand section if your reader expects it.')

    parser.add_option('--show-bbs',
                      dest='showBBs',
                      action='store_true',
                      default=False,
                      help='Dump basic-block layout decoded from metadata.')

    parser.add_option('--show-refs',
                      dest='showRefs',
                      action='store_true',
                      default=False,
                      help='Dump normalized fixup/reference records.')

    parser.add_option('--show-text-refs',
                      dest='showTextRefs',
                      action='store_true',
                      default=False,
                      help='Dump only references whose targets are in .text.')

    parser.add_option('--focus',
                      dest='focusAddr',
                      default=None,
                      help='Focus on one VA, e.g., 0x400560. Print containing BBL/function and refs.')

    parser.add_option('--infer-ranges',
                      dest='inferRanges',
                      action='store_true',
                      default=False,
                      help='Infer pointer-closed delete regions. Does not rewrite binary.')

    parser.add_option('--infer-bb-ranges',
                      dest='inferBBRanges',
                      action='store_true',
                      default=False,
                      help='Infer old single-BBL candidate ranges for debugging only.')

    parser.add_option('--emit-ranges',
                      dest='emitRanges',
                      default=None,
                      help='Write inferred pointer-closed delete ranges to a JSON file.')

    parser.add_option('--no-merge',
                      dest='noMerge',
                      action='store_true',
                      default=False,
                      help='Do not merge adjacent BBL ranges. Normally do not use this for final ranges.')

    parser.add_option('--max',
                      dest='maxNum',
                      type='int',
                      default=80,
                      help='Maximum number of BBLs/references to print. Default: 80.')

    parser.add_option('-g', '--debug',
                      dest='debug',
                      action='store_true',
                      default=False,
                      help='Enable debug logging.')

    options, args = parser.parse_args()

    if len(args) != 1:
        parser.error('Need exactly one ELF input file')

    targetPath = args[0]
    if not os.path.exists(targetPath):
        parser.error('Input file not found: %s' % targetPath)

    absTargetPath = os.path.abspath(targetPath)

    _setupLogging(absTargetPath, options.debug)

    logging.info('Input binary: %s', absTargetPath)

    engine = _buildShrinkCore(absTargetPath, options.hasRandSection, granularity=1)
    planner = DeletionPlanner(engine, absTargetPath)

    planner.showSummary()

    if options.showBBs:
        planner.dumpBasicBlocks(options.maxNum)

    if options.showRefs:
        planner.dumpAllReferences(options.maxNum)

    if options.showTextRefs:
        planner.dumpTextReferences(None)

    if options.focusAddr:
        try:
            focusAddr = int(options.focusAddr, 0)
            planner.dumpAddressFocus(focusAddr)
        except ValueError:
            logging.critical('invalid --focus address: %s', options.focusAddr)
            sys.exit(1)

    # Original implementation kept for reference.  # wjw-mod 6.26
#     # If --emit-ranges is given, infer ranges even if --infer-ranges is omitted.
#     if options.inferRanges or options.emitRanges:
#         planner.dumpClosedRegionRanges(merge=(not options.noMerge))
#
#     if options.emitRanges:
#         planner.dumpInferredDeleteRangesJson(
#             options.emitRanges,
#             merge=(not options.noMerge)
#         )
#
#     if getattr(options, 'inferBBRanges', False):
#         planner.dumpBBInferredRanges(merge=(not options.noMerge))

    # If --emit-ranges is given, infer ranges even if --infer-ranges is omitted.  # wjw-mod 6.26
    # For benchmark automation, --emit-ranges only needs stable JSON output.
    # Avoid dumping every candidate/protected BBL to the log when JSON emission is requested,
    # because large programs such as objdump have tens of thousands of BBLs.
    if options.emitRanges:
        planner.inferClosedRegionRanges(merge=(not options.noMerge))
        planner.dumpInferredDeleteRangesJson(
            options.emitRanges,
            merge=(not options.noMerge)
        )
    elif options.inferRanges:
        planner.dumpClosedRegionRanges(merge=(not options.noMerge))

    if getattr(options, 'inferBBRanges', False):
        planner.dumpBBInferredRanges(merge=(not options.noMerge))

    logging.info('Analysis bootstrap finished. No binary rewriting was performed.')


if __name__ == '__main__':
    _runStandaloneTest()