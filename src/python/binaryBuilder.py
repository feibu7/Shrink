################################################################
#  Compiler-assisted Code Randomization: Practical Randomizer  #
#   (In the 39th IEEE Symposium on Security & Privacy 2018)    #
#                                                              #
#  Author: Hyungjoon Koo <hykoo@cs.stonybrook.edu>             #
#          Computer Science@Stony Brook University             #
#                                                              #
#  This file can be distributed under the MIT License.         #
#  See the LICENSE.TXT for details.                            #
################################################################

import os, sys
import logging
import struct
import hashlib
import unit
import util
import constants as C
from constants import Formats as FMT
from constants import Sizes as SZ

class BinaryBuilder():
    """
    Class for Successful Binary Instrumentation
    """
    def __init__(self, reorderEngine, hasRandSection=False):
        """
        Initialize useful variables for binary transformation
        :param reorderEngine:
        :param hasRandSection:
        """
        self.RE = reorderEngine
        self.EI = self.RE.getReorderInfo()
        self.EP = self.RE.getELFParser()
        self.randomizedBBContainer = self.RE.getRandBBs()
        self.keptBBContainer = self.RE.getkeptBBs()
        self.fixupsInText = self.RE.getFixupsText()
        self.fixupsSpecial = self.RE.getFixupsSpecial()
        self.fixupsOrphan = self.RE.getFixupsOrphan()
        self.fixupsRodata = self.RE.getFixupsRodata()
        self.fixupsData = self.RE.getFixupsData()
        self.fixupsDataRel = self.RE.getFixupsDataRel()
        self.fixupsInitArray = self.RE.getFixupsInitArray()
        self.fixupsFiniArray = self.RE.getFixupsFiniArray() 
        self.dataLayout = self.RE.getDataLayoutData()
        self.fixupsInit = self.RE.getFixupsINIT()
        self.hasRandSection = hasRandSection

        self.fmt = {FMT.CHAR: "<b", FMT.UCHAR: "<B",
                    FMT.SHORT: "<h", FMT.USHORT: "H",
                    FMT.INT: "<i", FMT.UINT: "<I",
                    FMT.LONG: "<q", FMT.ULONG: "<Q"}
        self.updatedSections = list()

        self.origBin = self.EP.bin  # Original Binary Dump
        self.instBin = b""           # Instrumented Binary

        # Padding-aware delete-mode layout state.
        # self._wjw_shift_va = None  # wjw-mod 2026-07-06 original attribute renamed
        # self._wjw_text_tail_padding = 0  # wjw-mod 2026-07-06 original attribute renamed
        # self._wjw_text_file_end = None  # wjw-mod 2026-07-06 original attribute renamed
        # self._wjw_text_va_end = None  # wjw-mod 2026-07-06 original attribute renamed
        self._delete_shift_va = None  # wjw-add 2026-07-06
        self._text_tail_padding = 0  # wjw-add 2026-07-06
        self._text_file_end = None  # wjw-add 2026-07-06
        self._text_va_end = None  # wjw-add 2026-07-06

        # Define a simple function for packing/unpacking
        self.PK  = lambda f, val: struct.pack(self.fmt[f], val)
        self.UPK = lambda f, val: struct.unpack(self.fmt[f], val)[0]

        # Collect fruitful information during building process
        self.memo = self.RE.getReport()

    def getFormat(self, sz):
        """ Return formats for fixup reference size only """
        if sz == 1: return self.fmt[FMT.CHAR]
        if sz == 2: return self.fmt[FMT.SHORT]
        if sz == 4: return self.fmt[FMT.INT]
        if sz == 8: return self.fmt[FMT.LONG]

    def checkOrigLayout(self):
        """
        Analyze the section layout of the given binary
        :return:
        """
        ELF = self.EP.elf
        elfInfo = ELF._parse_elf_header()

        sections = []
        totalSec = ELF.num_sections()

        for i in range(1, totalSec):
            sec = ELF.get_section(i)
            s = unit.Section()
            s.idx = i
            s.name = sec.name

            # The following sections only exist in the process memory space
            if s.name == C.SEC_TM_CLONE or s.name == C.SEC_BSS:
                continue

            s.sz = sec['sh_size']
            s.va = sec['sh_addr']
            s.sectionStart = sec['sh_offset']
            s.sectionEnd = s.sectionStart + s.sz

            sections.append(s)

        # The file layout of the section might not match the memory layout
        self.updatedSections = sorted(sections, key=lambda s: s.sectionStart)
        self.updatedSections[-1].fileOffsetEnd = elfInfo['e_shoff']

        for i in range(len(self.updatedSections)-1):
            self.updatedSections[i].next = self.updatedSections[i+1]
            if self.updatedSections[i].sectionEnd < self.updatedSections[i+1].sectionStart:
                self.updatedSections[i].fileOffsetEnd = self.updatedSections[i+1].sectionStart
            else:
                self.updatedSections[i].fileOffsetEnd = self.updatedSections[i].sectionEnd


    # ------------------------------------------------------------
    # Original helper functions before neutral renaming kept for reference.  # wjw-mod 2026-07-06
    # ------------------------------------------------------------
#     def _wjw_gcd(self, a, b):  # wjw-add 2026-07-06
#         while b:
#             a, b = b, a % b
#         return abs(a)
# 
#     def _wjw_lcm(self, a, b):  # wjw-add 2026-07-06
#         if a <= 0:
#             return b
#         if b <= 0:
#             return a
#         return abs(a // self._wjw_gcd(a, b) * b)
# 
#     def _wjw_compute_post_text_layout_alignment(self, text_file_end, text_va_end, max_align=64):  # wjw-add 2026-07-06
#         """
#         Compute a conservative alignment modulus for sections after .text.
# 
#         The delete-mode writer keeps the current compacted-layout model and adds
#         tail padding to .text so that the net shift of later sections preserves
#         their sh_addralign constraints.  We cap very large alignments because
#         page-level PT_LOAD alignment is governed by p_offset/p_vaddr congruence,
#         not by requiring deletion size to be a page multiple.
#         """
#         ELF = self.EP.elf
#         align = 1
# 
#         try:
#             for i in range(1, ELF.num_sections()):
#                 sec = ELF.get_section(i)
#                 sh_size = int(sec['sh_size'])
#                 if sh_size <= 0:
#                     continue
# 
#                 sh_addralign = int(sec['sh_addralign'] or 1)
#                 if sh_addralign <= 1:
#                     continue
# 
#                 # Use only reasonable section-level alignments.  Large page
#                 # alignments would over-constrain code deletion and are handled
#                 # by preserving p_vaddr/p_offset congruence.
#                 if sh_addralign > max_align:
#                     continue
# 
#                 sh_type = sec['sh_type']
#                 sh_flags = int(sec['sh_flags'])
#                 sh_offset = int(sec['sh_offset'])
#                 sh_addr = int(sec['sh_addr'])
# 
#                 affected = False
# 
#                 if sh_type != 'SHT_NOBITS' and sh_offset >= text_file_end:
#                     affected = True
# 
#                 # SHF_ALLOC == 0x2.
#                 if (sh_flags & 0x2) and sh_addr >= text_va_end:
#                     affected = True
# 
#                 if affected:
#                     align = self._wjw_lcm(align, sh_addralign)
#         except Exception as e:
#             logging.warning("[wjw-align] failed to compute section alignment, fallback to 32: %s", str(e))
#             align = max(align, 32)
# 
#         # SHT / common x86-64 data alignment safety floor.
#         align = self._wjw_lcm(align, 8)
#         align = self._wjw_lcm(align, 16)
#         align = self._wjw_lcm(align, 32)
# 
#         if align > max_align:
#             align = max_align
# 
#         logging.info("[wjw-align] post-.text layout alignment modulus: %d", align)
#         return max(1, align)
# 
#     def _wjw_is_address_like_value(self, val):  # wjw-add 2026-07-06
#         try:
#             return val is not None and int(val) != 0 and self._is_mapped_va(int(val))
#         except Exception:
#             return False
# 
#     # ------------------------------------------------------------
#     # Original _wjw_compute_fixup_new_ref_val kept for reference.  # wjw-mod 2026-07-06 fix10
#     # ------------------------------------------------------------
# #     def _wjw_compute_fixup_new_ref_val(self, FI, fallback_val):  # wjw-add 2026-07-06  # wjw-mod 2026-07-06 fix10 original kept commented
# #         """
# #         Recompute a fixup value using the final binaryBuilder VA mapping.
# #
# #         shrinkEngine computes FI.newRefVal before binaryBuilder adds tail padding
# #         to preserve layout alignment.  If a fixup targets a mapped VA after
# #         .text, that padding changes the final target address.  This helper keeps
# #         code/data fixups consistent with the final emitted ELF layout.
# #         """
# #         shift_va = getattr(self, '_wjw_shift_va', None)
# #         if shift_va is None:
# #             return fallback_val
# #
# #         if not hasattr(FI, 'refTo'):
# #             return fallback_val
# #
# #         try:
# #             old_ref = int(FI.refTo)
# #         except Exception:
# #             return fallback_val
# #
# #         if not self._wjw_is_address_like_value(old_ref):
# #             return fallback_val
# #
# #         new_ref = shift_va(old_ref)
# #         if new_ref is None:
# #             raise RuntimeError(
# #                 "[wjw-fixup] fixup target falls into deleted range: refTo=0x%x" % old_ref
# #             )
# #
# #         is_rela = bool(getattr(FI, 'isRela', False))
# #         if is_rela:
# #             old_src = int(getattr(FI, 'VA', 0))
# #             new_src = shift_va(old_src)
# #             if new_src is None:
# #                 raise RuntimeError(
# #                     "[wjw-fixup] fixup source falls into deleted range: VA=0x%x" % old_src
# #                 )
# #             return new_ref - new_src - int(FI.derefSz)
# #
# #         return new_ref
# #
# #     # ------------------------------------------------------------
# #     # Original patchCodeSection kept for reference.  # wjw-mod 2026-07-06
# #     # ------------------------------------------------------------
# # #     def patchCodeSection(self, sectionChunk):  # wjw-mod 2026-07-06 original kept commented
# # #         """
# # #         Patches all collected fixups in .text section
# # #         :param sectionChunk:
# # #         :return:
# # #         """
# # #         # textBar = util.ProgressBar(len(self.randomizedBBContainer))
# # #
# # #         # ------------------------------------------------------------
# # #         # Step 0) shrink 区域边界（原始 .text 布局里的 begin/end）
# # #         # ------------------------------------------------------------
# # #         textSection = sectionChunk
# # #
# # #         shrink_begin = self.EI.shrinkObjStartFromText
# # #         shrink_end   = self.EI.shrinkObjStartFromText + self.EI.shrinkedObjSize
# # #
# # #         # test-for-find-bug
# # #         text_emit_start = len(self.instBin)
# # #
# # #         logging.info(
# # #             "[TEXT-DEBUG] text_size=0x%x shrink_begin=0x%x shrink_end=0x%x prefix=0x%x tail=0x%x",
# # #             len(textSection),
# # #             shrink_begin,
# # #             shrink_end,
# # #             shrink_begin,
# # #             len(textSection) - shrink_end
# # #         )
# # #         # end
# # #
# # #         # delete 模式：拼 keptBB（按原始顺序最稳）
# # #         kept = sorted(self.keptBBContainer, key=lambda b: b.offsetFromSection)
# # #         textBar = util.ProgressBar(len(kept))
# # #
# # #         # ------------------------------------------------------------
# # #         # helper: 在 [start,end) 区间内，按 fixup.offset 进行 “copy + patch”
# # #         #   - copy 原始字节：textSection[pos:FI.offset]
# # #         #   - patch fixup：struct.pack(derefSz, FI.newRefVal)
# # #         #   - copy 尾巴：textSection[pos:end]
# # #         #
# # #         # 重要：这里使用的是“旧布局里的 offset”来从 textSection 取源字节；
# # #         #       输出布局因为你顺序写 instBin，会自动前移填洞，所以不需要依赖 FI.newOffset。
# # #         # ------------------------------------------------------------
# # #         def emit_region_with_fixups(text_bytes, start, end, fixups, tag):
# # #             if start >= end:
# # #                 return
# # #
# # #             # 只取落在该区间的 fixup
# # #             rel = []
# # #             for FI in fixups:
# # #                 if start <= FI.offset < end:
# # #                     rel.append(FI)
# # #
# # #             if not rel:
# # #                 self.instBin += textSection[start:end]
# # #                 return
# # #
# # #             rel.sort(key=lambda x: x.offset)
# # #
# # #             pos = start
# # #             for FI in rel:
# # #                 # copy 非-fixup字节
# # #                 self.instBin += text_bytes[pos:FI.offset]
# # #
# # #                 # patch fixup（直接用引擎计算好的 newRefVal）
# # #                 if getattr(FI, "newRefVal", None) is None:
# # #                     # 这类情况按你的语义通常是 bug：引擎没算出来
# # #                     logging.warning("[%s] fixup has no newRefVal, keep original bytes @off=0x%x", tag, FI.offset)
# # #                     self.instBin += textSection[FI.offset:FI.offset + FI.derefSz]
# # #                 else:
# # #                     try:
# # #                         self.instBin += struct.pack(self.getFormat(FI.derefSz), FI.newRefVal)
# # #                     except struct.error:
# # #                         logging.critical("[%s] struct.pack failed: derefSz=%d newRefVal=%s at off=0x%x VA=0x%x",
# # #                                         tag, FI.derefSz, str(FI.newRefVal), FI.offset, getattr(FI, "VA", 0))
# # #                         sys.exit(1)
# # #
# # #                 pos = FI.offset + FI.derefSz
# # #
# # #             # copy 尾巴
# # #             self.instBin += text_bytes[pos:end]
# # #
# # #         # ------------------------------------------------------------
# # #         # Step 1) prefix：输出 [0, shrink_begin) 并处理 prefix_orphans
# # #         # ------------------------------------------------------------
# # #         # 你的 fixupsOrphan 覆盖了 prefix 和 tail，所以这里直接给它全部，emit_region_with_fixups 会过滤区间
# # #         before_prefix = len(self.instBin)
# # #         emit_region_with_fixups(textSection, 0, shrink_begin, self.fixupsOrphan, tag="OrphanPrefix")
# # #         after_prefix = len(self.instBin)
# # #         logging.info(
# # #             "[TEXT-DEBUG] OrphanPrefix emitted=0x%x expected=0x%x",
# # #             after_prefix - before_prefix,
# # #             shrink_begin
# # #         )
# # #
# # #         if after_prefix - before_prefix != shrink_begin:
# # #             raise RuntimeError(
# # #                 "[TEXT-DEBUG] OrphanPrefix size mismatch: expected=0x%x actual=0x%x"
# # #                 % (shrink_begin, after_prefix - before_prefix)
# # #             )
# # #
# # #         # ------------------------------------------------------------
# # #         # Step 2) shrink 区域：只拼 keptBB（删除洞 => 不写 deletedBB）
# # #         #   - BB 内 fixup：用 BBL.Fixups（这些属于 fixupsInText 那套）
# # #         #   - patch 位置用 (FI.offset - BBL.offsetFromSection) 最稳
# # #         # ------------------------------------------------------------
# # #         before_bbls = len(self.instBin)
# # #         for BBL in kept:
# # #             secOff = BBL.offsetFromSection
# # #             bbl_bytes = textSection[secOff: secOff + BBL.size]
# # #
# # #             def dump_hex(tag, base_off, data, width=16):
# # #                 for i in range(0, len(data), width):
# # #                     chunk = data[i:i+width]
# # #                     hexs = " ".join(f"{b:02x}" for b in chunk)
# # #                     logging.info(
# # #                         "%s [0x%06x] %s",
# # #                         tag,
# # #                         base_off + i,
# # #                         hexs
# # #                     )
# # #
# # #             # fixup 在 BBL 内的位置 -> (derefSz, newRefVal)
# # #             fixups_in_bb = {}
# # #             for FI in getattr(BBL, "Fixups", []):
# # #                 off_in_bb = FI.offset - secOff  # 用 offset 而不是 VA，避免 base/段映射问题
# # #
# # #                 # 越界就跳过并告警（说明 fixup/BB 归属关系不一致）
# # #                 if off_in_bb < 0 or off_in_bb + FI.derefSz > len(bbl_bytes):
# # #                     logging.warning("[TextBB] fixup out of BBL range: FI.off=0x%x BBL.off=0x%x BBL.size=%d",
# # #                                     FI.offset, secOff, BBL.size)
# # #                     continue
# # #
# # #                 if getattr(FI, "newRefVal", None) is None:
# # #                     logging.warning("[TextBB] fixup has no newRefVal, keep original: off=0x%x", FI.offset)
# # #                     # 这里不放入 fixups_in_bb，意味着保持原字节
# # #                     continue
# # #
# # #                 fixups_in_bb[off_in_bb] = (FI.derefSz, FI.newRefVal)
# # #
# # #             patched_bbl = bytearray()
# # #
# # #             pos = 0
# # #             for off in sorted(fixups_in_bb.keys()):
# # #                 patched_bbl += bbl_bytes[pos:off]
# # #                 self.instBin += bbl_bytes[pos:off]
# # #                 refSz, refVal = fixups_in_bb[off]
# # #                 try:
# # #                     patched_bbl += struct.pack(self.getFormat(refSz), refVal)
# # #                     self.instBin += struct.pack(self.getFormat(refSz), refVal)
# # #                 except struct.error:
# # #                     logging.critical("[TextBB] struct.pack failed: derefSz=%d newRefVal=%s BBL.off=0x%x bbOff=0x%x",
# # #                                     refSz, str(refVal), secOff, off)
# # #                     sys.exit(1)
# # #                 pos = off + refSz
# # #
# # #             patched_bbl += bbl_bytes[pos:]
# # #             self.instBin += bbl_bytes[pos:]
# # #
# # #             logging.info("==== BBL DUMP (secOff=0x%x size=0x%x) ====", secOff, BBL.size)
# # #             logging.info("---- ORIG ----")
# # #             dump_hex("ORIG", secOff, bbl_bytes)
# # #             logging.info("---- PATCHED ----")
# # #             dump_hex("NEW ", secOff, patched_bbl)
# # #             textBar += 1
# # #
# # #         textBar.finish()
# # #         after_bbls = len(self.instBin)
# # #         expected_kept = sum(BBL.size for BBL in kept)
# # #
# # #         logging.info(
# # #             "[TEXT-DEBUG] KeptBBs emitted=0x%x expected=0x%x kept_count=%d",
# # #             after_bbls - before_bbls,
# # #             expected_kept,
# # #             len(kept)
# # #         )
# # #
# # #         if after_bbls - before_bbls != expected_kept:
# # #             raise RuntimeError(
# # #                 "[TEXT-DEBUG] KeptBBs size mismatch: expected=0x%x actual=0x%x"
# # #                 % (expected_kept, after_bbls - before_bbls)
# # #             )
# # #
# # #         # ------------------------------------------------------------
# # #         # Step 3) tail：输出 [shrink_end, end) 并处理 tail_orphans
# # #         #   - 直接 append 原始 tail，输出端自然前移填洞
# # #         # ------------------------------------------------------------
# # #         before_tail = len(self.instBin)
# # #
# # #         emit_region_with_fixups(textSection, shrink_end, len(textSection), self.fixupsOrphan, tag="OrphanTail")
# # #
# # #         after_tail = len(self.instBin)
# # #
# # #         expected_tail = len(textSection) - shrink_end
# # #
# # #         logging.info(
# # #             "[TEXT-DEBUG] OrphanTail emitted=0x%x expected=0x%x",
# # #             after_tail - before_tail,
# # #             expected_tail
# # #         )
# # #
# # #         if after_tail - before_tail != expected_tail:
# # #             raise RuntimeError(
# # #                 "[TEXT-DEBUG] OrphanTail size mismatch: expected=0x%x actual=0x%x"
# # #                 % (expected_tail, after_tail - before_tail)
# # #             )
# # #
# # #         logging.info(
# # #             "[TEXT-DEBUG] TOTAL emitted=0x%x",
# # #             after_tail - text_emit_start
# # #         )
# # #
# # #
# # #         # Fixme: Would be better if fixup could be updated at updateFixupRefs() of reorderEngine
# # #         def updateRemainingFixups(FI, kind):
# # #             if FI.refBB:
# # #                 self.instBin += textSection[pos:FI.offset]
# # #                 if not FI.isRela:  # Absolute value
# # #                     FI.newRefVal = FI.newRefTo = FI.refBB.newVA
# # #                 else:  # Relative value
# # #                     FI.newRefTo = FI.refBB.newVA
# # #                     FI.newRefVal = FI.newRefTo - FI.VA - FI.derefSz
# # #                 self.instBin += struct.pack(self.getFormat(FI.derefSz), FI.newRefVal)
# # #                 logging.debug("[%s Fixup] 0x%x->0x%x@0x%x (BBVA: 0x%x->0x%x)" %
# # #                              (kind, FI.derefVal, FI.newRefVal, FI.VA, FI.refBB.VA, FI.refBB.newVA))
# # #
# # #             else:
# # #                 self.instBin += textSection[pos:FI.offset + FI.derefSz]
# # #                 logging.debug("[%s Fixup] Not updated: 0x%x (%s)" % (kind, FI.derefVal, FI.target))
# # #
# # #
# #
# #     # ------------------------------------------------------------
# #     # Previous patchCodeSection kept for reference.  # wjw-mod 2026-07-06 fix3
# #     # ------------------------------------------------------------
# # #     def patchCodeSection(self, sectionChunk):  # wjw-mod 2026-07-06  # wjw-mod 2026-07-06 fix3 original kept commented
# # #         """
# # #         Patches all collected fixups in .text section
# # #         :param sectionChunk:
# # #         :return:
# # #         """
# # #         # textBar = util.ProgressBar(len(self.randomizedBBContainer))
# # #
# # #         # ------------------------------------------------------------
# # #         # Step 0) shrink 区域边界（原始 .text 布局里的 begin/end）
# # #         # ------------------------------------------------------------
# # #         textSection = sectionChunk
# # #
# # #         shrink_begin = self.EI.shrinkObjStartFromText
# # #         shrink_end   = self.EI.shrinkObjStartFromText + self.EI.shrinkedObjSize
# # #
# # #         # test-for-find-bug
# # #         text_emit_start = len(self.instBin)
# # #
# # #         logging.info(
# # #             "[TEXT-DEBUG] text_size=0x%x shrink_begin=0x%x shrink_end=0x%x prefix=0x%x tail=0x%x",
# # #             len(textSection),
# # #             shrink_begin,
# # #             shrink_end,
# # #             shrink_begin,
# # #             len(textSection) - shrink_end
# # #         )
# # #         # end
# # #
# # #         # delete 模式：拼 keptBB（按原始顺序最稳）
# # #         kept = sorted(self.keptBBContainer, key=lambda b: b.offsetFromSection)
# # #         textBar = util.ProgressBar(len(kept))
# # #
# # #         # ------------------------------------------------------------
# # #         # helper: 在 [start,end) 区间内，按 fixup.offset 进行 “copy + patch”
# # #         #   - copy 原始字节：textSection[pos:FI.offset]
# # #         #   - patch fixup：struct.pack(derefSz, FI.newRefVal)
# # #         #   - copy 尾巴：textSection[pos:end]
# # #         #
# # #         # 重要：这里使用的是“旧布局里的 offset”来从 textSection 取源字节；
# # #         #       输出布局因为你顺序写 instBin，会自动前移填洞，所以不需要依赖 FI.newOffset。
# # #         # ------------------------------------------------------------
# # #         def emit_region_with_fixups(text_bytes, start, end, fixups, tag):
# # #             if start >= end:
# # #                 return
# # #
# # #             # 只取落在该区间的 fixup
# # #             rel = []
# # #             for FI in fixups:
# # #                 if start <= FI.offset < end:
# # #                     rel.append(FI)
# # #
# # #             if not rel:
# # #                 self.instBin += textSection[start:end]
# # #                 return
# # #
# # #             rel.sort(key=lambda x: x.offset)
# # #
# # #             pos = start
# # #             for FI in rel:
# # #                 # copy 非-fixup字节
# # #                 self.instBin += text_bytes[pos:FI.offset]
# # #
# # #                 # patch fixup（直接用引擎计算好的 newRefVal）
# # #                 if getattr(FI, "newRefVal", None) is None:
# # #                     # 这类情况按你的语义通常是 bug：引擎没算出来
# # #                     logging.warning("[%s] fixup has no newRefVal, keep original bytes @off=0x%x", tag, FI.offset)
# # #                     self.instBin += textSection[FI.offset:FI.offset + FI.derefSz]
# # #                 else:
# # #                     try:
# # #                         newRefVal = self._wjw_compute_fixup_new_ref_val(FI, FI.newRefVal)
# # #                         self.instBin += struct.pack(self.getFormat(FI.derefSz), newRefVal)
# # #                     except struct.error:
# # #                         logging.critical("[%s] struct.pack failed: derefSz=%d newRefVal=%s at off=0x%x VA=0x%x",
# # #                                         tag, FI.derefSz, str(FI.newRefVal), FI.offset, getattr(FI, "VA", 0))
# # #                         sys.exit(1)
# # #
# # #                 pos = FI.offset + FI.derefSz
# # #
# # #             # copy 尾巴
# # #             self.instBin += text_bytes[pos:end]
# # #
# # #         # ------------------------------------------------------------
# # #         # Step 1) prefix：输出 [0, shrink_begin) 并处理 prefix_orphans
# # #         # ------------------------------------------------------------
# # #         # 你的 fixupsOrphan 覆盖了 prefix 和 tail，所以这里直接给它全部，emit_region_with_fixups 会过滤区间
# # #         before_prefix = len(self.instBin)
# # #         emit_region_with_fixups(textSection, 0, shrink_begin, self.fixupsOrphan, tag="OrphanPrefix")
# # #         after_prefix = len(self.instBin)
# # #         logging.info(
# # #             "[TEXT-DEBUG] OrphanPrefix emitted=0x%x expected=0x%x",
# # #             after_prefix - before_prefix,
# # #             shrink_begin
# # #         )
# # #
# # #         if after_prefix - before_prefix != shrink_begin:
# # #             raise RuntimeError(
# # #                 "[TEXT-DEBUG] OrphanPrefix size mismatch: expected=0x%x actual=0x%x"
# # #                 % (shrink_begin, after_prefix - before_prefix)
# # #             )
# # #
# # #         # ------------------------------------------------------------
# # #         # Step 2) shrink 区域：只拼 keptBB（删除洞 => 不写 deletedBB）
# # #         #   - BB 内 fixup：用 BBL.Fixups（这些属于 fixupsInText 那套）
# # #         #   - patch 位置用 (FI.offset - BBL.offsetFromSection) 最稳
# # #         # ------------------------------------------------------------
# # #         before_bbls = len(self.instBin)
# # #         for BBL in kept:
# # #             secOff = BBL.offsetFromSection
# # #             bbl_bytes = textSection[secOff: secOff + BBL.size]
# # #
# # #             def dump_hex(tag, base_off, data, width=16):
# # #                 for i in range(0, len(data), width):
# # #                     chunk = data[i:i+width]
# # #                     hexs = " ".join(f"{b:02x}" for b in chunk)
# # #                     logging.info(
# # #                         "%s [0x%06x] %s",
# # #                         tag,
# # #                         base_off + i,
# # #                         hexs
# # #                     )
# # #
# # #             # fixup 在 BBL 内的位置 -> (derefSz, newRefVal)
# # #             fixups_in_bb = {}
# # #             for FI in getattr(BBL, "Fixups", []):
# # #                 off_in_bb = FI.offset - secOff  # 用 offset 而不是 VA，避免 base/段映射问题
# # #
# # #                 # 越界就跳过并告警（说明 fixup/BB 归属关系不一致）
# # #                 if off_in_bb < 0 or off_in_bb + FI.derefSz > len(bbl_bytes):
# # #                     logging.warning("[TextBB] fixup out of BBL range: FI.off=0x%x BBL.off=0x%x BBL.size=%d",
# # #                                     FI.offset, secOff, BBL.size)
# # #                     continue
# # #
# # #                 if getattr(FI, "newRefVal", None) is None:
# # #                     logging.warning("[TextBB] fixup has no newRefVal, keep original: off=0x%x", FI.offset)
# # #                     # 这里不放入 fixups_in_bb，意味着保持原字节
# # #                     continue
# # #
# # #                 newRefVal = self._wjw_compute_fixup_new_ref_val(FI, FI.newRefVal)
# # #                 fixups_in_bb[off_in_bb] = (FI.derefSz, newRefVal)
# # #
# # #             patched_bbl = bytearray()
# # #
# # #             pos = 0
# # #             for off in sorted(fixups_in_bb.keys()):
# # #                 patched_bbl += bbl_bytes[pos:off]
# # #                 self.instBin += bbl_bytes[pos:off]
# # #                 refSz, refVal = fixups_in_bb[off]
# # #                 try:
# # #                     patched_bbl += struct.pack(self.getFormat(refSz), refVal)
# # #                     self.instBin += struct.pack(self.getFormat(refSz), refVal)
# # #                 except struct.error:
# # #                     logging.critical("[TextBB] struct.pack failed: derefSz=%d newRefVal=%s BBL.off=0x%x bbOff=0x%x",
# # #                                     refSz, str(refVal), secOff, off)
# # #                     sys.exit(1)
# # #                 pos = off + refSz
# # #
# # #             patched_bbl += bbl_bytes[pos:]
# # #             self.instBin += bbl_bytes[pos:]
# # #
# # #             logging.info("==== BBL DUMP (secOff=0x%x size=0x%x) ====", secOff, BBL.size)
# # #             logging.info("---- ORIG ----")
# # #             dump_hex("ORIG", secOff, bbl_bytes)
# # #             logging.info("---- PATCHED ----")
# # #             dump_hex("NEW ", secOff, patched_bbl)
# # #             textBar += 1
# # #
# # #         textBar.finish()
# # #         after_bbls = len(self.instBin)
# # #         expected_kept = sum(BBL.size for BBL in kept)
# # #
# # #         logging.info(
# # #             "[TEXT-DEBUG] KeptBBs emitted=0x%x expected=0x%x kept_count=%d",
# # #             after_bbls - before_bbls,
# # #             expected_kept,
# # #             len(kept)
# # #         )
# # #
# # #         if after_bbls - before_bbls != expected_kept:
# # #             raise RuntimeError(
# # #                 "[TEXT-DEBUG] KeptBBs size mismatch: expected=0x%x actual=0x%x"
# # #                 % (expected_kept, after_bbls - before_bbls)
# # #             )
# # #
# # #         # ------------------------------------------------------------
# # #         # Step 3) tail：输出 [shrink_end, end) 并处理 tail_orphans
# # #         #   - 直接 append 原始 tail，输出端自然前移填洞
# # #         # ------------------------------------------------------------
# # #         before_tail = len(self.instBin)
# # #
# # #         emit_region_with_fixups(textSection, shrink_end, len(textSection), self.fixupsOrphan, tag="OrphanTail")
# # #
# # #         after_tail = len(self.instBin)
# # #
# # #         expected_tail = len(textSection) - shrink_end
# # #
# # #         logging.info(
# # #             "[TEXT-DEBUG] OrphanTail emitted=0x%x expected=0x%x",
# # #             after_tail - before_tail,
# # #             expected_tail
# # #         )
# # #
# # #         if after_tail - before_tail != expected_tail:
# # #             raise RuntimeError(
# # #                 "[TEXT-DEBUG] OrphanTail size mismatch: expected=0x%x actual=0x%x"
# # #                 % (expected_tail, after_tail - before_tail)
# # #             )
# # #
# # #         logging.info(
# # #             "[TEXT-DEBUG] TOTAL emitted=0x%x",
# # #             after_tail - text_emit_start
# # #         )
# # #
# # #
# # #         # Fixme: Would be better if fixup could be updated at updateFixupRefs() of reorderEngine
# # #         def updateRemainingFixups(FI, kind):
# # #             if FI.refBB:
# # #                 self.instBin += textSection[pos:FI.offset]
# # #                 if not FI.isRela:  # Absolute value
# # #                     FI.newRefVal = FI.newRefTo = FI.refBB.newVA
# # #                 else:  # Relative value
# # #                     FI.newRefTo = FI.refBB.newVA
# # #                     FI.newRefVal = FI.newRefTo - FI.VA - FI.derefSz
# # #                 self.instBin += struct.pack(self.getFormat(FI.derefSz), FI.newRefVal)
# # #                 logging.debug("[%s Fixup] 0x%x->0x%x@0x%x (BBVA: 0x%x->0x%x)" %
# # #                              (kind, FI.derefVal, FI.newRefVal, FI.VA, FI.refBB.VA, FI.refBB.newVA))
# # #
# # #             else:
# # #                 self.instBin += textSection[pos:FI.offset + FI.derefSz]
# # #                 logging.debug("[%s Fixup] Not updated: 0x%x (%s)" % (kind, FI.derefVal, FI.target))
# # #
# # #
# # #     # ------------------------------------------------------------
# # #     # Original patchDataSection kept for reference.  # wjw-mod 2026-07-06
# # #     # ------------------------------------------------------------
# # # #     def patchDataSection(self, sectionChunk, fixups):  # wjw-mod 2026-07-06 original kept commented
# # # #         """
# # # #         Patches all collected fixups in .rodata/.data/.data.rel.ro section
# # # #         :param sectionChunk:
# # # #         :param fixups:
# # # #         :return:
# # # #         """
# # # #
# # # #         # Step 1) Check if any fixupData exists
# # # #         if fixups:
# # # #             dataBar = util.ProgressBar(len(fixups))
# # # #             fixups = sorted(fixups, key=lambda F: F.offset)
# # # #
# # # #         # Step 2) Initialize the first fixup offset in the section
# # # #         pos = fixups[0].offset if fixups else 0
# # # #
# # # #         # Step 3) Copy all data until the first fixup appears if any
# # # #         self.instBin += sectionChunk[:pos]
# # # #
# # # #         # Step 4) The fixups to be patched might not be continuous
# # # #         #         Hence take care of non-fixup data during updates
# # # #         if fixups:
# # # #             for i, FI in enumerate(fixups):
# # # #                 # newRefVals are already computed from performReorder()
# # # #                 refSz, newRefVal = FI.derefSz, FI.newRefVal
# # # #                 self.instBin += struct.pack(self.getFormat(refSz), newRefVal)
# # # #                 pos += refSz
# # # #                 if i < len(fixups) - 1 and fixups[i + 1].offset > pos:
# # # #                     nextFixupOffset = fixups[i + 1].offset
# # # #                     self.instBin += sectionChunk[pos:nextFixupOffset]
# # # #                     pos = nextFixupOffset
# # # #                 dataBar += 1
# # # #             dataBar.finish()
# # # #
# # # #         # Step 5) The last remaining data to maintain intact if any
# # # #         self.instBin += sectionChunk[pos:]
# # # #
# # #
# #
# #     # ------------------------------------------------------------
# #     # Original patchCodeSection kept for reference.  # wjw-mod 2026-07-06 fix7
# #     # ------------------------------------------------------------
# # #     def patchCodeSection(self, sectionChunk):  # wjw-mod 2026-07-06 fix4  # wjw-mod 2026-07-06 fix7 original kept commented
# # #         """
# # #         Patch .text in delete mode using a unified text-fixup view.
# # #
# # #         Fix3:
# # #         - Prefix/tail must not be patched only with fixupsOrphan.
# # #         - Kept-BB regions must not rely only on BBL.Fixups.
# # #         - All emitted .text regions are patched from the union of:
# # #           self.fixupsInText, self.fixupsOrphan, self.fixupsSpecial, and BBL.Fixups.
# # #         - Address-like fixups are recomputed with the final padding-aware VA map.
# # #         """
# # #         textSection = sectionChunk
# # #
# # #         shrink_begin = self.EI.shrinkObjStartFromText
# # #         shrink_end = self.EI.shrinkObjStartFromText + self.EI.shrinkedObjSize
# # #
# # #         text_emit_start = len(self.instBin)
# # #
# # #         logging.info(
# # #             "[TEXT-DEBUG] text_size=0x%x shrink_begin=0x%x shrink_end=0x%x prefix=0x%x tail=0x%x",
# # #             len(textSection),
# # #             shrink_begin,
# # #             shrink_end,
# # #             shrink_begin,
# # #             len(textSection) - shrink_end,
# # #         )
# # #
# # #         kept = sorted(self.keptBBContainer, key=lambda b: b.offsetFromSection)
# # #         textBar = util.ProgressBar(len(kept))
# # #
# # #         def _fixup_key(FI):  # wjw-add 2026-07-06 fix3
# # #             return (
# # #                 int(getattr(FI, "offset", -1)),
# # #                 int(getattr(FI, "derefSz", 0)),
# # #                 int(getattr(FI, "VA", -1)),
# # #             )
# # #
# # #         def _fixup_score(FI):  # wjw-add 2026-07-06 fix3
# # #             score = 0
# # #             if getattr(FI, "newRefVal", None) is not None:
# # #                 score += 8
# # #             if getattr(FI, "refBB", None) is not None:
# # #                 score += 4
# # #             if hasattr(FI, "refTo") and self._wjw_is_address_like_value(getattr(FI, "refTo", 0)):
# # #                 score += 2
# # #             if getattr(FI, "target", None):
# # #                 score += 1
# # #             return score
# # #
# # #         def collect_all_text_fixups():  # wjw-add 2026-07-06 fix3
# # #             """
# # #             Collect every known .text fixup source.
# # #
# # #             The previous implementation patched prefix/tail with only
# # #             fixupsOrphan and patched kept BBs with only BBL.Fixups.  That misses
# # #             ordinary .text fixups that are not attached to BBL.Fixups or are
# # #             located before shrink_begin, such as C++ global constructor calls.
# # #             """
# # #             candidates = []
# # #
# # #             for attr in ("fixupsInText", "fixupsOrphan", "fixupsSpecial"):
# # #                 for FI in getattr(self, attr, []) or []:
# # #                     candidates.append(FI)
# # #
# # #             for BBL in kept:
# # #                 for FI in getattr(BBL, "Fixups", []) or []:
# # #                     candidates.append(FI)
# # #
# # #             best = {}
# # #             for FI in candidates:
# # #                 try:
# # #                     off = int(getattr(FI, "offset"))
# # #                     deref_sz = int(getattr(FI, "derefSz"))
# # #                 except Exception:
# # #                     continue
# # #
# # #                 if off < 0 or deref_sz <= 0:
# # #                     continue
# # #
# # #                 if off + deref_sz > len(textSection):
# # #                     logging.warning(
# # #                         "[TextFixup] skip out-of-.text fixup: off=0x%x size=%d text_size=0x%x",
# # #                         off,
# # #                         deref_sz,
# # #                         len(textSection),
# # #                     )
# # #                     continue
# # #
# # #                 key = _fixup_key(FI)
# # #                 old = best.get(key)
# # #                 if old is None or _fixup_score(FI) > _fixup_score(old):
# # #                     best[key] = FI
# # #
# # #             out = sorted(best.values(), key=lambda x: (int(x.offset), int(x.derefSz)))
# # #             logging.info("[TEXT-DEBUG] unified text fixups: %d", len(out))
# # #             return out
# # #
# # #         all_text_fixups = collect_all_text_fixups()
# # #
# # #         def get_fixups_for_region(start, end):  # wjw-add 2026-07-06 fix3
# # #             rel = []
# # #             for FI in all_text_fixups:
# # #                 off = int(FI.offset)
# # #                 deref_sz = int(FI.derefSz)
# # #                 if start <= off and off + deref_sz <= end:
# # #                     rel.append(FI)
# # #             rel.sort(key=lambda x: (int(x.offset), int(x.derefSz)))
# # #             return rel
# # #
# # #         def compute_text_fixup_value(FI, tag):  # wjw-add 2026-07-06 fix3
# # #             fallback = getattr(FI, "newRefVal", None)
# # #             newRefVal = self._wjw_compute_fixup_new_ref_val(FI, fallback)
# # #
# # #             if newRefVal is None:
# # #                 # If this is not an address-like fixup and reorderEngine did not
# # #                 # compute a replacement value, preserving original bytes is safer
# # #                 # than inventing a value.  For address-like fixups,
# # #                 # _wjw_compute_fixup_new_ref_val either returns a value or raises.
# # #                 logging.warning(
# # #                     "[%s] fixup has no computed value; keep original bytes: off=0x%x VA=0x%x target=%s",
# # #                     tag,
# # #                     int(getattr(FI, "offset", 0)),
# # #                     int(getattr(FI, "VA", 0)),
# # #                     str(getattr(FI, "target", "")),
# # #                 )
# # #                 return None
# # #
# # #             return newRefVal
# # #
# # #         patch_stats = {  # wjw-add 2026-07-06 fix4
# # #             "patched": 0,
# # #             "unchanged": 0,
# # #             "kept_original": 0,
# # #             "overlap_skipped": 0,
# # #         }
# # #
# # #         def emit_region_with_fixups(start, end, tag):  # wjw-add 2026-07-06 fix3
# # #             if start >= end:
# # #                 return 0
# # #
# # #             rel = get_fixups_for_region(start, end)
# # #             if not rel:
# # #                 self.instBin += textSection[start:end]
# # #                 return end - start
# # #
# # #             pos = start
# # #             emitted = 0
# # #             last_fixup_end = start
# # #
# # #             for FI in rel:
# # #                 off = int(FI.offset)
# # #                 deref_sz = int(FI.derefSz)
# # #
# # #                 if off < pos:
# # #                     patch_stats["overlap_skipped"] += 1  # wjw-add 2026-07-06 fix4
# # #                     # Verbose per-fixup logging is intentionally disabled for benchmark performance.  # wjw-mod 2026-07-06 fix6
# # #                     # Re-enable this block only when debugging individual .text fixups.  # wjw-mod 2026-07-06 fix6
# # #                     # logging.debug(  # wjw-mod 2026-07-06 fix4 original kept commented; wjw-mod 7.1 fix6
# # #                     #     "[%s] overlapping text fixup skipped: off=0x%x pos=0x%x size=%d",
# # #                     #     tag,
# # #                     #     off,
# # #                     #     pos,
# # #                     #     deref_sz,
# # #                     # )
# # #                     continue
# # #
# # #                 self.instBin += textSection[pos:off]
# # #                 emitted += off - pos
# # #
# # #                 newRefVal = compute_text_fixup_value(FI, tag)
# # #                 if newRefVal is None:
# # #                     patch_stats["kept_original"] += 1  # wjw-add 2026-07-06 fix4
# # #                     self.instBin += textSection[off:off + deref_sz]
# # #                 else:
# # #                     try:
# # #                         new_bytes = struct.pack(self.getFormat(deref_sz), newRefVal)
# # #                     except struct.error:
# # #                         logging.critical(
# # #                             "[%s] struct.pack failed: derefSz=%d newRefVal=%s off=0x%x VA=0x%x",
# # #                             tag,
# # #                             deref_sz,
# # #                             str(newRefVal),
# # #                             off,
# # #                             int(getattr(FI, "VA", 0)),
# # #                         )
# # #                         raise
# # #
# # #                     self.instBin += new_bytes
# # #
# # #                     old_bytes = textSection[off:off + deref_sz]
# # #                     if old_bytes != new_bytes:
# # #                         patch_stats["patched"] += 1  # wjw-add 2026-07-06 fix4
# # #                         # Verbose per-fixup logging is intentionally disabled for benchmark performance.  # wjw-mod 2026-07-06 fix6
# # #                         # Re-enable this block only when debugging individual .text fixups.  # wjw-mod 2026-07-06 fix6
# # #                         # logging.debug(  # wjw-mod 2026-07-06 fix4 original kept commented; wjw-mod 7.1 fix6
# # #                         #     "[%s] patch text fixup off=0x%x VA=0x%x size=%d old=%s new=%s target=%s",
# # #                         #     tag,
# # #                         #     off,
# # #                         #     int(getattr(FI, "VA", 0)),
# # #                         #     deref_sz,
# # #                         #     old_bytes.hex(),
# # #                         #     new_bytes.hex(),
# # #                         #     str(getattr(FI, "target", "")),
# # #                         # )
# # #                     else:
# # #                         patch_stats["unchanged"] += 1  # wjw-add 2026-07-06 fix4
# # #
# # #                 emitted += deref_sz
# # #                 pos = off + deref_sz
# # #                 last_fixup_end = pos
# # #
# # #             self.instBin += textSection[pos:end]
# # #             emitted += end - pos
# # #             return emitted
# # #
# # #         # Step 1) prefix: [0, shrink_begin)
# # #         before_prefix = len(self.instBin)
# # #         emitted_prefix = emit_region_with_fixups(0, shrink_begin, tag="TextPrefix")
# # #         after_prefix = len(self.instBin)
# # #
# # #         logging.info(
# # #             "[TEXT-DEBUG] TextPrefix emitted=0x%x expected=0x%x",
# # #             after_prefix - before_prefix,
# # #             shrink_begin,
# # #         )
# # #
# # #         if after_prefix - before_prefix != shrink_begin or emitted_prefix != shrink_begin:
# # #             raise RuntimeError(
# # #                 "[TEXT-DEBUG] TextPrefix size mismatch: expected=0x%x actual=0x%x emitted=0x%x"
# # #                 % (shrink_begin, after_prefix - before_prefix, emitted_prefix)
# # #             )
# # #
# # #         # Step 2) kept BBs in shrink area.
# # #         before_bbls = len(self.instBin)
# # #
# # #         for BBL in kept:
# # #             secOff = int(BBL.offsetFromSection)
# # #             secEnd = secOff + int(BBL.size)
# # #
# # #             if secOff < shrink_begin or secEnd > shrink_end:
# # #                 logging.warning(
# # #                     "[TextBB] kept BB outside shrink object range: [0x%x,0x%x), shrink=[0x%x,0x%x)",
# # #                     secOff,
# # #                     secEnd,
# # #                     shrink_begin,
# # #                     shrink_end,
# # #                 )
# # #
# # #             emitted = emit_region_with_fixups(secOff, secEnd, tag="TextBB")
# # #             if emitted != int(BBL.size):
# # #                 raise RuntimeError(
# # #                     "[TEXT-DEBUG] TextBB size mismatch at off=0x%x: expected=0x%x emitted=0x%x"
# # #                     % (secOff, int(BBL.size), emitted)
# # #                 )
# # #
# # #             textBar += 1
# # #
# # #         textBar.finish()
# # #
# # #         after_bbls = len(self.instBin)
# # #         expected_kept = sum(int(BBL.size) for BBL in kept)
# # #
# # #         logging.info(
# # #             "[TEXT-DEBUG] KeptBBs emitted=0x%x expected=0x%x kept_count=%d",
# # #             after_bbls - before_bbls,
# # #             expected_kept,
# # #             len(kept),
# # #         )
# # #
# # #         if after_bbls - before_bbls != expected_kept:
# # #             raise RuntimeError(
# # #                 "[TEXT-DEBUG] KeptBBs size mismatch: expected=0x%x actual=0x%x"
# # #                 % (expected_kept, after_bbls - before_bbls)
# # #             )
# # #
# # #         # Step 3) tail: [shrink_end, len(.text))
# # #         before_tail = len(self.instBin)
# # #         expected_tail = len(textSection) - shrink_end
# # #         emitted_tail = emit_region_with_fixups(shrink_end, len(textSection), tag="TextTail")
# # #         after_tail = len(self.instBin)
# # #
# # #         logging.info(
# # #             "[TEXT-DEBUG] TextTail emitted=0x%x expected=0x%x",
# # #             after_tail - before_tail,
# # #             expected_tail,
# # #         )
# # #
# # #         if after_tail - before_tail != expected_tail or emitted_tail != expected_tail:
# # #             raise RuntimeError(
# # #                 "[TEXT-DEBUG] TextTail size mismatch: expected=0x%x actual=0x%x emitted=0x%x"
# # #                 % (expected_tail, after_tail - before_tail, emitted_tail)
# # #             )
# # #
# # #         logging.info(  # wjw-add 2026-07-06 fix4
# # #             "[TEXT-DEBUG] text fixup summary: patched=%d unchanged=%d kept_original=%d overlap_skipped=%d",
# # #             patch_stats["patched"],
# # #             patch_stats["unchanged"],
# # #             patch_stats["kept_original"],
# # #             patch_stats["overlap_skipped"],
# # #         )
# # #
# # #         text_tail_padding = int(getattr(self, "_wjw_text_tail_padding", 0) or 0)
# # #         if text_tail_padding:
# # #             logging.info("[wjw-align] append .text tail NOP padding: 0x%x", text_tail_padding)
# # #             self.instBin += b"\x90" * text_tail_padding
# # #
# # #         logging.info(
# # #             "[TEXT-DEBUG] TOTAL emitted=0x%x padding=0x%x final_text_emit=0x%x",
# # #             after_tail - text_emit_start,
# # #             text_tail_padding,
# # #             len(self.instBin) - text_emit_start,
# # #         )
# # #
# #

    def _gcd_int(self, a, b):  # wjw-add 2026-07-06
        while b:
            a, b = b, a % b
        return abs(a)

    def _lcm_int(self, a, b):  # wjw-add 2026-07-06
        if a <= 0:
            return b
        if b <= 0:
            return a
        return abs(a // self._gcd_int(a, b) * b)

    def _compute_post_text_layout_alignment(self, text_file_end, text_va_end, max_align=64):  # wjw-add 2026-07-06
        """
        Compute a conservative alignment modulus for sections after .text.

        The delete-mode writer keeps the current compacted-layout model and adds
        tail padding to .text so that the net shift of later sections preserves
        their sh_addralign constraints.  We cap very large alignments because
        page-level PT_LOAD alignment is governed by p_offset/p_vaddr congruence,
        not by requiring deletion size to be a page multiple.
        """
        ELF = self.EP.elf
        align = 1

        try:
            for i in range(1, ELF.num_sections()):
                sec = ELF.get_section(i)
                sh_size = int(sec['sh_size'])
                if sh_size <= 0:
                    continue

                sh_addralign = int(sec['sh_addralign'] or 1)
                if sh_addralign <= 1:
                    continue

                # Use only reasonable section-level alignments.  Large page
                # alignments would over-constrain code deletion and are handled
                # by preserving p_vaddr/p_offset congruence.
                if sh_addralign > max_align:
                    continue

                sh_type = sec['sh_type']
                sh_flags = int(sec['sh_flags'])
                sh_offset = int(sec['sh_offset'])
                sh_addr = int(sec['sh_addr'])

                affected = False

                if sh_type != 'SHT_NOBITS' and sh_offset >= text_file_end:
                    affected = True

                # SHF_ALLOC == 0x2.
                if (sh_flags & 0x2) and sh_addr >= text_va_end:
                    affected = True

                if affected:
                    align = self._lcm_int(align, sh_addralign)
        except Exception as e:
            logging.warning("[layout-align] failed to compute section alignment, fallback to 32: %s", str(e))
            align = max(align, 32)

        # SHT / common x86-64 data alignment safety floor.
        align = self._lcm_int(align, 8)
        align = self._lcm_int(align, 16)
        align = self._lcm_int(align, 32)

        if align > max_align:
            align = max_align

        logging.info("[layout-align] post-.text layout alignment modulus: %d", align)
        return max(1, align)

    def _is_address_like_value(self, val):  # wjw-add 2026-07-06
        try:
            return val is not None and int(val) != 0 and self._is_mapped_va(int(val))
        except Exception:
            return False

    # ------------------------------------------------------------
    # Original _compute_fixup_new_ref_value kept for reference.  # wjw-mod 2026-07-06 fix10
    # ------------------------------------------------------------
#     def _compute_fixup_new_ref_value(self, FI, fallback_val):  # wjw-add 2026-07-06  # wjw-mod 2026-07-06 fix10 original kept commented
#         """
#         Recompute a fixup value using the final binaryBuilder VA mapping.
#
#         shrinkEngine computes FI.newRefVal before binaryBuilder adds tail padding
#         to preserve layout alignment.  If a fixup targets a mapped VA after
#         .text, that padding changes the final target address.  This helper keeps
#         code/data fixups consistent with the final emitted ELF layout.
#         """
#         shift_va = getattr(self, '_delete_shift_va', None)
#         if shift_va is None:
#             return fallback_val
#
#         if not hasattr(FI, 'refTo'):
#             return fallback_val
#
#         try:
#             old_ref = int(FI.refTo)
#         except Exception:
#             return fallback_val
#
#         if not self._is_address_like_value(old_ref):
#             return fallback_val
#
#         new_ref = shift_va(old_ref)
#         if new_ref is None:
#             raise RuntimeError(
#                 "[fixup] fixup target falls into deleted range: refTo=0x%x" % old_ref
#             )
#
#         is_rela = bool(getattr(FI, 'isRela', False))
#         if is_rela:
#             old_src = int(getattr(FI, 'VA', 0))
#             new_src = shift_va(old_src)
#             if new_src is None:
#                 raise RuntimeError(
#                     "[fixup] fixup source falls into deleted range: VA=0x%x" % old_src
#                 )
#             return new_ref - new_src - int(FI.derefSz)
#
#         return new_ref
#
#     # ------------------------------------------------------------
#     # Original patchCodeSection kept for reference.  # wjw-mod 2026-07-06
#     # ------------------------------------------------------------
# #     def patchCodeSection(self, sectionChunk):  # wjw-mod 2026-07-06 original kept commented
# #         """
# #         Patches all collected fixups in .text section
# #         :param sectionChunk:
# #         :return:
# #         """
# #         # textBar = util.ProgressBar(len(self.randomizedBBContainer))
# #
# #         # ------------------------------------------------------------
# #         # Step 0) shrink 区域边界（原始 .text 布局里的 begin/end）
# #         # ------------------------------------------------------------
# #         textSection = sectionChunk
# #
# #         shrink_begin = self.EI.shrinkObjStartFromText
# #         shrink_end   = self.EI.shrinkObjStartFromText + self.EI.shrinkedObjSize
# #
# #         # test-for-find-bug
# #         text_emit_start = len(self.instBin)
# #
# #         logging.info(
# #             "[TEXT-DEBUG] text_size=0x%x shrink_begin=0x%x shrink_end=0x%x prefix=0x%x tail=0x%x",
# #             len(textSection),
# #             shrink_begin,
# #             shrink_end,
# #             shrink_begin,
# #             len(textSection) - shrink_end
# #         )
# #         # end
# #
# #         # delete 模式：拼 keptBB（按原始顺序最稳）
# #         kept = sorted(self.keptBBContainer, key=lambda b: b.offsetFromSection)
# #         textBar = util.ProgressBar(len(kept))
# #
# #         # ------------------------------------------------------------
# #         # helper: 在 [start,end) 区间内，按 fixup.offset 进行 “copy + patch”
# #         #   - copy 原始字节：textSection[pos:FI.offset]
# #         #   - patch fixup：struct.pack(derefSz, FI.newRefVal)
# #         #   - copy 尾巴：textSection[pos:end]
# #         #
# #         # 重要：这里使用的是“旧布局里的 offset”来从 textSection 取源字节；
# #         #       输出布局因为你顺序写 instBin，会自动前移填洞，所以不需要依赖 FI.newOffset。
# #         # ------------------------------------------------------------
# #         def emit_region_with_fixups(text_bytes, start, end, fixups, tag):
# #             if start >= end:
# #                 return
# #
# #             # 只取落在该区间的 fixup
# #             rel = []
# #             for FI in fixups:
# #                 if start <= FI.offset < end:
# #                     rel.append(FI)
# #
# #             if not rel:
# #                 self.instBin += textSection[start:end]
# #                 return
# #
# #             rel.sort(key=lambda x: x.offset)
# #
# #             pos = start
# #             for FI in rel:
# #                 # copy 非-fixup字节
# #                 self.instBin += text_bytes[pos:FI.offset]
# #
# #                 # patch fixup（直接用引擎计算好的 newRefVal）
# #                 if getattr(FI, "newRefVal", None) is None:
# #                     # 这类情况按你的语义通常是 bug：引擎没算出来
# #                     logging.warning("[%s] fixup has no newRefVal, keep original bytes @off=0x%x", tag, FI.offset)
# #                     self.instBin += textSection[FI.offset:FI.offset + FI.derefSz]
# #                 else:
# #                     try:
# #                         self.instBin += struct.pack(self.getFormat(FI.derefSz), FI.newRefVal)
# #                     except struct.error:
# #                         logging.critical("[%s] struct.pack failed: derefSz=%d newRefVal=%s at off=0x%x VA=0x%x",
# #                                         tag, FI.derefSz, str(FI.newRefVal), FI.offset, getattr(FI, "VA", 0))
# #                         sys.exit(1)
# #
# #                 pos = FI.offset + FI.derefSz
# #
# #             # copy 尾巴
# #             self.instBin += text_bytes[pos:end]
# #
# #         # ------------------------------------------------------------
# #         # Step 1) prefix：输出 [0, shrink_begin) 并处理 prefix_orphans
# #         # ------------------------------------------------------------
# #         # 你的 fixupsOrphan 覆盖了 prefix 和 tail，所以这里直接给它全部，emit_region_with_fixups 会过滤区间
# #         before_prefix = len(self.instBin)
# #         emit_region_with_fixups(textSection, 0, shrink_begin, self.fixupsOrphan, tag="OrphanPrefix")
# #         after_prefix = len(self.instBin)
# #         logging.info(
# #             "[TEXT-DEBUG] OrphanPrefix emitted=0x%x expected=0x%x",
# #             after_prefix - before_prefix,
# #             shrink_begin
# #         )
# #
# #         if after_prefix - before_prefix != shrink_begin:
# #             raise RuntimeError(
# #                 "[TEXT-DEBUG] OrphanPrefix size mismatch: expected=0x%x actual=0x%x"
# #                 % (shrink_begin, after_prefix - before_prefix)
# #             )
# #
# #         # ------------------------------------------------------------
# #         # Step 2) shrink 区域：只拼 keptBB（删除洞 => 不写 deletedBB）
# #         #   - BB 内 fixup：用 BBL.Fixups（这些属于 fixupsInText 那套）
# #         #   - patch 位置用 (FI.offset - BBL.offsetFromSection) 最稳
# #         # ------------------------------------------------------------
# #         before_bbls = len(self.instBin)
# #         for BBL in kept:
# #             secOff = BBL.offsetFromSection
# #             bbl_bytes = textSection[secOff: secOff + BBL.size]
# #
# #             def dump_hex(tag, base_off, data, width=16):
# #                 for i in range(0, len(data), width):
# #                     chunk = data[i:i+width]
# #                     hexs = " ".join(f"{b:02x}" for b in chunk)
# #                     logging.info(
# #                         "%s [0x%06x] %s",
# #                         tag,
# #                         base_off + i,
# #                         hexs
# #                     )
# #
# #             # fixup 在 BBL 内的位置 -> (derefSz, newRefVal)
# #             fixups_in_bb = {}
# #             for FI in getattr(BBL, "Fixups", []):
# #                 off_in_bb = FI.offset - secOff  # 用 offset 而不是 VA，避免 base/段映射问题
# #
# #                 # 越界就跳过并告警（说明 fixup/BB 归属关系不一致）
# #                 if off_in_bb < 0 or off_in_bb + FI.derefSz > len(bbl_bytes):
# #                     logging.warning("[TextBB] fixup out of BBL range: FI.off=0x%x BBL.off=0x%x BBL.size=%d",
# #                                     FI.offset, secOff, BBL.size)
# #                     continue
# #
# #                 if getattr(FI, "newRefVal", None) is None:
# #                     logging.warning("[TextBB] fixup has no newRefVal, keep original: off=0x%x", FI.offset)
# #                     # 这里不放入 fixups_in_bb，意味着保持原字节
# #                     continue
# #
# #                 fixups_in_bb[off_in_bb] = (FI.derefSz, FI.newRefVal)
# #
# #             patched_bbl = bytearray()
# #
# #             pos = 0
# #             for off in sorted(fixups_in_bb.keys()):
# #                 patched_bbl += bbl_bytes[pos:off]
# #                 self.instBin += bbl_bytes[pos:off]
# #                 refSz, refVal = fixups_in_bb[off]
# #                 try:
# #                     patched_bbl += struct.pack(self.getFormat(refSz), refVal)
# #                     self.instBin += struct.pack(self.getFormat(refSz), refVal)
# #                 except struct.error:
# #                     logging.critical("[TextBB] struct.pack failed: derefSz=%d newRefVal=%s BBL.off=0x%x bbOff=0x%x",
# #                                     refSz, str(refVal), secOff, off)
# #                     sys.exit(1)
# #                 pos = off + refSz
# #
# #             patched_bbl += bbl_bytes[pos:]
# #             self.instBin += bbl_bytes[pos:]
# #
# #             logging.info("==== BBL DUMP (secOff=0x%x size=0x%x) ====", secOff, BBL.size)
# #             logging.info("---- ORIG ----")
# #             dump_hex("ORIG", secOff, bbl_bytes)
# #             logging.info("---- PATCHED ----")
# #             dump_hex("NEW ", secOff, patched_bbl)
# #             textBar += 1
# #
# #         textBar.finish()
# #         after_bbls = len(self.instBin)
# #         expected_kept = sum(BBL.size for BBL in kept)
# #
# #         logging.info(
# #             "[TEXT-DEBUG] KeptBBs emitted=0x%x expected=0x%x kept_count=%d",
# #             after_bbls - before_bbls,
# #             expected_kept,
# #             len(kept)
# #         )
# #
# #         if after_bbls - before_bbls != expected_kept:
# #             raise RuntimeError(
# #                 "[TEXT-DEBUG] KeptBBs size mismatch: expected=0x%x actual=0x%x"
# #                 % (expected_kept, after_bbls - before_bbls)
# #             )
# #
# #         # ------------------------------------------------------------
# #         # Step 3) tail：输出 [shrink_end, end) 并处理 tail_orphans
# #         #   - 直接 append 原始 tail，输出端自然前移填洞
# #         # ------------------------------------------------------------
# #         before_tail = len(self.instBin)
# #
# #         emit_region_with_fixups(textSection, shrink_end, len(textSection), self.fixupsOrphan, tag="OrphanTail")
# #
# #         after_tail = len(self.instBin)
# #
# #         expected_tail = len(textSection) - shrink_end
# #
# #         logging.info(
# #             "[TEXT-DEBUG] OrphanTail emitted=0x%x expected=0x%x",
# #             after_tail - before_tail,
# #             expected_tail
# #         )
# #
# #         if after_tail - before_tail != expected_tail:
# #             raise RuntimeError(
# #                 "[TEXT-DEBUG] OrphanTail size mismatch: expected=0x%x actual=0x%x"
# #                 % (expected_tail, after_tail - before_tail)
# #             )
# #
# #         logging.info(
# #             "[TEXT-DEBUG] TOTAL emitted=0x%x",
# #             after_tail - text_emit_start
# #         )
# #
# #
# #         # Fixme: Would be better if fixup could be updated at updateFixupRefs() of reorderEngine
# #         def updateRemainingFixups(FI, kind):
# #             if FI.refBB:
# #                 self.instBin += textSection[pos:FI.offset]
# #                 if not FI.isRela:  # Absolute value
# #                     FI.newRefVal = FI.newRefTo = FI.refBB.newVA
# #                 else:  # Relative value
# #                     FI.newRefTo = FI.refBB.newVA
# #                     FI.newRefVal = FI.newRefTo - FI.VA - FI.derefSz
# #                 self.instBin += struct.pack(self.getFormat(FI.derefSz), FI.newRefVal)
# #                 logging.debug("[%s Fixup] 0x%x->0x%x@0x%x (BBVA: 0x%x->0x%x)" %
# #                              (kind, FI.derefVal, FI.newRefVal, FI.VA, FI.refBB.VA, FI.refBB.newVA))
# #
# #             else:
# #                 self.instBin += textSection[pos:FI.offset + FI.derefSz]
# #                 logging.debug("[%s Fixup] Not updated: 0x%x (%s)" % (kind, FI.derefVal, FI.target))
# #
# #
#
#     # ------------------------------------------------------------
#     # Previous patchCodeSection kept for reference.  # wjw-mod 2026-07-06 fix3
#     # ------------------------------------------------------------
# #     def patchCodeSection(self, sectionChunk):  # wjw-mod 2026-07-06  # wjw-mod 2026-07-06 fix3 original kept commented
# #         """
# #         Patches all collected fixups in .text section
# #         :param sectionChunk:
# #         :return:
# #         """
# #         # textBar = util.ProgressBar(len(self.randomizedBBContainer))
# #
# #         # ------------------------------------------------------------
# #         # Step 0) shrink 区域边界（原始 .text 布局里的 begin/end）
# #         # ------------------------------------------------------------
# #         textSection = sectionChunk
# #
# #         shrink_begin = self.EI.shrinkObjStartFromText
# #         shrink_end   = self.EI.shrinkObjStartFromText + self.EI.shrinkedObjSize
# #
# #         # test-for-find-bug
# #         text_emit_start = len(self.instBin)
# #
# #         logging.info(
# #             "[TEXT-DEBUG] text_size=0x%x shrink_begin=0x%x shrink_end=0x%x prefix=0x%x tail=0x%x",
# #             len(textSection),
# #             shrink_begin,
# #             shrink_end,
# #             shrink_begin,
# #             len(textSection) - shrink_end
# #         )
# #         # end
# #
# #         # delete 模式：拼 keptBB（按原始顺序最稳）
# #         kept = sorted(self.keptBBContainer, key=lambda b: b.offsetFromSection)
# #         textBar = util.ProgressBar(len(kept))
# #
# #         # ------------------------------------------------------------
# #         # helper: 在 [start,end) 区间内，按 fixup.offset 进行 “copy + patch”
# #         #   - copy 原始字节：textSection[pos:FI.offset]
# #         #   - patch fixup：struct.pack(derefSz, FI.newRefVal)
# #         #   - copy 尾巴：textSection[pos:end]
# #         #
# #         # 重要：这里使用的是“旧布局里的 offset”来从 textSection 取源字节；
# #         #       输出布局因为你顺序写 instBin，会自动前移填洞，所以不需要依赖 FI.newOffset。
# #         # ------------------------------------------------------------
# #         def emit_region_with_fixups(text_bytes, start, end, fixups, tag):
# #             if start >= end:
# #                 return
# #
# #             # 只取落在该区间的 fixup
# #             rel = []
# #             for FI in fixups:
# #                 if start <= FI.offset < end:
# #                     rel.append(FI)
# #
# #             if not rel:
# #                 self.instBin += textSection[start:end]
# #                 return
# #
# #             rel.sort(key=lambda x: x.offset)
# #
# #             pos = start
# #             for FI in rel:
# #                 # copy 非-fixup字节
# #                 self.instBin += text_bytes[pos:FI.offset]
# #
# #                 # patch fixup（直接用引擎计算好的 newRefVal）
# #                 if getattr(FI, "newRefVal", None) is None:
# #                     # 这类情况按你的语义通常是 bug：引擎没算出来
# #                     logging.warning("[%s] fixup has no newRefVal, keep original bytes @off=0x%x", tag, FI.offset)
# #                     self.instBin += textSection[FI.offset:FI.offset + FI.derefSz]
# #                 else:
# #                     try:
# #                         newRefVal = self._compute_fixup_new_ref_value(FI, FI.newRefVal)
# #                         self.instBin += struct.pack(self.getFormat(FI.derefSz), newRefVal)
# #                     except struct.error:
# #                         logging.critical("[%s] struct.pack failed: derefSz=%d newRefVal=%s at off=0x%x VA=0x%x",
# #                                         tag, FI.derefSz, str(FI.newRefVal), FI.offset, getattr(FI, "VA", 0))
# #                         sys.exit(1)
# #
# #                 pos = FI.offset + FI.derefSz
# #
# #             # copy 尾巴
# #             self.instBin += text_bytes[pos:end]
# #
# #         # ------------------------------------------------------------
# #         # Step 1) prefix：输出 [0, shrink_begin) 并处理 prefix_orphans
# #         # ------------------------------------------------------------
# #         # 你的 fixupsOrphan 覆盖了 prefix 和 tail，所以这里直接给它全部，emit_region_with_fixups 会过滤区间
# #         before_prefix = len(self.instBin)
# #         emit_region_with_fixups(textSection, 0, shrink_begin, self.fixupsOrphan, tag="OrphanPrefix")
# #         after_prefix = len(self.instBin)
# #         logging.info(
# #             "[TEXT-DEBUG] OrphanPrefix emitted=0x%x expected=0x%x",
# #             after_prefix - before_prefix,
# #             shrink_begin
# #         )
# #
# #         if after_prefix - before_prefix != shrink_begin:
# #             raise RuntimeError(
# #                 "[TEXT-DEBUG] OrphanPrefix size mismatch: expected=0x%x actual=0x%x"
# #                 % (shrink_begin, after_prefix - before_prefix)
# #             )
# #
# #         # ------------------------------------------------------------
# #         # Step 2) shrink 区域：只拼 keptBB（删除洞 => 不写 deletedBB）
# #         #   - BB 内 fixup：用 BBL.Fixups（这些属于 fixupsInText 那套）
# #         #   - patch 位置用 (FI.offset - BBL.offsetFromSection) 最稳
# #         # ------------------------------------------------------------
# #         before_bbls = len(self.instBin)
# #         for BBL in kept:
# #             secOff = BBL.offsetFromSection
# #             bbl_bytes = textSection[secOff: secOff + BBL.size]
# #
# #             def dump_hex(tag, base_off, data, width=16):
# #                 for i in range(0, len(data), width):
# #                     chunk = data[i:i+width]
# #                     hexs = " ".join(f"{b:02x}" for b in chunk)
# #                     logging.info(
# #                         "%s [0x%06x] %s",
# #                         tag,
# #                         base_off + i,
# #                         hexs
# #                     )
# #
# #             # fixup 在 BBL 内的位置 -> (derefSz, newRefVal)
# #             fixups_in_bb = {}
# #             for FI in getattr(BBL, "Fixups", []):
# #                 off_in_bb = FI.offset - secOff  # 用 offset 而不是 VA，避免 base/段映射问题
# #
# #                 # 越界就跳过并告警（说明 fixup/BB 归属关系不一致）
# #                 if off_in_bb < 0 or off_in_bb + FI.derefSz > len(bbl_bytes):
# #                     logging.warning("[TextBB] fixup out of BBL range: FI.off=0x%x BBL.off=0x%x BBL.size=%d",
# #                                     FI.offset, secOff, BBL.size)
# #                     continue
# #
# #                 if getattr(FI, "newRefVal", None) is None:
# #                     logging.warning("[TextBB] fixup has no newRefVal, keep original: off=0x%x", FI.offset)
# #                     # 这里不放入 fixups_in_bb，意味着保持原字节
# #                     continue
# #
# #                 newRefVal = self._compute_fixup_new_ref_value(FI, FI.newRefVal)
# #                 fixups_in_bb[off_in_bb] = (FI.derefSz, newRefVal)
# #
# #             patched_bbl = bytearray()
# #
# #             pos = 0
# #             for off in sorted(fixups_in_bb.keys()):
# #                 patched_bbl += bbl_bytes[pos:off]
# #                 self.instBin += bbl_bytes[pos:off]
# #                 refSz, refVal = fixups_in_bb[off]
# #                 try:
# #                     patched_bbl += struct.pack(self.getFormat(refSz), refVal)
# #                     self.instBin += struct.pack(self.getFormat(refSz), refVal)
# #                 except struct.error:
# #                     logging.critical("[TextBB] struct.pack failed: derefSz=%d newRefVal=%s BBL.off=0x%x bbOff=0x%x",
# #                                     refSz, str(refVal), secOff, off)
# #                     sys.exit(1)
# #                 pos = off + refSz
# #
# #             patched_bbl += bbl_bytes[pos:]
# #             self.instBin += bbl_bytes[pos:]
# #
# #             logging.info("==== BBL DUMP (secOff=0x%x size=0x%x) ====", secOff, BBL.size)
# #             logging.info("---- ORIG ----")
# #             dump_hex("ORIG", secOff, bbl_bytes)
# #             logging.info("---- PATCHED ----")
# #             dump_hex("NEW ", secOff, patched_bbl)
# #             textBar += 1
# #
# #         textBar.finish()
# #         after_bbls = len(self.instBin)
# #         expected_kept = sum(BBL.size for BBL in kept)
# #
# #         logging.info(
# #             "[TEXT-DEBUG] KeptBBs emitted=0x%x expected=0x%x kept_count=%d",
# #             after_bbls - before_bbls,
# #             expected_kept,
# #             len(kept)
# #         )
# #
# #         if after_bbls - before_bbls != expected_kept:
# #             raise RuntimeError(
# #                 "[TEXT-DEBUG] KeptBBs size mismatch: expected=0x%x actual=0x%x"
# #                 % (expected_kept, after_bbls - before_bbls)
# #             )
# #
# #         # ------------------------------------------------------------
# #         # Step 3) tail：输出 [shrink_end, end) 并处理 tail_orphans
# #         #   - 直接 append 原始 tail，输出端自然前移填洞
# #         # ------------------------------------------------------------
# #         before_tail = len(self.instBin)
# #
# #         emit_region_with_fixups(textSection, shrink_end, len(textSection), self.fixupsOrphan, tag="OrphanTail")
# #
# #         after_tail = len(self.instBin)
# #
# #         expected_tail = len(textSection) - shrink_end
# #
# #         logging.info(
# #             "[TEXT-DEBUG] OrphanTail emitted=0x%x expected=0x%x",
# #             after_tail - before_tail,
# #             expected_tail
# #         )
# #
# #         if after_tail - before_tail != expected_tail:
# #             raise RuntimeError(
# #                 "[TEXT-DEBUG] OrphanTail size mismatch: expected=0x%x actual=0x%x"
# #                 % (expected_tail, after_tail - before_tail)
# #             )
# #
# #         logging.info(
# #             "[TEXT-DEBUG] TOTAL emitted=0x%x",
# #             after_tail - text_emit_start
# #         )
# #
# #
# #         # Fixme: Would be better if fixup could be updated at updateFixupRefs() of reorderEngine
# #         def updateRemainingFixups(FI, kind):
# #             if FI.refBB:
# #                 self.instBin += textSection[pos:FI.offset]
# #                 if not FI.isRela:  # Absolute value
# #                     FI.newRefVal = FI.newRefTo = FI.refBB.newVA
# #                 else:  # Relative value
# #                     FI.newRefTo = FI.refBB.newVA
# #                     FI.newRefVal = FI.newRefTo - FI.VA - FI.derefSz
# #                 self.instBin += struct.pack(self.getFormat(FI.derefSz), FI.newRefVal)
# #                 logging.debug("[%s Fixup] 0x%x->0x%x@0x%x (BBVA: 0x%x->0x%x)" %
# #                              (kind, FI.derefVal, FI.newRefVal, FI.VA, FI.refBB.VA, FI.refBB.newVA))
# #
# #             else:
# #                 self.instBin += textSection[pos:FI.offset + FI.derefSz]
# #                 logging.debug("[%s Fixup] Not updated: 0x%x (%s)" % (kind, FI.derefVal, FI.target))
# #
# #
# #     # ------------------------------------------------------------
# #     # Original patchDataSection kept for reference.  # wjw-mod 2026-07-06
# #     # ------------------------------------------------------------
# # #     def patchDataSection(self, sectionChunk, fixups):  # wjw-mod 2026-07-06 original kept commented
# # #         """
# # #         Patches all collected fixups in .rodata/.data/.data.rel.ro section
# # #         :param sectionChunk:
# # #         :param fixups:
# # #         :return:
# # #         """
# # #
# # #         # Step 1) Check if any fixupData exists
# # #         if fixups:
# # #             dataBar = util.ProgressBar(len(fixups))
# # #             fixups = sorted(fixups, key=lambda F: F.offset)
# # #
# # #         # Step 2) Initialize the first fixup offset in the section
# # #         pos = fixups[0].offset if fixups else 0
# # #
# # #         # Step 3) Copy all data until the first fixup appears if any
# # #         self.instBin += sectionChunk[:pos]
# # #
# # #         # Step 4) The fixups to be patched might not be continuous
# # #         #         Hence take care of non-fixup data during updates
# # #         if fixups:
# # #             for i, FI in enumerate(fixups):
# # #                 # newRefVals are already computed from performReorder()
# # #                 refSz, newRefVal = FI.derefSz, FI.newRefVal
# # #                 self.instBin += struct.pack(self.getFormat(refSz), newRefVal)
# # #                 pos += refSz
# # #                 if i < len(fixups) - 1 and fixups[i + 1].offset > pos:
# # #                     nextFixupOffset = fixups[i + 1].offset
# # #                     self.instBin += sectionChunk[pos:nextFixupOffset]
# # #                     pos = nextFixupOffset
# # #                 dataBar += 1
# # #             dataBar.finish()
# # #
# # #         # Step 5) The last remaining data to maintain intact if any
# # #         self.instBin += sectionChunk[pos:]
# # #
# #
#
#     # ------------------------------------------------------------
#     # Original patchCodeSection kept for reference.  # wjw-mod 2026-07-06 fix7
#     # ------------------------------------------------------------
# #     def patchCodeSection(self, sectionChunk):  # wjw-mod 2026-07-06 fix4  # wjw-mod 2026-07-06 fix7 original kept commented
# #         """
# #         Patch .text in delete mode using a unified text-fixup view.
# #
# #         Fix3:
# #         - Prefix/tail must not be patched only with fixupsOrphan.
# #         - Kept-BB regions must not rely only on BBL.Fixups.
# #         - All emitted .text regions are patched from the union of:
# #           self.fixupsInText, self.fixupsOrphan, self.fixupsSpecial, and BBL.Fixups.
# #         - Address-like fixups are recomputed with the final padding-aware VA map.
# #         """
# #         textSection = sectionChunk
# #
# #         shrink_begin = self.EI.shrinkObjStartFromText
# #         shrink_end = self.EI.shrinkObjStartFromText + self.EI.shrinkedObjSize
# #
# #         text_emit_start = len(self.instBin)
# #
# #         logging.info(
# #             "[TEXT-DEBUG] text_size=0x%x shrink_begin=0x%x shrink_end=0x%x prefix=0x%x tail=0x%x",
# #             len(textSection),
# #             shrink_begin,
# #             shrink_end,
# #             shrink_begin,
# #             len(textSection) - shrink_end,
# #         )
# #
# #         kept = sorted(self.keptBBContainer, key=lambda b: b.offsetFromSection)
# #         textBar = util.ProgressBar(len(kept))
# #
# #         def _fixup_key(FI):  # wjw-add 2026-07-06 fix3
# #             return (
# #                 int(getattr(FI, "offset", -1)),
# #                 int(getattr(FI, "derefSz", 0)),
# #                 int(getattr(FI, "VA", -1)),
# #             )
# #
# #         def _fixup_score(FI):  # wjw-add 2026-07-06 fix3
# #             score = 0
# #             if getattr(FI, "newRefVal", None) is not None:
# #                 score += 8
# #             if getattr(FI, "refBB", None) is not None:
# #                 score += 4
# #             if hasattr(FI, "refTo") and self._is_address_like_value(getattr(FI, "refTo", 0)):
# #                 score += 2
# #             if getattr(FI, "target", None):
# #                 score += 1
# #             return score
# #
# #         def collect_all_text_fixups():  # wjw-add 2026-07-06 fix3
# #             """
# #             Collect every known .text fixup source.
# #
# #             The previous implementation patched prefix/tail with only
# #             fixupsOrphan and patched kept BBs with only BBL.Fixups.  That misses
# #             ordinary .text fixups that are not attached to BBL.Fixups or are
# #             located before shrink_begin, such as C++ global constructor calls.
# #             """
# #             candidates = []
# #
# #             for attr in ("fixupsInText", "fixupsOrphan", "fixupsSpecial"):
# #                 for FI in getattr(self, attr, []) or []:
# #                     candidates.append(FI)
# #
# #             for BBL in kept:
# #                 for FI in getattr(BBL, "Fixups", []) or []:
# #                     candidates.append(FI)
# #
# #             best = {}
# #             for FI in candidates:
# #                 try:
# #                     off = int(getattr(FI, "offset"))
# #                     deref_sz = int(getattr(FI, "derefSz"))
# #                 except Exception:
# #                     continue
# #
# #                 if off < 0 or deref_sz <= 0:
# #                     continue
# #
# #                 if off + deref_sz > len(textSection):
# #                     logging.warning(
# #                         "[TextFixup] skip out-of-.text fixup: off=0x%x size=%d text_size=0x%x",
# #                         off,
# #                         deref_sz,
# #                         len(textSection),
# #                     )
# #                     continue
# #
# #                 key = _fixup_key(FI)
# #                 old = best.get(key)
# #                 if old is None or _fixup_score(FI) > _fixup_score(old):
# #                     best[key] = FI
# #
# #             out = sorted(best.values(), key=lambda x: (int(x.offset), int(x.derefSz)))
# #             logging.info("[TEXT-DEBUG] unified text fixups: %d", len(out))
# #             return out
# #
# #         all_text_fixups = collect_all_text_fixups()
# #
# #         def get_fixups_for_region(start, end):  # wjw-add 2026-07-06 fix3
# #             rel = []
# #             for FI in all_text_fixups:
# #                 off = int(FI.offset)
# #                 deref_sz = int(FI.derefSz)
# #                 if start <= off and off + deref_sz <= end:
# #                     rel.append(FI)
# #             rel.sort(key=lambda x: (int(x.offset), int(x.derefSz)))
# #             return rel
# #
# #         def compute_text_fixup_value(FI, tag):  # wjw-add 2026-07-06 fix3
# #             fallback = getattr(FI, "newRefVal", None)
# #             newRefVal = self._compute_fixup_new_ref_value(FI, fallback)
# #
# #             if newRefVal is None:
# #                 # If this is not an address-like fixup and reorderEngine did not
# #                 # compute a replacement value, preserving original bytes is safer
# #                 # than inventing a value.  For address-like fixups,
# #                 # _compute_fixup_new_ref_value either returns a value or raises.
# #                 logging.warning(
# #                     "[%s] fixup has no computed value; keep original bytes: off=0x%x VA=0x%x target=%s",
# #                     tag,
# #                     int(getattr(FI, "offset", 0)),
# #                     int(getattr(FI, "VA", 0)),
# #                     str(getattr(FI, "target", "")),
# #                 )
# #                 return None
# #
# #             return newRefVal
# #
# #         patch_stats = {  # wjw-add 2026-07-06 fix4
# #             "patched": 0,
# #             "unchanged": 0,
# #             "kept_original": 0,
# #             "overlap_skipped": 0,
# #         }
# #
# #         def emit_region_with_fixups(start, end, tag):  # wjw-add 2026-07-06 fix3
# #             if start >= end:
# #                 return 0
# #
# #             rel = get_fixups_for_region(start, end)
# #             if not rel:
# #                 self.instBin += textSection[start:end]
# #                 return end - start
# #
# #             pos = start
# #             emitted = 0
# #             last_fixup_end = start
# #
# #             for FI in rel:
# #                 off = int(FI.offset)
# #                 deref_sz = int(FI.derefSz)
# #
# #                 if off < pos:
# #                     patch_stats["overlap_skipped"] += 1  # wjw-add 2026-07-06 fix4
# #                     # Verbose per-fixup logging is intentionally disabled for benchmark performance.  # wjw-mod 2026-07-06 fix6
# #                     # Re-enable this block only when debugging individual .text fixups.  # wjw-mod 2026-07-06 fix6
# #                     # logging.debug(  # wjw-mod 2026-07-06 fix4 original kept commented; wjw-mod 7.1 fix6
# #                     #     "[%s] overlapping text fixup skipped: off=0x%x pos=0x%x size=%d",
# #                     #     tag,
# #                     #     off,
# #                     #     pos,
# #                     #     deref_sz,
# #                     # )
# #                     continue
# #
# #                 self.instBin += textSection[pos:off]
# #                 emitted += off - pos
# #
# #                 newRefVal = compute_text_fixup_value(FI, tag)
# #                 if newRefVal is None:
# #                     patch_stats["kept_original"] += 1  # wjw-add 2026-07-06 fix4
# #                     self.instBin += textSection[off:off + deref_sz]
# #                 else:
# #                     try:
# #                         new_bytes = struct.pack(self.getFormat(deref_sz), newRefVal)
# #                     except struct.error:
# #                         logging.critical(
# #                             "[%s] struct.pack failed: derefSz=%d newRefVal=%s off=0x%x VA=0x%x",
# #                             tag,
# #                             deref_sz,
# #                             str(newRefVal),
# #                             off,
# #                             int(getattr(FI, "VA", 0)),
# #                         )
# #                         raise
# #
# #                     self.instBin += new_bytes
# #
# #                     old_bytes = textSection[off:off + deref_sz]
# #                     if old_bytes != new_bytes:
# #                         patch_stats["patched"] += 1  # wjw-add 2026-07-06 fix4
# #                         # Verbose per-fixup logging is intentionally disabled for benchmark performance.  # wjw-mod 2026-07-06 fix6
# #                         # Re-enable this block only when debugging individual .text fixups.  # wjw-mod 2026-07-06 fix6
# #                         # logging.debug(  # wjw-mod 2026-07-06 fix4 original kept commented; wjw-mod 7.1 fix6
# #                         #     "[%s] patch text fixup off=0x%x VA=0x%x size=%d old=%s new=%s target=%s",
# #                         #     tag,
# #                         #     off,
# #                         #     int(getattr(FI, "VA", 0)),
# #                         #     deref_sz,
# #                         #     old_bytes.hex(),
# #                         #     new_bytes.hex(),
# #                         #     str(getattr(FI, "target", "")),
# #                         # )
# #                     else:
# #                         patch_stats["unchanged"] += 1  # wjw-add 2026-07-06 fix4
# #
# #                 emitted += deref_sz
# #                 pos = off + deref_sz
# #                 last_fixup_end = pos
# #
# #             self.instBin += textSection[pos:end]
# #             emitted += end - pos
# #             return emitted
# #
# #         # Step 1) prefix: [0, shrink_begin)
# #         before_prefix = len(self.instBin)
# #         emitted_prefix = emit_region_with_fixups(0, shrink_begin, tag="TextPrefix")
# #         after_prefix = len(self.instBin)
# #
# #         logging.info(
# #             "[TEXT-DEBUG] TextPrefix emitted=0x%x expected=0x%x",
# #             after_prefix - before_prefix,
# #             shrink_begin,
# #         )
# #
# #         if after_prefix - before_prefix != shrink_begin or emitted_prefix != shrink_begin:
# #             raise RuntimeError(
# #                 "[TEXT-DEBUG] TextPrefix size mismatch: expected=0x%x actual=0x%x emitted=0x%x"
# #                 % (shrink_begin, after_prefix - before_prefix, emitted_prefix)
# #             )
# #
# #         # Step 2) kept BBs in shrink area.
# #         before_bbls = len(self.instBin)
# #
# #         for BBL in kept:
# #             secOff = int(BBL.offsetFromSection)
# #             secEnd = secOff + int(BBL.size)
# #
# #             if secOff < shrink_begin or secEnd > shrink_end:
# #                 logging.warning(
# #                     "[TextBB] kept BB outside shrink object range: [0x%x,0x%x), shrink=[0x%x,0x%x)",
# #                     secOff,
# #                     secEnd,
# #                     shrink_begin,
# #                     shrink_end,
# #                 )
# #
# #             emitted = emit_region_with_fixups(secOff, secEnd, tag="TextBB")
# #             if emitted != int(BBL.size):
# #                 raise RuntimeError(
# #                     "[TEXT-DEBUG] TextBB size mismatch at off=0x%x: expected=0x%x emitted=0x%x"
# #                     % (secOff, int(BBL.size), emitted)
# #                 )
# #
# #             textBar += 1
# #
# #         textBar.finish()
# #
# #         after_bbls = len(self.instBin)
# #         expected_kept = sum(int(BBL.size) for BBL in kept)
# #
# #         logging.info(
# #             "[TEXT-DEBUG] KeptBBs emitted=0x%x expected=0x%x kept_count=%d",
# #             after_bbls - before_bbls,
# #             expected_kept,
# #             len(kept),
# #         )
# #
# #         if after_bbls - before_bbls != expected_kept:
# #             raise RuntimeError(
# #                 "[TEXT-DEBUG] KeptBBs size mismatch: expected=0x%x actual=0x%x"
# #                 % (expected_kept, after_bbls - before_bbls)
# #             )
# #
# #         # Step 3) tail: [shrink_end, len(.text))
# #         before_tail = len(self.instBin)
# #         expected_tail = len(textSection) - shrink_end
# #         emitted_tail = emit_region_with_fixups(shrink_end, len(textSection), tag="TextTail")
# #         after_tail = len(self.instBin)
# #
# #         logging.info(
# #             "[TEXT-DEBUG] TextTail emitted=0x%x expected=0x%x",
# #             after_tail - before_tail,
# #             expected_tail,
# #         )
# #
# #         if after_tail - before_tail != expected_tail or emitted_tail != expected_tail:
# #             raise RuntimeError(
# #                 "[TEXT-DEBUG] TextTail size mismatch: expected=0x%x actual=0x%x emitted=0x%x"
# #                 % (expected_tail, after_tail - before_tail, emitted_tail)
# #             )
# #
# #         logging.info(  # wjw-add 2026-07-06 fix4
# #             "[TEXT-DEBUG] text fixup summary: patched=%d unchanged=%d kept_original=%d overlap_skipped=%d",
# #             patch_stats["patched"],
# #             patch_stats["unchanged"],
# #             patch_stats["kept_original"],
# #             patch_stats["overlap_skipped"],
# #         )
# #
# #         text_tail_padding = int(getattr(self, "_text_tail_padding", 0) or 0)
# #         if text_tail_padding:
# #             logging.info("[layout-align] append .text tail NOP padding: 0x%x", text_tail_padding)
# #             self.instBin += b"\x90" * text_tail_padding
# #
# #         logging.info(
# #             "[TEXT-DEBUG] TOTAL emitted=0x%x padding=0x%x final_text_emit=0x%x",
# #             after_tail - text_emit_start,
# #             text_tail_padding,
# #             len(self.instBin) - text_emit_start,
# #         )
# #
#

    # ------------------------------------------------------------
    # Original _wjw_compute_fixup_new_ref_val before neutral renaming kept for reference.  # wjw-mod 2026-07-06
    # ------------------------------------------------------------
#     def _wjw_compute_fixup_new_ref_val(self, FI, fallback_val, new_operand_va=None):  # wjw-mod 2026-07-06 fix11
#         """
#         Recompute an address-like fixup value using binaryBuilder's final
#         padding-aware VA mapping.
# 
#         Important rules.  # wjw-mod 2026-07-06 fix10
#         - FI.refTo is already the resolved runtime target computed from the
#           original bytes.  Therefore we should remap FI.refTo itself, rather
#           than adding FI.add again.
#         - For PC-relative fixups, FI.VA is the address of the encoded operand
#           and FI.derefSz is the operand width.  The encoded displacement must be:
#               new_target - (new_operand_va + derefSz)
#           In .text rewriting, the caller can pass new_operand_va computed from
#           the actual emit cursor.  This avoids depending on a range-based shift
#           model when keptBBContainer/deletedBBContainer is the real .text layout.
#         - For absolute fixups, the encoded value is the remapped absolute VA.
#         - Non-address-like constants keep fallback_val unchanged.
#         """
#         shift_va = getattr(self, '_wjw_shift_va', None)
#         if shift_va is None:
#             return fallback_val
# 
#         if not hasattr(FI, 'refTo'):
#             return fallback_val
# 
#         try:
#             old_ref = int(FI.refTo)
#         except Exception:
#             return fallback_val
# 
#         if not self._wjw_is_address_like_value(old_ref):
#             return fallback_val
# 
#         new_ref = shift_va(old_ref)
#         if new_ref is None:
#             raise RuntimeError(
#                 "[wjw-fixup] fixup target falls into deleted range: refTo=0x%x" % old_ref
#             )
# 
#         reloc_num = getattr(FI, 'reloc_type_num', None)
#         if reloc_num is None:
#             reloc_num = (int(getattr(FI, 'type_bits', 0)) >> 16) & 0xFFFF
# 
#         is_pc_relative = bool(getattr(FI, 'isRela', False)) or reloc_num in getattr(C, 'X64_PC_REL_RELOCS_NUM', set())
# 
#         if is_pc_relative:
#             deref_sz = int(getattr(FI, 'derefSz', 0) or 0)
#             if deref_sz <= 0:
#                 deref_sz = 4
# 
#             # For .text fixups, prefer the real final operand VA computed from
#             # the emit cursor.  Falling back to shift_va(FI.VA) preserves the
#             # old behavior for data/relocation/e.h_frame callers that do not
#             # pass new_operand_va.  # wjw-fix11
#             if new_operand_va is None:
#                 old_src = int(getattr(FI, 'VA', 0))
#                 new_src = shift_va(old_src)
#                 if new_src is None:
#                     raise RuntimeError(
#                         "[wjw-fixup] fixup source falls into deleted range: VA=0x%x" % old_src
#                     )
#             else:
#                 new_src = int(new_operand_va)
# 
#             return util.toSigned32(new_ref - new_src - deref_sz)
# 
#         return new_ref
# 
#     # ------------------------------------------------------------
#     # Original patchCodeSection kept for reference.  # wjw-mod 2026-07-06 fix10
#     # ------------------------------------------------------------
# #     def patchCodeSection(self, sectionChunk):  # wjw-mod 2026-07-06 fix8  # wjw-mod 2026-07-06 fix10 original kept commented
# #         """
# #         Patch .text in delete mode using a unified text-fixup view.
# #
# #         Fix7 performance changes:
# #         - The previous fix3/fix6 implementation used get_fixups_for_region(),
# #           which linearly scanned all unified text fixups for every emitted
# #           region/BB.  With nmap this means roughly O(num_bbs * num_fixups),
# #           e.g. thousands of regions times 80k+ fixups.
# #         - This version sorts fixups once and uses bisect to query only the
# #           fixups inside the current emitted region: O(logN + K) per region.
# #         - Per-BB progress-bar output is disabled to avoid terminal IO overhead.
# #         - Per-fixup verbose logging remains commented out.
# #
# #         Correctness behavior from fix3/fix6 is kept:
# #         - Prefix/tail are patched from the unified .text fixup set.
# #         - Kept BBs are also patched from the unified .text fixup set, not only
# #           from BBL.Fixups.
# #         - Address-like fixups are recomputed with the final padding-aware VA map.
# #         """
# #         import bisect  # wjw-add 2026-07-06 fix7
# #
# #         textSection = sectionChunk
# #
# #         # Record emitted .text start before writing prefix/BB/tail bytes.  # wjw-add 2026-07-06 fix8
# #         text_emit_start = len(self.instBin)  # wjw-add 2026-07-06 fix8
# #
# #         shrink_begin = self.EI.shrinkObjStartFromText
# #         shrink_end = self.EI.shrinkObjStartFromText + self.EI.shrinkedObjSize
# #
# #         logging.info(
# #             "[TEXT-DEBUG] text_size=0x%x shrink_begin=0x%x shrink_end=0x%x prefix=0x%x tail=0x%x",
# #             len(textSection),
# #             shrink_begin,
# #             shrink_end,
# #             shrink_begin,
# #             len(textSection) - shrink_end,
# #         )
# #
# #         kept = sorted(self.keptBBContainer, key=lambda b: int(b.offsetFromSection))
# #
# #         def _fixup_key(FI):  # wjw-add 2026-07-06 fix7
# #             return (
# #                 int(getattr(FI, "offset", -1)),
# #                 int(getattr(FI, "derefSz", 0)),
# #                 int(getattr(FI, "VA", -1)),
# #             )
# #
# #         def _fixup_score(FI):  # wjw-add 2026-07-06 fix7
# #             score = 0
# #             if getattr(FI, "newRefVal", None) is not None:
# #                 score += 8
# #             if getattr(FI, "refBB", None) is not None:
# #                 score += 4
# #             if hasattr(FI, "refTo") and self._wjw_is_address_like_value(getattr(FI, "refTo", 0)):
# #                 score += 2
# #             if getattr(FI, "target", None):
# #                 score += 1
# #             return score
# #
# #         def collect_all_text_fixups():  # wjw-add 2026-07-06 fix7
# #             """
# #             Collect every known .text fixup source once, then deduplicate.
# #
# #             This keeps the correctness fix for nmap C++ constructors while
# #             avoiding repeated region-level full scans later.
# #             """
# #             candidates = []
# #
# #             for attr in ("fixupsInText", "fixupsOrphan", "fixupsSpecial"):
# #                 for FI in getattr(self, attr, []) or []:
# #                     candidates.append(FI)
# #
# #             for BBL in kept:
# #                 for FI in getattr(BBL, "Fixups", []) or []:
# #                     candidates.append(FI)
# #
# #             best = {}
# #             text_size = len(textSection)
# #
# #             for FI in candidates:
# #                 try:
# #                     off = int(getattr(FI, "offset"))
# #                     deref_sz = int(getattr(FI, "derefSz"))
# #                 except Exception:
# #                     continue
# #
# #                 if off < 0 or deref_sz <= 0:
# #                     continue
# #
# #                 if off + deref_sz > text_size:
# #                     # Keep this as warning because it indicates malformed metadata,
# #                     # but it is not expected to happen frequently.  # wjw-mod 2026-07-06 fix7
# #                     logging.warning(
# #                         "[TextFixup] skip out-of-.text fixup: off=0x%x size=%d text_size=0x%x",
# #                         off,
# #                         deref_sz,
# #                         text_size,
# #                     )
# #                     continue
# #
# #                 key = _fixup_key(FI)
# #                 old = best.get(key)
# #                 if old is None or _fixup_score(FI) > _fixup_score(old):
# #                     best[key] = FI
# #
# #             out = sorted(best.values(), key=lambda x: (int(x.offset), int(x.derefSz)))
# #             logging.info("[TEXT-DEBUG] unified text fixups: %d", len(out))
# #             return out
# #
# #         all_text_fixups = collect_all_text_fixups()
# #         all_text_fixup_offsets = [int(FI.offset) for FI in all_text_fixups]  # wjw-add 2026-07-06 fix7
# #
# #         def get_fixups_for_region(start, end):  # wjw-mod 2026-07-06 fix7
# #             """
# #             Return fixups fully contained in [start, end).
# #
# #             The previous implementation scanned all_text_fixups linearly for
# #             every region.  This indexed version is substantially faster on
# #             nmap/pdftohtml while preserving the same containment rule.
# #             """
# #             if start >= end or not all_text_fixups:
# #                 return []
# #
# #             left = bisect.bisect_left(all_text_fixup_offsets, start)
# #             right = bisect.bisect_left(all_text_fixup_offsets, end)
# #
# #             rel = []
# #             for FI in all_text_fixups[left:right]:
# #                 off = int(FI.offset)
# #                 deref_sz = int(FI.derefSz)
# #                 if start <= off and off + deref_sz <= end:
# #                     rel.append(FI)
# #
# #             # all_text_fixups is already sorted by (offset, derefSz), and the
# #             # slice preserves that order.  No extra sort here.  # wjw-mod 2026-07-06 fix7
# #             return rel
# #
# #         def compute_text_fixup_value(FI, tag):  # wjw-add 2026-07-06 fix7
# #             fallback = getattr(FI, "newRefVal", None)
# #             newRefVal = self._wjw_compute_fixup_new_ref_val(FI, fallback)
# #
# #             if newRefVal is None:
# #                 # This is kept for compatibility with existing metadata.  For
# #                 # address-like targets, _wjw_compute_fixup_new_ref_val() returns
# #                 # a value or raises.  # wjw-mod 2026-07-06 fix7
# #                 logging.warning(
# #                     "[%s] fixup has no computed value; keep original bytes: off=0x%x VA=0x%x target=%s",
# #                     tag,
# #                     int(getattr(FI, "offset", 0)),
# #                     int(getattr(FI, "VA", 0)),
# #                     str(getattr(FI, "target", "")),
# #                 )
# #                 return None
# #
# #             return newRefVal
# #
# #         patch_stats = {  # wjw-add 2026-07-06 fix7
# #             "patched": 0,
# #             "unchanged": 0,
# #             "kept_original": 0,
# #             "overlap_skipped": 0,
# #             "regions": 0,
# #             "regions_with_fixups": 0,
# #             "fixup_candidates_visited": 0,
# #         }
# #
# #         def emit_region_with_fixups(start, end, tag):  # wjw-mod 2026-07-06 fix7
# #             if start >= end:
# #                 return 0
# #
# #             patch_stats["regions"] += 1
# #             rel = get_fixups_for_region(start, end)
# #             patch_stats["fixup_candidates_visited"] += len(rel)
# #
# #             if not rel:
# #                 self.instBin += textSection[start:end]
# #                 return end - start
# #
# #             patch_stats["regions_with_fixups"] += 1
# #             pos = start
# #             emitted = 0
# #
# #             for FI in rel:
# #                 off = int(FI.offset)
# #                 deref_sz = int(FI.derefSz)
# #
# #                 if off < pos:
# #                     patch_stats["overlap_skipped"] += 1
# #                     # Verbose per-fixup logging is intentionally disabled for
# #                     # benchmark performance.  Re-enable only when debugging an
# #                     # individual fixup.  # wjw-mod 2026-07-06 fix7
# #                     # logging.debug(
# #                     #     "[%s] overlapping text fixup skipped: off=0x%x pos=0x%x size=%d",
# #                     #     tag, off, pos, deref_sz,
# #                     # )
# #                     continue
# #
# #                 self.instBin += textSection[pos:off]
# #                 emitted += off - pos
# #
# #                 newRefVal = compute_text_fixup_value(FI, tag)
# #                 if newRefVal is None:
# #                     patch_stats["kept_original"] += 1
# #                     self.instBin += textSection[off:off + deref_sz]
# #                 else:
# #                     try:
# #                         new_bytes = struct.pack(self.getFormat(deref_sz), newRefVal)
# #                     except struct.error:
# #                         logging.critical(
# #                             "[%s] struct.pack failed: derefSz=%d newRefVal=%s off=0x%x VA=0x%x",
# #                             tag,
# #                             deref_sz,
# #                             str(newRefVal),
# #                             off,
# #                             int(getattr(FI, "VA", 0)),
# #                         )
# #                         raise
# #
# #                     self.instBin += new_bytes
# #
# #                     old_bytes = textSection[off:off + deref_sz]
# #                     if old_bytes != new_bytes:
# #                         patch_stats["patched"] += 1
# #                         # Verbose per-fixup logging is intentionally disabled
# #                         # for benchmark performance.  # wjw-mod 2026-07-06 fix7
# #                         # logging.debug(
# #                         #     "[%s] patch text fixup off=0x%x VA=0x%x size=%d old=%s new=%s target=%s",
# #                         #     tag,
# #                         #     off,
# #                         #     int(getattr(FI, "VA", 0)),
# #                         #     deref_sz,
# #                         #     old_bytes.hex(),
# #                         #     new_bytes.hex(),
# #                         #     str(getattr(FI, "target", "")),
# #                         # )
# #                     else:
# #                         patch_stats["unchanged"] += 1
# #
# #                 emitted += deref_sz
# #                 pos = off + deref_sz
# #
# #             self.instBin += textSection[pos:end]
# #             emitted += end - pos
# #             return emitted
# #
# #         # Step 1) prefix: [0, shrink_begin)
# #         before_prefix = len(self.instBin)
# #         emitted_prefix = emit_region_with_fixups(0, shrink_begin, tag="TextPrefix")
# #         after_prefix = len(self.instBin)
# #
# #         logging.info(
# #             "[TEXT-DEBUG] TextPrefix emitted=0x%x expected=0x%x",
# #             after_prefix - before_prefix,
# #             shrink_begin,
# #         )
# #
# #         if after_prefix - before_prefix != shrink_begin or emitted_prefix != shrink_begin:
# #             raise RuntimeError(
# #                 "[TEXT-DEBUG] TextPrefix size mismatch: expected=0x%x actual=0x%x emitted=0x%x"
# #                 % (shrink_begin, after_prefix - before_prefix, emitted_prefix)
# #             )
# #
# #         # Step 2) kept BBs in shrink area.
# #         before_bbls = len(self.instBin)
# #         kept_count = 0  # wjw-add 2026-07-06 fix7
# #
# #         for BBL in kept:
# #             secOff = int(BBL.offsetFromSection)
# #             secEnd = secOff + int(BBL.size)
# #
# #             if secOff < shrink_begin or secEnd > shrink_end:
# #                 logging.warning(
# #                     "[TextBB] kept BB outside shrink object range: [0x%x,0x%x), shrink=[0x%x,0x%x)",
# #                     secOff,
# #                     secEnd,
# #                     shrink_begin,
# #                     shrink_end,
# #                 )
# #
# #             emitted = emit_region_with_fixups(secOff, secEnd, tag="TextBB")
# #             if emitted != int(BBL.size):
# #                 raise RuntimeError(
# #                     "[TEXT-DEBUG] TextBB size mismatch at off=0x%x: expected=0x%x emitted=0x%x"
# #                     % (secOff, int(BBL.size), emitted)
# #                 )
# #
# #             kept_count += 1
# #
# #         after_bbls = len(self.instBin)
# #         expected_kept = sum(int(BBL.size) for BBL in kept)
# #
# #         logging.info(
# #             "[TEXT-DEBUG] KeptBBs emitted=0x%x expected=0x%x kept_count=%d",
# #             after_bbls - before_bbls,
# #             expected_kept,
# #             kept_count,
# #         )
# #
# #         if after_bbls - before_bbls != expected_kept:
# #             raise RuntimeError(
# #                 "[TEXT-DEBUG] KeptBBs size mismatch: expected=0x%x actual=0x%x"
# #                 % (expected_kept, after_bbls - before_bbls)
# #             )
# #
# #         # Step 3) tail: [shrink_end, len(.text))
# #         before_tail = len(self.instBin)
# #         expected_tail = len(textSection) - shrink_end
# #         emitted_tail = emit_region_with_fixups(shrink_end, len(textSection), tag="TextTail")
# #         after_tail = len(self.instBin)
# #
# #         logging.info(
# #             "[TEXT-DEBUG] TextTail emitted=0x%x expected=0x%x",
# #             after_tail - before_tail,
# #             expected_tail,
# #         )
# #
# #         if after_tail - before_tail != expected_tail or emitted_tail != expected_tail:
# #             raise RuntimeError(
# #                 "[TEXT-DEBUG] TextTail size mismatch: expected=0x%x actual=0x%x emitted=0x%x"
# #                 % (expected_tail, after_tail - before_tail, emitted_tail)
# #             )
# #
# #         text_tail_padding = int(getattr(self, "_wjw_text_tail_padding", 0) or 0)
# #         if text_tail_padding:
# #             logging.info("[wjw-align] append .text tail NOP padding: 0x%x", text_tail_padding)
# #             self.instBin += b"\x90" * text_tail_padding
# #
# #         total_emitted = len(self.instBin) - text_emit_start
# #         expected_total = shrink_begin + expected_kept + expected_tail + text_tail_padding
# #
# #         logging.info(
# #             "[TEXT-DEBUG] text fixup summary: patched=%d unchanged=%d kept_original=%d overlap_skipped=%d regions=%d regions_with_fixups=%d fixups_visited=%d",
# #             patch_stats["patched"],
# #             patch_stats["unchanged"],
# #             patch_stats["kept_original"],
# #             patch_stats["overlap_skipped"],
# #             patch_stats["regions"],
# #             patch_stats["regions_with_fixups"],
# #             patch_stats["fixup_candidates_visited"],
# #         )
# #
# #         logging.info(
# #             "[TEXT-DEBUG] text total emitted=0x%x expected=0x%x",
# #             total_emitted,
# #             expected_total,
# #         )
# #
# #         if total_emitted != expected_total:
# #             raise RuntimeError(
# #                 "[TEXT-DEBUG] .text emitted size mismatch: expected=0x%x actual=0x%x"
# #                 % (expected_total, total_emitted)
# #             )
# #

    # ------------------------------------------------------------
    # Original _compute_fixup_new_ref_value kept for reference.  # wjw-mod 2026-07-07 fix13
    # ------------------------------------------------------------
#     def _compute_fixup_new_ref_value(self, FI, fallback_val, new_operand_va=None):  # wjw-add 2026-07-06
#         """
#         Recompute an address-like fixup value using binaryBuilder's final
#         padding-aware VA mapping.
#
#         Important rules.  # wjw-mod 2026-07-06 fix10
#         - FI.refTo is already the resolved runtime target computed from the
#           original bytes.  Therefore we should remap FI.refTo itself, rather
#           than adding FI.add again.
#         - For PC-relative fixups, FI.VA is the address of the encoded operand
#           and FI.derefSz is the operand width.  The encoded displacement must be:
#               new_target - (new_operand_va + derefSz)
#           In .text rewriting, the caller can pass new_operand_va computed from
#           the actual emit cursor.  This avoids depending on a range-based shift
#           model when keptBBContainer/deletedBBContainer is the real .text layout.
#         - For absolute fixups, the encoded value is the remapped absolute VA.
#         - Non-address-like constants keep fallback_val unchanged.
#         """
#         shift_va = getattr(self, '_delete_shift_va', None)
#         if shift_va is None:
#             return fallback_val
#
#         if not hasattr(FI, 'refTo'):
#             return fallback_val
#
#         try:
#             old_ref = int(FI.refTo)
#         except Exception:
#             return fallback_val
#
#         if not self._is_address_like_value(old_ref):
#             return fallback_val
#
#         new_ref = shift_va(old_ref)
#         if new_ref is None:
#             raise RuntimeError(
#                 "[fixup] fixup target falls into deleted range: refTo=0x%x" % old_ref
#             )
#
#         reloc_num = getattr(FI, 'reloc_type_num', None)
#         if reloc_num is None:
#             reloc_num = (int(getattr(FI, 'type_bits', 0)) >> 16) & 0xFFFF
#
#         is_pc_relative = bool(getattr(FI, 'isRela', False)) or reloc_num in getattr(C, 'X64_PC_REL_RELOCS_NUM', set())
#
#         if is_pc_relative:
#             deref_sz = int(getattr(FI, 'derefSz', 0) or 0)
#             if deref_sz <= 0:
#                 deref_sz = 4
#
#             # For .text fixups, prefer the real final operand VA computed from
#             # the emit cursor.  Falling back to shift_va(FI.VA) preserves the
#             # old behavior for data/relocation/e.h_frame callers that do not
#             # pass new_operand_va.  # wjw-add 2026-07-06 fix11
#             if new_operand_va is None:
#                 old_src = int(getattr(FI, 'VA', 0))
#                 new_src = shift_va(old_src)
#                 if new_src is None:
#                     raise RuntimeError(
#                         "[fixup] fixup source falls into deleted range: VA=0x%x" % old_src
#                     )
#             else:
#                 new_src = int(new_operand_va)
#
#             return util.toSigned32(new_ref - new_src - deref_sz)
#
#         return new_ref

    def _compute_fixup_new_ref_value(self, FI, fallback_val, new_operand_va=None):  # wjw-add 2026-07-07
        """
        Recompute an address-like fixup value using binaryBuilder's final
        padding-aware VA mapping.

        Fix13:
        - Do not blindly fall back to FI.newRefVal when FI.refTo is absent or
          stale for a PC-relative relocation.
        - For PC-relative fixups, recover old_ref from FI.VA + derefSz + derefVal
          when needed.  This prevents duplicate/stale fixup records from causing
          an unchanged old displacement to be emitted.
        - In .text rewriting, the caller should pass new_operand_va computed
          from the actual emit cursor.
        """
        shift_va = getattr(self, '_delete_shift_va', None)
        if shift_va is None:
            return fallback_val

        try:
            deref_sz = int(getattr(FI, 'derefSz', 0) or 0)
        except Exception:
            deref_sz = 0
        if deref_sz <= 0:
            deref_sz = 4

        reloc_num = getattr(FI, 'reloc_type_num', None)
        if reloc_num is None:
            try:
                reloc_num = (int(getattr(FI, 'type_bits', 0)) >> 16) & 0xFFFF
            except Exception:
                reloc_num = None

        is_pc_relative = (
            bool(getattr(FI, 'isRela', False))
            or reloc_num in getattr(C, 'X64_PC_REL_RELOCS_NUM', set())
        )

        old_ref = None

        if hasattr(FI, 'refTo'):
            try:
                old_ref = int(FI.refTo)
            except Exception:
                old_ref = None

        # Some duplicate .text fixup records can carry a usable relocation type
        # and original encoded displacement but not a reliable refTo.  For
        # PC-relative operands, refTo is exactly:
        #     old_operand_va + derefSz + signed(old_disp)
        # Reconstruct it here instead of falling back to stale newRefVal.
        if (old_ref is None or not self._is_address_like_value(old_ref)) and is_pc_relative:
            try:
                old_src = int(getattr(FI, 'VA', 0))
                raw_disp = int(getattr(FI, 'derefVal'))

                if deref_sz == 1:
                    raw_disp = struct.unpack("<b", struct.pack("<B", raw_disp & 0xff))[0]
                elif deref_sz == 2:
                    raw_disp = struct.unpack("<h", struct.pack("<H", raw_disp & 0xffff))[0]
                elif deref_sz == 4:
                    raw_disp = struct.unpack("<i", struct.pack("<I", raw_disp & 0xffffffff))[0]
                elif deref_sz == 8:
                    raw_disp = struct.unpack("<q", struct.pack("<Q", raw_disp & 0xffffffffffffffff))[0]

                recovered_ref = old_src + deref_sz + raw_disp
                if self._is_address_like_value(recovered_ref):
                    old_ref = recovered_ref
            except Exception:
                pass

        if old_ref is None or not self._is_address_like_value(old_ref):
            return fallback_val

        new_ref = shift_va(old_ref)
        if new_ref is None:
            raise RuntimeError(
                "[fixup] fixup target falls into deleted range: refTo=0x%x" % old_ref
            )

        if is_pc_relative:
            if new_operand_va is None:
                old_src = int(getattr(FI, 'VA', 0))
                new_src = shift_va(old_src)
                if new_src is None:
                    raise RuntimeError(
                        "[fixup] fixup source falls into deleted range: VA=0x%x" % old_src
                    )
            else:
                new_src = int(new_operand_va)

            return util.toSigned32(int(new_ref) - int(new_src) - deref_sz)

        return new_ref

    # ------------------------------------------------------------
    # Original patchCodeSection kept for reference.  # wjw-mod 2026-07-06 fix10
    # ------------------------------------------------------------
#     def patchCodeSection(self, sectionChunk):  # wjw-mod 2026-07-06 fix8  # wjw-mod 2026-07-06 fix10 original kept commented
#         """
#         Patch .text in delete mode using a unified text-fixup view.
#
#         Fix7 performance changes:
#         - The previous fix3/fix6 implementation used get_fixups_for_region(),
#           which linearly scanned all unified text fixups for every emitted
#           region/BB.  With nmap this means roughly O(num_bbs * num_fixups),
#           e.g. thousands of regions times 80k+ fixups.
#         - This version sorts fixups once and uses bisect to query only the
#           fixups inside the current emitted region: O(logN + K) per region.
#         - Per-BB progress-bar output is disabled to avoid terminal IO overhead.
#         - Per-fixup verbose logging remains commented out.
#
#         Correctness behavior from fix3/fix6 is kept:
#         - Prefix/tail are patched from the unified .text fixup set.
#         - Kept BBs are also patched from the unified .text fixup set, not only
#           from BBL.Fixups.
#         - Address-like fixups are recomputed with the final padding-aware VA map.
#         """
#         import bisect  # wjw-add 2026-07-06 fix7
#
#         textSection = sectionChunk
#
#         # Record emitted .text start before writing prefix/BB/tail bytes.  # wjw-add 2026-07-06 fix8
#         text_emit_start = len(self.instBin)  # wjw-add 2026-07-06 fix8
#
#         shrink_begin = self.EI.shrinkObjStartFromText
#         shrink_end = self.EI.shrinkObjStartFromText + self.EI.shrinkedObjSize
#
#         logging.info(
#             "[TEXT-DEBUG] text_size=0x%x shrink_begin=0x%x shrink_end=0x%x prefix=0x%x tail=0x%x",
#             len(textSection),
#             shrink_begin,
#             shrink_end,
#             shrink_begin,
#             len(textSection) - shrink_end,
#         )
#
#         kept = sorted(self.keptBBContainer, key=lambda b: int(b.offsetFromSection))
#
#         def _fixup_key(FI):  # wjw-add 2026-07-06 fix7
#             return (
#                 int(getattr(FI, "offset", -1)),
#                 int(getattr(FI, "derefSz", 0)),
#                 int(getattr(FI, "VA", -1)),
#             )
#
#         def _fixup_score(FI):  # wjw-add 2026-07-06 fix7
#             score = 0
#             if getattr(FI, "newRefVal", None) is not None:
#                 score += 8
#             if getattr(FI, "refBB", None) is not None:
#                 score += 4
#             if hasattr(FI, "refTo") and self._is_address_like_value(getattr(FI, "refTo", 0)):
#                 score += 2
#             if getattr(FI, "target", None):
#                 score += 1
#             return score
#
#         def collect_all_text_fixups():  # wjw-add 2026-07-06 fix7
#             """
#             Collect every known .text fixup source once, then deduplicate.
#
#             This keeps the correctness fix for nmap C++ constructors while
#             avoiding repeated region-level full scans later.
#             """
#             candidates = []
#
#             for attr in ("fixupsInText", "fixupsOrphan", "fixupsSpecial"):
#                 for FI in getattr(self, attr, []) or []:
#                     candidates.append(FI)
#
#             for BBL in kept:
#                 for FI in getattr(BBL, "Fixups", []) or []:
#                     candidates.append(FI)
#
#             best = {}
#             text_size = len(textSection)
#
#             for FI in candidates:
#                 try:
#                     off = int(getattr(FI, "offset"))
#                     deref_sz = int(getattr(FI, "derefSz"))
#                 except Exception:
#                     continue
#
#                 if off < 0 or deref_sz <= 0:
#                     continue
#
#                 if off + deref_sz > text_size:
#                     # Keep this as warning because it indicates malformed metadata,
#                     # but it is not expected to happen frequently.  # wjw-mod 2026-07-06 fix7
#                     logging.warning(
#                         "[TextFixup] skip out-of-.text fixup: off=0x%x size=%d text_size=0x%x",
#                         off,
#                         deref_sz,
#                         text_size,
#                     )
#                     continue
#
#                 key = _fixup_key(FI)
#                 old = best.get(key)
#                 if old is None or _fixup_score(FI) > _fixup_score(old):
#                     best[key] = FI
#
#             out = sorted(best.values(), key=lambda x: (int(x.offset), int(x.derefSz)))
#             logging.info("[TEXT-DEBUG] unified text fixups: %d", len(out))
#             return out
#
#         all_text_fixups = collect_all_text_fixups()
#         all_text_fixup_offsets = [int(FI.offset) for FI in all_text_fixups]  # wjw-add 2026-07-06 fix7
#
#         def get_fixups_for_region(start, end):  # wjw-mod 2026-07-06 fix7
#             """
#             Return fixups fully contained in [start, end).
#
#             The previous implementation scanned all_text_fixups linearly for
#             every region.  This indexed version is substantially faster on
#             nmap/pdftohtml while preserving the same containment rule.
#             """
#             if start >= end or not all_text_fixups:
#                 return []
#
#             left = bisect.bisect_left(all_text_fixup_offsets, start)
#             right = bisect.bisect_left(all_text_fixup_offsets, end)
#
#             rel = []
#             for FI in all_text_fixups[left:right]:
#                 off = int(FI.offset)
#                 deref_sz = int(FI.derefSz)
#                 if start <= off and off + deref_sz <= end:
#                     rel.append(FI)
#
#             # all_text_fixups is already sorted by (offset, derefSz), and the
#             # slice preserves that order.  No extra sort here.  # wjw-mod 2026-07-06 fix7
#             return rel
#
#         def compute_text_fixup_value(FI, tag):  # wjw-add 2026-07-06 fix7
#             fallback = getattr(FI, "newRefVal", None)
#             newRefVal = self._compute_fixup_new_ref_value(FI, fallback)
#
#             if newRefVal is None:
#                 # This is kept for compatibility with existing metadata.  For
#                 # address-like targets, _compute_fixup_new_ref_value() returns
#                 # a value or raises.  # wjw-mod 2026-07-06 fix7
#                 logging.warning(
#                     "[%s] fixup has no computed value; keep original bytes: off=0x%x VA=0x%x target=%s",
#                     tag,
#                     int(getattr(FI, "offset", 0)),
#                     int(getattr(FI, "VA", 0)),
#                     str(getattr(FI, "target", "")),
#                 )
#                 return None
#
#             return newRefVal
#
#         patch_stats = {  # wjw-add 2026-07-06 fix7
#             "patched": 0,
#             "unchanged": 0,
#             "kept_original": 0,
#             "overlap_skipped": 0,
#             "regions": 0,
#             "regions_with_fixups": 0,
#             "fixup_candidates_visited": 0,
#         }
#
#         def emit_region_with_fixups(start, end, tag):  # wjw-mod 2026-07-06 fix7
#             if start >= end:
#                 return 0
#
#             patch_stats["regions"] += 1
#             rel = get_fixups_for_region(start, end)
#             patch_stats["fixup_candidates_visited"] += len(rel)
#
#             if not rel:
#                 self.instBin += textSection[start:end]
#                 return end - start
#
#             patch_stats["regions_with_fixups"] += 1
#             pos = start
#             emitted = 0
#
#             for FI in rel:
#                 off = int(FI.offset)
#                 deref_sz = int(FI.derefSz)
#
#                 if off < pos:
#                     patch_stats["overlap_skipped"] += 1
#                     # Verbose per-fixup logging is intentionally disabled for
#                     # benchmark performance.  Re-enable only when debugging an
#                     # individual fixup.  # wjw-mod 2026-07-06 fix7
#                     # logging.debug(
#                     #     "[%s] overlapping text fixup skipped: off=0x%x pos=0x%x size=%d",
#                     #     tag, off, pos, deref_sz,
#                     # )
#                     continue
#
#                 self.instBin += textSection[pos:off]
#                 emitted += off - pos
#
#                 newRefVal = compute_text_fixup_value(FI, tag)
#                 if newRefVal is None:
#                     patch_stats["kept_original"] += 1
#                     self.instBin += textSection[off:off + deref_sz]
#                 else:
#                     try:
#                         new_bytes = struct.pack(self.getFormat(deref_sz), newRefVal)
#                     except struct.error:
#                         logging.critical(
#                             "[%s] struct.pack failed: derefSz=%d newRefVal=%s off=0x%x VA=0x%x",
#                             tag,
#                             deref_sz,
#                             str(newRefVal),
#                             off,
#                             int(getattr(FI, "VA", 0)),
#                         )
#                         raise
#
#                     self.instBin += new_bytes
#
#                     old_bytes = textSection[off:off + deref_sz]
#                     if old_bytes != new_bytes:
#                         patch_stats["patched"] += 1
#                         # Verbose per-fixup logging is intentionally disabled
#                         # for benchmark performance.  # wjw-mod 2026-07-06 fix7
#                         # logging.debug(
#                         #     "[%s] patch text fixup off=0x%x VA=0x%x size=%d old=%s new=%s target=%s",
#                         #     tag,
#                         #     off,
#                         #     int(getattr(FI, "VA", 0)),
#                         #     deref_sz,
#                         #     old_bytes.hex(),
#                         #     new_bytes.hex(),
#                         #     str(getattr(FI, "target", "")),
#                         # )
#                     else:
#                         patch_stats["unchanged"] += 1
#
#                 emitted += deref_sz
#                 pos = off + deref_sz
#
#             self.instBin += textSection[pos:end]
#             emitted += end - pos
#             return emitted
#
#         # Step 1) prefix: [0, shrink_begin)
#         before_prefix = len(self.instBin)
#         emitted_prefix = emit_region_with_fixups(0, shrink_begin, tag="TextPrefix")
#         after_prefix = len(self.instBin)
#
#         logging.info(
#             "[TEXT-DEBUG] TextPrefix emitted=0x%x expected=0x%x",
#             after_prefix - before_prefix,
#             shrink_begin,
#         )
#
#         if after_prefix - before_prefix != shrink_begin or emitted_prefix != shrink_begin:
#             raise RuntimeError(
#                 "[TEXT-DEBUG] TextPrefix size mismatch: expected=0x%x actual=0x%x emitted=0x%x"
#                 % (shrink_begin, after_prefix - before_prefix, emitted_prefix)
#             )
#
#         # Step 2) kept BBs in shrink area.
#         before_bbls = len(self.instBin)
#         kept_count = 0  # wjw-add 2026-07-06 fix7
#
#         for BBL in kept:
#             secOff = int(BBL.offsetFromSection)
#             secEnd = secOff + int(BBL.size)
#
#             if secOff < shrink_begin or secEnd > shrink_end:
#                 logging.warning(
#                     "[TextBB] kept BB outside shrink object range: [0x%x,0x%x), shrink=[0x%x,0x%x)",
#                     secOff,
#                     secEnd,
#                     shrink_begin,
#                     shrink_end,
#                 )
#
#             emitted = emit_region_with_fixups(secOff, secEnd, tag="TextBB")
#             if emitted != int(BBL.size):
#                 raise RuntimeError(
#                     "[TEXT-DEBUG] TextBB size mismatch at off=0x%x: expected=0x%x emitted=0x%x"
#                     % (secOff, int(BBL.size), emitted)
#                 )
#
#             kept_count += 1
#
#         after_bbls = len(self.instBin)
#         expected_kept = sum(int(BBL.size) for BBL in kept)
#
#         logging.info(
#             "[TEXT-DEBUG] KeptBBs emitted=0x%x expected=0x%x kept_count=%d",
#             after_bbls - before_bbls,
#             expected_kept,
#             kept_count,
#         )
#
#         if after_bbls - before_bbls != expected_kept:
#             raise RuntimeError(
#                 "[TEXT-DEBUG] KeptBBs size mismatch: expected=0x%x actual=0x%x"
#                 % (expected_kept, after_bbls - before_bbls)
#             )
#
#         # Step 3) tail: [shrink_end, len(.text))
#         before_tail = len(self.instBin)
#         expected_tail = len(textSection) - shrink_end
#         emitted_tail = emit_region_with_fixups(shrink_end, len(textSection), tag="TextTail")
#         after_tail = len(self.instBin)
#
#         logging.info(
#             "[TEXT-DEBUG] TextTail emitted=0x%x expected=0x%x",
#             after_tail - before_tail,
#             expected_tail,
#         )
#
#         if after_tail - before_tail != expected_tail or emitted_tail != expected_tail:
#             raise RuntimeError(
#                 "[TEXT-DEBUG] TextTail size mismatch: expected=0x%x actual=0x%x emitted=0x%x"
#                 % (expected_tail, after_tail - before_tail, emitted_tail)
#             )
#
#         text_tail_padding = int(getattr(self, "_text_tail_padding", 0) or 0)
#         if text_tail_padding:
#             logging.info("[layout-align] append .text tail NOP padding: 0x%x", text_tail_padding)
#             self.instBin += b"\x90" * text_tail_padding
#
#         total_emitted = len(self.instBin) - text_emit_start
#         expected_total = shrink_begin + expected_kept + expected_tail + text_tail_padding
#
#         logging.info(
#             "[TEXT-DEBUG] text fixup summary: patched=%d unchanged=%d kept_original=%d overlap_skipped=%d regions=%d regions_with_fixups=%d fixups_visited=%d",
#             patch_stats["patched"],
#             patch_stats["unchanged"],
#             patch_stats["kept_original"],
#             patch_stats["overlap_skipped"],
#             patch_stats["regions"],
#             patch_stats["regions_with_fixups"],
#             patch_stats["fixup_candidates_visited"],
#         )
#
#         logging.info(
#             "[TEXT-DEBUG] text total emitted=0x%x expected=0x%x",
#             total_emitted,
#             expected_total,
#         )
#
#         if total_emitted != expected_total:
#             raise RuntimeError(
#                 "[TEXT-DEBUG] .text emitted size mismatch: expected=0x%x actual=0x%x"
#                 % (expected_total, total_emitted)
#             )
#

    # ------------------------------------------------------------
    # Original patchCodeSection kept for reference.  # wjw-mod 2026-07-07 fix13
    # ------------------------------------------------------------
#     def patchCodeSection(self, sectionChunk):  # wjw-add 2026-07-06
#         """
#         Patch .text in delete mode using a unified and indexed text-fixup view.
#
#         Correctness goals kept from fix3/fix9:
#         - Prefix/tail are patched from all known .text fixup sources.
#         - Kept BBs are also patched from all known .text fixup sources, not only
#           from BBL.Fixups.
#         - Address-like fixups are recomputed with the final padding-aware VA map.
#         - .text tail padding is emitted exactly once here.
#
#         Performance goals added in fix7/fix10:
#         - all_text_fixups is built and sorted once.
#         - per-region lookup uses bisect instead of scanning the whole fixup list.
#         - per-fixup verbose logging is kept commented out.
#         """
#         import bisect  # wjw-add 2026-07-06 fix10
#
#         textSection = sectionChunk
#         text_emit_start = len(self.instBin)  # wjw-add 2026-07-06 fix10
#         text_va_base = int(self.EP.getSectionVA(C.SEC_TEXT))  # wjw-add 2026-07-06 fix11
#         debug_text_fixups = os.environ.get('WJW_TEXT_FIXUP_DEBUG', '0') not in ('0', '', 'false', 'False')  # wjw-add 2026-07-06 fix11
#         strict_text_fixups = os.environ.get('WJW_TEXT_FIXUP_STRICT', '0') not in ('0', '', 'false', 'False')  # wjw-add 2026-07-06 fix11
#
#         shrink_begin = int(self.EI.shrinkObjStartFromText)
#         shrink_end = int(self.EI.shrinkObjStartFromText + self.EI.shrinkedObjSize)
#
#         logging.info(
#             "[TEXT-DEBUG] text_size=0x%x shrink_begin=0x%x shrink_end=0x%x prefix=0x%x tail=0x%x",
#             len(textSection),
#             shrink_begin,
#             shrink_end,
#             shrink_begin,
#             len(textSection) - shrink_end,
#         )
#
#         kept = sorted(self.keptBBContainer, key=lambda b: int(b.offsetFromSection))
#
#         def _fixup_key(FI):  # wjw-add 2026-07-06 fix10
#             # One encoded location should be patched at most once.  Some
#             # metadata paths may expose the same fixup both globally and via
#             # BBL.Fixups, and the VA field can differ in stale/orphan cases.
#             # Deduplicate primarily by encoded offset and width.  # wjw-mod 2026-07-06 fix10
#             return (
#                 int(getattr(FI, 'offset', -1)),
#                 int(getattr(FI, 'derefSz', 0)),
#             )
#
#         def _fixup_score(FI):  # wjw-add 2026-07-06 fix10
#             score = 0
#             if getattr(FI, 'newRefVal', None) is not None:
#                 score += 8
#             if getattr(FI, 'refBB', None) is not None:
#                 score += 4
#             if hasattr(FI, 'refTo') and self._is_address_like_value(getattr(FI, 'refTo', 0)):
#                 score += 2
#             if getattr(FI, 'target', None):
#                 score += 1
#             return score
#
#         def collect_all_text_fixups():  # wjw-add 2026-07-06 fix10
#             candidates = []
#
#             for attr in ('fixupsInText', 'fixupsOrphan', 'fixupsSpecial'):
#                 for FI in getattr(self, attr, []) or []:
#                     candidates.append(FI)
#
#             for BBL in kept:
#                 for FI in getattr(BBL, 'Fixups', []) or []:
#                     candidates.append(FI)
#
#             best = {}
#             text_size = len(textSection)
#
#             for FI in candidates:
#                 try:
#                     off = int(getattr(FI, 'offset'))
#                     deref_sz = int(getattr(FI, 'derefSz'))
#                 except Exception:
#                     continue
#
#                 if off < 0 or deref_sz <= 0:
#                     continue
#
#                 if off + deref_sz > text_size:
#                     logging.warning(
#                         "[TextFixup] skip out-of-.text fixup: off=0x%x size=%d text_size=0x%x",
#                         off, deref_sz, text_size,
#                     )
#                     continue
#
#                 key = _fixup_key(FI)
#                 old = best.get(key)
#                 if old is None or _fixup_score(FI) > _fixup_score(old):
#                     best[key] = FI
#
#             out = sorted(best.values(), key=lambda x: (int(x.offset), int(x.derefSz)))
#             logging.info("[TEXT-DEBUG] unified text fixups: %d", len(out))
#             return out
#
#         all_text_fixups = collect_all_text_fixups()
#         all_text_fixup_offsets = [int(FI.offset) for FI in all_text_fixups]  # wjw-add 2026-07-06 fix10
#
#         def get_fixups_for_region(start, end):  # wjw-mod 2026-07-06 fix10
#             if start >= end or not all_text_fixups:
#                 return []
#
#             left = bisect.bisect_left(all_text_fixup_offsets, start)
#             right = bisect.bisect_left(all_text_fixup_offsets, end)
#
#             rel = []
#             for FI in all_text_fixups[left:right]:
#                 off = int(FI.offset)
#                 deref_sz = int(FI.derefSz)
#                 if start <= off and off + deref_sz <= end:
#                     rel.append(FI)
#             return rel
#
#         def compute_text_fixup_value(FI, tag, new_operand_va=None):  # wjw-add 2026-07-06 fix11
#             fallback = getattr(FI, 'newRefVal', None)
#             newRefVal = self._compute_fixup_new_ref_value(
#                 FI,
#                 fallback,
#                 new_operand_va=new_operand_va,
#             )
#
#             if newRefVal is None:
#                 logging.warning(
#                     "[%s] fixup has no computed value; keep original bytes: off=0x%x VA=0x%x target=%s",
#                     tag,
#                     int(getattr(FI, 'offset', 0)),
#                     int(getattr(FI, 'VA', 0)),
#                     str(getattr(FI, 'target', '')),
#                 )
#                 return None
#
#             return newRefVal
#
#         patch_stats = {  # wjw-add 2026-07-06 fix10
#             'patched': 0,
#             'unchanged': 0,
#             'kept_original': 0,
#             'overlap_skipped': 0,
#             'regions': 0,
#             'regions_with_fixups': 0,
#             'fixup_candidates_visited': 0,
#         }
#
#         def emit_region_with_fixups(start, end, tag):  # wjw-mod 2026-07-06 fix10
#             if start >= end:
#                 return 0
#
#             patch_stats['regions'] += 1
#             rel = get_fixups_for_region(start, end)
#             patch_stats['fixup_candidates_visited'] += len(rel)
#
#             if not rel:
#                 self.instBin += textSection[start:end]
#                 return end - start
#
#             patch_stats['regions_with_fixups'] += 1
#             pos = start
#             emitted = 0
#
#             for FI in rel:
#                 off = int(FI.offset)
#                 deref_sz = int(FI.derefSz)
#
#                 if off < pos:
#                     patch_stats['overlap_skipped'] += 1
#                     # Verbose per-fixup logging is intentionally disabled for
#                     # benchmark performance.  Re-enable only when debugging an
#                     # individual .text fixup.  # wjw-mod 2026-07-06 fix10
#                     # logging.debug(
#                     #     "[%s] overlapping text fixup skipped: off=0x%x pos=0x%x size=%d",
#                     #     tag, off, pos, deref_sz,
#                     # )
#                     continue
#
#                 self.instBin += textSection[pos:off]
#                 emitted += off - pos
#
#                 # After copying bytes up to FI.offset, the current output cursor
#                 # is exactly the final encoded-operand position in the new .text.
#                 # Use it for PC-relative fixups instead of deriving the source
#                 # address only from ranges.  # wjw-add 2026-07-06 fix11
#                 new_operand_va = text_va_base + (len(self.instBin) - text_emit_start)
#
#                 if debug_text_fixups:
#                     mapped_new_operand_va = None
#                     try:
#                         if getattr(self, '_delete_shift_va', None) is not None:
#                             mapped_new_operand_va = self._delete_shift_va(int(getattr(FI, 'VA', 0)))
#                     except Exception:
#                         mapped_new_operand_va = None
#                     if mapped_new_operand_va != new_operand_va:
#                         logging.warning(
#                             "[TEXT-FIXUP-SRC-MISMATCH] tag=%s off=0x%x oldVA=0x%x mappedNewVA=%s actualNewVA=0x%x reloc=%s target=%s",
#                             tag,
#                             off,
#                             int(getattr(FI, 'VA', 0)),
#                             'None' if mapped_new_operand_va is None else hex(int(mapped_new_operand_va)),
#                             int(new_operand_va),
#                             str(getattr(FI, 'reloc_type', '')),
#                             str(getattr(FI, 'target', '')),
#                         )
#
#                 newRefVal = compute_text_fixup_value(FI, tag, new_operand_va=new_operand_va)
#                 if newRefVal is None:
#                     patch_stats['kept_original'] += 1
#                     self.instBin += textSection[off:off + deref_sz]
#                 else:
#                     try:
#                         new_bytes = struct.pack(self.getFormat(deref_sz), newRefVal)
#                     except struct.error:
#                         logging.critical(
#                             "[%s] struct.pack failed: derefSz=%d newRefVal=%s off=0x%x VA=0x%x",
#                             tag, deref_sz, str(newRefVal), off, int(getattr(FI, 'VA', 0)),
#                         )
#                         raise
#
#                     _log_pcrel_probe('metadata-selected-patched-value', tag, off, off + deref_sz, new_operand_va=new_operand_va, FI=FI, new_bytes=new_bytes)  # wjw-add 2026-07-07

                    # Optional PC-relative self-check: after encoding, decode
#                     # the target from the final operand VA and compare it with
#                     # the remapped FI.refTo.  This catches cases like pdftohtml's
#                     # call strlen@plt jumping into .dynstr.  # wjw-add 2026-07-06 fix11
#                     try:
#                         reloc_num = getattr(FI, 'reloc_type_num', None)
#                         if reloc_num is None:
#                             reloc_num = (int(getattr(FI, 'type_bits', 0)) >> 16) & 0xFFFF
#                         is_pc_relative = bool(getattr(FI, 'isRela', False)) or reloc_num in getattr(C, 'X64_PC_REL_RELOCS_NUM', set())
#                         old_ref = int(getattr(FI, 'refTo')) if hasattr(FI, 'refTo') else None
#                         if is_pc_relative and old_ref is not None and self._is_address_like_value(old_ref):
#                             expected_target = self._delete_shift_va(old_ref) if getattr(self, '_delete_shift_va', None) is not None else old_ref
#                             signed_val = struct.unpack(self.getFormat(deref_sz), new_bytes)[0]
#                             decoded_target = int(new_operand_va) + int(deref_sz) + int(signed_val)
#                             if expected_target is not None and int(decoded_target) != int(expected_target):
#                                 msg = (
#                                     "[TEXT-PCREL-VERIFY-FAIL] tag=%s off=0x%x oldVA=0x%x newOperandVA=0x%x "
#                                     "decodedTarget=0x%x expectedTarget=0x%x reloc=%s target=%s"
#                                     % (
#                                         tag,
#                                         off,
#                                         int(getattr(FI, 'VA', 0)),
#                                         int(new_operand_va),
#                                         int(decoded_target),
#                                         int(expected_target),
#                                         str(getattr(FI, 'reloc_type', '')),
#                                         str(getattr(FI, 'target', '')),
#                                     )
#                                 )
#                                 if strict_text_fixups:
#                                     raise RuntimeError(msg)
#                                 logging.warning(msg)
#                     except RuntimeError:
#                         raise
#                     except Exception as e:
#                         if debug_text_fixups:
#                             logging.warning(
#                                 "[%s] text PC-relative verify skipped: off=0x%x err=%s",
#                                 tag, off, str(e),
#                             )
#
#                     self.instBin += new_bytes
#
#                     old_bytes = textSection[off:off + deref_sz]
#                     if old_bytes != new_bytes:
#                         patch_stats['patched'] += 1
#                         if debug_text_fixups:
#                             logging.warning(
#                                 "[TEXT-FIXUP-PATCHED] tag=%s off=0x%x oldVA=0x%x newOperandVA=0x%x size=%d old=%s new=%s reloc=%s target=%s",
#                                 tag,
#                                 off,
#                                 int(getattr(FI, 'VA', 0)),
#                                 int(new_operand_va),
#                                 deref_sz,
#                                 old_bytes.hex(),
#                                 new_bytes.hex(),
#                                 str(getattr(FI, 'reloc_type', '')),
#                                 str(getattr(FI, 'target', '')),
#                             )
#                     else:
#                         patch_stats['unchanged'] += 1
#
#                 emitted += deref_sz
#                 pos = off + deref_sz
#
#             self.instBin += textSection[pos:end]
#             emitted += end - pos
#             return emitted
#
#         # Step 1) prefix: [0, shrink_begin)
#         before_prefix = len(self.instBin)
#         emitted_prefix = emit_region_with_fixups(0, shrink_begin, tag='TextPrefix')
#         after_prefix = len(self.instBin)
#
#         logging.info(
#             "[TEXT-DEBUG] TextPrefix emitted=0x%x expected=0x%x",
#             after_prefix - before_prefix,
#             shrink_begin,
#         )
#
#         if after_prefix - before_prefix != shrink_begin or emitted_prefix != shrink_begin:
#             raise RuntimeError(
#                 "[TEXT-DEBUG] TextPrefix size mismatch: expected=0x%x actual=0x%x emitted=0x%x"
#                 % (shrink_begin, after_prefix - before_prefix, emitted_prefix)
#             )
#
#         # Step 2) kept BBs in shrink area.
#         before_bbls = len(self.instBin)
#         kept_count = 0  # wjw-add 2026-07-06 fix10
#
#         for BBL in kept:
#             secOff = int(BBL.offsetFromSection)
#             secEnd = secOff + int(BBL.size)
#
#             if secOff < shrink_begin or secEnd > shrink_end:
#                 logging.warning(
#                     "[TextBB] kept BB outside shrink object range: [0x%x,0x%x), shrink=[0x%x,0x%x)",
#                     secOff, secEnd, shrink_begin, shrink_end,
#                 )
#
#             emitted = emit_region_with_fixups(secOff, secEnd, tag='TextBB')
#             if emitted != int(BBL.size):
#                 raise RuntimeError(
#                     "[TEXT-DEBUG] TextBB size mismatch at off=0x%x: expected=0x%x emitted=0x%x"
#                     % (secOff, int(BBL.size), emitted)
#                 )
#
#             kept_count += 1
#
#         after_bbls = len(self.instBin)
#         expected_kept = sum(int(BBL.size) for BBL in kept)
#
#         logging.info(
#             "[TEXT-DEBUG] KeptBBs emitted=0x%x expected=0x%x kept_count=%d",
#             after_bbls - before_bbls,
#             expected_kept,
#             kept_count,
#         )
#
#         if after_bbls - before_bbls != expected_kept:
#             raise RuntimeError(
#                 "[TEXT-DEBUG] KeptBBs size mismatch: expected=0x%x actual=0x%x"
#                 % (expected_kept, after_bbls - before_bbls)
#             )
#
#         # Step 3) tail: [shrink_end, len(.text))
#         before_tail = len(self.instBin)
#         expected_tail = len(textSection) - shrink_end
#         emitted_tail = emit_region_with_fixups(shrink_end, len(textSection), tag='TextTail')
#         after_tail = len(self.instBin)
#
#         logging.info(
#             "[TEXT-DEBUG] TextTail emitted=0x%x expected=0x%x",
#             after_tail - before_tail,
#             expected_tail,
#         )
#
#         if after_tail - before_tail != expected_tail or emitted_tail != expected_tail:
#             raise RuntimeError(
#                 "[TEXT-DEBUG] TextTail size mismatch: expected=0x%x actual=0x%x emitted=0x%x"
#                 % (expected_tail, after_tail - before_tail, emitted_tail)
#             )
#
#         text_tail_padding = int(getattr(self, '_text_tail_padding', 0) or 0)
#         if text_tail_padding:
#             logging.info("[layout-align] append .text tail NOP padding: 0x%x", text_tail_padding)
#             self.instBin += b'\x90' * text_tail_padding
#
#         total_emitted = len(self.instBin) - text_emit_start
#         expected_total = shrink_begin + expected_kept + expected_tail + text_tail_padding
#
#         logging.info(
#             "[TEXT-DEBUG] text fixup summary: patched=%d unchanged=%d kept_original=%d overlap_skipped=%d regions=%d regions_with_fixups=%d fixups_visited=%d",
#             patch_stats['patched'],
#             patch_stats['unchanged'],
#             patch_stats['kept_original'],
#             patch_stats['overlap_skipped'],
#             patch_stats['regions'],
#             patch_stats['regions_with_fixups'],
#             patch_stats['fixup_candidates_visited'],
#         )
#
#         logging.info(
#             "[TEXT-DEBUG] text total emitted=0x%x expected=0x%x",
#             total_emitted,
#             expected_total,
#         )
#
#         if total_emitted != expected_total:
#             raise RuntimeError(
#                 "[TEXT-DEBUG] .text emitted size mismatch: expected=0x%x actual=0x%x"
#                 % (expected_total, total_emitted)
#             )

    def patchCodeSection(self, sectionChunk):  # wjw-add 2026-07-07
        """
        Patch .text in delete mode using a unified and indexed text-fixup view.

        Correctness goals kept from fix3/fix9:
        - Prefix/tail are patched from all known .text fixup sources.
        - Kept BBs are also patched from all known .text fixup sources, not only
          from BBL.Fixups.
        - Address-like fixups are recomputed with the final padding-aware VA map.
        - .text tail padding is emitted exactly once here.

        Performance goals added in fix7/fix10:
        - all_text_fixups is built and sorted once.
        - per-region lookup uses bisect instead of scanning the whole fixup list.
        - per-fixup verbose logging is kept commented out.
        """
        import bisect  # wjw-add 2026-07-06 fix10

        textSection = sectionChunk
        text_emit_start = len(self.instBin)  # wjw-add 2026-07-06 fix10
        text_va_base = int(self.EP.getSectionVA(C.SEC_TEXT))  # wjw-add 2026-07-06 fix11
        debug_text_fixups = os.environ.get('TEXT_FIXUP_DEBUG', os.environ.get('WJW_TEXT_FIXUP_DEBUG', '0')) not in ('0', '', 'false', 'False')  # wjw-add 2026-07-07 fix13
        strict_text_fixups = os.environ.get('TEXT_FIXUP_STRICT', os.environ.get('WJW_TEXT_FIXUP_STRICT', '0')) not in ('0', '', 'false', 'False')  # wjw-add 2026-07-07 fix13
        trace_fixup_offset_s = os.environ.get('TEXT_FIXUP_TRACE_OFFSET', os.environ.get('WJW_TEXT_FIXUP_TRACE_OFFSET', ''))  # wjw-add 2026-07-07 fix13
        trace_fixup_offset = None  # wjw-add 2026-07-07 fix13
        if trace_fixup_offset_s:  # wjw-add 2026-07-07 fix13
            try:  # wjw-add 2026-07-07 fix13
                trace_fixup_offset = int(trace_fixup_offset_s, 0)  # wjw-add 2026-07-07 fix13
            except Exception:  # wjw-add 2026-07-07 fix13
                trace_fixup_offset = None  # wjw-add 2026-07-07 fix13

        # wjw-add 2026-07-07
        # Diagnostic-only probe for a suspected PC-relative operand offset.
        # This does not special-case pdftohtml/copyString/strlen and does not
        # repair bytes.  It only classifies whether a given old .text operand
        # offset is handled by metadata fixups or is copied raw after layout
        # movement.
        probe_offset_s = os.environ.get('TEXT_PCREL_PROBE_OFFSET', trace_fixup_offset_s)
        probe_offset = None
        if probe_offset_s:
            try:
                probe_offset = int(probe_offset_s, 0)
            except Exception:
                probe_offset = None

        shrink_begin = int(self.EI.shrinkObjStartFromText)
        shrink_end = int(self.EI.shrinkObjStartFromText + self.EI.shrinkedObjSize)

        logging.info(
            "[TEXT-DEBUG] text_size=0x%x shrink_begin=0x%x shrink_end=0x%x prefix=0x%x tail=0x%x",
            len(textSection),
            shrink_begin,
            shrink_end,
            shrink_begin,
            len(textSection) - shrink_end,
        )

        kept = sorted(self.keptBBContainer, key=lambda b: int(b.offsetFromSection))

        def _fixup_key(FI):  # wjw-add 2026-07-06 fix10
            # One encoded location should be patched at most once.  Some
            # metadata paths may expose the same fixup both globally and via
            # BBL.Fixups, and the VA field can differ in stale/orphan cases.
            # Deduplicate primarily by encoded offset and width.  # wjw-mod 2026-07-06 fix10
            return (
                int(getattr(FI, 'offset', -1)),
                int(getattr(FI, 'derefSz', 0)),
            )

        def _fixup_score(FI):  # wjw-add 2026-07-07 fix13
            # Prefer records that can be recomputed from a real target over
            # records that only carry a precomputed newRefVal.  A stale duplicate
            # with old/newRefVal can otherwise win and preserve an old rel32.
            score = 0

            reloc_num = getattr(FI, 'reloc_type_num', None)
            if reloc_num is None:
                try:
                    reloc_num = (int(getattr(FI, 'type_bits', 0)) >> 16) & 0xFFFF
                except Exception:
                    reloc_num = None

            is_pc_relative = (
                bool(getattr(FI, 'isRela', False))
                or reloc_num in getattr(C, 'X64_PC_REL_RELOCS_NUM', set())
            )

            has_address_ref = False
            if hasattr(FI, 'refTo'):
                try:
                    has_address_ref = self._is_address_like_value(int(FI.refTo))
                except Exception:
                    has_address_ref = False

            if has_address_ref:
                score += 64
            if is_pc_relative:
                score += 32
            if reloc_num is not None:
                score += 16
            if getattr(FI, 'target', None):
                score += 8
            if getattr(FI, 'refBB', None) is not None:
                score += 4
            if getattr(FI, 'newRefVal', None) is not None:
                score += 1

            return score

        def collect_all_text_fixups():  # wjw-add 2026-07-06 fix10
            candidates = []

            for attr in ('fixupsInText', 'fixupsOrphan', 'fixupsSpecial'):
                for FI in getattr(self, attr, []) or []:
                    candidates.append(FI)

            for BBL in kept:
                for FI in getattr(BBL, 'Fixups', []) or []:
                    candidates.append(FI)

            best = {}
            text_size = len(textSection)

            for FI in candidates:
                try:
                    off = int(getattr(FI, 'offset'))
                    deref_sz = int(getattr(FI, 'derefSz'))
                except Exception:
                    continue

                if off < 0 or deref_sz <= 0:
                    continue

                if off + deref_sz > text_size:
                    logging.warning(
                        "[TextFixup] skip out-of-.text fixup: off=0x%x size=%d text_size=0x%x",
                        off, deref_sz, text_size,
                    )
                    continue

                key = _fixup_key(FI)
                old = best.get(key)
                if old is None or _fixup_score(FI) > _fixup_score(old):
                    best[key] = FI

            out = sorted(best.values(), key=lambda x: (int(x.offset), int(x.derefSz)))

            if debug_text_fixups and trace_fixup_offset is not None:  # wjw-add 2026-07-07 fix13
                traced = [FI for FI in candidates if int(getattr(FI, 'offset', -1)) == trace_fixup_offset]  # wjw-add 2026-07-07 fix13
                logging.warning(  # wjw-add 2026-07-07 fix13
                    "[TEXT-FIXUP-TRACE] offset=0x%x candidate_count=%d",  # wjw-add 2026-07-07 fix13
                    trace_fixup_offset, len(traced)  # wjw-add 2026-07-07 fix13
                )  # wjw-add 2026-07-07 fix13
                for idx, cand in enumerate(traced):  # wjw-add 2026-07-07 fix13
                    logging.warning(  # wjw-add 2026-07-07 fix13
                        "[TEXT-FIXUP-TRACE] cand=%d score=%d off=0x%x VA=0x%x derefSz=%s derefVal=%s refTo=%s newRefVal=%s reloc=%s target=%s",  # wjw-add 2026-07-07 fix13
                        idx, _fixup_score(cand), int(getattr(cand, 'offset', -1)), int(getattr(cand, 'VA', 0)),  # wjw-add 2026-07-07 fix13
                        str(getattr(cand, 'derefSz', '')), str(getattr(cand, 'derefVal', '')),  # wjw-add 2026-07-07 fix13
                        str(getattr(cand, 'refTo', '')), str(getattr(cand, 'newRefVal', '')),  # wjw-add 2026-07-07 fix13
                        str(getattr(cand, 'reloc_type', '')), str(getattr(cand, 'target', ''))  # wjw-add 2026-07-07 fix13
                    )  # wjw-add 2026-07-07 fix13
                selected = best.get((trace_fixup_offset, 4)) or best.get((trace_fixup_offset, 8)) or best.get((trace_fixup_offset, 1)) or best.get((trace_fixup_offset, 2))  # wjw-add 2026-07-07 fix13
                if selected is not None:  # wjw-add 2026-07-07 fix13
                    logging.warning(  # wjw-add 2026-07-07 fix13
                        "[TEXT-FIXUP-TRACE] selected score=%d off=0x%x VA=0x%x derefSz=%s derefVal=%s refTo=%s newRefVal=%s reloc=%s target=%s",  # wjw-add 2026-07-07 fix13
                        _fixup_score(selected), int(getattr(selected, 'offset', -1)), int(getattr(selected, 'VA', 0)),  # wjw-add 2026-07-07 fix13
                        str(getattr(selected, 'derefSz', '')), str(getattr(selected, 'derefVal', '')),  # wjw-add 2026-07-07 fix13
                        str(getattr(selected, 'refTo', '')), str(getattr(selected, 'newRefVal', '')),  # wjw-add 2026-07-07 fix13
                        str(getattr(selected, 'reloc_type', '')), str(getattr(selected, 'target', ''))  # wjw-add 2026-07-07 fix13
                    )  # wjw-add 2026-07-07 fix13

            logging.info("[TEXT-DEBUG] unified text fixups: %d", len(out))
            return out

        all_text_fixups = collect_all_text_fixups()
        all_text_fixup_offsets = [int(FI.offset) for FI in all_text_fixups]  # wjw-add 2026-07-06 fix10

        # wjw-add 2026-07-07
        probe_state = {
            'enabled': probe_offset is not None,
            'seen_region': False,
            'metadata_candidate': False,
            'metadata_patched': False,
            'raw_copy_seen': False,
            'status': 'DISABLED' if probe_offset is None else 'NOT_SEEN',
        }

        def _section_name_for_va(va):  # wjw-add 2026-07-07
            try:
                v = int(va)
                for sec in self.EP.elf.iter_sections():
                    start_va = int(sec['sh_addr'] or 0)
                    size = int(sec['sh_size'] or 0)
                    if size <= 0:
                        continue
                    if start_va <= v < start_va + size:
                        return sec.name
            except Exception:
                pass
            return 'UNKNOWN'

        def _is_executable_va(va):  # wjw-add 2026-07-07
            try:
                v = int(va)
                for sec in self.EP.elf.iter_sections():
                    start_va = int(sec['sh_addr'] or 0)
                    size = int(sec['sh_size'] or 0)
                    flags = int(sec['sh_flags'] or 0)
                    if size <= 0:
                        continue
                    if start_va <= v < start_va + size:
                        return bool(flags & 0x4), sec.name
            except Exception:
                pass
            return False, 'UNKNOWN'

        def _remap_probe_target(old_target):  # wjw-add 2026-07-07
            try:
                old_target = int(old_target)
                if getattr(self, '_delete_shift_va', None) is not None:
                    mapped = self._delete_shift_va(old_target)
                    if mapped is not None:
                        return int(mapped)
            except Exception:
                pass
            return int(old_target)

        def _decode_direct_pcrel_probe(operand_off):  # wjw-add 2026-07-07
            # Decode only common x86-64 direct rel32 control-flow encodings
            # at a known operand offset: E8/E9 disp32 and 0F 8? disp32.
            try:
                off = int(operand_off)
                if off < 0 or off + 4 > len(textSection):
                    return None
                if off >= 1 and textSection[off - 1] in (0xE8, 0xE9):
                    instr_off = off - 1
                    opcode = textSection[instr_off]
                    kind = 'call_rel32' if opcode == 0xE8 else 'jmp_rel32'
                elif off >= 2 and textSection[off - 2] == 0x0F and 0x80 <= textSection[off - 1] <= 0x8F:
                    instr_off = off - 2
                    opcode = (textSection[off - 2] << 8) | textSection[off - 1]
                    kind = 'jcc_rel32'
                else:
                    return None

                old_bytes = textSection[off:off + 4]
                old_disp = struct.unpack('<i', old_bytes)[0]
                old_operand_va = text_va_base + off
                old_instr_va = text_va_base + instr_off
                old_target = old_operand_va + 4 + old_disp
                return {
                    'kind': kind,
                    'opcode': opcode,
                    'instr_off': instr_off,
                    'operand_off': off,
                    'old_operand_va': old_operand_va,
                    'old_instr_va': old_instr_va,
                    'old_bytes': old_bytes,
                    'old_disp': old_disp,
                    'old_target': old_target,
                }
            except Exception:
                return None

        def _log_pcrel_probe(stage, tag, start, end, new_operand_va=None, FI=None, new_bytes=None):  # wjw-add 2026-07-07
            if probe_offset is None:
                return
            try:
                off = int(probe_offset)
                start = int(start)
                end = int(end)
                if not (start <= off and off + 4 <= end):
                    return

                probe_state['seen_region'] = True
                decoded = _decode_direct_pcrel_probe(off)
                if decoded is None:
                    probe_state['status'] = 'NOT_DIRECT_REL32_AT_OPERAND'
                    logging.warning(
                        "[TEXT-PCREL-PROBE] stage=%s tag=%s oldOperandOff=0x%x region=[0x%x,0x%x) status=NOT_DIRECT_REL32_AT_OPERAND bytes=%s",
                        stage, tag, off, start, end, textSection[off:off + 4].hex(),
                    )
                    return

                if new_operand_va is None:
                    # If the probe is inside a raw copied gap, derive its final
                    # output operand VA from the current output cursor plus the
                    # distance from the gap start to the probe operand.
                    new_operand_va = text_va_base + (len(self.instBin) - text_emit_start) + (off - start)

                exec_target, old_target_sec = _is_executable_va(decoded['old_target'])
                expected_target = _remap_probe_target(decoded['old_target']) if exec_target else decoded['old_target']
                expected_disp = int(expected_target) - (int(new_operand_va) + 4)
                expected_in_i32 = -(1 << 31) <= expected_disp <= (1 << 31) - 1
                expected_bytes = struct.pack('<i', expected_disp) if expected_in_i32 else b''

                actual_bytes = new_bytes if new_bytes is not None else decoded['old_bytes']
                actual_disp = struct.unpack('<i', actual_bytes)[0]
                actual_target = int(new_operand_va) + 4 + int(actual_disp)
                actual_sec = _section_name_for_va(actual_target)

                metadata = FI is not None
                if metadata:
                    probe_state['metadata_candidate'] = True
                else:
                    probe_state['raw_copy_seen'] = True

                if metadata and new_bytes is not None and actual_bytes != decoded['old_bytes']:
                    probe_state['metadata_patched'] = True

                if not exec_target:
                    status = 'SKIP_NON_EXEC_OLD_TARGET'
                elif not expected_in_i32:
                    status = 'EXPECTED_DISP_OUT_OF_I32'
                elif int(actual_target) == int(expected_target):
                    status = 'OK'
                elif metadata:
                    status = 'METADATA_WRONG_TARGET'
                else:
                    status = 'MISSED_METADATA_RAW_COPY'

                probe_state['status'] = status

                logging.warning(
                    "[TEXT-PCREL-PROBE] stage=%s tag=%s oldOperandOff=0x%x oldInstrOff=0x%x kind=%s "
                    "oldInstrVA=0x%x oldOperandVA=0x%x newOperandVA=0x%x oldBytes=%s actualBytes=%s "
                    "expectedBytes=%s oldTarget=0x%x oldTargetSec=%s expectedTarget=0x%x actualTarget=0x%x actualTargetSec=%s "
                    "metadata=%s status=%s",
                    stage,
                    tag,
                    off,
                    int(decoded['instr_off']),
                    decoded['kind'],
                    int(decoded['old_instr_va']),
                    int(decoded['old_operand_va']),
                    int(new_operand_va),
                    decoded['old_bytes'].hex(),
                    actual_bytes.hex(),
                    expected_bytes.hex() if expected_bytes else 'OUT_OF_I32',
                    int(decoded['old_target']),
                    old_target_sec,
                    int(expected_target),
                    int(actual_target),
                    actual_sec,
                    'yes' if metadata else 'no',
                    status,
                )

                if FI is not None:
                    logging.warning(
                        "[TEXT-PCREL-PROBE-FI] off=0x%x VA=0x%x derefSz=%s derefVal=%s refTo=%s newRefVal=%s reloc=%s target=%s score=%s",
                        int(getattr(FI, 'offset', -1)),
                        int(getattr(FI, 'VA', 0)),
                        str(getattr(FI, 'derefSz', '')),
                        str(getattr(FI, 'derefVal', '')),
                        str(getattr(FI, 'refTo', '')),
                        str(getattr(FI, 'newRefVal', '')),
                        str(getattr(FI, 'reloc_type', '')),
                        str(getattr(FI, 'target', '')),
                        str(_fixup_score(FI)),
                    )
            except Exception as e:
                logging.warning(
                    "[TEXT-PCREL-PROBE] stage=%s tag=%s oldOperandOff=%s status=PROBE_ERROR err=%s",
                    stage, tag, str(probe_offset), str(e),
                )

        def get_fixups_for_region(start, end):  # wjw-mod 2026-07-06 fix10
            if start >= end or not all_text_fixups:
                return []

            left = bisect.bisect_left(all_text_fixup_offsets, start)
            right = bisect.bisect_left(all_text_fixup_offsets, end)

            rel = []
            for FI in all_text_fixups[left:right]:
                off = int(FI.offset)
                deref_sz = int(FI.derefSz)
                if start <= off and off + deref_sz <= end:
                    rel.append(FI)
            return rel

        def compute_text_fixup_value(FI, tag, new_operand_va=None):  # wjw-add 2026-07-06 fix11
            fallback = getattr(FI, 'newRefVal', None)
            newRefVal = self._compute_fixup_new_ref_value(
                FI,
                fallback,
                new_operand_va=new_operand_va,
            )

            if newRefVal is None:
                logging.warning(
                    "[%s] fixup has no computed value; keep original bytes: off=0x%x VA=0x%x target=%s",
                    tag,
                    int(getattr(FI, 'offset', 0)),
                    int(getattr(FI, 'VA', 0)),
                    str(getattr(FI, 'target', '')),
                )
                return None

            return newRefVal

        patch_stats = {  # wjw-add 2026-07-06 fix10
            'patched': 0,
            'unchanged': 0,
            'kept_original': 0,
            'overlap_skipped': 0,
            'regions': 0,
            'regions_with_fixups': 0,
            'fixup_candidates_visited': 0,
        }

        def emit_region_with_fixups(start, end, tag):  # wjw-mod 2026-07-06 fix10
            if start >= end:
                return 0

            patch_stats['regions'] += 1
            rel = get_fixups_for_region(start, end)
            patch_stats['fixup_candidates_visited'] += len(rel)

            if not rel:
                _log_pcrel_probe('raw-region-no-fixups', tag, start, end)  # wjw-add 2026-07-07
                self.instBin += textSection[start:end]
                return end - start

            patch_stats['regions_with_fixups'] += 1
            pos = start
            emitted = 0

            for FI in rel:
                off = int(FI.offset)
                deref_sz = int(FI.derefSz)

                if off < pos:
                    patch_stats['overlap_skipped'] += 1
                    # Verbose per-fixup logging is intentionally disabled for
                    # benchmark performance.  Re-enable only when debugging an
                    # individual .text fixup.  # wjw-mod 2026-07-06 fix10
                    # logging.debug(
                    #     "[%s] overlapping text fixup skipped: off=0x%x pos=0x%x size=%d",
                    #     tag, off, pos, deref_sz,
                    # )
                    continue

                _log_pcrel_probe('raw-gap-before-fixup', tag, pos, off)  # wjw-add 2026-07-07
                self.instBin += textSection[pos:off]
                emitted += off - pos

                # After copying bytes up to FI.offset, the current output cursor
                # is exactly the final encoded-operand position in the new .text.
                # Use it for PC-relative fixups instead of deriving the source
                # address only from ranges.  # wjw-add 2026-07-06 fix11
                new_operand_va = text_va_base + (len(self.instBin) - text_emit_start)

                if debug_text_fixups:
                    mapped_new_operand_va = None
                    try:
                        if getattr(self, '_delete_shift_va', None) is not None:
                            mapped_new_operand_va = self._delete_shift_va(int(getattr(FI, 'VA', 0)))
                    except Exception:
                        mapped_new_operand_va = None
                    if mapped_new_operand_va != new_operand_va:
                        logging.warning(
                            "[TEXT-FIXUP-SRC-MISMATCH] tag=%s off=0x%x oldVA=0x%x mappedNewVA=%s actualNewVA=0x%x reloc=%s target=%s",
                            tag,
                            off,
                            int(getattr(FI, 'VA', 0)),
                            'None' if mapped_new_operand_va is None else hex(int(mapped_new_operand_va)),
                            int(new_operand_va),
                            str(getattr(FI, 'reloc_type', '')),
                            str(getattr(FI, 'target', '')),
                        )

                newRefVal = compute_text_fixup_value(FI, tag, new_operand_va=new_operand_va)
                if newRefVal is None:
                    patch_stats['kept_original'] += 1
                    _log_pcrel_probe('metadata-selected-keep-original', tag, off, off + deref_sz, new_operand_va=new_operand_va, FI=FI)  # wjw-add 2026-07-07
                    self.instBin += textSection[off:off + deref_sz]
                else:
                    try:
                        new_bytes = struct.pack(self.getFormat(deref_sz), newRefVal)
                    except struct.error:
                        logging.critical(
                            "[%s] struct.pack failed: derefSz=%d newRefVal=%s off=0x%x VA=0x%x",
                            tag, deref_sz, str(newRefVal), off, int(getattr(FI, 'VA', 0)),
                        )
                        raise

                    # Optional PC-relative self-check: after encoding, decode
                    # the target from the final operand VA and compare it with
                    # the remapped FI.refTo.  This catches cases like pdftohtml's
                    # call strlen@plt jumping into .dynstr.  # wjw-add 2026-07-06 fix11
                    try:
                        reloc_num = getattr(FI, 'reloc_type_num', None)
                        if reloc_num is None:
                            reloc_num = (int(getattr(FI, 'type_bits', 0)) >> 16) & 0xFFFF
                        is_pc_relative = bool(getattr(FI, 'isRela', False)) or reloc_num in getattr(C, 'X64_PC_REL_RELOCS_NUM', set())
                        old_ref = int(getattr(FI, 'refTo')) if hasattr(FI, 'refTo') else None
                        if is_pc_relative and old_ref is not None and self._is_address_like_value(old_ref):
                            expected_target = self._delete_shift_va(old_ref) if getattr(self, '_delete_shift_va', None) is not None else old_ref
                            signed_val = struct.unpack(self.getFormat(deref_sz), new_bytes)[0]
                            decoded_target = int(new_operand_va) + int(deref_sz) + int(signed_val)
                            if expected_target is not None and int(decoded_target) != int(expected_target):
                                msg = (
                                    "[TEXT-PCREL-VERIFY-FAIL] tag=%s off=0x%x oldVA=0x%x newOperandVA=0x%x "
                                    "decodedTarget=0x%x expectedTarget=0x%x reloc=%s target=%s"
                                    % (
                                        tag,
                                        off,
                                        int(getattr(FI, 'VA', 0)),
                                        int(new_operand_va),
                                        int(decoded_target),
                                        int(expected_target),
                                        str(getattr(FI, 'reloc_type', '')),
                                        str(getattr(FI, 'target', '')),
                                    )
                                )
                                if strict_text_fixups:
                                    raise RuntimeError(msg)
                                logging.warning(msg)
                    except RuntimeError:
                        raise
                    except Exception as e:
                        if debug_text_fixups:
                            logging.warning(
                                "[%s] text PC-relative verify skipped: off=0x%x err=%s",
                                tag, off, str(e),
                            )

                    self.instBin += new_bytes

                    old_bytes = textSection[off:off + deref_sz]
                    if old_bytes != new_bytes:
                        patch_stats['patched'] += 1
                        if debug_text_fixups:
                            logging.warning(
                                "[TEXT-FIXUP-PATCHED] tag=%s off=0x%x oldVA=0x%x newOperandVA=0x%x size=%d old=%s new=%s reloc=%s target=%s",
                                tag,
                                off,
                                int(getattr(FI, 'VA', 0)),
                                int(new_operand_va),
                                deref_sz,
                                old_bytes.hex(),
                                new_bytes.hex(),
                                str(getattr(FI, 'reloc_type', '')),
                                str(getattr(FI, 'target', '')),
                            )
                    else:
                        patch_stats['unchanged'] += 1

                emitted += deref_sz
                pos = off + deref_sz

            _log_pcrel_probe('raw-gap-after-last-fixup', tag, pos, end)  # wjw-add 2026-07-07
            self.instBin += textSection[pos:end]
            emitted += end - pos
            return emitted

        # Step 1) prefix: [0, shrink_begin)
        before_prefix = len(self.instBin)
        emitted_prefix = emit_region_with_fixups(0, shrink_begin, tag='TextPrefix')
        after_prefix = len(self.instBin)

        logging.info(
            "[TEXT-DEBUG] TextPrefix emitted=0x%x expected=0x%x",
            after_prefix - before_prefix,
            shrink_begin,
        )

        if after_prefix - before_prefix != shrink_begin or emitted_prefix != shrink_begin:
            raise RuntimeError(
                "[TEXT-DEBUG] TextPrefix size mismatch: expected=0x%x actual=0x%x emitted=0x%x"
                % (shrink_begin, after_prefix - before_prefix, emitted_prefix)
            )

        # Step 2) kept BBs in shrink area.
        before_bbls = len(self.instBin)
        kept_count = 0  # wjw-add 2026-07-06 fix10

        for BBL in kept:
            secOff = int(BBL.offsetFromSection)
            secEnd = secOff + int(BBL.size)

            if secOff < shrink_begin or secEnd > shrink_end:
                logging.warning(
                    "[TextBB] kept BB outside shrink object range: [0x%x,0x%x), shrink=[0x%x,0x%x)",
                    secOff, secEnd, shrink_begin, shrink_end,
                )

            emitted = emit_region_with_fixups(secOff, secEnd, tag='TextBB')
            if emitted != int(BBL.size):
                raise RuntimeError(
                    "[TEXT-DEBUG] TextBB size mismatch at off=0x%x: expected=0x%x emitted=0x%x"
                    % (secOff, int(BBL.size), emitted)
                )

            kept_count += 1

        after_bbls = len(self.instBin)
        expected_kept = sum(int(BBL.size) for BBL in kept)

        logging.info(
            "[TEXT-DEBUG] KeptBBs emitted=0x%x expected=0x%x kept_count=%d",
            after_bbls - before_bbls,
            expected_kept,
            kept_count,
        )

        if after_bbls - before_bbls != expected_kept:
            raise RuntimeError(
                "[TEXT-DEBUG] KeptBBs size mismatch: expected=0x%x actual=0x%x"
                % (expected_kept, after_bbls - before_bbls)
            )

        # Step 3) tail: [shrink_end, len(.text))
        before_tail = len(self.instBin)
        expected_tail = len(textSection) - shrink_end
        emitted_tail = emit_region_with_fixups(shrink_end, len(textSection), tag='TextTail')
        after_tail = len(self.instBin)

        logging.info(
            "[TEXT-DEBUG] TextTail emitted=0x%x expected=0x%x",
            after_tail - before_tail,
            expected_tail,
        )

        if after_tail - before_tail != expected_tail or emitted_tail != expected_tail:
            raise RuntimeError(
                "[TEXT-DEBUG] TextTail size mismatch: expected=0x%x actual=0x%x emitted=0x%x"
                % (expected_tail, after_tail - before_tail, emitted_tail)
            )

        text_tail_padding = int(getattr(self, '_text_tail_padding', 0) or 0)
        if text_tail_padding:
            logging.info("[layout-align] append .text tail NOP padding: 0x%x", text_tail_padding)
            self.instBin += b'\x90' * text_tail_padding

        total_emitted = len(self.instBin) - text_emit_start
        expected_total = shrink_begin + expected_kept + expected_tail + text_tail_padding

        if probe_offset is not None:  # wjw-add 2026-07-07
            logging.warning(
                "[TEXT-PCREL-PROBE-SUMMARY] oldOperandOff=0x%x seen_region=%s metadata_candidate=%s metadata_patched=%s raw_copy_seen=%s final_status=%s",
                int(probe_offset),
                str(probe_state.get('seen_region')),
                str(probe_state.get('metadata_candidate')),
                str(probe_state.get('metadata_patched')),
                str(probe_state.get('raw_copy_seen')),
                str(probe_state.get('status')),
            )

        logging.info(
            "[TEXT-DEBUG] text fixup summary: patched=%d unchanged=%d kept_original=%d overlap_skipped=%d regions=%d regions_with_fixups=%d fixups_visited=%d",
            patch_stats['patched'],
            patch_stats['unchanged'],
            patch_stats['kept_original'],
            patch_stats['overlap_skipped'],
            patch_stats['regions'],
            patch_stats['regions_with_fixups'],
            patch_stats['fixup_candidates_visited'],
        )

        logging.info(
            "[TEXT-DEBUG] text total emitted=0x%x expected=0x%x",
            total_emitted,
            expected_total,
        )

        if total_emitted != expected_total:
            raise RuntimeError(
                "[TEXT-DEBUG] .text emitted size mismatch: expected=0x%x actual=0x%x"
                % (expected_total, total_emitted)
            )

    def patchDataSection(self, sectionChunk, fixups):  # wjw-mod 2026-07-06
        """
        Patches all collected fixups in .rodata/.data/.data.rel.ro section.

        Modification:
        - Recompute address-like fixup values with binaryBuilder's final
          padding-aware shift map, instead of blindly trusting FI.newRefVal from
          shrinkEngine's pre-padding model.
        """

        if fixups:
            dataBar = util.ProgressBar(len(fixups))
            fixups = sorted(fixups, key=lambda F: F.offset)

        pos = fixups[0].offset if fixups else 0
        self.instBin += sectionChunk[:pos]

        if fixups:
            for i, FI in enumerate(fixups):
                refSz = FI.derefSz
                fallback = FI.newRefVal
                newRefVal = self._compute_fixup_new_ref_value(FI, fallback)

                self.instBin += struct.pack(self.getFormat(refSz), newRefVal)
                pos += refSz

                if i < len(fixups) - 1 and fixups[i + 1].offset > pos:
                    nextFixupOffset = fixups[i + 1].offset
                    self.instBin += sectionChunk[pos:nextFixupOffset]
                    pos = nextFixupOffset

                dataBar += 1

            dataBar.finish()

        self.instBin += sectionChunk[pos:]

    # ------------------------------------------------------------
    # Original patchRelocationSection kept for reference.  # wjw-mod 2026-07-06
    # ------------------------------------------------------------
#     def patchRelocationSection(self, secName, sectionChunk, shift_va):  # wjw-mod 2026-07-06 original kept commented
#         """ Patches all relocation entries for .rela.[dyn|plt] section """
#         def _get_reloc_entries(r):
#             return r['r_offset'], r['r_addend'], r['r_info_type'], r['r_info_sym']
#
#         patchCtr = 0
#
#         reloc = self.EP.elf.get_section_by_name(secName)
#         assert (len(sectionChunk) % reloc.num_relocations() == 0)
#
#         """
#         # For now, any Addend (R_X86_64_RELATIVE) within the range of reordering would be updated
#         # Below is the example (* represents the randomized locations, which has been adjusted)
#         Relocation section '.rela.dyn' at offset 0x408 contains 10 entries:
#           Offset          Info           Type           Sym. Value    Sym. Name + Addend
#         000000001dd0  000000000008 R_X86_64_RELATIVE                    660
#         000000001dd8  000000000008 R_X86_64_RELATIVE                    6a0
#         000000002028  000000000008 R_X86_64_RELATIVE                    2028
#         000000002030  000000000008 R_X86_64_RELATIVE                    6d0*
#         000000002038  000000000008 R_X86_64_RELATIVE                    6f0*
#         000000001fd8  000100000006 R_X86_64_GLOB_DAT 0000000000000000 __cxa_finalize@GLIBC_2.2.5 + 0
#         000000001fc0  000300000006 R_X86_64_GLOB_DAT 0000000000000000 __gmon_start__ + 0
#         000000001fc8  000400000006 R_X86_64_GLOB_DAT 0000000000000000 _ITM_deregisterTMClone + 0
#         000000001fd0  000500000006 R_X86_64_GLOB_DAT 0000000000000000 _ITM_registerTMCloneTa + 0
#         000000001fe0  000600000006 R_X86_64_GLOB_DAT 0000000000000000 _Jv_RegisterClasses + 0
#         """
#         # TODO - Is there any other type to update other than R_X86_64_RELATIVE? yes!
#         # [Update 09/19]
#         #   R_X86_64_IRELATIVE type == 0x25 (to support IFUNC) in a .rela.plt section (irrelevant to PIE)
#         #   Relocation Section: .rela.plt (3)
#         # 	ex) Offset + Addend: 0x200fc8 + 1744 	Info (Type, Symbol): 0x25 (R_X86_64_IRELATIVE, 0)
#         for rel in reloc.iter_relocations():
#             offset, addend, type, sym = _get_reloc_entries(rel)
#
#             # ------------------------------------------------------------
#             # A) r_offset: 写入位置（通常在 .got/.data 等 RW 段），后移填洞 => 必须 shift
#             # ------------------------------------------------------------
#             new_offset = shift_va(offset) if shift_va else offset
#             if new_offset is None:
#                 raise RuntimeError("[shrink] %s r_offset falls into deleted hole: 0x%x" % (secName, offset))
#
#             self.instBin += self.PK(FMT.LONG, new_offset)
#             self.instBin += self.PK(FMT.INT, type)
#             self.instBin += self.PK(FMT.INT, sym)
#             self.instBin += self.PK(FMT.LONG, addend)
#
#             # ------------------------------------------------------------
#             # B) r_addend: 只有当 addend 表示“目标地址/函数地址”时才需要 shift
#             #    - RELATIVE/IRELATIVE: addend 往往就是一个 VA（或 resolver VA）
#             #    - GLOB_DAT/JUMP_SLOT: addend 通常为 0，目标靠 dynsym，不应靠 addend 判断
#             # ------------------------------------------------------------
#             # 找第一个 PT_LOAD，把它当成 image base 参考
#             # base = p_vaddr - p_offset
#             base = None
#             for ph in self.EP.elf.iter_segments():
#                 if ph['p_type'] == 'PT_LOAD':  # 或者数字 1
#                     base = ph['p_vaddr'] - ph['p_offset']
#                     break
#             if base is None:
#                 raise RuntimeError("no PT_LOAD found")
#
#             if type in (C.R_X86_64_RELATIVE, C.R_X86_64_IRELATIVE):
#                 new_offset = shift_va(offset)
#                 if new_offset is None:
#                     raise RuntimeError("[shrink] r_offset in deleted hole: 0x%x" % offset)
#
#                 # 2) addend 是 image offset（IDA 里 +660 的那种），先转成绝对 VA
#                 old_target_va = base + addend
#
#                 new_target_va = shift_va(old_target_va)
#                 if new_target_va is None:
#                     raise RuntimeError("[shrink] RELATIVE target in deleted hole: 0x%x" % old_target_va)
#
#                 # 3) 再把绝对 VA 转回 image offset 写回 addend
#                 new_addend = new_target_va - base
#
#                 # 4) 写回 relocation entry
#                 self.instBin += self.PK(FMT.LONG, new_offset)
#                 self.instBin += self.PK(FMT.INT, type)
#                 self.instBin += self.PK(FMT.INT, sym)
#                 self.instBin += self.PK(FMT.LONG, new_addend)
#                 patchCtr += 1
#
#             # if self.EI.isInShrinkRange(addend):
#             #     newAddend = self.EI.getBBlByVA(addend).newVA
#             #     self.instBin += self.PK(FMT.LONG, newAddend)
#             #     patchCtr += 1
#             #     logging.debug("   [%s] Original: 0x%x -> Updated: 0x%x" % (secName, addend, newAddend))
#             # else:
#             #     self.instBin += self.PK(FMT.LONG, addend)
#
#         self.memo.numRelocPatch += patchCtr
#

    def patchRelocationSection(self, secName, sectionChunk, shift_va):  # wjw-mod 2026-07-06
        """
        Patch relocation entries for .rela.dyn / .rela.plt in delete mode.

        Fixes:
        - Emit each relocation entry exactly once.
        - Shift r_offset with the final VA map.
        - For R_X86_64_RELATIVE / R_X86_64_IRELATIVE, shift the addend target
          with the same final VA map, including .text tail padding.
        """
        def _get_reloc_entries(r):
            return r['r_offset'], r['r_addend'], r['r_info_type'], r['r_info_sym']

        reloc = self.EP.elf.get_section_by_name(secName)
        if reloc is None:
            self.instBin += sectionChunk
            return

        num_relocs = reloc.num_relocations()
        if num_relocs == 0:
            self.instBin += sectionChunk
            return

        if len(sectionChunk) % num_relocs != 0:
            raise RuntimeError(
                "[%s] relocation section size mismatch: section_size=0x%x num_relocations=%d"
                % (secName, len(sectionChunk), num_relocs)
            )

        ent_size = len(sectionChunk) // num_relocs
        if ent_size != 24:
            raise RuntimeError("[%s] unexpected relocation entry size: %d" % (secName, ent_size))

        base = None
        for ph in self.EP.elf.iter_segments():
            if ph['p_type'] == 'PT_LOAD':
                base = ph['p_vaddr'] - ph['p_offset']
                break

        if base is None:
            raise RuntimeError("[%s] no PT_LOAD found" % secName)

        patchCtr = 0
        out = bytearray()

        for rel in reloc.iter_relocations():
            offset, addend, typ, sym = _get_reloc_entries(rel)

            new_offset = shift_va(offset) if shift_va else offset
            if new_offset is None:
                raise RuntimeError(
                    "[shrink] %s r_offset falls into deleted hole: 0x%x" % (secName, offset)
                )

            new_addend = addend

            if typ in (C.R_X86_64_RELATIVE, C.R_X86_64_IRELATIVE):
                old_target_va = base + addend
                new_target_va = shift_va(old_target_va) if shift_va else old_target_va

                if new_target_va is None:
                    raise RuntimeError(
                        "[shrink] %s RELATIVE target falls into deleted hole: 0x%x"
                        % (secName, old_target_va)
                    )

                new_addend = new_target_va - base

            if new_offset != offset or new_addend != addend:
                patchCtr += 1
                logging.info(
                    "[%s] reloc type=%d sym=%d offset 0x%x->0x%x addend 0x%x->0x%x",
                    secName, typ, sym, offset, new_offset, addend, new_addend
                )

            out += self.PK(FMT.LONG, new_offset)
            out += self.PK(FMT.INT, typ)
            out += self.PK(FMT.INT, sym)
            out += self.PK(FMT.LONG, new_addend)

        if len(out) != len(sectionChunk):
            raise RuntimeError(
                "[%s] patched relocation size mismatch: expected=0x%x actual=0x%x"
                % (secName, len(sectionChunk), len(out))
            )

        self.instBin += bytes(out)
        self.memo.numRelocPatch += patchCtr
        logging.info("[%s] patched relocation entries: %d", secName, patchCtr)

    def patchSymbolTable(self, secName, sectionChunk):
        """ Patches all symbol values after randomization for '.dynsym' and '.symtab' section """
        symbolTable = self.EP.elf.get_section_by_name(secName)
        assert(len(sectionChunk) % symbolTable.num_symbols() == 0)
        symbolBar = util.ProgressBar(symbolTable.num_symbols())

        patchCtr = 0
        symOffset = 0
        randRangeBottom = self.EI._getTextSecVA() + self.EI.shrinkObjStartFromText
        randRangeTop = randRangeBottom + self.EI.shrinkedObjSize

        # [FIXME] Define a temporary bag to contain symval and symsize
        #         Ugly hack - it arises from the discrepancy of the function (symbol) size
        #                     that lacks alignment size; maybe we could do better
        sym_temp_lookup = {}
        for symbol in symbolTable.iter_symbols():
            symVal, symSz = symbol['st_value'], symbol['st_size']
            if randRangeBottom <= symVal < randRangeTop:
                sym_temp_lookup[symVal] = symSz

        for symbol in symbolTable.iter_symbols():
            """
            # The first 8 bytes have to be always identical - combined to symProperty
            type, bind = symbol['st_info']['type'], symbol['st_info']['bind']
            sym_other, sym_shndx = symbol['st_other']['visibility'], symbol['st_shndx']
            """
            symProperty = sectionChunk[symOffset:symOffset + 8]
            symVal, symSz = symbol['st_value'], symbol['st_size']
            self.instBin += symProperty

            # We only need to update the symbol value/size (either absolute or relative VA) here
            if randRangeBottom <= symVal < randRangeTop:
                try:
                    sym_fn = self.EI.getBBlByVA(symVal)
                    newSymVal = sym_fn.newVA
                    self.instBin += self.PK(FMT.LONG, newSymVal)
                    self.instBin += self.PK(FMT.LONG, sym_temp_lookup[symVal])

                    patchCtr += 1
                    logging.debug(" [%s] Original: 0x%x -> Updated: 0x%x" % (secName, symVal, newSymVal))

                    # [NEW] Let's save the symbol name for each function defined as a symbol
                    sym_fn.parent.name = symbol.name

                except AttributeError:
                    self.instBin += self.PK(FMT.LONG, symVal)
                    logging.warning(" [%s] Failed to update the symbol: 0x%x " % (secName, symVal))
            else:
                self.instBin += self.PK(FMT.LONG, symVal)
                self.instBin += self.PK(FMT.LONG, symSz)

            # Each entry for a symbol is 24B in size; Move on the next entry
            symOffset += 24
            symbolBar += 1

        symbolBar.finish()
        self.memo.numSymPatch += patchCtr

    def patchDynsym(self, secName, sectionChunk, shift_va):
            """
            Patch .dynsym symbol values after deletion.

            This function is delete-mode specific.

            It fixes runtime-visible dynamic symbols whose st_value points to
            shifted allocated sections, such as COPY relocation related symbols:
            stderr/stdout/stdin/optind/optarg.

            Note:
            - Symbols are stored in .dynsym, not in .bss.
            - Some .dynsym symbols have st_shndx pointing to .bss/.data and
            st_value inside that section's runtime VA range.
            - After deleting bytes from .text, later allocated sections shift left,
            so these st_value fields must be shifted consistently.
            """
            symbolTable = self.EP.elf.get_section_by_name(secName)
            if symbolTable is None:
                raise RuntimeError("[%s] symbol table not found" % secName)

            num_symbols = symbolTable.num_symbols()

            if num_symbols == 0:
                self.instBin += sectionChunk
                return

            if len(sectionChunk) % num_symbols != 0:
                raise RuntimeError(
                    "[%s] invalid symbol table size: section_size=0x%x num_symbols=%d"
                    % (secName, len(sectionChunk), num_symbols)
                )

            ent_size = len(sectionChunk) // num_symbols

            # 当前工程处理 ELF64，Elf64_Sym entry size = 24 bytes.
            if ent_size != 24:
                raise RuntimeError(
                    "[%s] unexpected symbol entry size: %d" % (secName, ent_size)
                )

            out = bytearray()
            patchCtr = 0

            def is_special_shndx(shndx):
                """
                pyelftools may return special section indices as strings.
                Normal section index is usually int.
                """
                if shndx in ("SHN_UNDEF", "SHN_ABS", "SHN_COMMON"):
                    return True
                if shndx in (0, 0xfff1, 0xfff2):
                    return True
                return False

            for idx, symbol in enumerate(symbolTable.iter_symbols()):
                off = idx * ent_size

                # Elf64_Sym:
                #   st_name  4
                #   st_info  1
                #   st_other 1
                #   st_shndx 2
                #   st_value 8
                #   st_size  8
                symProperty = sectionChunk[off:off + 8]

                symVal = symbol["st_value"]
                symSz = symbol["st_size"]
                shndx = symbol["st_shndx"]
                symType = symbol["st_info"]["type"]
                symBind = symbol["st_info"]["bind"]

                newSymVal = symVal

                # Undefined / ABS / COMMON symbols should not be shifted.
                # Other non-zero st_value values are runtime VAs and must follow
                # the same deletion-induced VA shift as sections/relocations.
                if symVal != 0 and not is_special_shndx(shndx):
                    shifted = shift_va(symVal)

                    if shifted is None:
                        raise RuntimeError(
                            "[%s] dynamic symbol falls into deleted range: "
                            "idx=%d name=%s type=%s bind=%s st_value=0x%x shndx=%s"
                            % (
                                secName,
                                idx,
                                symbol.name,
                                symType,
                                symBind,
                                symVal,
                                str(shndx),
                            )
                        )

                    newSymVal = shifted

                out += symProperty
                out += self.PK(FMT.LONG, newSymVal)
                out += self.PK(FMT.LONG, symSz)

                if newSymVal != symVal:
                    patchCtr += 1
                    logging.info(
                        "[%s] patchDynsym: idx=%d name=%s type=%s bind=%s shndx=%s "
                        "st_value 0x%x -> 0x%x",
                        secName,
                        idx,
                        symbol.name,
                        symType,
                        symBind,
                        str(shndx),
                        symVal,
                        newSymVal,
                    )

            if len(out) != len(sectionChunk):
                raise RuntimeError(
                    "[%s] patchDynsym size mismatch: expected=0x%x actual=0x%x"
                    % (secName, len(sectionChunk), len(out))
                )

            self.instBin += bytes(out)

            try:
                self.memo.numSymPatch += patchCtr
            except Exception:
                pass

            logging.info("[%s] patchDynsym patched symbols: %d", secName, patchCtr)    

    # def patchInitArray(self, secName, sectionChunk, fixups):
    #     """ Patches '.init_array' section """
    #     if fixups:
    #         initBar = util.ProgressBar(len(fixups))
    #         fixups = sorted(fixups, key=lambda F: F.offset)

    #     pos = fixups[0].offset if fixups else 0
    #     self.instBin += sectionChunk[:pos]

    #     Init_bytes = bytearray()
    #     Init_bytes += sectionChunk[:pos]

    #     patchCtr = 0

    #     # TODO: Check if init_array has relavant values in PIC/PIE
    #     if fixups:
    #         for i, FI in enumerate(fixups):
    #             if self.EI.isInShrinkRange(FI.refTo):
    #                 newRefTo = FI.newRefTo
    #                 self.instBin += struct.pack(self.getFormat(FI.derefSz), newRefTo)
    #                 Init_bytes += struct.pack(self.getFormat(FI.derefSz), newRefTo)
    #                 patchCtr += 1
    #                 logging.debug("   [%s] Original: 0x%x -> Updated: 0x%x" %
    #                              (secName, FI.refTo, newRefTo))
    #             else:
    #                 self.instBin += struct.pack(self.getFormat(FI.derefSz), FI.refTo)
    #                 Init_bytes += struct.pack(self.getFormat(FI.derefSz), FI.refTo)
    #             pos += FI.derefSz
    #             initBar += 1
    #         initBar.finish()

    #     self.instBin += sectionChunk[pos:]
    #     Init_bytes += sectionChunk[pos:]

    #     logging.info("Init(hex) = %s", " ".join(f"{b:02x}" for b in Init_bytes))
    #     self.memo.numInitArrayPatch += patchCtr

    # def patchFiniArray(self, secName, sectionChunk, fixups):
    #     """ Patches '.fini_array' section """
    #     if fixups:
    #         finiBar = util.ProgressBar(len(fixups))
    #         fixups = sorted(fixups, key=lambda F: F.offset)

    #     pos = fixups[0].offset if fixups else 0
    #     self.instBin += sectionChunk[:pos]

    #     Fini_bytes = bytearray()
    #     Fini_bytes += sectionChunk[:pos]

    #     patchCtr = 0

    #     # TODO: Check if fini_array has relavant values in PIC/PIE
    #     if fixups:
    #         for i, FI in enumerate(fixups):
    #             if self.EI.isInShrinkRange(FI.refTo):
    #                 newRefTo = FI.newRefTo
    #                 self.instBin += struct.pack(self.getFormat(FI.derefSz), newRefTo)
    #                 Fini_bytes += struct.pack(self.getFormat(FI.derefSz), newRefTo)
    #                 patchCtr += 1
    #                 logging.debug("   [%s] Original: 0x%x -> Updated: 0x%x" %
    #                              (secName, FI.refTo, newRefTo))
    #             else:
    #                 self.instBin += struct.pack(self.getFormat(FI.derefSz), FI.refTo)
    #                 Fini_bytes += struct.pack(self.getFormat(FI.derefSz), FI.refTo)
    #             pos += FI.derefSz
    #             finiBar += 1
    #         finiBar.finish()
    #     self.instBin += sectionChunk[pos:]
    #     Fini_bytes += sectionChunk[pos:]

    #     logging.info("Fini(hex) = %s", " ".join(f"{b:02x}" for b in Fini_bytes))
    #     # self.memo.numFiniArrayPatch += patchCtr

    # ------------------------------------------------------------
    # Original patchInitArray kept for reference.  # wjw-mod 2026-07-06 fix2
    # ------------------------------------------------------------
#     def patchInitArray(self, secName, sectionChunk, fixups):  # wjw-mod 2026-07-06 fix2 original kept commented
#         """ Patches '.init_array' section in place.
#
#         The size of .init_array must remain unchanged.  Therefore, we first copy
#         the original section bytes into a bytearray, then overwrite each fixup at
#         its original offset, and finally append the whole patched section once.
#         """
#         out = bytearray(sectionChunk)
#         patchCtr = 0
#
#         if fixups:
#             initBar = util.ProgressBar(len(fixups))
#             fixups = sorted(fixups, key=lambda F: F.offset)
#
#             sec = self.EP.elf.get_section_by_name(secName)
#             sec_file_off = sec['sh_offset'] if sec is not None else None
#             sec_va = sec['sh_addr'] if sec is not None else None
#
#             for FI in fixups:
#                 off = FI.offset
#
#                 # Normal case: FI.offset is section-relative.
#                 # If not, try to convert from file offset or VA to section-relative.
#                 if off < 0 or off + FI.derefSz > len(out):
#                     if sec_file_off is not None and sec_file_off <= FI.offset < sec_file_off + len(out):
#                         off = FI.offset - sec_file_off
#                     elif sec_va is not None and sec_va <= FI.offset < sec_va + len(out):
#                         off = FI.offset - sec_va
#
#                 if off < 0 or off + FI.derefSz > len(out):
#                     logging.warning(
#                         "[%s] skip out-of-range fixup: FI.offset=0x%x derefSz=%d section_size=0x%x",
#                         secName, FI.offset, FI.derefSz, len(out)
#                     )
#                     initBar += 1
#                     continue
#
#                 # Keep the original decision logic.
#                 if self.EI.isInShrinkRange(FI.refTo):
#                     newRefTo = FI.newRefTo
#                     patchCtr += 1
#                     logging.debug("   [%s] Original: 0x%x -> Updated: 0x%x" %
#                                 (secName, FI.refTo, newRefTo))
#                 else:
#                     newRefTo = FI.refTo
#
#                 try:
#                     out[off:off + FI.derefSz] = struct.pack(
#                         self.getFormat(FI.derefSz),
#                         newRefTo
#                     )
#                 except struct.error:
#                     logging.critical(
#                         "[%s] struct.pack failed: derefSz=%d newRefTo=%s offset=0x%x",
#                         secName, FI.derefSz, str(newRefTo), off
#                     )
#                     sys.exit(1)
#
#                 initBar += 1
#
#             initBar.finish()
#
#         self.instBin += bytes(out)
#
#         logging.info("Init(hex) = %s", " ".join(f"{b:02x}" for b in out))
#         self.memo.numInitArrayPatch += patchCtr
#
#

    def patchInitArray(self, secName, sectionChunk, fixups):  # wjw-mod 2026-07-06 fix2
        """
        Patch .init_array in place.

        Fix2:
        - Use binaryBuilder's final padding-aware VA mapping for address-like
          targets.  This keeps init-array function pointers consistent after
          .text tail padding is inserted.
        """
        out = bytearray(sectionChunk)
        patchCtr = 0

        if fixups:
            initBar = util.ProgressBar(len(fixups))
            fixups = sorted(fixups, key=lambda F: F.offset)

            sec = self.EP.elf.get_section_by_name(secName)
            sec_file_off = sec['sh_offset'] if sec is not None else None
            sec_va = sec['sh_addr'] if sec is not None else None

            for FI in fixups:
                off = FI.offset

                if off < 0 or off + FI.derefSz > len(out):
                    if sec_file_off is not None and sec_file_off <= FI.offset < sec_file_off + len(out):
                        off = FI.offset - sec_file_off
                    elif sec_va is not None and sec_va <= FI.offset < sec_va + len(out):
                        off = FI.offset - sec_va

                if off < 0 or off + FI.derefSz > len(out):
                    logging.warning(
                        "[%s] skip out-of-range fixup: FI.offset=0x%x derefSz=%d section_size=0x%x",
                        secName, FI.offset, FI.derefSz, len(out)
                    )
                    initBar += 1
                    continue

                if self._is_address_like_value(getattr(FI, 'refTo', 0)):
                    newRefTo = self._delete_shift_va(int(FI.refTo))
                    if newRefTo is None:
                        raise RuntimeError(
                            "[%s] init_array target falls into deleted range: 0x%x" %
                            (secName, int(FI.refTo))
                        )
                    if newRefTo != int(FI.refTo):
                        patchCtr += 1
                elif self.EI.isInShrinkRange(FI.refTo):
                    newRefTo = FI.newRefTo
                    patchCtr += 1
                else:
                    newRefTo = FI.refTo

                try:
                    out[off:off + FI.derefSz] = struct.pack(
                        self.getFormat(FI.derefSz),
                        newRefTo
                    )
                except struct.error:
                    logging.critical(
                        "[%s] struct.pack failed: derefSz=%d newRefTo=%s offset=0x%x",
                        secName, FI.derefSz, str(newRefTo), off
                    )
                    sys.exit(1)

                initBar += 1

            initBar.finish()

        self.instBin += bytes(out)

        logging.info("Init(hex) = %s", " ".join(f"{b:02x}" for b in out))
        self.memo.numInitArrayPatch += patchCtr

    # ------------------------------------------------------------
    # Original patchFiniArray kept for reference.  # wjw-mod 2026-07-06 fix2
    # ------------------------------------------------------------
#     def patchFiniArray(self, secName, sectionChunk, fixups):  # wjw-mod 2026-07-06 fix2 original kept commented
#         """ Patches '.fini_array' section in place.
#
#         The size of .fini_array must remain unchanged.  This mirrors
#         patchInitArray() and avoids emitting extra array entries.
#         """
#         out = bytearray(sectionChunk)
#         patchCtr = 0
#
#         if fixups:
#             finiBar = util.ProgressBar(len(fixups))
#             fixups = sorted(fixups, key=lambda F: F.offset)
#
#             sec = self.EP.elf.get_section_by_name(secName)
#             sec_file_off = sec['sh_offset'] if sec is not None else None
#             sec_va = sec['sh_addr'] if sec is not None else None
#
#             for FI in fixups:
#                 off = FI.offset
#
#                 # Normal case: FI.offset is section-relative.
#                 # If not, try to convert from file offset or VA to section-relative.
#                 if off < 0 or off + FI.derefSz > len(out):
#                     if sec_file_off is not None and sec_file_off <= FI.offset < sec_file_off + len(out):
#                         off = FI.offset - sec_file_off
#                     elif sec_va is not None and sec_va <= FI.offset < sec_va + len(out):
#                         off = FI.offset - sec_va
#
#                 if off < 0 or off + FI.derefSz > len(out):
#                     logging.warning(
#                         "[%s] skip out-of-range fixup: FI.offset=0x%x derefSz=%d section_size=0x%x",
#                         secName, FI.offset, FI.derefSz, len(out)
#                     )
#                     finiBar += 1
#                     continue
#
#                 # Keep the original decision logic.
#                 if self.EI.isInShrinkRange(FI.refTo):
#                     newRefTo = FI.newRefTo
#                     patchCtr += 1
#                     logging.debug("   [%s] Original: 0x%x -> Updated: 0x%x" %
#                                 (secName, FI.refTo, newRefTo))
#                 else:
#                     newRefTo = FI.refTo
#
#                 try:
#                     out[off:off + FI.derefSz] = struct.pack(
#                         self.getFormat(FI.derefSz),
#                         newRefTo
#                     )
#                 except struct.error:
#                     logging.critical(
#                         "[%s] struct.pack failed: derefSz=%d newRefTo=%s offset=0x%x",
#                         secName, FI.derefSz, str(newRefTo), off
#                     )
#                     sys.exit(1)
#
#                 finiBar += 1
#
#             finiBar.finish()
#
#         self.instBin += bytes(out)
#
#         logging.info("Fini(hex) = %s", " ".join(f"{b:02x}" for b in out))
#         # 如果 Report 里有 numFiniArrayPatch 字段，可以打开这一行；
#         # 当前保持你原来的行为，不强行修改 report 结构。
#         # self.memo.numFiniArrayPatch += patchCtr
#
#     # ------------------------------------------------------------
#     # Original patchEhframe kept for reference.  # wjw-mod 2026-07-06
#     # ------------------------------------------------------------
# #     def patchEhframe(self, secName, sectionChunk):  # wjw-mod 2026-07-06 original kept commented
# #         """
# #         Here patches a .eh_frame section, which contains the information to unwind the stack
# #             - Has the same structure with .debug_frame, which follows DWARF format
# #             - Overall structure
# #               : Represents a table that describes how to set registers to restore the previous call frame
# #               : Each row shows how the given text location could return to the previous frame
# #               : Consists of two forms: CIE and FDE
# #             - DWARF designers allow one to have flexible mechanism for unwinding with expressions
# #               : Constant values, Arithmetic, Memory dereference, Register contents, Control flow
# #             - CIE (Common Information Entry) attributes
# #               : length, CIE_id, version, augmentation, addr_sz, seg_sz,
# #               : code_align_factor, data_align_factor, ret_addr_reg, initial_instns, padding
# #             - FDE (Frame Description Entry) attributes
# #               : length, CIE_ptr, initial_location, addr_range, LSDA_ptr, instns, padding
# #             - What we care to update
# #               : initial_location, the relative addr of the first instruction (the function entry) in every FDE
# #               : If CIE that FDE belongs to contains 'L' in augmentation, follow LSDA pointer in FDE.
# #                  .gcc_except_table is a collection of LSDA (Language Specific Data Areas)
# #             - Reference
# #               : DWARF Debugging Information Format p.174-6: http://dwarfstd.org/doc/DWARF5.pdf
# #               : http://refspecs.linuxfoundation.org/LSB_3.0.0/LSB-Core-generic/LSB-Core-generic/ehframechpt.html
# #               : http://www.hexblog.com/wp-content/uploads/2012/06/Recon-2012-Skochinsky-Compiler-Internals.pdf
# #
# #         Example of a break-down CIE
# #             Len=0x14 (4B), CIE_id=0 (4B), version=1 (compiler-dependent?)
# #             -------------------------
# #             00000000 0000000000000014 00000000 CIE
# #             Version:               1
# #             Augmentation:          "zR"
# #             Code alignment factor: 1
# #             Data alignment factor: -8
# #             Return address column: 16
# #             Augmentation data:     1b
# #             DW_CFA_def_cfa: r7 (rsp) ofs 8
# #             DW_CFA_offset: r16 (rip) at cfa-8
# #             DW_CFA_nop
# #             DW_CFA_nop
# #
# #         Example of a break-down FDE
# #             Len=0x1c (4B), CIE_ptr=0x1c (4B),
# #             initial_loc = 0xfffffb08 (4B) => 0x400600, addr_range=0x35 (4B)
# #             -------------------------
# #             00000018 000000000000001c 0000001c FDE cie=00000000 pc=0000000000400600..0000000000400635
# #             00 41 0E 10 86 02 43
# #               DW_CFA_advance_loc: 1 to 0000000000400601 (0x40 + 0x1 = 0x41)
# #               DW_CFA_def_cfa_offset: 16 (0xe 0x10)
# #               DW_CFA_offset: r6 (rbp) at cfa-16 (0x80 + 0x6 = 0x86)
# #               DW_CFA_advance_loc: 3 to 0000000000400604 (0x40 + 3 = 0x43)
# #               DW_CFA_def_cfa_register: r6 (rbp) (0x0d 0x06)
# #               DW_CFA_nop (0x0)
# #               DW_CFA_nop (0x0)
# #               DW_CFA_nop (0x0)
# #               DW_CFA_nop (0x0)
# #               DW_CFA_nop (0x0)
# #               DW_CFA_nop (0x0)
# #               DW_CFA_nop (0x0)
# #
# #         :param sectionChunk:
# #         :return:
# #         """
# #         pos, frameLen = 0, 0
# #         cie, fde = 0, 0
# #         patchCtr = 0
# #
# #         LEN_SZ = SZ[FMT.INT]
# #         ehframe = [x for x in self.updatedSections if x.name == secName][0]
# #
# #         # Walk all section to read either:
# #         #   CIE(Common Information Entry) or FDE(Frame Description Entry)
# #         while pos < len(sectionChunk):
# #             frameLen = self.UPK(FMT.INT, sectionChunk[pos:pos + LEN_SZ])
# #             entry = sectionChunk[pos:pos + frameLen + LEN_SZ]
# #             logging.info("entry(hex) = %s", " ".join(f"{b:02x}" for b in entry))
# #             if frameLen == 0:
# #                 break
# #
# #             # We check the version info of each entry, the binary from LLVM is 1 iff CIE
# #             ver = self.UPK(FMT.UCHAR, entry[8:9])
# #             if ver == 1 or ver == 3:
# #                 self.instBin += entry
# #                 cie += 1
# #             else:
# #                 relLoc = self.UPK(FMT.INT, entry[8:8 + LEN_SZ])
# #                 pc = ehframe.va + (pos + 8) + relLoc
# #                 range = self.UPK(FMT.INT, entry[12:12 + LEN_SZ])
# #
# #                 if self.EI.isInShrinkRange(pc):
# #                     newPc = self.EI.getBBlByVA(pc).newVA
# #                     newRelLoc = newPc - ehframe.va - (pos + 8)
# #                     self.instBin += entry[:8]
# #                     self.instBin += self.PK(FMT.INT, newRelLoc)
# #                     self.instBin += entry[12:]
# #                     patchCtr += 1
# #                     logging.debug("   [%s] FDE PC range [0x%x:0x%x] -> [0x%x:0x%x]" %
# #                                  (secName, pc, pc + range, newPc, newPc + range))
# #                 else:
# #                     self.instBin += entry
# #                 fde += 1
# #
# #             pos += (frameLen + LEN_SZ)
# #
# #         # Here adds the last alignment if any
# #         self.instBin += sectionChunk[pos:]
# #         self.memo.ehframeCIE, self.memo.ehframeFDE = cie, fde
# #         self.memo.numEhframePatch = patchCtr
# #
#

    def patchFiniArray(self, secName, sectionChunk, fixups):  # wjw-mod 2026-07-06 fix2
        """
        Patch .fini_array in place.

        Fix2:
        - Use binaryBuilder's final padding-aware VA mapping for address-like
          targets.  This mirrors patchInitArray().
        """
        out = bytearray(sectionChunk)
        patchCtr = 0

        if fixups:
            finiBar = util.ProgressBar(len(fixups))
            fixups = sorted(fixups, key=lambda F: F.offset)

            sec = self.EP.elf.get_section_by_name(secName)
            sec_file_off = sec['sh_offset'] if sec is not None else None
            sec_va = sec['sh_addr'] if sec is not None else None

            for FI in fixups:
                off = FI.offset

                if off < 0 or off + FI.derefSz > len(out):
                    if sec_file_off is not None and sec_file_off <= FI.offset < sec_file_off + len(out):
                        off = FI.offset - sec_file_off
                    elif sec_va is not None and sec_va <= FI.offset < sec_va + len(out):
                        off = FI.offset - sec_va

                if off < 0 or off + FI.derefSz > len(out):
                    logging.warning(
                        "[%s] skip out-of-range fixup: FI.offset=0x%x derefSz=%d section_size=0x%x",
                        secName, FI.offset, FI.derefSz, len(out)
                    )
                    finiBar += 1
                    continue

                if self._is_address_like_value(getattr(FI, 'refTo', 0)):
                    newRefTo = self._delete_shift_va(int(FI.refTo))
                    if newRefTo is None:
                        raise RuntimeError(
                            "[%s] fini_array target falls into deleted range: 0x%x" %
                            (secName, int(FI.refTo))
                        )
                    if newRefTo != int(FI.refTo):
                        patchCtr += 1
                elif self.EI.isInShrinkRange(FI.refTo):
                    newRefTo = FI.newRefTo
                    patchCtr += 1
                else:
                    newRefTo = FI.refTo

                try:
                    out[off:off + FI.derefSz] = struct.pack(
                        self.getFormat(FI.derefSz),
                        newRefTo
                    )
                except struct.error:
                    logging.critical(
                        "[%s] struct.pack failed: derefSz=%d newRefTo=%s offset=0x%x",
                        secName, FI.derefSz, str(newRefTo), off
                    )
                    sys.exit(1)

                finiBar += 1

            finiBar.finish()

        self.instBin += bytes(out)

        logging.info("Fini(hex) = %s", " ".join(f"{b:02x}" for b in out))
        # Keep original report structure unchanged.

    def patchEhframe(self, secName, sectionChunk):  # wjw-mod 2026-07-06
        """
        Patch .eh_frame FDE initial_location with the final VA map.

        The original implementation used the old .eh_frame VA as the PC-relative
        base.  In delete mode, .eh_frame itself may shift, and the final layout
        may include .text tail padding.  This version uses the final shifted
        .eh_frame VA and shifts every mapped FDE PC through self._delete_shift_va.
        """
        pos, frameLen = 0, 0
        cie, fde = 0, 0
        patchCtr = 0

        LEN_SZ = SZ[FMT.INT]
        ehframe = [x for x in self.updatedSections if x.name == secName][0]
        shift_va = getattr(self, '_delete_shift_va', None)
        new_ehframe_va = shift_va(ehframe.va) if shift_va else ehframe.va
        if new_ehframe_va is None:
            raise RuntimeError("[%s] .eh_frame VA falls into deleted range: 0x%x" % (secName, ehframe.va))

        while pos < len(sectionChunk):
            frameLen = self.UPK(FMT.INT, sectionChunk[pos:pos + LEN_SZ])
            entry = sectionChunk[pos:pos + frameLen + LEN_SZ]
            logging.info("entry(hex) = %s", " ".join(f"{b:02x}" for b in entry))
            if frameLen == 0:
                break

            ver = self.UPK(FMT.UCHAR, entry[8:9])
            if ver == 1 or ver == 3:
                self.instBin += entry
                cie += 1
            else:
                relLoc = self.UPK(FMT.INT, entry[8:8 + LEN_SZ])
                pc = ehframe.va + (pos + 8) + relLoc
                addr_range = self.UPK(FMT.INT, entry[12:12 + LEN_SZ])

                newPc = pc
                if shift_va and self._is_address_like_value(pc):
                    shifted_pc = shift_va(pc)
                    if shifted_pc is None:
                        logging.warning("[%s] FDE PC points into deleted range: 0x%x; keep original entry", secName, pc)
                        self.instBin += entry
                        fde += 1
                        pos += (frameLen + LEN_SZ)
                        continue
                    newPc = shifted_pc
                elif self.EI.isInShrinkRange(pc):
                    newPc = self.EI.getBBlByVA(pc).newVA

                if newPc != pc or new_ehframe_va != ehframe.va:
                    newRelLoc = newPc - new_ehframe_va - (pos + 8)
                    self.instBin += entry[:8]
                    self.instBin += self.PK(FMT.INT, newRelLoc)
                    self.instBin += entry[12:]
                    patchCtr += 1
                    logging.debug(
                        "   [%s] FDE PC range [0x%x:0x%x] -> [0x%x:0x%x]",
                        secName, pc, pc + addr_range, newPc, newPc + addr_range
                    )
                else:
                    self.instBin += entry

                fde += 1

            pos += (frameLen + LEN_SZ)

        self.instBin += sectionChunk[pos:]
        self.memo.ehframeCIE, self.memo.ehframeFDE = cie, fde
        self.memo.numEhframePatch = patchCtr

    # ------------------------------------------------------------
    # Original patchEhframeHdr kept for reference.  # wjw-mod 2026-07-06
    # ------------------------------------------------------------
#     def patchEhframeHdr(self, secName, sectionChunk):  # wjw-mod 2026-07-06 original kept commented
#         """
#         .eh_frame_hdr
#             Contains a table of pairs(initial location, ptr to the FDE in .eh_frame)
#             Sorted entries allow for quick binary search of O(log n)
#         Attributes in order
#             version, eh_frame_ptr_enc, fde_count_enc, table_enc (uint8)
#             eh_frame_ptr, fde_count (4B)
#             pairs of (initial_loc[n] and fde_ptr[n]) (4B per each pair)
#         References
#             https://refspecs.linuxfoundation.org/LSB_1.3.0/gLSB/gLSB/ehframehdr.html
#         :param sectionChunk:
#         :return:
#         """
#         def readEncodingType(e):
#             '''
#             DWARF Exception Header value format (lower 4 bits)
#                 DW_EH_PE_omit	 0xff	No value is present.
#                 DW_EH_PE_uleb128 0x01	Unsigned value is encoded using LEB128
#                 DW_EH_PE_udata2	 0x02	A 2 bytes unsigned value.
#                 DW_EH_PE_udata4	 0x03	A 4 bytes unsigned value.
#                 DW_EH_PE_udata8	 0x04	An 8 bytes unsigned value.
#                 DW_EH_PE_sleb128 0x09	Signed value is encoded using LEB128
#                 DW_EH_PE_sdata2	 0x0A	A 2 bytes signed value.
#                 DW_EH_PE_sdata4	 0x0B	A 4 bytes signed value.
#                 DW_EH_PE_sdata8	 0x0C	An 8 bytes signed value.
#             DWARF Exception Header Encoding (upper 4 bits)
#                 DW_EH_PE_absptr	 0x00	Value is used with no modification.
#                 DW_EH_PE_pcrel	 0x10	Value is reletive to the current program counter.
#                 DW_EH_PE_datarel 0x30	Value is reletive to the beginning of the .eh_frame_hdr section.
#                 DW_EH_PE_omit	 0xff	No value is present.
#             :param e:
#             :return:
#             '''
#             if e == 0xff:
#                 return FMT.INVALID, FMT.INVALID
#
#             upperMask, lowerMask = 0xf0, 0x0f
#             val, ty = e&lowerMask, e&upperMask
#
#             return getFormat(val), ty
#
#         def getFormat(v):
#             if v == 0x2: return FMT.USHORT
#             elif v == 0x3: return FMT.UINT
#             elif v == 0x4: return FMT.ULONG
#             elif v == 0xA: return FMT.SHORT
#             elif v == 0xB: return FMT.INT
#             elif v == 0xC: return FMT.LONG
#             elif v == 0x2 or v == 0x9:
#                 raise NotImplementedError("LEB128 encoding has not been implemented!")
#
#         def evalTarget(app, loc, ehframeSecBegin, pos, sz):
#             if app == 0x00: # Absolute address
#                 return loc
#             elif app == 0x10: # Relative to the pc
#                 pc = ehframeSecBegin + pos + sz
#                 return loc + pc
#             elif app == 0x30: # Relative to the .eh_frame_hdr section
#                 return loc + ehframeSecBegin
#
#         def computeNewRelLoc(app, newLoc, ehframeSecBegin, pos, sz):
#             if app == 0x00:
#                 return newLoc
#             elif app == 0x10:
#                 pc = ehframeSecBegin + pos + sz
#                 return newLoc - pc
#             elif app == 0x30:
#                 return newLoc - ehframeSecBegin
#
#         ehframeHdr = [x for x in self.updatedSections if x.name == secName][0]
#         patchCtr = 0
#         ehframeHdr_bytes = bytearray()
#
#         # Get version, fde_count_enc and table_enc
#         # We do not care about eh_frame_ptr_enc because eh_frame is out of randomization range
#         ver = self.UPK(FMT.UCHAR, sectionChunk[0:1])
#         fdeVal, fdeTy = readEncodingType(self.UPK(FMT.UCHAR, sectionChunk[2:3]))
#         tblVal, tblTy = readEncodingType(self.UPK(FMT.UCHAR, sectionChunk[3:4]))
#
#         if ver != 1:
#             logging.critical("   [%s] Wrong version." % secName)
#         if fdeVal == FMT.INVALID or tblVal == FMT.INVALID:
#             logging.critical("   [%s] Invalid value." % secName)
#
#         # Safely assume that the number of the entries can be used as it is (no modification)
#         numEntries = self.UPK(fdeVal, sectionChunk[8:8 + SZ[fdeVal]])
#         self.instBin += sectionChunk[:12]
#         ehframeHdr_bytes += sectionChunk[:12]
#         # logging.info("ehframeHdr_bytes(hex) = %s", " ".join(f"{b:02x}" for b in ehframeHdr_bytes))
#
#
#         # Obtain each entry pair (initial_loc[n] and fde_ptr[n]) from the table, and
#         #    compute new relative locations for every initial_loc[n]
#         pos = 12
#         newFdePtrs = []
#         for _ in range(numEntries):
#             initialLoc = self.UPK(tblVal, sectionChunk[pos:pos + SZ[tblVal]])
#             targetFunc = evalTarget(tblTy, initialLoc, ehframeHdr.va, pos, SZ[tblVal])
#             pos += 4
#
#             fdePtr = self.UPK(tblVal, sectionChunk[pos:pos + SZ[tblVal]])
#             targetFDE = evalTarget(tblTy, fdePtr, ehframeHdr.va, pos, SZ[tblVal])
#             pos += 4
#
#             if self.EI.isInShrinkRange(targetFunc):
#                 newVA = self.EI.getBBlByVA(targetFunc).newVA
#                 newFdePtrs.append((newVA, targetFDE))
#                 patchCtr += 1
#             else:
#                 newFdePtrs.append((targetFunc, targetFDE))
#
#             logging.debug("   [%s] Corresponding Func: 0x%x (%d), FDE: 0x%x (%d)" %
#                          (secName, targetFunc, initialLoc, targetFDE, fdePtr))
#
#         # Now all pairs should be rewritten in a way which initial_locs are ordered for binary search
#         # Note that newRelLoc and newFdePtr are relative values whereas
#         #           funcAddr(=newVA or targetFunc) and fdeAddr(=targetFDE) are absolute ones
#         pos = 12
#         newFdePtrs = sorted(newFdePtrs, key=lambda x: x[0])
#         for funcAddr, fdeAddr in newFdePtrs:
#             newRelLoc = computeNewRelLoc(tblTy, funcAddr, ehframeHdr.va, pos, SZ[tblVal])
#             self.instBin += self.PK(FMT.INT, newRelLoc)
#             ehframeHdr_bytes += self.PK(FMT.INT, newRelLoc)
#             pos += 4
#             newFdePtr = computeNewRelLoc(tblTy, fdeAddr, ehframeHdr.va, pos, SZ[tblVal])
#             self.instBin += self.PK(FMT.INT, newFdePtr)
#             ehframeHdr_bytes += self.PK(FMT.INT, newFdePtr)
#             pos += 4
#
#             logging.debug("   [%s] New Corresponding Func: 0x%x (%d), FDE: 0x%x (%d)" %
#                          (secName, funcAddr, newRelLoc, fdeAddr, newFdePtr))
#
#         self.instBin += sectionChunk[pos:]
#         ehframeHdr_bytes += sectionChunk[pos:]
#         def log_hex16(tag, data, base_off=0):
#             for i in range(0, len(data), 16):
#                 chunk = data[i:i+16]
#                 logging.info("%s [0x%06x] %s", tag, base_off + i,
#                             " ".join(f"{b:02x}" for b in chunk))
#         log_hex16("ehframeHdr_bytes", ehframeHdr_bytes)        
#         self.memo.numEhframeHdrPatch = patchCtr
#

    def patchEhframeHdr(self, secName, sectionChunk):  # wjw-mod 2026-07-06
        """
        Patch .eh_frame_hdr using the final VA map.

        The original code used old section VAs for PC-relative encodings.  This
        version shifts the header base, function PCs, and FDE pointers through
        the same padding-aware mapping used by the rest of binaryBuilder.
        """
        def readEncodingType(e):
            if e == 0xff:
                return FMT.INVALID, FMT.INVALID

            upperMask, lowerMask = 0xf0, 0x0f
            val, ty = e & lowerMask, e & upperMask
            return getFormat(val), ty

        def getFormat(v):
            if v == 0x2:
                return FMT.USHORT
            elif v == 0x3:
                return FMT.UINT
            elif v == 0x4:
                return FMT.ULONG
            elif v == 0xA:
                return FMT.SHORT
            elif v == 0xB:
                return FMT.INT
            elif v == 0xC:
                return FMT.LONG
            elif v == 0x1 or v == 0x9:
                raise NotImplementedError("LEB128 encoding has not been implemented!")
            return FMT.INVALID

        def evalTarget(app, loc, sec_begin, pos, sz):
            if app == 0x00:
                return loc
            elif app == 0x10:
                pc = sec_begin + pos + sz
                return loc + pc
            elif app == 0x30:
                return loc + sec_begin
            return loc

        def computeNewRelLoc(app, newLoc, sec_begin, pos, sz):
            if app == 0x00:
                return newLoc
            elif app == 0x10:
                pc = sec_begin + pos + sz
                return newLoc - pc
            elif app == 0x30:
                return newLoc - sec_begin
            return newLoc

        ehframeHdr = [x for x in self.updatedSections if x.name == secName][0]
        shift_va = getattr(self, '_delete_shift_va', None)
        old_hdr_va = ehframeHdr.va
        new_hdr_va = shift_va(old_hdr_va) if shift_va else old_hdr_va
        if new_hdr_va is None:
            raise RuntimeError("[%s] .eh_frame_hdr VA falls into deleted range: 0x%x" % (secName, old_hdr_va))

        patchCtr = 0
        ehframeHdr_bytes = bytearray()

        ver = self.UPK(FMT.UCHAR, sectionChunk[0:1])
        fdeVal, fdeTy = readEncodingType(self.UPK(FMT.UCHAR, sectionChunk[2:3]))
        tblVal, tblTy = readEncodingType(self.UPK(FMT.UCHAR, sectionChunk[3:4]))

        if ver != 1:
            logging.critical("   [%s] Wrong version." % secName)
        if fdeVal == FMT.INVALID or tblVal == FMT.INVALID:
            logging.critical("   [%s] Invalid value." % secName)

        numEntries = self.UPK(fdeVal, sectionChunk[8:8 + SZ[fdeVal]])
        self.instBin += sectionChunk[:12]
        ehframeHdr_bytes += sectionChunk[:12]

        pos = 12
        newFdePtrs = []
        for _ in range(numEntries):
            initialLoc = self.UPK(tblVal, sectionChunk[pos:pos + SZ[tblVal]])
            targetFunc = evalTarget(tblTy, initialLoc, old_hdr_va, pos, SZ[tblVal])
            pos += 4

            fdePtr = self.UPK(tblVal, sectionChunk[pos:pos + SZ[tblVal]])
            targetFDE = evalTarget(tblTy, fdePtr, old_hdr_va, pos, SZ[tblVal])
            pos += 4

            newFunc = targetFunc
            if shift_va and self._is_address_like_value(targetFunc):
                shifted_func = shift_va(targetFunc)
                if shifted_func is None:
                    logging.warning("[%s] eh_frame_hdr function target deleted: 0x%x; keep original", secName, targetFunc)
                else:
                    newFunc = shifted_func
            elif self.EI.isInShrinkRange(targetFunc):
                newFunc = self.EI.getBBlByVA(targetFunc).newVA

            newFDE = targetFDE
            if shift_va and self._is_address_like_value(targetFDE):
                shifted_fde = shift_va(targetFDE)
                if shifted_fde is not None:
                    newFDE = shifted_fde

            if newFunc != targetFunc or newFDE != targetFDE or new_hdr_va != old_hdr_va:
                patchCtr += 1

            newFdePtrs.append((newFunc, newFDE))

            logging.debug(
                "   [%s] Corresponding Func: 0x%x (%d), FDE: 0x%x (%d)",
                secName, targetFunc, initialLoc, targetFDE, fdePtr
            )

        pos = 12
        newFdePtrs = sorted(newFdePtrs, key=lambda x: x[0])
        for funcAddr, fdeAddr in newFdePtrs:
            newRelLoc = computeNewRelLoc(tblTy, funcAddr, new_hdr_va, pos, SZ[tblVal])
            self.instBin += self.PK(FMT.INT, newRelLoc)
            ehframeHdr_bytes += self.PK(FMT.INT, newRelLoc)
            pos += 4

            newFdePtr = computeNewRelLoc(tblTy, fdeAddr, new_hdr_va, pos, SZ[tblVal])
            self.instBin += self.PK(FMT.INT, newFdePtr)
            ehframeHdr_bytes += self.PK(FMT.INT, newFdePtr)
            pos += 4

            logging.debug(
                "   [%s] New Corresponding Func: 0x%x (%d), FDE: 0x%x (%d)",
                secName, funcAddr, newRelLoc, fdeAddr, newFdePtr
            )

        self.instBin += sectionChunk[pos:]
        ehframeHdr_bytes += sectionChunk[pos:]

        def log_hex16(tag, data, base_off=0):
            for i in range(0, len(data), 16):
                chunk = data[i:i+16]
                logging.info("%s [0x%06x] %s", tag, base_off + i, " ".join(f"{b:02x}" for b in chunk))

        log_hex16("ehframeHdr_bytes", ehframeHdr_bytes)
        self.memo.numEhframeHdrPatch = patchCtr

    def patchDebugInfo(self, secName, sectionChunk):
        """
        .debug_info section update
            The following code is based on a dwarf example of an elftools library
            From an official DWARF documenation (http://dwarfstd.org/doc/DWARF4.pdf)
                a) DW_AT_low_pc and DW_AT_high_pc pair or a DW_AT_ranges attribute
                   encode the contiguous or non-contiguous address ranges, respectively,
                   of the machine instructions generated for the compilation unit
                b) DW_AT_name attribute
                   a null-terminated string containing the path name of the primary source
                c) DW_AT_stmt_list attribute
                   a section offset to the line number information for compilation unit
                d) DW_AT_macro_info attribute
                   a section offset to the macro information for compilation unit
        :param secName:
        :param sectionChunk:
        :return:
        """
        def _decode_funcname(dwarfinfo, address):
            # Go over all DIEs in the DWARF information, looking for a subprogram
            # entry with an address range that includes the given address. Note that
            # this simplifies things by disregarding subprograms that may have
            # split address ranges.
            for CU in dwarfinfo.iter_CUs():
                for DIE in CU.iter_DIEs():
                    try:
                        if DIE.tag == 'DW_TAG_subprogram':
                            lowpc = DIE.attributes['DW_AT_low_pc'].value

                            # DWARF v4 in section 2.17 describes how to interpret the
                            # DW_AT_high_pc attribute based on the class of its form.
                            # For class 'address' it's taken as an absolute address
                            # (similarly to DW_AT_low_pc); for class 'constant', it's
                            # an offset from DW_AT_low_pc.
                            highpc_attr = DIE.attributes['DW_AT_high_pc']
                            highpc_attr_class = describe_form_class(highpc_attr.form)
                            if highpc_attr_class == 'address':
                                highpc = highpc_attr.value
                            elif highpc_attr_class == 'constant':
                                highpc = lowpc + highpc_attr.value
                            else:
                                print('Error: invalid DW_AT_high_pc class:',
                                      highpc_attr_class)
                                continue

                            if lowpc <= address <= highpc:
                                return DIE.attributes['DW_AT_name'].value
                    except KeyError:
                        continue
            return None

        def _decode_file_line(dwarfinfo, address):
            '''
            Go over all the line programs in the DWARF information, looking for
            one that describes the given address.
            '''
            for CU in dwarfinfo.iter_CUs():
                # First, look at line programs to find the file/line for the address
                lineprog = dwarfinfo.line_program_for_CU(CU)
                prevstate = None
                for entry in lineprog.get_entries():
                    # We're interested in those entries where a new state is assigned
                    if entry.state is None or entry.state.end_sequence:
                        continue
                    # Looking for a range of addresses in two consecutive states that
                    # contain the required address.
                    if prevstate and prevstate.address <= address < entry.state.address:
                        filename = lineprog['file_entry'][prevstate.file - 1].name
                        line = prevstate.line
                        return filename, line
                    prevstate = entry.state
            return None, None

        def _decode_addr(address):
            funcname = _decode_funcname(dwarfinfo, address)
            file, line = _decode_file_line(dwarfinfo, address)

            logging.debug('\tFunction: %s' % bytes2str(funcname))
            logging.debug('\tFile: %s' % bytes2str(file))
            logging.debug('\tLine: %s' % line)

        dwarfinfo = self.EP.elf.get_dwarf_info()

        # Experimental: reading statement advances
        # CUs = [x for x in dwarfinfo.iter_CUs()]
        # debug_line = dwarfinfo.line_program_for_CU(CUs[0])
        # debug_line_entries = debug_line.get_entries()
        # stmts = [hex(x.state.address) for x in debug_line_entries if x.state is not None]

        from elftools.common.py3compat import itervalues, bytes2str
        from elftools.dwarf.descriptions import describe_form_class

        update_pos_vals = {}
        for CU in dwarfinfo.iter_CUs():
            # DWARFInfo allows to iterate over the compile units contained in
            # the .debug_info section. CU is a CompileUnit object, with some
            # computed attributes (such as its offset in the section) and
            # a header which conforms to the DWARF standard. The access to
            # header elements is, as usual, via item-lookup.
            logging.debug('  Found a compile unit at offset %s, length %s' %
                          (CU.cu_offset, CU['unit_length']))

            # A CU provides a simple API to iterate over all the DIEs in it.
            for DIE in CU.iter_DIEs():
                # Go over all attributes of the DIE. Each attribute is an
                # AttributeValue object (from elftools.dwarf.die)
                # Here we only care the addresses for the subprograms
                # TODO: check it out for DW_TAG_inlined_subroutine (DWARF4)!
                for attr in itervalues(DIE.attributes):
                    if attr.name == 'DW_AT_low_pc' and DIE.tag == 'DW_TAG_subprogram':
                        logging.debug('   DIE %s. attr %s. Off: 0x%x, Addr:0x%x' %
                                        (DIE.tag, attr.name, attr.offset, attr.value))

                        #_decode_addr(attr.value)
                        update_pos_vals[attr.offset] = attr.value

        pos = 0
        for off in sorted(update_pos_vals.keys()):
            self.instBin += sectionChunk[pos:off]
            va = update_pos_vals[off]
            if self.EI.base > 0:
                try:
                    updated_va = self.EI.getBBlByVA(va).newVA
                    self.instBin += self.PK(FMT.ULONG, updated_va)
                    logging.debug('[%s] 0x%08x -> 0x%08x' % (secName, va, updated_va))
                except AttributeError:
                    self.instBin += self.PK(FMT.ULONG, va)
                    logging.warning("\t Could not find a proper BBL in a debugging section (Ignored)")
                pos = off + 8

        self.instBin += sectionChunk[pos:]

    # ------------------------------------------------------------
    # Original patchInitSection kept for reference.  # wjw-mod 2026-07-06 fix2
    # ------------------------------------------------------------
#     def patchInitSection(self, sectionChunk, fixups):  # wjw-mod 2026-07-06 fix2 original kept commented
#         """
#         Patches all collected fixups in the .init section
#         :param sectionChunk:
#         :param fixups:
#         :return:
#         """
#
#         init_bytes = bytearray()
#         # Step 1: sort all fixups based on their offsets
#         if fixups:
#             initBar = util.ProgressBar(len(fixups))
#             fixups = sorted(fixups, key=lambda F: F.offset)
#
#         # Step 2: Initialize the fisrt fixup offset in the section
#         pos = fixups[0].offset if fixups else 0
#
#         # Step 3: Copy all bytes before the first fixup
#         self.instBin += sectionChunk[:pos]
#         init_bytes += sectionChunk[:pos]
#
#         # Step 4: Patch all fixups
#         if fixups:
#             for i, FI in enumerate(fixups):
#                 refSz, newRefVal = FI.derefSz, FI.newRefVal
#                 self.instBin += struct.pack(self.getFormat(refSz), newRefVal)
#                 init_bytes += struct.pack(self.getFormat(refSz), newRefVal)
#                 pos += refSz
#                 if i < len(fixups) - 1 and fixups[i + 1].offset > pos:
#                     nextFixupOffset = fixups[i + 1].offset
#                     self.instBin += sectionChunk[pos:nextFixupOffset]
#                     init_bytes += sectionChunk[pos:nextFixupOffset]
#                     pos = nextFixupOffset
#                 initBar += 1
#             initBar.finish()
#
#         # Step 5: The last remaining data to maintain intact if any
#         self.instBin += sectionChunk[pos:]
#         init_bytes += sectionChunk[pos:]
#
#         logging.info("Init(hex) = %s", " ".join(f"{b:02x}" for b in init_bytes))
#

    def patchInitSection(self, sectionChunk, fixups):  # wjw-mod 2026-07-06 fix2
        """
        Patch collected fixups in the .init section.

        Fix2:
        - .init can contain RIP-relative references to GOT entries after .text.
        - After binaryBuilder adds .text tail padding, shrinkEngine's FI.newRefVal
          is short by text_tail_padding for those references.
        - Therefore .init must use the same padding-aware fixup computation as
          .text/.rodata/.data.
        """
        init_bytes = bytearray()

        if fixups:
            initBar = util.ProgressBar(len(fixups))
            fixups = sorted(fixups, key=lambda F: F.offset)

        pos = fixups[0].offset if fixups else 0

        self.instBin += sectionChunk[:pos]
        init_bytes += sectionChunk[:pos]

        if fixups:
            for i, FI in enumerate(fixups):
                refSz = FI.derefSz
                fallback = FI.newRefVal
                newRefVal = self._compute_fixup_new_ref_value(FI, fallback)

                packed = struct.pack(self.getFormat(refSz), newRefVal)
                self.instBin += packed
                init_bytes += packed

                pos += refSz

                if i < len(fixups) - 1 and fixups[i + 1].offset > pos:
                    nextFixupOffset = fixups[i + 1].offset
                    self.instBin += sectionChunk[pos:nextFixupOffset]
                    init_bytes += sectionChunk[pos:nextFixupOffset]
                    pos = nextFixupOffset

                initBar += 1

            initBar.finish()

        self.instBin += sectionChunk[pos:]
        init_bytes += sectionChunk[pos:]

        logging.info("Init(hex) = %s", " ".join(f"{b:02x}" for b in init_bytes))

    def patchDynamicSection(self, sectionChunk, shift_va):
        """
        Patch .dynamic entries whose d_un value is a runtime VA.

        The dynamic linker uses PT_DYNAMIC/.dynamic at runtime.
        Section headers are not used by the loader.
        """
        DT_NULL       = 0
        DT_PLTGOT     = 3
        DT_STRTAB     = 5
        DT_SYMTAB     = 6
        DT_RELA       = 7
        DT_INIT       = 12
        DT_FINI       = 13
        DT_JMPREL     = 23
        DT_INIT_ARRAY = 25
        DT_FINI_ARRAY = 26

        DT_GNU_HASH   = 0x6ffffef5
        DT_VERSYM     = 0x6ffffff0
        DT_VERNEED    = 0x6ffffffe

        VA_TAGS = {
            DT_PLTGOT,
            DT_STRTAB,
            DT_SYMTAB,
            DT_RELA,
            DT_INIT,
            DT_FINI,
            DT_JMPREL,
            DT_INIT_ARRAY,
            DT_FINI_ARRAY,
            DT_GNU_HASH,
            DT_VERSYM,
            DT_VERNEED,
        }

        if len(sectionChunk) % 16 != 0:
            raise RuntimeError("[.dynamic] invalid section size: 0x%x" % len(sectionChunk))

        out = bytearray()
        patchCtr = 0

        for off in range(0, len(sectionChunk), 16):
            tag, val = struct.unpack_from("<QQ", sectionChunk, off)

            new_val = val

            if tag in VA_TAGS and val != 0:
                shifted = shift_va(val)

                if shifted is None:
                    raise RuntimeError(
                        "[.dynamic] tag=0x%x value=0x%x falls into deleted VA range"
                        % (tag, val)
                    )

                new_val = shifted

                if new_val != val:
                    patchCtr += 1
                    logging.info(
                        "[.dynamic] tag=0x%x value 0x%x -> 0x%x",
                        tag, val, new_val
                    )

            out += struct.pack("<QQ", tag, new_val)

            # 不要在 DT_NULL 处 break，后面可能还有 padding entries。
            if tag == DT_NULL:
                pass

        self.instBin += bytes(out)
        logging.info("[.dynamic] patched %d entries", patchCtr)

    def patchPltSection(self, secName, sectionChunk, shift_va):
        """
        Patch x86-64 PLT RIP-relative memory references:
        ff 35 disp32    push qword ptr [rip + disp32]
        ff 25 disp32    jmp  qword ptr [rip + disp32]

        Both instruction address and target address may shift.
        """
        sec = self.EP.elf.get_section_by_name(secName)
        if sec is None:
            self.instBin += sectionChunk
            return

        sec_va = sec['sh_addr']
        out = bytearray(sectionChunk)

        i = 0
        patchCtr = 0

        while i + 6 <= len(out):
            opcode0 = out[i]
            opcode1 = out[i + 1]

            if opcode0 == 0xff and opcode1 in (0x25, 0x35):
                old_disp = struct.unpack_from("<i", out, i + 2)[0]

                old_insn_va = sec_va + i
                old_next_va = old_insn_va + 6
                old_target_va = old_next_va + old_disp

                new_next_va = shift_va(old_next_va)
                new_target_va = shift_va(old_target_va)

                if new_next_va is None:
                    raise RuntimeError(
                        "[%s] PLT instruction falls into deleted range: insn=0x%x"
                        % (secName, old_insn_va)
                    )

                if new_target_va is None:
                    raise RuntimeError(
                        "[%s] PLT target falls into deleted range: insn=0x%x target=0x%x"
                        % (secName, old_insn_va, old_target_va)
                    )

                new_disp = new_target_va - new_next_va

                if not -(1 << 31) <= new_disp < (1 << 31):
                    raise RuntimeError(
                        "[%s] PLT new disp32 out of range: insn=0x%x target=0x%x disp=%d"
                        % (secName, old_insn_va, new_target_va, new_disp)
                    )

                struct.pack_into("<i", out, i + 2, new_disp)

                logging.info(
                    "[%s] RIP target: insn=0x%x target 0x%x -> 0x%x disp 0x%x -> 0x%x",
                    secName,
                    old_insn_va,
                    old_target_va,
                    new_target_va,
                    old_disp & 0xffffffff,
                    new_disp & 0xffffffff
                )

                patchCtr += 1
                i += 6
                continue

            i += 1

        self.instBin += bytes(out)
        logging.info("[%s] patched %d RIP-relative PLT refs", secName, patchCtr)    

    def _is_mapped_va(self, va):
        """
        Check whether va belongs to any PT_LOAD memory range.
        """
        for ph in self.EP.elf.iter_segments():
            if ph['p_type'] != 'PT_LOAD':
                continue

            start = ph['p_vaddr']
            end = ph['p_vaddr'] + ph['p_memsz']

            if start <= va < end:
                return True

        return False    


    def patchPointerTableSection(self, secName, sectionChunk, shift_va):
        """
        Patch simple 8-byte pointer tables such as .got.plt initial entries.

        Conservative policy:
          - value == 0: keep
          - value not inside PT_LOAD VA range: keep
          - mapped VA: shift using shift_va
        """
        if len(sectionChunk) % 8 != 0:
            self.instBin += sectionChunk
            logging.warning("[%s] size is not multiple of 8; copied raw", secName)
            return

        out = bytearray(sectionChunk)
        patchCtr = 0

        for off in range(0, len(out), 8):
            val = struct.unpack_from("<Q", out, off)[0]

            if val == 0:
                continue

            if not self._is_mapped_va(val):
                continue

            new_val = shift_va(val)

            if new_val is None:
                raise RuntimeError(
                    "[%s] pointer at +0x%x points into deleted range: 0x%x"
                    % (secName, off, val)
                )

            if new_val != val:
                struct.pack_into("<Q", out, off, new_val)
                patchCtr += 1

                logging.info(
                    "[%s] ptr +0x%x: 0x%x -> 0x%x",
                    secName, off, val, new_val
                )

        self.instBin += bytes(out)
        logging.info("[%s] patched %d pointer entries", secName, patchCtr)

    # ------------------------------------------------------------
    # Original instrumentBin kept for reference.  # wjw-mod 2026-07-06
    # ------------------------------------------------------------
#     def instrumentBin(self, origBin, emittedBin, isSymbolUpdate, ranges):  # wjw-mod 2026-07-06 original kept commented
#         """
#         Rebuild the ELF binary in original file-offset order.
#
#         Layout policy:
#           - Keep SHT in its original file order.
#           - Patch SHT in-place-order when old_cursor reaches old e_shoff.
#           - Preserve contents after SHT, e.g., .rand.
#           - Do NOT append SHT to EOF.
#         """
#
#         ELF = self.EP.elf
#         elfInfo = ELF._parse_elf_header()
#
#         # ------------------------------------------------------------
#         # 0) Basic ELF checks
#         # ------------------------------------------------------------
#         if getattr(ELF, "elfclass", 64) != 64:
#             raise NotImplementedError("This instrumentBin() currently supports ELF64 only.")
#
#         if hasattr(ELF, "little_endian") and not ELF.little_endian:
#             raise NotImplementedError("This instrumentBin() currently supports little-endian ELF only.")
#
#         ehSz = elfInfo['e_ehsize']
#         phOff = elfInfo['e_phoff']
#         phnum = elfInfo['e_phnum']
#         phentsz = elfInfo['e_phentsize']
#         phSz = phnum * phentsz
#
#         shOff = elfInfo['e_shoff']
#         shnum = elfInfo['e_shnum']
#         shentsz = elfInfo['e_shentsize']
#         shSz = shnum * shentsz
#
#         if not self.updatedSections:
#             self.checkOrigLayout()
#
#         self.instBin = bytearray()
#
#         logging.info("==== instrumentBin: cursor-based ELF rebuild, SHT-order-preserving ====")
#         logging.info("ELF Header: [0x%x, 0x%x)", 0, ehSz)
#         logging.info(
#             "Program Header Table: [0x%x, 0x%x), phnum=%d, phentsz=%d",
#             phOff, phOff + phSz, phnum, phentsz
#         )
#         logging.info(
#             "Section Header Table(old): [0x%x, 0x%x), shnum=%d, shentsz=%d",
#             shOff, shOff + shSz, shnum, shentsz
#         )
#
#         # ------------------------------------------------------------
#         # 1) Range helpers
#         # ------------------------------------------------------------
#         def merge_ranges(rs):
#             """
#             Merge half-open intervals [s, e).
#             Touching intervals are merged:
#               [a, b), [b, c) -> [a, c)
#             """
#             if not rs:
#                 return []
#
#             rs = sorted((int(s), int(e)) for s, e in rs if int(e) > int(s))
#             if not rs:
#                 return []
#
#             merged = []
#             for s, e in rs:
#                 if not merged:
#                     merged.append([s, e])
#                     continue
#
#                 ps, pe = merged[-1]
#                 if s <= pe:
#                     merged[-1][1] = max(pe, e)
#                 else:
#                     merged.append([s, e])
#
#             return [(s, e) for s, e in merged]
#
#         def overlap_len(a0, a1, rs):
#             """
#             Return total overlap length between [a0, a1) and ranges rs.
#             Used for updating p_filesz / p_memsz / sh_size after shrink.
#             """
#             if not rs or a1 <= a0:
#                 return 0
#
#             total = 0
#             for s, e in rs:
#                 if e <= a0:
#                     continue
#                 if s >= a1:
#                     break
#
#                 total += max(0, min(a1, e) - max(a0, s))
#
#             return total
#
#         # ------------------------------------------------------------
#         # 2) Deleted ranges: VA ranges -> file-offset ranges
#         # ------------------------------------------------------------
#         # ranges 输入是 VA ranges。当前假设删除发生在 .text 内部。
#         ranges_va = merge_ranges(ranges) if ranges else []
#
#         del_file_ranges = []
#         if ranges_va:
#             text_sec = self.EP.elf.get_section_by_name(C.SEC_TEXT)
#             if text_sec is None:
#                 raise RuntimeError("[shrink] .text section not found")
#
#             text_va = text_sec['sh_addr']
#             text_off = text_sec['sh_offset']
#             text_size = text_sec['sh_size']
#
#             for va_s, va_e in ranges_va:
#                 if not (text_va <= va_s <= va_e <= text_va + text_size):
#                     raise RuntimeError(
#                         "[shrink] deleted VA range is outside .text: "
#                         "range=[0x%x,0x%x), .text=[0x%x,0x%x)"
#                         % (va_s, va_e, text_va, text_va + text_size)
#                     )
#
#                 fs = text_off + (va_s - text_va)
#                 fe = text_off + (va_e - text_va)
#
#                 if fe < fs:
#                     raise RuntimeError(
#                         "[shrink] invalid mapped file range: "
#                         "VA [0x%x,0x%x) -> file [0x%x,0x%x)"
#                         % (va_s, va_e, fs, fe)
#                     )
#
#                 del_file_ranges.append((fs, fe))
#
#             del_file_ranges = merge_ranges(del_file_ranges)
#
#         deleted_file_bytes = sum(e - s for s, e in del_file_ranges)
#
#         logging.info(
#             "Deleted VA ranges: %s",
#             ", ".join("[0x%x,0x%x)" % (s, e) for s, e in ranges_va) or "<none>"
#         )
#         logging.info(
#             "Deleted file ranges: %s",
#             ", ".join("[0x%x,0x%x)" % (s, e) for s, e in del_file_ranges) or "<none>"
#         )
#
#         # ------------------------------------------------------------
#         # 3) Address/file-offset shifting helpers
#         # ------------------------------------------------------------
#         # 复用 ShrinkCore / ReorderEngine 中已有的 removed-before 逻辑。
#         removed_before = self.RE._removed_bytes_before
#
#         def shift_addr_with_ranges(x, rs):
#             """
#             Shift an actual VA or actual file offset after deletion.
#             If x falls inside a deleted range, return None.
#             """
#             if not rs:
#                 return x
#
#             rb = removed_before(x, rs)
#             if rb is None:
#                 return None
#
#             return x - rb
#
#         def removed_before_boundary(x, rs):
#             """
#             Compute removed bytes before a boundary position.
#
#             x == deleted_range.start is a valid boundary;
#             x strictly inside a deleted range is invalid.
#             """
#             if not rs:
#                 return 0
#
#             total = 0
#             for s, e in rs:
#                 if x <= s:
#                     break
#
#                 if s < x < e:
#                     return None
#
#                 total += e - s
#
#             return total
#
#         def shift_boundary_with_ranges(x, rs):
#             rb = removed_before_boundary(x, rs)
#             if rb is None:
#                 return None
#
#             return x - rb
#
#         # Runtime VA shift.
#         shift_va = lambda x: shift_addr_with_ranges(x, ranges_va)
#
#         # File offset shift. 注意：SHT 保持原顺序，因此这里不能减 old SHT size。
#         shift_file = lambda x: shift_addr_with_ranges(x, del_file_ranges)
#
#         # File boundary shift.
#         shift_file_boundary = lambda x: shift_boundary_with_ranges(x, del_file_ranges)
#
#         def expected_new_file_boundary(old_off):
#             return shift_file_boundary(old_off)
#
#         # ------------------------------------------------------------
#         # 4) SHT position policy: keep original order
#         # ------------------------------------------------------------
#         old_sht_start = shOff
#         old_sht_end = shOff + shSz
#
#         new_shoff = expected_new_file_boundary(shOff)
#         if new_shoff is None:
#             raise RuntimeError(
#                 "[SHT] old e_shoff falls inside deleted file range: 0x%x" % shOff
#             )
#
#         logging.info(
#             "[SHT] keep original order: old=[0x%x,0x%x) new_shoff=0x%x",
#             old_sht_start, old_sht_end, new_shoff
#         )
#
#         # ------------------------------------------------------------
#         # 5) Raw emit helpers
#         # ------------------------------------------------------------
#         old_cursor = 0
#
#         def append_raw_compacted(old_start, old_end):
#             """
#             Copy original file bytes [old_start, old_end), excluding deleted file ranges.
#
#             This preserves:
#               - header/phdr gaps
#               - section padding/alignment
#               - contents after SHT, including .rand
#             """
#             if old_end <= old_start:
#                 return
#
#             pos = old_start
#
#             for ds, de in del_file_ranges:
#                 if de <= pos:
#                     continue
#                 if ds >= old_end:
#                     break
#
#                 if pos < ds:
#                     copy_end = min(ds, old_end)
#                     self.instBin += self.origBin[pos:copy_end]
#
#                 pos = max(pos, min(de, old_end))
#
#             if pos < old_end:
#                 self.instBin += self.origBin[pos:old_end]
#
#         def check_layout_boundary(old_off, label):
#             """
#             Assert len(instBin) matches the compacted position of old_off.
#             """
#             expected = expected_new_file_boundary(old_off)
#             actual = len(self.instBin)
#
#             if expected is None:
#                 raise RuntimeError(
#                     "[layout] %s: old boundary 0x%x falls inside deleted range"
#                     % (label, old_off)
#                 )
#
#             if actual != expected:
#                 raise RuntimeError(
#                     "[layout drift] %s: old boundary=0x%x expected new=0x%x actual new=0x%x"
#                     % (label, old_off, expected, actual)
#                 )
#
#         def emit_special_region(old_start, old_end, new_bytes, name):
#             """
#             Emit a special file region such as ELF Header or Program Header Table.
#             """
#             nonlocal old_cursor
#
#             if old_end <= old_start:
#                 return
#
#             if old_start < old_cursor:
#                 raise RuntimeError(
#                     "[layout] %s overlaps previously emitted bytes: "
#                     "region=[0x%x,0x%x), old_cursor=0x%x"
#                     % (name, old_start, old_end, old_cursor)
#                 )
#
#             append_raw_compacted(old_cursor, old_start)
#             check_layout_boundary(old_start, "before " + name)
#
#             self.instBin += new_bytes
#             old_cursor = old_end
#
#             check_layout_boundary(old_cursor, "after " + name)
#
#             logging.info(
#                 "[emit] %-24s old=[0x%x,0x%x) new_end=0x%x",
#                 name, old_start, old_end, len(self.instBin)
#             )
#
#         # ------------------------------------------------------------
#         # 6) Build patched Section Header Table bytes, but emit later
#         # ------------------------------------------------------------
#         def build_patched_sht():
#             shdr_bytes = bytearray(self.origBin[shOff: shOff + shSz])
#
#             SHDR_FMT = "<IIQQQQIIQQ"
#             SHDR_SZ = struct.calcsize(SHDR_FMT)
#             if SHDR_SZ != shentsz:
#                 raise RuntimeError(
#                     "Unexpected Elf64_Shdr size: fmt=%d e_shentsize=%d"
#                     % (SHDR_SZ, shentsz)
#                 )
#
#             SHT_NOBITS = 8
#             SHF_ALLOC = 0x2
#
#             for i in range(shnum):
#                 off = i * shentsz
#
#                 (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
#                  sh_link, sh_info, sh_addralign, sh_entsize) = struct.unpack_from(
#                     SHDR_FMT, shdr_bytes, off
#                 )
#
#                 old_sh_offset = sh_offset
#                 old_sh_addr = sh_addr
#                 old_sh_size = sh_size
#
#                 # sh_offset:
#                 # SHT 保持原顺序，所以只按真实删除区间左移。
#                 # 不要减 old SHT size。
#                 if sh_type != SHT_NOBITS and sh_offset != 0:
#                     new_off = shift_file(sh_offset)
#                     if new_off is None:
#                         raise RuntimeError(
#                             "[SHT] section #%d sh_offset falls into deleted file range: 0x%x"
#                             % (i, sh_offset)
#                         )
#
#                     new_size = sh_size - overlap_len(
#                         sh_offset, sh_offset + sh_size, del_file_ranges
#                     )
#                     if new_size < 0:
#                         raise RuntimeError(
#                             "[SHT] section #%d negative sh_size after shrink: old size=0x%x"
#                             % (i, sh_size)
#                         )
#
#                     sh_offset = new_off
#                     sh_size = new_size
#
#                 # sh_addr:
#                 # Only allocated sections need VA shifting.
#                 if (sh_flags & SHF_ALLOC) and sh_addr != 0:
#                     new_addr = shift_va(sh_addr)
#                     if new_addr is None:
#                         raise RuntimeError(
#                             "[SHT] section #%d sh_addr falls into deleted VA range: 0x%x"
#                             % (i, sh_addr)
#                         )
#
#                     sh_addr = new_addr
#
#                 struct.pack_into(
#                     SHDR_FMT, shdr_bytes, off,
#                     sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
#                     sh_link, sh_info, sh_addralign, sh_entsize
#                 )
#
#                 if old_sh_offset != sh_offset or old_sh_addr != sh_addr or old_sh_size != sh_size:
#                     logging.info(
#                         "[SHT %d] off 0x%x->0x%x addr 0x%x->0x%x size 0x%x->0x%x",
#                         i,
#                         old_sh_offset, sh_offset,
#                         old_sh_addr, sh_addr,
#                         old_sh_size, sh_size
#                     )
#
#             return bytes(shdr_bytes)
#
#         patched_sht_bytes = build_patched_sht()
#         sht_emitted = False
#
#         def emit_sht_if_needed(next_old_start):
#             """
#             Emit patched SHT exactly when the original layout reaches old e_shoff.
#
#             This preserves original file order:
#               ... content before SHT ... patched SHT ... content after SHT, e.g. .rand
#             """
#             nonlocal old_cursor, sht_emitted
#
#             if sht_emitted:
#                 return
#
#             if next_old_start < old_sht_start:
#                 return
#
#             if old_cursor < old_sht_start:
#                 append_raw_compacted(old_cursor, old_sht_start)
#                 old_cursor = old_sht_start
#
#             if old_cursor != old_sht_start:
#                 raise RuntimeError(
#                     "[SHT] unexpected cursor before emitting SHT: cursor=0x%x shOff=0x%x"
#                     % (old_cursor, old_sht_start)
#                 )
#
#             check_layout_boundary(old_sht_start, "before SHT")
#
#             self.instBin += patched_sht_bytes
#             old_cursor = old_sht_end
#             sht_emitted = True
#
#             check_layout_boundary(old_sht_end, "after SHT")
#
#             logging.info(
#                 "[emit] %-24s old=[0x%x,0x%x) new=[0x%x,0x%x)",
#                 "Section Header Table",
#                 old_sht_start,
#                 old_sht_end,
#                 new_shoff,
#                 new_shoff + shSz
#             )
#
#         # ------------------------------------------------------------
#         # 7) Build and emit patched ELF Header
#         # ------------------------------------------------------------
#         ehdr = bytearray(self.origBin[0:ehSz])
#
#         old_entry = elfInfo['e_entry']
#         if ranges_va and old_entry != 0:
#             new_entry = shift_va(old_entry)
#             if new_entry is None:
#                 raise RuntimeError(
#                     "[shrink] e_entry falls into deleted VA range: 0x%x" % old_entry
#                 )
#
#             # ELF64 e_entry offset = 0x18
#             ehdr[0x18:0x20] = struct.pack("<Q", new_entry)
#             logging.info("[ELF Header] e_entry: 0x%x -> 0x%x", old_entry, new_entry)
#
#         # ELF64 e_shoff offset = 0x28.
#         # SHT keeps original order; e_shoff is old shOff shifted by deleted bytes.
#         ehdr[0x28:0x30] = struct.pack("<Q", new_shoff)
#         logging.info("[ELF Header] e_shoff: 0x%x -> 0x%x", shOff, new_shoff)
#
#         emit_special_region(0, ehSz, bytes(ehdr), "ELF Header")
#
#         # ------------------------------------------------------------
#         # 8) Build and emit patched Program Header Table
#         # ------------------------------------------------------------
#         phdr_bytes = bytearray(self.origBin[phOff: phOff + phSz])
#
#         if phSz:
#             if phentsz != 56:
#                 raise RuntimeError("Unexpected Elf64_Phdr size: %d" % phentsz)
#
#             for i in range(phnum):
#                 ent_off = i * phentsz
#
#                 p_type = struct.unpack_from("<I", phdr_bytes, ent_off + 0)[0]
#                 p_flags = struct.unpack_from("<I", phdr_bytes, ent_off + 4)[0]
#
#                 # Elf64_Phdr:
#                 # p_type(4), p_flags(4),
#                 # p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align
#                 p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
#                     "<QQQQQQ", phdr_bytes, ent_off + 8
#                 )
#
#                 old_file_range = (p_offset, p_offset + p_filesz)
#                 old_va_range = (p_vaddr, p_vaddr + p_memsz)
#
#                 new_p_offset = p_offset
#                 if p_offset != 0 or p_filesz != 0:
#                     shifted = shift_file(p_offset)
#                     if shifted is None:
#                         raise RuntimeError(
#                             "[shrink] PHDR[%d] p_offset falls into deleted file range: 0x%x"
#                             % (i, p_offset)
#                         )
#
#                     new_p_offset = shifted
#
#                 new_p_filesz = p_filesz - overlap_len(
#                     old_file_range[0], old_file_range[1], del_file_ranges
#                 )
#
#                 new_p_vaddr = p_vaddr
#                 new_p_paddr = p_paddr
#
#                 if p_vaddr != 0 or p_memsz != 0:
#                     shifted = shift_va(p_vaddr)
#                     if shifted is None:
#                         raise RuntimeError(
#                             "[shrink] PHDR[%d] p_vaddr falls into deleted VA range: 0x%x"
#                             % (i, p_vaddr)
#                         )
#
#                     removed_va = p_vaddr - shifted
#                     new_p_vaddr = shifted
#
#                     if p_paddr != 0:
#                         new_p_paddr = p_paddr - removed_va
#
#                 new_p_memsz = p_memsz - overlap_len(
#                     old_va_range[0], old_va_range[1], ranges_va
#                 )
#
#                 if new_p_filesz < 0 or new_p_memsz < 0:
#                     raise RuntimeError(
#                         "[shrink] PHDR[%d] negative size after shrink: filesz=%d memsz=%d"
#                         % (i, new_p_filesz, new_p_memsz)
#                     )
#
#                 struct.pack_into(
#                     "<QQQQQQ", phdr_bytes, ent_off + 8,
#                     new_p_offset,
#                     new_p_vaddr,
#                     new_p_paddr,
#                     new_p_filesz,
#                     new_p_memsz,
#                     p_align
#                 )
#
#                 logging.info(
#                     "[PHDR %d] type=0x%x flags=0x%x "
#                     "off 0x%x->0x%x filesz 0x%x->0x%x "
#                     "vaddr 0x%x->0x%x memsz 0x%x->0x%x",
#                     i, p_type, p_flags,
#                     p_offset, new_p_offset, p_filesz, new_p_filesz,
#                     p_vaddr, new_p_vaddr, p_memsz, new_p_memsz
#                 )
#
#             emit_special_region(phOff, phOff + phSz, bytes(phdr_bytes), "Program Header Table")
#
#         # ------------------------------------------------------------
#         # 9) Section body emit
#         # ------------------------------------------------------------
#         patchable_sections = {
#             C.SEC_TEXT,
#             C.SEC_RODATA,
#             C.SEC_DATA,
#             C.SEC_DATA_REL,
#             C.SEC_DYNSYM,
#             C.SEC_SYMTAB,
#             C.SEC_INIT_ARR,
#             C.SEC_FINI_ARR,
#             C.SEC_EH_FRAME,
#             C.SEC_EH_FR_HDR,
#             C.SEC_DEBUG_INFO,
#             C.SEC_REL_DYN,
#             C.SEC_REL_PLT,
#             C.SEC_INIT,
#             C.SEC_PLT,
#             C.SEC_DYNAMIC,
#             ".got",
#             ".got.plt",
#             ".plt.got",
#             ".plt.sec",
#         }
#
#         def patch_section_body(layoutName, sectionChunk, section_start, section_end):
#             """
#             Dispatch one actual section body.
#
#             sectionChunk must be exactly:
#               [sh_offset, sh_offset + sh_size)
#             It must not include trailing padding/alignment.
#             """
#             if layoutName == C.SEC_REL_DYN or layoutName == C.SEC_REL_PLT:
#                 self.patchRelocationSection(layoutName, sectionChunk, shift_va)
#
#             elif layoutName == C.SEC_TEXT:
#                 self.patchCodeSection(sectionChunk)
#
#             elif layoutName == C.SEC_PLT or layoutName in(".plt", "plt.got", ".plt.sec"):
#                 self.patchPltSection(layoutName, sectionChunk, shift_va)
#
#             elif layoutName == C.SEC_DYNAMIC:
#                 self.patchDynamicSection(sectionChunk, shift_va)
#
#             elif layoutName in (".got", ".got.plt"):
#                 self.patchPointerTableSection(layoutName, sectionChunk, shift_va)
#
#             elif layoutName == C.SEC_RODATA:
#                 self.patchDataSection(sectionChunk, self.fixupsRodata)
#
#             elif layoutName == C.SEC_DATA:
#                 self.patchDataSection(sectionChunk, self.fixupsData)
#
#             elif layoutName == C.SEC_DATA_REL:
#                 self.patchDataSection(sectionChunk, self.fixupsDataRel)
#
#             elif layoutName == C.SEC_DYNSYM:
#                 # self.patchSymbolTable(layoutName, sectionChunk)
#                 if ranges_va:
#                     self.patchDynsym(layoutName, sectionChunk, shift_va)
#                 else:
#                     self.patchSymbolTable(layoutName, sectionChunk)
#
#             elif layoutName == C.SEC_SYMTAB and isSymbolUpdate:
#                 self.patchSymbolTable(layoutName, sectionChunk)
#
#             elif layoutName == C.SEC_INIT_ARR:
#                 self.patchInitArray(layoutName, sectionChunk, self.fixupsInitArray)
#
#             elif layoutName == C.SEC_FINI_ARR:
#                 self.patchFiniArray(layoutName, sectionChunk, self.fixupsFiniArray)
#
#             elif layoutName == C.SEC_EH_FRAME:
#                 self.patchEhframe(layoutName, sectionChunk)
#
#             elif layoutName == C.SEC_DEBUG_INFO:
#                 self.patchDebugInfo(layoutName, sectionChunk)
#
#             elif layoutName == C.SEC_EH_FR_HDR:
#                 self.patchEhframeHdr(layoutName, sectionChunk)
#
#             elif layoutName == C.SEC_INIT:
#                 self.patchInitSection(sectionChunk, self.fixupsInit)
#
#             else:
#                 append_raw_compacted(section_start, section_end)
#
#         sections = sorted(self.updatedSections, key=lambda s: s.sectionStart)
#
#         for sec in sections:
#             layoutName = sec.name
#             section_start = sec.sectionStart
#             section_end = sec.sectionEnd
#
#             if section_end <= section_start:
#                 continue
#
#             # Section body must not overlap SHT itself.
#             # But sections after SHT, such as .rand, are valid and must be preserved.
#             if not (section_end <= old_sht_start or section_start >= old_sht_end):
#                 raise RuntimeError(
#                     "[layout] section %s overlaps SHT: "
#                     "section=[0x%x,0x%x), SHT=[0x%x,0x%x)"
#                     % (layoutName, section_start, section_end, old_sht_start, old_sht_end)
#                 )
#
#             # If the next section is after SHT, emit patched SHT first.
#             emit_sht_if_needed(section_start)
#
#             # This section may already have been emitted as raw gap,
#             # e.g., a non-patchable section between ELF Header and PHDR.
#             if section_end <= old_cursor:
#                 if layoutName in patchable_sections:
#                     raise RuntimeError(
#                         "[layout] patchable section %s was already emitted as raw gap. "
#                         "section=[0x%x,0x%x), old_cursor=0x%x"
#                         % (layoutName, section_start, section_end, old_cursor)
#                     )
#
#                 logging.info(
#                     "[section] skip already-emitted raw section %-20s old=[0x%x,0x%x), cursor=0x%x",
#                     layoutName, section_start, section_end, old_cursor
#                 )
#                 continue
#
#             if section_start < old_cursor < section_end:
#                 raise RuntimeError(
#                     "[layout] section %s partially overlaps emitted region: "
#                     "section=[0x%x,0x%x), old_cursor=0x%x"
#                     % (layoutName, section_start, section_end, old_cursor)
#                 )
#
#             append_raw_compacted(old_cursor, section_start)
#             check_layout_boundary(section_start, "before section " + layoutName)
#
#             sectionChunk = self.origBin[section_start:section_end]
#             before_len = len(self.instBin)
#
#             if layoutName in patchable_sections:
#                 logging.info(
#                     "[section] patch %-20s old=[0x%x,0x%x) size=0x%x",
#                     layoutName, section_start, section_end, section_end - section_start
#                 )
#                 patch_section_body(layoutName, sectionChunk, section_start, section_end)
#             else:
#                 logging.info(
#                     "[section] copy  %-20s old=[0x%x,0x%x) size=0x%x",
#                     layoutName, section_start, section_end, section_end - section_start
#                 )
#                 append_raw_compacted(section_start, section_end)
#
#             old_cursor = section_end
#
#             emitted_len = len(self.instBin) - before_len
#             expected_len = (section_end - section_start) - overlap_len(
#                 section_start, section_end, del_file_ranges
#             )
#
#             if emitted_len != expected_len:
#                 raise RuntimeError(
#                     "[section size mismatch] %s: old=[0x%x,0x%x) "
#                     "expected emitted=0x%x actual emitted=0x%x"
#                     % (layoutName, section_start, section_end, expected_len, emitted_len)
#                 )
#
#             check_layout_boundary(old_cursor, "after section " + layoutName)
#
#         # ------------------------------------------------------------
#         # 10) Finish remaining old file content in original order
#         # ------------------------------------------------------------
#         # If no section forced us to cross SHT, emit SHT now at its original order position.
#         emit_sht_if_needed(len(self.origBin))
#
#         # Continue copying content after SHT, including .rand / overlay / trailing bytes.
#         if old_cursor < len(self.origBin):
#             append_raw_compacted(old_cursor, len(self.origBin))
#             old_cursor = len(self.origBin)
#
#         check_layout_boundary(old_cursor, "after full file content")
#
#         expected_final_size = len(self.origBin) - deleted_file_bytes
#         actual_final_size = len(self.instBin)
#
#         logging.info(
#             "[final] old size=0x%x new size=0x%x deleted=0x%x expected=0x%x",
#             len(self.origBin),
#             actual_final_size,
#             deleted_file_bytes,
#             expected_final_size
#         )
#
#         if actual_final_size != expected_final_size:
#             raise RuntimeError(
#                 "[final size mismatch] old=0x%x new=0x%x expected=0x%x deleted=0x%x"
#                 % (
#                     len(self.origBin),
#                     actual_final_size,
#                     expected_final_size,
#                     deleted_file_bytes
#                 )
#             )
#
#         # ------------------------------------------------------------
#         # 11) Emit output file
#         # ------------------------------------------------------------
#         self.writeBin(origBin, emittedBin)
#

    def instrumentBin(self, origBin, emittedBin, isSymbolUpdate, ranges):  # wjw-mod 2026-07-06
        """
        Rebuild the ELF binary in original file-offset order.

        Layout policy:
          - Keep SHT in its original file order.
          - Patch SHT in-place-order when old_cursor reaches old e_shoff.
          - Preserve contents after SHT, e.g., .rand.
          - Do NOT append SHT to EOF.
        """

        ELF = self.EP.elf
        elfInfo = ELF._parse_elf_header()

        # ------------------------------------------------------------
        # 0) Basic ELF checks
        # ------------------------------------------------------------
        if getattr(ELF, "elfclass", 64) != 64:
            raise NotImplementedError("This instrumentBin() currently supports ELF64 only.")

        if hasattr(ELF, "little_endian") and not ELF.little_endian:
            raise NotImplementedError("This instrumentBin() currently supports little-endian ELF only.")

        ehSz = elfInfo['e_ehsize']
        phOff = elfInfo['e_phoff']
        phnum = elfInfo['e_phnum']
        phentsz = elfInfo['e_phentsize']
        phSz = phnum * phentsz

        shOff = elfInfo['e_shoff']
        shnum = elfInfo['e_shnum']
        shentsz = elfInfo['e_shentsize']
        shSz = shnum * shentsz

        if not self.updatedSections:
            self.checkOrigLayout()

        self.instBin = bytearray()

        logging.info("==== instrumentBin: cursor-based ELF rebuild, SHT-order-preserving ====")
        logging.info("ELF Header: [0x%x, 0x%x)", 0, ehSz)
        logging.info(
            "Program Header Table: [0x%x, 0x%x), phnum=%d, phentsz=%d",
            phOff, phOff + phSz, phnum, phentsz
        )
        logging.info(
            "Section Header Table(old): [0x%x, 0x%x), shnum=%d, shentsz=%d",
            shOff, shOff + shSz, shnum, shentsz
        )

        # ------------------------------------------------------------
        # 1) Range helpers
        # ------------------------------------------------------------
        def merge_ranges(rs):
            """
            Merge half-open intervals [s, e).
            Touching intervals are merged:
              [a, b), [b, c) -> [a, c)
            """
            if not rs:
                return []

            rs = sorted((int(s), int(e)) for s, e in rs if int(e) > int(s))
            if not rs:
                return []

            merged = []
            for s, e in rs:
                if not merged:
                    merged.append([s, e])
                    continue

                ps, pe = merged[-1]
                if s <= pe:
                    merged[-1][1] = max(pe, e)
                else:
                    merged.append([s, e])

            return [(s, e) for s, e in merged]

        def overlap_len(a0, a1, rs):
            """
            Return total overlap length between [a0, a1) and ranges rs.
            Used for updating p_filesz / p_memsz / sh_size after shrink.
            """
            if not rs or a1 <= a0:
                return 0

            total = 0
            for s, e in rs:
                if e <= a0:
                    continue
                if s >= a1:
                    break

                total += max(0, min(a1, e) - max(a0, s))

            return total

        # ------------------------------------------------------------
        # 2) Deleted ranges: VA ranges -> file-offset ranges
        # ------------------------------------------------------------
        # ranges 输入是 VA ranges。当前假设删除发生在 .text 内部。
        ranges_va = merge_ranges(ranges) if ranges else []

        text_sec = self.EP.elf.get_section_by_name(C.SEC_TEXT)
        if text_sec is None:
            raise RuntimeError("[shrink] .text section not found")

        text_va = text_sec['sh_addr']
        text_off = text_sec['sh_offset']
        text_size = text_sec['sh_size']
        text_va_end = text_va + text_size
        text_file_end = text_off + text_size

        del_file_ranges = []
        if ranges_va:
            for va_s, va_e in ranges_va:
                if not (text_va <= va_s <= va_e <= text_va + text_size):
                    raise RuntimeError(
                        "[shrink] deleted VA range is outside .text: "
                        "range=[0x%x,0x%x), .text=[0x%x,0x%x)"
                        % (va_s, va_e, text_va, text_va + text_size)
                    )

                fs = text_off + (va_s - text_va)
                fe = text_off + (va_e - text_va)

                if fe < fs:
                    raise RuntimeError(
                        "[shrink] invalid mapped file range: "
                        "VA [0x%x,0x%x) -> file [0x%x,0x%x)"
                        % (va_s, va_e, fs, fe)
                    )

                del_file_ranges.append((fs, fe))

            del_file_ranges = merge_ranges(del_file_ranges)

        deleted_file_bytes = sum(e - s for s, e in del_file_ranges)

        # Padding-aware layout repair.  # wjw-add 2026-07-06
        # Instead of forcing each benchmark script to drop ranges until the
        # total deletion size is aligned, binaryBuilder keeps all delete ranges
        # and appends NOP padding to the end of .text.  Later sections are then
        # shifted by (deleted_file_bytes - text_tail_padding), preserving their
        # section alignment constraints under the current compacted-layout model.
        layout_align = self._compute_post_text_layout_alignment(text_file_end, text_va_end)
        text_tail_padding = deleted_file_bytes % layout_align if deleted_file_bytes else 0

        self._text_tail_padding = text_tail_padding
        self._text_file_end = text_file_end
        self._text_va_end = text_va_end

        logging.info(
            "[layout-align] deleted_file_bytes=0x%x layout_align=%d text_tail_padding=0x%x net_shift=0x%x",
            deleted_file_bytes,
            layout_align,
            text_tail_padding,
            deleted_file_bytes - text_tail_padding
        )

        logging.info(
            "Deleted VA ranges: %s",
            ", ".join("[0x%x,0x%x)" % (s, e) for s, e in ranges_va) or "<none>"
        )
        logging.info(
            "Deleted file ranges: %s",
            ", ".join("[0x%x,0x%x)" % (s, e) for s, e in del_file_ranges) or "<none>"
        )

        # ------------------------------------------------------------
        # 3) Address/file-offset shifting helpers
        # ------------------------------------------------------------
        # 复用 ShrinkCore / ReorderEngine 中已有的 removed-before 逻辑。
        removed_before = self.RE._removed_bytes_before

        def shift_addr_with_ranges(x, rs):
            """
            Shift an actual VA or actual file offset after deletion.
            If x falls inside a deleted range, return None.
            """
            if not rs:
                return x

            rb = removed_before(x, rs)
            if rb is None:
                return None

            return x - rb

        def add_text_tail_padding_if_needed(x, boundary):  # wjw-add 2026-07-06
            if text_tail_padding and x >= boundary:
                return text_tail_padding
            return 0

        def shift_file_with_padding(x):  # wjw-add 2026-07-06
            y = shift_addr_with_ranges(x, del_file_ranges)
            if y is None:
                return None
            return y + add_text_tail_padding_if_needed(x, text_file_end)

        def shift_va_with_padding(x):  # wjw-add 2026-07-06
            y = shift_addr_with_ranges(x, ranges_va)
            if y is None:
                return None
            return y + add_text_tail_padding_if_needed(x, text_va_end)

        def removed_before_boundary(x, rs):
            """
            Compute removed bytes before a boundary position.

            x == deleted_range.start is a valid boundary;
            x strictly inside a deleted range is invalid.
            """
            if not rs:
                return 0

            total = 0
            for s, e in rs:
                if x <= s:
                    break

                if s < x < e:
                    return None

                total += e - s

            return total

        def shift_boundary_with_ranges(x, rs):
            rb = removed_before_boundary(x, rs)
            if rb is None:
                return None

            return x - rb

        def shift_file_boundary_with_padding(x):  # wjw-add 2026-07-06
            y = shift_boundary_with_ranges(x, del_file_ranges)
            if y is None:
                return None
            return y + add_text_tail_padding_if_needed(x, text_file_end)

        # Runtime VA shift.
        shift_va = lambda x: shift_va_with_padding(x)

        # File offset shift. 注意：SHT 保持原顺序，因此这里不能减 old SHT size。
        shift_file = lambda x: shift_file_with_padding(x)

        # File boundary shift.
        shift_file_boundary = lambda x: shift_file_boundary_with_padding(x)

        # Expose final VA mapping to section patchers.  # wjw-add 2026-07-06
        self._delete_shift_va = shift_va

        def expected_new_file_boundary(old_off):
            return shift_file_boundary(old_off)

        # ------------------------------------------------------------
        # 4) SHT position policy: keep original order
        # ------------------------------------------------------------
        old_sht_start = shOff
        old_sht_end = shOff + shSz

        new_shoff = expected_new_file_boundary(shOff)
        if new_shoff is None:
            raise RuntimeError(
                "[SHT] old e_shoff falls inside deleted file range: 0x%x" % shOff
            )

        logging.info(
            "[SHT] keep original order: old=[0x%x,0x%x) new_shoff=0x%x",
            old_sht_start, old_sht_end, new_shoff
        )

        # ------------------------------------------------------------
        # 5) Raw emit helpers
        # ------------------------------------------------------------
        old_cursor = 0

        def append_raw_compacted(old_start, old_end):
            """
            Copy original file bytes [old_start, old_end), excluding deleted file ranges.

            This preserves:
              - header/phdr gaps
              - section padding/alignment
              - contents after SHT, including .rand
            """
            if old_end <= old_start:
                return

            pos = old_start

            for ds, de in del_file_ranges:
                if de <= pos:
                    continue
                if ds >= old_end:
                    break

                if pos < ds:
                    copy_end = min(ds, old_end)
                    self.instBin += self.origBin[pos:copy_end]

                pos = max(pos, min(de, old_end))

            if pos < old_end:
                self.instBin += self.origBin[pos:old_end]

        def check_layout_boundary(old_off, label):
            """
            Assert len(instBin) matches the compacted position of old_off.
            """
            expected = expected_new_file_boundary(old_off)
            actual = len(self.instBin)

            if expected is None:
                raise RuntimeError(
                    "[layout] %s: old boundary 0x%x falls inside deleted range"
                    % (label, old_off)
                )

            if actual != expected:
                raise RuntimeError(
                    "[layout drift] %s: old boundary=0x%x expected new=0x%x actual new=0x%x"
                    % (label, old_off, expected, actual)
                )

        def emit_special_region(old_start, old_end, new_bytes, name):
            """
            Emit a special file region such as ELF Header or Program Header Table.
            """
            nonlocal old_cursor

            if old_end <= old_start:
                return

            if old_start < old_cursor:
                raise RuntimeError(
                    "[layout] %s overlaps previously emitted bytes: "
                    "region=[0x%x,0x%x), old_cursor=0x%x"
                    % (name, old_start, old_end, old_cursor)
                )

            append_raw_compacted(old_cursor, old_start)
            check_layout_boundary(old_start, "before " + name)

            self.instBin += new_bytes
            old_cursor = old_end

            check_layout_boundary(old_cursor, "after " + name)

            logging.info(
                "[emit] %-24s old=[0x%x,0x%x) new_end=0x%x",
                name, old_start, old_end, len(self.instBin)
            )

        # ------------------------------------------------------------
        # 6) Build patched Section Header Table bytes, but emit later
        # ------------------------------------------------------------
        def build_patched_sht():
            shdr_bytes = bytearray(self.origBin[shOff: shOff + shSz])

            SHDR_FMT = "<IIQQQQIIQQ"
            SHDR_SZ = struct.calcsize(SHDR_FMT)
            if SHDR_SZ != shentsz:
                raise RuntimeError(
                    "Unexpected Elf64_Shdr size: fmt=%d e_shentsize=%d"
                    % (SHDR_SZ, shentsz)
                )

            SHT_NOBITS = 8
            SHF_ALLOC = 0x2

            for i in range(shnum):
                off = i * shentsz
                sec_name = ELF.get_section(i).name  # wjw-add 2026-07-06

                (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                 sh_link, sh_info, sh_addralign, sh_entsize) = struct.unpack_from(
                    SHDR_FMT, shdr_bytes, off
                )

                old_sh_offset = sh_offset
                old_sh_addr = sh_addr
                old_sh_size = sh_size

                # sh_offset:
                # SHT 保持原顺序，所以只按真实删除区间左移。
                # 不要减 old SHT size。
                if sh_type != SHT_NOBITS and sh_offset != 0:
                    new_off = shift_file(sh_offset)
                    if new_off is None:
                        raise RuntimeError(
                            "[SHT] section #%d sh_offset falls into deleted file range: 0x%x"
                            % (i, sh_offset)
                        )

                    new_size = sh_size - overlap_len(
                        sh_offset, sh_offset + sh_size, del_file_ranges
                    )
                    if sec_name == C.SEC_TEXT and text_tail_padding:  # wjw-mod 2026-07-06
                        new_size += text_tail_padding
                        logging.info(
                            "[layout-align] .text sh_size includes tail padding: +0x%x",
                            text_tail_padding
                        )

                    if new_size < 0:
                        raise RuntimeError(
                            "[SHT] section #%d negative sh_size after shrink: old size=0x%x"
                            % (i, sh_size)
                        )

                    sh_offset = new_off
                    sh_size = new_size

                # sh_addr:
                # Only allocated sections need VA shifting.
                if (sh_flags & SHF_ALLOC) and sh_addr != 0:
                    new_addr = shift_va(sh_addr)
                    if new_addr is None:
                        raise RuntimeError(
                            "[SHT] section #%d sh_addr falls into deleted VA range: 0x%x"
                            % (i, sh_addr)
                        )

                    sh_addr = new_addr

                struct.pack_into(
                    SHDR_FMT, shdr_bytes, off,
                    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                    sh_link, sh_info, sh_addralign, sh_entsize
                )

                if old_sh_offset != sh_offset or old_sh_addr != sh_addr or old_sh_size != sh_size:
                    logging.info(
                        "[SHT %d] off 0x%x->0x%x addr 0x%x->0x%x size 0x%x->0x%x",
                        i,
                        old_sh_offset, sh_offset,
                        old_sh_addr, sh_addr,
                        old_sh_size, sh_size
                    )

            return bytes(shdr_bytes)

        patched_sht_bytes = build_patched_sht()
        sht_emitted = False

        def emit_sht_if_needed(next_old_start):
            """
            Emit patched SHT exactly when the original layout reaches old e_shoff.

            This preserves original file order:
              ... content before SHT ... patched SHT ... content after SHT, e.g. .rand
            """
            nonlocal old_cursor, sht_emitted

            if sht_emitted:
                return

            if next_old_start < old_sht_start:
                return

            if old_cursor < old_sht_start:
                append_raw_compacted(old_cursor, old_sht_start)
                old_cursor = old_sht_start

            if old_cursor != old_sht_start:
                raise RuntimeError(
                    "[SHT] unexpected cursor before emitting SHT: cursor=0x%x shOff=0x%x"
                    % (old_cursor, old_sht_start)
                )

            check_layout_boundary(old_sht_start, "before SHT")

            self.instBin += patched_sht_bytes
            old_cursor = old_sht_end
            sht_emitted = True

            check_layout_boundary(old_sht_end, "after SHT")

            logging.info(
                "[emit] %-24s old=[0x%x,0x%x) new=[0x%x,0x%x)",
                "Section Header Table",
                old_sht_start,
                old_sht_end,
                new_shoff,
                new_shoff + shSz
            )

        # ------------------------------------------------------------
        # 7) Build and emit patched ELF Header
        # ------------------------------------------------------------
        ehdr = bytearray(self.origBin[0:ehSz])

        old_entry = elfInfo['e_entry']
        if ranges_va and old_entry != 0:
            new_entry = shift_va(old_entry)
            if new_entry is None:
                raise RuntimeError(
                    "[shrink] e_entry falls into deleted VA range: 0x%x" % old_entry
                )

            # ELF64 e_entry offset = 0x18
            ehdr[0x18:0x20] = struct.pack("<Q", new_entry)
            logging.info("[ELF Header] e_entry: 0x%x -> 0x%x", old_entry, new_entry)

        # ELF64 e_shoff offset = 0x28.
        # SHT keeps original order; e_shoff is old shOff shifted by deleted bytes.
        ehdr[0x28:0x30] = struct.pack("<Q", new_shoff)
        logging.info("[ELF Header] e_shoff: 0x%x -> 0x%x", shOff, new_shoff)

        emit_special_region(0, ehSz, bytes(ehdr), "ELF Header")

        # ------------------------------------------------------------
        # 8) Build and emit patched Program Header Table
        # ------------------------------------------------------------
        phdr_bytes = bytearray(self.origBin[phOff: phOff + phSz])

        if phSz:
            if phentsz != 56:
                raise RuntimeError("Unexpected Elf64_Phdr size: %d" % phentsz)

            for i in range(phnum):
                ent_off = i * phentsz

                p_type = struct.unpack_from("<I", phdr_bytes, ent_off + 0)[0]
                p_flags = struct.unpack_from("<I", phdr_bytes, ent_off + 4)[0]

                # Elf64_Phdr:
                # p_type(4), p_flags(4),
                # p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align
                p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                    "<QQQQQQ", phdr_bytes, ent_off + 8
                )

                old_file_range = (p_offset, p_offset + p_filesz)
                old_va_range = (p_vaddr, p_vaddr + p_memsz)

                new_p_offset = p_offset
                if p_offset != 0 or p_filesz != 0:
                    shifted = shift_file(p_offset)
                    if shifted is None:
                        raise RuntimeError(
                            "[shrink] PHDR[%d] p_offset falls into deleted file range: 0x%x"
                            % (i, p_offset)
                        )

                    new_p_offset = shifted

                new_p_filesz = p_filesz - overlap_len(
                    old_file_range[0], old_file_range[1], del_file_ranges
                )
                if text_tail_padding and old_file_range[0] <= text_file_end <= old_file_range[1]:
                    new_p_filesz += text_tail_padding

                new_p_vaddr = p_vaddr
                new_p_paddr = p_paddr

                if p_vaddr != 0 or p_memsz != 0:
                    shifted = shift_va(p_vaddr)
                    if shifted is None:
                        raise RuntimeError(
                            "[shrink] PHDR[%d] p_vaddr falls into deleted VA range: 0x%x"
                            % (i, p_vaddr)
                        )

                    removed_va = p_vaddr - shifted
                    new_p_vaddr = shifted

                    if p_paddr != 0:
                        new_p_paddr = p_paddr - removed_va

                new_p_memsz = p_memsz - overlap_len(
                    old_va_range[0], old_va_range[1], ranges_va
                )
                if text_tail_padding and old_va_range[0] <= text_va_end <= old_va_range[1]:
                    new_p_memsz += text_tail_padding

                if new_p_filesz < 0 or new_p_memsz < 0:
                    raise RuntimeError(
                        "[shrink] PHDR[%d] negative size after shrink: filesz=%d memsz=%d"
                        % (i, new_p_filesz, new_p_memsz)
                    )

                struct.pack_into(
                    "<QQQQQQ", phdr_bytes, ent_off + 8,
                    new_p_offset,
                    new_p_vaddr,
                    new_p_paddr,
                    new_p_filesz,
                    new_p_memsz,
                    p_align
                )

                logging.info(
                    "[PHDR %d] type=0x%x flags=0x%x "
                    "off 0x%x->0x%x filesz 0x%x->0x%x "
                    "vaddr 0x%x->0x%x memsz 0x%x->0x%x",
                    i, p_type, p_flags,
                    p_offset, new_p_offset, p_filesz, new_p_filesz,
                    p_vaddr, new_p_vaddr, p_memsz, new_p_memsz
                )

            emit_special_region(phOff, phOff + phSz, bytes(phdr_bytes), "Program Header Table")

        # ------------------------------------------------------------
        # 9) Section body emit
        # ------------------------------------------------------------
        patchable_sections = {
            C.SEC_TEXT,
            C.SEC_RODATA,
            C.SEC_DATA,
            C.SEC_DATA_REL,
            C.SEC_DYNSYM,
            C.SEC_SYMTAB,
            C.SEC_INIT_ARR,
            C.SEC_FINI_ARR,
            C.SEC_EH_FRAME,
            C.SEC_EH_FR_HDR,
            C.SEC_DEBUG_INFO,
            C.SEC_REL_DYN,
            C.SEC_REL_PLT,
            C.SEC_INIT,
            C.SEC_PLT,
            C.SEC_DYNAMIC,
            ".got",
            ".got.plt",
            ".plt.got",
            ".plt.sec",
        }

        def patch_section_body(layoutName, sectionChunk, section_start, section_end):
            """
            Dispatch one actual section body.

            sectionChunk must be exactly:
              [sh_offset, sh_offset + sh_size)
            It must not include trailing padding/alignment.
            """
            if layoutName == C.SEC_REL_DYN or layoutName == C.SEC_REL_PLT:
                self.patchRelocationSection(layoutName, sectionChunk, shift_va)

            elif layoutName == C.SEC_TEXT:
                self.patchCodeSection(sectionChunk)

                # .text tail padding is emitted inside patchCodeSection().  # wjw-mod 2026-07-06 fix9
                # Do not append it here again; otherwise .text grows by text_tail_padding twice.  # wjw-mod 2026-07-06 fix9
                # Original duplicate padding append kept for reference.  # wjw-mod 2026-07-06 fix9
                # if text_tail_padding:  # wjw-mod 2026-07-06 fix9 original kept commented
                #     self.instBin += b"\x90" * text_tail_padding  # wjw-mod 2026-07-06 fix9 original kept commented
                #     logging.info(  # wjw-mod 2026-07-06 fix9 original kept commented
                #         "[layout-align] appended 0x%x NOP bytes at end of .text",  # wjw-mod 2026-07-06 fix9 original kept commented
                #         text_tail_padding  # wjw-mod 2026-07-06 fix9 original kept commented
                #     )  # wjw-mod 2026-07-06 fix9 original kept commented

            elif layoutName == C.SEC_PLT or layoutName in(".plt", "plt.got", ".plt.sec"):
                self.patchPltSection(layoutName, sectionChunk, shift_va)

            elif layoutName == C.SEC_DYNAMIC:
                self.patchDynamicSection(sectionChunk, shift_va)

            elif layoutName in (".got", ".got.plt"):
                self.patchPointerTableSection(layoutName, sectionChunk, shift_va)

            elif layoutName == C.SEC_RODATA:
                self.patchDataSection(sectionChunk, self.fixupsRodata)

            elif layoutName == C.SEC_DATA:
                self.patchDataSection(sectionChunk, self.fixupsData)

            elif layoutName == C.SEC_DATA_REL:
                self.patchDataSection(sectionChunk, self.fixupsDataRel)

            elif layoutName == C.SEC_DYNSYM:
                # self.patchSymbolTable(layoutName, sectionChunk)
                if ranges_va:
                    self.patchDynsym(layoutName, sectionChunk, shift_va)
                else:
                    self.patchSymbolTable(layoutName, sectionChunk)

            elif layoutName == C.SEC_SYMTAB and isSymbolUpdate:
                self.patchSymbolTable(layoutName, sectionChunk)

            elif layoutName == C.SEC_INIT_ARR:
                self.patchInitArray(layoutName, sectionChunk, self.fixupsInitArray)

            elif layoutName == C.SEC_FINI_ARR:
                self.patchFiniArray(layoutName, sectionChunk, self.fixupsFiniArray)

            elif layoutName == C.SEC_EH_FRAME:
                self.patchEhframe(layoutName, sectionChunk)

            elif layoutName == C.SEC_DEBUG_INFO:
                self.patchDebugInfo(layoutName, sectionChunk)

            elif layoutName == C.SEC_EH_FR_HDR:
                self.patchEhframeHdr(layoutName, sectionChunk)

            elif layoutName == C.SEC_INIT:
                self.patchInitSection(sectionChunk, self.fixupsInit)

            else:
                append_raw_compacted(section_start, section_end)

        sections = sorted(self.updatedSections, key=lambda s: s.sectionStart)

        for sec in sections:
            layoutName = sec.name
            section_start = sec.sectionStart
            section_end = sec.sectionEnd

            if section_end <= section_start:
                continue

            # Section body must not overlap SHT itself.
            # But sections after SHT, such as .rand, are valid and must be preserved.
            if not (section_end <= old_sht_start or section_start >= old_sht_end):
                raise RuntimeError(
                    "[layout] section %s overlaps SHT: "
                    "section=[0x%x,0x%x), SHT=[0x%x,0x%x)"
                    % (layoutName, section_start, section_end, old_sht_start, old_sht_end)
                )

            # If the next section is after SHT, emit patched SHT first.
            emit_sht_if_needed(section_start)

            # This section may already have been emitted as raw gap,
            # e.g., a non-patchable section between ELF Header and PHDR.
            if section_end <= old_cursor:
                if layoutName in patchable_sections:
                    raise RuntimeError(
                        "[layout] patchable section %s was already emitted as raw gap. "
                        "section=[0x%x,0x%x), old_cursor=0x%x"
                        % (layoutName, section_start, section_end, old_cursor)
                    )

                logging.info(
                    "[section] skip already-emitted raw section %-20s old=[0x%x,0x%x), cursor=0x%x",
                    layoutName, section_start, section_end, old_cursor
                )
                continue

            if section_start < old_cursor < section_end:
                raise RuntimeError(
                    "[layout] section %s partially overlaps emitted region: "
                    "section=[0x%x,0x%x), old_cursor=0x%x"
                    % (layoutName, section_start, section_end, old_cursor)
                )

            append_raw_compacted(old_cursor, section_start)
            check_layout_boundary(section_start, "before section " + layoutName)

            sectionChunk = self.origBin[section_start:section_end]
            before_len = len(self.instBin)

            if layoutName in patchable_sections:
                logging.info(
                    "[section] patch %-20s old=[0x%x,0x%x) size=0x%x",
                    layoutName, section_start, section_end, section_end - section_start
                )
                patch_section_body(layoutName, sectionChunk, section_start, section_end)
            else:
                logging.info(
                    "[section] copy  %-20s old=[0x%x,0x%x) size=0x%x",
                    layoutName, section_start, section_end, section_end - section_start
                )
                append_raw_compacted(section_start, section_end)

            old_cursor = section_end

            emitted_len = len(self.instBin) - before_len
            expected_len = (section_end - section_start) - overlap_len(
                section_start, section_end, del_file_ranges
            )
            if layoutName == C.SEC_TEXT:
                expected_len += text_tail_padding

            if emitted_len != expected_len:
                raise RuntimeError(
                    "[section size mismatch] %s: old=[0x%x,0x%x) "
                    "expected emitted=0x%x actual emitted=0x%x"
                    % (layoutName, section_start, section_end, expected_len, emitted_len)
                )

            check_layout_boundary(old_cursor, "after section " + layoutName)

        # ------------------------------------------------------------
        # 10) Finish remaining old file content in original order
        # ------------------------------------------------------------
        # If no section forced us to cross SHT, emit SHT now at its original order position.
        emit_sht_if_needed(len(self.origBin))

        # Continue copying content after SHT, including .rand / overlay / trailing bytes.
        if old_cursor < len(self.origBin):
            append_raw_compacted(old_cursor, len(self.origBin))
            old_cursor = len(self.origBin)

        check_layout_boundary(old_cursor, "after full file content")

        expected_final_size = len(self.origBin) - deleted_file_bytes + text_tail_padding
        actual_final_size = len(self.instBin)

        logging.info(
            "[final] old size=0x%x new size=0x%x deleted=0x%x padding=0x%x expected=0x%x",
            len(self.origBin),
            actual_final_size,
            deleted_file_bytes,
            text_tail_padding,
            expected_final_size
        )

        if actual_final_size != expected_final_size:
            raise RuntimeError(
                "[final size mismatch] old=0x%x new=0x%x expected=0x%x deleted=0x%x"
                % (
                    len(self.origBin),
                    actual_final_size,
                    expected_final_size,
                    deleted_file_bytes
                )
            )

        # ------------------------------------------------------------
        # 11) Emit output file
        # ------------------------------------------------------------
        self.writeBin(origBin, emittedBin)

    def instrumentBin1(self, origBin, emittedBin, isSymbolUpdate, ranges):
        """
        The addr of main is stored in rdi register. Should be received from linker
        This might vary depending on libc version and system architecture. For example,
          In a _start()
            .text:004004AF 49 C7 C0 F0 06 40 00    mov   r8, offset __libc_csu_fini ; fini
            .text:004004B6 48 C7 C1 80 06 40 00    mov   rcx, offset __libc_csu_init ; init
            .text:004004BD 48 C7 C7 00 06 40 00    mov   rdi, offset main ; main
            .text:004004C4 E8 A7 FF FF FF          call  ___libc_start_main
        :return:
        """

        elfInfo = self.EP.elf._parse_elf_header()
        ehSz = elfInfo['e_ehsize']
        phOff = elfInfo['e_phoff']
        phnum = elfInfo['e_phnum']
        entsz = elfInfo['e_phentsize']
        phSz = phnum * entsz
        shOff = elfInfo['e_shoff']
        shSz = elfInfo['e_shnum'] * elfInfo['e_shentsize']

        logging.debug("[0x%04x:0x%04x] Sz:%5dB InstBinSz:%5dB (ELF Hdr)" % (0, ehSz, ehSz, ehSz))
        logging.debug("[0x%04x:0x%04x] Sz:%5dB InstBinSz:%5dB (Program Hdr)" %
                    (phOff, phOff + phSz, phSz, ehSz + phSz))

        # ------------------------------------------------------------
        # helpers (只在本段用，避免污染全局)
        # ------------------------------------------------------------
        def merge_ranges(rs):
            """merge half-open intervals [s,e), touching counts as merge"""
            if not rs:
                return []
            rs = sorted(rs, key=lambda x: x[0])
            out = []
            for s, e in rs:
                if not out:
                    out.append([s, e])
                else:
                    ps, pe = out[-1]
                    if s <= pe:  # overlap/touch
                        out[-1][1] = max(pe, e)
                    else:
                        out.append([s, e])
            return [(s, e) for s, e in out]

        def overlap_len(a0, a1, del_ranges):
            """sum length of intersection between [a0,a1) and del_ranges"""
            if not del_ranges or a1 <= a0:
                return 0
            total = 0
            for s, e in del_ranges:
                if e <= a0:
                    continue
                if s >= a1:
                    break
                total += max(0, min(a1, e) - max(a0, s))
            return total

        # ranges 输入是 VA ranges；先 merge 出一个稳定版本，后面复用
        ranges_va = merge_ranges(ranges) if ranges else []

        # 由 VA ranges 映射出 file-offset ranges（假设删除发生在 .text）
        del_file_ranges = []
        if ranges_va:
            text_sec = self.EP.elf.get_section_by_name(C.SEC_TEXT)
            text_va = text_sec['sh_addr']
            text_off = text_sec['sh_offset']

            for va_s, va_e in ranges_va:
                fs = text_off + (va_s - text_va)
                fe = text_off + (va_e - text_va)
                del_file_ranges.append((fs, fe))
            del_file_ranges = merge_ranges(del_file_ranges)

        # 复用 ShrinkCore 的 removed-before 逻辑（同一个函数既可用于 VA 也可用于 file offset）
        removed_before = self.RE._removed_bytes_before  # addr in range -> None, else removed bytes before addr

        # ------------------------------------------------------------
        # 1) ELF Header：拷贝完整 header -> patch -> 写入
        # ------------------------------------------------------------
        ehdr = bytearray(self.origBin[0:ehSz])

        # ---- A) patch e_entry (ELF64 offset 0x18, 8 bytes) ----
        try:
            old_entry = elfInfo['e_entry']
            if ranges_va:
                new_entry = self.RE._shift_text_addr(old_entry, ranges_va)
                if new_entry is None:
                    raise RuntimeError("[shrink] entry point falls into deleted range")
                ehdr[0x18:0x20] = struct.pack("<Q", new_entry)
                logging.debug("[shrink] e_entry: 0x%x -> 0x%x", old_entry, new_entry)
        except Exception as e:
            logging.warning("[shrink] patch e_entry failed: %s", str(e))

        # ---- B) patch e_shoff (ELF64 offset 0x28, 8 bytes) ----
        try:
            old_shoff = shOff
            if del_file_ranges:
                rb = removed_before(old_shoff, del_file_ranges)
                if rb is None:
                    raise RuntimeError("[shrink] e_shoff falls into deleted file range")
                new_shoff = old_shoff - rb
                ehdr[0x28:0x30] = struct.pack("<Q", new_shoff)
                logging.debug("[shrink] e_shoff: 0x%x -> 0x%x (removed_before=%d)",
                            old_shoff, new_shoff, rb)
        except Exception as e:
            logging.warning("[shrink] patch e_shoff failed: %s", str(e))

        def dump_hex(buf, base=0, width=16):
            for i in range(0, len(buf), width):
                chunk = buf[i:i+width]
                hexs = " ".join(f"{b:02x}" for b in chunk)
                logging.info("[ehdr +0x%04x] %s", base + i, hexs)    

        # 写入 patched ELF header（注意：不要再把 origBin[0:ehSz+phSz] 整段 append 一次）
        self.instBin += bytes(ehdr)



        logging.info("==== ELF HEADER HEX DUMP (patched) ====")
        dump_hex(ehdr)

        # ------------------------------------------------------------
        # 2) Program Header Table：拷贝完整 phdr -> patch -> 写入
        # ------------------------------------------------------------
        phdr_bytes = bytearray(self.origBin[phOff: phOff + phSz])

        for i in range(phnum):
            ent_off = i * entsz

            # ELF64 Phdr layout:
            # p_type(4), p_flags(4), then 6x Q: offset,vaddr,paddr,filesz,memsz,align
            p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                "<QQQQQQ", phdr_bytes, ent_off + 8
            )

            # A) p_offset：按 file-offset 删除导致的左移
            rb_file = removed_before(p_offset, del_file_ranges) if del_file_ranges else 0
            if rb_file is None:
                raise RuntimeError("[shrink] PHDR p_offset falls into deleted file range")
            new_p_offset = p_offset - rb_file

            # B) p_filesz：segment 覆盖删除区间则缩小
            new_p_filesz = p_filesz - overlap_len(p_offset, p_offset + p_filesz, del_file_ranges)

            # C) p_vaddr / p_paddr：按 VA 删除导致的左移
            rb_va = removed_before(p_vaddr, ranges_va) if ranges_va else 0
            if rb_va is None:
                raise RuntimeError("[shrink] PHDR p_vaddr falls into deleted VA range")
            new_p_vaddr = p_vaddr - rb_va
            new_p_paddr = p_paddr - rb_va

            # D) p_memsz：覆盖删除 VA 区间则缩小
            new_p_memsz = p_memsz - overlap_len(p_vaddr, p_vaddr + p_memsz, ranges_va)

            # 写回（不动 p_type/p_flags，所以只从 +8 开始覆盖 6 个 Q）
            struct.pack_into(
                "<QQQQQQ", phdr_bytes, ent_off + 8,
                new_p_offset, new_p_vaddr, new_p_paddr,
                new_p_filesz, new_p_memsz, p_align
            )

        # 写入 patched PHDR
        self.instBin += bytes(phdr_bytes)
        logging.info("len(instBin) = 0x%x (%d)", len(self.instBin), len(self.instBin))

        def dump_hex_at_fileoff(buf, file_base_off, width=16, prefix=""):
            """
            buf: bytes/bytearray
            file_base_off: 这段 buf 在文件中的起始偏移（用来对齐 IDA 左侧 offset)
            """
            for i in range(0, len(buf), width):
                chunk = buf[i:i+width]
                hexs = " ".join(f"{b:02x}" for b in chunk)
                logging.info("%s[0x%08x] %s", prefix, file_base_off + i, hexs)

        logging.info("==== PROGRAM HEADER TABLE (patched) ====")
        logging.info("PHDR file range: [0x%08x, 0x%08x) entsz=%d phnum=%d",
                    phOff, phOff + phSz, entsz, phnum)
        
        def shift_by_ranges(x, rs):
            """
            将坐标 x 按删除区间 rs 做 '填洞左移':
            - 若 x 落入删除区间 -> 返回 None
            - 否则返回 x - removed_before(x)
            """
            if not rs:
                return x
            rb = removed_before(x, rs)
            if rb is None:
                return None
            return x - rb
        
        
        shift_va = lambda x: shift_by_ranges(x, ranges_va)
        shift_file = lambda x: shift_by_ranges(x, del_file_ranges)

        for i in range(phnum):
            ent_file_off = phOff + i * entsz
            ent = phdr_bytes[i*entsz:(i+1)*entsz]

            # 打印这一条 entry 的原始字节（完全对齐 IDA）
            logging.info("---- PH[%d] bytes (file [0x%08x,0x%08x)) ----",
                        i, ent_file_off, ent_file_off + entsz)
            dump_hex_at_fileoff(ent, ent_file_off, width=16, prefix="  ")

            # 同时把关键字段打印出来（你可以直接在 IDA 里定位）
            p_type  = struct.unpack_from("<I", ent, 0)[0]
            p_flags = struct.unpack_from("<I", ent, 4)[0]
            p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<QQQQQQ", ent, 8)

            logging.info(
                "  PH[%d] parsed: type=0x%x flags=0x%x off=0x%x vaddr=0x%x paddr=0x%x filesz=0x%x memsz=0x%x align=0x%x",
                i, p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align)

        # ------------------------------------------------------------
        # 3) Instrument the sections in order
        #     Caution: note that get_section_by_name() does not include alignment, thus
        #     it might eventually fail to maintain the exact size of the instrumented binary.
        #     Thus here we deal with sectionChunk instead of
        # ------------------------------------------------------------

        secUpdated = [
            C.SEC_TEXT, C.SEC_RODATA, C.SEC_DATA, C.SEC_DATA_REL, C.SEC_DYNSYM, C.SEC_PLT,
            C.SEC_INIT_ARR, C.SEC_EH_FRAME, C.SEC_EH_FR_HDR, C.SEC_REL_DYN, C.SEC_SYMTAB, C.SEC_INIT
        ]

        # if isSymbolUpdate:
        #     secUpdated += [C.SEC_SYMTAB]

        for sec in self.updatedSections:
            layoutName = sec.name
            start, end = sec.sectionStart, sec.fileOffsetEnd
            sectionChunk = self.origBin[start:end]

            if layoutName in secUpdated:
                logging.info("\tProcessing section [%s]" % (layoutName))

            # Patch all fixups (including the ones resolved by compiler)
            if layoutName == C.SEC_INIT:
                self.patchInitSection(sectionChunk, self.fixupsInit)

            if layoutName == C.SEC_REL_DYN or layoutName == C.SEC_REL_PLT:
                self.patchRelocationSection(layoutName, sectionChunk, shift_va)

            elif layoutName == C.SEC_TEXT:
                self.patchCodeSection(sectionChunk)

            # Patch the fixups in a .rodata section
            elif layoutName == C.SEC_RODATA:
                # rodataSection = self.EP.elf.get_section_by_name(layoutName).data()
                self.patchDataSection(sectionChunk, self.fixupsRodata)

            # Patch the fixups in a .data section
            elif layoutName == C.SEC_DATA:
                # dataSection = self.EP.elf.get_section_by_name(layoutName).data()
                self.patchDataSection(sectionChunk, self.fixupsData)

            # Patch the fixups in a .data.rel.ro section (for pic/pie executable only)
            elif layoutName == C.SEC_DATA_REL:
                # dataRelSection = self.EP.elf.get_section_by_name(layoutName).data()
                self.patchDataSection(sectionChunk, self.fixupsDataRel)

            elif layoutName == C.SEC_DYNSYM:
                # self.patchSymbolTable(layoutName, sectionChunk)
                if ranges_va:
                    self.patchDynsym(layoutName, sectionChunk, shift_va)
                else:
                    self.patchSymbolTable(layoutName, sectionChunk)

            elif layoutName == C.SEC_SYMTAB and isSymbolUpdate:
                self.patchSymbolTable(layoutName, sectionChunk)

            elif layoutName == C.SEC_INIT_ARR:
                # initArraySection = self.EP.elf.get_section_by_name(layoutName)
                self.patchInitArray(layoutName, sectionChunk, self.fixupsInitArray)

            elif layoutName == C.SEC_FINI_ARR:
                # finiArraySection = self.EP.elf.get_section_by_name(layoutName)
                self.patchFiniArray(layoutName, sectionChunk, self.fixupsFiniArray)

            elif layoutName == C.SEC_EH_FRAME:
                # ehframeSection = self.EP.elf.get_section_by_name(layoutName)
                self.patchEhframe(layoutName, sectionChunk)

            elif layoutName == C.SEC_DEBUG_INFO:
                self.patchDebugInfo(layoutName, sectionChunk)

            elif layoutName == C.SEC_EH_FR_HDR:
                # ehframeSection = self.EP.elf.get_section_by_name(layoutName)
                self.patchEhframeHdr(layoutName, sectionChunk)

            else:
                self.instBin += self.origBin[start:end]

            logging.info("[0x%04x:0x%04x] Sz:%5dB InstBinSz:%5dB (%s)" % \
                          (start, end, end - start, len(self.instBin), layoutName))

            # assert (end == len(self.instBin)), \
            #     "Size Mismatch (%s): Orig[0x%04x:0x%04x] SecSz:%5dB InstBinSz: %5dB" % \
            #     (layoutName, start, end, end - start, len(self.instBin))

        # (3) Build the section headers at the end
        logging.debug("[0x%04x:0x%04x] Sz:%5dB InstBinSz:%5dB (Section Hdr)" %
              (shOff, shOff + shSz, shSz, shOff + shSz))

        # (3) Build SHT at the end (delete 模式下必须更新 e_shoff)
        # new_shoff = len(self.instBin)

        # # 直接 patch 已经写入 instBin 的 ELF header: e_shoff (ELF64 offset 0x28, 8 bytes)
        # # 如果你是 ELF32，这个偏移不同（ELF32: 0x20, 4 bytes），你先确认你的 binary 是 64 位
        # self.instBin = bytearray(self.instBin)  # 确保可写
        # self.instBin[0x28:0x30] = struct.pack("<Q", new_shoff)
        # 新的 SHT 放在当前 instBin 末尾
        new_shoff = len(self.instBin)

        # 回填 ELF header 的 e_shoff = new_shoff（ELF64: 0x28..0x30）
        self.instBin = bytearray(self.instBin)
        self.instBin[0x28:0x30] = struct.pack("<Q", new_shoff)
        # # 然后把 SHT bytes 追加到末尾
        # self.instBin += self.origBin[shOff:shOff + shSz]
        # --- build patched SHT and append at EOF ---
        shdr_bytes = bytearray(self.origBin[shOff: shOff + shSz])
        shentsz = elfInfo['e_shentsize']
        shnum   = elfInfo['e_shnum']

        # Elf64_Shdr: IIQQQQIIQQ  (64 bytes)
        SHDR_FMT = "<IIQQQQIIQQ"
        SHDR_SZ  = struct.calcsize(SHDR_FMT)
        assert SHDR_SZ == shentsz, (SHDR_SZ, shentsz)

        for i in range(shnum):
            off = i * shentsz
            (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
            sh_link, sh_info, sh_addralign, sh_entsize) = struct.unpack_from(SHDR_FMT, shdr_bytes, off)

            # 1) sh_offset: 只对“占文件空间”的 section 调整
            #    sh_type==SHT_NOBITS(8) 的 section 不占文件空间（你也跳过了 .bss，但这里做个通用判断）
            if sh_type != 8 and sh_offset != 0:
                new_off = shift_file(sh_offset)      # 复用你前面定义的 shift_file
                if new_off is None:
                    raise RuntimeError(f"[shrink] section#{i} sh_offset in deleted hole: 0x{sh_offset:x}")
                # size 也按删除区间缩小（尤其是 .text）
                new_size = sh_size - overlap_len(sh_offset, sh_offset + sh_size, del_file_ranges)
                sh_offset = new_off
                sh_size   = new_size

            # 2) sh_addr: 只有映射到内存的 section 才需要按 VA shift
            #    用 SHF_ALLOC(0x2) 判断更稳；另外 sh_addr==0 的保持 0
            SHF_ALLOC = 0x2
            if (sh_flags & SHF_ALLOC) and sh_addr != 0:
                new_addr = shift_va(sh_addr)
                if new_addr is None:
                    raise RuntimeError(f"[shrink] section#{i} sh_addr in deleted hole: 0x{sh_addr:x}")
                sh_addr = new_addr

            struct.pack_into(SHDR_FMT, shdr_bytes, off,
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                sh_link, sh_info, sh_addralign, sh_entsize
            )

        # append patched sht
        self.instBin += shdr_bytes




        # (4) Emit the instrumented binary into the file
        self.writeBin(origBin, emittedBin)

    def writeBin(self, oldBin, newBin):
        """
        Write the instrumented binary
        :param newBin:
        :return:
        """
        # Check if the final binary is sane in size
        # assert (len(self.origBin) == len(self.instBin)), \
        #     "Mismatch the instrumented binary in size!\n Orig: 0x%04x, Inst: 0x%04x" \
        #     % (len(self.origBin), len(self.instBin))

        # Emit the final binary to be transformed
        with open(newBin, 'wb') as f:
            f.write(self.instBin)

        self.memo.instBinName = newBin

        # Change the permission to be executable
        os.chmod(newBin, 0o755)

        '''
        # Compress the metadata (~80% compression rate empirically)
        # The following was just for measuring size increase before combining .rand section with the final binary
        if not self.hasRandSection:
            with gzip.open(GZIPPED_META, 'wb') as f:
                gzippedMetaBin = open(oldBin + METADATA_POSTFIX, 'rb').read()
                f.write(gzippedMetaBin)

            # Combine the gzipped metadata to the new binary with objcopy command
            randSection = RAND + '=' + GZIPPED_META
            combineSecCmd = ' '.join(['objcopy', '--add-section', randSection, newBin, '2> /dev/null'])
            os.system(combineSecCmd)
        '''

        # if self.hasRandSection:
        #     removeSecCmd = ' '.join([C.OBJCOPY, C.OBJCOPY_RMSEC, C.RAND_SECTION, newBin, C.NULL])
        #     os.system(removeSecCmd)

        # metaSz = os.path.getsize(C.METADATA_PATH)
        # os.remove(C.METADATA_PATH)

        # self.memo.origBinSz = os.path.getsize(oldBin)
        # self.memo.instBinSz = os.path.getsize(newBin)
        # self.memo.incRate = metaSz / float(self.memo.origBinSz - metaSz) * 100.0

        # finalBin = open(newBin, 'rb').read()
        # self.memo.origBinHash = hashlib.md5(self.origBin).hexdigest()
        # self.memo.instBinHash = hashlib.md5(finalBin).hexdigest()
        # self.memo.shuffledSz = self.EI.shrinkedObjSize
        # self.memo.metadataSz = metaSz
        # self.memo.finalBinSz = len(finalBin)
