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

    def patchCodeSection(self, sectionChunk):
        """
        Patches all collected fixups in .text section
        :param sectionChunk:
        :return:
        """
        # textBar = util.ProgressBar(len(self.randomizedBBContainer))

        # ------------------------------------------------------------
        # Step 0) shrink 区域边界（原始 .text 布局里的 begin/end）
        # ------------------------------------------------------------
        textSection = sectionChunk

        shrink_begin = self.EI.shrinkObjStartFromText
        shrink_end   = self.EI.shrinkObjStartFromText + self.EI.shrinkedObjSize

        # delete 模式：拼 keptBB（按原始顺序最稳）
        kept = sorted(self.keptBBContainer, key=lambda b: b.offsetFromSection)
        textBar = util.ProgressBar(len(kept))

        # ------------------------------------------------------------
        # helper: 在 [start,end) 区间内，按 fixup.offset 进行 “copy + patch”
        #   - copy 原始字节：textSection[pos:FI.offset]
        #   - patch fixup：struct.pack(derefSz, FI.newRefVal)
        #   - copy 尾巴：textSection[pos:end]
        #
        # 重要：这里使用的是“旧布局里的 offset”来从 textSection 取源字节；
        #       输出布局因为你顺序写 instBin，会自动前移填洞，所以不需要依赖 FI.newOffset。
        # ------------------------------------------------------------
        def emit_region_with_fixups(text_bytes, start, end, fixups, tag):
            if start >= end:
                return

            # 只取落在该区间的 fixup
            rel = []
            for FI in fixups:
                if start <= FI.offset < end:
                    rel.append(FI)

            if not rel:
                self.instBin += textSection[start:end]
                return

            rel.sort(key=lambda x: x.offset)

            pos = start
            for FI in rel:
                # copy 非-fixup字节
                self.instBin += text_bytes[pos:FI.offset]

                # patch fixup（直接用引擎计算好的 newRefVal）
                if getattr(FI, "newRefVal", None) is None:
                    # 这类情况按你的语义通常是 bug：引擎没算出来
                    logging.warning("[%s] fixup has no newRefVal, keep original bytes @off=0x%x", tag, FI.offset)
                    self.instBin += textSection[FI.offset:FI.offset + FI.derefSz]
                else:
                    try:
                        self.instBin += struct.pack(self.getFormat(FI.derefSz), FI.newRefVal)
                    except struct.error:
                        logging.critical("[%s] struct.pack failed: derefSz=%d newRefVal=%s at off=0x%x VA=0x%x",
                                        tag, FI.derefSz, str(FI.newRefVal), FI.offset, getattr(FI, "VA", 0))
                        sys.exit(1)

                pos = FI.offset + FI.derefSz

            # copy 尾巴
            self.instBin += text_bytes[pos:end]

        # ------------------------------------------------------------
        # Step 1) prefix：输出 [0, shrink_begin) 并处理 prefix_orphans
        # ------------------------------------------------------------
        # 你的 fixupsOrphan 覆盖了 prefix 和 tail，所以这里直接给它全部，emit_region_with_fixups 会过滤区间
        emit_region_with_fixups(textSection, 0, shrink_begin, self.fixupsOrphan, tag="OrphanPrefix")

        # ------------------------------------------------------------
        # Step 2) shrink 区域：只拼 keptBB（删除洞 => 不写 deletedBB）
        #   - BB 内 fixup：用 BBL.Fixups（这些属于 fixupsInText 那套）
        #   - patch 位置用 (FI.offset - BBL.offsetFromSection) 最稳
        # ------------------------------------------------------------
        for BBL in kept:
            secOff = BBL.offsetFromSection
            bbl_bytes = textSection[secOff: secOff + BBL.size]

            def dump_hex(tag, base_off, data, width=16):
                for i in range(0, len(data), width):
                    chunk = data[i:i+width]
                    hexs = " ".join(f"{b:02x}" for b in chunk)
                    logging.info(
                        "%s [0x%06x] %s",
                        tag,
                        base_off + i,
                        hexs
                    )

            # fixup 在 BBL 内的位置 -> (derefSz, newRefVal)
            fixups_in_bb = {}
            for FI in getattr(BBL, "Fixups", []):
                off_in_bb = FI.offset - secOff  # 用 offset 而不是 VA，避免 base/段映射问题

                # 越界就跳过并告警（说明 fixup/BB 归属关系不一致）
                if off_in_bb < 0 or off_in_bb + FI.derefSz > len(bbl_bytes):
                    logging.warning("[TextBB] fixup out of BBL range: FI.off=0x%x BBL.off=0x%x BBL.size=%d",
                                    FI.offset, secOff, BBL.size)
                    continue

                if getattr(FI, "newRefVal", None) is None:
                    logging.warning("[TextBB] fixup has no newRefVal, keep original: off=0x%x", FI.offset)
                    # 这里不放入 fixups_in_bb，意味着保持原字节
                    continue

                fixups_in_bb[off_in_bb] = (FI.derefSz, FI.newRefVal)

            patched_bbl = bytearray()

            pos = 0
            for off in sorted(fixups_in_bb.keys()):
                patched_bbl += bbl_bytes[pos:off]
                self.instBin += bbl_bytes[pos:off]
                refSz, refVal = fixups_in_bb[off]
                try:
                    patched_bbl += struct.pack(self.getFormat(refSz), refVal)
                    self.instBin += struct.pack(self.getFormat(refSz), refVal)
                except struct.error:
                    logging.critical("[TextBB] struct.pack failed: derefSz=%d newRefVal=%s BBL.off=0x%x bbOff=0x%x",
                                    refSz, str(refVal), secOff, off)
                    sys.exit(1)
                pos = off + refSz

            patched_bbl += bbl_bytes[pos:]
            self.instBin += bbl_bytes[pos:]

            logging.info("==== BBL DUMP (secOff=0x%x size=0x%x) ====", secOff, BBL.size)
            logging.info("---- ORIG ----")
            dump_hex("ORIG", secOff, bbl_bytes)
            logging.info("---- PATCHED ----")
            dump_hex("NEW ", secOff, patched_bbl)
            textBar += 1

        textBar.finish()

        # ------------------------------------------------------------
        # Step 3) tail：输出 [shrink_end, end) 并处理 tail_orphans
        #   - 直接 append 原始 tail，输出端自然前移填洞
        # ------------------------------------------------------------
        emit_region_with_fixups(textSection, shrink_end, len(textSection), self.fixupsOrphan, tag="OrphanTail")

        

        # Fixme: Would be better if fixup could be updated at updateFixupRefs() of reorderEngine
        def updateRemainingFixups(FI, kind):
            if FI.refBB:
                self.instBin += textSection[pos:FI.offset]
                if not FI.isRela:  # Absolute value
                    FI.newRefVal = FI.newRefTo = FI.refBB.newVA
                else:  # Relative value
                    FI.newRefTo = FI.refBB.newVA
                    FI.newRefVal = FI.newRefTo - FI.VA - FI.derefSz
                self.instBin += struct.pack(self.getFormat(FI.derefSz), FI.newRefVal)
                logging.debug("[%s Fixup] 0x%x->0x%x@0x%x (BBVA: 0x%x->0x%x)" %
                             (kind, FI.derefVal, FI.newRefVal, FI.VA, FI.refBB.VA, FI.refBB.newVA))

            else:
                self.instBin += textSection[pos:FI.offset + FI.derefSz]
                logging.debug("[%s Fixup] Not updated: 0x%x (%s)" % (kind, FI.derefVal, FI.target))
 

    def patchDataSection(self, sectionChunk, fixups):
        """
        Patches all collected fixups in .rodata/.data/.data.rel.ro section
        :param sectionChunk:
        :param fixups:
        :return:
        """

        # Step 1) Check if any fixupData exists
        if fixups:
            dataBar = util.ProgressBar(len(fixups))
            fixups = sorted(fixups, key=lambda F: F.offset)

        # Step 2) Initialize the first fixup offset in the section
        pos = fixups[0].offset if fixups else 0

        # Step 3) Copy all data until the first fixup appears if any
        self.instBin += sectionChunk[:pos]

        # Step 4) The fixups to be patched might not be continuous
        #         Hence take care of non-fixup data during updates
        if fixups:
            for i, FI in enumerate(fixups):
                # newRefVals are already computed from performReorder()
                refSz, newRefVal = FI.derefSz, FI.newRefVal
                self.instBin += struct.pack(self.getFormat(refSz), newRefVal)
                pos += refSz
                if i < len(fixups) - 1 and fixups[i + 1].offset > pos:
                    nextFixupOffset = fixups[i + 1].offset
                    self.instBin += sectionChunk[pos:nextFixupOffset]
                    pos = nextFixupOffset
                dataBar += 1
            dataBar.finish()

        # Step 5) The last remaining data to maintain intact if any
        self.instBin += sectionChunk[pos:]

    def patchRelocationSection(self, secName, sectionChunk, shift_va):
        """ Patches all relocation entries for .rela.[dyn|plt] section """
        def _get_reloc_entries(r):
            return r['r_offset'], r['r_addend'], r['r_info_type'], r['r_info_sym']

        patchCtr = 0

        reloc = self.EP.elf.get_section_by_name(secName)
        assert (len(sectionChunk) % reloc.num_relocations() == 0)

        """
        # For now, any Addend (R_X86_64_RELATIVE) within the range of reordering would be updated
        # Below is the example (* represents the randomized locations, which has been adjusted)
        Relocation section '.rela.dyn' at offset 0x408 contains 10 entries:
          Offset          Info           Type           Sym. Value    Sym. Name + Addend
        000000001dd0  000000000008 R_X86_64_RELATIVE                    660
        000000001dd8  000000000008 R_X86_64_RELATIVE                    6a0
        000000002028  000000000008 R_X86_64_RELATIVE                    2028
        000000002030  000000000008 R_X86_64_RELATIVE                    6d0*
        000000002038  000000000008 R_X86_64_RELATIVE                    6f0*
        000000001fd8  000100000006 R_X86_64_GLOB_DAT 0000000000000000 __cxa_finalize@GLIBC_2.2.5 + 0
        000000001fc0  000300000006 R_X86_64_GLOB_DAT 0000000000000000 __gmon_start__ + 0
        000000001fc8  000400000006 R_X86_64_GLOB_DAT 0000000000000000 _ITM_deregisterTMClone + 0
        000000001fd0  000500000006 R_X86_64_GLOB_DAT 0000000000000000 _ITM_registerTMCloneTa + 0
        000000001fe0  000600000006 R_X86_64_GLOB_DAT 0000000000000000 _Jv_RegisterClasses + 0
        """
        # TODO - Is there any other type to update other than R_X86_64_RELATIVE? yes!
        # [Update 09/19]
        #   R_X86_64_IRELATIVE type == 0x25 (to support IFUNC) in a .rela.plt section (irrelevant to PIE)
        #   Relocation Section: .rela.plt (3)
        # 	ex) Offset + Addend: 0x200fc8 + 1744 	Info (Type, Symbol): 0x25 (R_X86_64_IRELATIVE, 0)
        for rel in reloc.iter_relocations():
            offset, addend, type, sym = _get_reloc_entries(rel)

            # ------------------------------------------------------------
            # A) r_offset: 写入位置（通常在 .got/.data 等 RW 段），后移填洞 => 必须 shift
            # ------------------------------------------------------------
            new_offset = shift_va(offset) if shift_va else offset
            if new_offset is None:
                raise RuntimeError("[shrink] %s r_offset falls into deleted hole: 0x%x" % (secName, offset))

            self.instBin += self.PK(FMT.LONG, new_offset)
            self.instBin += self.PK(FMT.INT, type)
            self.instBin += self.PK(FMT.INT, sym)
            self.instBin += self.PK(FMT.LONG, addend)

            # ------------------------------------------------------------
            # B) r_addend: 只有当 addend 表示“目标地址/函数地址”时才需要 shift
            #    - RELATIVE/IRELATIVE: addend 往往就是一个 VA（或 resolver VA）
            #    - GLOB_DAT/JUMP_SLOT: addend 通常为 0，目标靠 dynsym，不应靠 addend 判断
            # ------------------------------------------------------------
            # 找第一个 PT_LOAD，把它当成 image base 参考
            # base = p_vaddr - p_offset
            base = None
            for ph in self.EP.elf.iter_segments():
                if ph['p_type'] == 'PT_LOAD':  # 或者数字 1
                    base = ph['p_vaddr'] - ph['p_offset']
                    break
            if base is None:
                raise RuntimeError("no PT_LOAD found")
            
            if type in (C.R_X86_64_RELATIVE, C.R_X86_64_IRELATIVE):
                new_offset = shift_va(offset)
                if new_offset is None:
                    raise RuntimeError("[shrink] r_offset in deleted hole: 0x%x" % offset)

                # 2) addend 是 image offset（IDA 里 +660 的那种），先转成绝对 VA
                old_target_va = base + addend

                new_target_va = shift_va(old_target_va)
                if new_target_va is None:
                    raise RuntimeError("[shrink] RELATIVE target in deleted hole: 0x%x" % old_target_va)

                # 3) 再把绝对 VA 转回 image offset 写回 addend
                new_addend = new_target_va - base

                # 4) 写回 relocation entry
                self.instBin += self.PK(FMT.LONG, new_offset)
                self.instBin += self.PK(FMT.INT, type)
                self.instBin += self.PK(FMT.INT, sym)
                self.instBin += self.PK(FMT.LONG, new_addend)
                patchCtr += 1

            # if self.EI.isInShrinkRange(addend):
            #     newAddend = self.EI.getBBlByVA(addend).newVA
            #     self.instBin += self.PK(FMT.LONG, newAddend)
            #     patchCtr += 1
            #     logging.debug("   [%s] Original: 0x%x -> Updated: 0x%x" % (secName, addend, newAddend))
            # else:
            #     self.instBin += self.PK(FMT.LONG, addend)

        self.memo.numRelocPatch += patchCtr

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

    def patchInitArray(self, secName, sectionChunk, fixups):
        """ Patches '.init_array' section """
        if fixups:
            initBar = util.ProgressBar(len(fixups))
            fixups = sorted(fixups, key=lambda F: F.offset)

        pos = fixups[0].offset if fixups else 0
        self.instBin += sectionChunk[:pos]

        Init_bytes = bytearray()
        Init_bytes += sectionChunk[:pos]

        patchCtr = 0

        # TODO: Check if init_array has relavant values in PIC/PIE
        if fixups:
            for i, FI in enumerate(fixups):
                if self.EI.isInShrinkRange(FI.refTo):
                    newRefTo = FI.newRefTo
                    self.instBin += struct.pack(self.getFormat(FI.derefSz), newRefTo)
                    Init_bytes += struct.pack(self.getFormat(FI.derefSz), newRefTo)
                    patchCtr += 1
                    logging.debug("   [%s] Original: 0x%x -> Updated: 0x%x" %
                                 (secName, FI.refTo, newRefTo))
                else:
                    self.instBin += struct.pack(self.getFormat(FI.derefSz), FI.refTo)
                    Init_bytes += struct.pack(self.getFormat(FI.derefSz), FI.refTo)
                pos += FI.derefSz
                initBar += 1
            initBar.finish()

        self.instBin += sectionChunk[pos:]
        Init_bytes += sectionChunk[pos:]

        logging.info("Init(hex) = %s", " ".join(f"{b:02x}" for b in Init_bytes))
        self.memo.numInitArrayPatch += patchCtr

    def patchFiniArray(self, secName, sectionChunk, fixups):
        """ Patches '.fini_array' section """
        if fixups:
            finiBar = util.ProgressBar(len(fixups))
            fixups = sorted(fixups, key=lambda F: F.offset)

        pos = fixups[0].offset if fixups else 0
        self.instBin += sectionChunk[:pos]

        Fini_bytes = bytearray()
        Fini_bytes += sectionChunk[:pos]

        patchCtr = 0

        # TODO: Check if fini_array has relavant values in PIC/PIE
        if fixups:
            for i, FI in enumerate(fixups):
                if self.EI.isInShrinkRange(FI.refTo):
                    newRefTo = FI.newRefTo
                    self.instBin += struct.pack(self.getFormat(FI.derefSz), newRefTo)
                    Fini_bytes += struct.pack(self.getFormat(FI.derefSz), newRefTo)
                    patchCtr += 1
                    logging.debug("   [%s] Original: 0x%x -> Updated: 0x%x" %
                                 (secName, FI.refTo, newRefTo))
                else:
                    self.instBin += struct.pack(self.getFormat(FI.derefSz), FI.refTo)
                    Fini_bytes += struct.pack(self.getFormat(FI.derefSz), FI.refTo)
                pos += FI.derefSz
                finiBar += 1
            finiBar.finish()
        self.instBin += sectionChunk[pos:]
        Fini_bytes += sectionChunk[pos:]

        logging.info("Fini(hex) = %s", " ".join(f"{b:02x}" for b in Fini_bytes))
        # self.memo.numFiniArrayPatch += patchCtr

    def patchEhframe(self, secName, sectionChunk):
        """
        Here patches a .eh_frame section, which contains the information to unwind the stack
            - Has the same structure with .debug_frame, which follows DWARF format
            - Overall structure
              : Represents a table that describes how to set registers to restore the previous call frame
              : Each row shows how the given text location could return to the previous frame
              : Consists of two forms: CIE and FDE
            - DWARF designers allow one to have flexible mechanism for unwinding with expressions
              : Constant values, Arithmetic, Memory dereference, Register contents, Control flow
            - CIE (Common Information Entry) attributes
              : length, CIE_id, version, augmentation, addr_sz, seg_sz,
              : code_align_factor, data_align_factor, ret_addr_reg, initial_instns, padding
            - FDE (Frame Description Entry) attributes
              : length, CIE_ptr, initial_location, addr_range, LSDA_ptr, instns, padding
            - What we care to update
              : initial_location, the relative addr of the first instruction (the function entry) in every FDE
              : If CIE that FDE belongs to contains 'L' in augmentation, follow LSDA pointer in FDE.
                 .gcc_except_table is a collection of LSDA (Language Specific Data Areas)
            - Reference
              : DWARF Debugging Information Format p.174-6: http://dwarfstd.org/doc/DWARF5.pdf
              : http://refspecs.linuxfoundation.org/LSB_3.0.0/LSB-Core-generic/LSB-Core-generic/ehframechpt.html
              : http://www.hexblog.com/wp-content/uploads/2012/06/Recon-2012-Skochinsky-Compiler-Internals.pdf

        Example of a break-down CIE
            Len=0x14 (4B), CIE_id=0 (4B), version=1 (compiler-dependent?)
            -------------------------
            00000000 0000000000000014 00000000 CIE
            Version:               1
            Augmentation:          "zR"
            Code alignment factor: 1
            Data alignment factor: -8
            Return address column: 16
            Augmentation data:     1b
            DW_CFA_def_cfa: r7 (rsp) ofs 8
            DW_CFA_offset: r16 (rip) at cfa-8
            DW_CFA_nop
            DW_CFA_nop

        Example of a break-down FDE
            Len=0x1c (4B), CIE_ptr=0x1c (4B),
            initial_loc = 0xfffffb08 (4B) => 0x400600, addr_range=0x35 (4B)
            -------------------------
            00000018 000000000000001c 0000001c FDE cie=00000000 pc=0000000000400600..0000000000400635
            00 41 0E 10 86 02 43
              DW_CFA_advance_loc: 1 to 0000000000400601 (0x40 + 0x1 = 0x41)
              DW_CFA_def_cfa_offset: 16 (0xe 0x10)
              DW_CFA_offset: r6 (rbp) at cfa-16 (0x80 + 0x6 = 0x86)
              DW_CFA_advance_loc: 3 to 0000000000400604 (0x40 + 3 = 0x43)
              DW_CFA_def_cfa_register: r6 (rbp) (0x0d 0x06)
              DW_CFA_nop (0x0)
              DW_CFA_nop (0x0)
              DW_CFA_nop (0x0)
              DW_CFA_nop (0x0)
              DW_CFA_nop (0x0)
              DW_CFA_nop (0x0)
              DW_CFA_nop (0x0)

        :param sectionChunk:
        :return:
        """
        pos, frameLen = 0, 0
        cie, fde = 0, 0
        patchCtr = 0

        LEN_SZ = SZ[FMT.INT]
        ehframe = [x for x in self.updatedSections if x.name == secName][0]

        # Walk all section to read either:
        #   CIE(Common Information Entry) or FDE(Frame Description Entry)
        while pos < len(sectionChunk):
            frameLen = self.UPK(FMT.INT, sectionChunk[pos:pos + LEN_SZ])
            entry = sectionChunk[pos:pos + frameLen + LEN_SZ]
            logging.info("entry(hex) = %s", " ".join(f"{b:02x}" for b in entry))
            if frameLen == 0:
                break

            # We check the version info of each entry, the binary from LLVM is 1 iff CIE
            ver = self.UPK(FMT.UCHAR, entry[8:9])
            if ver == 1 or ver == 3:
                self.instBin += entry
                cie += 1
            else:
                relLoc = self.UPK(FMT.INT, entry[8:8 + LEN_SZ])
                pc = ehframe.va + (pos + 8) + relLoc
                range = self.UPK(FMT.INT, entry[12:12 + LEN_SZ])

                if self.EI.isInShrinkRange(pc):
                    newPc = self.EI.getBBlByVA(pc).newVA
                    newRelLoc = newPc - ehframe.va - (pos + 8)
                    self.instBin += entry[:8]
                    self.instBin += self.PK(FMT.INT, newRelLoc)
                    self.instBin += entry[12:]
                    patchCtr += 1
                    logging.debug("   [%s] FDE PC range [0x%x:0x%x] -> [0x%x:0x%x]" %
                                 (secName, pc, pc + range, newPc, newPc + range))
                else:
                    self.instBin += entry
                fde += 1

            pos += (frameLen + LEN_SZ)

        # Here adds the last alignment if any
        self.instBin += sectionChunk[pos:]
        self.memo.ehframeCIE, self.memo.ehframeFDE = cie, fde
        self.memo.numEhframePatch = patchCtr

    def patchEhframeHdr(self, secName, sectionChunk):
        """
        .eh_frame_hdr
            Contains a table of pairs(initial location, ptr to the FDE in .eh_frame)
            Sorted entries allow for quick binary search of O(log n)
        Attributes in order
            version, eh_frame_ptr_enc, fde_count_enc, table_enc (uint8)
            eh_frame_ptr, fde_count (4B)
            pairs of (initial_loc[n] and fde_ptr[n]) (4B per each pair)
        References
            https://refspecs.linuxfoundation.org/LSB_1.3.0/gLSB/gLSB/ehframehdr.html
        :param sectionChunk:
        :return:
        """
        def readEncodingType(e):
            '''
            DWARF Exception Header value format (lower 4 bits)
                DW_EH_PE_omit	 0xff	No value is present.
                DW_EH_PE_uleb128 0x01	Unsigned value is encoded using LEB128
                DW_EH_PE_udata2	 0x02	A 2 bytes unsigned value.
                DW_EH_PE_udata4	 0x03	A 4 bytes unsigned value.
                DW_EH_PE_udata8	 0x04	An 8 bytes unsigned value.
                DW_EH_PE_sleb128 0x09	Signed value is encoded using LEB128
                DW_EH_PE_sdata2	 0x0A	A 2 bytes signed value.
                DW_EH_PE_sdata4	 0x0B	A 4 bytes signed value.
                DW_EH_PE_sdata8	 0x0C	An 8 bytes signed value.
            DWARF Exception Header Encoding (upper 4 bits)
                DW_EH_PE_absptr	 0x00	Value is used with no modification.
                DW_EH_PE_pcrel	 0x10	Value is reletive to the current program counter.
                DW_EH_PE_datarel 0x30	Value is reletive to the beginning of the .eh_frame_hdr section.
                DW_EH_PE_omit	 0xff	No value is present.
            :param e:
            :return:
            '''
            if e == 0xff:
                return FMT.INVALID, FMT.INVALID

            upperMask, lowerMask = 0xf0, 0x0f
            val, ty = e&lowerMask, e&upperMask

            return getFormat(val), ty

        def getFormat(v):
            if v == 0x2: return FMT.USHORT
            elif v == 0x3: return FMT.UINT
            elif v == 0x4: return FMT.ULONG
            elif v == 0xA: return FMT.SHORT
            elif v == 0xB: return FMT.INT
            elif v == 0xC: return FMT.LONG
            elif v == 0x2 or v == 0x9:
                raise NotImplementedError("LEB128 encoding has not been implemented!")

        def evalTarget(app, loc, ehframeSecBegin, pos, sz):
            if app == 0x00: # Absolute address
                return loc
            elif app == 0x10: # Relative to the pc
                pc = ehframeSecBegin + pos + sz
                return loc + pc
            elif app == 0x30: # Relative to the .eh_frame_hdr section
                return loc + ehframeSecBegin

        def computeNewRelLoc(app, newLoc, ehframeSecBegin, pos, sz):
            if app == 0x00:
                return newLoc
            elif app == 0x10:
                pc = ehframeSecBegin + pos + sz
                return newLoc - pc
            elif app == 0x30:
                return newLoc - ehframeSecBegin

        ehframeHdr = [x for x in self.updatedSections if x.name == secName][0]
        patchCtr = 0
        ehframeHdr_bytes = bytearray()

        # Get version, fde_count_enc and table_enc
        # We do not care about eh_frame_ptr_enc because eh_frame is out of randomization range
        ver = self.UPK(FMT.UCHAR, sectionChunk[0:1])
        fdeVal, fdeTy = readEncodingType(self.UPK(FMT.UCHAR, sectionChunk[2:3]))
        tblVal, tblTy = readEncodingType(self.UPK(FMT.UCHAR, sectionChunk[3:4]))

        if ver != 1:
            logging.critical("   [%s] Wrong version." % secName)
        if fdeVal == FMT.INVALID or tblVal == FMT.INVALID:
            logging.critical("   [%s] Invalid value." % secName)

        # Safely assume that the number of the entries can be used as it is (no modification)
        numEntries = self.UPK(fdeVal, sectionChunk[8:8 + SZ[fdeVal]])
        self.instBin += sectionChunk[:12]
        ehframeHdr_bytes += sectionChunk[:12]
        # logging.info("ehframeHdr_bytes(hex) = %s", " ".join(f"{b:02x}" for b in ehframeHdr_bytes))


        # Obtain each entry pair (initial_loc[n] and fde_ptr[n]) from the table, and
        #    compute new relative locations for every initial_loc[n]
        pos = 12
        newFdePtrs = []
        for _ in range(numEntries):
            initialLoc = self.UPK(tblVal, sectionChunk[pos:pos + SZ[tblVal]])
            targetFunc = evalTarget(tblTy, initialLoc, ehframeHdr.va, pos, SZ[tblVal])
            pos += 4

            fdePtr = self.UPK(tblVal, sectionChunk[pos:pos + SZ[tblVal]])
            targetFDE = evalTarget(tblTy, fdePtr, ehframeHdr.va, pos, SZ[tblVal])
            pos += 4

            if self.EI.isInShrinkRange(targetFunc):
                newVA = self.EI.getBBlByVA(targetFunc).newVA
                newFdePtrs.append((newVA, targetFDE))
                patchCtr += 1
            else:
                newFdePtrs.append((targetFunc, targetFDE))

            logging.debug("   [%s] Corresponding Func: 0x%x (%d), FDE: 0x%x (%d)" %
                         (secName, targetFunc, initialLoc, targetFDE, fdePtr))

        # Now all pairs should be rewritten in a way which initial_locs are ordered for binary search
        # Note that newRelLoc and newFdePtr are relative values whereas
        #           funcAddr(=newVA or targetFunc) and fdeAddr(=targetFDE) are absolute ones
        pos = 12
        newFdePtrs = sorted(newFdePtrs, key=lambda x: x[0])
        for funcAddr, fdeAddr in newFdePtrs:
            newRelLoc = computeNewRelLoc(tblTy, funcAddr, ehframeHdr.va, pos, SZ[tblVal])
            self.instBin += self.PK(FMT.INT, newRelLoc)
            ehframeHdr_bytes += self.PK(FMT.INT, newRelLoc)
            pos += 4
            newFdePtr = computeNewRelLoc(tblTy, fdeAddr, ehframeHdr.va, pos, SZ[tblVal])
            self.instBin += self.PK(FMT.INT, newFdePtr)
            ehframeHdr_bytes += self.PK(FMT.INT, newFdePtr)
            pos += 4

            logging.debug("   [%s] New Corresponding Func: 0x%x (%d), FDE: 0x%x (%d)" %
                         (secName, funcAddr, newRelLoc, fdeAddr, newFdePtr))

        self.instBin += sectionChunk[pos:]
        ehframeHdr_bytes += sectionChunk[pos:]
        def log_hex16(tag, data, base_off=0):
            for i in range(0, len(data), 16):
                chunk = data[i:i+16]
                logging.info("%s [0x%06x] %s", tag, base_off + i,
                            " ".join(f"{b:02x}" for b in chunk))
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

    def patchInitSection(self, sectionChunk, fixups):
        """
        Patches all collected fixups in the .init section
        :param sectionChunk:
        :param fixups:
        :return:
        """

        init_bytes = bytearray()
        # Step 1: sort all fixups based on their offsets
        if fixups:
            initBar = util.ProgressBar(len(fixups))
            fixups = sorted(fixups, key=lambda F: F.offset)

        # Step 2: Initialize the fisrt fixup offset in the section
        pos = fixups[0].offset if fixups else 0

        # Step 3: Copy all bytes before the first fixup
        self.instBin += sectionChunk[:pos]
        init_bytes += sectionChunk[:pos]

        # Step 4: Patch all fixups
        if fixups:
            for i, FI in enumerate(fixups):
                refSz, newRefVal = FI.derefSz, FI.newRefVal
                self.instBin += struct.pack(self.getFormat(refSz), newRefVal)
                init_bytes += struct.pack(self.getFormat(refSz), newRefVal)
                pos += refSz
                if i < len(fixups) - 1 and fixups[i + 1].offset > pos:
                    nextFixupOffset = fixups[i + 1].offset
                    self.instBin += sectionChunk[pos:nextFixupOffset]
                    init_bytes += sectionChunk[pos:nextFixupOffset]
                    pos = nextFixupOffset
                initBar += 1
            initBar.finish()

        # Step 5: The last remaining data to maintain intact if any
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

    def instrumentBin(self, origBin, emittedBin, isSymbolUpdate, ranges):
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

        del_file_ranges = []
        if ranges_va:
            text_sec = self.EP.elf.get_section_by_name(C.SEC_TEXT)
            if text_sec is None:
                raise RuntimeError("[shrink] .text section not found")

            text_va = text_sec['sh_addr']
            text_off = text_sec['sh_offset']
            text_size = text_sec['sh_size']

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

        # Runtime VA shift.
        shift_va = lambda x: shift_addr_with_ranges(x, ranges_va)

        # File offset shift. 注意：SHT 保持原顺序，因此这里不能减 old SHT size。
        shift_file = lambda x: shift_addr_with_ranges(x, del_file_ranges)

        # File boundary shift.
        shift_file_boundary = lambda x: shift_boundary_with_ranges(x, del_file_ranges)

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

        expected_final_size = len(self.origBin) - deleted_file_bytes
        actual_final_size = len(self.instBin)

        logging.info(
            "[final] old size=0x%x new size=0x%x deleted=0x%x expected=0x%x",
            len(self.origBin),
            actual_final_size,
            deleted_file_bytes,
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