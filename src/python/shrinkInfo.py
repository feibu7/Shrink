import os, sys
import logging
import util
import struct
import unit
import constants as C
from util import hexPrint as HP
from elfParser import ELFParser

'''
Brief overview of classes
    BinaryInfo  : the location of the object for reordering
    Objects     : object sizes and function counts in each object
    Functions   : function sizes and basic block counts in each function
    BasicBlocks : basic block sizes and fixup counts in each basic block
    Fixups      : fixup offsets from each function, sizes for de-referencing and kinds
'''

class BinaryInfo():
    def __init__(self, BinInfo):
        '''
        Holds the given binary information including:
            Base address
            Entry point
            [Required] the location of the object for reordering
        :param BinInfo:
        '''
        self.elfParser = ELFParser(BinInfo['bin_path'])
        self.entryPoint = self.elfParser.elf.header['e_entry']
        self.base = self.elfParser.elf.get_segment(2)['p_vaddr']

        self.shrinkObjStartFromText = BinInfo['shrinkObjStartFromText']
        self.shrinkedObjSize = BinInfo['shrinkedObjSize']

        # Whether or not pic/pie, executable should have an entry point
        if self.entryPoint > 0:
            self.baseOffsetFromFile = self._getTextSecVA() - self.base
        # Only shared object does not have one
        else:
            self.baseOffsetFromFile = self._getTextSecVA()
            self.base = 0x0

        self.Objects = []   # Objects that consist of the binary
        self.fixupCnt = 0

    def _getTextSecVA(self):
        for s in range(1, self.elfParser.elf.num_sections()):
            if self.elfParser.elf.get_section(s).name == C.SEC_TEXT:
                return self.elfParser.elf.get_section(s)['sh_addr']

    def getBinary(self):
        return self

    def getElfParser(self):
        return self.elfParser

    def getReorderObjOff(self):
        return self.shrinkObjStartFromText

    def isInShrinkRange(self, addr):
        s = self._getTextSecVA() + self.shrinkObjStartFromText
        return s <= addr < s + self.shrinkedObjSize

    def __repr__(self):
        return '<Binary>' \
                 '\n\t [Parsed] Base Address  : 0x%08x' \
                 '\n\t [Parsed] Entry Point   : 0x%08x' \
                 '\n\t [Linker] Main Offset   : 0x%08x' \
                 '\n\t [Linker] Reorder Start : 0x%08x' \
                 '\n\t OffsetFromBase   : 0x%08x' \
               % (self.base, self.entryPoint, self.mainAddrOffsetFromText,
                  self.shrinkObjStartFromText, self.baseOffsetFromFile)

class Objects(BinaryInfo):
    """
    The Objects class inherits BinaryInfo class
    """
    def __init__(self, bar, BinInfo, ObjInfo):
        BinaryInfo.__init__(self, BinInfo)
        self.objectLayout = []
        self.lookupByVA = dict()

        # Unpack the object information
        self.objSize, self.objFuncCnt = ObjInfo
        self.numObjects = len(self.objSize)
        self.numFuncs = sum(self.objFuncCnt)

        self.objOffset = util.getOffset(self.objSize)
        self.objOffsetFromSection = util.computeRelaOffset(self.objOffset, self.shrinkObjStartFromText)
        self.objOffsetFromBase = util.computeRelaOffset(self.objOffsetFromSection, self.baseOffsetFromFile)
        self.objVA = util.computeRelaOffset(self.objOffsetFromBase, self.base)

        self.generateObjectList(bar)
        
    def generateObjectList(self, bar):
        prevObj = None
        for idx in range(self.numObjects):
            OBJ = unit.Object()
            OBJ.idx = idx
            OBJ.size = self.objSize[idx]
            OBJ.VA = self.objVA[idx]

            if prevObj:
                prevObj.next = OBJ
                OBJ.prev = prevObj

            # Assign the parent of the object and add it to the root binary
            OBJ.parent = self.getBinary()
            OBJ.parent.Objects.append(OBJ)

            OBJ.offsetFromSection = self.objOffsetFromSection[idx]
            OBJ.offsetFromBase = self.objOffsetFromBase[idx]

            self.objectLayout.append(OBJ)
            self.lookupByVA[OBJ.VA] = OBJ
            prevObj = OBJ
            bar += 1

    def getObjects(self):
        return self.objectLayout

    def getObject(self, idx):
        return self.objectLayout[idx]

    def getObjByVA(self, va):
        return self.lookupByVA[va]

    def __repr__(self):
        BinInfo = BinaryInfo.__repr__(self)
        return BinInfo + '\n<%d Objects>' \
                       '\n\t [Compiler] Sizes         : %s' \
                       '\n\t [Compiler] Funcs per obj : %s' \
                       '\n\t offsetFromSection        : %s' \
                       '\n\t offsetFromBase           : %s' \
                       '\n\t VirtualAddress           : %s' \
                       % (self.numObjects, self.objSize, self.objFuncCnt, HP(self.objOffsetFromSection),
                          HP(self.objOffsetFromSection), HP(self.objVA))
    
class Functions(Objects):
    """
    The Functions class inherits Objects class
    """
    def __init__(self, bar, BinInfo, ObjInfo, FuncInfo):
        Objects.__init__(self, bar, BinInfo, ObjInfo)
        self.FunctionLayout = []
        self.lookupByVA = dict()

        # Unpack the function information
        self.funcSize, self.funcBBCnt = FuncInfo
        self.numBBs = sum(self.funcBBCnt)
        self.numFunctions = len(self.funcSize)

        # Func X belongs to Obj Y; dict(X:Y)
        self.func2Obj = util.buildLookupTbl(self.objFuncCnt)

        self.funcOffset = util.getOffset(self.funcSize)
        self.funcOffsetFromObj = util.getOffsetFrom(self.objFuncCnt, self.funcSize)
        self.funcOffsetFromSection = util.computeRelaOffset(self.funcOffset, self.shrinkObjStartFromText) # 这里有疑问fromsection的话对应的应该是text段
        self.BBOffsetFromBase = util.computeRelaOffset(self.funcOffsetFromSection, self.baseOffsetFromFile)
        self.funcVA = util.computeRelaOffset(self.BBOffsetFromBase, self.base)

        self.generateFunctionList(bar)

    def generateFunctionList(self, bar):
        prevFun = None
        for idx in range(self.numFunctions):
            F = unit.Function()
            F.idx = idx
            F.size = self.funcSize[idx]
            F.VA = self.funcVA[idx]

            if prevFun:
                prevFun.next = F
                F.prev = prevFun

            # Assign the parent of the Function and add it to the list
            F.parent = self.getObject(self.func2Obj[idx])
            F.parent.Functions.append(F)

            F.offsetFromObj = self.funcOffsetFromObj[idx]
            F.offsetFromSection = self.funcOffsetFromSection[idx]
            F.offsetFromBase = self.BBOffsetFromBase[idx]

            self.FunctionLayout.append(F)
            self.lookupByVA[F.VA] = F
            prevFun = F
            bar += 1

    def getFunctions(self):
        return self.FunctionLayout

    def getFunction(self, idx):
        return self.FunctionLayout[idx]

    def getFunByVA(self, va):
        return self.lookupByVA[va]

    def __repr__(self):
        objInfo = Objects.__repr__(self)
        return objInfo + '\n<%d Functions>' \
                         '\n\t [Compiler] Sizes        : %s' \
                         '\n\t [Compiler] BBs per func : %s' \
                         '\n\t offsetFromObj           : %s' \
                         '\n\t offsetFromSection       : %s ' \
                         '\n\t offsetFromBase          : %s ' \
                         '\n\t VirtualAddress          : %s' \
                         % (self.numFuncs, self.funcBBCnt, HP(self.funcSize),
                            HP(self.funcOffsetFromObj), HP(self.funcOffsetFromSection),
                            HP(self.funcOffsetFromSection), HP(self.funcVA))

class BasicBlocks(Functions):
    """
    The BasicBlocks class inherits Functions class
    """
    def __init__(self, bar, BinInfo, ObjInfo, FuncInfo, BBInfo):
        Functions.__init__(self, bar, BinInfo, ObjInfo, FuncInfo)
        self.BasicBlockLayout = []
        self.lookupByVA = dict()

        # Unpack the basic block information
        self.BBSize, self.BBFixupCnt, self.BBFallThrough = BBInfo
        self.numBasicBlocks = len(self.BBSize)

        # BB X belongs to Func Y; dict(X:Y)
        self.BB2Func = util.buildLookupTbl(self.funcBBCnt)

        self.BBOffset = util.getOffset(self.BBSize)
        self.BBOffsetFromFunc = util.getOffsetFrom(self.funcBBCnt, self.BBSize)
        self.BBOffsetFromObj = util.getOffsetFrom(self._getObjBBCnt(), self.BBSize)
        self.BBOffsetFromSection = util.computeRelaOffset(self.BBOffset, self.shrinkObjStartFromText)
        self.BBOffsetFromBase = util.computeRelaOffset(self.BBOffsetFromSection, self.baseOffsetFromFile)
        self.BBVA = util.computeRelaOffset(self.BBOffsetFromBase, self.base)

        self.generateBasicBlockList(bar)

    def generateBasicBlockList(self, bar):
        prevBBL = None
        for idx in range(self.numBasicBlocks):
            BBL = unit.BasicBlock()
            BBL.idx = idx
            BBL.size = self.BBSize[idx]
            BBL.hasFallThrough = self.BBFallThrough[idx]
            BBL.VA = self.BBVA[idx]

            if prevBBL:
                prevBBL.next = BBL
                BBL.prev = prevBBL

            # Assign the parent of the BB and add it to the list
            BBL.parent = self.getFunction(self.BB2Func[idx])
            BBL.parent.BasicBlocks.append(BBL)

            BBL.offsetFromFunc = self.BBOffsetFromFunc[idx]
            BBL.offsetFromSection = self.BBOffsetFromSection[idx]
            BBL.offsetFromBase = self.BBOffsetFromBase[idx]

            # As fixup might not be in BBL, all ctrs have to be taken care of here
            BBL.fixupCnt = self.BBFixupCnt[idx]
            BBL.parent.fixupCnt += BBL.fixupCnt               # Update function ctr
            BBL.parent.parent.fixupCnt += BBL.fixupCnt        # Update object ctr
            BBL.parent.parent.parent.fixupCnt += BBL.fixupCnt # Update binary ctr

            self.BasicBlockLayout.append(BBL)
            self.lookupByVA[BBL.VA] = BBL
            prevBBL = BBL
            bar += 1

    def getBasicBlocks(self):
        return self.BasicBlockLayout

    def getBasicBlock(self, idx):
        return self.BasicBlockLayout[idx]

    def getBBlByVA(self, va):
        if va in self.lookupByVA:
            return self.lookupByVA[va]

    def show(self, level=1):
        for bbl in self.BasicBlockLayout:
            print (bbl)
            if level > 1:
                for fixup in bbl.Fixups:
                    print ('\t', fixup)

    def _getObjBBCnt(self):
        ''' Compute how many BBs in a single object to move forward '''
        objBBCnt = list()
        funcIdx = 0
        for funcCnt in self.objFuncCnt:
            BBCnt = 0
            for _ in range(funcCnt):
                BBCnt += self.funcBBCnt[funcIdx]
                funcIdx += 1
            objBBCnt.append(BBCnt)
        return objBBCnt

    def __repr__(self):
        funcInfo = Functions.__repr__(self)
        return funcInfo + '\n<%d BasicBlocks>' \
                          '\n\t [Compiler] Sizes         : %s' \
                          '\n\t [Compiler] Fixups per BB : %s' \
                          '\n\t offsetFromFunc           : %s ' \
                          '\n\t offsetFromObj            : %s ' \
                          '\n\t offsetFromSection        : %s ' \
                          '\n\t offsetFromBase           : %s ' \
                          '\n\t VirtualAddress           : %s' \
                          % (self.numBBs, self.BBFixupCnt, HP(self.BBSize), HP(self.BBOffsetFromFunc),
                             HP(self.BBOffsetFromObj), HP(self.BBOffsetFromSection),
                             HP(self.BBOffsetFromBase), HP(self.BBVA))

class Fixups():
    """
    The Fixups class that contains a variety of fixups
    """
    def __init__(self, FixupData, constructInfo, sectionName, bar):
        self.FixupData = FixupData
        self.FixupsLayout = []
        # The following layout is only defined when special section has been found in .text
        self.FixupsLayoutSpecial = []
        # The following layout is only defined in CFI-enabled binary with LLVM (-cfi-icall)
        self.FixupsLayoutOrphan = []

        self.CI = constructInfo
        self.elfParser = self.CI.getElfParser()
        self.sectionName = sectionName
        self.secOff = self.elfParser.getSectionVA(self.sectionName)

        if sectionName == C.SEC_TEXT:
            self.Fixup2BB = util.buildLookupTbl(self.CI.BBFixupCnt)

        self._generateFixupList(bar)
        self.numFixups = len(self.FixupsLayout)
        self.numFixupsSpecial = len(self.FixupsLayoutSpecial)
        self._processRefs()

    def hasSpecialSection(self):
        """  Check if the section contains any fixup in a spectial section """
        return self.sectionName == C.SEC_TEXT and len(self.FixupsLayoutSpecial) > 0

    def hasOrphanFixups(self):
        """  Check if the section contains any orphan fixup """
        return self.sectionName == C.SEC_TEXT and len(self.FixupsLayoutOrphan) > 0
    
    def _getTextReorderRange(self):  # wjw-add 2026-07-08
        """
        Return the .text section-offset range covered by the reorder/shrink object.

        Fixup2BB is constructed from bb_fixup_cnt.  That count is computed only
        for text fixups inside:
            [shrinkObjStartFromText, shrinkObjStartFromText + shrinkedObjSize)

        Therefore, only fixups inside this range are allowed to consume textIdx.
            """
        start = int(self.CI.shrinkObjStartFromText)
        end = start + int(self.CI.shrinkedObjSize)
        return start, end


    def _isTextFixupInReorderRange(self, FI):  # wjw-add 2026-07-08
        start, end = self._getTextReorderRange()
        off = int(getattr(FI, "offset", -1))
        return start <= off < end


    def _bbContainsTextOffset(self, BBL, off):  # wjw-add 2026-07-08
        if BBL is None:
            return False

        try:
            bb_start = int(BBL.offsetFromSection)
            bb_end = bb_start + int(BBL.size)
            off = int(off)
        except Exception:
            return False

        return bb_start <= off < bb_end


    def _buildTextBBOffsetIndex(self):  # wjw-add 2026-07-08
        """
        Build a cached BB interval index by .text section offset.

        This is used only as a safety fallback when Fixup2BB[textIdx] returns
        a candidate parent that does not actually contain the fixup offset.
        """
        cached = getattr(self, "_text_bb_offset_index", None)
        if cached is not None:
            return cached

        intervals = []

        for BBL in self.CI.getBasicBlocks():
            try:
                start = int(BBL.offsetFromSection)
                size = int(BBL.size)
            except Exception:
                continue

            if size <= 0:
                continue

            intervals.append((start, start + size, BBL))

        intervals.sort(key=lambda x: (x[0], x[1], x[2].idx))

        starts = [x[0] for x in intervals]
        self._text_bb_offset_index = (starts, intervals)
        return self._text_bb_offset_index


    def _findTextParentByOffset(self, off):  # wjw-add 2026-07-08
        from bisect import bisect_right

        try:
            off = int(off)
        except Exception:
            return None

        starts, intervals = self._buildTextBBOffsetIndex()

        if not starts:
            return None

        idx = bisect_right(starts, off) - 1

        if idx < 0 or idx >= len(intervals):
            return None

        start, end, BBL = intervals[idx]

        if start <= off < end:
            return BBL

        return None


    def _resolveTextFixupParent(self, FI, textIdx):  # wjw-add 2026-07-08
        """
        Resolve the parent BB for a .text fixup inside the reorder range.

        Fixup2BB[textIdx] is still used as the primary source because it follows
        metadata fixup counts.  However, the candidate must contain FI.offset.
        If it does not, fall back to offset-based BB lookup.

        This prevents prefix/tail .text fixups from shifting textIdx and causing
        wrong parent assignment, e.g. off=0x14851 being attached to BB4201.
        """
        candidate = None

        try:
            candidate = self.CI.getBasicBlock(self.Fixup2BB[textIdx])
        except Exception:
            candidate = None

        if self._bbContainsTextOffset(candidate, FI.offset):
            return candidate

        return self._findTextParentByOffset(FI.offset)

    def _generateFixupList(self, bar):
        """ Initialize the fixup information from metadata """
        textIdx, specialIdx, orphanIdx = 0, 0, 0

        for idx in range(len(self.FixupData)):
            FI = unit.Fixup()

            FI.offset, FI.type_bits, FI.base_bbl_sym, FI.base_section, FI.target_bbl_sym, FI.target_section, FI.section, FI.add, FI.step = self.FixupData[idx]

            FI.VA = FI.offset + self.secOff

            if self.sectionName == C.SEC_TEXT:
                consumeTextIdx = False

                if self._isTextFixupInReorderRange(FI):
                    consumeTextIdx = True
                    parent = self._resolveTextFixupParent(FI, textIdx)

                    if parent is not None:
                        FI.parent = parent
                        FI.parent.Fixups.append(FI)
                    else:
                        FI.isOrphan = True
                        logging.warning(
                            "[fixup-parent] cannot resolve parent for in-range text fixup: idx=%d textIdx=%d off=0x%x VA=0x%x",
                            idx,
                            textIdx,
                            int(FI.offset),
                            int(FI.VA),
                        )
                else:
                    # wjw-add 2026-07-08
                    # Fixup2BB is built only for the reorder/shrink object range.
                    # Text fixups outside that range must not consume textIdx;
                    # otherwise all later Fixup2BB mappings can be shifted.
                    # Keep them as orphan text fixups so prefix/tail emission can still patch them.
                    FI.isOrphan = True

                if FI.isOrphan:
                    FI.idx = orphanIdx
                    FI.isRela = True
                    self.FixupsLayoutOrphan.append(FI)
                    orphanIdx += 1
                else:
                    FI.idx = textIdx
                    self.FixupsLayout.append(FI)

                if consumeTextIdx:
                    textIdx += 1

            else:
                FI.idx = textIdx
                self.FixupsLayout.append(FI)
                textIdx += 1

            bar += 1    
    # def _generateFixupList(self, bar):
    #     """ Initialize the fixup information from metadata """
    #     # The following is counting non-special fixups, excluding the type 5
    #     textIdx, specialIdx, orphanIdx = 0, 0, 0
    #     for idx in range(len(self.FixupData)):
    #         FI = unit.Fixup()

    #         FI.offset, FI.type_bits, FI.base_bbl_sym, FI.base_section, FI.target_bbl_sym, FI.target_section, FI.section, FI.add, FI.step = self.FixupData[idx]

    #         FI.VA = FI.offset + self.secOff

    #         # wjw-debug 2026-07-08: trace copyString call fixup during Fixup object construction.
    #         if self.sectionName == C.SEC_TEXT and int(FI.offset) in (0x14851, 0x1485f, 0x14870, 0x148ae):
    #             logging.warning(
    #                 "[BB-FIXUP-GENERATE-IN] idx=%d textIdx=%d off=0x%x VA=0x%x type_bits=0x%x target=0x%x add=%d Fixup2BB_len=%d",
    #                 idx,
    #                 textIdx,
    #                 int(FI.offset),
    #                 int(FI.VA),
    #                 int(FI.type_bits),
    #                 int(FI.target_bbl_sym),
    #                 int(FI.add),
    #                 len(self.Fixup2BB) if hasattr(self, "Fixup2BB") else -1,
    #             )

    #         # Assign the parent of the BB and add it to the list iff .text section
    #         if self.sectionName == C.SEC_TEXT:
    #             try:
    #                 FI.parent = self.CI.getBasicBlock(self.Fixup2BB[textIdx])
    #                 FI.parent.Fixups.append(FI)
    #                 # wjw-debug 2026-07-08
    #                 if self.sectionName == C.SEC_TEXT and int(FI.offset) in (0x14851, 0x1485f, 0x14870, 0x148ae):
    #                     logging.warning(
    #                         "[BB-FIXUP-GENERATE-PARENT] off=0x%x textIdx=%d parentBB=%s parentVA=0x%x parentSize=0x%x",
    #                         int(FI.offset),
    #                         textIdx,
    #                         getattr(FI.parent, "idx", None),
    #                         int(getattr(FI.parent, "VA", 0)),
    #                         int(getattr(FI.parent, "size", 0)),
    #                     )
    #             except:
    #                 FI.isOrphan = True
    #                 # wjw-debug 2026-07-08
    #                 if self.sectionName == C.SEC_TEXT and int(FI.offset) in (0x14851, 0x1485f, 0x14870, 0x148ae):
    #                     logging.warning(
    #                         "[BB-FIXUP-GENERATE-ORPHAN] off=0x%x textIdx=%d reason=Fixup2BB lookup failed",
    #                         int(FI.offset),
    #                         textIdx,
    #                     )

    #         if FI.isOrphan:
    #             FI.idx = orphanIdx
    #             FI.isRela = True    # Should be done manually (metadata does not have it)
    #             self.FixupsLayoutOrphan.append(FI)
    #             orphanIdx += 1
    #         else:
    #             FI.idx = textIdx
    #             self.FixupsLayout.append(FI)
    #             textIdx += 1
    #         bar += 1

    # ------------------------------------------------------------
    # Original _processRefs kept for reference.  # wjw-mod 7.1 fix2-safe
    # ------------------------------------------------------------
#     def _processRefs(self):  # wjw-mod 7.1 fix2-safe original kept commented
#         """ Compute fixup derefVals and refTos from the given section """
#
#         def infer_isRela(reloc_num: int) -> bool:
#             return reloc_num in C.X64_PC_REL_RELOCS_NUM
#
#         def findFixupTarget(FI):
#             type_bits = FI.type_bits
#             reloc_num = get_reloc_type_num(type_bits)
#             FI.reloc_type_num = reloc_num              # 可选：存一下编号，后面打印/调试方便
#             FI.reloc_type = get_reloc_name(reloc_num)  # 可选：存一下名字
#
#             FI.isRela = infer_isRela(reloc_num)
#
#             # === NEW: 在这里补齐 FI.derefSz ===
#             if not getattr(FI, "derefSz", 0):
#                 FI.derefSz = infer_derefSz(reloc_num)
#
#             FI.derefVal = struct.unpack(fmt[FI.derefSz],
#                                         sectionData[FI.offset:FI.offset + FI.derefSz])[0]
#             # FI.refTo = FI.derefVal if FI.isRela else FI.VA + FI.derefSz + util.toSigned32(FI.derefVal)
#             FI.refTo = FI.VA + FI.derefSz + util.toSigned32(FI.derefVal) if FI.isRela else FI.derefVal
#             FI.refBB = self.CI.getBBlByVA(FI.refTo)
#             if FI.refBB:
#                 FI.target = "BB#%3s" % str(FI.refBB.idx)
#             else:
#                 FI.target = self.elfParser.getSectionByVA(FI.refTo)
#
#         def get_reloc_type_num(type_bits: int) -> int:
#             return (type_bits >> 16) & 0xFFFF
#
#         def get_reloc_name(reloc_num: int) -> str:
#             return C.X64_RELOC_NAME_NUM.get(reloc_num, f"UNKNOWN_{reloc_num}")
#
#         def infer_derefSz(reloc_num: int) -> int:
#             # 默认给4，避免 KeyError/未知类型直接崩
#              return C.X64_RELOC_DEREF_SIZE_NUM.get(reloc_num, 4)
#
#         sectionData = self.elfParser.elf.get_section_by_name(self.sectionName).data()
#         fmt = C.DEREF_FMT
#
#         for FI in self.FixupsLayout:
#             type_bits = FI.type_bits
#             reloc_num = get_reloc_type_num(type_bits)
#             FI.reloc_type_num = reloc_num              # 可选：存一下编号，后面打印/调试方便
#             FI.reloc_type = get_reloc_name(reloc_num)  # 可选：存一下名字
#
#             FI.isRela = infer_isRela(reloc_num)
#
#             # === NEW: 在这里补齐 FI.derefSz ===
#             if not getattr(FI, "derefSz", 0):
#                 FI.derefSz = infer_derefSz(reloc_num)
#
#             # NONE类型(0)不应该去读
#             if FI.derefSz == 0:
#                 continue
#
#             # 保险：如果出现未知derefSz，先跳过并报警
#             if FI.derefSz not in fmt:
#                 logging.warning(f"Unsupported derefSz={FI.derefSz} for reloc={FI.reloc_type} (num={reloc_num})")
#                 continue
#
#             FI.derefVal = struct.unpack(fmt[FI.derefSz],
#                                         sectionData[FI.offset:FI.offset + FI.derefSz])[0]
#
#             # In the small/medium ABI model, it is safe to assume that
#             # all FixupRefValues are the signed 32-bit integers
#             # FIXME : Handle the large model (64-bit offset) in need - we do not care for now
#             FI.refTo = FI.VA + FI.derefSz + util.toSigned32(FI.derefVal) if FI.isRela else FI.derefVal
#             # FI.refTo = util.toSigned32(FI.derefVal) 
#             FI.refBB = self.CI.getBBlByVA(FI.refTo)
#             if FI.refBB:
#                 FI.target = "BB#%3s" % str(FI.refBB.idx)
#                 if FI.parent:
#                     FI.parent.refFroms.append(FI.refBB)
#             else:
#                 FI.target = self.elfParser.getSectionByVA(FI.refTo)
#                 nopBytes = util.countRefToNops(sectionData, FI)
#                 if FI.target == C.SEC_TEXT and nopBytes > 0:
#                     FI.refBB = self.CI.getBBlByVA(FI.refTo + nopBytes)
#                     logging.warning("\tFound the Fixup that points to a NOP block: refBBL adjusted to the next BBL")
#                     if FI.refBB:
#                         FI.target = "BB#%3s" % str(FI.refBB.idx)
#
#         # Since we do not have BBL information for special sections,
#         #       a) Find the corresponding BBL here
#         #       b) Patching fixup should be done in patchCodeSection() in a binaryBuilder class
#         if self.hasSpecialSection():
#             for FI in self.FixupsLayoutSpecial:
#                 findFixupTarget(FI)
#
#         if self.hasOrphanFixups():
#             for FI in self.FixupsLayoutOrphan:
#                 findFixupTarget(FI)
#                 # logging.info("Orphan Fixup (maybe -cfi-icall?): %s" % (FI))
#

    # ------------------------------------------------------------
    # Original _processRefs kept for reference.  # wjw-mod 7.1 fix4-conservative-pcrel
    # ------------------------------------------------------------
#     def _processRefs(self):  # wjw-mod 7.1 fix2-safe  # wjw-mod 7.1 fix4-conservative-pcrel original kept commented
#         """
#         Compute fixup dereference values and referenced targets from the current section.
#
#         Safety policy.  # wjw-mod 7.1 fix2-safe
#         - For fixups that already have an explicit derefSz, behavior is preserved:
#           valid in-bounds fixups are processed exactly as before; out-of-bounds fixups
#           raise a RuntimeError instead of failing later with a vague struct.error.
#         - For fixups whose derefSz must be inferred from relocation type, only known
#           relocation sizes from C.X64_RELOC_DEREF_SIZE_NUM are used.  If the inferred
#           read is out of bounds, that inferred fixup is skipped and removed from the
#           active fixup lists, because it was not processed by the original stable path.
#         - This avoids breaking analysis for metadata entries that were previously
#           ignored, while still allowing known rel32/imm64 text fixups to be processed.
#         """
#
#         def get_reloc_type_num(type_bits: int) -> int:  # wjw-add 7.1 fix2-safe
#             return (int(type_bits) >> 16) & 0xFFFF
#
#         def get_reloc_name(reloc_num: int) -> str:  # wjw-add 7.1 fix2-safe
#             table = getattr(C, "X64_RELOC_NAME_NUM", {})
#             return table.get(reloc_num, "UNKNOWN_%s" % reloc_num)
#
#         def infer_isRela(reloc_num: int) -> bool:  # wjw-add 7.1 fix2-safe
#             return reloc_num in getattr(C, "X64_PC_REL_RELOCS_NUM", set())
#
#         def infer_derefSz(reloc_num: int) -> int:  # wjw-add 7.1 fix2-safe
#             """
#             Infer dereference size only for known relocation types.
#
#             Important: do not default unknown relocation types to 4.  That default was
#             the reason analysis started reading out-of-bounds bytes on nmap.
#             """
#             return getattr(C, "X64_RELOC_DEREF_SIZE_NUM", {}).get(reloc_num, 0)
#
#         def remove_from_parent_fixups(FI):  # wjw-add 7.1 fix2-safe
#             parent = getattr(FI, "parent", None)
#             if parent is None or not hasattr(parent, "Fixups"):
#                 return
#             try:
#                 while FI in parent.Fixups:
#                     parent.Fixups.remove(FI)
#             except Exception:
#                 pass
#
#         def process_one_fixup(FI, attach_parent_ref=False, list_name="FixupsLayout"):  # wjw-add 7.1 fix2-safe
#             type_bits = FI.type_bits
#             reloc_num = get_reloc_type_num(type_bits)
#             FI.reloc_type_num = reloc_num
#             FI.reloc_type = get_reloc_name(reloc_num)
#             FI.isRela = infer_isRela(reloc_num)
#
#             original_derefSz = int(getattr(FI, "derefSz", 0) or 0)
#             inferred_derefSz = False
#
#             if not original_derefSz:
#                 FI.derefSz = infer_derefSz(reloc_num)
#                 inferred_derefSz = True
#             else:
#                 FI.derefSz = original_derefSz
#
#             if FI.derefSz == 0:
#                 stats["skipped_no_deref"] += 1
#                 return False
#
#             if FI.derefSz not in fmt:
#                 stats["skipped_unsupported_size"] += 1
#                 logging.warning(
#                     "Unsupported derefSz=%s for reloc=%s (num=%s) in %s; fixup skipped",
#                     FI.derefSz,
#                     getattr(FI, "reloc_type", None),
#                     reloc_num,
#                     list_name,
#                 )
#                 return False
#
#             off = int(FI.offset)
#             end = off + int(FI.derefSz)
#
#             if off < 0 or end > len(sectionData):
#                 if inferred_derefSz:
#                     stats["skipped_inferred_oob"] += 1
#                     logging.debug(
#                         "skip inferred out-of-bounds fixup: section=%s list=%s offset=0x%x derefSz=%d sectionSize=0x%x reloc=%s reloc_num=%d",
#                         self.sectionName,
#                         list_name,
#                         off,
#                         FI.derefSz,
#                         len(sectionData),
#                         getattr(FI, "reloc_type", None),
#                         reloc_num,
#                     )
#                     return False
#
#                 raise RuntimeError(
#                     "known fixup out of bounds: section=%s list=%s offset=0x%x derefSz=%d sectionSize=0x%x reloc=%s reloc_num=%d"
#                     % (
#                         self.sectionName,
#                         list_name,
#                         off,
#                         FI.derefSz,
#                         len(sectionData),
#                         getattr(FI, "reloc_type", None),
#                         reloc_num,
#                     )
#                 )
#
#             FI.derefVal = struct.unpack(fmt[FI.derefSz], sectionData[off:end])[0]
#
#             # Preserve the original reference computation.  # wjw-mod 7.1 fix2-safe
#             FI.refTo = FI.VA + FI.derefSz + util.toSigned32(FI.derefVal) if FI.isRela else FI.derefVal
#
#             FI.refBB = self.CI.getBBlByVA(FI.refTo)
#             if FI.refBB:
#                 FI.target = "BB#%3s" % str(FI.refBB.idx)
#                 if attach_parent_ref and getattr(FI, "parent", None):
#                     FI.parent.refFroms.append(FI.refBB)
#             else:
#                 FI.target = self.elfParser.getSectionByVA(FI.refTo)
#                 if attach_parent_ref:
#                     nopBytes = util.countRefToNops(sectionData, FI)
#                     if FI.target == C.SEC_TEXT and nopBytes > 0:
#                         FI.refBB = self.CI.getBBlByVA(FI.refTo + nopBytes)
#                         logging.warning(
#                             "\tFound the Fixup that points to a NOP block: refBBL adjusted to the next BBL"
#                         )
#                         if FI.refBB:
#                             FI.target = "BB#%3s" % str(FI.refBB.idx)
#
#             stats["processed"] += 1
#             return True
#
#         section = self.elfParser.elf.get_section_by_name(self.sectionName)
#         if section is None:
#             raise RuntimeError("cannot find section for fixups: %s" % self.sectionName)
#
#         sectionData = section.data()
#         fmt = C.DEREF_FMT
#
#         stats = {
#             "processed": 0,
#             "skipped_no_deref": 0,
#             "skipped_unsupported_size": 0,
#             "skipped_inferred_oob": 0,
#         }
#
#         # Process normal fixups and remove only entries that could not be safely
#         # decoded.  This prevents later binaryBuilder stages from seeing partially
#         # initialized fixups.  # wjw-mod 7.1 fix2-safe
#         valid_main = []
#         for FI in self.FixupsLayout:
#             if process_one_fixup(FI, attach_parent_ref=True, list_name="FixupsLayout"):
#                 valid_main.append(FI)
#             else:
#                 remove_from_parent_fixups(FI)
#         self.FixupsLayout = valid_main
#
#         # Since special/orphan fixups do not have complete BB layout information,
#         # only compute their target information here.  # wjw-mod 7.1 fix2-safe
#         if self.hasSpecialSection():
#             valid_special = []
#             for FI in self.FixupsLayoutSpecial:
#                 if process_one_fixup(FI, attach_parent_ref=False, list_name="FixupsLayoutSpecial"):
#                     valid_special.append(FI)
#                 else:
#                     remove_from_parent_fixups(FI)
#             self.FixupsLayoutSpecial = valid_special
#
#         if self.hasOrphanFixups():
#             valid_orphan = []
#             for FI in self.FixupsLayoutOrphan:
#                 if process_one_fixup(FI, attach_parent_ref=False, list_name="FixupsLayoutOrphan"):
#                     valid_orphan.append(FI)
#                 else:
#                     remove_from_parent_fixups(FI)
#             self.FixupsLayoutOrphan = valid_orphan
#
#         self.numFixups = len(self.FixupsLayout)  # wjw-mod 7.1 fix2-safe
#         self.numFixupsSpecial = len(self.FixupsLayoutSpecial)  # wjw-mod 7.1 fix2-safe
#
#         skipped_total = (
#             stats["skipped_no_deref"]
#             + stats["skipped_unsupported_size"]
#             + stats["skipped_inferred_oob"]
#         )
#
#         if skipped_total:
#             logging.info(
#                 "[wjw-fixup] section=%s processed=%d skipped_no_deref=%d skipped_unsupported_size=%d skipped_inferred_oob=%d",
#                 self.sectionName,
#                 stats["processed"],
#                 stats["skipped_no_deref"],
#                 stats["skipped_unsupported_size"],
#                 stats["skipped_inferred_oob"],
#             )
#

    def _processRefs(self):  # wjw-mod 7.1 fix4-conservative-pcrel
        """
        Compute fixup dereference values and referenced targets from the current section.

        fix4-conservative-pcrel:
        - Keep the fix2-safe boundary policy: never unpack beyond sectionData.  # wjw-mod 7.1 fix4-conservative-pcrel
        - Do not default unknown relocation kinds to 4 bytes.  # wjw-mod 7.1 fix4-conservative-pcrel
        - Extend PC-relative recognition for x86-64 relocation numbers that are
          often emitted as rel32/GOTPCRELX/REX_GOTPCRELX but may be missing from
          C.X64_PC_REL_RELOCS_NUM in older constants.py.  # wjw-mod 7.1 fix4-conservative-pcrel
        - Add a conservative recovery path: if a .text fixup is initially treated
          as absolute but the absolute value is not mapped and the PC-relative
          interpretation points into the current binary, treat it as PC-relative.
          This fixes negative old_ref values such as old_ref=0x-... without
          changing already-correct absolute fixups.  # wjw-add 7.1 fix4-conservative-pcrel
        """

        def get_reloc_type_num(type_bits: int) -> int:  # wjw-add 7.1 fix4-conservative-pcrel
            return (int(type_bits) >> 16) & 0xFFFF

        def get_reloc_name(reloc_num: int) -> str:  # wjw-add 7.1 fix4-conservative-pcrel
            table = getattr(C, "X64_RELOC_NAME_NUM", {})
            return table.get(reloc_num, "UNKNOWN_%s" % reloc_num)

        def _as_set(value):  # wjw-add 7.1 fix4-conservative-pcrel
            try:
                return set(value)
            except Exception:
                return set()

        def infer_isRela(reloc_num: int) -> bool:  # wjw-mod 7.1 fix4-conservative-pcrel
            # Conservative rule: keep constants.py behavior as the primary
            # classification.  Do NOT globally reclassify extra relocation
            # numbers as PC-relative, because that can alter benchmarks that
            # were already correct.  Ambiguous cases are handled by the
            # recovery path below only when absolute interpretation is invalid
            # and PC-relative interpretation maps into the current binary.
            return reloc_num in _as_set(getattr(C, "X64_PC_REL_RELOCS_NUM", set()))

        def is_pc_relative_recovery_candidate(reloc_num: int, deref_val: int, deref_sz: int) -> bool:  # wjw-add 7.1 fix4-conservative-pcrel
            # Relocations commonly encoded as PC-relative on x86-64.  This set
            # is used only for recovery, not for unconditional classification.
            candidates = {
                2,   # R_X86_64_PC32
                4,   # R_X86_64_PLT32
                9,   # R_X86_64_GOTPCREL
                13,  # R_X86_64_PC16
                15,  # R_X86_64_PC8
                24,  # R_X86_64_PC64
                26,  # R_X86_64_GOTPC32
                28,  # R_X86_64_GOTPCREL64
                29,  # R_X86_64_GOTPC64
                34,  # R_X86_64_GOTPC32_TLSDESC
                39, 40, 41, 42,
            }
            if reloc_num in candidates:
                return True
            # If the encoded value is negative, it is very likely a signed
            # displacement rather than an absolute VA.  This keeps recovery
            # useful even when constants.py lacks a newer relocation number.
            try:
                return int(deref_val) < 0 and int(deref_sz) in (1, 2, 4, 8)
            except Exception:
                return False

        def infer_derefSz(reloc_num: int) -> int:  # wjw-mod 7.1 fix4-conservative-pcrel
            known = getattr(C, "X64_RELOC_DEREF_SIZE_NUM", {})
            if reloc_num in known:
                return known[reloc_num]

            # Conservative fallback only for well-known x86-64 static relocation
            # encodings. Unknown relocation kinds still return 0 and are skipped.
            if reloc_num in {1, 24, 25, 27, 28, 29, 31, 38}:
                return 8
            if reloc_num in {12, 13}:
                return 2
            if reloc_num in {14, 15}:
                return 1
            if reloc_num in {2, 3, 4, 9, 10, 11, 21, 22, 23, 26, 30, 32, 33, 34, 39, 40, 41, 42}:
                return 4
            return 0

        def is_mapped_va(addr):  # wjw-add 7.1 fix4-conservative-pcrel
            try:
                if addr is None:
                    return False
                addr = int(addr)
                if addr <= 0:
                    return False
                if self.CI.getBBlByVA(addr):
                    return True
                return self.elfParser.getSectionByVA(addr) is not None
            except Exception:
                return False

        def remove_from_parent_fixups(FI):  # wjw-add 7.1 fix4-conservative-pcrel
            parent = getattr(FI, "parent", None)
            if parent is None or not hasattr(parent, "Fixups"):
                return
            try:
                while FI in parent.Fixups:
                    parent.Fixups.remove(FI)
            except Exception:
                pass

        def process_one_fixup(FI, attach_parent_ref=False, list_name="FixupsLayout"):  # wjw-add 7.1 fix4-conservative-pcrel
            type_bits = FI.type_bits
            reloc_num = get_reloc_type_num(type_bits)
            FI.reloc_type_num = reloc_num
            FI.reloc_type = get_reloc_name(reloc_num)

            original_derefSz = int(getattr(FI, "derefSz", 0) or 0)
            inferred_derefSz = False

            if not original_derefSz:
                FI.derefSz = infer_derefSz(reloc_num)
                inferred_derefSz = True
            else:
                FI.derefSz = original_derefSz

            if FI.derefSz == 0:
                stats["skipped_no_deref"] += 1
                return False

            if FI.derefSz not in fmt:
                stats["skipped_unsupported_size"] += 1
                logging.warning(
                    "Unsupported derefSz=%s for reloc=%s (num=%s) in %s; fixup skipped",
                    FI.derefSz,
                    getattr(FI, "reloc_type", None),
                    reloc_num,
                    list_name,
                )
                return False

            off = int(FI.offset)
            end = off + int(FI.derefSz)

            if off < 0 or end > len(sectionData):
                if inferred_derefSz:
                    stats["skipped_inferred_oob"] += 1
                    logging.debug(
                        "skip inferred out-of-bounds fixup: section=%s list=%s offset=0x%x derefSz=%d sectionSize=0x%x reloc=%s reloc_num=%d",
                        self.sectionName,
                        list_name,
                        off,
                        FI.derefSz,
                        len(sectionData),
                        getattr(FI, "reloc_type", None),
                        reloc_num,
                    )
                    return False

                raise RuntimeError(
                    "known fixup out of bounds: section=%s list=%s offset=0x%x derefSz=%d sectionSize=0x%x reloc=%s reloc_num=%d"
                    % (
                        self.sectionName,
                        list_name,
                        off,
                        FI.derefSz,
                        len(sectionData),
                        getattr(FI, "reloc_type", None),
                        reloc_num,
                    )
                )

            FI.derefVal = struct.unpack(fmt[FI.derefSz], sectionData[off:end])[0]

            # struct.unpack uses signed formats, so FI.derefVal is already
            # sign-extended for 1/2/4/8-byte operands.  Avoid forcing 8-byte
            # PC-relative values through toSigned32.  # wjw-mod 7.1 fix4-conservative-pcrel
            pc_ref = int(FI.VA) + int(FI.derefSz) + int(FI.derefVal)
            abs_ref = FI.derefVal

            FI.isRela = infer_isRela(reloc_num)
            FI.refTo = pc_ref if FI.isRela else abs_ref

            # Recovery for older metadata/constants: if .text fixup was interpreted
            # as absolute but that value is not mapped and the PC-relative value is
            # mapped, reinterpret it as PC-relative.  # wjw-add 7.1 fix4-conservative-pcrel
            if (
                self.sectionName == C.SEC_TEXT
                and not FI.isRela
                and FI.derefSz in (1, 2, 4, 8)
                and not is_mapped_va(FI.refTo)
                and is_pc_relative_recovery_candidate(reloc_num, FI.derefVal, FI.derefSz)
                and is_mapped_va(pc_ref)
            ):
                FI.isRela = True
                FI.refTo = pc_ref
                stats["recovered_pc_relative"] += 1

            FI.refBB = self.CI.getBBlByVA(FI.refTo)
            if FI.refBB:
                FI.target = "BB#%3s" % str(FI.refBB.idx)
                if attach_parent_ref and getattr(FI, "parent", None):
                    FI.parent.refFroms.append(FI.refBB)
            else:
                FI.target = self.elfParser.getSectionByVA(FI.refTo)
                if attach_parent_ref:
                    nopBytes = util.countRefToNops(sectionData, FI)
                    if FI.target == C.SEC_TEXT and nopBytes > 0:
                        FI.refBB = self.CI.getBBlByVA(FI.refTo + nopBytes)
                        logging.warning(
                            "\tFound the Fixup that points to a NOP block: refBBL adjusted to the next BBL"
                        )
                        if FI.refBB:
                            FI.target = "BB#%3s" % str(FI.refBB.idx)

            stats["processed"] += 1
            return True

        section = self.elfParser.elf.get_section_by_name(self.sectionName)
        if section is None:
            raise RuntimeError("cannot find section for fixups: %s" % self.sectionName)

        sectionData = section.data()
        fmt = C.DEREF_FMT

        stats = {
            "processed": 0,
            "skipped_no_deref": 0,
            "skipped_unsupported_size": 0,
            "skipped_inferred_oob": 0,
            "recovered_pc_relative": 0,
        }

        valid_main = []
        for FI in self.FixupsLayout:
            if process_one_fixup(FI, attach_parent_ref=True, list_name="FixupsLayout"):
                valid_main.append(FI)
            else:
                remove_from_parent_fixups(FI)
        self.FixupsLayout = valid_main

        if self.hasSpecialSection():
            valid_special = []
            for FI in self.FixupsLayoutSpecial:
                if process_one_fixup(FI, attach_parent_ref=False, list_name="FixupsLayoutSpecial"):
                    valid_special.append(FI)
                else:
                    remove_from_parent_fixups(FI)
            self.FixupsLayoutSpecial = valid_special

        if self.hasOrphanFixups():
            valid_orphan = []
            for FI in self.FixupsLayoutOrphan:
                if process_one_fixup(FI, attach_parent_ref=False, list_name="FixupsLayoutOrphan"):
                    valid_orphan.append(FI)
                else:
                    remove_from_parent_fixups(FI)
            self.FixupsLayoutOrphan = valid_orphan

        self.numFixups = len(self.FixupsLayout)  # wjw-mod 7.1 fix4-conservative-pcrel
        self.numFixupsSpecial = len(self.FixupsLayoutSpecial)  # wjw-mod 7.1 fix4-conservative-pcrel

        skipped_total = (
            stats["skipped_no_deref"]
            + stats["skipped_unsupported_size"]
            + stats["skipped_inferred_oob"]
        )

        if skipped_total or stats["recovered_pc_relative"]:
            logging.info(
                "[wjw-fixup] section=%s processed=%d recovered_pc_relative=%d skipped_no_deref=%d skipped_unsupported_size=%d skipped_inferred_oob=%d",
                self.sectionName,
                stats["processed"],
                stats["recovered_pc_relative"],
                stats["skipped_no_deref"],
                stats["skipped_unsupported_size"],
                stats["skipped_inferred_oob"],
            )

    def verifyFixups(self):
        """ Processes fixup verification not to screw up further randomization """
        sn = self.sectionName
        saneFlag = True

        if len(set([FI.offset for FI in self.FixupsLayout])) < self.numFixups:
            logging.warning('\t[%s] There are redundant fixups!' % (sn))
            saneFlag = False

        if sn == C.SEC_TEXT:
            for FI in self.FixupsLayout:
                if FI.type not in C.FIXUP_TYPE:
                    logging.warning('\t[%s] Has unknown type (Fixup#%d): %s' % (sn, FI.idx, C.FIXUP_TYPE[FI.type]))
                    saneFlag = False
                if FI.type == C.FT_D2C or FI.type == C.FT_D2D:
                    logging.warning('\t[%s] Has wrong type (Fixup#%d): %s' % (sn, FI.idx, C.FIXUP_TYPE[FI.type]))
                    saneFlag = False
                if FI.type == C.FT_C2C and not FI.refBB:
                    if FI.parent.parent.parent.srcKind == C.SRC_TYPE_ASSEMBLY:
                        logging.warning("\t[%s] Fixup %d comes from standalone assembly (Obj#%d)!" %
                                        (sn, FI.idx, FI.parent.parent.parent.idx))
                        continue
                    else:
                        logging.warning('\t[%s] Fails to discover the reference BBL (Fixup#%d)' % (sn, FI.idx))
                        saneFlag = False
                if FI.VA < FI.parent.VA:
                    logging.warning('\t[%s] Has wrong Fixup VA: VA(Parent BBL)=0x%04x VS VA(Fixup)=0x%04x'
                                   % (sn, FI.parent.VA, FI.VA))
                    saneFlag = False
                if FI.type != C.FT_C2D and FI.numJTEntries > 0:
                    logging.warning('\t[%s] Refers a jump table from non-C2D type (Fixup#%d)' % (sn, FI.idx))
                    saneFlag = False

        if sn == C.SEC_RODATA or sn == C.SEC_DATA or sn == C.SEC_DATA_REL:
            for FI in self.FixupsLayout:
                if FI.type not in C.FIXUP_TYPE:
                    logging.warning('\t[%s] Has unknown type (Fixup#%d): %s' % (sn, FI.idx, C.FIXUP_TYPE[FI.type]))
                    saneFlag = False
                if FI.type == C.FT_C2C or FI.type == C.FT_C2D:
                    logging.warning('\t[%s] Has wrong type (Fixup#%d): %s' % (sn, FI.idx, C.FIXUP_TYPE[FI.type]))
                    saneFlag = False
                if FI.type == C.FT_D2C and not FI.isRela and not FI.refBB:
                    logging.warning('\t[%s] No legitimate RefBBL (Fixup#%d)' % (sn, FI.idx))
                    saneFlag = False

        return saneFlag

    def getFixups(self):
        """ Return the list of fixup(s) in a layout order """
        return self.FixupsLayout

    def getSpecialFixups(self):
        """ Return the list of special fixup(s) """
        return self.FixupsLayoutSpecial

    def getOrphanFixups(self):
        """ Return the list of special fixup(s) """
        return self.FixupsLayoutOrphan

    def show(self):
        """ Show the fixup layout in detail """
        logging.info("\tFixups in %s section: %d" % (self.sectionName, self.numFixups))
        for fixup in self.FixupsLayout:
            logging.info(fixup)

class DataLayout():
    def __init__(self, DataLayoutData, constructInfo, bar):
        self.DatalayoutData = DataLayoutData
        self.DataLayout = []

        self.CI = constructInfo

        self._generateDataLayoutList(bar)

    def _generateDataLayoutList(self, bar):
        """ Initialize the datalayout information from metadata """
        for idx in range(len(self.DatalayoutData)):
            DL = unit.DataLayout()

            DL.secName, DL.size, DL.VA = self.DatalayoutData[idx]
            
            self.DataLayout.append(DL)
            bar += 1

    def getDatalayout(self):
        return self.DataLayout



class EssentialInfo():
    def __init__(self, RI):
        """
        Build essential immutable facts from RI:
          Stage 0: pack inputs from RI (layout/fixups/datalayout)
          Stage 1: counters + progress bar
          Stage 2: build layout tree (BasicBlocks)
          Stage 3: build fixups (processFixups)   -- interface unchanged
          Stage 4: build datalayout (processDataLayout) -- interface unchanged
          Stage 5: finalize + sanity
        NOTE:
          - This __init__ MUST NOT change the shape/contract expected by processFixups().
          - Fixup inputs stay as 9-column tuples, and processFixups() remains responsible
            for converting columns -> row tuples via list(zip(*...)).
        """

        # ----------------------------
        # Stage 0: pack inputs (KEEP CONTRACTS)
        # ----------------------------
        binInfo = RI['bin_info']
        objInfo = (RI['obj_size'], RI['obj_func_cnt'])
        funcInfo = (RI['func_size'], RI['func_bb_cnt'])
        bbInfo = (RI['bb_size'], RI['bb_fixup_cnt'], RI['bb_fall_through'])

        # IMPORTANT: Each fixupsX must be a 9-column tuple.
        # Do NOT take only DS_FIXUP_*[0] (that would be just offsets).
        fixupsText      = tuple(RI[k] for k in C.DS_FIXUP_TEXT)
        fixupsRodata    = tuple(RI[k] for k in C.DS_FIXUP_RODATA)
        fixupsData      = tuple(RI[k] for k in C.DS_FIXUP_DATA)
        fixupsDataRel   = tuple(RI[k] for k in C.DS_FIXUP_DATAREL)
        fixupsInitArray = tuple(RI[k] for k in C.DS_FIXUP_INIT_ARR)
        fixupsFiniArray = tuple(RI[k] for k in C.DS_FIXUP_FINI_ARR)
        fixupsGOT       = tuple(RI[k] for k in C.DS_FIXUP_GOT)
        fixupsINIT      = tuple(RI[k] for k in C.DS_FIXUP_INIT)
        fixupsFINI      = tuple(RI[k] for k in C.DS_FIXUP_FINI)
        fixupsPLT       = tuple(RI[k] for k in C.DS_FIXUP_PLT)

        # Datalayout info (keep original contract: passed through to processDataLayout)
        datalayoutINFO  = tuple(RI[k] for k in C.DS_DATALAYOUT_INFO)

        # ----------------------------
        # Stage 1: counts + progress bar (KEEP SEMANTICS)
        # ----------------------------
        layoutInfoCnt = len(RI['obj_size']) + len(RI['func_size']) + len(RI['bb_size'])

        # Keep EXACT semantics as original code (even if some sections are not counted)
        self.fixupInfoCnt = (
            len(RI[C.DS_FIXUP_TEXT[0]]) +
            len(RI[C.DS_FIXUP_RODATA[0]]) +
            len(RI[C.DS_FIXUP_DATA[0]]) +
            len(RI[C.DS_FIXUP_DATAREL[0]]) +
            len(RI[C.DS_FIXUP_INIT_ARR[0]]) +
            len(RI[C.DS_FIXUP_GOT[0]]) +
            len(RI[C.DS_FIXUP_INIT[0]]) +
            len(RI[C.DS_FIXUP_FINI[0]]) +
            len(RI[C.DS_FIXUP_PLT[0]])
        )
        bar = util.ProgressBar(layoutInfoCnt + self.fixupInfoCnt)

        # ----------------------------
        # Stage 2: build layout tree
        # ----------------------------
        self.constructInfo = BasicBlocks(bar, binInfo, objInfo, funcInfo, bbInfo)

        # ----------------------------
        # Stage 3: build fixups (do NOT inline conversions here)
        # ----------------------------
        self.FixupsInText = None
        self.FixupsInRodata = None
        self.FixupsInData = None
        self.FixupsInDataRel = None
        self.FixupsInInitArray = None
        self.FixupsInEhframe = None
        self.FixupsInGOT = None
        self.FixupsInINIT = None
        self.FixupsInFINI = None
        self.FixupsInPLT = None

        # IMPORTANT: processFixups owns the columns->rows conversion (list(zip(*...)))
        self.processFixups(
            bar, RI,
            fixupsText, fixupsRodata, fixupsData, fixupsDataRel,
            fixupsInitArray, fixupsFiniArray,
            fixupsGOT, fixupsINIT, fixupsFINI, fixupsPLT
        )

        # ----------------------------
        # Stage 4: build datalayout
        # ----------------------------
        self.DatalayoutInfo = None
        self.processDataLayout(bar, RI, datalayoutINFO)

        # ----------------------------
        # Stage 5: finalize + sanity
        # ----------------------------
        bar.finish()
        self.__sanityCheck(RI, self.constructInfo)

    def processDataLayout(self, bar, RI, datalayoutINFO):
        if len(RI[C.DS_DATALAYOUT_INFO[0]]) > 0:
            self.DatalayoutInfo = DataLayout(list(zip(*datalayoutINFO)), self.constructInfo, bar)

    def processFixups(self, bar, RI,
                  fixupsText, fixupsRodata, fixupsData, fixupsDataRel,
                  fixupsInitArray, fixupsFiniArray,
                  fixupsGOT, fixupsINIT, fixupsFINI, fixupsPLT):
        """
        Structure-only refactor of fixup construction.
        Semantics are IDENTICAL to the original implementation.

        Pipeline:
        Phase 1: build Fixups objects per section (original behavior)
        Phase 2: (reserved) post processing hook
        """

        # -------- Phase 1: build fixups per section (IDENTICAL semantics) --------
        self._build_fixups_by_section(bar, RI,
                                    fixupsText, fixupsRodata, fixupsData, fixupsDataRel,
                                    fixupsInitArray, fixupsFiniArray,
                                    fixupsGOT, fixupsINIT, fixupsFINI, fixupsPLT)

        # -------- Phase 2: post processing hook (NO-OP for now) --------
        self._postprocess_fixups()

    def _build_fixups_by_section(self, bar, RI,
                             fixupsText, fixupsRodata, fixupsData, fixupsDataRel,
                             fixupsInitArray, fixupsFiniArray,
                             fixupsGOT, fixupsINIT, fixupsFINI, fixupsPLT):
        """
        EXACT copy of the original processFixups body.
        DO NOT change logic here.
        """

        # === 以下内容：从你原来的 processFixups 直接复制 ===

        if len(RI[C.DS_FIXUP_TEXT[0]]) > 0:
            self.FixupsInText = Fixups(list(zip(*fixupsText)), self.constructInfo, C.SEC_TEXT, bar)

        if len(RI[C.DS_FIXUP_RODATA[0]]) > 0:
            self.FixupsInRodata = Fixups(list(zip(*fixupsRodata)), self.constructInfo, C.SEC_RODATA, bar)

        if len(RI[C.DS_FIXUP_DATA[0]]) > 0:
            self.FixupsInData = Fixups(list(zip(*fixupsData)), self.constructInfo, C.SEC_DATA, bar)

        if len(RI[C.DS_FIXUP_DATAREL[0]]) > 0:
            self.FixupsInDataRel = Fixups(list(zip(*fixupsDataRel)), self.constructInfo, C.SEC_DATA_REL, bar)

        if len(RI[C.DS_FIXUP_INIT_ARR[0]]) > 0:
            self.FixupsInInitArray = Fixups(list(zip(*fixupsInitArray)), self.constructInfo, C.SEC_INIT_ARR, bar)

        if len(RI[C.DS_FIXUP_FINI_ARR[0]]) > 0:
            self.FixupsInFiniArray = Fixups(list(zip(*fixupsFiniArray)), self.constructInfo, C.SEC_FINI_ARR, bar)

        if len(RI[C.DS_FIXUP_GOT[0]]) > 0:
            self.FixupsInGOT = Fixups(list(zip(*fixupsGOT)), self.constructInfo, C.SEC_GOT, bar)

        if len(RI[C.DS_FIXUP_INIT[0]]) > 0:
            self.FixupsInINIT = Fixups(list(zip(*fixupsINIT)), self.constructInfo, C.SEC_INIT, bar)

        if len(RI[C.DS_FIXUP_FINI[0]]) > 0:
            # NOTE: keep original behavior (zip, not list(zip))
            self.FixupsInFINI = Fixups(zip(*fixupsFINI), self.constructInfo, C.SEC_FINI, bar)

        if len(RI[C.DS_FIXUP_PLT[0]]) > 0:
            self.FixupsInPLT = Fixups(list(zip(*fixupsPLT)), self.constructInfo, C.SEC_PLT, bar)

    def _postprocess_fixups(self):
        """
        Reserved hook for future analyses:
        - kept-BB rules
        - indirect jump / jump table analysis
        - pointer-based validation

        CURRENTLY NO-OP.
        """
        pass



    def __sanityCheck(self, RI, CI):
        """ Check if the provided data makes sense for transformation """
        binPath = RI['bin_info']['bin_path']
        logging.info("Sanity check for %s... " % binPath)

        # Assertion contains a series of significant sanity checks
        assert (os.path.isfile(binPath))
        assert (CI.numObjects > 0 and CI.numFunctions > 0 and CI.numBasicBlocks > 0)
        assert (sum(RI['obj_size']) == sum(RI['func_size']) == sum(RI['bb_size']))
        assert (CI.numObjects     == len(RI['obj_func_cnt']))
        assert (CI.numFunctions   == len(RI['func_bb_cnt']))

        # Failing of the following checks requires further investigation
        # if self.getFixupsText() and not self.FixupsInText.verifyFixups():
        #     logging.critical("\tVerification for Fixups in .text section has been failed!")

        # if self.getFixupsRodata() and not self.FixupsInRodata.verifyFixups():
        #     logging.critical("\tVerification for Fixups in .rodata section has been failed!")

        # if self.getFixupsData() and not self.FixupsInData.verifyFixups():
        #     logging.critical("\tVerification for Fixups in .data section has been failed!")

        # if self.getFixupsDataRel() and not self.FixupsInDataRel.verifyFixups():
        #     logging.critical("\tVerification for Fixups in .data.rel section has been failed!")

        # if self.getFixupsGOT() and not self.FixupsInGOT.verifyFixups():
        #     logging.critical("\tVerification for Fixups in .got section has been failed!")

        # if self.getFixupsINIT() and not self.FixupsInINIT.verifyFixups():
        #     logging.critical("\tVerification for Fixups in .init section has been failed!")

        # if self.getFixupsFINI() and not self.FixupsInFINI.verifyFixups():
        #     logging.critical("\tVerification for Fixups in .fini section has been failed!")

        # if self.getFixupsPLT() and not self.FixupsInPLT.verifyFixups():
        #     logging.critical("\tVerification for Fixups in .plt section has been failed!")

        logging.info("\tAll sanity checks have been PASSED!!")

    def getInfo(self):
        """ Return the instance of this class """
        return self.constructInfo

    def getDataLayoutData(self):
        return self.DatalayoutInfo.getDatalayout() if self.DatalayoutInfo else None

    # Wrapper functions to obtain fixup(s) and to check if a section has any fixup
    def getFixupsText(self):
        """ Return fixup(s) in .text section if any """
        return self.FixupsInText.getFixups() if self.FixupsInText else None

    def getFixupsSpecial(self):
        """ Return special fixup(s) in .text section if any """
        if self.hasFixupsInText() and self.FixupsInText.hasSpecialSection():
            return self.FixupsInText.getSpecialFixups()

    def getFixupsOrphan(self):
        """ Return orphan fixup(s) in .text section if any """
        if self.hasFixupsInText() and self.FixupsInText.hasOrphanFixups():
            return self.FixupsInText.getOrphanFixups()

    def getFixupsRodata(self):
        """ Return fixup(s) in .rodata section if any """
        return self.FixupsInRodata.getFixups() if self.FixupsInRodata else None

    def getFixupsData(self):
        """ Return fixup(s) in .data section if any """
        return self.FixupsInData.getFixups() if self.FixupsInData else None

    def getFixupsDataRel(self):
        """ Return fixup(s) in .data.rel.ro section if any """
        return self.FixupsInDataRel.getFixups() if self.FixupsInDataRel else None

    def getFixupsInitArray(self):
        """ Return fixup(s) in .init_array section if any """
        return self.FixupsInInitArray.getFixups() if self.FixupsInInitArray else None
    
    def getFixupsFiniArray(self):
        """ Return fixup(s) in .fini_array section if any """
        return self.FixupsInFiniArray.getFixups() if self.FixupsInFiniArray else None
    
    def getFixupsGOT(self):
        """ Return fixup(s) in .got section if any"""
        return self.FixupsInGOT.getFixups() if self.FixupsInGOT else None
    
    def getFixupsINIT(self):
        """ Return fixup(s) in .init section if any"""
        return self.FixupsInINIT.getFixups() if self.FixupsInINIT else None
    
    def getFixupsFINI(self):
        """ Return fixup(s) in .fini section if any"""
        return self.FixupsInFINI.getFixups() if self.FixupsInFINI else None
    
    def getFixupsPLT(self):
        """ Return fixup(s) in .plt section if any"""
        return self.FixupsInPLT.getFixups() if self.FixupsInPLT else None

    def hasFixupsInText(self):
        """ Check if .text section has any fixup """
        return True if self.getFixupsText() else False

    def hasFixupsInRodata(self):
        """ Check if .rodata section has any fixup """
        return True if self.getFixupsRodata() else False

    def hasFixupsInData(self):
        """ Check if .data section has any fixup """
        return True if self.getFixupsData() else False

    def hasFixupsInDataRel(self):
        """ Check if .data.rel.ro section has any fixup """
        return True if self.getFixupsDataRel() else False

    def hasFixupsInInitArray(self):
        """ Check if .init_array section has any fixup """
        return True if self.getFixupsInitArray() else False
    
    def hasFixupsInGOT(self):
        """ Check if .got section has any fixup """
        return True if self.getFixupsGOT() else False
    
    def hasFixupsInINIT(self):
        """ Check if .init section has any fixup """
        return True if self.getFixupsINIT() else False
    
    def hasFixupsInFINI(self):
        """ Check if .fini section has any fixup """
        return True if self.getFixupsFINI() else False
    
    def hasFixupsInPLT(self):
        """ Check if .plt section has any fixup """
        return True if self.getFixupsPLT() else False

    def getNumFixups(self, section):
        """ Return the number of fixups for the given section """
        if section == C.SEC_TEXT:
            numFixupsText = self.FixupsInText.numFixups if self.hasFixupsInText() else 0
            numFixupsSpecial = self.FixupsInText.numFixupsSpecial \
                if self.hasFixupsInText() and self.FixupsInText.hasSpecialSection() else 0
            return (numFixupsText, numFixupsSpecial)

        if section == C.SEC_RODATA:
            return self.FixupsInRodata.numFixups if self.hasFixupsInRodata() else 0

        if section == C.SEC_DATA:
            return self.FixupsInData.numFixups if self.hasFixupsInData() else 0

        if section == C.SEC_DATA_REL:
            return self.FixupsInDataRel.numFixups if self.hasFixupsInDataRel() else 0

        if section == C.SEC_INIT_ARR:
            return self.FixupsInInitArray.numFixups if self.hasFixupsInInitArray() else 0
        
        if section == C.SEC_GOT:
            return self.FixupsInGOT.numFixups if self.hasFixupsInGOT() else 0
        
        if section == C.SEC_INIT:
            return self.FixupsInINIT.numFixups if self.hasFixupsInINIT() else 0
        
        if section == C.SEC_FINI:
            return self.FixupsInFINI.numFixups if self.hasFixupsInFINI() else 0
        
        if section == C.SEC_PLT:
            return self.FixupsInPLT.numFixups if self.hasFixupsInPLT() else 0

    def show(self, showlevel=1):
        """ Show the reconstructed layout (obj, fun, and bbl) in detail """
        logging.info('Reconstructed binary information from the metadata...')
        if showlevel > 0:
            for obj in self.constructInfo.getBinary().Objects:
                logging.info(obj)
                if showlevel > 1:
                    for fn in obj.Functions:
                        logging.info(fn)
                        if showlevel > 2:
                            for bbl in fn.BasicBlocks:
                                logging.info(bbl)
                                if showlevel > 3:
                                    for fixup in bbl.Fixups:
                                        logging.info(fixup)