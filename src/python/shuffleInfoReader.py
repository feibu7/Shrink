import os, sys
import logging
import gzip
import shuffleInfo_pb2
import constants as C
import elfParser
import reader # 测试

def deserializeInfo(ri):
    """
    Deserialize the metadata from compiler/linker into a shrink-friendly structure.
    
    :param ri: ReorderInfo protobuf object
    :return: dataset dict with sections, chunks, and fixups
    """
    def dumpFixups(F, section, fixupsBag):
        """
        :param F: Fixups from ReorderInfo binary
        :param section: Could be either .text, .rodata or .data
        :param fixupsBag: list() of all fixupInfo attributes
        :return:
        """
        if len(F) > 0:
            '''
            
            '''
            for i in range(len(F)):
                fixupEntry = (F[i].offset, F[i].type, F[i].base_bbl_sym, F[i].base_section, F[i].target_bbl_sym, F[i].target_section,
                              F[i].section, F[i].add, F[i].step)
                fixupsBag.append(fixupEntry)

    dataset = dict()
    obj = ri.bin
    bblLayout = ri.layout 
    fixups = ri.fixup
    dataLayout = ri.datalayout

    obj_sz, fn_sz, bbl_sz = [], [], []
    objLayout, funLayout = [], [] 
    canFallThroughs = []

    fsz, osz = 0, 0
    bid, fid, oid = 0, 0, 0
    bb_ctr, fn_ctr = 0, 0 

    # Expand the BBL layout to binary, object, function and basic blocks
    # It feeds the EssentialInfo to construct a single hierarchical tree structure
    # Entries of each layer constitute a doubly linked list structure
    for idx in range(len(bblLayout)):
        '''
            message LayoutInfo {
            optional uint32 bb_size = 1;          // UPDATE AT LINKTIME WITH OBJ ALIGNMENTs
                                                // All alignments between fn/bbl are included here
            optional uint32 type = 2;             // Represents the end of [BBL 0|FUN 1|OBJ 2] 
            optional bool   bb_fallthrough = 3;
            optional uint32 section = 4;     // section identifier for c++ mutiple sections
            optional uint32 src_type = 5;             // [generalSource(=0) | hasInlineAssembly(=1) | standaloneAssembly(=2)]
            optional string info = 6;
        }
        '''
        sz = bblLayout[idx].bb_size
        type = bblLayout[idx].type
        
        canFallThrough = bblLayout[idx].bb_fallthrough

        bbl_sz.append(sz) # basic block size record

        fsz += sz # function size record
        osz += sz # obj size record

        bb_ctr += 1
        bid += 1

        canFallThroughs.append(canFallThrough)

        if type >= 1:
            fn_sz.append(fsz)
            funLayout.append(bb_ctr)
            fn_ctr += 1
            bid = 0
            fid += 1
            fsz, bb_ctr = 0, 0

        if type == 2:
            obj_sz.append(osz)
            objLayout.append(fn_ctr)
            fid = 0
            oid += 1
            osz, fn_ctr = 0, 0

    if len([bblLayout[x].type for x in range(len(bblLayout)) if bblLayout[x].type == 1]) == 0:
        assert(len(objLayout) == len(obj_sz))
        idxes = list()
        for i in range(len(objLayout)):
            if objLayout[i] > 1:
                idxes.append(i)

        adjustedLayout = list()
        adjustedSz = list()
        start = 0
        for j in idxes:
            adjustedLayout.append(sum(objLayout[start:j]))
            adjustedLayout.append(objLayout[j])
            adjustedSz.append(sum(obj_sz[start:j]))
            adjustedSz.append(obj_sz[j])
            start =  j + 1
        
        adjustedLayout.append(sum(objLayout[start:]))
        adjustedSz.append(sum(obj_sz[start:]))
        objLayout, obj_sz = adjustedLayout, adjustedSz

    '''
    message BinaryInfo {
      optional uint64 rand_obj_offset = 1;  // PLACEHOLDER FOR LINKER
    }
    '''
    dataset['bin_info'] = {}
    dataset['bin_info']['shrinkObjStartFromText'] = obj.rand_obj_offset #实际上这里代表的是编译的源码的汇编代码的起始偏移，对应text段
    dataset['bin_info']['reorderedObjSize'] = obj_sz[0]

    # The info for Objects and Functions is derived from LayoutInfo
    dataset['obj_size'] = obj_sz
    dataset['obj_func_cnt'] = objLayout
    dataset['func_size'] = fn_sz
    dataset['func_bb_cnt'] = funLayout
    dataset['bb_size'] = bbl_sz
    dataset['bb_fall_through'] = canFallThroughs

    assert (sum(obj_sz) == sum(fn_sz) == sum(bbl_sz)), "Does not match objSz, FnSz, and BBLSz!"

    logging.info('Reading the metadata from the .rand section...')
    logging.info('\tOffset to the object  : 0x%02x', obj.rand_obj_offset)
    logging.info('\tTotal Emitted Bytes   : 0x%04x' % sum(obj_sz))
    logging.info('\tNumber of Objects     : %d' % len(obj_sz))
    logging.info('\tNumber of Functions   : %d' % len(fn_sz))
    logging.info('\tNumber of Basic Blocks: %d' % len(bbl_sz))

    '''
    message FixupInfo {
        message FixupTuple {
        optional uint64 offset = 1;         
        optional uint32 type = 2; //0-1base&2-3target->(Out|PC|VALUE|INDEX) 4->isRela 5->is_new_section 6->isJump 7->isRAND 8->isRELOC [16:31]->reloc_type
                                    //0->is_new_section 1->isJump 2->isRAND 3->isRELOC [8:23]->reloc_type
        optional uint64 base_bbl_sym = 3;
        optional uint32 base_section = 4;
        optional uint64 target_bbl_sym = 5;
        optional uint32 target_section = 6;
        optional uint32 section = 7;
            optional int64  add = 8;
        optional uint32 step = 9;
        optional string info = 10;
        }
        repeated FixupTuple text = 1;
        repeated FixupTuple rodata = 2;
        repeated FixupTuple data = 3;
        repeated FixupTuple datarel = 4;
        repeated FixupTuple initarray = 5;
        repeated FixupTuple got = 6;
        repeated FixupTuple init = 7;
        repeated FixupTuple fini = 8;
        repeated FixupTuple plt = 9;
    }
    '''    

    # Fixups in .text has to point its parent BBL, which consist of leaves in the tree
    fixupsText, fixupsRodata, fixupsData, fixupsDataRel, fixupsInitArray, fixupsFiniArray = [], [], [], [], [], []
    fixupsGot, fixupsInit, fixupsFini, fixupsPlt = [], [], [], []   

    for fi in range(len(fixups)):
        dumpFixups(fixups[fi].text, C.SEC_TEXT, fixupsText)
        dumpFixups(fixups[fi].rodata, C.SEC_RODATA, fixupsRodata)
        dumpFixups(fixups[fi].data, C.SEC_DATA, fixupsData)
        dumpFixups(fixups[fi].datarel, C.SEC_DATA_REL, fixupsDataRel)
        dumpFixups(fixups[fi].initarray, C.SEC_INIT_ARR, fixupsInitArray) 
        dumpFixups(fixups[fi].finiarray, C.SEC_FINI_ARR, fixupsFiniArray) 
        dumpFixups(fixups[fi].got, C.SEC_GOT, fixupsGot)
        dumpFixups(fixups[fi].init, C.SEC_INIT, fixupsInit)
        dumpFixups(fixups[fi].fini, C.SEC_FINI, fixupsFini)
        dumpFixups(fixups[fi].plt, C.SEC_PLT, fixupsPlt) 

    def __getDataSet(fixups, kind):
        if len(fixups) > 0:
            # return list(zip(*fixups)[kind])
            cols = list(zip(*fixups))
            return list(cols[kind]) if cols else []
        else:
            return []
        
    def _collectDataSet(DS_FIXUP, fixups):
        for i, DS in enumerate(DS_FIXUP):
            dataset[DS] = __getDataSet(fixups, i)

    _collectDataSet(C.DS_FIXUP_TEXT, fixupsText)
    _collectDataSet(C.DS_FIXUP_RODATA, fixupsRodata)
    _collectDataSet(C.DS_FIXUP_DATA, fixupsData)
    _collectDataSet(C.DS_FIXUP_DATAREL, fixupsDataRel)
    _collectDataSet(C.DS_FIXUP_INIT_ARR, fixupsInitArray)
    _collectDataSet(C.DS_FIXUP_FINI_ARR, fixupsFiniArray)
    _collectDataSet(C.DS_FIXUP_GOT , fixupsGot)
    _collectDataSet(C.DS_FIXUP_INIT, fixupsInit)
    _collectDataSet(C.DS_FIXUP_FINI, fixupsFini)
    _collectDataSet(C.DS_FIXUP_PLT, fixupsPlt)

    text_start = obj.rand_obj_offset
    text_end = text_start + sum(bbl_sz)

    # 构造每个 BBL 在 .text section 内的 offset 区间
    bb_bounds = []   # [(start, end), ...]
    cur = text_start
    for sz in bbl_sz:
        bb_bounds.append((cur, cur + sz))
        cur += sz

    # 初始化 bb_fixup_cnt
    FixupCnts = [0] * len(bbl_sz)

    # 只用 .text 的 fixup（其它 section 本来就不属于 BBL）
    for (off, _, _, _, _, _, _, _, _) in fixupsText:
        # off 是 fixup 在 .text section 内的 offset
        if off < text_start or off >= text_end:
            # 不属于 compiler-emitted BBL 管理区（如 _start / .plt / .init）
            continue

        # 线性查找即可（BBL 数量通常不大）
        for bb_idx, (bb_s, bb_e) in enumerate(bb_bounds):
            if bb_s <= off < bb_e:
                FixupCnts[bb_idx] += 1
                break

    dataset['bb_fixup_cnt'] = FixupCnts

    '''
    message DataLayoutInfo {
        message DataLayoutTuple{
        optional uint32 data_size = 1;
        optional string section = 2;
        optional uint32 offset = 3;
        }
        repeated DataLayoutTuple binary_datalayout = 1;
    }
    '''
    datalayout_info = []

    for fi in range(len(dataLayout)):                     # dataLayout 是 repeated
        for d in dataLayout[fi].binary_datalayout:        # 每个元素里才有 binary_datalayout
            datalayout_info.append((
                d.section,
                d.data_size,
                d.offset,
            ))
    _collectDataSet(C.DS_DATALAYOUT_INFO, datalayout_info)

    return dataset


def read(metaData, hasRandSection):
    """
    Deserialize the metadata for randomization in google protobuf format
    :param metaData: target file name
    :param isDebug:
    :return:
    """
    elf = elfParser.ELFParser(metaData)
    if ".rand" not in elf.section_offset:
        raise RuntimeError(f"cannot find .rand section in {metaData}")
    
    randStart, randSize = elf.section_offset[".rand"]
    with open(metaData, "rb") as fr:
        fr.seek(randStart, 0)
        randBytes = fr.read(randSize)

    # 解析 protobuf
    randInfo = shuffleInfo_pb2.ReorderInfo()
    if hasRandSection:
        try:
            # randInfo.ParseFromString(gzip.open(metaData, "rb").read())
            # 如果是 gzip 格式，这里会成功；不是 gzip 会抛 OSError/BadGzipFile
            decompressed = gzip.decompress(randBytes)
            randInfo.ParseFromString(decompressed)
        except IOError:
            print("Found a .rand section but not gzipped. Check out the linker")
    else:
        # randInfo.ParseFromString(open(metaData, "rb").read())
        randInfo.ParseFromString(randBytes)

    # dump .rand section
    reader.readOnly(randInfo, randInfo.bin.rand_obj_offset, elf)
    return deserializeInfo(randInfo)

