import logging
import gzip

import shuffleInfo_pb2
import constants as C
import elfParser
import reader  # 测试


# ----------------------------
# Helpers (behavior-preserving)
# ----------------------------

def _dump_fixups(F, section, fixups_bag):
    """
    把 protobuf 里的 FixupTuple 序列展平成 tuple 列表。

    注意：section 参数在原始代码里没用，但为保持兼容性保留。
    """
    if len(F) > 0:
        for i in range(len(F)):
            fixup_entry = (
                F[i].offset,
                F[i].type,
                F[i].base_bbl_sym,
                F[i].base_section,
                F[i].target_bbl_sym,
                F[i].target_section,
                F[i].section,
                F[i].add,
                F[i].step,
            )
            fixups_bag.append(fixup_entry)


def _get_dataset_column(rows, kind):
    """
    原逻辑：__getDataSet(fixups, kind)
    """
    if len(rows) > 0:
        cols = list(zip(*rows))
        return list(cols[kind]) if cols else []
    return []


def _collect_dataset(dataset, DS_FIXUP, rows):
    """
    原逻辑：_collectDataSet(DS_FIXUP, fixups)
    """
    for i, DS in enumerate(DS_FIXUP):
        dataset[DS] = _get_dataset_column(rows, i)


# def _compute_bb_fixup_cnt(obj_rand_offset, bbl_sz, fixups_text):
#     """
#     原逻辑完全等价（线性 bb_bounds + 线性查找）。
#     返回 FixupCnts list。
#     """
#     text_start = obj_rand_offset
#     text_end = text_start + sum(bbl_sz)

#     bb_bounds = []
#     cur = text_start
#     for sz in bbl_sz:
#         bb_bounds.append((cur, cur + sz))
#         cur += sz

#     FixupCnts = [0] * len(bbl_sz)

#     for (off, _, _, _, _, _, _, _, _) in fixups_text:
#         if off < text_start or off >= text_end:
#             continue

#         for bb_idx, (bb_s, bb_e) in enumerate(bb_bounds):
#             if bb_s <= off < bb_e:
#                 FixupCnts[bb_idx] += 1
#                 break

#     return FixupCnts

def _compute_bb_fixup_cnt(obj_rand_offset, bbl_sz, fixups_text):
    from bisect import bisect_right

    if not bbl_sz:
        return []

    text_start = obj_rand_offset
    text_end = text_start + sum(bbl_sz)

    intervals = []
    cur = text_start

    for bb_idx, sz in enumerate(bbl_sz):
        bb_s = cur
        bb_e = cur + sz

        if sz > 0:
            intervals.append((bb_s, bb_e, bb_idx))

        cur = bb_e

    FixupCnts = [0] * len(bbl_sz)

    if not intervals:
        return FixupCnts

    starts = [x[0] for x in intervals]

    for (off, _, _, _, _, _, _, _, _) in fixups_text:
        if off < text_start or off >= text_end:
            continue

        interval_idx = bisect_right(starts, off) - 1

        if interval_idx < 0:
            continue

        bb_s, bb_e, bb_idx = intervals[interval_idx]

        if bb_s <= off < bb_e:
            FixupCnts[bb_idx] += 1

    return FixupCnts


# ----------------------------
# Public API (keep signatures)
# ----------------------------

def deserializeInfo(ri):
    """
    Deserialize the metadata from compiler/linker into a shrink-friendly structure.

    :param ri: ReorderInfo protobuf object
    :return: dataset dict with sections, chunks, and fixups
    """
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
    for idx in range(len(bblLayout)):
        sz = bblLayout[idx].bb_size
        type = bblLayout[idx].type
        canFallThrough = bblLayout[idx].bb_fallthrough

        bbl_sz.append(sz)

        fsz += sz
        osz += sz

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

    # 原始代码的“无 type==1 时的调整逻辑”保持不变
    if len([bblLayout[x].type for x in range(len(bblLayout)) if bblLayout[x].type == 1]) == 0:
        assert (len(objLayout) == len(obj_sz))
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
            start = j + 1

        adjustedLayout.append(sum(objLayout[start:]))
        adjustedSz.append(sum(obj_sz[start:]))
        objLayout, obj_sz = adjustedLayout, adjustedSz

    # bin_info
    dataset['bin_info'] = {}
    dataset['bin_info']['shrinkObjStartFromText'] = obj.rand_obj_offset
    # dataset['bin_info']['shrinkedObjSize'] = obj_sz[0]
    dataset['bin_info']['shrinkedObjSize'] = sum(obj_sz) # wjw-mod-6.18

    # layout info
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

    # fixups collect
    fixupsText, fixupsRodata, fixupsData, fixupsDataRel, fixupsInitArray, fixupsFiniArray = [], [], [], [], [], []
    fixupsGot, fixupsInit, fixupsFini, fixupsPlt = [], [], [], []

    for fi in range(len(fixups)):
        _dump_fixups(fixups[fi].text, C.SEC_TEXT, fixupsText)
        _dump_fixups(fixups[fi].rodata, C.SEC_RODATA, fixupsRodata)
        _dump_fixups(fixups[fi].data, C.SEC_DATA, fixupsData)
        _dump_fixups(fixups[fi].datarel, C.SEC_DATA_REL, fixupsDataRel)
        _dump_fixups(fixups[fi].initarray, C.SEC_INIT_ARR, fixupsInitArray)
        _dump_fixups(fixups[fi].finiarray, C.SEC_FINI_ARR, fixupsFiniArray)
        _dump_fixups(fixups[fi].got, C.SEC_GOT, fixupsGot)
        _dump_fixups(fixups[fi].init, C.SEC_INIT, fixupsInit)
        _dump_fixups(fixups[fi].fini, C.SEC_FINI, fixupsFini)
        _dump_fixups(fixups[fi].plt, C.SEC_PLT, fixupsPlt)

    _collect_dataset(dataset, C.DS_FIXUP_TEXT, fixupsText)
    _collect_dataset(dataset, C.DS_FIXUP_RODATA, fixupsRodata)
    _collect_dataset(dataset, C.DS_FIXUP_DATA, fixupsData)
    _collect_dataset(dataset, C.DS_FIXUP_DATAREL, fixupsDataRel)
    _collect_dataset(dataset, C.DS_FIXUP_INIT_ARR, fixupsInitArray)
    _collect_dataset(dataset, C.DS_FIXUP_FINI_ARR, fixupsFiniArray)
    _collect_dataset(dataset, C.DS_FIXUP_GOT, fixupsGot)
    _collect_dataset(dataset, C.DS_FIXUP_INIT, fixupsInit)
    _collect_dataset(dataset, C.DS_FIXUP_FINI, fixupsFini)
    _collect_dataset(dataset, C.DS_FIXUP_PLT, fixupsPlt)

    # bb_fixup_cnt（保持原始算法：线性范围 + 线性查找）
    dataset['bb_fixup_cnt'] = _compute_bb_fixup_cnt(
        obj_rand_offset=obj.rand_obj_offset,
        bbl_sz=bbl_sz,
        fixups_text=fixupsText,
    )

    # datalayout
    datalayout_info = []
    for fi in range(len(dataLayout)):
        for d in dataLayout[fi].binary_datalayout:
            datalayout_info.append((
                d.section,
                d.data_size,
                d.offset,
            ))
    _collect_dataset(dataset, C.DS_DATALAYOUT_INFO, datalayout_info)

    return dataset


def read(metaData, hasRandSection):
    """
    Deserialize the metadata for randomization in google protobuf format.
    """
    elf = elfParser.ELFParser(metaData)
    if ".rand" not in elf.section_offset:
        raise RuntimeError(f"cannot find .rand section in {metaData}")

    randStart, randSize = elf.section_offset[".rand"]
    with open(metaData, "rb") as fr:
        fr.seek(randStart, 0)
        randBytes = fr.read(randSize)

    randInfo = shuffleInfo_pb2.ReorderInfo()
    if hasRandSection:
        try:
            # NOTE: 行为保持：只捕获 IOError（即使 gzip.decompress 更常抛 OSError）
            decompressed = gzip.decompress(randBytes)
            randInfo.ParseFromString(decompressed)
        except IOError:
            print("Found a .rand section but not gzipped. Check out the linker")
    else:
        randInfo.ParseFromString(randBytes)

    # dump .rand section（保持调用顺序与副作用）
    reader.readOnly(randInfo, randInfo.bin.rand_obj_offset, elf)
    return deserializeInfo(randInfo)
