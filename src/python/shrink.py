# coding=utf-8

import os
import time
import json
import logging
import optparse

import shrinkEngine
import binaryBuilder
import shuffleInfoReader
import util
import constants as C
import report


# ----------------------------
# Range helper
# ----------------------------

def load_ranges_from_json(json_path):
    """
    Load deletion ranges emitted by deletionAnalysis.py.

    Expected format:
    {
      "ranges": [
        {
          "start": "0x400560",
          "end": "0x4005d0",
          "size": "0x70"
        }
      ]
    }

    Return:
      [(0x400560, 0x4005d0), ...]
    """
    with open(json_path, "r") as f:
        data = json.load(f)

    ranges = []

    for item in data.get("ranges", []):
        start = int(item["start"], 0)
        end = int(item["end"], 0)

        if end <= start:
            raise ValueError(
                "Invalid delete range: [0x%x, 0x%x)" % (start, end)
            )

        ranges.append((start, end))

    ranges.sort(key=lambda x: x[0])

    logging.info("Loaded %d delete ranges from %s", len(ranges), json_path)
    for s, e in ranges:
        logging.info("Delete range: [0x%x, 0x%x) size=0x%x", s, e, e - s)

    return ranges


# ----------------------------
# Core pipeline (library-style)
# ----------------------------

def run_shrink_pipeline(
    target_path,
    opts,
    report_obj,
    granularity,
    showlevel=1,
    output_path=None,
    ranges=None,
    hasRandSection=False,
):
    """
    Run the shrink pipeline on a single binary.
    This function contains NO CLI logic.
    """
    start_time = time.time()

    if ranges is None:
        ranges = []

    # Read metadata
    shrinkInfoData = shuffleInfoReader.read(target_path, hasRandSection)
    target = os.path.abspath(target_path)
    shrinkInfoData['bin_info']['bin_path'] = target

    report_obj.target = target
    report_obj.granularity = granularity

    logging.info("Building up the layout...")
    engine = shrinkEngine.ShrinkCore(shrinkInfoData, report_obj)

    level = '@FUN' if granularity == 0 else '@BBL'
    logging.info("Performing transformation (%s)...", level)

    showLayout, showRandLayout, showFixups, isSymbolUpdate = opts

    if showLayout:
        engine.show(showlevel)

    engine.deleteTransformation(granularity, ranges)

    if showRandLayout:
        engine.showRandLayout()

    if showFixups:
        if engine.FixupsInText:
            engine.FixupsInText.show()
        if engine.FixupsInRodata:
            engine.FixupsInRodata.show()
        if engine.FixupsInData:
            engine.FixupsInData.show()
        if engine.FixupsInDataRel:
            engine.FixupsInDataRel.show()
        if engine.FixupsInInitArray:
            engine.FixupsInInitArray.show()

    logging.info("Rewriting the binary...")
    builder = binaryBuilder.BinaryBuilder(engine, hasRandSection)
    builder.checkOrigLayout()

    old_bin = shrinkInfoData['bin_info']['bin_path']
    new_bin = output_path or (old_bin + C.NEWBIN_POSTFIX)

    builder.instrumentBin(old_bin, new_bin, isSymbolUpdate, ranges)

    end_time = time.time()
    report_obj.elapsedTime = end_time - start_time
    logging.info("Total elapsed time: %s",
                 util._show_elapsed(start_time, end_time))

    return new_bin


# ----------------------------
# CLI helpers
# ----------------------------

def isValidArgs(args, parser):
    if len(args) == 0:
        parser.error("No input file")
        return False
    if len(args) > 1:
        parser.error("More than one input file")
        return False
    if not os.path.exists(args[0]):
        logging.error("Input file not found: %s", args[0])
        return False
    return True


def setup_logging(fp, debug):
    logPath = fp + C.LOG_POSTFIX
    if os.path.exists(logPath):
        os.remove(logPath)

    level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(filename=logPath, level=level)

    rootLogger = logging.getLogger()
    consoleHandler = logging.StreamHandler()
    consoleHandler.setFormatter(util.ColorFormatter())
    rootLogger.addHandler(consoleHandler)

    return logPath


# ----------------------------
# Entry point
# ----------------------------

if __name__ == '__main__':
    print(C.SHRINKER_LOGO)

    usage = "Usage: %prog [options] <ELF_FilePath>"
    parser = optparse.OptionParser(usage=usage, version=C.VERSION)

    parser.add_option("-o", "--output", dest="output", default=None,
                      help="Output binary path (default: <input>.shrunk)")

    parser.add_option("-g", "--debug", dest="debug",
                      action="store_true", default=False,
                      help="Debugging mode")

    parser.add_option("--delete-ranges-json", dest="deleteRangesJson",
                      default=None,
                      help="JSON file emitted by deletionAnalysis.py --emit-ranges")

    (options, args) = parser.parse_args()

    if not isValidArgs(args, parser):
        exit(1)

    fp = args[0]
    logPath = setup_logging(fp, options.debug)

    # Load ranges from deletionAnalysis output.
    if options.deleteRangesJson:
        ranges = load_ranges_from_json(options.deleteRangesJson)
    else:
        # No hard-coded range now.
        ranges = []

    # Use BBL granularity when deleting explicit ranges.
    # Keep original behavior otherwise.
    if ranges:
        granularity = 1
    else:
        granularity = 1 if options.output else 0

    opts = (False, False, False, options.debug)

    report_obj = report.Report()

    new_bin = run_shrink_pipeline(
        target_path=fp,
        opts=opts,
        report_obj=report_obj,
        granularity=granularity,
        showlevel=4,
        output_path=options.output,
        ranges=ranges,
        hasRandSection=False,
    )

    logging.info("Success! Output binary saved to %s", new_bin)
    logging.info("Success! Log saved to %s", logPath)