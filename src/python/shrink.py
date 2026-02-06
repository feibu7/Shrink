import os, time
import logging
import optparse
import shrinkEngine
import binaryBuilder
import shuffleInfoReader
import util
import constants as C
import report


def transformBinaryImpl(target_path, opts, metaData, granularity, R, hasRandSection=False, showlevel=1, output_path=None, ranges=None):
    """
    
    """
    startTime = time.time()

    #read the metadata from the .rand section in a given binary
    shrinkInfoData = shuffleInfoReader.read(metaData, hasRandSection)
    target = os.path.dirname(target_path) + os.sep + target_path.split(os.sep)[-1]
    shrinkInfoData['bin_info']['bin_path'] = target
    
    R.target = target
    R.granularity = granularity

    # Main transformation process
    logging.info("Building up the layout...")
    RE = shrinkEngine.ShrinkCore(shrinkInfoData, R)   

     # Set the granularity (randomization level): function = 0, basic block = 1
    level = '@FUN' if granularity == 0 else '@BBL'
    logging.info("Performing reordering (%s)...", level)

    showLayout, showRandLayout, showFixups, isSymbolUpdate = opts
    if showLayout:
        RE.show(showlevel)

    RE.deleteTransformation(granularity, ranges)

    # RE.performTransformation(granularity)    

    if showRandLayout:
        RE.showRandLayout()
    if showFixups:
        if RE.FixupsInText:      RE.FixupsInText.show()
        if RE.FixupsInRodata:    RE.FixupsInRodata.show()
        if RE.FixupsInData:      RE.FixupsInData.show()
        if RE.FixupsInDataRel:   RE.FixupsInDataRel.show()
        if RE.FixupsInInitArray: RE.FixupsInInitArray.show()  

    # Rewriting Binary
    logging.info("Instrumenting the binary...")
    BB = binaryBuilder.BinaryBuilder(RE, hasRandSection)
    BB.checkOrigLayout()
    oldBin = shrinkInfoData['bin_info']['bin_path']
    newBin = oldBin + C.NEWBIN_POSTFIX
    BB.instrumentBin(oldBin, newBin, isSymbolUpdate, ranges)

    endTime = time.time()
    R.elapsedTime = endTime - startTime
    # R.showSummary()
    # R.showEntropy()
    logging.info("Total elapsed time: %s", util._show_elapsed(startTime, endTime))  

# def transformBinary(target, opts, R, granularity=0, showlevel=1):
def transformBinary(target, opts, R, showlevel=1, output_path=None, ranges=None):
    """
    Trigger binary instrumentation
    """
    shuffleInfoBin = target
    # dumpRandSecCmd = ' '.join([C.OBJCOPY, C.OBJCOPY_DUMPSEC,
    #                            C.RAND_SECTION + '=' + C.METADATA_PATH, target, C.NULL])
    # os.system(dumpRandSecCmd)

    if os.path.exists(shuffleInfoBin):
        # transformBinaryImpl(target, opts, shuffleInfoBin, granularity, R, hasRandSection=False, showlevel=showlevel)
        transformBinaryImpl(target, opts, shuffleInfoBin, granularity, R, hasRandSection=False, showlevel=showlevel, output_path=output_path, ranges=ranges)
    # elif os.path.exists(C.METADATA_PATH):
    #     transformBinaryImpl(target, opts, C.METADATA_PATH, granularity, R, hasRandSection=True, showlevel=showlevel)
    else:
        logging.info("[No metadata] check out either a .rand section or a separate metadata file (*.shuffle.bin)")


def isValidArgs(args):
    """ Check if arguments are valid to proceed """
    if len(args) == 0:
        parser.error("No input file")
        return False
    if len(args) > 1:
        parser.error("More than one input files")
        return False

    input = args[0]
    if not os.path.exists(input):
        print ("The target file [%s] has not been found!", input)
        return False

    return True

if __name__ == '__main__':
    """
    
    """
    print(C.SHRINKER_LOGO)
    usage = "Usage: %prog [options] <ELF_FilePath>"
    parser = optparse.OptionParser(usage=usage, version=C.VERSION)

    parser.add_option("-o", "--output", dest="output", default=None,
                  help="Output binary path (default: <input>.shrunk)")
    parser.add_option("-g", "--debug", dest="debug", action="store_true", default=False,
                      help="Debugging mode for reordering engine")
    
    (options, args) = parser.parse_args()
    granularity = 1 if options.output else 0

    if isValidArgs(args):
        fp = args[0]
        opts = (False, False, False, options.debug)   # layout/randlayout/fixups/symbol 全关
        # opts = (options.layout, options.randlayout, options.fixups, options.symbol)

        out = options.output or (fp + ".shrunk")

        ranges = [(4195680, 4195712)]

        logPath= fp + C.LOG_POSTFIX
        if os.path.exists(logPath):
            os.remove(logPath)

        if options.debug:
            logging.basicConfig(filename=logPath, level=logging.DEBUG)
        else:
            logging.basicConfig(filename=logPath, level=logging.INFO)

        rootLogger = logging.getLogger()
        consoleHandler = logging.StreamHandler()
        consoleHandler.setFormatter(util.ColorFormatter())
        rootLogger.addHandler(consoleHandler)

        # showlevel   [1:obj, 2:fun, 3:bbl, 4:fixup]
        # granularity [0:fun, 2:bbl]
        R = report.Report()

        # wjw-change 开始修改这部分逻辑
        transformBinary(fp, opts, R, showlevel=4, output_path=out, ranges=ranges)
        # transformBinary(fp, opts, R, granularity=granularity, showlevel=4) 
        logging.info("Success!! The log has been saved to %s", logPath)    