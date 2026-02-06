from distutils import spawn

def enum(*seq, **named):
    enums = dict(zip(seq, range(len(seq))), **named)
    return type('Enum', (), enums)

Formats = enum('CHAR', 'UCHAR', 'SHORT', 'USHORT',
               'INT', 'UINT', 'LONG', 'ULONG',
               'INVALID')
Sizes = {
    Formats.CHAR: 1,
    Formats.UCHAR: 1,
    Formats.SHORT: 2,
    Formats.USHORT: 2,
    Formats.INT: 4,
    Formats.UINT: 4,
    Formats.LONG: 8,
    Formats.ULONG: 8,
}


VERSION = '0.1'
METADATA_PATH = '/tmp/metadata.tmp.gz'
NEWBIN_POSTFIX = '_shuffled'
METADATA_POSTFIX = '.shuffle.bin'
METADESC_POSTFIX = '.meta.txt'
LOG_POSTFIX = '.log'
RAND_SECTION = '.rand'

OBJCOPY = spawn.find_executable("objcopy")
OBJCOPY_DUMPSEC = '--dump-section'
OBJCOPY_RMSEC   = '--remove-section'
NULL = '2> /dev/null'

# ELF Section names
SEC_TEXT      = '.text'
SEC_RODATA    = '.rodata'
SEC_DATA      = '.data'
SEC_DATA_REL  = '.data.rel.ro'
SEC_INIT_ARR  = '.init_array'
SEC_FINI_ARR  = '.fini_array'
SEC_TM_CLONE  = '.tm_clone_table'
SEC_BSS       = '.bss'
SEC_REL_DYN   = '.rela.dyn'
SEC_REL_PLT   = '.rela.plt'
SEC_DYNSYM    = '.dynsym'
SEC_EH_FRAME  = '.eh_frame'
SEC_EH_FR_HDR = '.eh_frame_hdr'
SEC_SYMTAB    = '.symtab'
SEC_DEBUG_INFO= '.debug_info'
SEC_GOT       = '.got'
SEC_INIT      = '.init'
SEC_FINI      = '.fini'
SEC_PLT       = '.plt'
SEC_RAND      = '.rand'

# Type definitions
BBL_TYPE   = {0: "BBL", 1: "FUN", 2: "OBJ"}
FIXUP_TYPE = {0: "C2C", 1: "C2D", 2: "D2C", 3: "D2D", 4: "NewSectionStart", 5: 'Special'}
SRC_TYPE   = {0: "C/C++", 1: "Inline Assembly", 2:"Standalone Assembly"}

SRC_TYPE_C, SRC_TYPE_INLINE, SRC_TYPE_ASSEMBLY = 0, 1, 2
FT_C2C, FT_C2D, FT_D2C, FT_D2D = 0, 1, 2, 3
FT_NewSec  = 4 # Fixup Type that new section begins
FT_Special = 5 # {".text.unlikely", ".text.exit", ".text.startup", ".text.hot"} section

DS_FIXUP_TEXT = ['fixup_offset', 'fixup_type', 'fixup_base_bbl_sym', 'fixup_base_section', 
                 'fixup_target_bbl_sym', 'fixup_target_section', 'fixup_section', 'fixup_add',
                 'fixup_step']

DS_FIXUP_RODATA = ['fixup_offset_ro', 'fixup_type_ro', 'fixup_base_bbl_sym_ro', 'fixup_base_section_ro', 
                   'fixup_target_bbl_sym_ro', 'fixup_target_section_ro', 'fixup_section_ro', 'fixup_add_ro',
                   'fixup_step_ro']

DS_FIXUP_DATA = ['fixup_offset_data', 'fixup_type_data', 'fixup_base_bbl_sym_data', 'fixup_base_section_data', 
                 'fixup_target_bbl_sym_data', 'fixup_target_section_data', 'fixup_section_data', 'fixup_add_data',
                 'fixup_step_data']


DS_FIXUP_DATAREL = ['fixup_offset_datarel', 'fixup_type_datarel', 'fixup_base_bbl_sym_datarel', 'fixup_base_section_datarel', 
                    'fixup_target_bbl_sym_datarel', 'fixup_target_section_datarel', 'fixup_section_datarel', 'fixup_add_datarel',
                    'fixup_step_datarel']

DS_FIXUP_INIT_ARR = ['fixup_offset_initarray', 'fixup_type_initarray', 'fixup_base_bbl_sym_initarray', 'fixup_base_section_initarray', 
                     'fixup_target_bbl_sym_initarray', 'fixup_target_section_initarray', 'fixup_section_initarray', 'fixup_add_initarray',
                     'fixup_step_initarray']

DS_FIXUP_FINI_ARR = ['fixup_offset_finiarray', 'fixup_type_finiarray', 'fixup_base_bbl_sym_finiarray', 'fixup_base_section_finiarray', 
                     'fixup_target_bbl_sym_finiarray', 'fixup_target_section_finiarray', 'fixup_section_finiarray', 'fixup_add_finiarray',
                     'fixup_step_finiarray']

DS_FIXUP_GOT = ['fixup_offset_got', 'fixup_type_got', 'fixup_base_bbl_sym_got', 'fixup_base_section_got', 
                'fixup_target_bbl_sym_got', 'fixup_target_section_got', 'fixup_section_got', 'fixup_add_got',
                'fixup_step_got']

DS_FIXUP_INIT = ['fixup_offset_init', 'fixup_type_init', 'fixup_base_bbl_sym_init', 'fixup_base_section_init', 
                 'fixup_target_bbl_sym_init', 'fixup_target_section_init', 'fixup_section_init', 'fixup_add_init',
                 'fixup_step_init']

DS_FIXUP_FINI = ['fixup_offset_fini', 'fixup_type_fini', 'fixup_base_bbl_sym_fini', 'fixup_base_section_fini', 
                 'fixup_target_bbl_sym_fini', 'fixup_target_section_fini', 'fixup_section_fini', 'fixup_add_fini',
                 'fixup_step_fini']

DS_FIXUP_PLT = ['fixup_offset_plt', 'fixup_type_plt', 'fixup_base_bbl_sym_plt', 'fixup_base_section_plt', 
                 'fixup_target_bbl_sym_plt', 'fixup_target_section_plt', 'fixup_section_plt', 'fixup_add_plt',
                 'fixup_step_plt']

DS_DATALAYOUT_INFO = ['datalayout_secN', 'datalayout_data_size', 'datalayout_offset']

SHRINKER_LOGO = """
  ____  _   _ ____  ___ _   _ _  _______ ____  
 / ___|| | | |  _ \|_ _| \\ | | |/ / ____|  _ \\ 
 \\___ \\| |_| | |_) || ||  \\| | ' /|  _| | |_) |
  ___) |  _  |  _ < | || |\\  | . \\| |___|  _ < 
 |____/|_| |_|_| \\_\\___|_| \\_|_|\\_\\_____|_| \\_\\

 Semantic-aware Binary Shrinking & Rewriting Framework

 Inspired by:
  - Compiler-assisted Code Randomization (IEEE S&P 2018)
  - PointerScope: Understanding Pointer Patching for Code Transformation
"""

# ELF x86-64 relocation types (AMD64 ABI)
R_X86_64_NONE       = 0
R_X86_64_64         = 1
R_X86_64_PC32       = 2
R_X86_64_GOT32      = 3
R_X86_64_PLT32      = 4
R_X86_64_COPY       = 5
R_X86_64_GLOB_DAT   = 6
R_X86_64_JUMP_SLOT  = 7
R_X86_64_RELATIVE   = 8
R_X86_64_GOTPCREL   = 9
R_X86_64_32         = 10
R_X86_64_32S        = 11
R_X86_64_IRELATIVE  = 0x25