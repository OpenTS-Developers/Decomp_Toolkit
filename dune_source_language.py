"""Source language and controlled MASM arguments for the checked Dune builders."""
import pathlib,re
SOURCE_SUFFIXES = ('.cpp', '.c', '.asm')
INCLUDE_SUFFIXES = ('.h', '.hh', '.hpp', '.hxx', '.inl', '.inc')
def is_vqalib(source):
    parts = [p.lower() for p in pathlib.PurePath(str(source).replace('\\', '/')).parts]
    return parts[-2:-1] == ['vqalib'] or parts[-3:-1] == ['vqalib', 'code']
def source_tool(source):
    suffix = pathlib.Path(source).suffix.lower()
    if suffix not in SOURCE_SUFFIXES:
        raise ValueError('Unsupported translation unit: ' + str(source))
    return ('tasm' if '/asm/moviecode/' in '/'+str(source).replace('\\','/') else 'ml') if suffix == '.asm' else ('cl6' if is_vqalib(source) else 'cl')
def check_asm_flags(flags):
    for flag in flags:
        if (not re.fullmatch(r'/D[A-Za-z_][A-Za-z0-9_]*(?:=[A-Za-z0-9_+*/().<>=:-]+)?', flag)
                and flag not in ('/Zm','/Zp1','/Zp2','/Zp4','/Zp8','/Zp16','/W0','/W1','/W2','/W3','/WX')):
            raise ValueError('Unsupported MASM candidate flag; output, inputs, ABI and COFF options are controlled: ' + flag)
def asm_arguments(relative, obj, source_root, *, vqa=False, extra=()):
    relative = pathlib.Path(relative)
    root = pathlib.Path(source_root).resolve()
    source = (root / relative).resolve()
    if relative.is_absolute() or not source.is_relative_to((root/'code').resolve()):
        raise ValueError('MASM source must stay in the captured code tree')
    check_asm_flags(extra)
    from dune_nmake import vqalib_source
    includes = list(dict.fromkeys((source.parent, root/'code', (root/vqalib_source(root)).resolve())))
    flags = ['/nologo','/coff','/Cp','/X']
    flags += ['/I'+str(path) for path in includes]
    flags += ['/DWIN32','/DNDEBUG']
    flags += ['/D_MBCS','/D_LIB'] if vqa else ['/D_WINDOWS','/DD2K']
    # Microsoft documents /Fo as placement-sensitive: it must precede /c.
    return flags + list(extra) + ['/Fo'+str(obj),'/c',str(relative)]
def checked_object_paths(sources):
    seen = {}
    for source in sources:
        key = pathlib.PurePosixPath(str(source).replace('\\','/')).with_suffix('.obj').as_posix().casefold()
        if key in seen and str(seen[key]) != str(source):
            raise ValueError('Translation units would overwrite the same object: ' + str(seen[key]) + ' and ' + str(source))
        seen[key] = source
