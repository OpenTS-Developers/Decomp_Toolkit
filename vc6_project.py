"""Write a Visual C++ 6 workspace (.dsw) and project (.dsp) for a VC6 game from its build.vc6.toml.

The project lives in local/dsp/<game> and is for browsing, editing and trying things in the IDE; write it again after the file lists change.
`ws build` stays the matching build. Paths are relative, and the headers, libraries and ML come from the workspace toolchain."""
import os
import re
import shutil
from pathlib import Path

import native_nmake
import vc6_build
import ws_paths
import ws_toolchain

CONFIG = 'Win32 Release'
HEADERS = ('.h', '.hh', '.hpp', '.inc')


class Project:
    def __init__(self, game):
        self.game = game
        self.folder = ws_paths.LOCAL / 'dsp' / game
        self.source = ws_paths.source(game)
        description = self.source.parent / 'build.vc6.toml'
        if not description.is_file():
            raise SystemExit('ws dsp writes Visual C++ 6 projects; ' + game + ' needs other compilers too')
        self.spec = vc6_build.read_description(description, ws_paths.game(game))
        self.environment = ws_toolchain.environment(game, tool='cl')

    def path(self, file):
        return os.path.relpath(file, self.folder).replace('/', '\\')

    def tool(self, name):
        found = shutil.which(name, path=self.environment['PATH'])
        if not found:
            raise SystemExit('The toolchain has no ' + name)
        return self.path(found)

    def file(self, path, settings=()):
        lines = ['# Begin Source File', '', 'SOURCE=' + self.path(path)]
        if path.suffix.lower() == '.asm':
            flags = ' '.join(self.spec['asm_flags'])
            lines += ['# Begin Custom Build', 'IntDir=.\\Release', 'InputPath=' + self.path(path), 'InputName=' + path.stem, '',
                      '"$(IntDir)\\$(InputName).obj" : $(SOURCE) "$(INTDIR)" "$(OUTDIR)"',
                      f'\t"{self.tool("ml.exe")}" /nologo {flags} /Fo"$(IntDir)\\$(InputName).obj" "$(InputPath)"', '', '# End Custom Build']
        return lines + list(settings) + ['# End Source File']

    def group(self, name, files, settings=lambda path: ()):
        lines = [f'# Begin Group "{name}"', '', '# PROP Default_Filter ""']
        for path in files:
            if not path.is_file():
                raise SystemExit('Missing build input: ' + str(path))
            lines += self.file(path, settings(path))
        return lines + ['# End Group']

    def groups(self):
        """The filters. The IDE links the C++ filter by filter, then the resources, then the assembly filter by filter."""
        spec = self.spec
        audio = [n for n in spec['game'] if n.startswith('audio/')]
        rest = [n for n in spec['game'] if not n.startswith('audio/')] + spec['assembly']
        lines = self.group('Audio', [self.source / n for n in audio]) if audio else []
        lines += self.group('Source', [self.source / n for n in rest])

        added = [f for f in spec['vqa_flags'] if f not in spec['game_flags']]
        removed = [f for f in spec['game_flags'] if f not in spec['vqa_flags']]
        # Red Alert 2 has another audio.cpp, so the VQA objects get a folder of their own.
        settings = ['# PROP Intermediate_Dir "Release\\vqa"']
        settings += ['# ADD CPP ' + options(added)] if added else []
        settings += ['# SUBTRACT CPP ' + options(removed)] if removed else []
        for name, group in (('VQA', 'vqa'), ('VQM', 'vqm')):
            folder = vc6_build.LIBRARY[group][0]
            lines += self.group(name, [folder / n for n in spec[group]], lambda path: settings if path.suffix == '.cpp' else ())
        lines += self.group('Resource', [self.source / spec['resource']])

        headers = [p for p in self.source.rglob('*') if p.suffix.lower() in HEADERS]
        headers += [p for folder, _ in vc6_build.LIBRARY.values() for p in folder.iterdir() if p.suffix.lower() in HEADERS]
        return lines + self.group('Headers', sorted(headers, key=lambda p: p.name.lower()))

    def import_libraries(self):
        names = []
        for name in self.spec.get('import_libraries', []):
            definition = self.source / name
            library = definition.stem + '.lib'
            makefile = self.folder / (definition.stem + '.nmk')
            rules = vc6_build.import_library_rules(self.folder, definition, self.path(definition))
            makefile.write_text('\n'.join(rules), encoding='utf-8')
            native_nmake.run(self.game, makefile, self.folder, library, 'dsp', log=self.folder / 'import-library.log')
            names.append(library)
        return names

    def write(self):
        spec, name = self.spec, self.game
        (self.folder / 'Release/vqa').mkdir(parents=True, exist_ok=True)
        self.import_libraries()
        split = lambda key: [Path(p) for p in self.environment[key].split(os.pathsep) if p]
        includes = [vc6_build.VQA, *split('INCLUDE')]
        libraries = [*vc6_build.library_dirs(name), *split('LIB')]
        cpp = ' '.join(['/nologo', options(spec['game_flags']), *[f'/I "{self.path(p)}"' for p in includes], '/FD', '/c'])
        link = [n + '.lib' for n in spec['libraries']] + ['/nologo'] + [f for f in spec['link_flags'] if f != '/debug']
        link += [f'/libpath:"{self.path(p)}"' for p in libraries]
        resource = options(spec['resource_flags']) + f' /i "{self.path(self.source)}"'
        output = ['# PROP {}Use_MFC 0', '# PROP {}Use_Debug_Libraries 0', '# PROP {}Output_Dir "Release"', '# PROP {}Intermediate_Dir "Release"',
                  '# PROP {}Target_Dir ""']
        lines = [f'# Microsoft Developer Studio Project File - Name="{name}" - Package Owner=<4>',
                 '# Microsoft Developer Studio Generated Build File, Format Version 6.00', '# ** DO NOT EDIT **', '',
                 '# TARGTYPE "Win32 (x86) Application" 0x0101', '', f'CFG={name} - {CONFIG}',
                 '!MESSAGE This is not a valid makefile. To build this project using NMAKE,', '!MESSAGE ',
                 f'!MESSAGE "{name} - {CONFIG}" (based on "Win32 (x86) Application")', '!MESSAGE ', '',
                 '# Begin Project', '# PROP AllowPerConfigDependencies 0', 'CPP=cl.exe', 'MTL=midl.exe', 'RSC=rc.exe',
                 *[o.format('BASE ') for o in output], *[o.format('') for o in output],
                 '# ADD CPP ' + cpp, '# ADD RSC ' + resource, 'BSC32=bscmake.exe', 'LINK32=link.exe',
                 '# ADD LINK32 ' + ' '.join(link) + f' /out:"Release\\{name}.exe"',
                 '# Begin Target', '', f'# Name "{name} - {CONFIG}"', *self.groups(), '# End Target', '# End Project', '']
        project = self.folder / (name + '.dsp')
        project.write_bytes('\r\n'.join(lines).encode('ascii'))
        rule = '#' * 79
        workspace = ['Microsoft Developer Studio Workspace File, Format Version 6.00', "# WARNING: DO NOT EDIT OR DELETE THIS WORKSPACE FILE!", '',
                     rule, '', f'Project: "{name}"=".\\{name}.dsp" - Package Owner=<4>', '', 'Package=<5>', '{{{', '}}}', '', 'Package=<4>', '{{{',
                     '}}}', '', rule, '', 'Global:', '', 'Package=<5>', '{{{', '}}}', '', 'Package=<3>', '{{{', '}}}', '', rule, '', '']
        project.with_suffix('.dsw').write_bytes('\r\n'.join(workspace).encode('ascii'))
        return project.with_suffix('.dsw')


def options(flags):
    """Compiler or resource flags as the IDE writes them: /D "NAME" or /D NAME=VALUE."""
    return re.sub(r'(/D|/d) ?(\w+)(?![\w=])', r'\1 "\2"', ' '.join(flags))
