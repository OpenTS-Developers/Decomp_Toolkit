"""Instruction checks for `ws doctor`: size budgets, dated sections in normative files, broken links, skill headers.

Normative files (loaded as rules, not history or research):
  - the workspace contract (workspace.toml [instructions] contract), at most 4 KB;
  - each game profile (game.toml [instructions] profile), at most 8 KB;
  - the rules tree (workspace.toml [instructions] rules): core, compilers/** and lines/** except research/, and skills/*/SKILL.md,
    each at most 10 KB.
Short pointer stubs left at old paths are ordinary Markdown files; only their links are checked.
History (docs/history/, history/) and research (research/) files are exempt from budgets and dated-section checks. History, reports and evidence are also exempt
from the link check: it records paths as they were, some of them outputs that no longer exist.
"""
import re
import tomllib
from pathlib import Path

import ws_paths
from ws_paths import ROOT

CONTRACT_BUDGET = 4096
PROFILE_BUDGET = 8192
RULES_BUDGET = 10240
EXEMPT_PARTS = {'research', 'history'}
RECORD_PARTS = {'history', 'reports', 'evidence'}   # dated records: they keep paths as they were, some of them outputs that no longer exist

DATED_HEADING = re.compile(r'^#{1,6}\s.*(\b20\d\d-\d\d-\d\d\b|\b20\d{6}\b)', re.M)
LINK = re.compile(r'(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)')
FENCE = re.compile(r'^(```|~~~).*?^\1', re.M | re.S)


def settings():
    data = tomllib.loads((ROOT / 'workspace.toml').read_text(encoding='utf-8'))
    return data.get('instructions', {})


def bad_skill_header(text):
    """A skill header needs a name and a description, each a plain YAML value: an unquoted ': ' or ' #' in it breaks the loader."""
    head = text.split('\n---', 1)[0]
    if not head.startswith('---'):
        return True
    for key in ('name', 'description'):
        value = re.search(rf'^{key}:[ \t]*(\S.*)$', head, re.M)
        if not value or (value[1][0] not in '"\'|>' and re.search(r':(\s|$)|\s#', value[1])):
            return True
    return False


def normative_rules(rules):
    if not rules.is_dir():
        return []
    files = [p for p in rules.glob('core*.md')] + list((rules / 'core').glob('*.md'))
    files += [p for p in (rules / 'compilers').rglob('*.md') if not EXEMPT_PARTS & set(p.relative_to(rules).parts)]
    files += list((rules / 'skills').glob('*/SKILL.md'))
    files += [p for p in (rules / 'lines').rglob('*.md') if not EXEMPT_PARTS & set(p.relative_to(rules).parts)]
    return sorted(set(files))


def broken_links(path):
    text = FENCE.sub('', path.read_text(encoding='utf-8', errors='replace'))
    text = re.sub(r'`[^`\n]*`', '', text)
    result = []
    for target in LINK.findall(text):
        if re.match(r'^[a-z][a-z0-9+.-]*:', target, re.I) or target.startswith('#'):
            continue  # URL, mailto, or same-file anchor
        local = target.split('#', 1)[0].replace('%20', ' ')
        if local and not (path.parent / local).exists():
            result.append(target)
    return result


def markdown_files(rules, games):
    files = [ROOT / settings().get('contract', 'AGENTS.md')]
    if rules.is_dir():
        files += list(rules.rglob('*.md'))
    for spec in games:
        files += list(spec['path'].parent.rglob('*.md'))
    return sorted({p for p in files if p.is_file() and not RECORD_PARTS & set(p.relative_to(ROOT).parts)})


def check(checks_add):
    """checks_add(name, ok, detail) for each instruction check."""
    config = settings()
    contract = ROOT / config.get('contract', 'AGENTS.md')
    rules = ROOT / config.get('rules', 'decomp-rules')
    games = []
    for gid in ws_paths.checked_out():
        try:
            games.append(ws_paths.game(gid))
        except SystemExit:
            continue

    budgeted = [(contract, CONTRACT_BUDGET, 'contract')]
    for spec in games:
        profile = spec.get('instructions', {}).get('profile')
        if profile:
            budgeted.append((spec['path'].parent / profile, PROFILE_BUDGET, spec['id'] + ' profile'))
    budgeted += [(p, RULES_BUDGET, 'rules') for p in normative_rules(rules)]

    missing = [label for path, _, label in budgeted if not path.is_file()]
    for spec in games:
        missing += [spec['id'] + ' pack ' + pack for pack in spec.get('instructions', {}).get('rules', []) if not (rules / pack).is_dir()]
    checks_add('instructions present', not missing, ', '.join(missing))
    size = lambda path: len(path.read_bytes().replace(b'\r\n', b'\n'))  # the same in a CRLF checkout
    present = [(p, b, label) for p, b, label in budgeted if p.is_file()]
    over = [str(p.relative_to(ROOT)) + ' ' + str(size(p)) + '/' + str(b) for p, b, _ in present if size(p) > b]
    checks_add('instruction budgets', not over, '; '.join(over) or str(len(present)) + ' normative files')
    dated = [str(p.relative_to(ROOT)) for p, _, _ in present if DATED_HEADING.search(p.read_text(encoding='utf-8', errors='replace'))]
    checks_add('no dated sections', not dated, ', '.join(dated))

    skills = list((rules / 'skills').glob('*/SKILL.md')) if rules.is_dir() else []
    bad_skills = []
    for path in skills:
        if bad_skill_header(path.read_text(encoding='utf-8', errors='replace')):
            bad_skills.append(path.parent.name)
    checks_add('skill headers', not bad_skills, ', '.join(bad_skills) or str(len(skills)) + ' skills')

    broken = []
    for path in markdown_files(rules, games):
        broken += [str(path.relative_to(ROOT)) + ' -> ' + t for t in broken_links(path)]
    checks_add('instruction links', not broken, '; '.join(broken[:8]) + (' (+' + str(len(broken) - 8) + ')' if len(broken) > 8 else ''))
