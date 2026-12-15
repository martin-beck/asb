#!/usr/bin/env python3
"""Generate the AppArmor LSM hook inventory from pinned Linux 7.3.8 source."""

import argparse
import bisect
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / 'crates/asb-cli/src/collectors/adapters/apparmor/inventory.json'
SOURCES = {
    'security/apparmor/lsm.c': '1b28610ce7ff64af85c5c1c30462981e03f1f8ce78bc2426a32d16d2b90b40ae',
    'include/linux/lsm_hook_defs.h': 'ca2e2c70c2e96211831e848452ddfb44bb7559fb774deb8d745d89eb2bc582a7',
}
IDENT = r'[A-Za-z_]\w*'
REGISTRATION = re.compile(rf'\bLSM_HOOK_INIT\s*\(\s*({IDENT})\s*,\s*({IDENT})\s*\)')
DEFINITION = re.compile(rf'\bLSM_HOOK\s*\(\s*({IDENT})\s*,\s*([^,()]+?)\s*,\s*({IDENT})\s*,')


def without_comments(text):
    # Keep offsets and lines intact for conditional guards.
    return re.sub(r'/\*.*?\*/|//[^\n]*',
                  lambda m: re.sub(r'[^\n]', ' ', m.group()), text, flags=re.S)


def macro_matches(text, pattern, token):
    matches = list(pattern.finditer(text))
    occurrences = list(re.finditer(rf'\b{token}\s*\(', text))
    if len(matches) != len(occurrences) or any(
        a.start() != b.start() for a, b in zip(matches, occurrences)
    ):
        raise ValueError(f'unparsed {token} invocation')
    return matches


def definitions(text):
    result = {}
    for match in macro_matches(without_comments(text), DEFINITION, 'LSM_HOOK'):
        return_type, default_return, hook = match.groups()
        if hook in result:
            raise ValueError(f'duplicate LSM hook definition: {hook}')
        result[hook] = (return_type, default_return.strip())
    if not result:
        raise ValueError('no LSM hook definitions')
    return result


def registrations(text):
    clean = without_comments(text)
    arrays = list(re.finditer(
        r'\bapparmor_hooks\s*\[\s*\]\s*__ro_after_init\s*=\s*\{(.*?)\};',
        clean, re.S))
    if len(arrays) != 1:
        raise ValueError('expected exactly one apparmor_hooks array')
    body = arrays[0][1]
    matches = macro_matches(body, REGISTRATION, 'LSM_HOOK_INIT')
    if len(matches) != len(macro_matches(clean, REGISTRATION, 'LSM_HOOK_INIT')):
        raise ValueError('LSM_HOOK_INIT outside apparmor_hooks array')

    positions = []
    guards = []
    offset = 0
    for line in body.splitlines(keepends=True):
        directive = re.match(r'^[ \t]*#[ \t]*(\w+)\b(.*)', line)
        if directive and any(match.start() < offset + len(line) and
                             match.end() > offset for match in matches):
            raise ValueError('preprocessor directive inside LSM_HOOK_INIT')
        if directive:
            kind, argument = directive.groups()
            argument = argument.strip()
            if kind in {'ifdef', 'ifndef'} and re.fullmatch(IDENT, argument):
                guards.append(f'{kind} {argument}')
            elif kind == 'endif' and not argument and guards:
                guards.pop()
            else:
                raise ValueError(f'unsupported AppArmor hook conditional: {line.strip()}')
        positions.append((offset, tuple(guards)))
        offset += len(line)
    if guards:
        raise ValueError('unterminated AppArmor hook conditional')

    starts = [position for position, _ in positions]
    result = []
    seen = set()
    for match in matches:
        hook, function = match.groups()
        if hook in seen:
            raise ValueError(f'duplicate AppArmor hook: {hook}')
        seen.add(hook)
        guard = positions[bisect.bisect_right(starts, match.start()) - 1][1]
        result.append((hook, function, list(guard)))
    if not result:
        raise ValueError('no AppArmor hook registrations')
    return result


def generate(source):
    contents = {}
    for relative, expected in SOURCES.items():
        data = (source / relative).read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected:
            raise ValueError(f'{relative}: source mismatch (sha256 {actual}, expected {expected})')
        contents[relative] = data.decode('utf-8')
    defs = definitions(contents['include/linux/lsm_hook_defs.h'])
    hooks = []
    for hook, function, guards in registrations(contents['security/apparmor/lsm.c']):
        if hook not in defs:
            raise ValueError(f'missing LSM hook definition: {hook}')
        return_type, default_return = defs[hook]
        hooks.append(dict(hook=hook, function=function, return_type=return_type,
                          default_return=default_return, guards=guards))
    return dict(schema_version=1, linux_release='7.3.8', source_sha256=SOURCES,
                hook_count=len(hooks), hooks=hooks)


def check_inventory(generated, output=OUTPUT):
    if not output.is_file() or output.read_bytes() != generated:
        raise ValueError(f'AppArmor inventory drift: regenerate {output} and review changes')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('linux_source', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    try:
        encoded = (json.dumps(generate(args.linux_source), indent=2) + '\n').encode('utf-8')
        if args.check:
            check_inventory(encoded)
        else:
            OUTPUT.parent.mkdir(parents=True, exist_ok=True)
            OUTPUT.write_bytes(encoded)
    except (OSError, ValueError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
