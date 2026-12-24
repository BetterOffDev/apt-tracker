"""Compare Microsoft's threat actor naming map with data/apt-groups.json.

Usage:
  curl -L -o ms.json https://raw.githubusercontent.com/microsoft/mstic/master/PublicFeeds/ThreatActorNaming/MicrosoftMapping.json
  python3 scripts/check_microsoft.py ms.json data [--update-snapshot] [--aliases]

Prints a report and never edits apt-groups.json. Vendor names need a human
decision, so this only says what to look at:

  1. What changed in Microsoft's map since the last snapshot
     (data/microsoft-mapping.json): new, removed and changed actors.
  2. Rows whose Microsoft name is missing from the map (renamed or dropped).
  3. Rows with no Microsoft name where the map now lists one of the row's names.
  4. With --aliases: every alias Microsoft lists for a row's actor that the row
     doesn't have. Noisy, since the data keeps only a curated alias list.

With --update-snapshot, the map is saved as the new snapshot after the report.
Microsoft's map is CC BY 4.0 (microsoft/mstic); see the README for credit.
"""
import json, os, re, sys

SNAPSHOT = 'microsoft-mapping.json'


def split_names(text):
    """Split a vendor name field such as 'APT29 (also UNC2452)' into plain names."""
    out = []
    for part in re.split(r'[(),;]', text or ''):
        part = re.sub(r'^\s*also\s+', '', part.strip(), flags=re.I)
        part = re.sub(r'\s+overlaps?$', '', part, flags=re.I).strip()
        if part:
            out.append(part)
    return out


def key(name):
    return re.sub(r'\s+', ' ', name.strip().lower())


def row_names(row):
    names = [row['microsoft'], row['crowdstrike'], row['mitre_name']]
    names += split_names(row['mandiant'])
    names += split_names(row['other_aliases'])
    return {key(n) for n in names if n}


def load_map(path):
    return {x['Threat actor name']: x for x in json.load(open(path))}


def main(map_path, data_dir, update, aliases):
    new = load_map(map_path)
    rows = json.load(open(f'{data_dir}/apt-groups.json'))
    snap_path = f'{data_dir}/{SNAPSHOT}'
    findings = 0

    print(f'Microsoft map: {len(new)} actors')

    # 1. Changes since the last snapshot
    print('\n== Changes in Microsoft\'s map since the last snapshot ==')
    if os.path.exists(snap_path):
        old = load_map(snap_path)
        added = sorted(set(new) - set(old))
        removed = sorted(set(old) - set(new))
        changed = sorted(n for n in set(new) & set(old) if new[n] != old[n])
        for n in added:
            print(f'  NEW      {n} ({new[n]["Origin/Threat"]}): {new[n]["Other names"]}')
        for n in removed:
            print(f'  REMOVED  {n}')
        for n in changed:
            for f in ('Origin/Threat', 'Other names'):
                if new[n][f] != old[n][f]:
                    print(f'  CHANGED  {n} [{f}]: "{old[n][f]}" -> "{new[n][f]}"')
        findings += len(added) + len(removed) + len(changed)
        if not (added or removed or changed):
            print('  none')
    else:
        print('  no snapshot yet; this run creates the baseline')

    # Index of Microsoft actors by every name they are known by
    by_name = {}
    for n, x in new.items():
        for nm in [n] + split_names(x['Other names']):
            by_name.setdefault(key(nm), set()).add(n)

    print('\n== Rows to check against the map ==')
    row_findings = 0
    for r in rows:
        label = r['microsoft'] or r['crowdstrike'] or r['mitre_name']
        known = row_names(r)
        ms = r['microsoft']
        if ms and ms not in new:
            hits = sorted({a for k in known for a in by_name.get(k, ())})
            hint = f' Microsoft now lists these under: {", ".join(hits)}.' if hits else ''
            print(f'  {label}: "{ms}" is not in Microsoft\'s map (renamed or removed).{hint}')
            row_findings += 1
        elif ms and aliases:
            extra = [a for a in split_names(new[ms]['Other names']) if key(a) not in known]
            if extra:
                print(f'  {label}: Microsoft also lists {", ".join(extra)}')
                row_findings += 1
        elif not ms:
            hits = sorted({a for k in known for a in by_name.get(k, ())})
            if hits:
                print(f'  {label}: no Microsoft name in the data, but the map has {", ".join(hits)}')
                row_findings += 1
    if not row_findings:
        print('  none')
    findings += row_findings

    print(f'\n{findings} item(s) to review.')
    if update:
        with open(snap_path, 'w') as f:
            f.write('[\n' + ',\n'.join(json.dumps(x, ensure_ascii=False) for x in
                                      sorted(new.values(), key=lambda v: v['Threat actor name'])) + '\n]\n')
        print(f'Snapshot saved to {snap_path}')


if __name__ == '__main__':
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    main(args[0], args[1], '--update-snapshot' in sys.argv, '--aliases' in sys.argv)
