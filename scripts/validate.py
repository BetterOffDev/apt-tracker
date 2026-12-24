"""Sanity-check data/apt-groups.json and data/apt-groups.csv.

Usage: python3 scripts/validate.py data

Exits 1 if anything is wrong. Checks required fields and types, valid country,
MITRE ID format, counts that must agree with each other, vendor names shared by
two rows with no mapping caveat (a warning if only some rows lack one), and that
the CSV matches the JSON.
"""
import csv, json, re, sys

COUNTRIES = {'China', 'Russia', 'Iran', 'North Korea', 'Financially motivated'}
STR = ['country', 'sponsor', 'crowdstrike', 'mandiant', 'microsoft', 'mitre_id', 'mitre_name',
       'other_aliases', 'notable', 'mapping_caveat']
LISTS = ['sectors', 'attack_techniques', 'initial_access']
INTS = ['vendors_tracking', 'technique_count']
TID = re.compile(r'^T\d{4}(\.\d{3})?$')
GID = re.compile(r'^G\d{4}( / G\d{4})?$')


def main(data_dir):
    errors = []
    raw = open(f'{data_dir}/apt-groups.json').read()
    rows = json.loads(raw)
    lines = [l for l in raw.splitlines() if l.strip() not in ('[', ']')]
    if len(lines) != len(rows):
        errors.append('apt-groups.json is not one record per line')

    seen = {}
    for i, r in enumerate(rows):
        who = r.get('microsoft') or r.get('crowdstrike') or f'row {i + 1}'
        e = lambda m: errors.append(f'{who}: {m}')
        for k in STR:
            if not isinstance(r.get(k), str):
                e(f'{k} missing or not a string')
        for k in LISTS:
            if not isinstance(r.get(k), list):
                e(f'{k} missing or not a list')
        for k in INTS:
            if not isinstance(r.get(k), int):
                e(f'{k} missing or not a number')
        if errors and errors[-1].startswith(who):
            continue
        if r['country'] not in COUNTRIES:
            e(f'unknown country "{r["country"]}"')
        if r['mitre_id'] and not GID.match(r['mitre_id']):
            e(f'bad MITRE ID "{r["mitre_id"]}"')
        if not r['mitre_id'] and r['attack_techniques']:
            e('has techniques but no MITRE ID')
        if r['technique_count'] != len(r['attack_techniques']):
            e('technique_count does not match attack_techniques')
        named = sum(bool(r[k]) for k in ('crowdstrike', 'mandiant', 'microsoft'))
        if r['vendors_tracking'] != named:
            e(f'vendors_tracking is {r["vendors_tracking"]} but {named} vendor names are set')
        for t in r['attack_techniques']:
            if not (TID.match(t.get('id', '')) and t.get('name') and t.get('tactics')):
                e(f'bad technique entry {t}')
                break
        for k in ('crowdstrike', 'mandiant', 'microsoft'):
            if r[k]:
                seen.setdefault((k, r[k].lower()), []).append(r)

    warnings = []
    for (k, name), group in seen.items():
        if len(group) > 1:
            missing = [g['microsoft'] or g['crowdstrike'] for g in group if not g['mapping_caveat']]
            if len(missing) == len(group):
                errors.append(f'{k} name "{name}" is used by {len(group)} rows and none has a mapping_caveat')
            elif missing:
                warnings.append(f'{k} name "{name}" is shared by {len(group)} rows; no caveat on: {", ".join(missing)}')

    with open(f'{data_dir}/apt-groups.csv', newline='') as f:
        csv_rows = list(csv.DictReader(f))
    if len(csv_rows) != len(rows):
        errors.append(f'CSV has {len(csv_rows)} rows but JSON has {len(rows)}')
    else:
        for r, c in zip(rows, csv_rows):
            ids = '; '.join(t['id'] for t in r['attack_techniques'])
            if c['technique_ids'] != ids or c['microsoft'] != r['microsoft'] or c['crowdstrike'] != r['crowdstrike']:
                errors.append(f'CSV out of step with JSON for {r["microsoft"] or r["crowdstrike"]}')
                break

    for m in warnings:
        print(f'warning: {m}')
    if errors:
        print(f'{len(errors)} problem(s):')
        for m in errors:
            print(f'  - {m}')
        sys.exit(1)
    print(f'OK: {len(rows)} groups valid')


if __name__ == '__main__':
    main(sys.argv[1])
