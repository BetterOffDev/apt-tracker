"""Refresh MITRE ATT&CK techniques for every group in data/apt-groups.json.

Usage:
  curl -L -o enterprise-attack.json https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
  python3 scripts/refresh_attack.py enterprise-attack.json data

Reads data/apt-groups.json, rewrites attack_techniques, initial_access and
technique_count from the ATT&CK "uses" relationships of each row's mitre_id,
then rewrites data/apt-groups.json (one record per line) and data/apt-groups.csv.
Vendor names, sponsor, sectors, notes and caveats are left untouched.
"""
import json, csv, sys, collections

ORDER = ['reconnaissance','resource-development','initial-access','execution','persistence',
         'privilege-escalation','defense-evasion','credential-access','discovery',
         'lateral-movement','collection','command-and-control','exfiltration','impact']

def ext(o):
    return next((r['external_id'] for r in o.get('external_references', [])
                 if r.get('source_name') == 'mitre-attack'), None)

def main(attack_path, data_dir):
    ea = json.load(open(attack_path))
    rows = json.load(open(f"{data_dir}/apt-groups.json"))
    live = [o for o in ea['objects'] if not o.get('revoked') and not o.get('x_mitre_deprecated')]
    obj = {o['id']: o for o in live}
    by_ext = {ext(o): o for o in live if o.get('type') == 'attack-pattern'}
    gid = {ext(o): o['id'] for o in live if o.get('type') == 'intrusion-set'}
    uses = collections.defaultdict(set)
    for o in live:
        if o.get('type') == 'relationship' and o.get('relationship_type') == 'uses':
            t = obj.get(o['target_ref'])
            if t and t.get('type') == 'attack-pattern':
                uses[o['source_ref']].add(t['id'])
    for r in rows:
        mid = r['mitre_id'].split(' / ')[0] if r['mitre_id'] else ''
        if mid and mid not in gid:
            print(f"WARNING: {mid} ({r['microsoft'] or r['crowdstrike']}) not found or revoked in ATT&CK")
        tl = []
        for tid in uses.get(gid.get(mid), ()):
            t = obj[tid]
            tac = [p['phase_name'] for p in t.get('kill_chain_phases', []) if p.get('kill_chain_name') == 'mitre-attack']
            name = t['name']
            if t.get('x_mitre_is_subtechnique'):
                parent = by_ext.get(ext(t).split('.')[0])
                name = f"{parent['name'] if parent else ''}: {name}"
            tl.append({"id": ext(t), "name": name, "tactics": tac})
        tl.sort(key=lambda x: (min([ORDER.index(a) for a in x['tactics'] if a in ORDER] or [99]), x['id']))
        ia = []
        for x in tl:
            if 'initial-access' in x['tactics']:
                s = f"{x['id'].split('.')[0]} {x['name'].split(': ')[0]}"
                if s not in ia:
                    ia.append(s)
        r['attack_techniques'] = tl
        r['initial_access'] = ia
        r['technique_count'] = len(tl)
    with open(f"{data_dir}/apt-groups.json", 'w') as f:
        f.write('[\n' + ',\n'.join(json.dumps(r, ensure_ascii=False, separators=(',', ':')) for r in rows) + '\n]\n')
    cols = [k for k in rows[0] if k != 'attack_techniques'] + ['technique_ids']
    with open(f"{data_dir}/apt-groups.csv", 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            d = {k: ('; '.join(v) if isinstance(v, list) else v) for k, v in r.items() if k != 'attack_techniques'}
            d['technique_ids'] = '; '.join(x['id'] for x in r['attack_techniques'])
            w.writerow(d)
    print(f"Updated {len(rows)} groups")

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
