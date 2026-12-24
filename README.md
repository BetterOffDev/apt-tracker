# APT Name Tracker

A searchable cross-reference of advanced persistent threat (APT) group names. Security vendors each name the same activity differently: Russia's GRU Unit 26165 is Fancy Bear to CrowdStrike, APT28 to Mandiant, Forest Blizzard to Microsoft and G0007 in MITRE ATT&CK®. This project lines those names up for 42 widely tracked state and financially motivated groups, and attaches the ATT&CK techniques each group is reported to use.

**Live site: https://betteroffdev.github.io/apt-tracker/**

Everything here comes from public sources (listed below). The tracker is a research aid, not an authoritative attribution.

## What's in the repo

| Path | Purpose |
| --- | --- |
| `site/index.html` | The tracker page: plain HTML, CSS and JavaScript, no build tooling |
| `data/apt-groups.json` | Source of truth: one group per line, so diffs stay readable |
| `data/apt-groups.csv` | The same data flattened for spreadsheets |
| `scripts/refresh_attack.py` | Rebuilds the ATT&CK fields from MITRE's data and rewrites both data files |
| `scripts/build_site.sh` | Assembles the publishable site in `_site/` (the page plus a copy of `data/`) |
| `scripts/update.sh` | One command to refresh the ATT&CK data, check Microsoft's map and validate |
| `scripts/check_microsoft.py` | Reports changes in Microsoft's naming map; never edits the data |
| `scripts/validate.py` | Sanity-checks the JSON and CSV |
| `data/microsoft-mapping.json` | Snapshot of Microsoft's naming map, used to spot changes (see Sources and credits) |
| `.github/workflows/pages.yml` | Builds the site and deploys it to GitHub Pages on every push to `main` |
| `.github/workflows/monthly-update-reminder.yml` | Opens a monthly issue reminding you to run the update |

## Using the tracker

Open the [live site](https://betteroffdev.github.io/apt-tracker/). Search any vendor name, alias, MITRE ID, sector or technique ID. You can filter by country and by disputed mappings. Open a row for aliases, notable activity, mapping notes and every ATT&CK technique grouped by tactic. A chart shows the techniques shared by the most groups. The page can also copy the data as JSON or CSV.

### Hosting

The site is published with GitHub Pages. The workflow in `.github/workflows/pages.yml` runs `scripts/build_site.sh` and deploys `_site/` on every push to `main`, so a change to `data/` or `site/` goes live within a minute or two. It can also be run by hand from the Actions tab.

### Running it locally

Use a local copy to preview data or page changes before pushing, or to work offline. It needs only bash and Python 3.

```
scripts/build_site.sh
python3 -m http.server --directory _site
```

Then open http://localhost:8000.

The page loads `data/apt-groups.json` with `fetch()`, so it has to be served over HTTP. Opening `site/index.html` from disk (`file://`) won't work, and `site/` alone has no data folder beside it. Run the build step first.

## Data model

Each record in `data/apt-groups.json` is one intrusion set as the vendors overlap on it. An empty string means that vendor's public name wasn't found.

| Field | Type | Meaning |
| --- | --- | --- |
| `country` | string | China, Russia, Iran, North Korea or Financially motivated |
| `sponsor` | string | Assessed sponsor or unit, as MITRE or government reporting states it |
| `crowdstrike` | string | CrowdStrike adversary name |
| `mandiant` | string | Mandiant / Google name (APT, FIN, UNC or TEMP); extra overlaps in parentheses |
| `microsoft` | string | Microsoft weather-based name |
| `mitre_id` | string | ATT&CK group ID (e.g. `G0007`); two IDs as `G1006 / G0143` where mappings split, and the first drives techniques |
| `mitre_name` | string | ATT&CK group name |
| `other_aliases` | string | Other names, comma-separated |
| `sectors` | string[] | Main target sectors |
| `notable` | string | One line on notable activity |
| `mapping_caveat` | string | Non-empty means the mapping is partial or disputed |
| `vendors_tracking` | number | How many of CrowdStrike, Mandiant and Microsoft have a name (0 to 3) |
| `attack_techniques` | object[] | `{id, name, tactics[]}` for each technique ATT&CK ties to the group |
| `initial_access` | string[] | Parent techniques in the initial-access tactic |
| `technique_count` | number | Length of `attack_techniques` |

The CSV has the same columns minus `attack_techniques`, plus `technique_ids`. List values are joined with `; `.

## Updating the data

A monthly GitHub Actions reminder (`.github/workflows/monthly-update-reminder.yml`) opens an issue on the 1st with a checklist and a preview of what changed in Microsoft's naming map. The update itself is run and reviewed by hand:

```
scripts/update.sh
git diff data
```

`scripts/update.sh` does three things and commits nothing:

1. **ATT&CK techniques:** downloads MITRE's STIX data (about 50 MB, deleted afterwards) and runs `scripts/refresh_attack.py`, which re-derives `attack_techniques`, `initial_access` and `technique_count`. Revoked and deprecated objects are skipped. Vendor names, sponsors, sectors, notes and caveats are left alone.
2. **Microsoft names:** downloads Microsoft's naming map and runs `scripts/check_microsoft.py`, which reports new, removed and changed actors since the last snapshot (`data/microsoft-mapping.json`), and rows whose Microsoft name has disappeared. It only reports. Vendor names are never edited automatically, so check anything it flags against the vendor's own page and edit `data/apt-groups.json` by hand.
3. **Validation:** runs `scripts/validate.py`, which checks fields, countries, MITRE IDs, counts and that the CSV matches the JSON.

When you're happy with the diff, commit and push. The Pages workflow deploys the site. CrowdStrike and Mandiant names have no machine-readable source, so they are only caught through Microsoft's alias lists and manual checks.

## How the mappings were built

1. Microsoft names, and most CrowdStrike and Mandiant names, came from Microsoft's [threat actor naming page](https://learn.microsoft.com/unified-secops/microsoft-threat-actor-naming) and its [JSON mapping](https://raw.githubusercontent.com/microsoft/mstic/master/PublicFeeds/ThreatActorNaming/MicrosoftMapping.json).
2. Each group was matched to its ATT&CK intrusion set in [MITRE's STIX data](https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json) by alias, and the alias lists were compared. Sponsor, sectors and notable activity follow MITRE's group descriptions.
3. Where the two sources disagreed, the row got a `mapping_caveat` rather than a forced match.
4. Two CrowdStrike names that appear in neither list were checked on CrowdStrike's own pages: [Gossamer Bear](https://www.crowdstrike.com/adversaries/gossamer-bear/) and [Graceful Spider](https://www.crowdstrike.com/adversaries/graceful-spider).
5. Techniques come from the ATT&CK uses relationships between each intrusion set and its attack patterns.

Names were checked on Dec 23, 2026.

## Known limits

- 15 of the 42 rows carry a mapping caveat. Vendors often split or merge activity differently, so a one-to-one name match doesn't always exist. Examples are Charcoal Typhoon (Microsoft maps it to Aquatic Panda, MITRE to Earth Lusca) and APT43 (MITRE folds it into Kimsuky, Microsoft maps it to Opal Sleet).
- Flax Typhoon has no ATT&CK group page, so it has no technique data.
- Some rows have no Mandiant name, and APT37 has no Microsoft name in the public mapping.
- Technique counts reflect how much public reporting exists, not how capable a group is. Kimsuky has 130 techniques and Citrine Sleet has 2.
- Coverage is limited to widely tracked actors. South Korea, Vietnam, India, Pakistan and private-sector offensive actors are not included yet.
- Google/Mandiant and Unit 42 are expected to join the [Microsoft and CrowdStrike joint mapping](https://microsoft.com/en-us/security/blog/2025/06/02/announcing-a-new-strategic-collaboration-to-bring-clarity-to-threat-actor-naming) (announced June 2025). A later joint list may supersede some names here.

The caveat for each row is in its `mapping_caveat` field and appears on the page as a "disputed" flag.

## Sources and credits

**MITRE ATT&CK.** Group descriptions, aliases, sponsors, sectors, group IDs and all technique data come from [MITRE ATT&CK®](https://attack.mitre.org/), which MITRE maintains. The data was retrieved from MITRE's [CTI repository](https://github.com/mitre/cti). Thanks to MITRE and the ATT&CK contributors for keeping this knowledge base open.

> © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
>
> MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation.

MITRE grants a non-exclusive, royalty-free license to use ATT&CK for research, development and commercial purposes, provided copies reproduce MITRE's copyright designation and the license. See the [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). The ATT&CK-derived fields in `data/` (group IDs, names, aliases, sponsors, sectors, notes and techniques) are covered by this notice.

**Other sources**

- Microsoft: [How Microsoft names threat actors](https://learn.microsoft.com/unified-secops/microsoft-threat-actor-naming) and the [threat actor naming JSON mapping](https://raw.githubusercontent.com/microsoft/mstic/master/PublicFeeds/ThreatActorNaming/MicrosoftMapping.json) in the [`microsoft/mstic`](https://github.com/microsoft/mstic) repository. That repository's content is licensed under [CC BY 4.0](https://github.com/microsoft/mstic/blob/master/LICENSE) and its code under MIT. This project's Microsoft names and alias lists are derived from the mapping, then cross-checked against MITRE ATT&CK and adjusted, so they have been modified from the original. The licenses don't grant rights to Microsoft names, logos or trademarks.
- Microsoft and CrowdStrike: [announcement of the threat actor naming collaboration](https://microsoft.com/en-us/security/blog/2025/06/02/announcing-a-new-strategic-collaboration-to-bring-clarity-to-threat-actor-naming), June 2025.
- CrowdStrike adversary pages: [Gossamer Bear](https://www.crowdstrike.com/adversaries/gossamer-bear/) and [Graceful Spider](https://www.crowdstrike.com/adversaries/graceful-spider).

CrowdStrike, Mandiant, Google and Microsoft names and marks belong to their owners. This project is independent and isn't affiliated with, sponsored by or endorsed by MITRE or any of these vendors.
