# Firewall architecture

Reference designs and **sanitised** configurations from network security work: segmentation, policy structure, and the reasoning behind them.

> Every config in this folder has been through [`tools/sanitize_config.py`](../tools/sanitize_config.py) and a manual review. Addresses are from documentation ranges (RFC 5737 / RFC 3849), names are placeholders, and secrets are removed.

## Contents

| Folder | What it shows |
|---|---|
| `design/` | Zoning model, traffic flows, rule-base structure and naming conventions |
| `configs/` | Sanitised configuration excerpts (PAN-OS) that implement the design |
| `decisions/` | Why the design is the way it is (one short decision record per choice) |

*Add your material here. Suggested first pieces:*

- [ ] **Zone model**: zones, trust levels, what may talk to what (a matrix is clearer than prose)
- [ ] **Rule-base structure**: ordering (block lists, infrastructure, application rules, default deny), naming, tagging, ownership and review cycle
- [ ] **Security profiles**: which profile groups apply where, and why
- [ ] **Decryption policy**: what is decrypted, what is exempt (banking, health), and the reasoning
- [ ] **Change process**: how a rule request is reviewed, tested and recertified

## Publishing a real config safely

```powershell
# 1. Export (PAN-OS: Device > Setup > Operations > Export named configuration snapshot, or `show config running` in set format)
# 2. Sanitise. Keep the map file PRIVATE (outside this repo): it is the key back to the real values.
python ..\tools\sanitize_config.py running-config.xml -o configs\running-config.xml `
       --term <company> --term <site-code> --term <internal-domain> --map C:\private\fw-map.json
# 3. Cut it down to the part that illustrates the design. A full config is noise.
# 4. Read it. Then run the leak check from the repo root:
python tools\leak_check.py
```

The sanitiser keeps replacements consistent (the same real address always becomes the same fake one, host bits and prefix lengths are preserved), so rule logic stays readable. It cannot know every internal name: object names, rule descriptions and comments still need a human read.

**Do not publish:** anything from an employer or customer without permission, even sanitised. Design patterns and your own lab configs are safe; production exports usually are not.
