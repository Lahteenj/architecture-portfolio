# Azure landing zone architecture

*Template: replace each section with your design. Keep it to what you would explain on a whiteboard; link out to detail.*

## Context
- **Organisation type and constraints:** *(e.g. regulated financial services: data residency, outsourcing guidelines, DORA)*
- **Starting point:** *(greenfield, or migration from on-premises / another cloud)*
- **Reference:** *(Cloud Adoption Framework Azure landing zone: which design areas you followed and where you deviated)*

## Management group hierarchy
```mermaid
flowchart TD
  ROOT[Tenant root] --> ORG[Organisation]
  ORG --> PLAT[Platform]
  ORG --> LZ[Landing zones]
  ORG --> SANDBOX[Sandbox]
  ORG --> DECOM[Decommissioned]
  PLAT --> ID[Identity] & MGMT[Management] & CONN[Connectivity]
  LZ --> CORP[Corp] & ONLINE[Online]
```
*Replace with your actual hierarchy and explain why it is shaped that way.*

## Subscriptions and ownership
| Subscription | Purpose | Owner | Policy scope |
|---|---|---|---|
| | | | |

## Network topology
- *Hub-and-spoke or Virtual WAN, and why*
- *Hybrid connectivity: ExpressRoute / VPN, routing, failover*
- *Inspection: where traffic is inspected (Azure Firewall / NVA such as Palo Alto VM-Series), east-west vs north-south*
- *DNS: private DNS zones, resolver, on-premises integration*
- *Private endpoints policy*

## Identity and access
- *Entra ID tenant model, privileged identity management, break-glass accounts*
- *RBAC model: custom roles, who gets Owner and where*
- *Workload identities: managed identities first*

## Policy and compliance
- *Policy initiatives assigned at which management group (deny vs audit vs deployIfNotExists)*
- *Regulatory mapping (e.g. ISO 27001, PCI DSS, local financial regulator)*

## Security operations
- *Defender for Cloud plans, Sentinel workspace design, log retention and data residency*
- *How alerts reach the SOC*

## Management and operations
- *Log Analytics workspace design, backup, update management, cost management and tagging*

## Deployment
- *IaC: Bicep / Terraform, ALZ accelerator or custom, pipeline and approval flow*

## Decisions
One file per decision in [`decisions/`](decisions/): context, options, decision, consequences.

---
**Before publishing:** no real tenant or subscription ids (the leak check flags GUIDs), no customer names, no real address plan. Run `python tools/leak_check.py` from the repo root.
