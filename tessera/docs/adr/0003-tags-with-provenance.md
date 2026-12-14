# ADR-0003: Tags carry their provenance

**Status:** Accepted

**Context.** Policy is written against tags, so a wrong tag silently changes what is allowed. Tags inferred from traffic are especially risky: a compromised container could behave its way into a tag.

**Decision.** Every tag records its source (`name`, `image`, `label`, `zone`, `traffic`) and the rule that produced it, shown in the UI. A container's *role*, used for policy proposals, comes only from name, image or label tags, never from traffic.

**Consequences.** Traffic tags describe behaviour (`internet-consumer`, `model-client`, `direct-internet`) and help investigation. They should not be used as the *source* side of allow rules for anything sensitive. The review step for proposals relies on roles a human chose.
