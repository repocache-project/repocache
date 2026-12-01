# RepoCache — MVP Specification

| Field | Value |
|---|---|
| Revision | 1.1 — Owner approved |
| Status | Owner-approved functional baseline; implementation not yet validated |
| Audience | Project owner and engineering agents |
| Basis | Approved decisions DEC-001 through DEC-018 and REV-007 through REV-015; aligned with approved governance decisions without replacing repository policy |

## 1. Product vision

RepoCache provides a central, on-demand cache for public Linux software repositories in a personal homelab. It aims to reduce redundant upstream downloads, accelerate routine updates and reduce load on public repositories while preserving native package-manager workflows and distribution trust mechanisms.

The product is not a mandatory dependency for routine package updates: clients must automatically fall back to their original repositories when the cache is unavailable and resume cache use when it recovers.

## 2. Scope and normative language

MUST denotes a mandatory MVP requirement. CONDITIONAL denotes a candidate whose inclusion requires owner approval following gap analysis. Requirements describe intended behaviour, not verified implementation status.

The target user is the project owner. The supported server distribution is AlmaLinux 10 only. Supported client distributions are Debian 13 and AlmaLinux 10. The intended homelab server deployment is AlmaLinux 10 in LXC; this is operational context, not a product-specific virtualization requirement. Public and enterprise adoption are not current objectives.

## 3. Engineering principles

Security by Design; Secure by Default; Least Privilege; KISS; YAGNI; risk-proportionate security; Evolutionary Architecture. Prefer native distribution mechanisms and established components over bespoke equivalents. Keep product logic independent of presentation and virtualization. Do not build speculative infrastructure for future features. Changes to existing security controls require explicit review and an adequate replacement where necessary.

## 4. Functional requirements

| ID | Requirement | Decision |
|---|---|---|
| FR-001 | MUST cache eligible repository content on demand and reuse valid cached content for subsequent equivalent requests. MUST distinguish mutable metadata from eligible stable or content-identified resources, respect applicable HTTP and native repository freshness and validity rules, and revalidate or retrieve fresh content when required. Content with unestablished cache eligibility MUST NOT be reused from cache. MUST prevent incorrect reuse across repository origins, configurations and materially different request representations; shared storage is preferred, with physical isolation permitted when justified. | DEC-001; REV-008,014 |
| FR-002 | MUST support compatible public APT and DNF repositories, including official and third-party repositories. Compatibility MUST be established against supported repository structures, distribution mechanisms, trust and cache policies; universal compatibility is not implied. | DEC-005,014; REV-009 |
| FR-003 | MUST allow administrators to configure compatible repositories without a new product release or repository-specific code. MUST validate compatibility and security before activation, reject unsupported configurations with actionable diagnostics, and preserve the original client configuration. | DEC-014; REV-009 |
| FR-004 | MUST expose a discoverable catalog of available repositories; only successfully activated repositories may be advertised. | DEC-002,003 |
| FR-005 | MUST provide a local client manager allowing administrators to discover and select repositories. | DEC-002 |
| FR-006 | MUST preserve normal native APT/DNF commands and unattended update workflows without mandatory wrappers. | DEC-004 |
| FR-007 | MUST automatically fall back to original upstream repositories when the cache is unavailable, without interactive intervention or unbounded waits. Availability failures must be distinguished from certificate, signature and integrity failures; any direct fallback must independently preserve upstream trust. MUST reject untrusted connections or content and retain security diagnostics; direct access after a security failure is permitted only with independently established upstream trust and intact native verification. Waiting periods MUST be bounded and configurable; avoid unnecessary repeated attempts and support per-repository fallback where technically supported. | DEC-004; REV-007 |
| FR-008 | MUST automatically resume cache use after recovery, without requiring manual client reconfiguration. Recovery MUST preserve native trust and integrity checks and work without interactive intervention. | DEC-004; REV-007 |
| FR-009 | MUST provide server and client CLI interfaces for all mandatory administrative operations and a server operational TUI presenting the indicators defined in FR-012. Administrative feature parity in the TUI is not required. | DEC-007 |
| FR-010 | MUST provide automatic storage management with administrator-configurable global capacity and retention policy and visibility of disk usage. Capacity protection takes precedence over retention; asynchronous cache limits must not be represented as instantaneous hard quotas. MUST prioritize native NGINX capacity and retention mechanisms, expose storage pressure, avoid new cache writes when necessary and degrade safely to uncached delivery where feasible or client fallback. MUST resume normal operation when safe. Cache eviction MUST NOT remove configuration, certificates, private keys, administrative backups or unrelated data. | DEC-008; REV-012 |
| FR-011 | MUST preserve cache data during normal repository removal and reinstall where safe, subject to normal retention and capacity policies. | DEC-008,016 |
| FR-012 | MUST expose service and repository status, storage usage/free space, errors, HIT/MISS/BYPASS, hit ratio, traffic volumes and estimated bandwidth savings, globally and per repository where applicable, with bounded history. MUST define the observation scope, units, time window and classification of cache outcomes, distinguish server-observed BYPASS from direct client fallback, and identify unobserved events as unavailable rather than zero. Bandwidth savings MUST be identified as estimates with a documented methodology; no distributed client telemetry is required. | DEC-009; REV-013 |
| FR-013 | MUST provide automated server/client installation with preflight checks, preview, configurable settings, non-interactive operation and idempotent behaviour. Preview must not modify managed system configuration; sensitive changes require explicit authorization, including in non-interactive mode. MUST prepare and validate changes before activation, use atomic changes where practicable, detect incomplete operations and relevant configuration conflicts, and recover automatically only when safe. | DEC-015; REV-010,011 |
| FR-014 | MUST provide administrator-controlled version checks, updates and uninstallation, with backups and recovery where safe; destructive data removal requires explicit authorization. MUST detect incomplete operations and relevant external configuration changes before update, uninstall or restoration; avoid blind restoration and preserve legitimate external changes. Unsafe or ambiguous recovery requires actionable diagnostics and administrator intervention. | DEC-016; REV-010,011 |
| FR-015 | MUST support reversible client configuration changes, preserve unrelated settings and restore original repository configuration safely. MUST limit changes to identifiable managed elements, detect relevant external or concurrent changes before overwriting affected configuration, preserve unrelated changes and stop the affected operation when conflicts cannot be resolved safely. Unattended execution MUST NOT silently authorize conflicting or destructive changes. | DEC-002,015,016; REV-010,011 |
| FR-016 | CONDITIONAL: clients identify and propose repositories; proposals remain inert until explicit administrator approval and validated activation. If not suitable for MVP, use manual administrator addition. | DEC-003,013 |
| FR-017 | CONDITIONAL: per-repository storage overrides and selective cleanup, subject to review of existing implementation, ownership guarantees and proportional effort. Selective cleanup, if included, MUST NOT remove content with ambiguous ownership or affect unrelated repositories. | DEC-008; REV-014 |
| FR-018 | MUST support installation of explicitly selected RepoCache versions from a trusted distribution source with integrity verification and controlled dependencies. | DEC-017 |

## 5. Security requirements

| ID | Requirement | Decision |
|---|---|---|
| SR-001 | MUST preserve native package and repository metadata signature and integrity verification. Never bypass distribution trust checks. | DEC-004,014 |
| SR-002 | MUST NOT present corrupted or tampered content as valid; preserve upstream trust and fail safely on integrity errors. MUST preserve metadata freshness and consistency with package content, reject invalid content and prevent reuse based on unproven equivalence, including after upstream configuration changes. MUST NOT extend expired metadata validity or weaken native checks to improve cache efficiency. | DEC-001,004,014; REV-008,014 |
| SR-003 | MUST use HTTPS for RepoCache client/server communication by default, supporting an operator-managed self-signed certificate without a PKI dependency. | DEC-010,011 |
| SR-004 | MUST establish server trust using an authentically obtained certificate or independently verified fingerprint; never silently trust an unknown certificate or disable verification. Prefer scoped trust where supported. Expired or untrusted replacement certificates must be rejected; renewal and replacement require a secure operator-controlled trust transition, without a dedicated certificate-management infrastructure. | DEC-012 |
| SR-005 | MUST apply least privilege and native OS access controls; protect private keys, configuration and persistent storage. | DEC-007,010,015 |
| SR-006 | MUST target internal network deployment without requiring public exposure or individual client authentication for normal MVP cache consumption. | DEC-010,013 |
| SR-007 | MUST prevent unauthorized configuration and repository activation. Unauthenticated cache consumption does not authorize administrative operations. Administrative operations require appropriate OS authorization; conditional remote proposal intake must be separately assessed and must not weaken existing authentication or input-validation controls. | DEC-003,013 |
| SR-008 | MUST preserve security checks during fallback and recovery; certificate or integrity failures must not trigger insecure bypasses. Reject untrusted content and connections; any independently trusted direct fallback must retain security diagnostics and native verification. | DEC-004,012 |
| SR-009 | MUST validate repository inputs and prevent unsafe upstream access, including SSRF and unintended access to internal services. | DEC-003,014; derived security control |
| SR-010 | MUST avoid logging credentials, private keys or unnecessary sensitive information; bound log and metric retention. | DEC-009,011; derived security control |
| SR-011 | MUST verify distribution artifact integrity against a trusted reference. The distribution source and integrity reference must be explicitly trusted through an authenticated channel. A checksum alone is not proof of authenticity. Own release signing is not mandatory for the MVP. | DEC-017 |
| SR-012 | MUST preserve native security enforcement, including SELinux enforcing on supported AlmaLinux VM validation environments; do not require disabling host security controls. | DEC-018 |

## 6. Non-functional requirements

| ID | Requirement | Decision |
|---|---|---|
| NFR-001 | Core logic MUST be independent of CLI, TUI and potential future frontends; CLI and TUI MUST share core business logic, metric calculations and security controls; no speculative API layer is required. | DEC-007 |
| NFR-002 | MUST use native Linux facilities without requiring virtualization-specific APIs or detection absent a demonstrated functional need. | DEC-018 |
| NFR-003 | MUST be suitable for unattended automation, including Ansible-driven operation, without requiring an Ansible integration product. | DEC-004,015 |
| NFR-004 | MUST protect disk capacity and provide observable storage pressure; capacity protection takes precedence over retention. MUST handle write failures and insufficient capacity with controlled degradation and diagnostics, without corruption or silent loss of administrative configuration; distinguish asynchronous policy targets from hard quotas. | DEC-008; REV-012 |
| NFR-005 | MUST distinguish measured values, estimates and unavailable metrics; unavailable data must not be reported as zero. MUST document metric denominators, classification, attribution and estimation assumptions; distinguish observed server traffic from unobserved direct client traffic. | DEC-009; REV-013 |
| NFR-006 | MUST support predictable failure and recovery with actionable diagnostics; rollback may only be offered where compatibility is established. MUST detect interrupted administrative operations, minimize inconsistent states through native mechanisms, preserve applicable ownership, permissions and SELinux contexts, and provide safe recovery or actionable instructions when automatic recovery is unsafe. | DEC-004,016; REV-010,011 |
| NFR-007 | MUST avoid unnecessary complexity and preserve unrelated system configuration. | DEC-007,015,016 |

## 7. Explicit exclusions

- Full mirrors, prefetching and speculative downloads.
- Central remote management of clients; autonomous RepoCache updates.
- Private or authenticated upstream repositories.
- Mandatory individual client authentication for ordinary cache use.
- Client TUI development; mandatory administrative feature parity between server CLI and TUI.
- Web frontend, public exposure, enterprise features, mandatory PKI, ACME automation and CA management.
- Prometheus/Grafana integration and external monitoring requirements.
- Bespoke multi-level eviction engines and privileged cache sweepers.
- Mandatory own release signing, signing-key infrastructure and formal public release pipeline.
- Dedicated LXC qualification, virtualization-specific product requirements and exhaustive platform combinations.
- Server support beyond AlmaLinux 10; client support beyond Debian 13 and AlmaLinux 10; commitments to additional distributions or public adoption.

## 8. Acceptance criteria

All three gates require documented evidence and owner acceptance. Conditional requirements become mandatory only if explicitly included following gap analysis.

### Incremental integration and delivery (REV-015)

- Individual changes may be integrated after applicable technical checks, review and explicit owner authorization of the merge. Integration does not authorize release or installation.
- Intermediate deliveries are permitted for coherent, declared functional scope, with applicable technical and native operational validation, all necessary security and operational safeguards, and explicit owner authorization for delivery and installation. Missing functionality must be disclosed; required safeguards must not be deferred. Unresolved material vulnerabilities or unsafe operation block delivery.
- Each intermediate delivery identifies the version, exact commit, scope, limitations, validation evidence and trusted artifact integrity reference. No additional delivery-management infrastructure is required.
- A full MVP candidate satisfies all mandatory requirements (including explicitly included conditional requirements) and Gates 1 and 2. Final MVP acceptance requires Gate 3 as well. Intermediate use does not imply final acceptance.

These distinctions align with DEC-GOV-001, DEC-GOV-002, DEC-GOV-004 and DEC-GOV-005 without changing existing repository policies before formal reconciliation.

### Gate 1 — Technical validation

| ID | Evidence required |
|---|---|
| AC-101 | Mandatory requirements traced to implementation and appropriate automated tests; exclusions respected. |
| AC-102 | Unit, integration and security tests pass; skipped or unsupported tests are explicitly reported, not treated as successful. |
| AC-103 | Review confirms safe defaults, least privilege, native trust preservation and no unresolved security or functional blocker to acceptance. |

### Gate 2 — Operational validation

Validate the server on an AlmaLinux 10 VM and clients on Debian 13 and AlmaLinux 10 VMs using native services, with SELinux enforcing on AlmaLinux. No Debian server validation or exhaustive platform combinations are required.

| ID | Evidence required |
|---|---|
| AC-201 | Clean server/client installation, repeated installation and configuration preview/apply work without unrelated changes; preview is non-mutating and sensitive changes require explicit authorization in interactive and unattended modes. Demonstrate safe interruption and write-failure handling, detection of incomplete operations, rejection of invalid configuration before activation, and safe recovery or actionable instructions; preserve applicable ownership, permissions and SELinux contexts. |
| AC-202 | Native APT and DNF operations succeed using approved public repositories with signature verification intact. |
| AC-203 | Repeated equivalent package requests demonstrate cache reuse (HIT and upstream traffic evidence) and valid package bytes. Demonstrate metadata freshness following upstream changes, consistency of metadata and packages, and no invalid reuse across repository origins, relevant request variants, partial versus complete content or changed upstream configuration. Verify safe non-reuse of expired or ineligible content and behaviour during upstream loss without extending validity. |
| AC-204 | Cache outage and recovery demonstrate automatic direct fallback and return to cache, including non-interactive operation and bounded waits; distinguish availability failures from security failures. Cover stopped service, unreachable server, non-responsive service and partial repository failure (per-repository fallback where supported), certificate and integrity failures, upstream unavailability, and recovery; verify security diagnostics and independently trusted direct access or safe failure. |
| AC-205 | Valid server trust succeeds; unknown or invalid trust and tampered content are rejected without insecure bypass; demonstrate secure certificate replacement and rejection of expired certificates. |
| AC-206 | Storage pressure, retention and restart behaviour are safe; normal removal preserves cache subject to policy. Demonstrate capacity protection and report the actual semantics of configured limits. Exercise normal cache growth, external disk growth, write failure and space recovery; verify observable pressure, controlled degradation, safe return to normal operation, preservation of non-cache data and absence of destructive cross-repository cleanup. If selective cleanup is included, demonstrate ownership guarantees. |
| AC-207 | Server CLI and operational TUI status and metrics consistently reflect observed events, with estimates and unavailable values identified; shared security controls are respected. Use known request sequences and different response sizes to verify classifications, denominators, observed traffic and estimates; distinguish BYPASS from unobserved direct fallback, verify missing-data handling, bounded retention and documented counter/history behaviour across restarts. |
| AC-208 | Supported update/uninstall and restoration paths preserve required data and unrelated settings; unsupported rollback is not claimed. Exercise interrupted lifecycle operations and external changes to managed and unmanaged configuration, including added repositories and incompatible backups. Demonstrate preservation of legitimate changes, safe conflict detection, controlled non-interactive failure and recovery without silent overwrites. |
| AC-209 | Repository discovery, administrator selection and activation work; conditional proposal workflow is tested only if included; unauthorized administrative operations must be rejected. Demonstrate generic configuration of compatible official and third-party repositories without repository-specific code; reject incompatible or unsafe configurations before activation, with diagnostics and preservation of original client configuration. |

### Gate 3 — Owner acceptance

Deploy and use RepoCache in the actual homelab. Confirm stable routine updates, cache reuse, observed reduction in redundant upstream traffic, safe fallback and recovery, satisfactory CLI administration, and useful operational information in the server TUI. The intended server is AlmaLinux 10 in LXC; no separate LXC qualification campaign is required. The owner determines acceptance after sufficient real use. No fixed duration or savings target has been approved.

### Distribution evidence (Gate 1)

AC-103 review must also establish trusted artifact provenance, integrity-reference verification and controlled dependencies without requiring own release signing.

## 9. Decision register

| Decision | Approved direction |
|---|---|
| DEC-001 | On-demand cache; no mirror or prefetch. |
| DEC-002 | Local client management and discovery; administrator selection. |
| DEC-003 | Administrator-approved repository proposals as conditional MVP scope; manual addition as fallback scope. |
| DEC-004 | Transparent native workflows, automatic fallback and recovery. |
| DEC-005 | Server: AlmaLinux 10 only; clients: Debian 13 and AlmaLinux 10. |
| DEC-006 | Personal homelab; no enterprise scope. |
| DEC-007 | Frontend-independent core; mandatory server/client CLI and server operational TUI; client TUI and Web frontend out of scope. |
| DEC-008 | Automatic storage management with administrative control; recover previous specification for gap analysis. |
| DEC-009 | Operational and cache-efficiency monitoring. |
| DEC-010 | Internal deployment; no internal PKI dependency. |
| DEC-011 | Self-signed HTTPS initially; future CA options are not commitments. |
| DEC-012 | Authentic certificate or independently verified fingerprint trust establishment. |
| DEC-013 | No individual client authentication initially; future evolution possible. |
| DEC-014 | Compatible official and third-party public repositories. |
| DEC-015 | Automated installation under administrator control. |
| DEC-016 | Automated lifecycle operations under administrator control. |
| DEC-017 | Simplified trusted distribution; own signing not mandatory. |
| DEC-018 | Technical, VM operational and real homelab acceptance; AlmaLinux 10 server, Debian 13 and AlmaLinux 10 clients; no dedicated LXC gate. |

## 10. Open questions and gap-analysis agenda

| ID | Question / evidence needed |
|---|---|
| OQ-001 | Demonstrate native APT and DNF fallback/recovery, including timeouts and distinct failure modes. Do not assume equivalent capabilities. Prioritize feasibility across availability, trust, integrity and partial repository failures; determine safe diagnostics and direct fallback behaviour. |
| OQ-002 | Determine secure, preferably scoped self-signed trust provisioning for both package managers, certificate replacement and non-interactive use. |
| OQ-003 | Evaluate repository proposal maturity and reconcile remote intake authentication with DEC-013. Consider offline export or manual addition rather than weakening controls. |
| OQ-004 | Recover previous storage policy specification and assess native NGINX limits, free-space protection, per-repository overrides and selective cleanup. Do not assume max_size is a hard instantaneous quota. Assess degradation under disk pressure, write failures and recovery using native NGINX mechanisms; retain the prior no-bespoke-eviction decision. |
| OQ-005 | Establish metric definitions, retention, attribution and estimation methodology. Define denominators, observation boundaries, NGINX outcome mapping, byte accounting, estimated savings and restart behaviour without distributed telemetry. |
| OQ-006 | Determine supported lifecycle/version transition paths and whether migration from earlier releases is required. Assess atomicity, interrupted-operation detection, safe recovery and external configuration conflict handling using native mechanisms. |
| OQ-007 | Reconcile existing release signing and publication gates with DEC-017; establish trusted artifact provenance and integrity checks before changing controls. |
| OQ-008 | Recover previous acceptance criteria and identify existing evidence, gaps and native VM test infrastructure. Distinguish per-PR checks, intermediate-delivery evidence and full MVP gate evidence. |
| OQ-009 | Determine repository compatibility boundaries, upstream TLS handling, metadata freshness and cache eligibility rules. Assess mutable versus content-identified metadata, safe revalidation, redirects, mirrorlists/metalinks, cache key equivalence and origin isolation, upstream changes and partial responses. |
| OQ-010 | Establish measurable timeout, resource and retention defaults based on evidence and owner needs. |
| OQ-011 | Assess existing server TUI architecture, maturity, dependencies, security and ability to present FR-012 indicators; determine reuse or adaptation based on evidence. |

## 11. Prior project references to revisit

These are pointers for subsequent gap analysis, not evidence of current implementation or issue status. The approved baseline is based on the approved conversation decisions, not a fresh repository audit.

- [Operational metrics #14](https://github.com/repocache-project/repocache/issues/14)
- [Native operational acceptance #19](https://github.com/repocache-project/repocache/issues/19)
- [Client repository configuration #24](https://github.com/repocache-project/repocache/issues/24)
- [Repository requests #15](https://github.com/repocache-project/repocache/issues/15), [activation #96](https://github.com/repocache-project/repocache/issues/96)
- [TLS #30](https://github.com/repocache-project/repocache/issues/30)
- [Storage policy #97](https://github.com/repocache-project/repocache/issues/97), [eviction decision #94](https://github.com/repocache-project/repocache/issues/94), [repository removal #95](https://github.com/repocache-project/repocache/issues/95)
- [Release policy #76](https://github.com/repocache-project/repocache/issues/76)

## 12. Change control

### Revision history

| Revision | Changes |
|---|---|
| 0.1 | Initial draft based on DEC-001 through DEC-018. |
| 0.2 | REV-001: distinguish availability and security failures; REV-002: certificate lifecycle; REV-003: separate cache consumption and administrative authorization; REV-004: storage limit semantics; REV-005: explicit authorization and non-mutating preview; REV-006: trusted distribution provenance. No scope expansion. |
| 0.3 | Consolidated joint review: AlmaLinux 10 server only; mandatory operational server TUI; shared core and security controls; updated exclusions, acceptance matrix and decision register; OQ-011 and responsibilities added. |
| 1.0 | Formal owner approval of revision 0.3; no functional scope changes. |
| 1.1 | Formal owner approval of the consolidation of REV-007 through REV-015; existing requirement IDs, mandatory/conditional classification and product scope retained. |

### Second review decision traceability

| Revision | Approved model C | Affected requirements / acceptance |
|---|---|---|
| REV-007 | Trust-conditioned fallback and recovery | FR-007, FR-008, SR-008, AC-204 |
| REV-008 | Content-aware cache freshness and consistency | FR-001, SR-002, AC-203 |
| REV-009 | Generic compatibility with validated activation | FR-002, FR-003, AC-209 |
| REV-010 | Safe administrative operations and proportionate recovery | FR-013–FR-015, NFR-006, AC-201, AC-208 |
| REV-011 | Non-intrusive management and conflict detection | FR-013–FR-015, AC-208 |
| REV-012 | Native capacity management and controlled degradation | FR-010, NFR-004, AC-206 |
| REV-013 | Local enriched metrics with explicit observation limits | FR-012, NFR-005, AC-207 |
| REV-014 | Logical isolation with shared storage | FR-001, FR-017, SR-002, AC-203, AC-206 |
| REV-015 | Controlled incremental deliveries | Section 8, OQ-008 |

### Approval and traceability

Revision 1.1 is formally approved by the owner and supersedes revision 1.0 as the functional baseline. Revision 1.0 is retained as a historical baseline. Neither baseline authorizes implementation, deletion, security-control relaxation or repository changes. Subsequent derived requirements and acceptance interpretations require owner review. Maintain traceability from requirements to implementation, tests and acceptance evidence. Changes to scope require explicit owner approval. Existing repository policies remain in effect until formally reconciled.

### Responsibilities

| Responsibility | Owner | ChatGPT | Codex |
|---|---|---|---|
| Product vision | Decides | Advises | Consults |
| Requirements | Approves | Drafts | Analyzes |
| Architecture | Approves | Advises | Proposes |
| Implementation | Authorizes | Advises | Executes |
| Tests | Accepts | Analyzes | Executes |
| Scope changes | Decides | Advises | Proposes |
| Final acceptance | Decides | Advises | Provides evidence |

Maintain lightweight traceability from decisions to requirements, GitHub issues, pull requests, tests and acceptance evidence using existing repository mechanisms. No additional requirements-management platform is required.

