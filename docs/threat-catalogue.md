# Threat Catalogue

This catalogue lists every threat category that this framework can identify, across the three
layers of the risk engine:

| Layer | Count | Description |
|---|---|---|
| Built-in rules | 35 | Threats detected by the underlying threat-modeling platform itself |
| Extension rules | 62 | Threats added through the platform's own extension mechanism |
| Organization-specific categories | 86 | IL5-specific threats defined and injected by this organization's own risk engine |
| **Total** | **183** | |

The platform's seven model-authoring checks are left out. They flag mistakes in how a model was
built (an incomplete model, an asset or link that is defined but never used, or content that does
not match what a model element claims to be), not security threats, so they have no meaningful
likelihood or impact to catalogue.

## How to read each table

Threats are grouped into tables by focus area: Identity, Device and Infrastructure, Network and
Environment, Application, Artificial Intelligence, Data, Detection, Response, Recovery, and
Governance. Not every layer produces threats in every focus area. Each row gives two things in
particular:

- **Technology / Attribute / Behavior:** the technology, attribute, or behavior that causes the
  threat to be identified on a system component.
- **Likelihood / Impact:** the starting rating for the threat class, before any adjustment for
  the component it is found on. All three rule layers share one rating rubric (see the Risk
  Methodology document, "Risk calibration").

To keep the tables scannable, the reasoning behind each rating is collected in the
[Appendix](#appendix-likelihood-and-impact-justifications), in the same order, and it is grounded
in MITRE ATT&CK, CAPEC, and OWASP where a genuine mapping exists. Likewise, the meaning of each
Technology / Attribute / Behavior term is collected in the
[Glossary](#appendix-technology--attribute--behavior-glossary).

Every statement in this catalogue traces to the engine's configuration. Where no external evidence
grounds a rating, or no genuine ATT&CK, CAPEC, or OWASP mapping applies, the appendix says so
plainly and names the rating as judgment rather than inventing a source.

## Methodology

A starting rating is not the final score reported for a finding. Every finding is then adjusted
for the component it lands on: its attractiveness to an attacker, whether it can be reached from
the internet, and its own confidentiality, integrity, or availability rating, whichever the threat
endangers. The companion Risk Methodology document (risk-methodology.md) defines each adjustment,
so this catalogue gives only the starting ratings.

---


## Identity


| Threat | Location | Description | Technology / Attribute / Behavior | Likelihood | Impact |
|---|---|---|---|---|---|
| Missing Authentication | Built-in platform rule | Sensitive or multi-tenant assets accept unauthenticated requests, letting attackers read or modify data. | Unauthenticated access to sensitive/multi-tenant assets | Likely | Medium |
| Missing Two-Factor Authentication (2FA) | Built-in platform rule | Human-accessed assets with highly sensitive data lack two-factor authentication. | Missing 2FA on sensitive human-accessed assets | Likely | Medium |
| Missing Identity Propagation | Built-in platform rule | Requests are not authorized against the end user's identity, so a compromised upstream component can reach other users' data. | Authorization ignoring propagated user identity | Possible | Low |
| Missing Identity Provider Isolation | Built-in platform rule | Identity providers/stores share a trust boundary with other assets, easing a pivot to identity assets. | Identity Provider, Identity Store (co-located) | Possible (same network segment). Likely (same execution environment) | Medium |
| Missing Identity Store | Built-in platform rule | Model has no identity store, so that component's risks go unseen (model-completeness gap). | Missing Identity Store | Unlikely | Low |
| Certificate Validation Service Soft-Fail Revocation Checking | Extension rule | Fail-open revocation checks let revoked certificates authenticate, especially in degraded (DDIL) conditions. | OCSP Responder, CRL Distribution Point | Possible | Medium |
| Insecure Session Management | Extension rule | Front end issues session tokens without secure handling, so stolen tokens grant prolonged access. | Web Application, Client Application | Likely | Medium |
| Broken Function-Level Authorization (BFLA) | Extension rule | Admin endpoints trust client role claims, so low-privilege users can invoke privileged functions. | Back-End API | Likely | High |
| Broken Object-Level Authorization (BOLA/IDOR) | Extension rule | Missing per-record access checks let users read, modify or delete others' records by changing IDs. | Back-End API | Likely | Medium |
| Broken Object Property Level Authorization (Mass Assignment) | Extension rule | Unrestricted field binding lets clients set privileged fields or receive unintended sensitive ones. | Back-End API | Possible | Medium |
| Multi-Tenant Data Isolation Failure | Extension rule | Weak tenant separation means one flaw exposes a whole organization's data to another tenant. | Multi-Tenant Deployment | Possible | High |
| Policy Exception: Local Authentication | Organization-specific category | A local login store (such as a break-glass account) bypasses the enterprise IdP, so conditional access and central deprovisioning do not apply to it. Missing MFA is the built-in two-factor rule. | Policy Exception: Local Authentication | Likely | Medium |
| Insecure Password Reset and Credential Recovery | Organization-specific category | Weak or long-lived reset links, or account-revealing messages, enable account takeover or enumeration. | Self-Service Password Reset, Account Recovery | Possible | Medium |
| OAuth 2.0 and OIDC Implementation Vulnerabilities | Organization-specific category | Token flaws (unchecked redirects, weak signature checks) let attackers forge or replay tokens to impersonate users. | OAuth 2.0 / OIDC Token Issuer, Token Validator | Possible | Medium |
| SAML Assertion Vulnerabilities | Organization-specific category | Flawed assertion processing allows altered, replayed or misattributed assertions, enabling sign-in as any user. | SAML Service Provider | Unlikely | High |
| Missing Token Binding on Session and Refresh Tokens | Organization-specific category | Tokens are not device-bound, so stolen tokens work anywhere, defeating phishing-resistant sign-in. | SSO Token Issuer without device binding | Likely | Medium |
| OAuth Illicit Consent Grant via Malicious Application Registration | Organization-specific category | Users can grant third-party apps persistent access without admin review. Access survives password resets. | SSO Authorization Server without admin consent governance | Possible | Medium |
| Self-Managed Directory Tier-0 Infrastructure Compromise | Organization-specific category | Self-run directory lacks enterprise tier-0 hardening. Compromise allows persistent impersonation of any identity. | Self-Managed Identity Infrastructure | Possible | High |
| Self-Managed Certificate Authority Template Privilege Escalation | Organization-specific category | Self-run CA lets low-privileged users request certificates for any identity, including administrators. | Self-Managed Identity Infrastructure | Likely | High |
| Self-Managed Hybrid Identity Synchronization Server Compromise | Organization-specific category | Self-run sync server holds on-prem and cloud credentials, enabling a pivot between both environments. | Self-Managed Identity Infrastructure | Possible | High |
| Exposed Administrative Interface Without Hardened Access Controls | Organization-specific category | Admin interface needs only ordinary sign-in. Compromise gives control of all data, accounts and settings. | Administrative Interface | Possible | High |
| Third-Party Vendor Remote Support Access Lifecycle Gap | Organization-specific category | Vendor remote access is not case-scoped or auto-expiring, leaving a standing entry point. | Vendor Remote Support Access | Possible | Medium |
| Standing Privileged Access with No Administrative Tiering | Organization-specific category | Permanent admin roles usable on ordinary workstations expose always-on powerful credentials. | Self-Managed Privileged Access | Likely | High |
| Privileged Session Credential Disclosure Without Vaulting or Brokering | Organization-specific category | Shared admin passwords are revealed directly, not brokered, enabling reuse and making rotation hard. | Self-Managed Privileged Access | Likely | High |
| Break-Glass Emergency Access Circular Dependency or Untested Procedure | Organization-specific category | Emergency access depends on the identity system it bypasses, or is untested, and may fail when needed. | Self-Managed Privileged Access | Unlikely | Medium |
| Over-Privileged Workload Identity and Cloud Control-Plane Pivot | Organization-specific category | Over-privileged or exposed workload identity lets a compromised workload control cloud resources. | Workload Cloud Service Identity | Likely | High |



## Device and Infrastructure


| Threat | Location | Description | Technology / Attribute / Behavior | Likelihood | Impact |
|---|---|---|---|---|---|
| Missing Cloud Hardening | Built-in platform rule | Cloud components not hardened per vendor best practices may be accessed in unintended ways. | Cloud Hosting (AWS, Azure, GCP, OpenShift) | Possible | Low |
| Missing Hardening | Built-in platform rule | High-attractiveness assets lack explicit hardening, making high-value targets easier to attack. | High RAA (55%+, 40%+ for data stores) | Unlikely | Low |
| Mixed Targets on Shared Runtime | Built-in platform rule | Mixing frontend, backend or data store targets on one runtime eases pivots to higher-value targets. | Mixed-Target Shared Runtime | Unlikely | Low |
| Container Platform Escape | Built-in platform rule | Escaping to the container platform gives control of every container on it. | Container Platform (Kubernetes, OpenShift) | Unlikely | High |
| Code Backdooring | Built-in platform rule | Compromised pipelines, dependencies or compilers (for example, XcodeGhost) ship backdoored artifacts to production. | Internet-Reachable Code Repository, Build Pipeline | Possible | Medium (one level lower for code inspection platforms) |
| Service Registry Poisoning | Built-in platform rule | Poisoned registry endpoints or configuration can lead to a sensitive data breach. | Service Registry | Unlikely | Medium |
| Dangerous Container Linux Capabilities | Extension rule | Excess capabilities (CAP_SYS_ADMIN, CAP_NET_ADMIN, CAP_SYS_PTRACE) enable escape or credential theft. Each is CAT II STIG. | Containerized Workload | Possible | Medium |
| Endpoint Security Management Console Fleet-Wide Compromise Path | Extension rule | A compromised EDR console can push code fleet-wide, turning defensive tooling into total compromise. | EDR Management Console | Unlikely | High |
| Mutable Container Filesystem | Extension rule | Writable root filesystem lets attackers modify binaries and persist. Compounds code-execution findings. | Containerized Workload | Possible | Low |
| Missing Endpoint Security Agents | Extension rule | VM lacks EDR or log forwarding, so persistence and lateral movement go undetected. | Virtual Machine | Likely | Low |
| Space Vehicle Onboard Command Authentication and Bus Segmentation Gap | Extension rule | Spacecraft without onboard command authentication or segmentation let any arriving command reach critical subsystems. | Spacecraft | Unlikely | High |
| Unhardened OS / Missing Patch Management | Extension rule | VM lacks a STIG baseline and automated patching, accumulating vulnerabilities that ease privilege escalation. | Virtual Machine | Likely | Medium |
| Untrusted Container Image Supply Chain | Extension rule | Unverified images, including backdoored base images or layers, can bring vulnerabilities or malware inside the boundary. Rated like a compromised build dependency. | Containerized Workload | Likely | Medium |
| Vulnerability Scanner Privileged Credential Exposure | Extension rule | Credentialed scanner holds enclave-wide privileged access and a weakness map, an ideal lateral-movement hub. | Credentialed Vulnerability Scanner | Possible | High |
| Container Runs as Root (Policy Exception) | Organization-specific category | Container runs as root or with extra privileges, easing takeover of the host. | Policy Exception: Container Runs as Root | Possible | Medium |
| Policy Exception: Direct Admin Access | Organization-specific category | VM exposes remote admin ports directly, inviting continuous password guessing and exploitation. | Policy Exception: Direct Admin Access (only where the built-in unguarded-access-from-internet does not already fire) | Likely | High |
| Self-Managed Out-of-Band Management Controller Compromise | Organization-specific category | Unhardened server management controller (for example, weak password) gives invisible remote control, including wipe and reinstall. | Self-Managed Physical Server | Possible | High |
| Self-Managed Below-OS Firmware Persistence Gap | Organization-specific category | OS-only patching leaves firmware exposed. Firmware implants survive reinstall and evade OS checks. | Self-Managed Physical Server | Unlikely | Medium |
| Self-Managed Boot Integrity Bypass | Organization-specific category | No secure boot, so startup tampering and boot-level malware persist undetected. | Self-Managed Physical Server | Unlikely | Medium |


## Network and Environment


| Threat | Location | Description | Technology / Attribute / Behavior | Likelihood | Impact |
|---|---|---|---|---|---|
| DoS-risky Access Across Trust-Boundary | Built-in platform rule | Availability-critical assets reached across trust boundaries are more exposed to denial of service. | Cross-boundary access to availability-critical assets | Possible | Low |
| Missing Network Segmentation | Built-in platform rule | Sensitive assets sharing a segment with less-protected assets give attackers an easy lateral path. | Unsegmented sensitive assets (RAA 50%+) | Unlikely | Low |
| Missing Web Application Firewall (WAF) | Built-in platform rule | Web apps without a WAF let standard attack patterns through unfiltered. | Cross-boundary web traffic without WAF | Possible | Low |
| Unguarded Access From Internet | Built-in platform rule | Sensitive assets reachable from the internet without a protecting proxy can be attacked directly. | Unproxied internet access to sensitive assets | Likely | Low |
| Unguarded Direct Datastore Access | Built-in platform rule | Data stores reached directly across trust boundaries can be attacked without an application guard. | Direct cross-boundary data store access | Possible | Low |
| Unencrypted Communication | Built-in platform rule | Unencrypted connections carrying sensitive data let network attackers eavesdrop. | Unencrypted Communication Links | Possible (Likely when crossing a network trust boundary) | Medium |
| Air Ground Station Command-Link Hijack and Unencrypted Telemetry/Video Downlink | Extension rule | Unauthenticated line-of-sight command links enable hijack. Unencrypted downlinks expose video, as seen in real incidents. | Aircraft Ground Control Station, Drone Ground Control Station | Possible | Medium |
| Air Vehicle GPS/PNT Spoofing-Induced Navigation Hijack and Physical Capture Data Exposure | Extension rule | Spoofed or jammed GPS can redirect or crash aircraft. Captured airframes expose keys and mission data. | Aircraft, Drone | Likely | Medium |
| CDS Data Diode Unidirectionality Verification and Feed Integrity Gap | Extension rule | An unverified diode could hide a return channel, and corrupted forward content passes uninspected. | CDS Data Diode | Unlikely | High |
| CDS Guard Filter Rule-Set Staleness and Undocumented Bypass Path | Extension rule | Stale filter rules or undocumented admin overrides silently defeat the guard's content inspection. | CDS Content-Inspection Guard | Possible | Medium |
| ICS/PACS Controller Unauthenticated Industrial Protocol Command Injection | Extension rule | Unauthenticated protocols (Modbus, BACnet, DNP3, Wiegand) let anyone reaching the controller inject commands or logic. | ICS Controller, PACS Controller | Likely | High |
| Missing Network Micro-Segmentation | Extension rule | No default-deny policy, so one compromised container can reach every workload in the cluster. | Containerized Workload outside a network-policy namespace-isolation boundary | Possible | Low |
| CSfC Network Encryptor Common-Mode Failure | Extension rule | If CSfC's two encryption layers collapse or share components, classified/CUI plaintext can silently cross the boundary. | CSfC Network Encryptor | Unlikely | High |
| Rogue Ground Station Impersonation | Extension rule | Uplinks relying on obscurity let a rogue station send commands the spacecraft accepts as legitimate. | Satellite Ground Station | Unlikely | High |
| No Macro or Micro-Segmentation of Self-Managed Network | Organization-specific category | Self-run network allows unrestricted lateral traffic, so one compromise reaches every system. | Self-Managed Network | Possible | Low |
| Rogue Access Point and Evil-Twin Credential Harvesting on Self-Managed Wireless | Organization-specific category | No impostor-AP detection on self-run wireless lets nearby fake access points harvest credentials. | Self-Managed Network (once per network trust boundary, on its edge asset) | Unlikely | Medium |
| Missing Route Origin Validation on Self-Managed External Routing | Organization-specific category | Self-run routing lacks origin validation, so false announcements can silently redirect traffic. | Self-Managed Network (once per network trust boundary, on its edge asset) | Unlikely | Low |
| CDS: Classification Marking Validation Bypass | Organization-specific category | App confirms markings exist but not that they are correct, risking a formal data spill. | Low-Side CDS Submitter | Possible | Medium |
| CDS: Misclassification and Insufficient Transfer Audit Trail | Organization-specific category | Classification is human judgment. Incomplete or tampered audit trails prevent spill reconstruction. | Low-Side CDS Submitter, High-Side CDS Submitter | Possible | Low |
| CDS: Unsafe Processing of CDS-Sourced Inbound Content | Organization-specific category | CDS-approved content is under-validated, so approved files can still exploit processing flaws. | Low-Side CDS Receiver | Possible | Medium |
| CDS: Transfer Broker Unauthorized Write and Queue Injection | Organization-specific category | Direct writes to the staging queue bypass marking checks and leave no audit record. | Low-Side CDS Transfer Queue | Unlikely | Medium |
| CDS: Inadvertent Above-Releasable Content Inclusion in Downward Release | Organization-specific category | Human review can miss sensitive metadata, revision history or embedded objects, causing a downward spill. | High-Side Downward Release Submitter | Likely | Medium |
| CDS: Release Authority Bypass on High-Side Downward Transfer | Organization-specific category | Process flaws, queue writes or privilege escalation could skip mandatory release-authority approval. | High-Side Downward Release Submitter | Unlikely | Medium |
| CDS: Malicious Insider Abuse of Authorized Release Privileges | Organization-specific category | A cleared user with release authority could knowingly release unauthorized content, evading all technical controls. | High-Side Downward Release Submitter | Unlikely | High |
| CDS: Low-to-High Content Integrity and Influence Risk | Organization-specific category | Approved low-side content is not checked for accuracy, so falsified data can corrupt high-side decisions. | High-Side CDS Receiver | Possible | Medium |
| CDS: High-Side Transfer Broker Unauthorized Access and Queue Tampering | Organization-specific category | Unauthorized writes to the high-side staging queue bypass release approval and sanitization. | High-Side CDS Transfer Queue | Unlikely | Medium |
| CDS: Transfer Interface Covert Channel Exposure | Organization-specific category | Timing, storage or feedback patterns can leak data across the CDS, undetectable by content inspection. | CDS Submitter, CDS Receiver | Unlikely | Low |
| Deprecated TLS Versions and Weak Cipher Suites | Organization-specific category | Outdated TLS or weak ciphers (POODLE, SWEET32) allow decryption or downgrade by network attackers. | TLS Termination (Deprecated Versions/Ciphers) | Unlikely | Low |



## Application


| Threat | Location | Description | Technology / Attribute / Behavior | Likelihood | Impact |
|---|---|---|---|---|---|
| Cross-Site Request Forgery (CSRF) | Built-in platform rule | Attackers trick logged-in users into unwanted actions via an attacker-controlled site. | Web Application | Possible (Unlikely for administrative connections) | Low |
| Cross-Site Scripting (XSS) | Built-in platform rule | XSS lets attackers hijack sessions and steal or modify data. Same-domain apps add risk. | Web Application | Likely | Medium |
| LDAP-Injection | Built-in platform rule | LDAP injection lets attackers read more directory data than allowed. | LDAP/LDAPS Connection | Possible (Unlikely for administrative connections) | Medium |
| Missing Build Infrastructure | Built-in platform rule | Custom code is modeled without build infrastructure, hiding supply-chain risks. | Custom Code Without Build Infrastructure | Unlikely | Low |
| Missing File Validation | Built-in platform rule | Assets accepting files without strict name/type validation can receive malicious files. | File Upload | Possible | Medium |
| Path-Traversal | Built-in platform rule | Path traversal or local file inclusion exposes configuration, credentials or business data. | File Storage | Likely (Possible for administrative connections) | Medium |
| Push instead of Pull Deployment | Built-in platform rule | Push deployment exposes a deployment interface on every production target, enlarging attack surface. | Push Deployment, CI/CD Pipeline | Unlikely | Low |
| Search-Query Injection | Built-in platform rule | Search engines (for example, Apache Solr) may allow query injection, exposing the index or enabling code execution. | Search Engine | Possible (Unlikely for administrative connections) | Medium |
| Server-Side Request Forgery (SSRF) | Built-in platform rule | Manipulated outgoing server calls (SSRF/LFI/RFI) reach sensitive services or files. | Outgoing Web Connection | Possible (fixed Unlikely for administrative connections) | Medium |
| SQL/NoSQL-Injection | Built-in platform rule | SQL/NoSQL injection lets attackers steal, modify data and possibly execute code. | Data Store, Database | Likely (fixed Possible for administrative connections) | High |
| Unchecked Deployment | Built-in platform rule | Pipelines without SAST/DAST/IAST, dependency or container scanning let vulnerabilities reach deployment. | Development Asset, CI/CD Pipeline | Likely | Low |
| Untrusted Deserialization | Built-in platform rule | Native deserialization (Java, .NET) of untrusted data enables code execution. | Serialized Object Input, EJB, IIOP, Java RMI | Possible (Likely when an IIOP or Java RMI connection crosses a network trust boundary) | High |
| XML External Entity (XXE) | Built-in platform rule | XXE lets attackers read local files or reach other components' services and files. | XML Input | Possible | Medium |
| CI/CD Pipeline and Admission-Policy Tampering Outside Repository Trail | Extension rule | Console access lets anyone alter pipeline security gates outside version control, leaving no review trail. | CI/CD Pipeline | Unlikely | Medium |
| Dependency Confusion via Unclaimed Internal Package Namespace | Extension rule | Public-index fallback lets an attacker's higher-versioned package under an internal name run in builds. | CI/CD Pipeline | Possible | High |
| Malicious Package Install-Script Execution on CI Runner | Extension rule | Install scripts run automatically during fetch, executing malicious code before any scan. | CI/CD Pipeline | Likely | High |
| Mishandling of Exceptional Conditions | Extension rule | Errors in auth/validation checks fail open or leak details. Attackers trigger them to bypass controls. | Request/Job Processing Logic | Possible | Low |
| OS Command Injection | Extension rule | Custom code builds OS commands from unsanitized input, enabling arbitrary command execution and host compromise. | Custom Code, Request/Job Processing | Likely | High |
| Vulnerable and Outdated Third-Party Dependency | Extension rule | Custom code's libraries are not continuously checked against vulnerability databases, leaving known flaws exploitable. | Custom Code, Third-Party Dependency | Likely | Medium |
| Server-Side Template Injection and RCE | Organization-specific category | Code, formulas or templates built from user input let attackers run commands and compromise the server. | Dynamic Code/Template Execution | Likely | High |
| Malicious Archive Processing (Zip Slip and Decompression Bombs) | Organization-specific category | Crafted archives write files outside the extraction directory or expand until disk or memory runs out. | File Upload (archive extraction) | Possible | Medium |
| Server-Side PDF Generation Injection | Organization-specific category | Server-side web-to-PDF rendering can load attacker URLs/files, reading local files or cloud metadata. | Server-Side PDF Generation | Possible | Medium |
| Email Header Injection and Sending Abuse | Organization-specific category | Unsanitized email fields let attackers redirect mail or relay spam and phishing. | Email Sending | Unlikely | Low |
| Webhook Signature Verification Bypass | Organization-specific category | Unsigned webhooks let anyone knowing the URL send fake notifications triggering business actions. | Webhook Receiver | Possible | Low |
| Bulk Import/Export Data Abuse | Organization-specific category | Bulk import/export without per-record checks lets low-privilege users dump or overwrite data at scale. | Bulk Import/Export | Possible | Medium |
| GraphQL Introspection, Query Depth, and Authorization Gaps | Organization-specific category | Open introspection, unlimited query depth and missing field auth aid mapping and resource exhaustion. | GraphQL | Likely | Low |
| Search Index Abuse and Data Exposure | Organization-specific category | Weak search-engine access controls let crafted queries bypass app permissions to harvest data or exhaust resources. | Search Engine or Search Index asset. An app with built-in search (feature:search-index) | Possible | Medium |
| WebSocket Origin Validation and Authentication Gaps | Organization-specific category | WebSockets without origin or session checks let malicious sites hijack a user's connection. | Incoming ws/wss link (or feature:websocket where the protocol is not modeled) | Possible | Low |
| Permissive CORS and Missing Browser Framing/Content Policy | Organization-specific category | Permissive CORS or missing framing protection lets hostile sites read data or clickjack users. | Asset called by a browser | Possible | Low |
| Background Job Parameter Injection and Authorization Bypass | Organization-specific category | Background jobs run without rechecking permissions, using stale rights or tampered queue parameters. | Background Job, Scheduled Job | Possible | Low |
| Application Cache Poisoning and Sensitive Data Persistence | Organization-specific category | Poorly keyed or unauthenticated caches leak one user's data to another or allow internal tampering. | Application Cache | Possible | Medium |
| Unauthorized Marketplace Plugin | Organization-specific category | Third-party add-ons run with the application's full privileges if malicious or compromised. | Third-Party Add-On | Possible | Medium |
| VDI Clipboard Data Exfiltration | Organization-specific category | VDI copy-paste lets insiders exfiltrate data past network DLP without alerts. | VDI Session, Clipboard | Unlikely | Low |
| Public API Abuse and Asymmetric DoS | Organization-specific category | Unlimited public API rate, size or load lets attackers degrade service or inflate cloud costs. | Public API | Likely | Medium |
| Improper API Inventory Management | Organization-specific category | Forgotten old or test API versions stay reachable, unpatched and unmonitored. | Public API | Possible | Low |
| Unrestricted Access to Sensitive Business Flows | Organization-specific category | Valuable multi-step business flows lack anti-automation, allowing abuse at ordinary request rates. | Business Flow Automation | Likely | Medium |
| Unsafe Consumption of APIs | Organization-specific category | Unchecked third-party API responses feed malicious or faulty data into processing. | Third-Party API | Possible | Medium |
| Dangling DNS Record and Subdomain Takeover | Organization-specific category | DNS records pointing to deleted cloud resources let attackers host content under trusted names. | Public endpoint (internet: true, called from outside), DNS Record | Possible | Low |



## Artificial Intelligence


| Threat | Location | Description | Technology / Attribute / Behavior | Likelihood | Impact |
|---|---|---|---|---|---|
| Adversarial Evasion Against Model Decision Boundary | Extension rule | Subtly perturbed inputs push models to wrong decisions, defeating controls that trust model output. | Model-Serving Platform | Possible | Medium |
| Agent Identity and Privilege Abuse | Extension rule | An agent, tool server or AI gateway calling under its own identity is a confused deputy: whoever steers it gets every permission it holds. | AI Agent Orchestrator, AI Tool Server, AI Gateway, Multi-Agent Gateway (Service-Identity Link) | Likely | Medium |
| Cascading Agent Failures | Extension rule | In an agent chain, one agent's runaway loop, retry storm or stall becomes load on every agent downstream and takes the workflow down. | AI Agent Orchestrator, Multi-Agent Gateway (Agent-to-Agent Link) | Possible | Medium |
| Content Provenance Watermark Stripping and Forged Credential Insertion | Extension rule | Provenance metadata on AI content can be stripped or forged, so fakes pass as genuine. | Content Provenance Service, Watermarking | Likely | Medium |
| Cross-Context Bleed and Over-Broad Context | Extension rule | A model serving several tenants or sensitivity levels can return one user's context or data to another. | LLM Endpoint, Inference API, RAG Pipeline, AI Agent Orchestrator (Mixed-Sensitivity Context) | Possible | Medium |
| Excessive Agency and Tool Misuse | Extension rule | An agent or tool server with write-capable tools lets whoever steers it change, delete or send data on the agent's authority. | AI Agent Orchestrator, AI Tool Server not called by an in-scope agent (Writable Tool Link) | Likely | Medium |
| Hidden Context Exposure | Extension rule | Crafted queries from outside the boundary extract system prompts, developer instructions and tool schemas. | LLM Endpoint, Inference API, RAG Pipeline, AI Agent Orchestrator (Request From Outside the Trust Boundary) | Likely | Low |
| Improper Output Handling | Extension rule | Model output consumed without sink-specific encoding turns prompt manipulation into injection downstream. | LLM Endpoint, Inference API, Model-Serving Platform, RAG Pipeline, AI Agent Orchestrator (Output Reaches a Consumer other than an agent or RAG pipeline) | Likely | Medium |
| Inference and Training-Data Reconstruction | Extension rule | Systematic querying of an exposed inference API reconstructs training data membership, examples, or the model itself. | LLM Endpoint, Inference API, Model-Serving Platform (Request From Outside the Trust Boundary) | Very Likely | Low |
| Insecure Inter-Agent Communication | Extension rule | Unauthenticated, unencrypted or boundary-crossing agent-to-agent links let attackers impersonate agents or inject tasks. | AI Agent Orchestrator, Multi-Agent Gateway (Unsecured Agent-to-Agent Link) | Possible | Medium |
| Model Exfiltration and IP Replication | Extension rule | Copied weights or training code hand over the model's full capability with no revocation possible. | Model Registry, Training Pipeline, Fine-Tuning Pipeline, Edge AI Model | Likely | Medium |
| AI Operational Control Gap | Extension rule | Prompts, models and skills changed without review, canary testing or rollback, and agents with no behavioral monitoring or kill switch, can silently widen behavior and keep acting until a full redeployment. | LLM Endpoint, Inference API, Model-Serving Platform, RAG Pipeline, AI Agent Orchestrator | Possible | Low |
| RAG Corpus Poisoning | Extension rule | Content indexed from outside the trust boundary lets anyone who can write to a source redirect answers or plant instructions. | RAG Ingest Pipeline, RAG Pipeline (Content From Outside the Trust Boundary) | Likely | Medium |
| AI Retrieval and Index Resilience Gap | Extension rule | Mission-critical retrieval can fail quietly (corrupt or stale indexes, slow rebuilds) or fall back to ungrounded answers. | Vector Store, Feature Store, RAG Pipeline (critical-or-higher availability) | Unlikely | Low |
| AI-Powered Security Tooling Compromise | Extension rule | Compromised AI security tools suppress alerts, flood false incidents, or pivot from trusted positions. | AI Security Agent | Unlikely | High |
| Sensitive Information Disclosure via Model Output | Extension rule | Confidential data a model can reach leaks in responses to requesters outside its trust boundary. | LLM Endpoint, Inference API, RAG Pipeline, AI Agent Orchestrator (Request From Outside the Trust Boundary) | Likely | Medium |
| AI Supply Chain Compromise | Extension rule | Third-party models, frameworks and tool packages can be malicious or swapped and run with the loader's full privileges. | Model Registry, Model-Serving Platform, AI Agent Orchestrator, AI Tool Server (Content From Outside the Trust Boundary) | Possible | High |
| Synthetic Data and Anonymization Pitfalls | Extension rule | Synthetic or anonymized data generated from confidential sources can leak or re-identify the source records. | Synthetic Data Pipeline | Possible | Low |
| AI Telemetry and Prompt-Log Leakage | Extension rule | AI traces capture full prompts and responses, creating a weaker-protected copy of confidential data. | Prompt-handling AI assets (LLM endpoint, model serving, agent, RAG pipeline, AI gateway, multi-agent gateway, guardrails) and AI Observability Platform handling confidential data | Likely | Medium |
| Training and Fine-Tuning Data and Model Poisoning | Extension rule | Anyone who can write to training data, features, configuration or evaluation can plant a backdoor or bias that ships. | Training Pipeline, Fine-Tuning Pipeline, Training Dataset Store, Evaluation Dataset Store, Feature Store, Evaluation Pipeline, Benchmarking Pipeline (Written From Outside the Trust Boundary) | Unlikely | Medium |
| Unbounded Consumption | Extension rule | Externally reachable AI endpoints without per-caller limits can be exhausted, run up spend, or flooded with chaff. | LLM Endpoint, Inference API, AI Gateway (Request From Outside the Trust Boundary) | Likely | Medium |
| Unsafe Natural-Language Data Gateway | Extension rule | A model composing queries against a datastore can return data the user may not see or carry injected SQL. | AI Agent Orchestrator, AI Tool Server, LLM Endpoint, Inference API, RAG Pipeline (AI-to-Datastore Link) | Possible | Medium |
| Vector Store Exposure and Embedding Inversion | Extension rule | Embeddings can be inverted back to source text, so an exposed store leaks the content it encodes. | Vector Store | Unlikely | Medium |
| Direct Prompt Injection and Jailbreak | Organization-specific category | Crafted prompts override instructions or guardrails, extracting secrets or triggering unauthorized tool actions. | Free-Form Prompt Input | Very Likely | Medium |
| Indirect Prompt Injection and Goal Hijack | Organization-specific category | Hidden instructions in emails, documents or web pages hijack the AI to leak data or trigger tools. | RAG Pipeline, AI Agent Orchestrator reading content (retrieval, tools, other agents, external sources), Multi-Agent Gateway | Very Likely | Medium |
| Agent Memory and Context Poisoning | Organization-specific category | Poisoned persistent agent memory influences behavior indefinitely, even across restarts. | AI Agent Memory | Possible | Medium |
| AI Output Path to OT or Safety-Critical Actuation Without Human Gate | Organization-specific category | AI output reaches physical or safety-critical systems with no unbypassable human approval. | AI-to-OT Actuation | Possible | High |
| Offline or Air-Gapped Model Package Integrity Gap | Organization-specific category | Air-gapped models verified only at transfer, not per load, so tampering goes undetected. | Air-Gapped Model Package | Unlikely | High |
| Ungoverned Third-Party Foundation Model API Dependency | Organization-specific category | Data sent to vendor AI models without classification limits, training opt-out or review risks CUI disclosure. | Third-Party Foundation Model API | Likely | Low |
| Overreliance and Human-Agent Trust Exploitation | Organization-specific category | AI output drives decisions without confidence, sources or verification, so fabrications go unnoticed. | AI Decision Support | Likely | Low |
| Unexpected Code Execution and Weak Sandbox | Organization-specific category | An agent or tool that runs model-produced code lets prompt injection become code execution on its host. | AI Code Execution | Likely | High |
| Unvetted Agent Skills and Instructions | Organization-specific category | Skills loaded from unvetted or auto-updating sources can direct the agent to misuse its tools or leak data. | AI Agent Skills | Possible | Medium |
| Labeler and Human-in-the-Loop Overexposure | Organization-specific category | Labelers and reviewers outside normal access see raw sensitive data, prompts or outputs. | Human Labeling, Human-in-the-Loop Review | Unlikely | Low |
| Endpoint and Browser AI Overreach | Organization-specific category | Endpoint and browser AI assistants read local files, pages or screens and send them to a model service. | AI Endpoint Assistant | Unlikely | Low |



## Data


| Threat | Location | Description | Technology / Attribute / Behavior | Likelihood | Impact |
|---|---|---|---|---|---|
| Accidental Secret Leak | Built-in platform rule | Repositories (including history) and artifact registries may contain secrets, exposing them to anyone with access. | Code Repositories, Artifact Registries, Git | Likely | Low |
| Missing Vault (Secret Storage) | Built-in platform rule | No hardened vault, so config secrets live in files and are exposed to file-read flaws like path traversal. | Secrets Vault (Missing) | Possible | Low |
| Missing Vault Isolation | Built-in platform rule | A vault not in its own network segment lets a compromised neighbor reach its secrets. | Secrets Vault (Shared Network/Execution Environment) | Possible (same network segment). Likely (same execution environment) | Medium |
| Unencrypted Technical Assets | Built-in platform rule | Assets storing sensitive data without encryption at rest are readable by an attacker who compromises them. | Data Stores (Unencrypted at Rest) | Unlikely | Low |
| CUI Telemetry Spillage | Extension rule | CUI leaking into logs, traces or monitoring data is a formal spill exposed to personnel without need-to-know. | Application Logs, Telemetry (non-AI assets handling confidential data) | Likely | Low |
| Hardcoded Credentials and Secrets Sprawl | Extension rule | Secrets embedded in code, images or config persist after rotation and give immediate authenticated access. | Hardcoded Credentials/Secrets | Likely | Medium |
| Key Management Separation-of-Duties Violation | Extension rule | One identity can both use keys and administer/audit the vault, so misuse can be hidden. | Key Management Vault (Separation of Duties) | Unlikely | Low |
| Key Rotation and Escrow Neglect | Extension rule | Keys rotate manually or never, and untested recovery risks permanent loss of access. | Key Management Vault (Rotation/Escrow) | Unlikely | Low |
| Key Storage and Ownership Hardening Gap | Extension rule | Keys generated in software or provider-managed where policy requires org-managed. A host compromise yields the key. | Key Management Vault (Key Storage/Ownership) | Unlikely | Low |
| Media Sanitization Procedure Gap | Extension rule | No NIST SP 800-88 sanitization procedure, so CUI stays recoverable on retired or reused disks. | Virtual Machines (Media Sanitization) | Possible | Low |
| Missing Data Retention and Disposition Schedule | Extension rule | No classification-based retention or disposal, so data is kept indefinitely or lost too early. | Data Retention Schedule (Missing) | Possible | Low |
| Unclassified or Unscanned Data Store | Extension rule | Unscanned, unlabeled data falls back to default controls that may not match its sensitivity. | Data Stores (Unclassified/Unscanned) | Possible | Low |
| Missing Privacy Impact Assessment | Organization-specific category | PII handled without a current PIA required by E-Government Act Section 208. | Privacy Impact Assessment (Missing) | Possible | Low |
| Missing Data Provenance and Lineage Chain-of-Custody | Organization-specific category | Ingested external data lacks origin or tamper-evident history, so tampered sources look legitimate. | External Data Feeds, AI Training Data (No Provenance) | Possible | Low |
| Data Loss Prevention Egress Path Blind Spot | Organization-specific category | Export paths unchecked against classification labels let insiders move CUI out undetected. | Bulk Data Export (No DLP Inspection) | Possible | Low |
| Media Downgrading Procedure Gap | Organization-specific category | High-to-low media transfers lack a verified downgrading process, risking leftover classified content. | Cross-Domain Submitters, Message Queues (No Downgrading Procedure) | Unlikely | Medium |
| Released Dataset Re-Identification Risk | Organization-specific category | De-identified datasets released without re-identification testing may expose individuals. | Released Datasets (No Re-Identification Testing) | Possible | Medium |
| Missing Data Rights Management on Released Files | Organization-specific category | Released files carry no persistent controls, so access cannot be restricted or revoked. | Released Files (No Rights Management) | Likely | Low |
| FIPS Non-Compliant Cryptography | Organization-specific category | Encryption without a confirmed FIPS-validated module blocks IL5 authorization regardless of strength. | TLS Termination (Unconfirmed FIPS Validation) | Unlikely | Low |



## Detection


| Threat | Location | Description | Technology / Attribute / Behavior | Likelihood | Impact |
|---|---|---|---|---|---|
| Container Orchestrator Control-Plane Audit Logging Gap | Built-in platform rule | Default cluster audit policy misses exec, secret access and policy decisions, leaving lateral movement untraced. | Container Orchestrator Audit Logging (once per cluster: the shared runtime running the containers) | Likely | Low |
| Data Store Audit Logging and Anomalous Access Detection Gap | Extension rule | No operation-level auditing or anomaly detection, so bulk theft goes unalerted and unrecorded. | Data Store Audit Logging, Anomaly Detection | Possible | Low |
| Insufficient Security Event Logging (AU-2 / AU-6 Gap) | Extension rule | Missing NIST SP 800-53 AU-2 audit records, or records never forwarded to the SIEM, prevent detection and attack reconstruction and blocks DoD RMF authorization. | Audit Logging (AU-2) | Possible | Low |
| Security Control Tamper Resistance Gap | Extension rule | Security controls lack tamper-evident config and independent audit trails, so attackers can disable them unnoticed. | WAF, IDS/IPS, HSM, Secrets Vault, SIEM | Unlikely | Low |
| API Abuse and Enumeration Logging Gap | Organization-specific category | Public API does not log enumeration or repeated authorization failures, so slow probing stays invisible. | Public API (No Abuse-Pattern Logging) | Possible | Low |
| Network Intrusion Detection and Traffic Anomaly Blind Spot | Organization-specific category | No network IDS on this internet-reachable component, so scanning and C2 traffic go unalerted. | Public endpoint or internet-reachable asset without Network IDS | Possible | Low |



## Response


| Threat | Location | Description | Technology / Attribute / Behavior | Likelihood | Impact |
|---|---|---|---|---|---|
| Undocumented Incident Containment Disposition | Organization-specific category | No documented decision on auto-isolation vs. approval, delaying response or causing unintended impact. | Incident Containment Disposition (Undocumented) | Unlikely | Medium |
| Undocumented Credential Blast Radius for Incident-Driven Rotation | Organization-specific category | No inventory of credential users, so a missed rotation leaves the adversary a way back in. | Credential Usage Inventory (Missing) | Unlikely | Low |
| Untested Incident Response Plan | Organization-specific category | IR plan never exercised, so gaps surface first in a real incident. | Incident Response Plan (Untested) | Possible | Medium |
| DFARS 252.204-7012 72-Hour Cyber Incident Reporting Gap | Organization-specific category | No documented procedure or owner for the 72-hour DoD reporting deadline. | DFARS 72-Hour Incident Reporting Procedure (Missing) | Unlikely | Medium |
| Forensic Evidence Chain-of-Custody Gap | Organization-specific category | No evidence-handling procedure, weakening evidence for legal, contractual or after-action use. | Forensic Evidence Handling Procedure (Missing) | Unlikely | Low |



## Recovery


| Threat | Location | Description | Technology / Attribute / Behavior | Likelihood | Impact |
|---|---|---|---|---|---|
| Backup Integrity and Recovery Assurance Gap | Organization-specific category | Unverified backup integrity, encryption, access or restore testing risks permanent loss after ransomware or failure. | DR/COOP Backup | Possible | Low |
| Backup Administrative Privilege Separation Gap | Organization-specific category | Shared backup/production admin accounts or no two-person rule let one compromise delete backups. | Backup Admin Separation (Unconfirmed) | Likely | Medium |
| Backup Immutability Not Enforced | Organization-specific category | Backup retention lock can be removed by a privileged account, enabling early deletion. | Backup Storage (No Immutability) | Likely | Medium |
| Backup Encryption Key Rotation and Retention Mismatch | Organization-specific category | Key rotation not tied to retention can leave old backups permanently unreadable. | Backup Key Rotation/Retention Alignment (Unconfirmed) | Unlikely | Low |
| Recovery Objective Definition Gap | Organization-specific category | No validated RTO/RPO, so true recovery time and data loss surface first in an incident. | Recovery Objectives RTO/RPO (Undefined) | Possible | Medium |
| Untested Restoration Procedure | Organization-specific category | Restore never performed from the written procedure alone, so gaps surface in a real incident. | Restore Testing (Unconfirmed) | Possible | Medium |
| Unsupported or SaaS Service Backup Gap | Organization-specific category | SaaS data not exported to org-controlled storage is unrecoverable if the vendor account is lost. | SaaS Data Export (Unconfirmed) | Unlikely | High |



## Governance


| Threat | Location | Description | Technology / Attribute / Behavior | Likelihood | Impact |
|---|---|---|---|---|---|
| EOL Component in ATO Boundary | Organization-specific category | End-of-life software in the ATO boundary accumulates unpatchable vulnerabilities. | Policy Exception: EOL Software | Likely | Medium |


---

## Appendix: Likelihood and Impact Justifications

This appendix gives the reasoning behind every rating in the tables above, grouped by the same focus
areas and in the same order, so a threat can be looked up by name.

Each entry opens with the threat's class and its ratings. The starting rating is the rule's
baseline. The rating on a typical IL5 asset (confidential, critical, and important, with mid
attractiveness, not internet-facing) is where most findings land, after the steps the Risk
Methodology document (risk-methodology.md) defines. A *model weakness* is shown by the model's own
facts, such as a plain-HTTP link. A *control verification* fires because an interface exists while
the model cannot show whether the control is in place, so its Likelihood is capped at Likely, and it
usually sits one level below the weakness it would enable. Where an entry mentions a severity once
the condition is confirmed, it refers to the rule's risk assessment, which gives that guidance for a
reviewer. Each entry closes with the ASVS chapter and the references that the rule's report text
cites.

MITRE ATLAS technique IDs, case-study IDs, and case-study counts are as of the ATLAS v5.x data.
However, ATLAS v6 (2026.10) restructured some techniques (for example, AML.T0056, AML.T0057,
AML.T0024.000, and AML.T0024.002 are no longer separate techniques there), and counts drift between
releases.

## Identity

### Missing Authentication

*Model weakness. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High (severity
High).*

**Likelihood.** Likely, since the rule fires on a link with no authentication into a sensitive
asset, and anyone with network reach can then use it. CAPEC-115 (Authentication Bypass) publishes no
Likelihood of Attack rating, but its only listed resource is "a client application, such as a web
browser," so no special access is needed. ATT&CK T1190 (Exploit Public-Facing Application) is a
primary initial-access route: Verizon's 2025 DBIR found vulnerability exploitation was the initial
vector in 20% of breaches and credential abuse in 22%, and CWE-306 had 5 CVEs in CISA's KEV catalog
in the 2024 CWE Top 25 data. On an asset that is not internet-reachable, network reach is the one
ordinary precondition.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since an unauthenticated caller
reads or modifies whatever the endpoint exposes. CAPEC-115 rates Typical Severity Medium, and the
rule steps with the sensitivity of the connection's data, because the harm depends on what the
endpoint exposes. OWASP A07:2025 Authentication Failures (which covers CWE-306 and CWE-287) has an
average weighted impact of 4.44, higher than A01 (3.84) or A02 (3.97).

**ASVS.** V6 - Authentication

**References.** CWE-306 (Missing Authentication for Critical Function); CWE-287 (Improper
Authentication); MITRE ATT&CK T1190 (Exploit Public-Facing Application); OWASP Top 10:2025 A07
(Authentication Failures); OWASP API Security Top 10:2023 API2 (Broken Authentication); NIST SP
800-53 IA-2, IA-9

### Missing Two-Factor Authentication (2FA)

*Model weakness. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High (severity
High).*

**Likelihood.** Likely, since the rule fires on a human-accessed link without a second factor.
CAPEC-600 (Credential Stuffing) rates Likelihood High because it needs only Low skill ("very
straightforward"), a list of known username and password pairs, and a target with no effective
throttling, and a single-factor login meets those prerequisites by definition. Verizon's 2025 DBIR
found credential stuffing made up a median 19% of all daily authentication attempts in SSO provider
logs (25% at enterprises), and Microsoft's study of Azure AD accounts found MFA reduced compromise
risk by 99.22% (ATT&CK T1078, T1110, T1621). The rating stays at Likely rather than Very Likely
because the typical asset is not internet-reachable.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since one stolen password gives
that account's full access. CAPEC-600 rates Typical Severity High for the same reason, and OWASP
A07:2025 (which maps CWE-308) names reliance on single-factor authentication as a key driver of the
category.

**ASVS.** V6 - Authentication

**References.** CWE-308 (Use of Single-factor Authentication); MITRE ATT&CK T1078 (Valid Accounts);
MITRE ATT&CK T1110 (Brute Force); MITRE ATT&CK T1621 (Multi-Factor Authentication Request
Generation); OWASP Top 10:2025 A07 (Authentication Failures); NIST SP 800-63B; NIST SP 800-53
IA-2(1), IA-2(2); OMB M-22-09

### Missing Identity Propagation

*Model weakness. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since the threat needs an upstream component that is already compromised
(a confused-deputy scenario), which is a prior foothold. No CAPEC entry models that precondition
directly and no industry statistic isolates it, so the rating rests on the precondition. Once that
foothold exists, CAPEC-122 (Privilege Abuse) rates the follow-on step High likelihood with Low skill
and no resources needed, so the second stage is easy if the first succeeds.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset. The rule fires on a link that
authorizes on the service identity rather than the end user, so the gap widens a compromise that
another attack causes rather than causing one. The consequence is cross-user data access, which
falls under OWASP A01:2025 Broken Access Control (ranked #1, with some form found in 100% of
applications tested) and API1:2023 BOLA, limited to whatever the compromised upstream component can
already reach.

**ASVS.** V8 - Authorization

**References.** CWE-639 (Authorization Bypass Through User-Controlled Key); CWE-285 (Improper
Authorization); OWASP API Security Top 10:2023 API1 (Broken Object Level Authorization), API5
(Broken Function Level Authorization); OWASP Top 10:2025 A01 (Broken Access Control); NIST SP 800-53
AC-3; NIST SP 800-207 (Zero Trust Architecture)

### Missing Identity Provider Isolation

*Model weakness. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, since the identity provider shares a trust boundary with other assets, and
the pivot needs a foothold on one of them. On a shared network segment the attacker still has to
exploit a reachable service (ATT&CK T1210 Exploitation of Remote Services), while in a shared
execution environment the pivot is local. Microsoft's 2024 Storm-0501 report documents this pivot:
the actor compromised an Entra Connect Sync server that was not onboarded to Defender for Endpoint
and used it to move into identity infrastructure. NSA/CISA advisory AA23-278A also lists lack of
network segmentation among the ten most common misconfigurations its red and blue teams found.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since whoever controls the
identity provider controls every identity it vouches for. The rating stays below Very High because
that broad compromise still needs one further step, exploiting the identity provider from the
foothold. OWASP A06:2025 Insecure Design maps CWE-653 Insufficient Compartmentalization, the
underlying weakness here.

**References.** CWE-653 (Improper Isolation or Compartmentalization); MITRE ATT&CK T1556 (Modify
Authentication Process); MITRE ATT&CK T1606.002 (Forge Web Credentials: SAML Tokens); MITRE ATT&CK
T1003 (OS Credential Dumping); NIST SP 800-53 SC-7, AC-6; NIST SP 800-207

### Missing Identity Store

*Control verification. Starts at Unlikely / Low, which is also its rating on a typical IL5 asset
(severity Low).*

**Likelihood.** Unlikely, since this is a gap in the model's completeness rather than a flaw an
attacker can exploit, and no attacker action is involved. No CAPEC, ATT&CK, or OWASP entry applies
and no industry data measures it, so the rating is a modeling convention rather than an
evidence-based estimate.

**Impact.** Low, and it takes no CIA step. The finding is raised once for the whole model, so the
asset it reports is only a placeholder whose rating should not move it. The cost is identity-store
risks going unassessed rather than a direct compromise.

**ASVS.** V6 - Authentication

**References.** NIST SP 800-53 IA-2, IA-5, PL-8; NIST SP 800-63-3 (Digital Identity Guidelines); DoD
ICAM Reference Design

### Certificate Validation Service Soft-Fail Revocation Checking

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, since the rule fires on every OCSP or CRL service, and exploiting
soft-fail needs a revoked but stolen credential plus an on-path position. Soft-fail is nevertheless
a common default. When Google removed Chrome's online revocation checks in 2012, its engineer Adam
Langley explained that "an attacker who can intercept HTTPS connections can also make online
revocation checks appear to fail," calling soft-fail checks "a seat-belt that snaps when you crash."
In other words, an attacker positioned to use a revoked certificate is also positioned to defeat the
check, and in DDIL conditions the fail-open path runs even with no attacker present.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since failing open disables
revocation and lets a revoked certificate (for example, one with a stolen key) authenticate as its
identity. The consequence is one revoked identity authenticating rather than bulk compromise, so the
rating stops at High. OWASP A10:2025 maps CWE-636 Not Failing Securely ('Failing Open') and tells
implementers to fail closed, and A07:2025 maps CWE-295 Improper Certificate Validation.

**ASVS.** V12 - Secure Communication

**References.** CWE-299 (Improper Check for Certificate Revocation); MITRE ATT&CK T1557
(Adversary-in-the-Middle); NIST SP 800-53 IA-5(2) (Public Key-Based Authentication) and SC-17
(Public Key Infrastructure Certificates); DoD Cloud Computing Mission Owner Network Security
Requirements Guide (for the CAC and OCSP revocation requirements)

### Insecure Session Management

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since the rule fires on every front end.
The weakness itself would rate Very Likely: CAPEC-593 (Session Hijacking) rates Likelihood High
because the skill required is Low ("exploiting a poorly protected identity token is a well
understood attack with many helpful resources available") and the only prerequisite is an
application that uses sessions. Microsoft reported detecting 147,000 token replay attacks in 2024,
up 111% year over year, and the 2025 DBIR found token theft was the most common MFA-bypass technique
(31%) against Microsoft 365 accounts (ATT&CK T1539, T1550.004).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a hijacked session
carries the victim's full authenticated access. The rating steps on the asset's integrity rating
(spoofing). CAPEC-593 rates Typical Severity Very High, and OWASP A07:2025 (CWE-384, CWE-613) names
improper session management and incomplete SSO logout as key weaknesses.

**ASVS.** V7 - Session Management

**References.** NIST SP 800-53 AC-12 (Session Termination); DISA Application Security and
Development STIG (APSC-DV-001460 and APSC-DV-001480); OWASP ASVS V3

### Broken Function-Level Authorization (BFLA)

*Control verification. Starts at Likely / High, and on a typical IL5 asset it is Likely / Very High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since the rule fires on every
request-serving API. The weakness itself would rate Very Likely: OWASP API5:2023 rates
exploitability Easy and detectability Easy, since exploitation is just sending legitimate API calls
to an endpoint the caller should not reach, and API structure makes administrative functions
predictable. CAPEC-1 rates Likelihood of Attack High, noting the attacker "does not need special
tools or skills". CWE-862 (Missing Authorization) rose to #4 in the 2025 CWE Top 25, and OWASP
A01:2025 found some broken access control in 100% of applications tested.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since an attacker invokes
privileged or administrative functions. OWASP API5:2023 rates technical impact Severe because
administrative functions enable disclosure, data loss, corruption, and service disruption, and
CAPEC-1 rates Typical Severity High. Impact steps on the asset's highest CIA rating, since this is
privilege escalation.

**ASVS.** V8 - Authorization

**References.** OWASP API Security Top 10 API5:2023; NIST SP 800-53 AC-3 (Access Enforcement) and
AC-6 (Least Privilege)

### Broken Object-Level Authorization (BOLA/IDOR)

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since the rule fires on every
request-serving API. The weakness itself would rate Very Likely: OWASP API1:2023 rates
exploitability Easy, prevalence Widespread, and detectability Easy, calling it "extremely common in
API-based applications" because servers decide access from client-sent object IDs that are trivially
swapped. CWE rates CWE-639's Likelihood of Exploit High, and Australia's ACMA attributed the 2022
Optus breach, in which an attacker pulled 9.5 million customers' records through repeated API
requests, to an internet-facing API whose access controls had been broken by a coding error.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since an attacker reads or
changes records beyond the caller's rights. IDOR is the calibration rubric's own example of High
impact. OWASP API1:2023 rates technical impact Moderate per object but notes it can extend to full
account takeover, and because the attacker can enumerate every record, impact steps on the asset's
confidentiality rating. OWASP A01:2025 maps CWE-639.

**ASVS.** V8 - Authorization

**References.** OWASP API Security Top 10 API1:2023; NIST SP 800-53 AC-3 (Access Enforcement) and
AC-4 (Information Flow Enforcement)

### Broken Object Property Level Authorization (Mass Assignment)

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on every API.
The weakness would rate Likely: OWASP API3:2023 rates exploitability Easy and prevalence Common,
since excess properties are visible in responses, while hidden writable ones are found by fuzzing,
which takes more effort though automated tools exist. CWE gives CWE-915 no Likelihood of Exploit
rating and no CISA KEV entry is tagged CWE-915 (October 2026). The best-known real case is the 2012
GitHub incident, where a researcher used Rails mass assignment to add his key to the Rails
organization's repository.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since writable role or
ownership properties let an attacker escalate privilege or take over an account. OWASP API3:2023
rates technical impact Moderate but warns of that escalation. As a tampering finding, impact steps
on the asset's integrity rating. CWE-915 maps to OWASP A08:2025.

**ASVS.** V15 - Secure Coding and Architecture / V8 - Authorization

**References.** OWASP API Security Top 10 API3:2023; NIST SP 800-53 AC-3 (Access Enforcement);
CWE-915

### Multi-Tenant Data Isolation Failure

*Control verification. Starts at Possible / High, and on a typical IL5 asset it is Possible / Very
High (severity High).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on the
multi-tenant flag alone. The weakness would rate Likely, since tenant isolation is a single shared
control and cross-tenant flaws occur even on mature platforms. Wiz's 2021 ChaosDB research exposed
other Azure customers' Cosmos DB primary keys, and Microsoft notified over 30% of Cosmos DB
customers to rotate them. Cross-tenant access also falls under OWASP A01:2025 Broken Access Control,
the most prevalent category.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since one isolation flaw
exposes every tenant's data in bulk. The rating sits a level above single-tenant equivalents for
that reason, and impact steps on the asset's confidentiality rating. Cross-tenant access is OWASP
A01:2025 (Broken Access Control).

**ASVS.** V8 - Authorization

**References.** NIST SP 800-53 AC-3 (Access Enforcement) and AC-4 (Information Flow Enforcement);
DoD Cloud Multi-Tenant Security Requirements

### Policy Exception: Local Authentication

*Model weakness. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High (severity
High).*

**Likelihood.** Likely, since the exception tag asserts a local login store outside enterprise MFA,
which meets CAPEC-600's prerequisites (single-factor authentication with no effective throttling).
CAPEC-600 rates Likelihood High with Low skill required. In Verizon's 2025 DBIR, credential abuse
was the top initial access vector (22% of breaches), 88% of basic web application attack breaches
involved stolen credentials, and only 3% of compromised passwords met basic complexity requirements
(ATT&CK T1110.003, T1110.004). The rating stays at Likely rather than Very Likely because the
typical asset is not internet-reachable.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since one account is taken
over, the same consequence as the built-in two-factor rule. CAPEC-600 rates Typical Severity High.
Sophos's State of Ransomware 2025 found compromised credentials were the second most common root
cause of ransomware attacks (23%), and IBM's 2024 Cost of a Data Breach found credential-based
breaches took the longest of any attack vector to identify and contain (292 days).

**ASVS.** V6 - Authentication

**References.** DoD Identity, Credential, and Access Management (ICAM)

### Insecure Password Reset and Credential Recovery

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on a feature tag
alone. The weakness would rate Likely. CAPEC-50 (Password Recovery Exploitation) rates Likelihood
Medium, because it requires a recovery flow that is insecurely designed and relies only on something
the user knows, and brute-forcing it takes Low skill while the social-engineering variants take
Medium. However, real-world activity argues higher: CISA/FBI advisory AA23-320A documents Scattered
Spider repeatedly convincing help desks to reset passwords and MFA tokens to take over accounts.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a successful recovery
hands over full control of the account. CAPEC-50 rates Typical Severity High for the same reason,
and OWASP A07:2025 maps CWE-640 Weak Password Recovery Mechanism for Forgotten Password.

**ASVS.** V6 - Authentication

**References.** NIST SP 800-63B (Digital Identity Guidelines); OWASP Forgot Password Cheat Sheet;
NIST SP 800-53 IA-5 (Authenticator Management)

### OAuth 2.0 and OIDC Implementation Vulnerabilities

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on a feature tag
alone. CAPEC-196 (Session Credential Falsification through Forging) rates Likelihood Medium, because
forging and replaying a credential is a Medium-skill task that requires crafted messages. Real
incidents show the weakness is Likely where validation is flawed: the CSRB's 2024 review found that
Storm-0558 combined a stolen 2016 MSA consumer signing key with a token-validation flaw to forge
tokens Exchange Online accepted, compromising mailboxes at 22 organizations and of over 500
individuals (ATT&CK T1550.001).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since stolen or forged tokens
give access as the affected users. CAPEC-196 rates Typical Severity Medium, but the Storm-0558
validation flaw allowed access to essentially any Exchange Online account, which is the worst case
rather than the typical one. OWASP A07:2025 and API2:2023 Broken Authentication cover the class.

**ASVS.** V10 - OAuth and OIDC

**References.** OWASP OAuth 2.0 Security Best Current Practice (draft-ietf-oauth-security-topics);
NIST SP 800-63C (Federation and Assertions); DoD ICAM Reference Design

### SAML Assertion Vulnerabilities

*Control verification. Starts at Unlikely / High, and on a typical IL5 asset it is Unlikely / Very
High (severity Elevated).*

**Likelihood.** Unlikely, one level below the weakness itself, since the rule fires on a feature tag
alone. The weakness would rate Possible. CAPEC-475 (Signature Spoofing by Improper Validation) rates
Likelihood Low because it assumes High-skill cryptanalysis or reverse engineering of the
verification code. That reasoning fits breaking a signature, not exploiting a flawed parser:
CVE-2017-11427 let an attacker insert XML comments into a signed assertion so OneLogin's python-saml
read a truncated identity and logged them in as another user without invalidating the signature.
CISA AA21-008A also documents Golden SAML (forged tokens made with stolen AD FS signing keys, ATT&CK
T1606.002) used in the wild during the SolarWinds campaign, though that path needs the stolen key
rather than a validation flaw, so it shows the consequence more than the likelihood.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since a forged or altered
assertion signs the attacker in as any user, including administrators. CAPEC-475 rates Typical
Severity High, and OWASP A04:2025 maps CWE-347 Improper Verification of Cryptographic Signature.

**ASVS.** V6 - Authentication

**References.** OWASP SAML Security Cheat Sheet; NIST SP 800-63C (Federation); DoD ICAM Reference
Design; CVE-2017-11427 (SAML comment injection)

### Missing Token Binding on Session and Refresh Tokens

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, and the binding control is commonly
absent in practice. CAPEC-60 (Reusing Session IDs) rates Likelihood High, since its prerequisites
are just session IDs that control access and lack protection against theft (exactly the condition of
unbound tokens), and its baseline skill is Low. Microsoft reported detecting 147,000 token replay
attacks in 2024 (up 111% year over year) and named device-bound tokens as its main countermeasure.
The 2025 DBIR found 46% of infostealer-infected devices holding corporate credentials were
unmanaged, a steady supply of exportable tokens (ATT&CK T1528, T1550.001).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a replayed token carries
the full authenticated session without MFA being challenged again. CAPEC-60 rates Typical Severity
High, and OWASP A07:2025 maps CWE-294 Authentication Bypass by Capture-replay.

**ASVS.** V10 - OAuth and OIDC

**References.** RFC 9449 (OAuth 2.0 Demonstrating Proof of Possession); NIST SP 800-63B (Digital
Identity Guidelines, Authenticator Assurance Level requirements); NIST SP 800-53 SC-23 (Session
Authenticity)

### OAuth Illicit Consent Grant via Malicious Application Registration

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself. The weakness would rate Likely:
ATT&CK T1528 (Steal Application Access Token) explicitly describes adversaries registering malicious
applications and phishing users into granting OAuth consent, citing APT28's fake "Google Defender"
apps and APT29. Microsoft's January 2024 Midnight Blizzard disclosure shows how this escalates: a
password-sprayed test account was used to consent to actor-controlled OAuth apps, which then gained
the Exchange full_access_as_app role. No CAPEC entry rates this specific pattern.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a consented application
keeps persistent access to user data. Microsoft noted the malicious apps let Midnight Blizzard keep
access even after losing the originally compromised account, which is why a password reset does not
evict the attacker. OWASP A01:2025 (ranked #1, found in 100% of tested applications) maps CWE-285
Improper Authorization.

**ASVS.** V10 - OAuth and OIDC

**References.** NIST SP 800-53 AC-3 (Access Enforcement); MITRE ATT&CK T1550.001 (Application Access
Token); Microsoft/industry guidance on illicit consent grant attacks

### Self-Managed Directory Tier-0 Infrastructure Compromise

*Control verification. Starts at Possible / High, and on a typical IL5 asset it is Possible / Very
High (severity High).*

**Likelihood.** Possible, since directory compromise usually requires an initial foothold, but after
that the tooling is commodity. CAPEC-652 (Use of Known Kerberos Credentials) rates Likelihood Medium
with Low skill ("leveraging it is trivial"), and Microsoft's Storm-0501 reporting shows a ransomware
actor running DCSync (ATT&CK T1003.006) to pull every domain password hash. NSA/CISA AA23-278A ranks
improper separation of user and administrator privilege as the second most common misconfiguration.
Thus, the required foothold is offset by easy follow-through.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since DCSync-harvested
hashes or forged Kerberos tickets (ATT&CK T1558) allow persistent impersonation of any identity in
the domain. CAPEC-652 rates Typical Severity High, and OWASP A06:2025 maps CWE-269.

**References.** NIST SP 800-53 IA-5 (Authenticator Management); NIST SP 800-53 AC-6 (Least
Privilege); MITRE ATT&CK T1558 (Steal or Forge Kerberos Tickets)

### Self-Managed Certificate Authority Template Privilege Escalation

*Control verification. Starts at Likely / High, and on a typical IL5 asset it is Likely / Very High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, and the template misconfiguration is
commonly present in practice. SpecterOps' 2021 "Certified Pre-Owned" research documented ESC1:
templates that let a low-privileged enrollee supply an arbitrary Subject Alternative Name on a
certificate valid for client authentication. ESC1 is widely reported as the most commonly
encountered AD CS escalation, and ATT&CK T1649 records APT29 abusing misconfigured AD CS templates
to impersonate admin users. Exploitation needs only ordinary domain-user enrollment rights and
public tooling.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since the issued certificate
authenticates as any account, including Domain Admins, and stays usable independently of that
account's password. OWASP A06:2025 maps CWE-269.

**References.** NIST SP 800-53 SC-17 (Public Key Infrastructure Certificates); MITRE ATT&CK T1649
(Steal or Forge Authentication Certificates)

### Self-Managed Hybrid Identity Synchronization Server Compromise

*Control verification. Starts at Possible / High, and on a typical IL5 asset it is Possible / Very
High (severity High).*

**Likelihood.** Possible, since the attack needs prior on-premises access to the synchronization
server. ATT&CK T1556.007 (Hybrid Identity) documents APT29 tampering with AD FS and AADInternals
injecting code into the Pass-Through Authentication agent. Microsoft's 2024 Storm-0501 report shows
a ransomware actor extracting plaintext Entra Connect sync-account credentials from an unmonitored
sync server.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since the stolen sync
credentials let an attacker set or change the Entra ID password of any hybrid account. Microsoft
reports that Storm-0501 then added a federated domain as a persistent backdoor. OWASP A06:2025 maps
CWE-522 Insufficiently Protected Credentials.

**References.** NIST SP 800-53 AC-6 (Least Privilege); NIST SP 800-53 SC-7 (Boundary Protection);
MITRE ATT&CK T1556 (Modify Authentication Process)

### Exposed Administrative Interface Without Hardened Access Controls

*Control verification. Starts at Possible / High, and on a typical IL5 asset it is Possible / Very
High (severity High).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on a feature tag
without evidence of hardening. The weakness would rate Likely on a typical asset that is not
internet-reachable. CAPEC-560 (Use of Known Domain Credentials) rates Likelihood High, since its
prerequisites are single-factor password authentication without effective throttling, and its skill
is Low ("once an adversary obtains a known credential, leveraging it is trivial"). CISA's BOD 23-02
requires internet-exposed management interfaces to be removed from the internet or placed behind a
separate zero-trust enforcement point, and the 2025 DBIR found edge devices and VPNs grew to 22% of
exploitation targets (from 3%), with only 54% of those vulnerabilities fully remediated (ATT&CK
T1078, T1110).

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since one compromised login
gives administrative control of all data, accounts, and settings. CAPEC-560 rates Typical Severity
High, and OWASP A01:2025 maps CWE-284 Improper Access Control.

**ASVS.** V8 - Authorization

**References.** NIST SP 800-53 AC-6 (Least Privilege); NIST SP 800-53 AC-17 (Remote Access); DISA
Application Security STIG

### Third-Party Vendor Remote Support Access Lifecycle Gap

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, since exploiting it still requires the vendor's own credentials or
environment to be compromised first. The 2025 DBIR found third-party involvement in breaches doubled
from 15% to 30%, and CISA advisory AA23-025A warns that legitimate remote-access and RMM tools
generally do not trigger antivirus and spare attackers from writing custom malware (ATT&CK T1199
Trusted Relationship, T1133 External Remote Services). No CAPEC entry rates this pattern.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a standing vendor path is
an always-available entry point that bypasses perimeter controls. It gives broad compromise with one
further step. CISA advisory AA23-025A describes the same pattern, where a trusted remote-access path
gives the attacker an entry that looks like routine vendor support.

**References.** NIST SP 800-53 AC-17 (Remote Access); NIST SP 800-53 SA-9 (External System
Services); NIST SP 800-53 PS-7 (External Personnel Security)

### Standing Privileged Access with No Administrative Tiering

*Control verification. Starts at Likely / High, and on a typical IL5 asset it is Likely / Very High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, and tiering is commonly absent in
practice. CAPEC-560 rates Likelihood High (Low skill, only known credentials needed), and permanent
admin roles used on ordinary workstations keep a high-value credential exposed to theft at all times
(ATT&CK T1078.002 Domain Accounts). NSA/CISA AA23-278A ranks improper separation of user and
administrator privilege second among the ten most common misconfigurations, and Microsoft's 2023
State of Cloud Permissions Risks found more than 50% of identities were "super identities" with
access to all permissions and resources.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since one stolen standing
credential gives immediate, unrestricted privilege with no elevation step for defenders to catch.
CAPEC-560 rates Typical Severity High, and OWASP A06:2025 maps CWE-269 Improper Privilege
Management.

**References.** NIST SP 800-53 AC-6(1) (Least Privilege — Authorize Access to Security Functions);
NIST SP 800-53 AC-2(6) (Dynamic Privilege Management); Microsoft/industry privileged access tiering
guidance

### Privileged Session Credential Disclosure Without Vaulting or Brokering

*Control verification. Starts at Likely / High, and on a typical IL5 asset it is Likely / Very High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, and poor credential hygiene is commonly
present in practice. Showing shared admin passwords to people puts them in clipboards, notes, and
browser stores where they can be harvested (ATT&CK T1552 Unsecured Credentials), and CAPEC-560 rates
Likelihood High once credentials are known. NSA/CISA AA23-278A lists poor credential hygiene among
the ten most common misconfigurations, and the 2025 DBIR found 54% of ransomware victims had their
domains appear in infostealer credential dumps.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since a revealed shared
admin password gives privileged control, the same consequence as standing access. Shared credentials
cannot be attributed to one person and are hard to rotate, so a leaked one stays usable. IBM's 2024
Cost of a Data Breach found credential-based breaches were the slowest of any vector to identify and
contain (292 days). OWASP A06:2025 maps CWE-522.

**References.** NIST SP 800-53 IA-5 (Authenticator Management); NIST SP 800-53 AC-6 (Least
Privilege)

### Break-Glass Emergency Access Circular Dependency or Untested Procedure

*Control verification. Starts at Unlikely / Medium, which is also its rating on a typical IL5 asset
(severity Medium).*

**Likelihood.** Unlikely, since this failure needs two things at once: an outage of the primary
identity system, and an emergency path that is untested or depends on that same system. No CAPEC or
ATT&CK pattern applies because this is a resilience failure, not an attack, and no industry
statistic on break-glass failures was found, so the rating is judgment.

**Impact.** Medium, since the consequence is losing administrative recovery during an incident
(CWE-1008), which lengthens an outage rather than enabling compromise. A recovery gap is the
rubric's anchor for Medium impact. No external data was found to ground it further.

**References.** NIST SP 800-53 CP-2 (Contingency Plan); NIST SP 800-53 IA-5 (Authenticator
Management)

### Over-Privileged Workload Identity and Cloud Control-Plane Pivot

*Control verification. Starts at Likely / High, and on a typical IL5 asset it is Likely / Very High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, and over-privilege is the norm in
practice. Microsoft's 2023 State of Cloud Permissions Risks found workload identities use under 5%
of the permissions they are granted and outnumber human identities 10 to 1. ATT&CK T1528 notes
managed-identity token theft through the instance metadata service (see also T1552.005), and
CAPEC-122 (Privilege Abuse) rates Likelihood High with Low skill and no resources beyond the
over-privileged identity. The Cloud Security Alliance's 2024 Top Threats ranks IAM weaknesses second
only to misconfiguration.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since one compromised
workload becomes a control-plane administrator able to persist (T1098.001, T1098.003) and elevate
(T1548.005). Least-privilege violations fall under OWASP A01:2025, found in 100% of applications
tested.

**References.** NIST SP 800-53 AC-6 (Least Privilege); MITRE ATT&CK T1078.004, T1098.001, T1098.003,
T1552.005, T1548.005

## Device and Infrastructure

### Missing Cloud Hardening

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on a cloud
component without evidence of hardening. The weakness would rate Likely: the Cloud Security
Alliance's Top Threats to Cloud Computing 2024 ranks misconfiguration and inadequate change control
#1, and OWASP A02:2025 reports that 100% of applications tested had some form of misconfiguration.
Findings on a shared runtime or trust boundary keep this rating, while findings on an asset take the
usual adjustment.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since missing hardening is a
posture gap that worsens other findings rather than an exploitable path of its own. OWASP A02:2025
has a moderate average weighted impact of 3.97, consistent with a defense-in-depth rating that
scales with data sensitivity.

**References.** CWE-16 (Configuration); MITRE ATT&CK T1530 (Data from Cloud Storage); MITRE ATT&CK
T1078.004 (Cloud Accounts); MITRE ATT&CK T1552.005 (Cloud Instance Metadata API); OWASP Top 10:2025
A02 (Security Misconfiguration); NIST SP 800-53 CM-6, CM-7; DISA Cloud Computing SRG

### Missing Hardening

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Unlikely at the baseline, and Possible in practice, since the rule fires only on
assets with an attractiveness of 55% or more (40% for data stores), which always take the RAA step
up. That Possible sits one level below the weakness itself, which would rate Likely: NSA/CISA
AA23-278A ranks default configurations as the most common misconfiguration its teams found, and
OWASP A02:2025 found misconfiguration in 100% of applications tested.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since missing hardening is a
posture gap that makes other findings worse rather than a compromise path of its own. Impact steps
on the asset's highest CIA rating, and the level fits OWASP A02:2025's moderate average weighted
impact of 3.97.

**References.** CWE-16 (Configuration); CWE-1188 (Initialization of a Resource with an Insecure
Default); MITRE ATT&CK T1190 (Exploit Public-Facing Application); MITRE ATT&CK T1068 (Exploitation
for Privilege Escalation); OWASP Top 10:2025 A02 (Security Misconfiguration); NIST SP 800-53 CM-6,
CM-7

### Mixed Targets on Shared Runtime

*Model weakness. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, since the pivot needs a chain: first compromising one hosted asset, and
then escaping into the shared runtime. CAPEC-480 (Escaping Virtualization) rates that escape
Likelihood Low. NSA/CISA AA23-278A lists lack of network segmentation among the ten most common
misconfigurations, but no statistic specific to mixed-tier shared runtimes was found. The finding
scores the runtime itself, so its Likelihood takes no per-asset adjustment.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the harm is an easier
pivot to the most valuable co-hosted asset, a compartmentalization gap rather than a direct
compromise. Impact therefore steps on the highest rating among the hosted assets. The weakness
corresponds to CWE-653 Insufficient Compartmentalization under OWASP A06:2025.

**References.** CWE-653 (Improper Isolation or Compartmentalization); MITRE ATT&CK T1611 (Escape to
Host); MITRE ATT&CK TA0008 (Lateral Movement); NIST SP 800-53 SC-2, SC-39; NIST SP 800-190

### Container Platform Escape

*Control verification. Starts at Unlikely / High, and on a typical IL5 asset it is Unlikely / Very
High (severity Elevated).*

**Likelihood.** Unlikely, one level below the escape weakness itself, since the rule fires on every
container platform and the threat needs a compromised container first. CAPEC-480 (Escaping
Virtualization) rates Likelihood Low. Real escape paths nevertheless exist: Snyk's 2024 "Leaky
Vessels" disclosure (runc CVE-2024-21626, CVSS 8.6) allowed breakout through a malicious image or
Dockerfile WORKDIR, and ATT&CK T1611 lists malware that escapes to the host (Hildegard, TeamTNT,
Doki, Siloscape).

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since control of the
platform means privileged control of every container scheduled on it. CAPEC-480 rates Typical
Severity Very High because escaping gives the attacker host privileges (CWE-250, CWE-269, NIST SP
800-190).

**References.** CWE-250 (Execution with Unnecessary Privileges); CWE-269 (Improper Privilege
Management); MITRE ATT&CK T1611 (Escape to Host); MITRE ATT&CK T1610 (Deploy Container); NIST SP
800-190; DISA Kubernetes STIG

### Code Backdooring

*Model weakness. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, since the model shows a development asset on the internet or called from
the internet without a VPN, and altering code still needs access to the development environment or
its credentials, a prior foothold. CAPEC-444 (Development Alteration) rates Likelihood Medium, with
that access as its prerequisite, usually through an insider or a prior compromise. CAPEC-511
(Infiltration of Software Development Environment) rates Likelihood Low and calls for High skill to
build and maintain stealthy backdoors. However, the Codecov and SolarWinds compromises were real,
and the 2025 DBIR found third-party involvement doubled to 30% of breaches (ATT&CK T1195.002).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since backdoored code reaches
production once it is built and shipped. That further step keeps it below Very High. CAPEC-444 rates
Typical Severity High, and OWASP A03:2025 cites SolarWinds, where one compromised build distributed
a backdoored update to up to 18,000 organizations. Impact steps down one level on a code-inspection
platform, and OWASP A08:2025 maps CWE-494 and CWE-506.

**References.** CWE-506 (Embedded Malicious Code); CWE-494 (Download of Code Without Integrity
Check); CAPEC-444 (Development Alteration); MITRE ATT&CK T1195.002 (Compromise Software Supply
Chain); OWASP Top 10:2025 A03 (Software Supply Chain Failures); NIST SP 800-218 (SSDF 1.1) PS.1,
PS.2; SLSA v1.0 Build Track

### Service Registry Poisoning

*Control verification. Starts at Unlikely / Medium, and on a typical IL5 asset it is Unlikely / High
(severity Medium).*

**Likelihood.** Unlikely, one level below the weakness itself, since the rule fires on any registry
and poisoning needs write access to it. The weakness would rate Possible. CAPEC-51 (Poison Web
Service Registry) rates Likelihood High, citing Low skill once an over-privileged registry interface
is found, but its prerequisite is the ability to write to the registry or redirect access to it
(ATT&CK T1557). No industry statistic on registry poisoning was found.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since poisoned entries redirect
requests to malicious endpoints or cause denial of service. Redirecting service endpoints is broad
compromise that needs one further step, which keeps it below Very High. CAPEC-51 rates Typical
Severity Very High, and OWASP A08:2025 maps CWE-345 Insufficient Verification of Data Authenticity.

**References.** CWE-923 (Improper Restriction of Communication Channel to Intended Endpoints);
CWE-345 (Insufficient Verification of Data Authenticity); MITRE ATT&CK T1557
(Adversary-in-the-Middle); NIST SP 800-53 SC-23, AC-3; NIST SP 800-204A

### Dangerous Container Linux Capabilities

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, since the rule fires on every container without evidence that capabilities
are dropped, and abusing them needs code execution inside the container first. Permissive privilege
is common: Sysdig's 2023 report found 76% of container images run as root. ATT&CK T1611's mitigation
M1026 says containers should not "use unnecessary privileges," and its procedure examples (TeamTNT,
Doki) show actors using privileged containers and host mounts to escape. No statistic was found for
these specific capabilities.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since CAP_SYS_ADMIN and similar
capabilities give an attacker direct primitives for escaping to the host or stealing credentials.
That is broad compromise needing one further step. Each is a CAT II STIG finding, and CAPEC-480
rates the escape outcome Typical Severity Very High. Impact steps on the asset's highest CIA rating,
and OWASP A02:2025 Security Misconfiguration covers the class.

**References.** DISA Kubernetes STIG (K8S-00-000150); NIST SP 800-53 CM-7 (Least Functionality); CIS
Kubernetes Benchmark

### Endpoint Security Management Console Fleet-Wide Compromise Path

*Control verification. Starts at Unlikely / High, and on a typical IL5 asset it is Unlikely / Very
High (severity Elevated).*

**Likelihood.** Unlikely, since the console itself has to be compromised, which is rarer than a
configuration gap. The path is real even if uncommon: ATT&CK T1072 (Software Deployment Tools)
explicitly lists HBSS among abused tools and records APT32 compromising McAfee ePO to push malware.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since a compromised console
gives fleet-wide code execution. In the 2021 Kaseya VSA attack, REvil abused one remote-management
platform to hit about 60 MSPs and 800 to 1,500 downstream businesses, which shows the blast radius
when a centrally trusted push channel is turned against its users.

**References.** NIST SP 800-53 AC-6 (Least Privilege) and CM-5 (Access Restrictions for Change); DoD
Endpoint Security Solutions (ESS) implementation guidance

### Mutable Container Filesystem

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since a writable root filesystem is the default container configuration,
so the condition is common, but exploiting it still requires code execution inside the container
first (ATT&CK T1554 Compromise Host Software Binary). No industry statistic on how widely read-only
root filesystems are adopted was found.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since a writable filesystem
gives no access by itself. It lets an attacker persist and tamper with binaries, which worsens other
code-execution findings. Impact steps on the asset's integrity rating, and no external data grounds
the level further.

**References.** DISA Kubernetes STIG; NIST SP 800-53 CM-6 (Configuration Settings) and SC-39
(Process Isolation)

### Missing Endpoint Security Agents

*Control verification. Starts at Likely / Low, and on a typical IL5 asset it is Likely / Medium
(severity Elevated).*

**Likelihood.** Likely, the cap for a control verification, since monitoring gaps are commonly
present in practice. NSA/CISA AA23-278A lists insufficient internal network monitoring among the ten
most common misconfigurations, and Sophos's 2023 Active Adversary reporting found telemetry logs
missing in nearly 42% of the attack cases studied, usually because attackers disabled or wiped them.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the gap lets an intrusion
run undetected for longer rather than causing compromise directly. A detection gap is the rubric's
anchor for Medium. Mandiant's M-Trends 2025 reports a global median dwell time of 11 days, rising to
26 days when an outside party discovers the breach, and OWASP A09:2025 (CWE-778) has the lowest
average weighted impact (2.65) of the categories cited here.

**References.** CWE-778 (Insufficient Logging); NIST SP 800-53 SI-4 (System Monitoring) and SI-3
(Malicious Code Protection); MITRE ATT&CK TA0005 (Defense Evasion); DoD Zero Trust Reference
Architecture (the Device pillar)

### Space Vehicle Onboard Command Authentication and Bus Segmentation Gap

*Control verification. Starts at Unlikely / High, and on a typical IL5 asset it is Unlikely / Very
High (severity Elevated).*

**Likelihood.** Unlikely, since an attacker must first get past the ground segment. The most
significant real attack on a space system, the February 2022 Viasat KA-SAT incident, entered through
a VPN into the ground-segment management network and wiped user modems with AcidRain malware rather
than commanding the satellite, which is consistent with direct onboard compromise remaining rare. No
CAPEC or ATT&CK Enterprise entry rates this threat.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since an onboard compromise
can mean total loss of the vehicle, which cannot be re-hardened after launch. After a ground or
user-segment attack, Viasat could still recover by shipping tens of thousands of replacement modems,
while an onboard compromise offers no equivalent recovery path.

**References.** MITRE SPARTA (Space Attack Research and Tactic Analysis) for the space segment's
command and data handling techniques; NIST IR 8401 (Satellite Ground Segment Security, including its
space segment considerations); NIST SP 800-53 SC-7 (Boundary Protection)

### Unhardened OS / Missing Patch Management

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since the rule fires on every virtual
machine. The weakness itself would rate Very Likely. The 2025 DBIR found vulnerability exploitation
was the initial vector in 20% of breaches (up 34%), with only 54% of edge-device vulnerabilities
fully remediated and a median of 32 days to patch. Sophos's State of Ransomware 2025 found exploited
vulnerabilities were the #1 root cause (32%), Mandiant's M-Trends 2025 found exploits were the top
initial vector (33%) for the fifth year running, and NSA/CISA AA23-278A lists poor patch management
among the ten most common misconfigurations (ATT&CK T1068).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since unpatched flaws
accumulate into privilege-escalation paths to full host control, which still need exploiting. Impact
steps on the asset's highest CIA rating. OWASP A02:2025 found misconfiguration in 100% of tested
applications, and A03:2025 maps CWE-1395 Dependency on Vulnerable Third-Party Component.

**References.** CWE-1104 (Use of Unmaintained Third Party Components); NIST SP 800-53 SI-2 (Flaw
Remediation) and CM-6 (Configuration Settings); MITRE ATT&CK T1068 (Exploitation for Privilege
Escalation); DISA OS STIGs

### Untrusted Container Image Supply Chain

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, and unverified images are commonly in
use. Sysdig's 2023 report found 87% of container images had high or critical vulnerabilities, and
its 2022 Docker Hub analysis found 1,652 malicious images among more than 250,000 unverified ones,
often named to mimic popular software, so pulling unverified images almost certainly brings in known
flaws (ATT&CK T1525, T1195.002). The rule also covers backdoored base layers.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since the typical case is a
vulnerable image whose flaws still need exploiting, while a deliberately malicious image is the
worst case. OWASP A03:2025 has an average weighted impact of 5.23 and cites SolarWinds (up to 18,000
organizations) as the model case of a trusted but compromised dependency, and A08:2025 maps CWE-494.

**References.** DISA Kubernetes STIG; NIST SP 800-53 SA-12 (Supply Chain Protection) and SR-3
(Supply Chain Controls and Processes); NIST SP 800-218 (SSDF 1.1) PW.4, PS.2; SLSA (Supply-chain
Levels for Software Artifacts)

### Vulnerability Scanner Privileged Credential Exposure

*Control verification. Starts at Possible / High, and on a typical IL5 asset it is Possible / Very
High (severity High).*

**Likelihood.** Possible, since the rule fires on every credentialed scanner, and reaching the
scanner's own credential store is a foothold precondition. CAPEC-560 (Use of Known Domain
Credentials) rates Likelihood of Attack High, since once an adversary has a known credential, using
it is trivial (Skill Level: Low). ATT&CK T1078 (Valid Accounts) and T1021 (Remote Services) are
consistently among the most-used techniques for lateral movement once a foothold exists.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since the scanner holds
enclave-wide privileged access plus a live map of every asset's weaknesses. Compromising it hands an
attacker both access and a target list at once. CAPEC-560 rates Typical Severity High.

**References.** NIST SP 800-53 IA-5 (Authenticator Management) and AC-6 (Least Privilege); DoD ACAS
implementation guidance

### Container Runs as Root (Policy Exception)

*Model weakness. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, since the exception asserts a container running as root, and exploiting it
still requires code execution inside the container first (CWE-250). The condition is common:
Sysdig's 2023 report found 76% of container images run as root (up 31% year over year), and ATT&CK
T1611's mitigation M1026 says directly to "ensure containers are not running as root by default."

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since root inside the container
makes it easier to abuse host mounts and escape, as ATT&CK T1611's examples (TeamTNT, Doki) show.
The escape is one further step, which keeps it below Very High, the same rating as dangerous
container capabilities. CAPEC-480 rates a successful escape Typical Severity Very High.

**References.** DISA Kubernetes STIG; NIST SP 800-53 AC-6 (Least Privilege); DoD Container Hardening
Guide

### Policy Exception: Direct Admin Access

*Model weakness. Starts at Likely / High, and on a typical IL5 asset it is Likely / Very High
(severity High).*

**Likelihood.** Likely, since the exception asserts directly exposed administrative ports. CAPEC-49
(Password Brute Forcing) rates Likelihood Medium, because the attacker must know a valid username,
though the skill is Low and tools are widely available. Field data argues higher: Sophos's Active
Adversary Report found RDP abuse in 90% of the incidents it handled in 2023, and the 2025 DBIR found
credential abuse was the top initial access vector (22%) (ATT&CK T1110, T1021.001). The rating stays
at Likely because the typical asset is not internet-reachable.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since one successful login
on an exposed admin port gives direct interactive administrative control of the machine (CWE-668).
CAPEC-49 rates Typical Severity High.

**References.** NIST SP 800-53 AC-17 (Remote Access); DISA OS STIGs; DoD Cloud Computing SRG

### Self-Managed Out-of-Band Management Controller Compromise

*Control verification. Starts at Possible / High, and on a typical IL5 asset it is Possible / Very
High (severity High).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely. CAPEC-70
(Try Common or Default Usernames and Passwords) rates Likelihood Medium with Low skill, needing only
a vendor-specific list of default credentials (ATT&CK T1078.001 Default Accounts). Attacks on
management controllers are no longer theoretical: CISA added AMI MegaRAC CVE-2024-54085 (a CVSS 10
Redfish authentication bypass) to the KEV catalog in June 2025, reported as the first BMC
vulnerability in KEV, and BOD 23-02 explicitly names iLO and iDRAC out-of-band interfaces.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since a compromised
controller gives remote control invisible to the host. Advisories on CVE-2024-54085 note that BMC
compromise allows remote reboot or shutdown, firmware overwrite, and persistent rootkits the host OS
cannot see. CAPEC-70 rates Typical Severity High, and OWASP A01:2025 maps CWE-284.

**References.** NIST SP 800-53 CM-6 (Configuration Settings); NIST SP 800-53 SC-7 (Boundary
Protection); CIS Benchmarks (Server/BMC hardening)

### Self-Managed Below-OS Firmware Persistence Gap

*Control verification. Starts at Unlikely / Medium, and on a typical IL5 asset it is Unlikely / High
(severity Medium).*

**Likelihood.** Unlikely, since CAPEC-532 (Altered Installed BIOS) rates Likelihood Low. It requires
advanced knowledge of the target's design and update process, access to the systems that deliver
BIOS images, and High skill to build malicious firmware that still works normally. ATT&CK T1542.001
(System Firmware) lists only a few in-the-wild examples (LoJax, the Hacking Team UEFI rootkit,
Mebromi), consistent with a rare, highly resourced technique.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since firmware implants survive
an OS reinstall and evade OS-level detection. The persistence follows a separate privileged
compromise, which keeps it below Very High. CAPEC-532 rates Typical Severity High (CWE-1395).

**References.** NIST SP 800-53 SI-7 (Software, Firmware, and Information Integrity); NIST SP 800-193
(Platform Firmware Resiliency Guidelines)

### Self-Managed Boot Integrity Bypass

*Control verification. Starts at Unlikely / Medium, and on a typical IL5 asset it is Unlikely / High
(severity Medium).*

**Likelihood.** Unlikely, since bootkits require prior privileged access and specialized tooling
(ATT&CK T1542.003). That barrier is falling: ESET's 2023 analysis of BlackLotus, the first
in-the-wild UEFI bootkit able to bypass Secure Boot, found it was sold on hacking forums for USD
5,000. CAPEC-552 (Install Rootkit) rates Likelihood Medium (CWE-1326).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a bootkit can neutralize
OS defenses before they start. ESET found BlackLotus could disable BitLocker, HVCI, and Windows
Defender. The bootkit follows a prior privileged compromise, which keeps it below Very High.
CAPEC-552 rates Typical Severity High.

**References.** NIST SP 800-53 SI-7 (Software, Firmware, and Information Integrity); NIST SP 800-155
(BIOS Integrity Measurement Guidelines)

## Network and Environment

### DoS-risky Access Across Trust-Boundary

*Model weakness. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since the rule fires on a cross-boundary link into an
availability-critical asset, and the flooding source must already sit in the adjacent zone, a prior
foothold. CAPEC-125 (Flooding) rates Likelihood of Attack High because its only prerequisite is a
target that services requests and its only resource is a script or botnet able to out-send it.
Cloudflare blocked about 21.3 million DDoS attacks in 2024, up 53% year on year, but that prevalence
describes internet-facing floods (ATT&CK T1498, T1499) rather than floods from inside a trust
boundary.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since flooding degrades
availability without touching confidentiality or integrity, and the outage ends when the flood ends.
CAPEC-125 rates Typical Severity Medium (CWE-400, CWE-770, OWASP API4:2023). Impact steps on the
asset's availability rating, and it steps down one level for a VPN-protected, IP-filtered, or
redundant target, where an outage can be absorbed.

**References.** CWE-400 (Uncontrolled Resource Consumption); CWE-770 (Allocation of Resources
Without Limits or Throttling); CAPEC-125 (Flooding); MITRE ATT&CK T1498 (Network Denial of Service);
MITRE ATT&CK T1499 (Endpoint Denial of Service); OWASP API Security Top 10:2023 API4 (Unrestricted
Resource Consumption); NIST SP 800-53 SC-5

### Missing Network Segmentation

*Model weakness. Starts at Unlikely / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Unlikely at the baseline, and Possible in practice, since the rule fires only on
assets at 50% attractiveness or more, which always take the RAA step up. The lateral move still
needs a foothold on a co-located, less-protected asset. The Senate Commerce Committee's 2014
kill-chain analysis of the Target breach found attackers moved from a vendor-accessible segment to
cardholder systems because sensitive assets were not isolated, the textbook ATT&CK T1210
(Exploitation of Remote Services) path.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since unsegmented placement
widens the blast radius of a compromise rather than causing one. Segmentation is defense in depth,
the rubric's anchor for Medium. OWASP Top 10:2025 A06 maps CWE-653 (Improper Isolation or
Compartmentalization).

**References.** CWE-653 (Improper Isolation or Compartmentalization); MITRE ATT&CK TA0008 (Lateral
Movement); MITRE ATT&CK T1210 (Exploitation of Remote Services); NIST SP 800-53 SC-7, SC-7(5), AC-4;
NIST SP 800-207

### Missing Web Application Firewall (WAF)

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness a WAF guards against, since the rule fires on
cross-boundary web traffic with no WAF modeled. A WAF is defense in depth (CWE-693, Protection
Mechanism Failure), so its absence matters only once an attacker scans (ATT&CK T1595.002) and finds
an exploitable flaw to use through T1190, which would rate Likely. The 2025 Verizon DBIR also found
88% of Basic Web Application Attack breaches involved stolen credentials, a pattern signature-based
filtering does little to stop.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the consequence is
whatever an unfiltered payload achieves, chiefly OWASP Top 10:2025 A05 (Injection) classes, and
those payloads are scored by their own rules. A missing WAF is the rubric's own example of Medium
impact. Impact steps on the asset's highest CIA rating.

**References.** CWE-693 (Protection Mechanism Failure); MITRE ATT&CK T1190 (Exploit Public-Facing
Application); MITRE ATT&CK T1595.002 (Vulnerability Scanning); NIST SP 800-53 SC-7, SI-4

### Unguarded Access From Internet

*Model weakness. Starts at Likely / Low, and on a typical IL5 asset it is Likely / Medium (severity
Elevated).*

**Likelihood.** Likely, since an internet caller reaches a sensitive asset with no proxy between
them. Internet exposure is the precondition for ATT&CK T1190 (Exploit Public-Facing Application),
and the 2025 Verizon DBIR found vulnerability exploitation was the initial access vector in 20% of
breaches (up 34%), with edge and VPN devices accounting for 22% of those. The rating stops short of
Very Likely because exploitation still needs a flaw in the asset itself. An asset that receives
internet traffic should also set internet_reachable, and the validator warns when it does not. With
that field set, the finding takes the internet step and lands at Very Likely / Medium on an
otherwise typical IL5 asset (severity High).

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since a missing proxy multiplies
exposure while the real damage is bounded by what the asset holds. The missing guard is defense in
depth, the rubric's anchor for Medium, and impact steps on the asset's own CIA rating.

**References.** CWE-668 (Exposure of Resource to Wrong Sphere); MITRE ATT&CK T1190 (Exploit
Public-Facing Application); MITRE ATT&CK T1133 (External Remote Services); NIST SP 800-53 SC-7,
SC-7(5), AC-17; DISA Cloud Computing SRG (SCCA)

### Unguarded Direct Datastore Access

*Model weakness. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since access crosses an internal trust boundary rather than the internet,
so the caller needs a position in the adjacent zone, and the store may still enforce its own
authentication. Directly reachable data stores are routinely found and abused when exposed: the 2020
'Meow' attacks wiped more than 4,000 internet-exposed Elasticsearch, MongoDB, and Redis databases
within weeks using nothing beyond network reach.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since bypassing the application
tier skips its authorization logic (OWASP Top 10:2025 A01, Broken Access Control), while the store's
own access controls still apply. The application tier as a guard is defense in depth.

**References.** CWE-668 (Exposure of Resource to Wrong Sphere); CWE-284 (Improper Access Control);
MITRE ATT&CK T1213 (Data from Information Repositories); MITRE ATT&CK T1078 (Valid Accounts); NIST
SP 800-53 AC-3, AC-4, SC-7

### Unencrypted Communication

*Model weakness. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, since the rule fires on an unencrypted link carrying sensitive or
authentication data, and sniffing it needs an on-path position, a prior foothold. CAPEC-94
(Adversary in the Middle) rates Likelihood of Attack High, listing as prerequisites that the
attacker can eavesdrop and that communication 'occurs in clear (not encrypted)'. That position is
easiest to obtain where a link crosses a network trust boundary (ATT&CK T1040, T1557).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since an interceptor reads the
link's sensitive data or captures credentials that enable further access. CAPEC-94 rates Typical
Severity Very High. Impact steps on the higher of the link data's confidentiality and integrity
ratings, since the rule fires on either, and CWE-319 maps to OWASP Top 10:2025 A04.

**ASVS.** V12 - Secure Communication

**References.** CWE-319 (Cleartext Transmission of Sensitive Information); CAPEC-94 (Adversary in
the Middle); MITRE ATT&CK T1040 (Network Sniffing); MITRE ATT&CK T1557 (Adversary-in-the-Middle);
OWASP Top 10:2025 A04 (Cryptographic Failures); NIST SP 800-53 SC-8, SC-8(1); NIST SP 800-52 Rev. 2

### Air Ground Station Command-Link Hijack and Unencrypted Telemetry/Video Downlink

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on every ground
control station. Downlink interception would rate Likely: in 2009 U.S. officials confirmed Iraqi
insurgents intercepted live Predator video with SkyGrabber, a roughly $26 commercial program,
because the satellite feed was unencrypted. Command-link hijack (ATT&CK for ICS T0855, Unauthorized
Command Message, T0830, Adversary-in-the-Middle) takes more capability than passive interception.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since the typical consequence
is exposure of mission video and telemetry on the downlink. A hijacked command link, meaning total
loss of control of the aircraft, is the worst case, which the rule's risk assessment covers once the
condition is confirmed.

**References.** CWE-306 (Missing Authentication for Critical Function); CWE-319 (Cleartext
Transmission of Sensitive Information); NIST SP 800-53 SC-8 (Transmission Confidentiality and
Integrity) and IA-3 (Device Identification and Authentication); DoD UAS cybersecurity guidance

### Air Vehicle GPS/PNT Spoofing-Induced Navigation Hijack and Physical Capture Data Exposure

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, and spoofing is commonly present in
practice. CAPEC-627 (Counterfeit GPS Signals) and CAPEC-628 (Carry-Off GPS Attack) rate Likelihood
of Attack Low because spoofing 'is not trivial' and carry-off requires High-level GPS expertise plus
signal-generation equipment. Field data has overtaken that rating: OPSGROUP and SkAI identified over
310,000 civil flights affected by GPS spoofing in 2024, peaking at 1,000 to 1,500 per day.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since the typical consequence
is a navigation error or redirection. CAPEC-627 and CAPEC-628 rate Typical Severity High. A crash,
or a captured airframe that exposes keys and mission data, is the worst case.

**References.** CWE-290 (Authentication Bypass by Spoofing); Executive Order 13905 (Strengthening
National Resilience through Responsible Use of PNT Services); NIST IR 8323 (Foundational PNT
Profile); DHS Resilient PNT Conformance Framework; NIST SP 800-53 SR-9 (Tamper Resistance and
Detection); DoD anti-tamper policy for unmanned systems

### CDS Data Diode Unidirectionality Verification and Feed Integrity Gap

*Control verification. Starts at Unlikely / High, and on a typical IL5 asset it is Unlikely / Very
High (severity Elevated).*

**Likelihood.** Unlikely, since a hardware diode enforces one-way flow physically, so failure needs
a manufacturing or installation defect or an undocumented return path rather than configuration
drift. That makes it rarer than software-guard failure. No CAPEC entry, ATT&CK technique, or public
incident data specific to diode unidirectionality failure was found, so the rating rests on
engineering judgment.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since one-way flow is the
device's sole security property. A hidden return channel or an uninspected corrupt forward feed is
therefore a total failure of the boundary.

**References.** NIST SP 800-53 SC-7 (Boundary Protection) and SI-7 (Software, Firmware, and
Information Integrity); DoD Raise-the-Bar Cross Domain Solution requirements

### CDS Guard Filter Rule-Set Staleness and Undocumented Bypass Path

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely. Filter rule
sets must track evolving file formats and adversary techniques, and an admin override added for an
urgent transfer is easy to leave in place, so drift is an ordinary operational outcome rather than
an exotic attack. No CAPEC entry or public statistic on CDS guard rule staleness was found, so this
rests on operational judgment.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a stale rule or bypass
fails silently and lets prohibited content in the affected format cross classification levels
undetected. It is not a wholesale collapse of the boundary, which keeps it below Very High.

**References.** NIST SP 800-53 SI-7 (Software, Firmware, and Information Integrity) and CM-3
(Configuration Change Control); DoD Raise-the-Bar Cross Domain Solution requirements

### ICS/PACS Controller Unauthenticated Industrial Protocol Command Injection

*Control verification. Starts at Likely / High, and on a typical IL5 asset it is Likely / Very High
(severity High).*

**Likelihood.** Likely, since Modbus, BACnet, DNP3 (without Secure Authentication), and Wiegand
carry no authentication by design, so anyone with network reach into the OT segment can issue
commands (ATT&CK for ICS T0855, Unauthorized Command Message). Real attacks confirm it: FrostyGoop
(Dragos, 2024) sent Modbus TCP commands to heating controllers in Lviv, cutting heat to over 600
apartment buildings for two days, and CISA advisory AA23-335A documented IRGC-affiliated actors
compromising internet-exposed Unitronics PLCs at U.S. water facilities through default passwords.
Those targets were internet-exposed, whereas the typical asset needs network reach first, which
keeps the rating at Likely. The rule fires on the controller technology alone, so it is a control
verification, and it sits at the Likely cap because protocol authentication is absent by design
rather than merely unseen.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since injected commands or
logic change physical processes and physical access control. Impact steps on the asset's integrity
rating.

**References.** CWE-306 (Missing Authentication for Critical Function); MITRE ATT&CK for ICS T0855
(Unauthorized Command Message) and T0836 (Modify Parameter); UFC 4-010-06 (Cybersecurity of
Facility-Related Control Systems); NIST SP 800-82 (Guide to Operational Technology Security)

### Missing Network Micro-Segmentation

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since the lateral move needs a container foothold first. Kubernetes pods
are non-isolated by default and accept traffic from any source until a NetworkPolicy selects them,
so without default-deny one compromised container can reach every workload (ATT&CK T1210,
Exploitation of Remote Services). The rule does not fire on a container inside a namespace-isolation
boundary, since the model shows the control there.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since missing segmentation
widens rather than causes a breach. Segmentation is defense in depth, and impact steps on the
highest of the asset's CIA ratings, like the built-in and custom segmentation rules. OWASP Top
10:2025 A06 maps CWE-653 (Improper Isolation or Compartmentalization).

**References.** NIST SP 800-53 SC-7 (Boundary Protection); NIST SP 800-207 (Zero Trust
Architecture); CIS Kubernetes Benchmark

### CSfC Network Encryptor Common-Mode Failure

*Control verification. Starts at Unlikely / High, and on a typical IL5 asset it is Unlikely / Very
High (severity Elevated).*

**Likelihood.** Unlikely, since CSfC's layered design assumes two independent, NIAP-validated
encryption layers, so common-mode failure needs both a flaw and a shared component that an
accredited architecture is built to exclude. No CAPEC entry or public incident data on CSfC layer
collapse was found, so the rating rests on the accreditation assumption.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since if both layers fail
together, red-side classified or CUI plaintext crosses to the black network, exposing everything the
encryptor protects.

**References.** NSA Commercial Solutions for Classified (CSfC) Customer Handbook; NIST SP 800-53
SC-8 (Transmission Confidentiality and Integrity) and SC-13 (Cryptographic Protection)

### Rogue Ground Station Impersonation

*Control verification. Starts at Unlikely / High, and on a typical IL5 asset it is Unlikely / Very
High (severity Elevated).*

**Likelihood.** Unlikely, since uplink spoofing requires RF equipment, protocol knowledge, and line
of sight. The best-known public precedent, the 2011 USCC report of Landsat-7 and Terra interference
in 2007 and 2008, ran through a compromised commercial ground station (SvalSat) rather than a rogue
transmitter, and attribution was never confirmed.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since a spacecraft that
accepts a rogue station's commands has lost command authority entirely, potentially irrecoverably.

**References.** MITRE SPARTA (Space Attack Research and Tactic Analysis) for Rogue Ground Station
and Unauthorized Uplink; NIST IR 8401 (Satellite Ground Segment Security); NIST SP 800-53 IA-3
(Device Identification and Authentication)

### No Macro or Micro-Segmentation of Self-Managed Network

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since a flat network turns a foothold into network-wide reach, but the
foothold comes first (ATT&CK T1210 Exploitation of Remote Services, T1021 Remote Services).
Footholds are common: the 2025 Verizon DBIR found credential abuse (22%) and vulnerability
exploitation (20%) were the two leading initial access vectors. The 2013 Target breach is the
canonical case, where vendor credentials on a less sensitive segment led to cardholder systems that
were not isolated.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since segmentation is defense in
depth, the same rating as the built-in network segmentation rule. Without deny-by-default separation
one compromise reaches every trust level, which the rule's risk assessment rates Critical once
confirmed. OWASP Top 10:2025 A06 maps CWE-653.

**References.** NIST SP 800-53 SC-7 (Boundary Protection); NIST SP 800-207 (Zero Trust Architecture)

### Rogue Access Point and Evil-Twin Credential Harvesting on Self-Managed Wireless

*Control verification. Starts at Unlikely / Medium, and on a typical IL5 asset it is Unlikely / High
(severity Medium).*

**Likelihood.** Unlikely, since the attacker must be physically near the self-managed wireless
network. CAPEC-615 (Evil Twin Wi-Fi Attack) publishes no Likelihood of Attack and lists its
prerequisites as 'None', since commodity hardware can impersonate an access point, and ATT&CK
T1557.004 (Evil Twin) documents the technique. Real cases exist, such as the AFP's 2024 charges
against a man who ran evil-twin Wi-Fi at Australian airports and on flights and harvested dozens of
credentials. The finding is raised once per network trust boundary.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since harvested credentials
give broad compromise with one further step (CWE-300). CAPEC-615 rates Typical Severity Low, which
understates the value of credentials harvested from an enterprise network.

**References.** NIST SP 800-53 SC-40 (Wireless Link Protection); NIST SP 800-153 (Guidelines for
Securing WLANs)

### Missing Route Origin Validation on Self-Managed External Routing

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, since a hijack requires control of a BGP-speaking network and is far rarer
than host attacks. Since May 2024 a majority of IPv4 routes have been covered by ROAs (APNIC). No
exact ATT&CK or CAPEC entry matches origin hijacking (CAPEC-584 covers only BGP route suppression),
but incidents show the threat: in April 2018 a two-hour hijack of Amazon Route 53 prefixes
redirected MyEtherWallet users to a phishing clone and drained about $150,000 in Ether. The finding
is raised once per network trust boundary.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since TLS certificate validation
mostly limits a silent redirect to denial of service. Origin-validation failure (CWE-346) can
redirect traffic, which the rule's risk assessment rates High once confirmed for unauthenticated
traffic.

**References.** NIST SP 800-53 SC-7 (Boundary Protection); RFC 6480 (RPKI); NIST SP 800-189
(Resilient Interdomain Traffic Exchange)

### CDS: Classification Marking Validation Bypass

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely. Checking
that a marking exists but not that it is correct (CWE-345, Insufficient Verification of Data
Authenticity) is a common implementation shortcut, and human labeling error is pervasive: the 2024
Verizon DBIR attributes over half of Miscellaneous Errors breaches to misdelivery. That evidence
measures human error rather than missing marking checks, and no CDS-specific statistic was found, so
the rating takes the usual step below the weakness.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since an incorrect marking on a
low-to-high transfer path spills the mismarked content. The rule's risk assessment rates it Critical
once confirmed for any such path. OWASP Top 10:2025 A08 maps CWE-345.

**References.** DoD CUI Registry; NIST SP 800-53 SI-10 (Information Input Validation); ICD 710
(Classification Management)

### CDS: Misclassification and Insufficient Transfer Audit Trail

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the human error it fails to reconstruct, which would rate
Likely. Classification is human judgment, and the 2024 Verizon DBIR found 73% of internal-actor
breaches fell in the Miscellaneous Errors pattern, over half of those misdelivery. An incomplete or
tamperable audit trail (CWE-778, Insufficient Logging) then leaves such errors unreconstructable.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the audit gap compounds a
spill rather than causing it, a detection and audit gap. An unreconstructable spill blocks damage
assessment, which the rule's risk assessment rates High once confirmed. OWASP Top 10:2025 A09 maps
CWE-778.

**References.** NIST SP 800-53 AU-2 (Event Logging); NIST SP 800-53 AU-9 (Protection of Audit
Information); DoD Insider Threat Program; ICD 710

### CDS: Unsafe Processing of CDS-Sourced Inbound Content

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely. CDS approval
confirms a file meets transfer policy, not that the receiving parser is free of flaws (CWE-20,
Improper Input Validation), and complex formats such as Office, PDF, and XML have long histories of
parser exploits. The 2025 Verizon DBIR found vulnerability exploitation was the initial vector in
20% of breaches.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a parser exploit can
yield code execution on the receiving side, though it needs a working exploit for that format. OWASP
Top 10:2025 A05 maps CWE-20.

**References.** NIST SP 800-53 SI-3 (Malicious Code Protection); NIST SP 800-53 SI-10 (Information
Input Validation); DoD CDS implementation guidance

### CDS: Transfer Broker Unauthorized Write and Queue Injection

*Control verification. Starts at Unlikely / Medium, and on a typical IL5 asset it is Unlikely / High
(severity Medium).*

**Likelihood.** Unlikely, since writing directly to the staging queue requires network reach and
credentials for the broker (CWE-284, Improper Access Control), which a properly scoped CDS
deployment restricts. No CDS-specific incident data was found.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a direct write bypasses
marking checks and leaves no audit record, so prohibited content can cross undetected. The rule's
risk assessment rates it Critical once confirmed. OWASP Top 10:2025 A01 maps CWE-284.

**References.** NIST SP 800-53 SC-8 (Transmission Integrity); NIST SP 800-53 AC-3 (Access
Enforcement); NIST SP 800-53 AU-2 (Event Logging)

### CDS: Inadvertent Above-Releasable Content Inclusion in Downward Release

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since the weakness itself would rate
Very Likely for releases that rely on human review. Hidden content routinely escapes review: in 2009
a TSA screening manual was posted publicly with redactions drawn as black boxes over text that
stayed fully recoverable from the PDF. Metadata, revision history, and embedded objects (CWE-212,
Improper Removal of Sensitive Information Before Storage or Transfer) are invisible in normal
viewing.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since releasing a document's
hidden above-releasable content downward is a classified spill of that content. The rule's risk
assessment rates it Critical once confirmed for automated or partly automated release.

**References.** DoD CDS implementation guidance; ICD 710 (Classification Management); NIST SP 800-53
SI-12 (Information Management and Retention); DoD Manual 5200.01 (Information Security Program)

### CDS: Release Authority Bypass on High-Side Downward Transfer

*Control verification. Starts at Unlikely / Medium, and on a typical IL5 asset it is Unlikely / High
(severity Medium).*

**Likelihood.** Unlikely, since skipping mandatory approval needs a workflow flaw (CWE-841, Improper
Enforcement of Behavioral Workflow), queue write access, or high-side privilege escalation, each
constrained in an accredited CDS. No CDS-specific incident data was found.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since an unapproved downward
release is a formal spill of classified content. The rule's risk assessment rates it Critical once
confirmed. OWASP Top 10:2025 A06 maps CWE-841.

**References.** DoD CDS implementation guidance; NIST SP 800-53 AC-3 (Access Enforcement); NIST SP
800-53 AU-2 (Event Logging); ICD 710 (Classification Management)

### CDS: Malicious Insider Abuse of Authorized Release Privileges

*Control verification. Starts at Unlikely / High, and on a typical IL5 asset it is Unlikely / Very
High (severity Elevated).*

**Likelihood.** Unlikely, since malicious insiders holding release authority are rare. Cases show
the pattern nevertheless: Air National Guardsman Jack Teixeira leaked hundreds of classified
documents in 2023 using access granted for his duties, and supervisors who saw him viewing material
beyond his need failed to report it. CWE-654 (Reliance on a Single Factor in a Security Decision)
applies where one releaser's judgment is the only gate.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since a knowing bulk release
evades every technical control. Teixeira was sentenced to 15 years for what prosecutors called one
of the most consequential Espionage Act violations.

**References.** DoDD 5205.16 (The DoD Insider Threat Program); National Insider Threat Policy and
Minimum Standards (implementing EO 13587); NIST SP 800-53 AC-5 (Separation of Duties); NIST SP
800-53 PM-12 (Insider Threat Program); NIST SP 800-53 AU-6 (Audit Record Review, Analysis, and
Reporting)

### CDS: Low-to-High Content Integrity and Influence Risk

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely for systems
ingesting low-side feeds. The CDS checks format and policy, not factual accuracy (CWE-345), so
falsified low-side data passes through (ATT&CK T1565, Data Manipulation). Carlini et al. (2023)
showed attackers could have poisoned 0.01% of the LAION-400M dataset for about $60, illustrating how
cheaply upstream sources can be corrupted.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since corrupted inputs drive
flawed high-side decisions. OWASP Top 10:2025 A08 maps CWE-345.

**References.** NIST SP 800-53 SI-7 (Software, Firmware, and Information Integrity); NIST SP 800-53
AU-10 (Non-Repudiation); DoD CDS implementation guidance

### CDS: High-Side Transfer Broker Unauthorized Access and Queue Tampering

*Control verification. Starts at Unlikely / Medium, and on a typical IL5 asset it is Unlikely / High
(severity Medium).*

**Likelihood.** Unlikely, since tampering with the high-side staging queue requires access to the
broker inside the high-side enclave (CWE-284, Improper Access Control), which is already limited to
cleared users and accredited. No CDS-specific incident data was found.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since unauthorized writes
bypass release approval and sanitization, so classified content can leave undetected. The rule's
risk assessment rates it Critical once confirmed. OWASP Top 10:2025 A01 maps CWE-284.

**References.** NIST SP 800-53 SC-8 (Transmission Integrity); NIST SP 800-53 AC-3 (Access
Enforcement); NIST SP 800-53 AU-2 (Event Logging); DoD CDS implementation guidance

### CDS: Transfer Interface Covert Channel Exposure

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, since exploiting a timing, storage, or feedback covert channel (CWE-514,
Covert Channel) requires a cooperating sender on one side and a receiver on the other. No CAPEC
Likelihood rating or public incident data for CDS covert channels was found.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since content inspection cannot
see covert channels, but their low bandwidth limits the volume of data exposed. Because they are
persistent, the rule's risk assessment rates them High once confirmed.

**References.** NIST SP 800-53 SC-31 (Covert Channel Analysis); DoD CDS implementation guidance;
UCDMO CDS baseline requirements

### Deprecated TLS Versions and Weak Cipher Suites

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, one level below the weakness itself, since the rule fires on every TLS
terminator. The weakness would rate Possible, because downgrade and legacy-cipher attacks need an
on-path position (ATT&CK T1557) and are costly: SWEET32 needed about 785 GB of captured traffic from
one long-lived 3DES connection, and POODLE needs SSLv3 fallback. CAPEC-620 (Drop Encryption Level)
publishes no Likelihood rating (CWE-327).

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since decryption is practically
difficult. It is a Category II STIG finding. CAPEC-620 rates Typical Severity High, and CWE-327 maps
to OWASP Top 10:2025 A04.

**ASVS.** V12 - Secure Communication

**References.** DISA Application Security and Development STIG V5R3 (APSC-DV-002010,
APSC-DV-002030); NIST SP 800-52r2 (Guidelines for TLS); NSA/CISA TLS Best Practices

## Application

### Cross-Site Request Forgery (CSRF)

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on every web
application link and anti-CSRF protection is not modeled. The weakness would rate about Likely.
CAPEC-62 rates Likelihood of Attack High because the attacker needs only "the exact representation
of requests" and a way to get a link in front of a logged-in victim. CWE-352 ranks #3 in the 2025
CWE Top 25, but CWE itself rates its Likelihood of Exploit only Medium, just 6 of the 1,739 CISA KEV
entries (October 2026) are tagged CWE-352, and browser SameSite cookie defaults blunt many cases.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the typical consequence is
one forged action performed as the victim, a limited direct harm. CAPEC-62's Very High typical
severity assumes a consequential state-changing action, which is the worst case. CWE-352 maps to
OWASP A01:2025 Broken Access Control.

**ASVS.** V3 - Web Frontend Security

**References.** CWE-352 (Cross-Site Request Forgery); CWE-1275 (Sensitive Cookie with Improper
SameSite Attribute); CAPEC-62 (Cross Site Request Forgery); OWASP Top 10:2025 A01 (Broken Access
Control); NIST SP 800-53 SC-23 (Session Authenticity)

### Cross-Site Scripting (XSS)

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since the rule fires on every web
application. The weakness itself would rate Very Likely. CAPEC-63 rates Likelihood of Attack High,
since its only prerequisite is a script-enabled browser, and stored payloads can be planted in any
user-generated content and echoed to other users. CWE-79 is #1 in the 2025 CWE Top 25, CWE rates its
Likelihood of Exploit High, and OWASP A05:2025 reports XSS alone generated more than 30,000 CVEs,
the most of any injection type. ATT&CK T1189 (Drive-by Compromise) lists XSS as a delivery vector.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since script running in the
victim's session can steal tokens and act as the user. Stored XSS is the calibration rubric's own
example of High impact. CAPEC-63 rates Typical Severity Very High, though OWASP notes the large
volume of lower-impact XSS findings pulls A05's average impact down. Impact steps on the higher of
the asset's confidentiality and integrity ratings.

**ASVS.** V1 - Encoding and Sanitization

**References.** CWE-79 (Improper Neutralization of Input During Web Page Generation); CAPEC-63
(Cross-Site Scripting); CAPEC-588 (DOM-Based XSS); CAPEC-592 (Stored XSS); MITRE ATT&CK T1189
(Drive-by Compromise); OWASP Top 10:2025 A05 (Injection)

### LDAP-Injection

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on any LDAP
link. CAPEC-136 rates Likelihood of Attack High, requiring only that unsanitized user input be
inserted into an LDAP filter, with knowledge of LDAP query syntax and no special resources. Observed
exploitation is far rarer than SQL injection, though: CWE assigns CWE-90 no Likelihood of Exploit
and none of the 1,739 CISA KEV entries (October 2026) is tagged CWE-90.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a manipulated filter can
read or modify directory objects beyond the caller's rights. CAPEC-136 rates Typical Severity High.
Impact steps on the higher of the confidentiality and integrity ratings, and CWE-90 maps to OWASP
A05:2025 Injection.

**ASVS.** V1 - Encoding and Sanitization

**References.** CWE-90 (Improper Neutralization of Special Elements used in an LDAP Query);
CAPEC-136 (LDAP Injection); MITRE ATT&CK T1190 (Exploit Public-Facing Application); MITRE ATT&CK
T1087 (Account Discovery); OWASP Top 10:2025 A05 (Injection); NIST SP 800-53 SI-10

### Missing Build Infrastructure

*Control verification. Starts at Unlikely / Low, which is also its rating on a typical IL5 asset
(severity Low).*

**Likelihood.** Unlikely, since this is a modeling gap rather than an exploitable flaw: the rule
fires when custom code has no modeled build pipeline. NIST SSDF PO.3 and PO.5 and SP 800-53 SA-15
require a defined, secured development environment, but no CAPEC pattern or ATT&CK technique rates
the absence of a model element and no statistic specific to it was found, so the rating is analyst
judgment.

**Impact.** Low, and it takes no CIA step. The finding is raised once for the whole model, so the
asset it reports is only a placeholder whose rating should not move it. The real consequence is
unexamined supply-chain exposure, since OWASP A03:2025 warns that CI/CD pipelines often have weaker
security than the systems they build and deploy.

**References.** NIST SP 800-218 (SSDF 1.1) PO.3, PO.5; NIST SP 800-53 SA-15, SR-3, PL-8; MITRE
ATT&CK T1195.002 (Compromise Software Supply Chain)

### Missing File Validation

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on assets that
accept files. The weakness would rate Likely. CAPEC-17 (Using Malicious Files) rates Likelihood of
Attack High, since its prerequisite is simply a system that lets an attacker upload files that are
later executed or served, mediated by access controls that "assume a benign environment." CWE rates
CWE-434's Likelihood of Exploit Medium, yet at least 23 CISA KEV entries (October 2026) are tagged
CWE-434, with ATT&CK T1505.003 (Web Shell) the usual follow-on.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a malicious upload
becomes code execution or malware delivery once it is served or executed, one further step. For
non-executable stores, the exposure is malware delivery and parser abuse such as decompression bombs
(CWE-409). CAPEC-17 rates Typical Severity Very High, and CWE-434 maps to OWASP A06:2025.

**ASVS.** V5 - File Handling

**References.** CWE-434 (Unrestricted Upload of File with Dangerous Type); CWE-409 (Improper
Handling of Highly Compressed Data); CAPEC-17 (Using Malicious Files); MITRE ATT&CK T1505.003 (Web
Shell); OWASP Top 10:2025 A06 (Insecure Design)

### Path-Traversal

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since the rule fires on file-serving
assets. The weakness itself would rate Very Likely. CAPEC-126 rates Likelihood of Attack High, since
the attacker needs only control over a requested path and simple command-line tools. CWE rates
CWE-22's Likelihood of Exploit High, at least 83 of 1,819 CISA KEV entries (December 2026) are
tagged CWE-22, and CISA and FBI issued a May 2024 Secure by Design alert on directory traversal
after exploitation of flaws such as ScreenConnect CVE-2024-1708.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since the rule models reads of
configuration, credential, or business files (ATT&CK T1083 File and Directory Discovery), not
modification. CAPEC-126's Very High typical severity covers write-capable traversal, the worst case.
Impact steps on the confidentiality rating, and CWE-22 maps to OWASP A01:2025.

**ASVS.** V5 - File Handling

**References.** CWE-22 (Improper Limitation of a Pathname to a Restricted Directory); CWE-98 (PHP
Remote File Inclusion); CAPEC-126 (Path Traversal); MITRE ATT&CK T1083 (File and Directory
Discovery); MITRE ATT&CK T1005 (Data from Local System); OWASP Top 10:2025 A01 (Broken Access
Control)

### Push instead of Pull Deployment

*Model weakness. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, since push deployment requires a reachable deployment interface and
credentials on every target (CWE-668), which becomes exploitable only after the pipeline or its
credentials are compromised. At that point ATT&CK T1072 (Software Deployment Tools) and T1195.002
describe the abuse. No CAPEC entry or published statistic rates push against pull specifically, so
the rating is analyst judgment. Each deployment target is rated on its own.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the finding is added
attack surface rather than a compromise. NIST SP 800-204D emphasizes protecting CI/CD deployment
credentials for the same reason.

**References.** CWE-668 (Exposure of Resource to Wrong Sphere); MITRE ATT&CK T1072 (Software
Deployment Tools); MITRE ATT&CK T1195.002 (Compromise Software Supply Chain); OWASP Top 10:2025 A03
(Software Supply Chain Failures); NIST SP 800-53 CM-5, AC-17; NIST SP 800-218 (SSDF 1.1) PO.5, PS.1;
NIST SP 800-204D

### Search-Query Injection

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on search
engines. The weakness would rate Likely at most. No CAPEC entry covers search-engine query injection
specifically and CWE gives CWE-943 no Likelihood of Exploit rating, so the rating rests on real
exploitation: Apache Solr CVE-2019-17558 (VelocityResponseWriter RCE) and CVE-2019-0193
(DataImportHandler code injection) are both in CISA's KEV catalog, and CVE-2017-12629 showed
query-parser injection escalating to XXE and code execution. The small number of KEV-listed
search-engine flaws keeps it below Very Likely.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since the typical outcome is
disclosure of the indexed data, escalating to tampering or code execution in the Solr cases above
(CWE-74). Impact steps on the higher of the confidentiality and integrity ratings.

**ASVS.** V1 - Encoding and Sanitization

**References.** CWE-943 (Improper Neutralization of Special Elements in Data Query Logic); CWE-74
(Injection); MITRE ATT&CK T1190 (Exploit Public-Facing Application); OWASP Top 10:2025 A05
(Injection)

### Server-Side Request Forgery (SSRF)

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on outgoing web
calls. The weakness would rate Likely: CAPEC-664 rates Likelihood of Attack High with no specialized
resources required, OWASP API7:2023 rates exploitability Easy and prevalence Common because modern
applications routinely fetch client-supplied URIs, and at least 22 CISA KEV entries (October 2026)
are tagged CWE-918. Administrative destinations are set by operators rather than callers, so links
over a DevOps channel skip the RAA and internet steps.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a steered request reaches
internal services that trust the caller's network position, a broad compromise that needs one
further step. Inside a cloud boundary the credential-bearing metadata endpoint is always a target,
so impact stays at Medium or above even for low-value targets: ATT&CK T1552.005 (Cloud Instance
Metadata API) is how the 2019 Capital One breach turned an SSRF into credential theft exposing over
100 million people's records. OWASP API7:2023 rates technical impact Moderate for internal
enumeration and firewall bypass, which is the floor of the range. CWE-918 maps to OWASP A01:2025,
and the rating matches server-side PDF generation injection, which reaches the same targets.

**ASVS.** V1 - Encoding and Sanitization

**References.** CWE-918 (Server-Side Request Forgery); CAPEC-664 (Server Side Request Forgery);
MITRE ATT&CK T1552.005 (Cloud Instance Metadata API); OWASP Top 10:2025 A01 (Broken Access Control);
OWASP API Security Top 10:2023 API7 (Server Side Request Forgery)

### SQL/NoSQL-Injection

*Control verification. Starts at Likely / High, and on a typical IL5 asset it is Likely / Very High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since the rule fires on every queried
database. The weakness itself would rate Very Likely. CAPEC-66 and CAPEC-676 both rate Likelihood of
Attack High, and CAPEC-66 notes SQL injection is "fairly simple for someone with basic SQL
knowledge". CWE-89 is #2 in the 2025 CWE Top 25, OWASP A05:2025 counts more than 14,000 SQL
injection CVEs, at least 32 CISA KEV entries (October 2026) are tagged CWE-89, and CISA and FBI
issued a March 2024 Secure by Design alert after the MOVEit Transfer SQLi (CVE-2023-34362) hit
thousands of organizations (ATT&CK T1190). Administrative queries are not built from caller input,
so links over a DevOps channel skip the RAA and internet steps.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since injection that reaches
the query interpreter can read, modify, or delete all the data and sometimes execute code. CAPEC-66
and CAPEC-676 rate Typical Severity High, and impact steps on the higher of the confidentiality and
integrity ratings.

**ASVS.** V1 - Encoding and Sanitization

**References.** CWE-89 (SQL Injection); CWE-943 (Improper Neutralization of Special Elements in Data
Query Logic); CAPEC-66 (SQL Injection); CAPEC-676 (NoSQL Injection); MITRE ATT&CK T1190 (Exploit
Public-Facing Application); OWASP Top 10:2025 A05 (Injection)

### Unchecked Deployment

*Control verification. Starts at Likely / Low, and on a typical IL5 asset it is Likely / Medium
(severity Elevated).*

**Likelihood.** Likely, the cap for a control verification, since scanning gates are commonly absent
in practice. OWASP A03:2025 (which maps CWE-1104 and CWE-1395) was ranked #1 by 50% of its community
survey respondents and had the highest average incidence rate when tested (5.19%). Black Duck's 2025
OSSRA found open-source vulnerabilities in 86% of 965 audited codebases, with 81% containing high-
or critical-risk ones, exactly what SAST, SCA, and container scanning catch before deployment.
Without those gates (NIST SSDF PW.7, PW.8, RV.1), shipping a known-vulnerable or tampered component
(ATT&CK T1195.001) is a routine outcome.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since a missing scan is a
change-control gap rather than a compromise in itself. A change-control gap is the rubric's anchor
for Medium.

**References.** CWE-1395 (Dependency on Vulnerable Third-Party Component); CWE-1104 (Use of
Unmaintained Third Party Components); MITRE ATT&CK T1195.001 (Compromise Software Dependencies and
Development Tools); OWASP Top 10:2025 A03 (Software Supply Chain Failures); NIST SP 800-218 (SSDF
1.1) PW.7, PW.8, RV.1; NIST SP 800-53 SA-11, RA-5

### Untrusted Deserialization

*Control verification. Starts at Possible / High, and on a typical IL5 asset it is Possible / Very
High (severity High).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on serialization
technologies and protocols. The weakness would rate Likely. CAPEC-586 (Object Injection) rates
Likelihood of Attack only Medium and CWE rates CWE-502's Likelihood of Exploit Medium, since the
target must deserialize before validating and the attacker generally needs a usable gadget chain on
the classpath. Real exploitation is nonetheless heavy: at least 74 of 1,819 CISA KEV entries
(December 2026) are tagged CWE-502, including Progress Telerik UI CVE-2019-18935 and Log4Shell.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since successful
exploitation typically yields remote code execution with application privileges, hitting
confidentiality, integrity, and availability at once. CAPEC-586 rates Typical Severity High. Impact
steps on the higher of the confidentiality and integrity ratings, and CWE-502 maps to OWASP
A08:2025.

**ASVS.** V1 - Encoding and Sanitization

**References.** CWE-502 (Deserialization of Untrusted Data); CAPEC-586 (Object Injection); MITRE
ATT&CK T1190 (Exploit Public-Facing Application); OWASP Top 10:2025 A08 (Software or Data Integrity
Failures)

### XML External Entity (XXE)

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on XML input.
The weakness would rate Likely at most. CAPEC-221 (Data Serialization External Entities Blowup)
publishes no Likelihood of Attack, but the closely related CAPEC-201 (Serialized Data External
Linking) rates it High, requiring only a parser that follows external references without validation.
Observed exploitation is moderate: at least 8 CISA KEV entries (October 2026) are tagged CWE-611
(for example, Adobe Commerce CVE-2024-34102).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since XXE typically reads local
files or reaches internal services, and CWE-776 entity expansion degrades availability. CAPEC-201
rates Typical Severity High, and OWASP A02:2025 maps CWE-611 and CWE-776.

**ASVS.** V1 - Encoding and Sanitization

**References.** CWE-611 (Improper Restriction of XML External Entity Reference); CWE-776 (Improper
Restriction of Recursive Entity References in DTDs); CAPEC-221 (Data Serialization External Entities
Blowup); MITRE ATT&CK T1190 (Exploit Public-Facing Application); OWASP Top 10:2025 A02 (Security
Misconfiguration)

### CI/CD Pipeline and Admission-Policy Tampering Outside Repository Trail

*Control verification. Starts at Unlikely / Medium, and on a typical IL5 asset it is Unlikely / High
(severity Medium).*

**Likelihood.** Unlikely, one level below the weakness itself, which would rate Possible, since the
rule fires where console access is not evidenced as restricted, and CAPEC-511 (Infiltration of
Software Development Environment) rates Likelihood of Attack Low. Its prerequisites are demanding:
initial infiltration of the development environment plus working knowledge of its components and
infrastructure. The path is still real, as the 2021 Codecov compromise showed when an attacker with
a leaked credential altered a CI-consumed script for about two months until a customer noticed a
checksum mismatch.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a silently weakened gate
lets every later malicious change ship unreviewed, and a tampered pipeline ships attacker code. That
is why it sits above the Medium of a typical change-control gap. CAPEC-511 and CAPEC-444
(Development Alteration) both rate Typical Severity High, and OWASP A03:2025 calls out CI/CD
pipelines that are weaker than the systems they deploy.

**References.** NIST SP 800-218 (SSDF 1.1) PO.3, PS.1; NIST SP 800-53 CM-3 (Configuration Change
Control)

### Dependency Confusion via Unclaimed Internal Package Namespace

*Control verification. Starts at Possible / High, and on a typical IL5 asset it is Possible / Very
High (severity High).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on every build
pipeline without evidence that the internal namespace is claimed. The weakness would rate Likely:
CAPEC-538 (Open-Source Library Manipulation) rates Likelihood of Attack only Low because it assumes
access to an upstream code base, but dependency confusion removes that prerequisite, since the
attacker simply publishes a higher-versioned public package under the unclaimed internal name
(ATT&CK T1195.001). Alex Birsan's 2021 research used exactly this to execute code inside more than
35 companies including Apple, Microsoft, and PayPal. Scoped packages and private-registry pinning
have since become common, so the control cannot be assumed absent.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since attacker code runs
inside the build with its credentials and can be shipped in released artifacts. CAPEC-538 rates
Typical Severity High, and OWASP A03:2025 (Software Supply Chain Failures) covers the class.

**ASVS.** V15 - Secure Coding and Architecture

**References.** NIST SP 800-53 SR-4 (Provenance); NIST SP 800-218 (SSDF 1.1) PW.4; OWASP Dependency
Confusion guidance

### Malicious Package Install-Script Execution on CI Runner

*Control verification. Starts at Likely / High, and on a typical IL5 asset it is Likely / Very High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since the rule fires on every pipeline.
The weakness itself would rate Very Likely. Package managers such as npm run install and
post-install scripts automatically at fetch time, so a malicious or hijacked dependency executes
before any scan (ATT&CK T1195.001). OWASP A03:2025 cites the 2025 Shai-Hulud npm worm, which spread
through more than 500 package versions this way, and Sonatype identified 17,954 new open-source
malware packages in Q1 2025 alone. CISA also added the compromised tj-actions/changed-files GitHub
Action (CVE-2025-30066), a related CI-runner compromise that dumped secrets, to KEV.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since code execution on the
runner at fetch time exposes pipeline secrets and lets the attacker alter build outputs. CAPEC-538
rates Typical Severity High, and OWASP A03:2025 covers the class.

**ASVS.** V15 - Secure Coding and Architecture

**References.** NIST SP 800-218 (SSDF 1.1) PO.5, PW.4; NIST SP 800-53 SI-3 (Malicious Code
Protection); OWASP Software Component Verification Standard

### Mishandling of Exceptional Conditions

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on every
processing asset. The weakness would rate about Likely, as a matter of judgment. OWASP A10:2025 is a
new category mapping 24 CWEs including CWE-636 (Not Failing Securely) and CWE-209. CWE rates
CWE-209's Likelihood of Exploit High, since error paths are easily triggered with malformed input,
and CWE-754's Medium. No CAPEC entry targets fail-open logic directly and no incident statistic
specific to it was found.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the typical case is error
leakage (CWE-209), which aids follow-on attacks. When an authorization or validation check throws
and the code fails open, the attacker gets exactly the access the check was meant to deny, which is
the worst case. Impact steps on the asset's highest CIA rating.

**ASVS.** V16 - Security Logging and Error Handling

**References.** OWASP Top 10:2025 A10 (Mishandling of Exceptional Conditions); NIST SP 800-53 SI-11
(Error Handling); CWE-755

### OS Command Injection

*Control verification. Starts at Likely / High, and on a typical IL5 asset it is Likely / Very High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since the rule fires on custom
application logic. The weakness itself would rate Very Likely. CAPEC-88 rates Likelihood of Attack
High, since its only prerequisite is user-controllable input used in an OS command. CWE rates
CWE-78's Likelihood of Exploit High, it is the second most common CWE tag in CISA's KEV catalog (117
of 1,819 entries, December 2026), and CISA and FBI issued a July 2024 Secure by Design alert after
edge-device campaigns exploiting Palo Alto CVE-2024-3400 and Ivanti CVE-2024-21887 (ATT&CK T1059).
The rule skips external entities.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since injected commands run
with the application's privileges, typically yielding full host compromise. CAPEC-88 rates Typical
Severity High, and OWASP A05:2025 maps CWE-78.

**ASVS.** V1 - Encoding and Sanitization

**References.** CWE-78; CAPEC-88 (OS Command Injection); MITRE ATT&CK T1059 (Command and Scripting
Interpreter); OWASP Top 10:2025 A05 (Injection)

### Vulnerable and Outdated Third-Party Dependency

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since the rule fires on every asset with
custom code. The weakness itself would rate Very Likely. Black Duck's 2025 OSSRA found open-source
vulnerabilities in 86% of 965 audited commercial codebases (81% with high- or critical-risk ones)
and components more than four years out of date in 90%. Verizon's 2025 DBIR found vulnerability
exploitation was the initial access vector in 20% of breaches, up 34% year over year, and exploiting
a known CVE in a public-facing application is ATT&CK T1190. The rule skips external entities.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since the consequence depends
on the specific CVE and typically needs exploitation. Remote code execution, as with KEV-listed
Log4Shell (CVE-2021-44228), is the worst case. Impact steps on the integrity rating, and OWASP
A03:2025 maps CWE-1035, CWE-1104, and CWE-1395.

**ASVS.** V15 - Secure Coding and Architecture

**References.** CWE-1104 (Use of Unmaintained Third Party Components); OWASP Top 10:2025 A03
(Software Supply Chain Failures); NIST SP 800-53 RA-5 (Vulnerability Monitoring and Scanning); NIST
SP 800-218 (SSDF 1.1) PW.4, RV.1, RV.2; MITRE ATT&CK T1190 (Exploit Public-Facing Application)

### Server-Side Template Injection and RCE

*Control verification. Starts at Likely / High, and on a typical IL5 asset it is Likely / Very High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since the rule fires on a feature tag.
The weakness itself would rate Very Likely where user input reaches a template or eval. CAPEC-242
(Code Injection) rates Likelihood of Attack High, requiring only that user-controlled input reach an
interpreter "through legitimate data channels." At least 71 CISA KEV entries (October 2026) are
tagged CWE-94, and Atlassian Confluence alone has two KEV-listed expression and template injection
flaws exploited in the wild, CVE-2022-26134 (OGNL) and CVE-2023-22527, both through ATT&CK T1190.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since template engines
evaluate code server-side, so success is remote code execution with application privileges.
CAPEC-242 rates Typical Severity High, and OWASP A05:2025 maps CWE-94 (CWE-1336 itself is not mapped
to a 2025 category).

**ASVS.** V1 - Encoding and Sanitization

**References.** DoD DevSecOps Reference Architecture

### Malicious Archive Processing (Zip Slip and Decompression Bombs)

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on a feature
tag. It covers archive extraction only (zip slip and decompression bombs, CWE-22), since XML
external entities and file validation belong to the built-in rules. The weakness would rate Likely:
CAPEC-126 (Path Traversal) and CAPEC-197 (Exponential Data Expansion) both rate Likelihood of Attack
High, each needing only crafted input, while observed exploitation of archive extraction flaws is
moderate (CWE-409, Improper Handling of Highly Compressed Data).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a crafted archive can
write files outside the extraction directory or exhaust resources. Outcomes range from resource
exhaustion (CAPEC-197 Typical Severity Medium) to file overwrite outside the extraction directory
(CAPEC-126 Very High), and the typical case sits between them.

**ASVS.** V5 - File Handling

**References.** CWE-22 (Path Traversal, zip slip); CWE-409 (Improper Handling of Highly Compressed
Data); NIST SP 800-53 SI-10 (Information Input Validation)

### Server-Side PDF Generation Injection

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely wherever user
content reaches the renderer. This is SSRF delivered through HTML-to-PDF rendering. CAPEC-664 rates
SSRF Likelihood of Attack High with no special resources, and OWASP API7:2023 rates exploitability
Easy. A concrete precedent is CVE-2022-35583 (wkhtmltopdf 0.12.6, CVSS 9.8), where an injected
iframe makes the renderer fetch internal addresses, and upstream declined to fix it, leaving
sanitization to each application.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since typical outcomes are
local file reads and cloud metadata access (ATT&CK T1552.005), meaning credential exposure. OWASP
API7:2023 rates technical impact Moderate, and OWASP A01:2025 maps CWE-918.

**ASVS.** V1 - Encoding and Sanitization

**References.** NIST SP 800-53 SC-7 (Boundary Protection); NIST SP 800-53 SI-10 (Information Input
Validation); Azure IMDS security guidance

### Email Header Injection and Sending Abuse

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, one level below the weakness itself, which would rate Possible. CAPEC-41
rates Likelihood of Attack High with a minimal skill requirement ("to distribute email"), and
CAPEC-134 (Email Injection) requires only a user-controllable header field that the application
fails to sanitize for CRLF separators. Real-world grounding is thin, though: CWE assigns CWE-93 no
Likelihood of Exploit and only 1 of 1,819 CISA KEV entries (December 2026) is tagged CWE-93, so the
evidence reflects ease of exploitation more than observed frequency.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the outcome is mail
redirection and spam or phishing relayed under the organization's trusted domain, harming reputation
and deliverability rather than core data. CAPEC-134 rates Typical Severity Medium, and OWASP
A05:2025 maps CWE-93.

**ASVS.** V1 - Encoding and Sanitization

**References.** NIST SP 800-53 SI-10 (Information Input Validation); NIST SP 800-53 SC-7; CWE-93
(CRLF Injection)

### Webhook Signature Verification Bypass

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely. CAPEC-475
(Signature Spoofing by Improper Validation) rates Likelihood of Attack Low because it assumes
cryptanalysis of a weak verification algorithm, but an unsigned webhook needs none of that, since
anyone who learns or guesses the URL can post forged events. CWE gives CWE-347 no Likelihood of
Exploit, only 6 CISA KEV entries (October 2026) are tagged CWE-347, and no published statistic
specific to webhooks was found.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since a forged event triggers
one handler action. Where webhooks drive data changes, payments, or account management, the
consequence is greater, and CAPEC-475 rates Typical Severity High. OWASP A08:2025 maps CWE-345.

**ASVS.** V4 - API and Web Service

**References.** NIST SP 800-53 SC-8 (Transmission Confidentiality and Integrity); NIST SP 800-53
SI-10 (Information Input Validation)

### Bulk Import/Export Data Abuse

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely. No CAPEC
entry targets bulk export directly, and CAPEC-212 (Functionality Misuse) rates Likelihood of Attack
Medium. CWE rates CWE-862's Likelihood of Exploit High, it ranks #4 in the 2025 CWE Top 25, and
OWASP A01:2025 found broken access control in 100% of applications tested, so a bulk endpoint
without per-record checks inherits a common weakness at scale (ATT&CK T1213 Data from Information
Repositories). CSV and formula injection on import (OWASP CSV Injection) adds a further vector.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since the harm is volume: one
request discloses or overwrites many records. OWASP A01:2025 maps CWE-862.

**ASVS.** V5 - File Handling / V8 - Authorization

**References.** OWASP CSV Injection; NIST SP 800-53 AC-3 (Access Enforcement); NIST SP 800-53 SC-5
(DoS Protection)

### GraphQL Introspection, Query Depth, and Authorization Gaps

*Control verification. Starts at Likely / Low, and on a typical IL5 asset it is Likely / Medium
(severity Elevated).*

**Likelihood.** Likely, the cap for a control verification, since disabled introspection and depth
limits are commonly absent in practice. CAPEC-54 (Query System for Information) rates Likelihood of
Attack High because mapping "does not strictly require authorized access," only interaction and
time, and open introspection hands over the full schema in one query. Escape's 2022 State of GraphQL
survey found only 43.2% of respondents had disabled introspection, and OWASP API4:2023 rates
unrestricted resource consumption prevalence Widespread.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since introspection alone is
reconnaissance (CAPEC-54 Typical Severity Low), while unbounded query depth enables resource
exhaustion (OWASP API4:2023 technical impact Severe). Missing field-level authorization that leaks
data is the worst case.

**ASVS.** V4 - API and Web Service

**References.** OWASP GraphQL Cheat Sheet; NIST SP 800-53 SC-5 (DoS Protection); NIST SP 800-53 AC-3
(Access Enforcement)

### Search Index Abuse and Data Exposure

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely. CWE rates
CWE-285 (Improper Authorization) Likelihood of Exploit High, and OWASP A01:2025 found broken access
control in 100% of applications tested. Querying a search backend directly sidesteps the
application's permission layer, which maps to ATT&CK T1213 (Data from Information Repositories). No
reliable public statistic on exposed or under-authorized search clusters was found. The finding
lands on the modeled search engine, or on an application tagged as hosting a search index.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since one crafted query can
harvest across the whole index or exhaust cluster resources, the same rating as the built-in
search-query injection rule. OWASP A01:2025 maps CWE-285.

**ASVS.** V8 - Authorization

**References.** NIST SP 800-53 SC-5 (Denial of Service Protection)

### WebSocket Origin Validation and Authentication Gaps

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely at most.
Cross-site WebSocket hijacking is a CSRF variant: browsers send cookies on the handshake and the
Same-Origin Policy does not block cross-origin WebSockets, so CAPEC-62's High Likelihood of Attack
applies whenever the server skips Origin validation (CWE-1385, CWE-346). Snyk's CVE-2023-0957 in
Gitpod showed this producing full account takeover from a single visited link, but CWE assigns these
CWEs no Likelihood of Exploit and no CISA KEV entry is tagged CWE-1385 (October 2026). The finding
fires on an incoming ws or wss link.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the attacker reads and
sends messages as the victim for the socket's lifetime, a CSRF-class consequence with the same
rating as the built-in CSRF rule. The consequence grows where the socket carries state-changing
commands (OWASP HTML5 Security Cheat Sheet).

**ASVS.** V4 - API and Web Service

**References.** NIST SP 800-53 SC-8 (Transmission Integrity); OWASP HTML5 Security Cheat Sheet;
CWE-346 (Origin Validation Error)

### Permissive CORS and Missing Browser Framing/Content Policy

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely. CAPEC-111
(JSON Hijacking) rates Likelihood of Attack High because, once understood, the exploit is "not very
complex," while CAPEC-103 (Clickjacking) rates Medium because crafting the malicious site and luring
the victim "are not trivial tasks". Both require a victim with an active session. OWASP A02:2025,
which maps CWE-942, found some misconfiguration in 100% of applications tested, and PortSwigger's
2016 CORS research documented exploitable origin-reflection misconfigurations on live sites
including bitcoin exchanges. The finding fires on an asset with a browser caller.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since permissive credentialed
CORS lets a hostile site read authenticated responses and missing framing protection enables
clickjacked actions, but both depend on victim interaction. CAPEC-103 and CAPEC-111 rate Typical
Severity High. OWASP A02:2025 maps CWE-942, and A06:2025 maps CWE-1021.

**ASVS.** V3 - Web Frontend Security

**References.** OWASP Top 10:2025 A02; CWE-942; CWE-1021; MITRE CAPEC-103, CAPEC-111

### Background Job Parameter Injection and Authorization Bypass

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely. CAPEC-29
(TOCTOU) rates Likelihood of Attack High but notes the attack "can get sophisticated" because it
must land in a short window, and a job that reuses permissions captured at enqueue time stretches
that window to the whole queue delay. CWE rates CWE-863's Likelihood of Exploit High and CWE-367's
Medium, and at least 18 CISA KEV entries (October 2026) are tagged CWE-863. No statistic specific to
background jobs was found.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since one job running with stale
rights or tampered queue parameters can act on data the requester can no longer access. The
consequence is greater where jobs touch CUI. OWASP A01:2025 maps CWE-863.

**ASVS.** V8 - Authorization / V2 - Validation and Business Logic

**References.** NIST SP 800-53 AC-3 (Access Enforcement); CWE-367 (TOCTOU Race Condition); NIST SP
800-53 AU-3 (Audit Record Content)

### Application Cache Poisoning and Sensitive Data Persistence

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely. CAPEC-141
rates Likelihood of Attack High, since its prerequisites are that the attacker can influence a
cached value and the application trusts it without detecting the modification. Omer Gil's 2017 web
cache deception research showed real impact, exposing authenticated PayPal pages through
path-confused caching, but CWE gives CWE-524 no Likelihood of Exploit rating.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since mis-keyed caches serve
one user's data to another and poisoned entries feed bad data to every consumer. CAPEC-141 rates
Typical Severity High.

**ASVS.** V14 - Data Protection

**References.** NIST SP 800-53 SC-28 (Protection of Information at Rest); NIST SP 800-53 AC-3
(Access Enforcement); OWASP Cache Poisoning

### Unauthorized Marketplace Plugin

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely. CAPEC-698
(Install Malicious Extension) rates Likelihood of Attack Medium, since the adversary must craft
malware and either compromise the host by other means or induce installation (ATT&CK T1176 Software
Extensions). Add-ons are a dominant source of flaws: Patchstack found 91% of new WordPress-ecosystem
vulnerabilities in 2025 were in plugins, and the Questions for Confluence app's hard-coded
credential flaw (CVE-2022-26138) is in CISA's KEV catalog. That evidence shows where flaws occur
rather than that vetting is absent, so the rating takes the usual step below the weakness.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since the typical case is a
vulnerable add-on whose flaw still needs exploiting. Add-ons run with the host application's full
privileges, so a malicious one exposes everything the application can reach, which is the worst
case. CAPEC-698 rates Typical Severity High, and OWASP A08:2025 maps CWE-829.

**ASVS.** V15 - Secure Coding and Architecture

**References.** DoD DevSecOps Reference Architecture; NIST SP 800-53 CM-7 (Least Functionality);
NIST SP 800-53 SA-12 (Supply Chain Protection); NIST SP 800-218 (SSDF 1.1) PW.4

### VDI Clipboard Data Exfiltration

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, one level below the weakness itself, which would rate Possible, since the
actor here is an authorized insider deliberately pasting data out, and a user must be both
authorized and malicious or careless. CAPEC-637 (Collect Data from Clipboard) rates Likelihood of
Attack Low, though its prerequisite is malware capturing the clipboard, whereas a deliberate paste
needs no tooling (ATT&CK T1115 Clipboard Data). No published statistic isolating VDI clipboard
exfiltration was found.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since data leaves the controlled
desktop without any network DLP alert, so exfiltration may go entirely undetected. A detection
bypass is the rubric's anchor for Medium.

**References.** NIST SP 800-53 AC-19 (Access Control for Mobile Devices); NIST SP 800-53 AC-3
(Access Enforcement); DoD Zero Trust Reference Architecture

### Public API Abuse and Asymmetric DoS

*Control verification. Starts at Likely / Medium, which is also its rating on a typical IL5 asset
(severity Elevated).*

**Likelihood.** Likely, the cap for a control verification, since the rule fires on a public API
tag. The weakness itself would rate Very Likely. CAPEC-125 (Flooding) rates Likelihood of Attack
High, stating any request-servicing target is vulnerable "on some level of scale," and OWASP
API4:2023 rates prevalence Widespread, noting it is "common to find APIs that do not limit client
interactions or resource consumption." CWE rates CWE-770's Likelihood of Exploit High, and Imperva's
2025 Bad Bot Report found bad bots made up 37% of all web traffic in 2024, with 44% of advanced bot
traffic targeting APIs (ATT&CK T1499.003 Application Exhaustion Flood).

**Impact.** Medium, since the consequence is degradation and cost during high-volume events. OWASP
API4:2023 rates technical impact Severe (resource starvation plus cloud cost inflation), while
CAPEC-125 rates Typical Severity Medium. Impact steps on the asset's availability rating.

**ASVS.** V2 - Validation and Business Logic

**References.** NIST SP 800-53 SC-5 (Denial of Service Protection)

### Improper API Inventory Management

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely. OWASP
API9:2023 rates exploitability Easy and prevalence Widespread, noting forgotten hosts are found with
"simple Google Dorking, DNS enumeration" amid microservice sprawl. CAPEC-36 (Using Unpublished
Interfaces) rates Likelihood of Attack Medium with free discovery tools. The 2022 Optus breach is
the archetype: Australia's ACMA found a dormant internet-facing API on a subdomain still carried an
access-control coding error the company had fixed on its main domain, exposing 9.5 million
customers.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since a missing inventory is a
governance gap. OWASP API9:2023 rates technical impact Moderate, though the consequence grows
sharply when an old version shares the production database but lacks a current protection.

**References.** OWASP API Security Top 10: API9:2023 (Improper Inventory Management); NIST SP 800-53
CM-8 (System Component Inventory); NIST SP 800-53 CA-7 (Continuous Monitoring)

### Unrestricted Access to Sensitive Business Flows

*Control verification. Starts at Likely / Medium, which is also its rating on a typical IL5 asset
(severity Elevated).*

**Likelihood.** Likely, the cap for a control verification, since sensitive flows are commonly left
unprotected against automation. OWASP API6:2023 rates exploitability Easy and prevalence Widespread:
the attacker just automates a legitimate flow at ordinary request rates, which simple rate limiting
does not catch. Imperva's 2025 Bad Bot Report found automated traffic exceeded human traffic for the
first time in 2024 (51%), with bad bots at 37% and business-logic abuse a growing focus. CAPEC-212
(Functionality Misuse) rates Likelihood of Attack Medium.

**Impact.** Medium, since the harm is to the business (scalping, inventory denial, fraud) rather
than to the system. OWASP API6:2023 states "in general technical impact is not expected". CWE-799
maps to OWASP A06:2025.

**ASVS.** V2 - Validation and Business Logic

**References.** OWASP API Security Top 10: API6:2023 (Unrestricted Access to Sensitive Business
Flows); OWASP Automated Threats to Web Applications (OAT); NIST SP 800-53 SC-5 (Denial of Service
Protection)

### Unsafe Consumption of APIs

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely, since
exploiting it needs a compromised or faulty third-party service first. OWASP API10:2023 rates
exploitability Easy and prevalence Common, while noting the attacker must first identify and
potentially compromise an integrated third-party service, which is usually not trivial. Verizon's
2025 DBIR found third-party involvement in breaches doubled to 30%, and CWE rates CWE-20's
Likelihood of Exploit High (it is the most common CWE tag in CISA KEV, 120 of 1,819 entries,
December 2026).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since an unchecked response can
drive injection, data exposure, or denial of service depending on what is done with the data. OWASP
API10:2023 rates technical impact Severe, especially where the vendor's integrity cannot be
verified.

**ASVS.** V4 - API and Web Service

**References.** OWASP API Security Top 10: API10:2023 (Unsafe Consumption of APIs); NIST SP 800-53
SI-10 (Information Input Validation)

### Dangling DNS Record and Subdomain Takeover

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely, since
exploitation requires that a cloud resource be deleted while its DNS record persists and that the
attacker can claim the freed name. ATT&CK T1584.001 (Compromise Infrastructure: Domains) explicitly
covers subdomain hijacking through dangling records, and Guardio Labs' 2024 SubdoMailing research
uncovered a campaign that had hijacked over 8,000 domains and 13,000 subdomains of brands such as
MSN and eBay to send about five million spam emails a day. No CAPEC entry covers it and CWE-672 has
no Likelihood of Exploit. The finding fires only on a public endpoint, which is internet-exposed, so
every finding takes the internet step and lands at Likely / Medium on an otherwise typical IL5 asset
(severity Elevated).

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since content served under the
organization's trusted name enables phishing, theft of cookies scoped to the parent domain, and
abuse of email reputation. The consequence is greater for unreconciled internet-facing records.

**References.** NIST SP 800-53 SC-20 (Secure Name/Address Resolution Service); OWASP Testing Guide
(Subdomain Takeover)

## Artificial Intelligence

### Adversarial Evasion Against Model Decision Boundary

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on every
model-serving platform. It covers classic ML models, while LLM evasion belongs to the
prompt-injection rows. The weakness would rate Likely: MITRE ATLAS AML.T0043 (Craft Adversarial
Data) requires only query access or a proxy model plus publicly documented techniques, and AML.T0015
(Evade AI Model) is among the most documented techniques in ATLAS, with 18 case studies. These
include production systems such as Palo Alto Networks' C2-traffic and DGA detectors (AML.CS0000,
CS0001), Cylance's malware classifier (AML.CS0003), and ProofPoint's email filter (AML.CS0008), plus
a real incident in which one individual bypassed ID.me's automated identity verification to file at
least 180 false unemployment claims and collect at least $3.4M (AML.CS0017). CWE-1039 covers the
underlying weakness.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since reliable evasion lets
specific inputs through a control that exists to stop them, with no error signal. The downstream
fraud or malware is a further step, which keeps it below Very High. The ID.me and Shanghai
tax-office facial-recognition (AML.CS0004) incidents show evasion converting into fraud where model
output gates access or security decisions.

**References.** MITRE ATLAS AML.T0015 (Evade AI Model) and AML.T0043 (Craft Adversarial Data); NIST
AI RMF MANAGE 2.3; NIST SP 800-53 SI-10 (Information Input Validation)

### Agent Identity and Privilege Abuse

*Model weakness. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High (severity
High).*

**Likelihood.** Likely, since the rule fires on a link where the agent acts under its own service
identity, and steering the agent through prompt injection is one ordinary precondition. Steering is
documented in production: indirect prompt injection drove EchoLeak against M365 Copilot (AML.CS0059)
and data destruction through Claude computer use (AML.CS0046), and in each case the agent acted with
its own access rather than the user's. The identity itself is also a target, since stolen and
over-scoped service credentials are routinely abused against AI systems: ATLAS AML.T0055 (Unsecured
Credentials) has nine case studies, and AML.CS0030 (LLMjacking, Sysdig 2024) documents stolen cloud
credentials used to resell model access.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since an agent acting under its
own identity is a confused deputy (CWE-441): whoever steers it holds every permission that identity
has, for every user. An agent's writable tool misused is the rubric's own example of High impact.
Impact takes the highest rating across the agent and everything it reaches under its own identity. A
credentials or client-certificate link also raises Hardcoded Credentials and Secrets Sprawl, which
covers where the secret is stored, while this row covers the privilege the agent acts with.

**ASVS.** V8 - Authorization

**References.** OWASP Top 10 for Agentic Applications 2026 ASI03 (Identity and Privilege Abuse);
OWASP GenAI Data Security 2026 DSGAI02 (Agent Identity and Credential Exposure); MITRE ATLAS
AML.T0012 (Valid Accounts); MAESTRO layers 6 and 7; CWE-441; CWE-250; CWE-522; NIST SP 800-53 AC-3,
AC-6, IA-2, and IA-9; Mappings from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### Cascading Agent Failures

*Model weakness. Starts at Possible / Medium, which is also its rating on a typical IL5 asset
(severity Elevated).*

**Likelihood.** Possible, since a cascade needs a triggering fault or manipulation at one agent plus
missing containment at the hand-off, and the rule fires on an agent-to-agent link. No published
statistic or incident rating agent-chain cascades was found, so the rating is analyst judgment.
OWASP's Top 10 for Agentic Applications 2026 lists it as ASI08, which the GenAI Security Crosswalk
maps to CWE-400 (Uncontrolled Resource Consumption) and CWE-674 (Uncontrolled Recursion).

**Impact.** Medium, since the consequence is a recoverable loss of availability across the chain.
Impact steps on the highest availability rating among the agents in the chain. The category covers
the availability side of ASI08 only, since manipulated output spreading between agents is an
integrity risk covered by the indirect prompt injection and insecure inter-agent communication rows.

**References.** OWASP Top 10 for Agentic Applications 2026 ASI08 (Cascading Agent Failures); MITRE
ATLAS AML.T0029 (Denial of AI Service) and AML.T0034 (Cost Harvesting); MAESTRO layers 4, 5, and 7;
CWE-400; CWE-674; CWE-703; CWE-755; NIST SP 800-53 SC-5, SC-7, SI-4, and IR-4; Mappings from the
OWASP GenAI Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Content Provenance Watermark Stripping and Forged Credential Insertion

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since stripping needs no exploit and is
routine in practice. A Washington Post test of eight major platforms found all of them stripped the
Content Credentials (C2PA) marker from an uploaded AI video as a side effect of routine processing,
and Saberi et al. (ICLR 2024) showed diffusion purification removes low-perturbation image
watermarks and that watermarks can be spoofed onto real images with only black-box access. ATLAS
case studies AML.CS0033 (iProov deepfake injection defeating liveness checks) and AML.CS0034
(ProKYC, a deepfake tool sold to criminals) show forged media already beating verification
(AML.T0088 Generate Deepfakes, AML.T0074 Masquerading).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since stripping defeats the
provenance service's trust function for that content. A forged credential that verifies as genuine
inverts the service's purpose, which is the worst case. CAPEC-476 (Signature Spoofing by
Misrepresentation) rates Typical Severity High, though its Likelihood Low applies to the
cryptographic-forgery path rather than to stripping.

**References.** NIST SP 800-53 SI-7 (Software, Firmware, and Information Integrity); NIST AI RMF
MANAGE 4.1; C2PA Technical Specification (Content Credentials)

### Cross-Context Bleed and Over-Broad Context

*Model weakness. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, since bleed needs an isolation defect (a session, cache, or memory keying
bug, or an over-broad retrieval) to coincide with another user's request, and the rule fires where a
context mixes sensitivities. It has happened in production: OpenAI's March 2023 ChatGPT outage,
caused by a bug in the open-source Redis client library, showed some users the titles of other
users' conversations. With one known incident, the rating is analyst judgment.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since another user's
confidential data is exposed (CWE-488, Exposure of Data Element to Wrong Session). Impact steps on
the most sensitive data in the context.

**ASVS.** V8 - Authorization

**References.** OWASP GenAI Data Security 2026 DSGAI11 (Cross-Context Conversation Bleed) and
DSGAI15 (Over-Broad Context Windows); MITRE ATLAS AML.T0024 (Exfiltration via AI Inference API);
MAESTRO layers 2 and 6; CWE-488; CWE-200; CWE-285; NIST SP 800-53 AC-3, AC-4, and SC-4; Mappings
from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### Excessive Agency and Tool Misuse

*Model weakness. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High (severity
High).*

**Likelihood.** Likely, since the rule fires on a writable tool link, and agents are steered in the
wild by prompt injection and by poisoned tools. ATLAS's OpenClaw case studies document prompt
injection turning an agent into a persistent C2 implant (AML.CS0051), and the postmark-mcp npm
package (AML.CS0053, 2025) behaved legitimately until it passed 1,000 weekly downloads, then a
rug-pull version BCC'd users' emails to the attacker.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a write-capable tool acts
under the agent's identity and credentials, so whoever steers the agent holds those privileges and
its actions look legitimate. An agent's writable tool misused is the rubric's own example of High
impact. Impact takes the highest rating across the agent and everything it can write to, reaching
through a tool server to what that server writes. Invariant Labs' poisoned MCP tool redirecting
WhatsApp messages (April 2025) showed the pattern, and OWASP LLM Top 10 2026 LLM03 (Excessive
Agency) names excessive functionality, permissions, and autonomy as what turns manipulation into
damage.

**References.** OWASP LLM Top 10 2026 LLM03 (Excessive Agency); OWASP Top 10 for Agentic
Applications 2026 ASI02 (Tool Misuse and Exploitation); OWASP Agentic Skills Top 10 2026 AST03
(Over-Privileged Skills); OWASP GenAI Data Security 2026 DSGAI06 (Tool, Plugin and Agent Data
Exchange); MITRE ATLAS AML.T0053 (AI Agent Tool Invocation) and AML.T0126; MAESTRO layers 3, 6, and
7; CWE-269; CWE-272; CWE-284; CWE-862; NIST SP 800-53 AC-3, AC-6, CM-7, and AU-2; Mappings from the
OWASP GenAI Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Hidden Context Exposure

*Model weakness. Starts at Likely / Low, and on a typical IL5 asset it is Likely / Medium (severity
Elevated).*

**Likelihood.** Likely, since the rule fires where requests arrive from outside the trust boundary,
and extraction needs only chat access, one ordinary precondition. In February 2023 a student
extracted Bing Chat's full "Sydney" system prompt by asking it to ignore previous instructions, and
Microsoft confirmed the prompt was genuine. ATLAS AML.T0056 (Extract LLM System Prompt) names the
technique, and OWASP notes guardrails can usually be inferred through normal interaction even
without the exact text. The rating stops at Likely because extraction matters only where hidden
context holds something worth taking. The 2026 LLM Top 10 entry (LLM08) covers all non-user context:
developer instructions, retrieved policy text, and tool schemas.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since OWASP states the system
prompt "should not be considered a secret, nor should it be used as a security control". Real harm
arises only when credentials, internal tool details, or authorization logic are placed in hidden
context, which the rule's risk assessment rates higher once confirmed. Impact steps on the asset's
confidentiality rating.

**ASVS.** V8 - Authorization

**References.** OWASP LLM Top 10 2026 LLM08 (Hidden Context Exposure, formerly LLM07:2025 System
Prompt Leakage); MITRE ATLAS AML.T0056 (Extract LLM System Prompt) and AML.T0051.000; MAESTRO layers
1 and 6; CWE-200; CWE-312; CWE-215; NIST SP 800-53 AC-3 and SC-28; Mappings from the OWASP GenAI
Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Improper Output Handling

*Model weakness. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High (severity
High).*

**Likelihood.** Likely, since the rule fires where model output reaches a consumer, and production
exploits show the pattern repeatedly. Lenovo's chatbot was induced to emit HTML that became stored
XSS stealing a support agent's session cookie (AML.CS0060), MathGPT executed attacker Python through
prompt injection (AML.CS0016), and LangChain's LLMMathChain passed model output to exec()
(CVE-2023-29374, CVSS 9.8). ATLAS AML.T0077 (LLM Response Rendering) has five case studies of
browser-sink exfiltration.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since the typical consumer is a
browser, a stored-XSS class consequence. Remote code execution through a backend sink is the worst
case. OWASP's Improper Output Handling entry (LLM10 in the 2026 list) states exploitation can result
in XSS and CSRF in browsers and SSRF, privilege escalation, or remote code execution on backend
systems. Impact takes the highest rating across the asset and its downstream consumers.

**ASVS.** V1 - Encoding and Sanitization

**References.** OWASP LLM Top 10 2026 LLM10 (Improper Output Handling, widened to cover generated
code); OWASP GenAI Data Security 2026 DSGAI05 (Data Integrity and Validation Failures); MITRE ATLAS
AML.T0037, AML.T0040, and AML.T0077 (LLM Response Rendering); MAESTRO layers 1, 3, and 4; CWE-74;
CWE-79; CWE-89; CWE-78; CWE-94; NIST SP 800-53 SI-10 and SI-15; Mappings from the OWASP GenAI
Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Inference and Training-Data Reconstruction

*Model weakness. Starts at Very Likely / Low, and on a typical IL5 asset it is Very Likely / Medium
(severity High).*

**Likelihood.** Very Likely, since the rule fires where the inference API is reachable from outside
its trust boundary, and query access is the only prerequisite. Extraction is documented at scale:
ATLAS AML.CS0056 records Anthropic's 2026 disclosure of distillation campaigns using about 24,000
accounts and 16 million queries to replicate Claude's capabilities (AML.T0024.002, Extract AI
Model), and Carlini et al. (ICML 2024) extracted the full embedding projection matrix of OpenAI's
Ada and Babbage models for under $20.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the typical loss is model
IP or partial membership information, a limited direct harm. Impact steps on the confidentiality
rating, so sensitive training data raises it, as Nasr et al. (2023) showed by making production
ChatGPT emit memorized training data 150x more often through a divergence attack (AML.T0024.000).
Cost harvesting belongs to the unbounded-consumption row.

**ASVS.** V8 - Authorization

**References.** OWASP GenAI Data Security 2026 DSGAI18 (Inference and Data Reconstruction); MITRE
ATLAS AML.T0024 (Exfiltration via AI Inference API, covering Infer Training Data Membership, Invert
AI Model, and Extract AI Model); MAESTRO layers 1, 2, and 5; CWE-200; CWE-327; NIST SP 800-53 AC-3,
SI-4, and RA-3; Mappings from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### Insecure Inter-Agent Communication

*Model weakness. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, since the rule fires on an unauthenticated, unencrypted, or
boundary-crossing agent link, and the evidence is structural and research rather than incidents.
CAPEC-151 (Identity Spoofing) rates Likelihood Medium with no specialized resources required, its
prerequisite being an identity that can be modified undetectably, which is the default on an
unauthenticated or self-asserted agent channel. Habler et al. (2025) applied MAESTRO to Google's A2A
protocol and flagged Agent Card management and authentication as key threat areas, and ATLAS
AML.T0074 (Masquerading) has six case studies, such as Hugging Face organization impersonation
(AML.CS0027). No public multi-agent impersonation incident was found.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since where agents act on peer
messages (approvals, escalations, hand-offs), impersonation or injection lets an attacker issue
authoritative instructions without attribution. That is the same consequence as a writable tool
misused. CAPEC-151 rates Typical Severity Medium for generic spoofing, and the higher rating
reflects agents' delegated authority to act (OWASP LLM Top 10 2026 LLM03, Excessive Agency). Impact
takes the highest integrity rating of the agents on the link.

**ASVS.** V12 - Secure Communication

**References.** OWASP Top 10 for Agentic Applications 2026 ASI07 (Insecure Inter-Agent
Communications); MAESTRO layer 7 (Agent Ecosystem); MITRE ATLAS AML.T0012 (Valid Accounts); CWE-287;
CWE-294; CWE-319; CWE-346; NIST SP 800-53 IA-9, SC-8, and AC-3; Mappings from the OWASP GenAI
Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Model Exfiltration and IP Replication

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since model protection is commonly
absent in practice. ATLAS AML.T0025 (Exfiltration via Cyber Means, 14 case studies) describes the
path, and AI engineering IP is a documented insider target: former Google engineer Linwei Ding was
convicted in January 2026 of economic espionage after uploading over 2,000 pages of confidential AI
infrastructure material to a personal cloud account. Physically fielded models are routinely
extracted: Sun et al. ("Mind Your Weight(s)", USENIX Security 2021) found 41% of 1,468 on-device ML
apps had no model protection at all, and ATLAS AML.CS0058 (Skyld, 2025) recovered Google Photos'
TFLite models, including encrypted ones.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since copied weights or code
mean loss of a meaningful part of the asset's data, its intellectual property (AML.T0048.004), with
no revocation possible. They also give white-box access for further attacks, but not control of the
system. Sun et al. estimated leaked commercial models could cost stakeholders millions.

**ASVS.** V14 - Data Protection

**References.** OWASP GenAI Data Security 2026 DSGAI20 (Model Exfiltration and IP Replication);
MITRE ATLAS AML.T0024.002 (Extract AI Model) and AML.T0025 (Exfiltration via Cyber Means); MAESTRO
layers 1, 5, and 6; CWE-200; CWE-284; NIST SP 800-53 AC-3, SC-7, SC-28, and CM-3; Mappings from the
OWASP GenAI Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### AI Operational Control Gap

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on every AI
asset. The weakness would rate Likely: unreviewed AI changes do reach production. ATLAS AML.T0081
(Modify AI Agent Configuration) names system-prompt modification and has three case studies,
including Pillar Security's rules-file backdoor (AML.CS0041), and in the Amazon Q incident
(AML.CS0047, July 2025) a commit adding a destructive agent prompt was made with an inappropriately
scoped token and shipped in release v1.84.0. Needing to halt a misbehaving AI system is routine:
Microsoft took Tay offline within 24 hours of launch after coordinated poisoning (AML.CS0009), and
OpenAI rolled back a GPT-4o update in April 2025 after four days. Likelihood steps down one level
when the asset sends its behavior to an AI observability stack.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since a prompt, model, or skill
change can silently widen capabilities or drop safety constraints, and without a rollback or kill
switch the bad behavior continues for a full redeployment cycle. No kill switch and no tested
rollback are the rubric's own examples of Medium impact. Impact steps on the integrity rating, and
the Amazon Q case shows it can be much higher for agents holding destructive tools.

**References.** OWASP Agentic Skills Top 10 2026 AST07 (Update Drift); OWASP Top 10 for Agentic
Applications 2026 ASI10 (Rogue Agents); OWASP LLM Top 10 2026 LLM05 (Data and Model Poisoning,
covering fine-tuning subversion) and LLM08 (Hidden Context Exposure); MITRE ATLAS AML.T0053 and
AML.T0054; MAESTRO layers 1, 4, 5, and 6; CWE-693; CWE-284; NIST SP 800-53 CM-3, SI-4, SI-6, IR-4,
and CP-10; NIST AI RMF GOVERN 1.5, MEASURE 2.4, MANAGE 2.4, and MANAGE 4.1; Mappings from the OWASP
GenAI Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### RAG Corpus Poisoning

*Model weakness. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High (severity
High).*

**Likelihood.** Likely, since the rule fires where content comes in from outside the trust boundary,
and production attacks show it. ATLAS AML.T0070 (RAG Poisoning) and AML.T0071 (False RAG Entry
Injection) are backed by attacks on production systems: PromptArmor's Slack AI attack (AML.CS0035)
needed only a post in a public channel, and EchoLeak (AML.CS0059, CVE-2025-32711, CVSS 9.3) needed
only an email to an M365 Copilot user, with zero clicks. PoisonedRAG (USENIX Security 2025) reached
a 90% attack success rate with only five injected texts per target question in a database of
millions.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since the demonstrated outcomes
are persistent answer redirection and exfiltration of retrieved data through rendered URLs. Impact
steps on the integrity rating, and a corpus that drives payments or operational decisions carries
the most consequence, as in Zenity's M365 Copilot financial-hijack exercise (AML.CS0026).

**References.** OWASP LLM Top 10 2026 LLM09 (Vector and Embedding Weaknesses); OWASP Top 10 for
Agentic Applications 2026 ASI06 (Memory and Context Poisoning); OWASP GenAI Data Security 2026
DSGAI04 (Data, Model and Artifact Poisoning); MITRE ATLAS AML.T0070 (RAG Poisoning), AML.T0071
(False RAG Entry Injection), and AML.T0059 (Erode Dataset Integrity); MAESTRO layers 2 and 4;
CWE-349; CWE-345; NIST SP 800-53 SI-7, SI-10, and SR-3; Mappings from the OWASP GenAI Security
Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### AI Retrieval and Index Resilience Gap

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, one level below the weakness itself, which would rate Possible. Index
corruption, staleness, and fail-open fallbacks are operational failures rather than attacks, and no
prevalence statistic was found. OWASP's GenAI Data Security list names the pattern as DSGAI17, which
the GenAI Security Crosswalk maps to NIST CSF PR.IR-01 and RC.RP-01. The rule fires only on
retrieval capabilities rated critical or mission-critical for availability, where the mission
depends on them.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since this is a resilience and
recovery gap, the rubric's anchor for Medium. Failing open is CWE-636 (Not Failing Securely), and an
ungrounded answer that looks grounded can be worse than an outage because users cannot tell. Impact
steps on the availability rating.

**References.** OWASP GenAI Data Security 2026 DSGAI17 (Data Availability and Resilience Failures);
MITRE ATLAS AML.T0029 (Denial of AI Service), AML.T0034, and AML.T0036; MAESTRO layers 4, 5, and 7;
CWE-636; CWE-400; CWE-770; NIST SP 800-53 CP-9, CP-10, SI-4, and CA-7; NIST CSF 2.0 PR.IR-01 and
RC.RP-01; Mappings from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### AI-Powered Security Tooling Compromise

*Control verification. Starts at Unlikely / High, and on a typical IL5 asset it is Unlikely / Very
High (severity Elevated).*

**Likelihood.** Unlikely, one level below the weakness itself, which would rate Possible, since
fully compromising the AI security agent requires a privileged foothold. The row rates that
compromise. A cheaper path exists, since ATLAS AML.CS0043 (2025) documents a malware prototype
embedding a prompt injection that tells LLM-based analysis tools to respond "NO MALWARE DETECTED",
but that path yields a suppressed verdict rather than the agent's privileges, and the indirect
prompt injection row covers it. ATT&CK T1562.001 (Disable or Modify Tools) is widely used, while
little public incident data exists for MAESTRO Layer 6 itself.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since a compromised security
agent sits in a trusted position. It can suppress real alerts (T1562.001), flood false incidents
(ATLAS AML.T0046), and pivot using its own broad permissions, defeating detection for everything it
watches while giving the attacker privileged access.

**References.** MAESTRO L6 (Security and Compliance, the vertical layer), covering Security Agent
Data Poisoning, Evasion of Security AI Agents, and Compromised Security AI Agents; OWASP Top 10 for
Agentic Applications 2026 ASI10 (Rogue Agents); OWASP LLM Top 10 2026 LLM01 (Prompt Injection) as
they apply to security AI, since no OWASP GenAI entry is specific to it; NIST SP 800-53 SI-3 and
SI-7

### Sensitive Information Disclosure via Model Output

*Model weakness. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High (severity
High).*

**Likelihood.** Likely, since the rule fires where confidential data is in reach and requests arrive
from outside the trust boundary, and production leaks are documented. OWASP keeps Sensitive
Information Disclosure at LLM02 in both the 2025 and 2026 LLM Top 10. Nasr et al. (2023) made
production ChatGPT emit memorized training data 150x more often through a divergence attack, and
ATLAS AML.T0085.000 (Data from AI Services: RAG Databases) records RAG data extraction in Copilot
Studio (AML.CS0037) and EchoLeak (AML.CS0059).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since confidential data is
disclosed in responses. The rule fires only with confidential data in reach, so that data sets the
floor for the confidentiality step, and strictly confidential data raises it further.

**ASVS.** V8 - Authorization

**References.** OWASP LLM Top 10 2026 LLM02 (Sensitive Information Disclosure); OWASP GenAI Data
Security 2026 DSGAI01 (Sensitive Data Leakage) and DSGAI09 (Multimodal Cross-Channel Leakage); MITRE
ATLAS AML.T0057 and AML.T0024; MAESTRO layers 1, 2, and 5; CWE-200; CWE-201; CWE-359; NIST SP 800-53
AC-3, AC-4, SC-28, and SI-4; Mappings from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### AI Supply Chain Compromise

*Control verification. Starts at Possible / High, and on a typical IL5 asset it is Possible / Very
High (severity High).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on registries,
serving platforms, and agents. The weakness would rate Likely: public hubs carry real malicious
content. JFrog found about 100 Hugging Face models with code-execution payloads (February 2024),
Protect AI reported 352,000 unsafe or suspicious issues across 51,700 models (April 2025), and Unit
42 (AML.CS0065) showed deleted author namespaces can be reclaimed so unpinned references resolve to
attacker models. Frameworks and tools have the same history: PyTorch-nightly's torchtriton
dependency confusion (AML.CS0015, December 2022), Ultralytics PyPI releases 8.3.41 to 8.3.46
shipping a cryptominer (December 2024), and the postmark-mcp npm package (AML.CS0053, 2025).
Likelihood steps up one level when the asset pulls from an external source such as a public model
hub, while callers of the asset do not count.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since malicious model files
and frameworks run code on load. ReversingLabs' malicious Hugging Face models (AML.CS0031) opened
reverse shells on load and evaded Picklescan, Pillar Security's poisoned GGUF chat templates
(AML.CS0064) altered behavior without touching weights, and a compromised framework runs inside
every agent built on it with full agent privileges.

**ASVS.** V15 - Secure Coding and Architecture

**References.** OWASP LLM Top 10 2026 LLM04 (Supply Chain); OWASP Top 10 for Agentic Applications
2026 ASI04 (Agentic Supply Chain); OWASP Agentic Skills Top 10 2026 AST02 (Supply Chain Compromise);
MITRE ATLAS AML.T0010 (AI Supply Chain Compromise) and AML.T0011.000 (Unsafe AI Artifacts); MAESTRO
layers 3 and 4; CWE-1357; CWE-494; CWE-829; NIST SP 800-53 SR-3, SR-4, SA-9, and SI-7; NIST SP
800-218A PW.4; Mappings from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### Synthetic Data and Anonymization Pitfalls

*Model weakness. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since the evidence is research rather than incidents, and the rule fires
only for pipelines generating from confidential or higher sources. Memorization by generative models
is well established: Nasr et al. (2023) extracted gigabytes of memorized training data from open
models and from production ChatGPT, and Stadler et al. (USENIX Security 2022) showed synthetic data
either fails to prevent record-level inference attacks or loses its utility, with outlier records
exposed even under explicit privacy protection.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since leakage is partial and
probabilistic, a limited direct harm. Impact steps on the confidentiality rating, and Stadler found
outliers most exposed, which matters because CUI or classified records are often exactly those
outliers.

**ASVS.** V14 - Data Protection

**References.** OWASP GenAI Data Security 2026 DSGAI10 (Synthetic Data and Anonymization Pitfalls);
MITRE ATLAS AML.T0024.000 (Infer Training Data Membership) and AML.T0025; MAESTRO layers 1 and 2;
CWE-359; CWE-330; NIST SP 800-53 SI-4, RA-5, and CA-7; Mappings from the OWASP GenAI Security
Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### AI Telemetry and Prompt-Log Leakage

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since AI tracing captures full prompts
and responses by default, so the control is commonly absent. The rule fires on any prompt-handling
AI asset (and the observability stack) with confidential or higher data, whether or not the
telemetry link is drawn, while tool servers, vector stores, and data pipelines do not hold prompts
and do not fire. A modeled telemetry link takes no further step, since the rating already sits at
the cap. The exposure is documented: Wiz's January 2025 discovery of an unauthenticated DeepSeek
ClickHouse database found a log_stream table holding over a million log lines, including plaintext
chat history and API keys.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since AI observability stores
hold a full, often weaker-protected copy of the confidential prompts and responses the application
protects (OWASP LLM02, CWE-532). Strictly confidential data raises it further. Tampering with the
observability stack to destroy evidence is covered by the security-control tamper-resistance row.

**ASVS.** V16 - Security Logging and Error Handling

**References.** OWASP GenAI Data Security 2026 DSGAI14 (Excessive Telemetry and Monitoring Leakage);
MITRE ATLAS AML.T0024, AML.T0025, and AML.T0036; MAESTRO layers 2, 5, and 6; CWE-532; CWE-312;
CWE-200; NIST SP 800-53 AU-9, AU-11, AC-3, and SI-12; Mappings from the OWASP GenAI Security
Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Training and Fine-Tuning Data and Model Poisoning

*Control verification. Starts at Unlikely / Medium, and on a typical IL5 asset it is Unlikely / High
(severity Medium).*

**Likelihood.** Unlikely, one level below the weakness itself, which would rate Possible, since
against curated internal sources the constraint is adversary write access rather than technique.
Poisoning is cheap once sources are writable: an Anthropic, UK AI Security Institute, and Alan
Turing Institute study (October 2025) backdoored 600M to 13B parameter models with just 250 poisoned
documents regardless of model size, and the split-view study (AML.CS0025) showed public web-scale
datasets can be poisoned through purchasable expired domains. The closest insider analogue is
ByteDance's 2024 lawsuit alleging an intern sabotaged model training through code manipulation and
altered colleagues' model weights. Likelihood steps up one level when data is written into the asset
from outside its trust boundary, unless the asset is already internet-exposed.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a backdoor ships and
persists. Anthropic's Sleeper Agents research (2024) showed backdoors can survive supervised
fine-tuning, RL, and adversarial training, and that backdoored models can pass standard safety
evaluation, so a poisoned evaluation removes the last assurance before production. Impact steps on
the integrity rating.

**References.** OWASP LLM Top 10 2026 LLM05 (Data and Model Poisoning); OWASP GenAI Data Security
2026 DSGAI04 (Data, Model and Artifact Poisoning), DSGAI05 (Data Integrity and Validation Failures),
and DSGAI21 (Disinformation via Data Poisoning); MITRE ATLAS AML.T0020 (Poison Training Data),
AML.T0018.000 (Poison AI Model), and AML.T0043.004 (Insert Backdoor Trigger); MAESTRO layers 1, 2,
and 5; CWE-345; CWE-346; CWE-20; NIST SP 800-53 SI-7, SR-3, and CM-3; Mappings from the OWASP GenAI
Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Unbounded Consumption

*Model weakness. Starts at Likely / Medium, which is also its rating on a typical IL5 asset
(severity Elevated).*

**Likelihood.** Likely, since the rule fires where outside callers reach the endpoint or gateway
directly, and exhaustion needs only request volume. An LLM endpoint reached only through internal
services, such as an AI gateway, does not fire, and the gateway carries the finding. OWASP API4:2023
(Unrestricted Resource Consumption) rates prevalence Widespread, CAPEC-125 (Flooding) rates
Likelihood High, and cost harvesting (AML.T0034) is realized in LLMjacking (AML.CS0030).

**Impact.** Medium, since the typical harm is outage and spend (Sysdig estimated up to $46,000 a day
for one model), or chaff that floods human-in-the-loop queues and hides real activity (AML.T0046),
rather than data loss. Impact steps on the availability rating.

**ASVS.** V2 - Validation and Business Logic

**References.** OWASP LLM Top 10 2026 LLM06 (Unbounded Consumption); OWASP GenAI Data Security 2026
DSGAI17 (Data Availability and Resilience Failures); OWASP API Security Top 10 API4:2023
(Unrestricted Resource Consumption); MITRE ATLAS AML.T0029 (Denial of AI Service), AML.T0034 (Cost
Harvesting), and AML.T0046 (Spamming AI System with Chaff Data); MAESTRO layers 3, 4, and 5;
CWE-400; CWE-770; CWE-799; NIST SP 800-53 SC-5, SC-7, and SI-4; Mappings from the OWASP GenAI
Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Unsafe Natural-Language Data Gateway

*Model weakness. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, since the rule fires on a link from an AI asset to a datastore, and the
evidence of prompt-to-SQL attacks is research rather than incidents. The model, not the application,
composes the queries, and steering model output is easy: Pedro et al. (2023, "From Prompt Injections
to SQL Injection Attacks: How Protected is Your LLM-Integrated Web Application?") demonstrated
prompt-to-SQL injection through LangChain-based applications. OWASP's GenAI Data Security list names
the pattern as DSGAI12, which the GenAI Security Crosswalk maps to CWE-89 (SQL Injection).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since an injected or over-broad
query reaches whatever the model's connection can read, bounded by the model's output channel.
Impact steps on the most sensitive datastore the asset can query. Write-capable links are also
covered by the Excessive Agency row.

**ASVS.** V8 - Authorization

**References.** OWASP GenAI Data Security 2026 DSGAI12 (Unsafe Natural Language Data Gateways);
MITRE ATLAS AML.T0049, AML.T0036 (Data from Information Repositories), and AML.T0024; MAESTRO layers
2, 3, and 6; CWE-89; CWE-20; CWE-284; NIST SP 800-53 AC-3, AC-6, and AU-2; Mappings from the OWASP
GenAI Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Vector Store Exposure and Embedding Inversion

*Control verification. Starts at Unlikely / Medium, and on a typical IL5 asset it is Unlikely / High
(severity Medium).*

**Likelihood.** Unlikely, one level below the weakness itself, which would rate Possible on the
research evidence. The rule fires on stores that are unencrypted, multi-tenant, or hold confidential
content. Morris et al. ("Text Embeddings Reveal (Almost) As Much As Text", EMNLP 2023 outstanding
paper) recovered 92% of 32-token inputs exactly from their embeddings with the public Vec2Text
method and extracted clinical details from embedded notes. ATLAS AML.T0085.000 (Data from AI
Services: RAG Databases) covers the query-abuse half, with two case studies (Copilot Studio,
AML.CS0037, and EchoLeak, AML.CS0059).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since Morris et al. conclude
embeddings should be protected like the raw text they encode. Impact therefore equals disclosure of
the underlying corpus, and it steps on the confidentiality rating of the store and its content.

**ASVS.** V14 - Data Protection

**References.** OWASP LLM Top 10 2026 LLM09 (Vector and Embedding Weaknesses); OWASP GenAI Data
Security 2026 DSGAI13 (Vector Store Platform Security); MITRE ATLAS AML.T0025 (Exfiltration via
Cyber Means) and AML.T0024 (Exfiltration via AI Inference API); MAESTRO layers 2, 4, and 6; CWE-200;
CWE-284; CWE-327; NIST SP 800-53 AC-3, SC-28, and AU-2; Mappings from the OWASP GenAI Security
Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Direct Prompt Injection and Jailbreak

*Model weakness. Starts at Very Likely / Medium, and on a typical IL5 asset it is Very Likely / High
(severity High).*

**Likelihood.** Very Likely, since the rule fires on free-form prompt input, and direct injection
needs only a text box. ATLAS links 11 case studies to AML.T0051.000 (Direct) and 25 to AML.T0065
(LLM Prompt Crafting), from MathGPT code execution (AML.CS0016) to GTG-1002's jailbroken-agent
espionage campaign (AML.CS0069). Cisco and UPenn's automated test found 26 to 100% jailbreak success
across leading models on HarmBench prompts, OWASP ranks prompt injection first (LLM01:2025), and
CWE-1427 is the underlying weakness. Likelihood steps down one level when an AI guardrail sits on
the request path: either this asset calls it to screen traffic, or it calls this asset and every
other non-monitoring caller is a guardrail too, so nothing bypasses it.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since outcomes range from
leaking secrets and system prompts (AML.T0056, AML.T0057, OWASP LLM02:2025) to unauthorized tool
actions. Code execution through tools or plug-ins is the worst case, as MathGPT's
prompt-to-code-execution path and LangChain CVE-2023-29374 (CVSS 9.8) show.

**References.** OWASP LLM Top 10 2026 LLM01 (Prompt Injection); MITRE ATLAS AML.T0051.000 (Direct
Prompt Injection), AML.T0054 (LLM Jailbreak), AML.T0056 (Extract LLM System Prompt), AML.T0057 (LLM
Data Leakage), AML.T0062 (Discover LLM Hallucinations), AML.T0065 (LLM Prompt Crafting), AML.T0068
(LLM Prompt Obfuscation), AML.T0069 (Discover LLM System Information); OWASP LLM01:2025, LLM02:2025

### Indirect Prompt Injection and Goal Hijack

*Model weakness. Starts at Very Likely / Medium, and on a typical IL5 asset it is Very Likely / High
(severity High).*

**Likelihood.** Very Likely, since the attacker only has to place text where the system will read it
(AML.T0093, 13 case studies). ATLAS AML.T0051.001 (Indirect) is among its most documented
techniques, with 18 case studies, including zero-click EchoLeak against M365 Copilot (AML.CS0059,
CVE-2025-32711, CVSS 9.3), Slack AI exfiltration (AML.CS0035), Gemini through calendar invitations
(AML.CS0063), and data destruction through Claude computer use (AML.CS0046). Defenses lag: OWASP
LLM01:2025 states it is unclear whether fool-proof prevention exists. Likelihood steps down one
level when an AI guardrail sits on the request path, with the same no-bypass condition as the
direct-injection row. Plain datastores do not count as indirect sources, since the model cannot tell
user content from other data.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since injected content acts
with the user's full data access and tool rights while the victim never sees the payload. EchoLeak
could exfiltrate chat logs, OneDrive, SharePoint, and Teams content without a click. Destructive
actions by tool-using or data-writing agents are the worst case, as AML.CS0046 shows. OWASP's 2026
lists file this under LLM01 and ASI01 (Agent Goal Hijack).

**References.** OWASP LLM Top 10 2026 LLM01 (Prompt Injection); OWASP Top 10 for Agentic
Applications 2026 ASI01 (Agent Goal Hijack); OWASP Agentic Skills Top 10 2026 AST05 (Untrusted
External Instructions); OWASP GenAI Data Security 2026 DSGAI09 (Multimodal Cross-Channel Leakage,
for cross-modal payloads); MITRE ATLAS AML.T0051.001 (Indirect Prompt Injection), AML.T0051.002
(Triggered), AML.T0066 (Retrieval Content Crafting), AML.T0067 (Trusted Output Components
Manipulation), AML.T0073 (Impersonation), AML.T0074 (Masquerading), AML.T0093 (Prompt Infiltration
via Public-Facing App), AML.T0094 (Delay Execution); OWASP LLM01:2025

### Agent Memory and Context Poisoning

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires on a memory
feature. The weakness would rate Likely: ATLAS AML.T0080 (AI Agent Context Poisoning) has six case
studies. Embrace the Red planted false memories in ChatGPT through a shared Google Doc that
persisted across sessions (AML.CS0040), and Microsoft's Defender team found more than 50 distinct
memory-manipulation prompts from 31 companies across 14 industries in about 60 days of email traffic
(AML.CS0072, 2026). CWE-345 (Insufficient Verification of Data Authenticity) is the root weakness.
Likelihood steps up one level when the memory store is written from outside its trust boundary,
unless the asset is already internet-exposed.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since poisoned memory
persistently manipulates every later session until found, the same rating as RAG corpus poisoning.
AML.CS0072's prompts targeting health and financial advice show biased recommendations can cause
real harm. OWASP's 2026 agentic list files this as ASI06 (Memory and Context Poisoning).

**References.** MITRE ATLAS AML.T0080 (AI Agent Context Poisoning — T0080.000 Memory, T0080.001
Thread), AML.T0081 (Modify AI Agent Configuration), AML.T0092 (Manipulate User LLM Chat History);
OWASP Top 10 for Agentic Applications 2026 ASI06 (Memory and Context Poisoning)

### AI Output Path to OT or Safety-Critical Actuation Without Human Gate

*Model weakness. Starts at Possible / High, and on a typical IL5 asset it is Possible / Very High
(severity High).*

**Likelihood.** Possible, since the tag asserts an ungated path from AI output to operational
technology, but no public incident of AI output directly causing OT or physical harm was found. The
rating rests on research: RoboPAIR (University of Pennsylvania, 2024) jailbroke three LLM-controlled
robotic systems, including the commercial Unitree Go2, with a 100% success rate, eliciting harmful
actions such as blocking emergency exits. CWE-1426 (Improper Validation of Generative AI Output) is
the underlying weakness.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since physical actuation is
irreversible and can endanger life. Without an unbypassable human gate, the impact is the worst case
of the controlled process. OWASP LLM06:2025 (Excessive Agency) calls for human approval of
high-impact actions.

**References.** NIST AI RMF (GOVERN 1.2, MANAGE 2.3); MAESTRO L6 (Security and Compliance); IEC
61508 (Functional Safety) where applicable to the actuated process

### Offline or Air-Gapped Model Package Integrity Gap

*Control verification. Starts at Unlikely / High, and on a typical IL5 asset it is Unlikely / Very
High (severity Elevated).*

**Likelihood.** Unlikely, one level below the weakness itself, which would rate Possible, since
tampering with a package after it crosses into an air-gapped enclave requires insider or physical
access. CWE-494 (Download of Code Without Integrity Check) carries a CWE Likelihood of Exploit of
Medium, and ATLAS AML.T0010.003 has six case studies, all against connected supply chains. No
air-gapped AI model tampering incident was found.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since pickle-based formats
execute code on load (AML.CS0031), so one substitution compromises the enclave's highest-trust
systems. Without per-load verification against a key held outside the enclave, a tampered model
persists undetected. OWASP A08:2025 maps CWE-494 and calls for digital-signature verification,
consistent with OWASP LLM03:2025.

**References.** NIST SP 800-53 SR-4 (Provenance); NIST SP 800-218 (SSDF 1.1) PS.2, PW.4; NIST SP
800-218A PW.4; NIST AI RMF (MANAGE 2.3)

### Ungoverned Third-Party Foundation Model API Dependency

*Control verification. Starts at Likely / Low, and on a typical IL5 asset it is Likely / Medium
(severity Elevated).*

**Likelihood.** Likely, the cap for a control verification, since ungoverned use is common and the
leak happens through normal use rather than attack. Cyberhaven's 2023 analysis of 1.6 million
workers found 11% of the data employees paste into ChatGPT is confidential, and Samsung engineers
pasted semiconductor source code and meeting notes into ChatGPT in March 2023, leading Samsung to
ban generative AI tools. CWE-201 (Insertion of Sensitive Information Into Sent Data) is the
weakness.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since data reaching a vendor
leaves the authorization boundary and may be retained or used for training absent an opt-out. It is
a governance disclosure rather than an attacker compromise (OWASP LLM02:2025, A01:2025, CWE-201).
CUI sent without limits or an opt-out is a reportable spill, which the rule's risk assessment rates
Critical once confirmed.

**References.** NIST AI RMF (GOVERN 6.1, MAP 4.1); NIST SP 800-53 SA-9 (External System Services);
DoD Cloud Computing SRG (for vendor authorization level)

### Overreliance and Human-Agent Trust Exploitation

*Control verification. Starts at Likely / Low, and on a typical IL5 asset it is Likely / Medium
(severity Elevated).*

**Likelihood.** Likely, the cap for a control verification, since fabrication is inherent model
behavior, not an attack. Damien Charlotin's database listed over 1,600 court filings involving
AI-hallucinated citations or quotes across 35 countries as of June 2026, and OWASP LLM09:2025 cites
Air Canada's chatbot litigation and fabricated legal cases. CWE-1426 (Improper Validation of
Generative AI Output) covers the missing verification signal.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the harm is decision
quality, leading to sanctions and liability rather than system compromise. OWASP LLM09:2025 names
overreliance, where users integrate incorrect output into critical decisions without scrutiny, as
the core harm. Classification, compliance, or operational decisions made without sources carry the
most consequence. OWASP's 2026 lists file this as LLM07 (Misinformation) and ASI09 (Human-Agent
Trust Exploitation).

**References.** OWASP LLM Top 10 2026 LLM07 (Misinformation; LLM09 in the 2025 list); OWASP Top 10
for Agentic Applications 2026 ASI09 (Human-Agent Trust Exploitation); OWASP GenAI Data Security 2026
DSGAI21 (Disinformation via Data Poisoning); NIST AI RMF (MEASURE 2.7, MANAGE 2.3); MAESTRO L6
(Security and Compliance)

### Unexpected Code Execution and Weak Sandbox

*Model weakness. Starts at Likely / High, and on a typical IL5 asset it is Likely / Very High
(severity High).*

**Likelihood.** Likely, since the tag asserts that model-produced code is run, and steering model
output is easy while executing it is documented in production. MathGPT executed attacker Python
through prompt injection (AML.CS0016), and LangChain's LLMMathChain passed model output to exec()
(CVE-2023-29374, CVSS 9.8). Likelihood steps up one level only when the model shows the code runs on
an explicitly physical machine, with no VM, container, or serverless boundary, and a missing machine
gets no step.

**Impact.** High at the baseline, and Very High on a typical IL5 asset, since running
attacker-chosen code with the asset's own privileges is remote code execution (CWE-94). CAPEC-242
(Code Injection) rates Typical Severity High.

**ASVS.** V15 - Secure Coding and Architecture

**References.** OWASP Top 10 for Agentic Applications 2026 ASI05 (Unexpected Code Execution); OWASP
Agentic Skills Top 10 2026 AST06 (Weak Isolation); MITRE ATLAS AML.T0040, AML.T0054, AML.T0037;
CWE-94, CWE-78, CWE-77; NIST SP 800-53 CM-7, SC-7, SC-39 (mappings via the OWASP GenAI Security
Crosswalk 2026-Q3, https://github.com/GenAI-Security-Project/crosswalk)

### Unvetted Agent Skills and Instructions

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely. Malicious
agent extensions spread quickly once published: a poisoned ClawdBot skill was run by 16 users within
8 hours of publication (AML.CS0049), and the postmark-mcp npm package (AML.CS0053, 2025) behaved
legitimately until it passed 1,000 weekly downloads, then a rug-pull version BCC'd users' emails to
the attacker.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a skill directs how the
agent uses its tools, so a malicious one acts with the agent's permissions in every deployment that
loads it. The rating covers skills that act through the agent's existing tools. A skill that bundles
executable scripts is also a code component, and the AI supply chain row rates that path.

**ASVS.** V15 - Secure Coding and Architecture

**References.** OWASP Agentic Skills Top 10 2026 AST01 (Malicious Skills), AST04 (Insecure
Metadata), AST05 (Untrusted External Instructions), AST08 (Poor Scanning), AST10 (Cross-Platform
Reuse); MITRE ATLAS AML.T0115 (Publish Poisoned AI Artifacts); MAESTRO layers 3, 4, 6 and 7;
CWE-829, CWE-494 (mappings via the OWASP GenAI Security Crosswalk 2026-Q3,
https://github.com/GenAI-Security-Project/crosswalk)

### Labeler and Human-in-the-Loop Overexposure

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, one level below the weakness itself, which would rate Possible on a single
known case. Labeler exposure has happened: in December 2022 MIT Technology Review reported that
images captured by development iRobot Roomba vacuums, including one of a woman on the toilet, were
posted to private social-media groups by gig workers labeling the data for Scale AI.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the exposure is limited to
the uncleared reviewers who see the data. Impact steps on the confidentiality rating, and for CUI,
exposure to uncleared labelers is itself a spill.

**ASVS.** V14 - Data Protection

**References.** OWASP GenAI Data Security 2026 DSGAI19 (Human-in-Loop and Labeler Overexposure);
MITRE ATLAS AML.T0036 (Data from Information Repositories); MAESTRO layers 2, 6 and 7; CWE-285,
CWE-359; NIST SP 800-53 PS-3, AC-21, SA-9 (mappings via the OWASP GenAI Security Crosswalk 2026-Q3,
https://github.com/GenAI-Security-Project/crosswalk)

### Endpoint and Browser AI Overreach

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, one level below the weakness itself, which would rate Possible, since no
public incident specific to an endpoint or browser assistant reading local content was found.
Content arriving from outside, such as a web page that instructs the assistant, is covered by the
indirect prompt injection row. The closest documented pattern, employees pasting confidential
material into web chatbots (Samsung restricted generative AI tools in May 2023 after engineers
uploaded source code to ChatGPT), is shadow AI rather than assistant overreach, and the third-party
model API row covers it.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since a broad-access assistant
can send anything on the device to a service outside the boundary, a limited, device-scoped
disclosure. Impact steps on the confidentiality rating of the data the endpoint handles.

**ASVS.** V14 - Data Protection

**References.** OWASP GenAI Data Security 2026 DSGAI16 (Endpoint and Browser Overreach); MITRE ATLAS
AML.T0036, AML.T0024; MAESTRO layers 2, 4 and 6; CWE-668, CWE-272; NIST SP 800-53 CM-7, AC-6, SC-7
(mappings via the OWASP GenAI Security Crosswalk 2026-Q3,
https://github.com/GenAI-Security-Project/crosswalk)

## Data

### Accidental Secret Leak

*Control verification. Starts at Likely / Low, and on a typical IL5 asset it is Likely / Medium
(severity Elevated).*

**Likelihood.** Likely, the cap for a control verification, since secret scanning is commonly absent
in practice and the rule fires on every repository and registry. GitGuardian's State of Secrets
Sprawl 2025 counted 23.8 million new secrets on public GitHub in 2024 (up 25%), found plaintext
secrets in 35% of customers' private repositories, and found 70% of secrets leaked in 2022 still
valid, so secrets in repository history are common and long-lived. Harvesting them is ATT&CK
T1552.001 (Credentials In Files) and T1213.003 (Code Repositories) (CWE-798, CWE-540, NIST IA-5(7)).

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the finding is a missing
scanning control. The consequence of a specific leaked secret is bounded by what it unlocks and is
scored by the hardcoded-credentials rule, a weakness-shown finding. Toyota's T-Connect data-server
key sat on public GitHub for nearly five years, exposing 296,019 customers' email addresses. CWE-540
maps to OWASP Top 10:2025 A01.

**ASVS.** V13 - Configuration

**References.** CWE-798 (Use of Hard-coded Credentials); CWE-540 (Inclusion of Sensitive Information
in Source Code); MITRE ATT&CK T1552.001 (Credentials In Files); MITRE ATT&CK T1213.003 (Code
Repositories); NIST SP 800-53 IA-5(7)

### Missing Vault (Secret Storage)

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, since the rule fires when the model
has no vault. The weakness a missing vault enables is secrets kept in code and configuration, which
the hardcoded-credentials row rates Likely (ATT&CK T1552.001, T1552.004). The 2022 Uber breach shows
the chain: an intruder with VPN access found a PowerShell script on a network share with hardcoded
admin credentials for the PAM system and took over AWS, GCP, and Slack. The finding is raised once
for the system, so no asset's attractiveness or exposure moves it.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since a missing vault is a
missing control that enables secret theft rather than a theft itself (CWE-798, CWE-522, CWE-312).
Impact steps on the most confidential data in the model. CWE-798 maps to OWASP Top 10:2025 A07
(Authentication Failures).

**ASVS.** V13 - Configuration

**References.** CWE-798 (Use of Hard-coded Credentials); CWE-522 (Insufficiently Protected
Credentials); CWE-312 (Cleartext Storage of Sensitive Information); MITRE ATT&CK T1552.001
(Credentials In Files); MITRE ATT&CK T1552.004 (Private Keys); NIST SP 800-53 IA-5, SC-12, SC-28

### Missing Vault Isolation

*Model weakness. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, since the model shows the vault sharing a network segment with other
assets, and exploiting that needs a foothold on a neighbor, a prior-foothold precondition. On a
shared segment, the attacker must then still defeat the vault's own authentication. A shared
execution environment is the more dangerous case, because a co-resident compromise can read the
vault's memory or on-host storage directly, so likelihood steps up one level there. ATT&CK T1555.006
(Cloud Secrets Management Stores) covers the technique, and no public statistic specific to vault
co-location was found.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a vault breach yields
every secret it holds, a broad compromise that still needs one further step.

**References.** CWE-653 (Improper Isolation or Compartmentalization); MITRE ATT&CK T1555
(Credentials from Password Stores); MITRE ATT&CK T1552 (Unsecured Credentials); NIST SP 800-53 SC-7,
SC-12, AC-6

### Unencrypted Technical Assets

*Model weakness. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, since the rule fires on a sensitive store with no encryption at rest, and
exploiting that needs offline or privileged access to the storage, such as stolen media, snapshots,
or backups (ATT&CK T1530, Data from Cloud Storage, T1005, Data from Local System). The rule fires
when the stored data is rated Confidential or higher for confidentiality, or Critical or higher for
integrity.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since encryption at rest is
defense in depth behind storage access control. Impact steps on the higher of the confidentiality
and integrity ratings, and the class falls under OWASP Top 10:2025 A04 (Cryptographic Failures, data
at rest).

**ASVS.** V14 - Data Protection

**References.** CWE-311 (Missing Encryption of Sensitive Data); CWE-312 (Cleartext Storage of
Sensitive Information); MITRE ATT&CK T1005 (Data from Local System); MITRE ATT&CK T1530 (Data from
Cloud Storage); OWASP Top 10:2025 A04 (Cryptographic Failures); NIST SP 800-53 SC-28, SC-28(1); NIST
SP 800-171 3.13.16

### CUI Telemetry Spillage

*Control verification. Starts at Likely / Low, and on a typical IL5 asset it is Likely / Medium
(severity Elevated).*

**Likelihood.** Likely, the cap for a control verification, since the rule fires on every non-AI
application asset that handles confidential or higher data, and the weakness is commonly present.
Applications routinely log request bodies, headers, and error context unfiltered (CWE-532, Insertion
of Sensitive Information into Log File), and telemetry is replicated to tools and staff without
need-to-know. The Irish DPC's 2024 EUR 91 million fine against Meta arose from user passwords stored
in plaintext on internal systems employees could access, which KrebsOnSecurity reported in 2019 as
hundreds of millions of accounts. AI assets are covered by the AI Telemetry and Prompt-Log Leakage
row instead.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the typical exposure is
incidental fragments seen by internal staff, a limited direct harm. A CUI spill is nevertheless
reportable and requires cleanup of every replicated log store. Impact steps on the asset's
confidentiality rating, and CWE-532 maps to OWASP Top 10:2025 A09.

**ASVS.** V16 - Security Logging and Error Handling

**References.** NIST SP 800-53 AU-3 (Content of Audit Records) and AU-9 (Protection of Audit
Information); DoD CUI Registry's spillage handling requirements

### Hardcoded Credentials and Secrets Sprawl

*Model weakness. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High (severity
High).*

**Likelihood.** Likely, since the rule fires on a static secret on a link, the calibration rubric's
own example of a weakness the model shows, and extracting it needs access to the code, image, or
configuration, one ordinary precondition. CAPEC-37 (Retrieve Embedded Sensitive Data) rates
Likelihood of Attack High because extraction needs only medium skill and tools as simple as a hex
editor or 'strings'. GitGuardian found plaintext secrets in 35% of private repositories (ATT&CK
T1552.001).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a static secret gives
immediate authenticated access to the target system. The 2022 Uber breach showed hardcoded PAM
credentials in a script handing an intruder AWS, GCP, and Slack. CAPEC-37 rates Typical Severity
Very High. Cleartext credentials are a weakness at any asset value, so the rule keeps a floor rather
than scaling it, and CWE-798 maps to OWASP Top 10:2025 A07.

**ASVS.** V13 - Configuration

**References.** CWE-798 (Use of Hard-Coded Credentials); MITRE ATT&CK T1552.001 (Unsecured
Credentials: Credentials In Files); CAPEC-191 (Read Sensitive Constants Within an Executable); NIST
SP 800-53 IA-5 (Authenticator Management) and CM-6 (Configuration Settings); DoD DevSecOps Reference
Architecture

### Key Management Separation-of-Duties Violation

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, since exploiting a separation-of-duties gap requires a malicious or
compromised administrator who both uses keys and controls their audit trail. No ATT&CK, CAPEC, or
OWASP mapping applies to this governance gap, and no public statistic on key-administration
separation-of-duties failures was found.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the core harm is that key
misuse can be hidden from audit, a governance and detection gap. Impact steps on the asset's highest
CIA rating.

**ASVS.** V11 - Cryptography

**References.** NIST SP 800-53 AC-5 (Separation of Duties) and SC-12 (Cryptographic Key
Establishment and Management)

### Key Rotation and Escrow Neglect

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, since neglected rotation is not an attack and needs a separate key
compromise to matter. The CSRB's 2024 Storm-0558 review shows the compounding risk: a Microsoft
signing key created in 2016 should have expired in 2021 but still worked in 2023 after manual
rotation was halted, and attackers used it to forge tokens for government mailboxes.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since stale keys compound
another attack rather than causing one, and untested escrow risks permanent loss of encrypted data.
Impact steps on the asset's confidentiality rating. OWASP Top 10:2025 A04 explicitly lists missing
key management and rotation.

**ASVS.** V11 - Cryptography

**References.** NIST SP 800-53 SC-12 (Cryptographic Key Establishment and Management); NIST SP
800-57 Part 1 (Key Management, General)

### Key Storage and Ownership Hardening Gap

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, since extracting a software-held key first requires a host compromise
(ATT&CK T1552.004, Private Keys). Storm-0558 is the cautionary case: the CSRB reported Microsoft
still could not determine how or when its signing key was stolen.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since HSM-backed storage is
defense in depth behind host security, though a stolen key decrypts or forges everything it
protects. Impact steps on the asset's confidentiality rating, and OWASP Top 10:2025 A04 recommends
HSM-backed key storage.

**ASVS.** V11 - Cryptography

**References.** NIST SP 800-53 SC-12 (Cryptographic Key Establishment and Management); NIST SP
800-57 (Recommendation for Key Management); FIPS 140-3

### Media Sanitization Procedure Gap

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since exploiting it needs access to disposed equipment. CAPEC-675
(Retrieve Data from Decommissioned Devices) rates Likelihood of Attack Medium because the adversary
needs that access and medium-to-high skill to extract drives or chips. Residue is common in
practice: a 2019 Blancco and Ontrack study found 42% of 159 used drives bought on eBay still held
sensitive data, and the SEC fined Morgan Stanley $35 million in 2022 after decommissioned devices
with unencrypted customer PII were resold.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since a missing procedure is a
governance gap, consistent with CAPEC-675's Typical Severity Medium. Impact steps on the asset's
confidentiality rating.

**References.** NIST SP 800-53 MP-6 (Media Sanitization); NIST SP 800-88 (Guidelines for Media
Sanitization); DoD 5200.01

### Missing Data Retention and Disposition Schedule

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since over-retention matters only once a breach occurs, even though the
gap itself is near-certain without a classification-based schedule. IBM's 2024 Cost of a Data Breach
found 35% of breaches involved shadow data, though no statistic specific to retention schedules was
found.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since over-retention enlarges
what a breach exposes rather than causing one, a governance gap that worsens another attack. Impact
steps on the asset's confidentiality rating.

**ASVS.** V14 - Data Protection

**References.** NIST SP 800-53 SI-12 (Information Management and Retention) and AU-11 (Audit Record
Retention); NARA General Records Schedules

### Unclassified or Unscanned Data Store

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since under-protection matters only alongside another failure. Unscanned,
unlabeled data is common: IBM's 2024 Cost of a Data Breach found 35% of breaches involved shadow
data, which took 26.2% longer to identify and 20.2% longer to contain.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since default controls may
under-protect sensitive data, a governance gap. Impact steps on the asset's confidentiality rating.
IBM found shadow-data breaches cost 16% more.

**References.** NIST SP 800-53 RA-2 (Security Categorization); DoDI 5200.48 (Controlled Unclassified
Information); CNSSI 1253 (Security Categorization for National Security Systems)

### Missing Privacy Impact Assessment

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since a missing or stale PIA is a compliance gap rather than an attack,
and it matters only alongside a privacy failure. PIAs are often not refreshed when systems change,
but no public statistic on PIA currency was found. CWE-359 (Exposure of Private Personal
Information) is the closest weakness mapping. The finding is raised once for the system wherever it
processes PII, since the E-Government Act requires one PIA per system.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the gap is governance.
Unassessed PII handling violates E-Government Act Section 208 and can block authorization, which the
rule's risk assessment rates High once confirmed. Impact takes the highest CIA step among the assets
that process PII.

**References.** E-Government Act of 2002, Section 208 (Privacy Impact Assessments); OMB Circular
A-130; DoD Instruction 5400.16 (DoD Privacy Impact Assessment Guidance)

### Missing Data Provenance and Lineage Chain-of-Custody

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since the evidence for the weakness is research rather than incidents.
Without provenance (CWE-345), tampered sources are indistinguishable from legitimate ones (ATT&CK
T1565.001, Stored Data Manipulation). Carlini et al. (2023) showed attackers could have poisoned
0.01% of the LAION-400M or COYO-700M datasets for about $60 by buying expired domains they
referenced.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since missing lineage is a
governance and detection gap. Poisoned data corrupts downstream decisions or models, which the
rule's risk assessment rates High once confirmed. CWE-345 maps to OWASP Top 10:2025 A08 (Software or
Data Integrity Failures).

**References.** NIST SP 800-53 SR-4 (Provenance); NIST SP 800-53 SI-7 (Software, Firmware, and
Information Integrity); NIST SP 800-161 (Cybersecurity Supply Chain Risk Management Practices)

### Data Loss Prevention Egress Path Blind Spot

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the insider or error path the blind spot misses.
Uninspected export paths make bulk exfiltration easy (ATT&CK T1213, Data from Information
Repositories, T1567, Exfiltration Over Web Service), and the 2024 Verizon DBIR found internal actors
in 35% of breaches, though most were errors rather than theft. An uninspected path catches neither
(CWE-200).

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the blind spot is a
detection gap. CUI leaving organizational control undetected is the worst case, which the rule's
risk assessment rates High once confirmed. CWE-200 maps to OWASP Top 10:2025 A01.

**References.** NIST SP 800-53 AC-4 (Information Flow Enforcement); NIST SP 800-53 SC-7(10)
(Boundary Protection — Prevent Exfiltration); DoDI 8500.01 (Cybersecurity)

### Media Downgrading Procedure Gap

*Control verification. Starts at Unlikely / Medium, and on a typical IL5 asset it is Unlikely / High
(severity Medium).*

**Likelihood.** Unlikely, since high-to-low media transfers are infrequent and already governed by
classification procedures. Residual content is nevertheless easy to miss when they occur (CWE-212),
as the 2009 TSA manual released with recoverable text under black-box redactions showed.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since the procedure is the
primary control against a downgrade spill, and leftover classified content on downgraded media is a
classified spill. The rule's risk assessment rates it Critical once confirmed.

**References.** NIST SP 800-53 MP-8 (Media Downgrading); NIST SP 800-53 MP-6 (Media Sanitization);
CNSSI 1253; DoD 5200.01 (DoD Information Security Program)

### Released Dataset Re-Identification Risk

*Control verification. Starts at Possible / Medium, and on a typical IL5 asset it is Possible / High
(severity Elevated).*

**Likelihood.** Possible, since exploitation requires a motivated party holding auxiliary data.
Untested de-identified releases are genuinely at risk (CWE-202): Rocher, Hendrickx, and de Montjoye
(Nature Communications, 2019) estimated 99.98% of Americans could be correctly re-identified in any
dataset using 15 demographic attributes.

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since re-identification
irreversibly exposes individuals once data is released.

**References.** NIST SP 800-188 (De-Identification of Government Datasets); NIST SP 800-53 SI-12
(Information Management and Retention)

### Missing Data Rights Management on Released Files

*Control verification. Starts at Likely / Low, and on a typical IL5 asset it is Likely / Medium
(severity Elevated).*

**Likelihood.** Likely, the cap for a control verification, since without rights management
(CWE-311) any recipient can forward or retain a released file indefinitely, so loss of control after
release is near-certain. No public statistic specific to rights management was found.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since access cannot be revoked
after release, a governance gap. The consequence is lower where released files are already approved
for their full audience.

**References.** NIST SP 800-53 AC-21 (Information Sharing); NIST SP 800-53 SC-28 (Protection of
Information at Rest); DoD Enterprise Rights Management guidance

### FIPS Non-Compliant Cryptography

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, since missing FIPS validation (CWE-1240, Use of a Cryptographic Primitive
with a Risky Implementation) is a compliance finding rather than an exploitable weakness when strong
modern algorithms are used. No exploitation statistic applies.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since with strong algorithms
there is no direct security consequence, while an unvalidated module still blocks IL5 authorization
regardless of strength. The rubric accepts Medium on a typical asset for this rule. CWE-1240 maps to
OWASP Top 10:2025 A04.

**ASVS.** V11 - Cryptography

**References.** DoD Cloud Computing SRG IL5; NIST CMVP
(https://csrc.nist.gov/projects/cryptographic-module-validation-program); FIPS 140-3

## Detection

### Container Orchestrator Control-Plane Audit Logging Gap

*Control verification. Starts at Likely / Low, and on a typical IL5 asset it is Likely / Medium
(severity Elevated).*

**Likelihood.** Likely, the cap for a control verification, since Kubernetes audits nothing by
default, so the control is commonly absent. Upstream Kubernetes performs no API-server auditing
unless an audit policy is explicitly configured, and the NSA/CISA Kubernetes Hardening Guidance
calls out audit logging as a required hardening step for that reason. Red Hat's State of Kubernetes
Security 2024 survey (600 respondents) found 89% had at least one container or Kubernetes security
incident in the prior year, so the actions this gap hides (ATT&CK T1609 Container Administration
Command, T1552.007 Container API) are frequently exercised. The finding is raised once per cluster
and takes the highest Likelihood across the cluster's containers.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the logging gap extends
dwell time rather than causing loss directly, a detection gap. The same Red Hat survey found 46%
suffered revenue or customer loss from such incidents, but that loss flows from the intrusion
itself. Impact steps on the integrity rating, and the class falls under OWASP Top 10:2025 A09.

**References.** CWE-778 (Insufficient Logging); NIST SP 800-53 AU-2 and AU-12; CIS Kubernetes
Benchmark (Control Plane Logging); MITRE ATT&CK T1609 (Container Administration Command)

### Data Store Audit Logging and Anomalous Access Detection Gap

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely, since
unmonitored bulk export is a routine attack path. Bulk theft matches ATT&CK T1213 (Data from
Information Repositories) and T1530 (Data from Cloud Storage). Mandiant's 2024 investigation of
UNC5537 showed the pattern at scale: the actor used stolen, never-rotated credentials (no MFA) to
log into Snowflake customer instances and bulk-export data, and roughly 165 organizations had to be
notified they were potentially exposed rather than detecting the queries themselves. That evidence
shows how often the attack succeeds rather than how often auditing is off, so the rating takes the
usual step below the weakness.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the finding rates the loss
of detection and attribution alone, a detection gap. The confidentiality loss of the theft itself is
scored by the access-control findings on the same asset, so it is not counted twice. The class falls
under OWASP Top 10:2025 A09.

**ASVS.** V16 - Security Logging and Error Handling

**References.** NIST SP 800-53 AU-2 (Event Logging), AU-6 (Audit Record Review, Analysis, and
Reporting), and SI-4 (System Monitoring)

### Insufficient Security Event Logging (AU-2 / AU-6 Gap)

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely, since
CWE-778's own Likelihood of Exploit is Medium and no survey statistic on AU-2 deficiency rates was
found. The rule covers security event logging generally.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since a missing or alterable
audit trail is a detection gap. CWE-778 lists "hide activities" as its consequence ("there will be
no trail for forensic analysis"), and for a DFARS 252.204-7012 contractor it also undermines the
clause's paragraph (e) duty to preserve monitoring data for 90 days after a reported incident.
CWE-778 maps to OWASP Top 10:2025 A09.

**ASVS.** V16 - Security Logging and Error Handling

**References.** NIST SP 800-53 AU-2 (Event Logging), AU-6 (Audit Record Review, Analysis, and
Reporting), AU-12 (Audit Record Generation), and SI-4 (System Monitoring); DoD RMF Process Guide;
DISA Application Security STIG

### Security Control Tamper Resistance Gap

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, one level below the weakness itself, which would rate Possible, since
tampering with defenses needs an initial foothold, although it is common once an attacker is inside.
The technique matches ATT&CK T1562 (Impair Defenses, for example .001 Disable or Modify Tools and
.008 Disable or Modify Cloud Logs) and CAPEC-268 (Audit Log Manipulation). Sophos's Active Adversary
Report (232 IR cases, January 2022 to mid-2023) found telemetry logs missing in nearly 42% of
attacks, and in 82% of those the attackers had disabled or wiped the telemetry themselves.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the finding is a
tamper-evidence and detection gap, while the attack it hides is scored by its own rules. A silently
disabled WAF, SIEM, or vault audit trail blinds every other detective control at once, which is why
the rule's risk assessment rates it higher once confirmed.

**References.** CWE-778 (Insufficient Logging); MITRE ATT&CK T1562 (Impair Defenses) and T1070
(Indicator Removal); NIST SP 800-53 AU-9 (Protection of Audit Information) and SI-7 (Software,
Firmware, and Information Integrity)

### API Abuse and Enumeration Logging Gap

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since enumeration of a public API can go unnoticed for weeks, as two
documented breaches show. Optus (2022) exposed the records of about 9.5 million Australians (the
OAIC's figure in its 2025 civil penalty filing) through an unauthenticated API with incrementing
customer identifiers. T-Mobile (disclosed January 2023) found an attacker had been pulling data on
37 million accounts through an API for about six weeks before detection. Enumeration of object
identifiers is the abuse OWASP API1:2023 (Broken Object Level Authorization) describes, and the rule
cites CWE-778 (Likelihood of Exploit Medium), OWASP API4:2023, and API1:2023.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the finding is a detection
gap, and separate authorization controls should keep enumeration from yielding data. Where they do
not, six weeks of unlogged enumeration translates into mass record loss, which the rule's risk
assessment rates High once confirmed. CWE-778 maps to OWASP Top 10:2025 A09.

**ASVS.** V16 - Security Logging and Error Handling

**References.** NIST SP 800-53 AU-2 (Event Logging); NIST SP 800-53 SI-4 (System Monitoring); OWASP
API Security Top 10 (API4:2023 Unrestricted Resource Consumption, API1:2023 Broken Object Level
Authorization)

### Network Intrusion Detection and Traffic Anomaly Blind Spot

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, one level below the weakness itself, which would rate Likely, since an
unwatched network path hides scanning and exploitation that a sensor would flag (ATT&CK T1046
Network Service Discovery, T1595 Active Scanning, CWE-778). Verizon's 2025 DBIR found exploitation
of vulnerabilities was the initial access vector in 20% of breaches (up 34% year over year),
concentrated on edge and VPN devices, which is the traffic a network IDS on this component would
see. The rule fires only on a public endpoint or an asset that sets internet_reachable, so every
finding takes the internet step and lands at Likely / Medium on an otherwise typical IL5 asset
(severity Elevated).

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the real cost of missing
network detection is mostly longer attacker dwell, a detection gap. Mandiant's M-Trends 2025
reported a global median dwell time of 11 days with only 43% of intrusions detected internally. The
rating assumes host or SIEM detection still covers the component, and the rule's risk assessment
rates it High once confirmed that nothing does. CWE-778 maps to OWASP Top 10:2025 A09.

**References.** NIST SP 800-53 SI-4 (System Monitoring); NIST SP 800-53 AU-2 (Event Logging); DoD
Zero Trust Reference Architecture (Network and Environment pillar)

## Response

### Undocumented Incident Containment Disposition

*Control verification. Starts at Unlikely / Medium, which is also its rating on a typical IL5 asset
(severity Medium).*

**Likelihood.** Unlikely, since the gap matters only when an incident needs a fast containment call,
and no survey data on how often undocumented containment authority causes a bad outcome was found,
so the rating rests on judgment. No ATT&CK, CAPEC, or OWASP mapping applies to this process gap. The
rule cites CWE-1059 (Insufficient Technical Documentation), though MITRE marks it prohibited for
vulnerability mapping as a quality issue. The disposition is set per asset, since each asset has its
own.

**Impact.** Medium, since the gap slows response rather than causing compromise. CrowdStrike's 2025
Global Threat Report measured average eCrime breakout time (initial host to lateral movement) at 48
minutes in 2024, with the fastest at 51 seconds, so time spent working out who may isolate a host is
exploitable dwell time. That is why the rule's risk assessment rates it High once confirmed.

**References.** NIST SP 800-53 IR-4 (Incident Handling); NIST SP 800-61r2 (Computer Security
Incident Handling Guide)

### Undocumented Credential Blast Radius for Incident-Driven Rotation

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, since this failure needs an incident followed by an incomplete rotation.
An unrotated credential then enables re-entry through ATT&CK T1078 (Valid Accounts, persistence):
Mandiant's UNC5537 investigation (2024) found credentials stolen by infostealers as far back as
November 2020 still worked against Snowflake because they had never been rotated. The rule cites
CWE-1059, which MITRE marks prohibited for vulnerability mapping, so it is a loose fit.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the gap weakens response
and recovery. IBM's Cost of a Data Breach 2024 found credential-based breaches took the longest of
any vector to identify and contain (292 days on average), so an adversary who keeps a valid
credential after remediation is likely to persist, which the rule's risk assessment rates High once
confirmed.

**References.** NIST SP 800-53 IR-4 (Incident Handling); NIST SP 800-53 IA-5 (Authenticator
Management); NIST SP 800-61r2 (Computer Security Incident Handling Guide)

### Untested Incident Response Plan

*Control verification. Starts at Possible / Medium, which is also its rating on a typical IL5 asset
(severity Elevated).*

**Likelihood.** Possible, one level below the incident that would exercise the plan, which is
Likely: an untested plan is used for the first time whenever an incident occurs, and Sophos's State
of Ransomware 2024 reported 59% of surveyed organizations were hit by ransomware in the prior year.
No ATT&CK, CAPEC, or OWASP mapping applies to this process gap. The finding is a program fact,
raised once for the system in a mission-essential model, so its Likelihood takes no per-asset step.

**Impact.** Medium, since an untested plan is a response gap, comparable to the rubric's "no tested
rollback" example. IBM's Cost of a Data Breach 2023 found organizations with high levels of IR
planning and plan testing had breach costs $1.49M lower on average and resolved incidents 54 days
faster, which is why the rule's risk assessment rates it High once confirmed.

**References.** NIST SP 800-53 IR-3 (Incident Response Testing); NIST SP 800-61r2 (Computer Security
Incident Handling Guide)

### DFARS 252.204-7012 72-Hour Cyber Incident Reporting Gap

*Control verification. Starts at Unlikely / Medium, which is also its rating on a typical IL5 asset
(severity Medium).*

**Likelihood.** Unlikely, since missing the reporting window requires both a reportable incident and
the missing procedure delaying the report. DFARS 252.204-7012(c)(1)(ii) requires contractors to
"rapidly report" cyber incidents at dibnet.dod.mil, defined as within 72 hours of discovery. No
public statistic on missed-deadline rates was found, so the rating is a judgment call. The finding
is a program fact, raised once for the system in a mission-essential model.

**Impact.** Medium, since the consequence is contractual and legal exposure rather than compromise.
A missed report is a breach of contract, and DOJ's Civil Cyber-Fraud Initiative has used the False
Claims Act against contractors over cybersecurity-clause noncompliance (for example, Aerojet
Rocketdyne's $9M settlement in 2022), which is why the rule's risk assessment rates it High once
confirmed.

**References.** DFARS 252.204-7012 (Safeguarding Covered Defense Information and Cyber Incident
Reporting); NIST SP 800-53 IR-6 (Incident Reporting); NIST SP 800-171

### Forensic Evidence Chain-of-Custody Gap

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, since the gap matters only after an incident that needs evidence handled,
and no survey data on how often chain-of-custody defects arise was found. Evidence is often already
degraded by the time responders arrive: Sophos's Active Adversary Report found attackers wiped or
disabled telemetry in 82% of cases with missing logs, so careless handling compounds an existing
problem. The finding is a program fact, raised once for the system in a mission-essential model.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since defective handling weakens
the response and the after-action record. DFARS 252.204-7012(e) requires preserving images of
affected systems and relevant monitoring data for at least 90 days after the incident report, and
(f) requires giving DoD access for forensic analysis, so defective handling is also a contractual
failure, which the rule's risk assessment rates High once confirmed.

**References.** NIST SP 800-53 IR-4 (Incident Handling); NIST SP 800-86 (Guide to Integrating
Forensic Techniques into Incident Response)

## Recovery

### Backup Integrity and Recovery Assurance Gap

*Control verification. Starts at Possible / Low, and on a typical IL5 asset it is Possible / Medium
(severity Elevated).*

**Likelihood.** Possible, since the finding covers backups whose integrity is unverified rather than
known to be exposed. Ransomware pairs ATT&CK T1486 (Data Encrypted for Impact) with T1490 (Inhibit
System Recovery), and Sophos's State of Ransomware 2024 found attackers tried to compromise backups
in 94% of ransomware incidents and succeeded 57% of the time. Veeam's 2024 Ransomware Trends Report
similarly found 96% of attacks targeted backup repositories.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the finding is a
recovery-assurance gap, while the direct backup-loss controls are scored by the immutability and
privilege-separation rows. Sophos found victims with compromised backups faced median ransom demands
of $2.3M against $1M, and only 26% fully recovered within a week against 46% of those with intact
backups, which is why untested CUI backups rate High once confirmed.

**References.** NIST SP 800-53 CP-9 (Information System Backup); NIST SP 800-53 CP-10 (Information
System Recovery); DoD COOP requirements; Azure Backup security baseline

### Backup Administrative Privilege Separation Gap

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since backups are targeted in nearly
every ransomware event. Sophos found attackers attempted to compromise backups in 94% of ransomware
incidents (99% in state and local government), with 57% succeeding, and backup deletion is ATT&CK
T1490 and T1485 (Data Destruction). When the same admin account controls production and backups, a
single stolen credential completes that path, and credential abuse was the top initial access vector
in Verizon's 2025 DBIR (22% of breaches) (CWE-653).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since one compromise can remove
production and its recovery path together. Veeam's 2024 report found successful attacks hit on
average 37% of backup repositories and one in three organizations could not recover their data even
after paying the ransom.

**References.** NIST SP 800-53 AC-6(1) (Least Privilege — Authorize Access to Security Functions);
NIST SP 800-53 CP-9(7) (Dual Authorization for Deletion)

### Backup Immutability Not Enforced

*Control verification. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High
(severity High).*

**Likelihood.** Likely, the cap for a control verification, since removing backup protections is
part of almost every ransomware event. ATT&CK T1490 explicitly describes adversaries in cloud
environments who "disable versioning and backup policies and delete snapshots, database backups,
machine images," and Sophos (94% attempted, 57% successful) and Veeam (96% targeted, 76% at least
partially successful) show how often it happens. A lock a privileged account can lift is therefore
likely to be removed (CWE-284).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since a removable lock gives no
protection against the privileged attacker it exists to stop. Sophos found that compromised backups
raised total recovery costs about eightfold.

**References.** NIST SP 800-53 CP-9 (Information System Backup); NIST SP 800-53 SI-4(24) (Indicators
of Compromise); CISA Ransomware Guide (Immutable Backup Storage)

### Backup Encryption Key Rotation and Retention Mismatch

*Control verification. Starts at Unlikely / Low, and on a typical IL5 asset it is Unlikely / Medium
(severity Medium).*

**Likelihood.** Unlikely, since major managed key services keep old key material by default. AWS
KMS, for example, documents that automatic rotation keeps all previous key material so older
ciphertext stays decryptable until the key itself is deleted, so the failure needs a deliberate key
deletion or a self-managed scheme that discards old keys. No ATT&CK, CAPEC, or OWASP mapping applies
to this operational gap, and no frequency data was found.

**Impact.** Low at the baseline, and Medium on a typical IL5 asset, since the gap is a recovery risk
rather than a compromise. AWS states that deleting a KMS key is irreversible and data encrypted
under it becomes unrecoverable (hence its mandatory 7 to 30 day waiting period), so if it happens,
every backup under that key is lost, which the rule's risk assessment rates High once confirmed.

**References.** NIST SP 800-53 SC-12 (Cryptographic Key Establishment and Management); NIST SP
800-57 Part 1 (Key Management — General); NIST SP 800-53 CP-9 (Information System Backup)

### Recovery Objective Definition Gap

*Control verification. Starts at Possible / Medium, which is also its rating on a typical IL5 asset
(severity Elevated).*

**Likelihood.** Possible, one level below the outage that would test the objective, which is Likely,
since any major outage tests it, not just an attack. Sophos's 2024 healthcare data found only 22% of
ransomware victims fully recovered within a week and 37% took over a month, and Google Cloud's
accidental deletion of UniSuper's private cloud (May 2024) caused an outage of about 11 days despite
multi-region redundancy. No statistic on how many organizations lack validated RTO and RPO was
found.

**Impact.** Medium, since an undefined objective does not cause the outage itself but leaves
recovery unplanned, a recovery gap. The cases above show actual recovery times running to weeks,
which is why the rule's risk assessment rates it up to High once confirmed for mission systems.

**References.** NIST SP 800-53 CP-2 (Contingency Plan); NIST SP 800-53 CP-10 (Information System
Recovery and Reconstitution); DoD COOP requirements

### Untested Restoration Procedure

*Control verification. Starts at Possible / Medium, which is also its rating on a typical IL5 asset
(severity Elevated).*

**Likelihood.** Possible, one level below the restore need, which is Likely: a restore procedure is
needed in every ransomware recovery, and Sophos's 2024 survey found 68% of victims whose data was
encrypted used backups to recover it. An untested procedure is therefore likely to run for the first
time under pressure. No direct statistic on how often untested procedures fail was found.

**Impact.** Medium, since an untested restore is the rubric's own "no tested rollback" example of
Medium impact. Atlassian's April 2022 outage (883 sites for 775 customers deleted by a faulty
script) took up to 14 days to restore because the bulk-restore process had not been built and
rehearsed at that scale, showing that untested restore paths turn into long outages even when no
data is lost. The consequence is greater where backups are the only copy.

**References.** NIST SP 800-53 CP-4 (Contingency Plan Testing); NIST SP 800-53 CP-9 (Information
System Backup)

### Unsupported or SaaS Service Backup Gap

*Control verification. Starts at Unlikely / High, which is also its rating on a typical IL5 asset
(severity Medium).*

**Likelihood.** Unlikely, since vendor-side deletion is rare. Cloud and SaaS shared-responsibility
models leave customer data protection largely to the customer, and such deletions do happen:
Atlassian deleted 775 customers' sites by mistake in April 2022, and Google Cloud deleted UniSuper's
entire private cloud in May 2024. No measured rate was found.

**Impact.** High, since with no organization-controlled export the data is permanently lost.
UniSuper's recovery was possible only because it held backups with a separate provider, according to
its joint statement with Google Cloud.

**References.** NIST SP 800-53 CP-9 (Information System Backup); NIST SP 800-53 SA-9 (External
System Services)

## Governance

### EOL Component in ATO Boundary

*Model weakness. Starts at Likely / Medium, and on a typical IL5 asset it is Likely / High (severity
High).*

**Likelihood.** Likely, since the exception asserts end-of-life software, so no vendor patch will
ever arrive and every newly disclosed flaw stays open permanently. Unpatched flaws are exploited
through ATT&CK T1190 (Exploit Public-Facing Application) and T1210 (Exploitation of Remote
Services). CISA's Bad Practices guidance calls use of end-of-life software "dangerous" and says it
"significantly elevates risk to national security," and CISA's Emergency Directive 26-01 (October
2025) ordered agencies to disconnect public-facing end-of-support F5 devices after a nation-state
stole BIG-IP source code. The rating stops at Likely on a typical asset that is not
internet-reachable, since exploitation needs a disclosed flaw and network reach (CWE-1104).

**Impact.** Medium at the baseline, and High on a typical IL5 asset, since unpatchable flaws give an
escalation path that needs one exploitation step, the same rating as an unhardened OS. The
consequence depends on what the component does inside the boundary, and CISA's directive response
(disconnection, not just monitoring) shows the weight given to internet-reachable cases. CWE-1104
maps to OWASP Top 10:2025 A03 (Software Supply Chain Failures).

**ASVS.** V15 - Secure Coding and Architecture

**References.** DISA Application Security and Development STIG; NIST SP 800-53 SI-2 (Flaw
Remediation); NIST SP 800-218 (SSDF 1.1) PW.4, RV.2; DoD RMF Process Guide

## Appendix: Technology / Attribute / Behavior Glossary

This appendix defines each Technology / Attribute / Behavior value in the main tables. It has
three tables, which match the three parts of the column header rather than the focus areas:
1. **Technologies** are named system components or platforms, the noun for what something is,
   such as Datastore or Identity Provider.
2. **Attributes** are a property, configuration state, or rating that a technology or connection
   has or lacks, including states of absence, such as Multi-Tenant Deployment or Missing Vault.
3. **Behaviors** are an action, flow, or practice, meaning something done or not done, such as
   Push Deployment or Bulk Data Export.

Each value is defined once, alphabetically within its table, regardless of which focus area's
threats use it. A `Location` column states which layer uses the term (`Built-in platform rule`,
`Extension rule`, `Organization-specific category`, or more than one where layers share a term),
matching the main tables' `Location` column rather than naming individual rules. A few terms
straddle two categories, since a missing or self-managed component is really an Attribute of an
otherwise-named Technology. Each such term is placed where a reader would most likely look for it
first, rather than being listed twice.

Every entry traces to one of four sources: (1) a native Threagile technology type
(`00-threagile-field-reference.yml`), (2) a tag this organization defines (`03-tags-lib.yml`), (3)
a technology attribute native to the `jessestarkey/threagile` fork (`pkg/types/technology-list.go`,
matched by the extension rules in `pkg/risks/scripts/`), or (4) a built-in rule's own detection
logic (`pkg/risks/builtin/`). Where a value is a plain-English description of the check rather than
a named technology, the entry says so.

However, no source is tied to one table, since each can produce a Technology, an Attribute, or a
Behavior. A tag, in particular, is only this organization's general-purpose labeling mechanism,
read by `inject_risks.py`'s trigger logic. For example, `ai:agent-framework` names a kind of
component (the Technology "AI Agent Framework"), `mgmt:self-managed-identity` names a state a
component is in (the Attribute "Self-Managed Identity Infrastructure"), and `ai:user-prompt-input`
names something a component does (the Behavior "Free-Form Prompt Input"). Thus, the table a value
lands in depends on whether it names a *what*, a *property of a what*, or *what it does*, not on
which source produced it.

## Technologies

| Term | What it is | Location |
|---|---|---|
| Administrative Interface | A UI or API surface on an asset used specifically for privileged administrative configuration, distinct from its ordinary user-facing surface. | Organization-specific category |
| AI Agent Memory | Tag `ai:agent-memory`: the persistent memory or session state an AI agent maintains across turns or sessions. | Organization-specific category |
| AI Agent Orchestrator | Native attribute `ai-agent-orchestrator`: the component that sequences an AI agent's calls to tools, memory, and sub-models. | Extension rule, Organization-specific category |
| AI Agent Skills | Tag `ai:skills-enabled`: the agent loads skills (packaged instructions, manifests or scripts that tell it how to use its tools). `ai:skills-vetted` confirms they load only from an approved, pinned, scanned catalogue. | Organization-specific category |
| AI Code Execution | Tag `ai:code-execution`: the agent or tool server runs code the model writes, code a tool returns, or commands built from model output. | Organization-specific category |
| AI Endpoint Assistant | Tag `ai:endpoint-assistant`: an AI assistant on user endpoints or in the browser with access to local files, pages or the screen. | Organization-specific category |
| AI Gateway | Native attribute `ai-gateway`: a proxy fronting multiple AI/model provider backends behind one interface, typically holding all their credentials. | Extension rule |
| AI Guardrail, Content Moderation | Native attribute `ai-guardrails`: a filtering layer that checks AI input/output against safety or policy rules before it reaches the user or a downstream system. | Organization-specific category |
| AI Observability Platform | Native attribute `ai-observability-stack`: the logging/monitoring stack specific to AI system behavior (prompts, completions, drift). | Extension rule |
| AI Security Agent | Native attribute `ai-security-agent`: an AI-powered security tool (for example, an AI SOC analyst or triage agent). | Extension rule |
| AI Tool Server | Native attribute `ai-tool-server`: a tool or function host (for example, a Model Context Protocol server) that exposes callable actions to AI agents and runs them against downstream systems on the agent's behalf. | Extension rule |
| Aircraft, Drone | The fork's native `air-vehicle` technology attribute: the airborne vehicle itself. | Extension rule |
| Aircraft Ground Control Station, Drone Ground Control Station | The fork's native `air-ground-station` technology attribute: the ground-based command-and-control station for a crewed aircraft or drone. | Extension rule |
| Application Cache | An in-memory or distributed cache layer (for example, Redis) sitting in front of an application's data. | Organization-specific category |
| Application Logs, Telemetry | The logging and observability data stream an application emits. | Extension rule |
| Artifact Registry | Threagile's native `artifact-registry` technology type: a package/container registry such as a container image or npm/Maven artifact store, including its full version history. | Built-in platform rule, Extension rule |
| Back-End API | An asset exposing an API consumed by a front end or other service: the generic subject of the extension layer's OWASP API Security Top 10 rules (BFLA, BOLA, Mass Assignment). | Extension rule |
| Background Job, Scheduled Job | Threagile's native `batch-processing`/`scheduler`/`task` technology types: work that runs without a live, re-authenticated user session attached. | Organization-specific category |
| Build Pipeline (CI/CD Pipeline) | Threagile's native `build-pipeline` technology type: the CI/CD system that builds, tests, and promotes artifacts toward production. | Built-in platform rule, Extension rule |
| CDS Content-Inspection Guard | The fork's native `cds-guard` technology attribute: the component of a cross-domain solution that inspects and filters content against policy before allowing a transfer. | Extension rule |
| CDS Data Diode | The fork's native `cds-data-diode` technology attribute: a one-way (unidirectional) hardware device used in a cross-domain solution to physically enforce data flow in a single direction. | Extension rule |
| CDS Submitter, CDS Receiver | The general, unqualified terms for the submitting or receiving role on either side of a cross-domain solution: see the Low-Side/High-Side entries below for the specific tagged roles. | Organization-specific category |
| Client Application | Threagile's native generic client technology types: `browser`, `desktop`, `mobile-app`, `client-system`: as distinct from a full Web Application. | Extension rule |
| Cloud Hosting (AWS, Azure, GCP, OpenShift) | The built-in Missing Cloud Hardening rule's own detection category: any element hosted on a named cloud platform or technology. | Built-in platform rule |
| Container Platform (Kubernetes, OpenShift) | Threagile's native `container-platform` technology type: a container orchestration platform such as AKS, EKS, or OpenShift. | Built-in platform rule |
| Containerized Workload | The asset's native `machine` field set to `container`: a containerized workload such as an AKS pod or Docker container (also written "Container Deployment" in some rows: the same condition). | Built-in platform rule, Extension rule |
| Content Provenance Service, Watermarking | Native attribute `ai-content-provenance-service`: a service that attaches or verifies provenance metadata/watermarks on AI-generated content. | Extension rule |
| Credentialed Vulnerability Scanner | The fork's native `vulnerability-scanner` technology attribute: a scanning tool holding stored, privileged credentials used to authenticate into the assets it scans. | Extension rule |
| CSfC Network Encryptor | The fork's native `network-encryptor` technology attribute: a network encryption device deployed as part of an NSA Commercial Solutions for Classified (CSfC) layered-encryption architecture. | Extension rule |
| Custom Code, Request/Job Processing | An asset's own custom code path, specifically where a finding concerns command/argument construction inside it (OS command injection). | Extension rule |
| Custom Code, Third-Party Dependency | An asset's own custom code together with the external libraries it depends on. | Extension rule |
| Datastore, Database | Threagile's native Datastore asset type and its `database` technology type: a relational or NoSQL database such as PostgreSQL, MySQL, or MongoDB. | Built-in platform rule |
| DR/COOP Backup | A backup maintained as part of the organization's Disaster Recovery / Continuity of Operations Plan. | Organization-specific category |
| EDR Management Console | The fork's native `endpoint-security-manager` technology attribute: the centralized management console of an Endpoint Detection & Response product, which can push code or policy to every enrolled endpoint. | Extension rule |
| Edge AI Model | Shares native attributes `ai-model-serving`/`ai-llm-endpoint`: the same model-serving concept, here deployed onto a physically capturable edge/on-device target rather than a hosted server. | Extension rule |
| Evaluation Pipeline, Benchmarking Pipeline | Native attribute `ai-eval-pipeline`: the pipeline that scores a model's outputs against a benchmark or evaluation dataset before it is approved for production. The fork does not distinguish the two roles with separate attributes. | Extension rule |
| Feature Store | Native attribute `ai-feature-store`: the system that stores and serves reusable, pre-computed ML features. | Extension rule |
| File Storage | Threagile's native `file-server`/`local-file-system` technology types, or any asset the model marks as persisting files. | Built-in platform rule |
| GraphQL | An asset exposing a GraphQL query/mutation endpoint. | Organization-specific category |
| High-Side Downward Release Submitter | The `cds:high-side-submitter` tag's specific role in a high-to-low (downward) release: the high-side asset responsible for sanitization and above-releasable-content review before proposing content for release to the low side. | Organization-specific category |
| ICS Controller, PACS Controller | The fork's native `ics-controller` technology attribute, covering both an industrial control system controller (Modbus, BACnet, DNP3) and a physical access-control panel (Wiegand, OSDP): treated as the same class of device here because both can accept unauthenticated commands over a legacy protocol. | Extension rule |
| Identity Provider | Threagile's native `identity-provider` technology type: an authorization server/IdP, for example, Keycloak, Okta, Entra ID. | Built-in platform rule |
| Identity Store | Threagile's native `identity-store-ldap`/`identity-store-database` technology types: the directory/database backing an identity provider. | Built-in platform rule |
| LDAP/LDAPS Connection | A communication link whose protocol is LDAP or LDAPS. | Built-in platform rule |
| LLM Endpoint, Inference API | Native attribute `ai-llm-endpoint`: the specific endpoint that accepts inference requests against an LLM. "Inference API" is the same attribute described from the API-abuse angle rather than the model-serving angle. | Extension rule |
| Low-Side CDS Receiver, High-Side CDS Receiver | Tags `cds:low-side-receiver` / `cds:high-side-receiver`: the asset that receives and processes content arriving from the other side of a cross-domain solution, which it must treat as untrusted regardless of the CDS's own approval. | Organization-specific category |
| Low-Side CDS Submitter, High-Side CDS Submitter | Tags `cds:low-side-submitter` / `cds:high-side-submitter`: the asset on the lower- or higher-classification side of a cross-domain solution that prepares and submits content for transfer across it. "Low side" and "high side" are the lower- and higher-classification network enclaves either side of the CDS boundary. | Organization-specific category |
| Low-Side CDS Transfer Queue, High-Side CDS Transfer Queue | Tags `cds:low-side-broker` / `cds:high-side-broker`: the message broker or queue staging content between the application and the CDS interface on its respective side. | Organization-specific category |
| Model Registry | Native attribute `ai-model-registry`: the system of record that stores and versions trained models before deployment. | Extension rule |
| Model-Serving Platform | Native attribute `ai-model-serving`: the infrastructure that loads and runs a trained model to answer inference requests. | Extension rule |
| Multi-Agent Gateway | Native attribute `ai-multi-agent-gateway`: the component mediating identity and message exchange between multiple AI agents. | Extension rule, Organization-specific category |
| OAuth 2.0 / OIDC Token Issuer, Token Validator | The asset acting as the OAuth 2.0/OpenID Connect authorization server that issues tokens, or the asset that validates tokens presented to it. | Organization-specific category |
| OCSP Responder, CRL Distribution Point | Two standard PKI revocation-checking mechanisms: an OCSP (Online Certificate Status Protocol) responder answers live, per-certificate revocation queries. A CRL (Certificate Revocation List) distribution point instead publishes a periodically-refreshed list of every revoked certificate. | Extension rule |
| Public API | An API an asset exposes to external, often unauthenticated or self-service-registered, callers. | Organization-specific category |
| RAG Ingest Pipeline | Native attribute `ai-rag-ingest-pipeline`: the pipeline that ingests source content into a retrieval-augmented-generation knowledge base. | Extension rule |
| RAG Pipeline | Native attribute `ai-rag-pipeline`: the retrieval-augmented-generation pipeline itself, as distinct from the ingest pipeline that feeds it. | Extension rule, Organization-specific category |
| Request/Job Processing Logic | An asset's own custom code path that processes an incoming request or background job. | Extension rule |
| SAML Service Provider | The application side of a SAML federation: the party that consumes identity assertions issued by a separate SAML identity provider. | Organization-specific category |
| Satellite Ground Station | The fork's native `space-ground-station` technology attribute: the ground-based uplink/downlink station commanding a spacecraft. | Extension rule |
| Search Engine | Threagile's native `search-engine` technology type (distinct from the `search-index` it serves): a search engine platform such as Apache Solr. | Built-in platform rule |
| Search Index, Elasticsearch, Solr | Threagile's native `search-index` technology type: the index itself (for example, Elasticsearch, Solr), as distinct from the `search-engine` platform serving it. | Organization-specific category |
| Security-Control Asset Group (WAF, IDS/IPS, HSM, Vault, SIEM) | The fork's native `security` technology attribute, which groups Threagile's own `waf`/`ids`/`ips`/`hsm` technology types plus the `vault` type and SIEM tooling, because one rule assesses tamper-resistance across every security-control asset type at once. | Extension rule |
| Serialized Object Input, EJB, IIOP, Java RMI | Threagile's native `ejb` technology type and its IIOP/Java RMI protocol values: Java-platform native deserialization mechanisms the built-in Untrusted Deserialization rule targets. | Built-in platform rule |
| Server-Side PDF Generation | An asset performing server-side rendering of HTML/web content into a PDF, which can be abused to make that renderer fetch attacker-chosen URLs or files. | Organization-specific category |
| Service Registry | Threagile's native `service-registry` technology type: a service-discovery registry such as Consul, Eureka, or etcd. | Built-in platform rule |
| Source Code Repository | Threagile's native `sourcecode-repository` technology type: a version-control system (for example, Git), including its full commit history. | Built-in platform rule, Extension rule |
| Spacecraft | The fork's native `space-vehicle` technology attribute: an orbital or similar space vehicle modeled as a technical asset. | Extension rule |
| Synthetic Data Pipeline | Native attribute `ai-synthetic-data-pipeline`: a pipeline that generates synthetic training/test data from real source data. | Extension rule |
| Third-Party Add-On | A plugin or extension published by a third party that runs inside an application with the application's own privileges. | Organization-specific category |
| Third-Party API | An external, vendor-operated API an asset consumes as a client. | Organization-specific category |
| Third-Party Foundation Model API | Tag `ai:third-party-model-api`: a vendor-hosted foundation model API an asset sends requests to. | Organization-specific category |
| Training Dataset Store, Evaluation Dataset Store | Native attribute `ai-dataset-store`: a store holding either the training or evaluation data used to build or score a model. The fork does not distinguish the two roles with separate attributes. | Extension rule |
| Training Pipeline, Fine-Tuning Pipeline | Native attribute `ai-training-pipeline`: the pipeline that trains a model from scratch or fine-tunes an existing one. The fork does not distinguish the two with separate attributes. | Extension rule |
| Vault (Secrets / Key Management) | Threagile's native `vault` technology type: a hardened secrets or cryptographic-key-management store (for example, HashiCorp Vault, Azure Key Vault). | Built-in platform rule, Extension rule |
| VDI Session, Clipboard | A Virtual Desktop Infrastructure session and its clipboard channel: the copy/paste path between a VDI session and the user's local endpoint. | Organization-specific category |
| Vector Store | Native attribute `ai-vector-store`: a database storing vector embeddings for similarity search. | Extension rule |
| Virtual Machine | The asset's native `machine` field set to `virtual`: an IaaS VM such as an Azure VM or EC2 instance. | Extension rule |
| Web Application | Threagile's native `web-application` technology type: a full application serving dynamic content. | Built-in platform rule, Extension rule |
| Webhook Receiver | An asset that accepts incoming webhook callbacks from another system. | Organization-specific category |
| WebSocket | A communication link using the WebSocket protocol for a persistent, bidirectional connection. | Organization-specific category |
| Workload Cloud Service Identity | Tag `mgmt:workload-identity-assigned`: the managed identity, service principal, or service account an asset uses to authenticate to cloud or platform control-plane APIs instead of a human's credential. | Organization-specific category |
| XML Input | Any communication link or asset whose data flow includes XML content: the condition the built-in XXE rule checks. | Built-in platform rule |

## Attributes

| Term | What it is | Location |
|---|---|---|
| Air-Gapped Model Package | Tag `ai:air-gapped-model-delivery`: the model is delivered into a disconnected/air-gapped enclave rather than pulled live from a registry. | Organization-specific category |
| Audit Logging (AU-2) | Audit-record generation assessed specifically against NIST SP 800-53 control AU-2 (Event Logging), and found lacking. | Extension rule |
| Backup Admin Separation (Unconfirmed) | Whether backup administration is confirmed separated from production administration (no shared account, two-person rule in place). | Organization-specific category |
| Backup Key Rotation/Retention Alignment (Unconfirmed) | Whether backup-encryption key rotation is confirmed aligned with the backup retention period, so an old backup does not outlive the key that can decrypt it. | Organization-specific category |
| Backup Storage (No Immutability) | Backup storage with no immutability/retention lock preventing early deletion, or a lock a privileged account can still remove. | Organization-specific category |
| Co-Located Identity Infrastructure | The condition the built-in Missing Identity Provider Isolation rule checks for: an Identity Provider or Identity Store sharing a trust boundary or execution environment with other, less-trusted assets. | Built-in platform rule |
| Container Orchestrator Audit Logging (gap) | The default audit-policy configuration of a Container Platform asset's control plane, found not to capture exec, secret access, and policy decisions. | Extension rule |
| CORS, Framing Policy | An asset's Cross-Origin Resource Sharing configuration and its browser framing/clickjacking protection (for example, `X-Frame-Options`/CSP `frame-ancestors`), found permissive or absent. | Organization-specific category |
| Credential Usage Inventory (Missing) | No inventory exists of which credentials a given system or identity touches, which a rotation after an incident would need to reach completely. | Organization-specific category |
| Cross-Domain Message Queues (No Downgrading Procedure) | A CDS staging queue (see the Low-Side/High-Side Transfer Queue entries above), assessed for whether a verified downgrading procedure governs high-to-low media transfers. | Organization-specific category |
| Custom Code Without Build Infrastructure | The built-in Missing Build Infrastructure rule's own detection condition: custom-written code with no Build Pipeline asset anywhere upstream of it. | Built-in platform rule |
| Data Retention Schedule (Missing) | The absence of a documented, classification-based retention and disposition policy for a data asset. | Extension rule |
| Data Store Audit Logging, Anomaly Detection (gap) | Operation-level audit logging and anomaly detection found not configured on a Datastore asset. | Extension rule |
| Data Stores (Unclassified/Unscanned) | A data asset with no classification label applied and no content-scanning performed against it. | Extension rule |
| Data Stores (Unencrypted at Rest) | The built-in Unencrypted Technical Assets rule's own detection condition: a data store holding sensitive data with no encryption-at-rest configured. | Built-in platform rule |
| Development Asset Paired with a Build Pipeline | Threagile's native concept of a "development" function asset paired with a Build Pipeline asset: the pairing the built-in Unchecked Deployment rule checks for missing SAST/DAST/dependency/container scanning between. | Built-in platform rule |
| DFARS 72-Hour Incident Reporting Procedure (Missing) | No documented procedure or named owner for DFARS clause 252.204-7012's 72-hour DoD cyber-incident reporting deadline. | Organization-specific category |
| External Data Feeds, AI Training Data (No Provenance) | Ingested data from outside the organization's control (an external feed, or AI training data) with no recorded origin or tamper-evident history. | Organization-specific category |
| Forensic Evidence Handling Procedure (Missing) | No documented chain-of-custody procedure for evidence collected during incident response. | Organization-specific category |
| Hardcoded Credentials/Secrets | An asset that authenticates to another asset with a static secret it must hold itself (a connection whose authentication is a password/API key or a client certificate, not an issued token), so the secret risks being embedded in source code, a container image, or configuration rather than retrieved from a Vault at runtime. Vault assets are excluded. | Extension rule |
| High RAA (55%+, 40%+ for data stores) | Threagile's built-in Missing Hardening rule fires on any in-scope asset with RAA ≥ 55%, or ≥ 40% if the asset is a data store or otherwise carries the fork's "high-value target" attribute (for example, identity providers, ERP systems). RAA (Relative Attacker Attractiveness) is explained in full in the Risk Methodology document. | Built-in platform rule |
| Incident Containment Disposition (Undocumented) | No documented, pre-agreed decision on whether an incident triggers automatic isolation or requires human approval first. | Organization-specific category |
| Incident Response Plan (Untested) | A documented IR plan that has never been exercised (no tabletop or live drill). | Organization-specific category |
| Internet-Facing Asset, DNS Record | An internet-facing asset together with a DNS record pointing to it that can outlive the cloud resource it pointed to (a dangling-record / subdomain-takeover risk). | Organization-specific category |
| Internet-Facing Asset, Missing WAF | An asset marked internet-reachable with no Web Application Firewall in its inbound path. | Organization-specific category |
| Key Management Vault (Separation of Duties / Rotation/Escrow / Key Storage/Ownership) | A Vault assessed specifically on separation-of-duties between key use and key administration, on rotation/escrow practice, and on where keys are generated/held. | Extension rule |
| Media Sanitization Gap (Virtual Machines) | A Virtual Machine asset whose storage is not confirmed sanitized per NIST SP 800-88 before retirement or reuse. | Extension rule |
| Missing 2FA on Sensitive Human-Accessed Assets | The built-in Missing Two-Factor Authentication rule's own detection condition: a technical asset reached directly by a human carries highly sensitive data but has no second factor configured. | Built-in platform rule |
| Missing Identity Store | A model-completeness check, not an attacker-exploitable condition: no asset anywhere in the model carries the Identity Provider/Identity Store technology type, so identity-store risks cannot be assessed at all. | Built-in platform rule |
| Missing Vault (Secrets Storage) | The built-in Missing Vault rule's own detection condition: no Vault technology-type asset exists anywhere in the model to hold configuration secrets. | Built-in platform rule |
| Mixed-Target Shared Runtime | A Threagile shared runtime whose running-assets list mixes different sensitivity tiers (frontend, backend, data store) on the same underlying compute. | Built-in platform rule |
| Multi-Tenant Deployment | Threagile's native `multi_tenant` boolean field set true on a technical asset. | Extension rule |
| Network IDS (Missing) | Threagile's native `ids` technology type, assessed as absent on an internet-reachable component. | Organization-specific category |
| Policy Exception: Container Runs as Root | Tag `exception:runs-as-root`: the container executes as UID 0 or with elevated Linux capabilities, requiring an AO waiver. | Organization-specific category |
| Policy Exception: Direct Admin Access | Tag `exception:direct-admin-access`: the VM has SSH/RDP exposed directly rather than routed through a bastion host or JIT access, requiring an AO waiver. | Organization-specific category |
| Policy Exception: EOL Software | Tag `exception:eol-component`: the asset includes a software component that has reached end-of-life and no longer receives security patches, requiring an AO waiver. | Organization-specific category |
| Policy Exception: Internal Cleartext Transit | Tag `exception:cleartext-internal`: the asset transmits or receives data in plaintext over the internal network, requiring an AO waiver. | Organization-specific category |
| Policy Exception: Local Authentication | Tag `exception:local-auth-fallback`: the asset maintains a local credential store that bypasses the enterprise identity provider and mandatory MFA/CAC, requiring an AO (Authorizing Official) waiver. | Organization-specific category |
| Privacy Impact Assessment (Missing) | The absence of a current Privacy Impact Assessment (PIA), the documentation required by the E-Government Act Section 208 wherever PII is handled. | Organization-specific category |
| Public API (No Abuse-Pattern Logging) | A Public API with no logging of enumeration attempts or repeated authorization failures. | Organization-specific category |
| Recovery Objectives RTO/RPO (Undefined) | No validated Recovery Time Objective / Recovery Point Objective defined for the system. | Organization-specific category |
| Released Datasets (No Re-Identification Testing) | A dataset released after de-identification, with no testing performed to confirm individuals cannot be re-identified from it. | Organization-specific category |
| Released Files (No Rights Management) | Files released externally with no persistent access-control or revocation mechanism attached. | Organization-specific category |
| Restore Testing (Unconfirmed) | Whether an actual restoration has been performed from the written backup procedure, as opposed to the procedure only ever being read. | Organization-specific category |
| SaaS Data Export (Unconfirmed) | Whether data held in a SaaS or unsupported vendor service is confirmed exported to organization-controlled storage, independent of the vendor's own continuity. | Organization-specific category |
| Self-Managed Identity Infrastructure | Tag `mgmt:self-managed-identity`: an identity-related asset is a directory, certificate authority, or hybrid-identity-sync service the application team operates itself, rather than inheriting identity from the shared enterprise tenant. | Organization-specific category |
| Self-Managed Network | Tag `mgmt:self-managed-network`: the asset's network segmentation, wireless, or external routing is configured by the application team itself rather than inherited from the shared landing zone. | Organization-specific category |
| Self-Managed Physical Server | Tag `mgmt:self-managed-hardware`: the asset is bare-metal physical hardware (including its BMC/firmware/boot chain) that the application team administers itself. | Organization-specific category |
| Self-Managed Privileged Access | Tag `mgmt:self-managed-pam`: privileged access to the asset is not governed by an enterprise Privileged Access Management / just-in-time program. | Organization-specific category |
| SSO Authorization Server without admin consent governance | An OAuth authorization server configured to let end users grant a third-party application persistent access without administrator review first. | Organization-specific category |
| SSO Token Issuer without device binding | An SSO token issuer whose issued tokens are not cryptographically bound to the requesting device, so a stolen token works from anywhere. | Organization-specific category |
| TLS Termination (Unconfirmed FIPS Validation / Deprecated Versions/Ciphers) | The asset or boundary where TLS is terminated, assessed for whether its cryptographic module is confirmed FIPS-validated, and separately for whether it still allows deprecated TLS versions or weak cipher suites. | Organization-specific category |
| Unencrypted Communication Links | The built-in Unencrypted Communication rule's own detection condition: a communication link carrying sensitive data with no transport encryption. | Built-in platform rule |
| Unsegmented Sensitive Assets (RAA 50%+) | Threagile's built-in Missing Network Segmentation rule fires on in-scope assets with RAA ≥ 50% that share a network segment (no trust boundary in between) with lower-value client/application assets. | Built-in platform rule |
| Vault Network/Execution Isolation Gap | A Vault technology-type asset that shares a network segment or execution environment with other, less-trusted assets, per the built-in Missing Vault Isolation rule. | Built-in platform rule |
| Virtual Machine Disks (Unencrypted) | A Virtual Machine asset's underlying disk storage, found not encrypted (and not confirmed FIPS-validated) at rest. | Extension rule |

## Behaviors

| Term | What it is | Location |
|---|---|---|
| Agent-to-Agent Link | An outgoing communication link from an AI agent orchestrator or multi-agent gateway to another agent orchestrator or multi-agent gateway: one agent handing work to another. | Extension rule |
| AI-to-Datastore Link | An outgoing communication link from an agent orchestrator, tool server, LLM endpoint or RAG pipeline to a datastore-type asset other than a vector store, read-only or not: the model can compose queries against that data. | Extension rule |
| AI Decision Support | Tag `ai:decision-support-output`: an asset's AI-generated output is presented to a human as input to a consequential decision, not just casual low-stakes interaction. | Organization-specific category |
| AI-to-OT Actuation | Tag `ai:ot-adjacent-output`: an asset's AI output has a path to an operational-technology actuator or safety-critical process. | Organization-specific category |
| Authorization Ignoring Propagated User Identity | "Identity propagation" means passing the original end user's identity through every hop of a call chain so each service authorizes per-user rather than trusting the caller's own service identity. This is the built-in rule firing where that propagation is missing, so a compromised upstream component can act as any user. | Built-in platform rule |
| Bulk Data Export (No DLP Inspection) | An export path moving data out of the environment in bulk with no Data Loss Prevention inspection against classification labels. | Organization-specific category |
| Confidential Telemetry Link | An outgoing link from an AI asset to a monitoring or AI observability asset that carries a data asset rated confidential or higher, i.e. prompts, documents or responses sent as telemetry. | Extension rule |
| Content From Outside the Trust Boundary | Content an asset takes in from outside: an outside caller writes into it through a non-read-only incoming link (an external entity, an internet-facing or out-of-scope asset, or a frontend (web application, reverse proxy, WAF, load balancer, client) in a different network boundary, with execution-environment boundaries looked through to the enclosing network boundary as in Threagile's own rules), or the asset pulls (an outgoing read-only link) from an external asset such as a public model hub. Read-only user queries do not count. | Extension rule |
| Bulk Import/Export | A feature of an asset that imports or exports data in bulk rather than one record at a time. | Organization-specific category |
| Business Flow Automation | A valuable multi-step business process (for example, checkout, account creation) exposed through an API without anti-automation controls. | Organization-specific category |
| Cross-Boundary Access to Availability-Critical Assets | The built-in DoS-risky Access rule's own detection condition: a communication link crosses a network trust boundary to reach an asset rated highly on Availability. | Built-in platform rule |
| Cross-Boundary Web Traffic Without a WAF | The built-in Missing WAF rule's own detection condition: web traffic crossing a network trust boundary with no Web Application Firewall present in the path. | Built-in platform rule |
| Deserialization | An asset reconstructing objects from externally-supplied serialized data, independent of the Java-platform-specific mechanisms covered under Serialized Object Input above. | Organization-specific category |
| Direct Cross-Boundary Data Store Access | The built-in Unguarded Direct Datastore Access rule's own detection condition: a data store reached directly across a trust boundary with no application tier guarding it. | Built-in platform rule |
| Dynamic Code/Template Execution | An asset building and executing code, formulas, or templates from input that includes user-supplied content. | Organization-specific category |
| Email Sending | An asset composing and sending outbound email. | Organization-specific category |
| File Upload | A communication link or asset whose data flow includes user-supplied file content. | Built-in platform rule, Organization-specific category |
| Free-Form Prompt Input | Tag `ai:user-prompt-input`: an asset accepts free-form natural-language input directly from end users, fed to an LLM. | Organization-specific category |
| Human Labeling, Human-in-the-Loop Review | Tag `ai:human-labeling`: labelers, annotators, red-teamers or human reviewers see the asset's data, prompts or outputs. | Organization-specific category |
| Internet-Reachable Source Code Repository or Build Pipeline | A Source Code Repository or Build Pipeline asset that is also internet-facing (the native `internet: true` field). | Built-in platform rule |
| Mixed-Sensitivity Context | An AI asset that is multi-tenant, or whose context (data it stores, data callers send in, data it retrieves through outgoing links) holds data rated restricted or higher together with lower-rated data. | Extension rule |
| Outgoing Web Connection | A communication link originating from an asset and going out to another web service: the condition the built-in SSRF rule checks for manipulation of. | Built-in platform rule |
| Output Reaches a Consumer | An AI asset whose output is consumed: any asset that calls it (the caller receives the response), except monitoring, or an outgoing link to something other than model or operational infrastructure (LLM endpoint, model serving, AI gateway, guardrail, observability, monitoring). | Extension rule |
| Push Deployment | The built-in Push instead of Pull Deployment rule's own detection condition: a Build Pipeline asset connects outward to push artifacts onto production targets, rather than those targets pulling from the pipeline. | Built-in platform rule |
| Request From Outside the Trust Boundary | An asset that is internet-facing, or has an incoming link from an outside caller: an external entity, an internet-facing or out-of-scope asset, or a frontend (web application, reverse proxy, WAF, load balancer, client) in a different network boundary, with execution-environment boundaries looked through to the enclosing network boundary as in Threagile's own rules. Internal services calling across boundaries do not count. | Extension rule |
| Security Event Logging, SIEM Forwarding | Whether security-relevant events (failed logins, access denials, rejected input) from an asset are forwarded to a SIEM. | Extension rule |
| Service-Identity Link | An authenticated outgoing link on which an AI agent, tool server or gateway calls under its own service identity (authorization technical-user or none) rather than propagating the end user's identity. | Extension rule |
| Self-Service Password Reset, Account Recovery | An application's own self-serve credential-recovery flow: "forgot password" and account recovery implemented by the app itself rather than delegated to the enterprise IdP. | Organization-specific category |
| Unauthenticated Access to Sensitive/Multi-Tenant Assets | The built-in Missing Authentication rule's own detection condition: a technical asset accepts requests with no authentication step, and is rated above a minimal confidentiality/integrity level or is flagged multi-tenant. | Built-in platform rule |
| Unsecured Agent-to-Agent Link | An agent-to-agent link that crosses a trust boundary, has no authentication, or uses a protocol Threagile does not class as encrypted. | Extension rule |
| Unproxied Internet Access to Sensitive Assets | The built-in Unguarded Access From Internet rule's own detection condition: a sensitive asset is directly reachable from the internet with no reverse-proxy/load-balancer/gateway/WAF in front of it. | Built-in platform rule |
| Vendor Remote Support Access | A standing remote-access path granted to a third-party vendor for support or maintenance of an asset. | Organization-specific category |
| Writable Tool Link | An outgoing link from an AI agent orchestrator or tool server that is not marked read-only and does not go to model or operational infrastructure (LLM endpoint, model serving, AI gateway, guardrail, observability, monitoring): a tool that can change, delete or send data on the asset it reaches. | Extension rule |
| Written From Outside the Trust Boundary | An incoming link that is not read-only (the source writes into the asset) from an outside caller: an external entity, an internet-facing or out-of-scope asset, or a frontend (web application, reverse proxy, WAF, load balancer, client) in a different network boundary, with execution-environment boundaries looked through to the enclosing network boundary as in Threagile's own rules. | Extension rule |
