# Rule Reference

This document gives the full text of every risk rule this framework can raise: what the rule
detects, how it is scored, and how to fix what it finds. It is the reference behind each finding in
a report, which shows only the description, impact, mitigation, and references. The companion
Threat Catalog (threat-catalog.md) lists the same rules with their starting ratings and the
evidence behind them, while the Risk Methodology (risk-methodology.md) defines how every rating is
adjusted.

The rules are grouped by focus area, in the report's order, and sorted by title within each area.
Each entry opens with the rule's ID, its layer, its STRIDE category, and its CWE.

This document is generated from the rules' own sources (libraries 09 and 10, and the fork's Go and
script rules) by `core-policies/build_rule_reference.py`, so it is never edited by hand. After a
change to any rule's text, rerun the script, and `test_rule_reference.py` fails until the two
match.

## Contents

- [Identity](#identity) (26 rules)
- [Device and Infrastructure](#device-and-infrastructure) (18 rules)
- [Network and Environment](#network-and-environment) (28 rules)
- [Application](#application) (39 rules)
- [Artificial Intelligence](#artificial-intelligence) (39 rules)
- [Data](#data) (20 rules)
- [Detection](#detection) (6 rules)
- [Response](#response) (5 rules)
- [Recovery](#recovery) (7 rules)
- [Governance](#governance) (1 rule)

## Identity

### Break-Glass Emergency Access Circular Dependency or Untested Procedure

*`break-glass-circular-dependency-untested`. Custom rule. STRIDE denial of service. CWE-654.*

**Description.** Break-glass emergency access for this self-managed asset has one of two problems:
either (1) it depends on the same primary identity platform that it is meant to provide emergency
access around, or (2) it has never actually been exercised.

**Impact.** If this risk remains unmitigated, the break-glass procedure can fail during the exact
outage or compromise of the primary platform that it was designed for.

**Mitigation.** Ensure that the break-glass credentials for this asset do not depend on the primary
identity platform for storage or retrieval. Additionally, exercise the break-glass procedure on a
recurring schedule.

- Store break-glass credentials in a vault or safe whose access path is independent of the primary
  identity platform being protected against. That way, an outage or compromise of the primary
  platform does not also block emergency access.
- Exercise the actual break-glass procedure, not a tabletop review, on a recurring schedule, and
  update the documented steps with anything the exercise reveals to be missing or outdated.

**Detection logic.** Trace where the break-glass credentials are stored and how they are retrieved,
and confirm that no step depends on the primary identity platform. Then, ask for the date and the
result of the last exercise of the procedure.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact then steps
on the asset's availability rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any self-managed asset whose break-glass access depends on the primary identity platform, or whose
break-glass procedure has not been exercised within the current ATO period.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once two things are confirmed: (1) the break-glass credentials have an access path
independent of the primary identity platform, and (2) the procedure has been exercised within the
current ATO period. Additionally, this finding does not apply if the asset relies on the enterprise
PAM and break-glass program.

**Cheat sheet.** https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access

**References.** NIST SP 800-53 CP-2 (Contingency Plan); NIST SP 800-53 IA-5 (Authenticator
Management)

### Broken Function-Level Authorization (BFLA)

*`broken-function-level-authorization`. Script rule. STRIDE elevation of privilege. CWE-285.*

**Description.** The backend API exposes administrative or privileged function endpoints that rely
on client-supplied role claims or obscurity, rather than on server-side role verification.

**Impact.** If this risk remains unmitigated, a low-privilege authenticated user who discovers an
admin endpoint can invoke privileged functions without triggering an authorization error.

**Mitigation.** Enforce server-side role verification on every API endpoint, including
administrative and internal endpoints, regardless of whether they are documented or discoverable.

- Implement server-side role-based access control (RBAC) on every API endpoint, and never rely on
  client-supplied role claims, obscure URLs, or UI visibility controls as an authorization boundary.
- Apply deny by default, and enforce endpoint-level authorization in a centralized middleware layer
  rather than in individual controller logic.
- Include BFLA test cases in the automated API test suite.

**Detection logic.** Include cross-role endpoint access tests in the automated API test suite.
Additionally, run DAST tools configured to replay requests with downgraded role tokens against every
discovered endpoint. Finally, monitor the API access logs for low-privilege tokens that access
endpoints in administrative URL namespaces.

**Risk assessment.** Likelihood starts at Likely, and impact starts at High. Impact steps on the
highest of the asset's confidentiality, integrity, and availability ratings, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the condition is
confirmed, the finding is High for an API with administrative endpoints. However, the finding rises
to Critical if the administrative endpoints are unauthenticated, or accessible without any privilege
check.

**False positives.** This rule fires on every in-scope request-serving API asset by design, so no
tag suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it
as mitigated once every API endpoint is confirmed to enforce server-side role verification through a
centralized authorization middleware. A service that a vendor runs, such as a managed identity
provider or a hosted model endpoint, gives the program no API code to change. For such an asset,
record the finding as false-positive, with a justification that names the provider's authorization
as the inherited control, or as mitigated where the program's own access configuration, such as its
role assignments, answers it.

**ASVS.** V8 - Authorization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html

**References.** OWASP API Security Top 10 API5:2023; NIST SP 800-53 AC-3 (Access Enforcement) and
AC-6 (Least Privilege)

### Broken Object Property Level Authorization (Mass Assignment)

*`broken-object-property-level-authorization`. Script rule. STRIDE tampering. CWE-915.*

**Description.** The backend API binds request bodies directly to internal models without a
per-field allow-list. Thus, a client can set privileged fields that the UI never exposes, or receive
fields that were never meant to be returned.

**Impact.** If this risk remains unmitigated, a client can escalate privilege by setting a field
that the framework silently accepts, or harvest sensitive fields that an endpoint returns
unintentionally.

**Mitigation.** Enforce an explicit allow-list of client-writable and client-readable properties on
every API endpoint, rather than binding request and response bodies directly to internal models.

- Use explicit request and response DTOs scoped to each endpoint, rather than binding client input
  directly to internal domain or ORM models.
- Maintain an explicit allow-list of which properties a given role may write, and which properties a
  response may include, enforced on the server regardless of what the client sends.
- Include automated test cases that attempt to set privileged or internal fields through the API,
  and verify that they are rejected.

**Detection logic.** Include automated API test cases that submit requests containing internal or
privileged field names that are not in the documented request schema, and verify that the server
ignores or rejects them. Additionally, compare each endpoint's actual JSON response against its
documented response schema in CI.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is High for any API that
binds request bodies directly to internal models without an explicit per-field allow-list. However,
the finding rises to Critical if a privilege-bearing field is client-writable without server-side
filtering.

**False positives.** This rule fires on every in-scope request-serving API asset by design, so no
tag suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it
as mitigated once every endpoint is confirmed to use explicit, per-endpoint request and response
DTOs with a documented, server-enforced allow-list. A service that a vendor runs, such as a managed
identity provider or a hosted model endpoint, gives the program no API code to change. For such an
asset, record the finding as false-positive, with a justification that names the provider's
authorization as the inherited control.

**ASVS.** V15 - Secure Coding and Architecture / V8 - Authorization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html

**References.** OWASP API Security Top 10 API3:2023; NIST SP 800-53 AC-3 (Access Enforcement);
CWE-915

### Broken Object-Level Authorization (BOLA/IDOR)

*`broken-object-level-authorization`. Script rule. STRIDE information disclosure. CWE-639.*

**Description.** The backend API does not verify that an authenticated user may access a specific
object. Thus, the user can read, change, or delete other users' or tenants' records by changing an
identifier in the request.

**Impact.** If this risk remains unmitigated, an authenticated user can access or modify records
outside their own, including other users' or tenants' data, without needing any additional privilege
escalation.

**Mitigation.** Implement and test server-side verification of object ownership on every API
endpoint that operates on a resource by identifier.

- Enforce server-side authorization checks on every data-access operation that accepts an object
  identifier. Specifically, verify that the authenticated principal owns, or has explicit permission
  for, the specific record, not just the resource type.
- Use opaque, non-sequential identifiers (version 4 UUIDs) to eliminate enumeration, and run
  automated BOLA test cases in the CI/CD pipeline.
- Apply attribute-based access control (ABAC) or row-level security at the database layer as a
  defense-in-depth backstop.

**Detection logic.** Include BOLA-specific test cases in the automated API test suite. Specifically,
for each endpoint that accepts a resource ID, verify that a token for user A cannot retrieve or
modify resources owned by user B. Additionally, run DAST tools configured for IDOR detection.
Finally, monitor the API access logs for sequential or enumeration-pattern ID probing.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is High for
any multi-tenant API that operates on CUI records by identifier. However, the finding is Medium for
a single-tenant deployment where every authenticated user is authorized to access every record.

**False positives.** This rule fires on every in-scope request-serving API asset by design, so no
tag suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it
as mitigated once server-side verification of object ownership is confirmed on every endpoint that
accepts a resource identifier. A service that a vendor runs, such as a managed identity provider or
a hosted model endpoint, gives the program no API code to change. For such an asset, record the
finding as false-positive, with a justification that names the provider's authorization as the
inherited control, or as mitigated where the program's own access configuration, such as its role
assignments, answers it.

**ASVS.** V8 - Authorization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html

**References.** OWASP API Security Top 10 API1:2023; NIST SP 800-53 AC-3 (Access Enforcement) and
AC-4 (Information Flow Enforcement)

### Certificate Validation Service Soft-Fail Revocation Checking

*`certificate-validation-soft-fail`. Script rule. STRIDE spoofing. CWE-299.*

**Description.** A certificate-status service (an OCSP responder or a CRL distribution point) can
fail open, treating an unreachable check as not revoked. A revoked or compromised certificate then
keeps authenticating, especially in disconnected (DDIL) conditions, where the responder is most
likely to be unreachable.

**Impact.** If this risk remains unmitigated, an attacker with a revoked or compromised certificate
authenticates whenever the revocation check cannot complete, which is exactly when an attacker who
caused the outage needs it.

**Mitigation.** Configure revocation checking to fail closed, and confirm that every relying system
uses a DoD-approved OCSP or CRL source, consistent with the CAC and PIV authentication requirements.

- Configure every relying party's revocation check to fail closed. In other words, reject the
  authentication attempt when the OCSP responder or the CRL cannot be reached, or does not respond
  in time, rather than treating the absence of a definitive answer as implicit non-revocation.
- Confirm that the revocation source itself is a DoD-approved OCSP or CRL source, as CAC two-factor
  authentication of privileged users requires.
- Where degraded or disconnected (DDIL) operation is a genuine requirement, address it with a
  short-validity cached response signed by the responder, rather than an unconditional fail-open
  default.

**Detection logic.** Audit the relying parties' configuration for fail-open versus fail-closed
behavior when a revocation check times out or is unavailable. Additionally, confirm that the
configured OCSP or CRL source is on the DoD-approved list. Finally, simulate responder
unavailability, and confirm that authentication is rejected rather than silently permitted.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Critical for any
certificate-validation service or relying party that is configured to fail open on an unreachable or
unresponsive revocation check.

**False positives.** This rule fires on every in-scope certificate validation service asset by
design, so no tag suppresses it. Instead, dispose of a confirmed-compliant asset through
risk_tracking, logging it as mitigated once fail-closed behavior and a DoD-approved revocation
source are confirmed.

**ASVS.** V12 - Secure Communication

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html

**References.** CWE-299 (Improper Check for Certificate Revocation); MITRE ATT&CK T1557
(Adversary-in-the-Middle); NIST SP 800-53 IA-5(2) (Public Key-Based Authentication) and SC-17
(Public Key Infrastructure Certificates); DoD Cloud Computing Mission Owner Network Security
Requirements Guide (for the CAC and OCSP revocation requirements)

### Exposed Administrative Interface Without Hardened Access Controls

*`exposed-admin-panel`. Custom rule. STRIDE elevation of privilege. CWE-284.*

**Description.** The asset exposes an administrative interface reachable with standard application
authentication alone, with no added barrier such as an IP restriction or a separate elevated factor.
Server-side role checks on admin functions belong to the broken-function-level-authorization rule.

**Impact.** If this risk remains unmitigated, the compromise of an admin session yields control over
all application data, user accounts, and configuration.

**Mitigation.** Restrict access to the admin interface to an IP-allowlisted management network
segment, and require a separate, elevated authentication factor.

- Restrict access to the admin interface to an approved IP range (the management VNET, the Bastion
  subnet, or the privileged access workstation range), enforced at the NSG or Ingress layer rather
  than only through application-layer RBAC.
- Require a separate, elevated authentication step (for example, step-up MFA or PIV
  re-authentication) for admin access, even for users who are already authenticated to the
  application.
- Serve the admin interface on a separate subdomain or port, so that it can carry its own WAF policy
  and access logging.
- Audit every admin panel access event to a tamper-evident SIEM.

**Detection logic.** Attempt to access known admin URL patterns (/admin, /manage, /console,
/dashboard) with a standard user token, and verify that access is denied with a 403. Next, verify
that the NSG rules restrict the admin endpoint to the approved IP range. Finally, monitor the admin
panel's access logs for access from IP addresses outside the approved management range.

**Risk assessment.** Likelihood starts at Possible, and impact starts at High. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is High for an admin panel that is accessible on the same domain as the
user-facing application without IP restriction. Furthermore, it is Critical if the admin interface
is reachable from the internet with single-factor authentication.

**False positives.** The admin interface is served on a separate, internal-only domain, with
NSG-enforced IP restriction to a privileged access workstation range and a separate MFA step-up
authentication. This must be confirmed in the network architecture documentation.

**ASVS.** V8 - Authorization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html

**References.** NIST SP 800-53 AC-6 (Least Privilege); NIST SP 800-53 AC-17 (Remote Access); DISA
Application Security STIG

### Insecure Password Reset and Credential Recovery

*`insecure-password-reset`. Custom rule. STRIDE spoofing. CWE-640.*

**Description.** The asset's self-service password reset flow has at least one of three weaknesses:
(1) predictable or reusable reset tokens, (2) excessive token lifetimes, or (3) responses that
reveal whether an email address is registered.

**Impact.** If this risk remains unmitigated, an attacker can take over accounts without knowing the
current password. Furthermore, an attacker can enumerate valid accounts to target with further
attacks.

**Mitigation.** Use cryptographically random tokens with a short expiry, and enforce single-use
invalidation. Additionally, derive reset URLs from a configured base URL only.

- Generate password reset tokens with a cryptographically secure random number generator that
  provides at least 128 bits of entropy.
- Invalidate each token immediately on first use, and set its expiry to 15 minutes or less.
- To prevent enumeration, return identical responses for registered and unregistered addresses, and
  keep the timing consistent by running a dummy hash operation for unregistered addresses.
- Derive the reset link's base URL from a hardcoded configuration value, never from the HTTP Host or
  X-Forwarded-Host header.
- Require re-authentication through MFA after a password reset before the user can access sensitive
  functionality.

**Detection logic.** Request several password resets for the same account in rapid succession, and
verify that only the most recently issued token is valid. Next, verify that a used token cannot be
reused. To test for host header injection, send a reset request with a modified Host header and
verify that the reset email contains the configured base URL rather than the injected host. Finally,
test for account enumeration by comparing the response time and body for registered and unregistered
addresses.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for a
custom-implemented reset flow. However, it is Medium for a reset flow built on a maintained
authentication framework, where the library handles token generation and invalidation.

**False positives.** Credential recovery is fully delegated to the enterprise IdP (for example,
Entra ID self-service password reset), and the application neither issues nor validates its own
reset tokens.

**ASVS.** V6 - Authentication

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html

**References.** NIST SP 800-63B (Digital Identity Guidelines); OWASP Forgot Password Cheat Sheet;
NIST SP 800-53 IA-5 (Authenticator Management)

### Insecure Session Management

*`insecure-session-management`. Script rule. STRIDE spoofing. CWE-1462.*

**Description.** This web application issues session tokens, whose protection depends on secure
handling: the Secure and HttpOnly flags, bounded lifetimes, and re-authentication before sensitive
actions.

**Impact.** If this risk remains unmitigated, a stolen or fixated session token grants an attacker
authenticated access to the application for as long as the token remains valid.

**Mitigation.** Enforce the Secure and HttpOnly cookie flags, implement absolute and idle session
timeouts, and rotate session tokens on authentication events.

- Set the Secure and HttpOnly flags on every session cookie, and set SameSite=Strict or SameSite=Lax
  to mitigate CSRF.
- Implement both an absolute session timeout and an idle timeout.
- Rotate session tokens immediately after a successful authentication and after any privilege
  escalation.
- Require re-authentication for sensitive operations.

**Detection logic.** Run DAST tools with session management checks against every login and
authenticated endpoint, and check the Set-Cookie response headers for the Secure, HttpOnly, and
SameSite attributes. Additionally, monitor the authentication logs for sessions that exceed the
configured absolute timeout.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Medium. However, the
finding rises to High if session tokens have no expiry or are transmitted over HTTP, or if
administrator sessions are affected.

**False positives.** This rule fires on every in-scope asset whose technology serves a web
application (a web application, web server, application server, CMS, ERP, report engine, or identity
provider), since those are the assets that issue sessions, so no tag suppresses it. Instead, dispose
of a confirmed-compliant asset through risk_tracking, logging it as mitigated once the session
management configuration is confirmed to enforce the Secure, HttpOnly, and SameSite flags, idle and
absolute timeouts, and token rotation on authentication events.

**ASVS.** V7 - Session Management

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html

**References.** NIST SP 800-53 AC-12 (Session Termination); DISA Application Security and
Development STIG (APSC-DV-001460 and APSC-DV-001480); OWASP ASVS V3

### Missing Authentication

*`missing-authentication`. Built-in rule. STRIDE elevation of privilege. CWE-306.*

**Description.** A flow into this asset carries sensitive data, or the asset is multi-tenant, yet
the flow has no authentication. Thus, the asset accepts requests from anything that can reach it, as
with internal services behind a firewall, management endpoints that ship open, or backends that
trust a gateway.

**Impact.** If this risk remains unmitigated, any attacker who reaches the endpoint (from the
internet, a compromised neighbor, or an SSRF flaw elsewhere) can read and change its sensitive data
with no identity attached. Those actions are also unattributable, which defeats audit requirements.

**Mitigation.** Require every request to this asset to carry a verified identity: enterprise
identity provider authentication for users, and mutual TLS or short-lived workload identity tokens
for services.

- Authenticate every interface of this asset rather than relying on network location.
- For users, integrate with the enterprise identity provider over OIDC or SAML, with DoD CAC/PIV or
  another phishing-resistant authenticator.
- For services, use mutual TLS or short-lived workload identity tokens (such as managed identities
  or SPIFFE), validated on every request for signature, issuer, audience, and expiry, rather than
  long-lived shared API keys.
- Enforce authentication with a default-deny filter at the framework or gateway, so new endpoints
  are protected unless explicitly marked public, and review every public exception.
- Disable or authenticate management, metrics, and debug endpoints that ship unauthenticated (such
  as Spring Boot Actuator or database admin consoles).

**Detection logic.** Enumerate every listening endpoint of the asset (from service definitions,
ingress routes, OpenAPI specs, and port scans from a neighboring subnet), and call each one without
credentials, expecting an HTTP 401 or 403, or a TLS handshake failure for mTLS. Specifically, probe
the default management paths (/actuator, /metrics, /_cat, /debug, and /admin). Additionally, review
the service mesh's PeerAuthentication and AuthorizationPolicy for STRICT mode, and run SAST for
route handlers that lack authentication decorators or middleware. Finally, alert on successful
requests in the access logs that have no authenticated principal.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
highest rating of the data on the unauthenticated link, or of the target asset when the link carries
no data, moving one level up for a rating of Confidential/Critical or above and one level down for
Internal/Operational or below. Additionally, likelihood moves one level with the asset's
attractiveness (RAA) and internet exposure. The rule excludes monitoring, IDS, and IPS callers, data
stores as callers, process-local links, and load balancers, reverse proxies, WAFs, IDS/IPS, private
endpoints, and service registries. Treat any unauthenticated path to CUI as High.

**False positives.** Where authentication genuinely occurs but was not modeled (for example, mutual
TLS enforced by a service mesh), fix the model rather than accepting the finding. However, assets
that serve only intentionally public, non-sensitive content can be treated as false positives after
review.

**ASVS.** V6 - Authentication

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html

**References.** CWE-306 (Missing Authentication for Critical Function); CWE-287 (Improper
Authentication); MITRE ATT&CK T1190 (Exploit Public-Facing Application); OWASP Top 10:2025 A07
(Authentication Failures); OWASP API Security Top 10:2023 API2 (Broken Authentication); NIST SP
800-53 IA-2, IA-9

### Missing Identity Propagation

*`missing-identity-propagation`. Built-in rule. STRIDE elevation of privilege. CWE-284.*

**Description.** This service processes end-user data and receives authenticated requests from
another component, in scope or out of scope, but the flow is not authorized by the originating
user's identity. Thus, the backend trusts the calling service and acts on whatever user or object
identifiers it supplies, so authorization exists only at the edge.

**Impact.** If this risk remains unmitigated, an attacker who compromises any upstream component can
call this backend directly and read or change any user's records. A single-component compromise
becomes a multi-tenant breach, and the audit records attribute it all to the service account.

**Mitigation.** Propagate the end user's verified identity to this backend asset in a signed token,
and enforce object- and function-level authorization against that identity on every request.

- Pass the end user's identity downstream as a signed, audience-restricted token (an OAuth access
  token, an RFC 8693 token-exchange or on-behalf-of token, or a signed internal JWT), instead of a
  service-account call with no user context.
- In this asset, validate each token's signature, issuer, audience, and expiry, and authorize each
  operation against the user's entitlements and object ownership, so a compromised upstream
  component cannot reach other users' records.
- Never accept user identifiers from unsigned headers or request bodies.
- Where a technical identity is unavoidable (batch jobs or DevOps flows), use a least-privilege
  identity per caller, and log the originating user or job for audit.

**Detection logic.** Trace a user request end to end, and confirm that the backend receives a signed
user token and validates it, inspecting the headers at the backend rather than at the gateway. Next,
with a valid service-to-service credential but no user token, or with a token for user A, request
user B's objects from the backend directly, and confirm that the request is denied. Additionally,
review the backend code for authorization decisions based on unsigned headers such as X-User-Id.
Finally, check that the backend's audit logs record the end-user principal.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
highest of the asset's own confidentiality, integrity, and availability ratings, moving one level up
for a rating of Confidential/Critical or above and one level down for Internal/Operational or below.
Additionally, likelihood moves one level with the asset's attractiveness (RAA) and internet
exposure. Raise the finding for multi-tenant backends that hold data from multiple organizations or
classifications.

**False positives.** Two cases can be treated as false positives after review: (1) flows where the
end-user token is in fact forwarded and validated, in which case the model's authorization field
should be fixed to end-user-identity-propagation, and (2) assets that serve no user-linked data or
functions.

**ASVS.** V8 - Authorization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html

**References.** CWE-639 (Authorization Bypass Through User-Controlled Key); CWE-285 (Improper
Authorization); OWASP API Security Top 10:2023 API1 (Broken Object Level Authorization), API5
(Broken Function Level Authorization); OWASP Top 10:2025 A01 (Broken Access Control); NIST SP 800-53
AC-3; NIST SP 800-207 (Zero Trust Architecture)

### Missing Identity Provider Isolation

*`missing-identity-provider-isolation`. Built-in rule. STRIDE elevation of privilege. CWE-1008.*

**Description.** An identity provider or its identity store shares a network segment with
non-identity assets, with no network trust boundary between them, and the risk is greatest when they
also share an execution environment. Identity providers hold the signing keys and credential stores
that every other component trusts.

**Impact.** If this risk remains unmitigated, compromising any co-located asset gives a direct path
to the identity tier. From there, an attacker can dump credential hashes, forge tokens or SAML
assertions for any user (Golden SAML), or add persistent federation trusts, which compromises every
relying system.

**Mitigation.** Place the identity provider and its identity stores in a dedicated network segment
that admits only their required authentication flows, and administer them as Tier-0 assets.

- Move the identity provider and its store into their own segment with a default-deny policy that
  admits only the required authentication protocols and sources (such as HTTPS from the ingress
  tier, and LDAPS from the identity provider to its store).
- Do not co-host the identity provider or its store with any non-identity workload on the same
  server, database instance, node pool, or VM.
- Restrict administration to privileged access workstations through a bastion or just-in-time access
  path.
- Treat token-signing keys and the identity database as Tier-0. Keep signing keys in an HSM-backed
  vault, and alert on any change to federation trusts, signing certificates, or application
  credentials.

**Detection logic.** Map the identity provider and its store to their subnets, VNets or VPCs,
clusters, and hosts, and list every other asset in those segments. Then, review the NSG, firewall,
and NetworkPolicy rules to confirm that only the required authentication flows are admitted, and
that non-identity workloads cannot reach the identity store directly. Test this with a connection
attempt from a neighboring workload. Additionally, confirm that the signing keys reside in an
HSM-backed vault. Finally, alert on changes to federation trusts, token-signing certificates, and
new application credentials in the identity provider's audit log.

**Risk assessment.** Likelihood starts at Possible, one level higher when another asset shares the
identity asset's execution environment, and impact starts at Medium. Impact steps on the highest of
the identity asset's own ratings, moving one level up for a rating of Confidential/Critical or above
and one level down for Internal/Operational or below. Additionally, likelihood moves one level with
the asset's attractiveness (RAA) and internet exposure.

**False positives.** Two cases can be treated as false positives after review: (1) segments in which
every co-resident asset is hardened, monitored, and administered to the Tier-0 standard as if it
were itself an identity provider, and (2) a managed cloud identity service (such as Entra ID or IAM
Identity Center) whose isolation is an inherited provider control and that is merely modeled in a
shared boundary.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Network_Segmentation_Cheat_Sheet.html

**References.** CWE-653 (Improper Isolation or Compartmentalization); MITRE ATT&CK T1556 (Modify
Authentication Process); MITRE ATT&CK T1606.002 (Forge Web Credentials: SAML Tokens); MITRE ATT&CK
T1003 (OS Credential Dumping); NIST SP 800-53 SC-7, AC-6; NIST SP 800-207

### Missing Identity Store

*`missing-identity-store`. Built-in rule. STRIDE spoofing. CWE-287.*

**Description.** The model contains flows authorized by end-user identity, but no identity store or
identity provider that authenticates those users and issues their credentials, in scope or out of
scope. This is a gap in the model's completeness, not proof that identity is insecure.

**Impact.** If this risk remains unmitigated, the risks to the component that issues every trusted
identity (credential storage, MFA, signing keys, and federation) are never evaluated. The
authorization package also cannot show where the identification and authentication controls are
implemented or inherited.

**Mitigation.** Add the identity provider and identity store that authenticate this system's users
to the threat model, with their data flows to every asset that authorizes by end-user identity.

- Model the identity provider (for example Entra ID, Keycloak, Okta) and its identity store
  (directory or user database) as technical assets, as out-of-scope assets if an enterprise identity
  team operates them, with the authentication and token-validation communication links to every
  asset that authorizes requests by end-user identity. Without them, risks to the component that
  issues every credential this system trusts (identity provider isolation, missing MFA, credential
  storage, federation trust tampering) cannot be evaluated.
- Record whether the identity service is inherited from an enterprise authorization package or
  operated by this system, since that determines which controls this system must implement itself.

**Detection logic.** Check whether the model contains any asset with the identity-provider,
identity-store-ldap, or identity-store-database technology, and compare that against the
communication links with the end-user-identity-propagation authorization. Then, confirm which
identity provider actually authenticates users, using the application team, the OIDC or SAML
configuration (issuer URLs and metadata endpoints), and the application settings. Finally, add that
identity provider to the model.

**Risk assessment.** Likelihood starts at a flat Unlikely, and impact starts at a flat Low. This is
a whole-model check, so the finding belongs to the system rather than to any one asset, and no
asset's ratings or attractiveness move the score.

**False positives.** Models that offer only public, unauthenticated data or services can be treated
as false positives after review. However, where an enterprise identity service is inherited, model
it as an out-of-scope asset rather than accepting the finding.

**ASVS.** V6 - Authentication

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html

**References.** NIST SP 800-53 IA-2, IA-5, PL-8; NIST SP 800-63-3 (Digital Identity Guidelines); DoD
ICAM Reference Design

### Missing Token Binding on Session and Refresh Tokens

*`missing-token-binding`. Custom rule. STRIDE spoofing. CWE-294.*

**Description.** This asset issues session or refresh tokens as bearer artifacts, which means
whoever holds a token can use it. In other words, the asset does not bind its tokens to the client
that obtained them through proof-of-possession.

**Impact.** If this risk remains unmitigated, a captured token can be replayed from any host with no
further credential. Thus, it defeats even phishing-resistant authentication performed before the
token was stolen.

**Mitigation.** Bind session and refresh tokens to the issuing client with DPoP or mutual TLS, so
that a captured token cannot be replayed from a different host.

- Implement OAuth 2.0 Demonstrating Proof of Possession (DPoP) or mutual TLS client certificate
  binding for session and refresh tokens. This allows the resource server to verify that the client
  presenting a token is the same client it was issued to.
- Reject any syntactically valid token that is presented without the matching proof of possession.
- Where the identity provider does not yet support proof-of-possession tokens, document this as a
  known gap rather than leaving bearer-token safety as an unstated assumption.

**Detection logic.** Capture an access token and a refresh token from a legitimate session, and
replay each from a different host. A token that is accepted there is not bound to its client.
Additionally, review the authorization server configuration for DPoP or mutual TLS sender
constraints.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical
for any asset issuing bearer session or refresh tokens with no proof-of-possession binding. This
applies particularly where the asset also enforces phishing-resistant primary authentication, which
a bearer-token replay would otherwise bypass.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that its session and refresh tokens are bound to the issuing client
through DPoP or mutual TLS.

**ASVS.** V10 - OAuth and OIDC

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html

**References.** RFC 9449 (OAuth 2.0 Demonstrating Proof of Possession); NIST SP 800-63B (Digital
Identity Guidelines, Authenticator Assurance Level requirements); NIST SP 800-53 SC-23 (Session
Authenticity)

### Missing Two-Factor Authentication (2FA)

*`missing-authentication-second-factor`. Built-in rule. STRIDE elevation of privilege. CWE-308.*

**Description.** Human users reach this asset, which handles highly sensitive data, through a flow
authenticated by a single factor, traced back through non-authenticating hops such as proxies to the
originating client. Phishing, password reuse, credential stuffing, and password spraying all defeat
single-factor authentication at low cost.

**Impact.** If this risk remains unmitigated, one stolen or guessed password gives an attacker a
fully authenticated session with that user's access. For federal and DoD systems, password-only
access to sensitive systems does not comply with OMB M-22-09 or the DoD CAC requirements, and it
blocks authorization.

**Mitigation.** Require phishing-resistant multi-factor authentication (CAC/PIV or FIDO2) for every
human session reaching this asset, enforced centrally at the identity provider.

- Enforce MFA at the identity provider through a conditional-access or authentication policy scoped
  to this application, so it cannot be bypassed through an alternate login path.
- In DoD environments use CAC/PIV certificate-based authentication. Elsewhere use FIDO2/WebAuthn
  security keys or platform authenticators meeting NIST SP 800-63B AAL3, or at minimum AAL2.
- Do not accept SMS or voice one-time codes, and do not use push approval without number matching,
  which is vulnerable to MFA-fatigue attacks.
- Require step-up re-authentication for privileged or high-impact operations.
- Disable legacy protocols that cannot carry a second factor (basic authentication, NTLM, legacy
  mail protocols), and protect break-glass accounts with hardware keys, alerting on every use, and
  periodic review.

**Detection logic.** Review the identity provider's conditional-access or authentication policies
scoped to this application for an MFA requirement that excludes no users, groups, locations, or
legacy-protocol clients. Then, attempt to sign in with a test account from an unregistered device,
and confirm that a second factor is demanded. Additionally, query the sign-in logs (the Entra ID
sign-in logs or the Okta System Log) for successful single-factor authentications to this
application. Finally, verify that legacy authentication protocols are blocked.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
highest rating of the data on the human-facing link, moving one level up for a rating of
Confidential/Critical or above and one level down for Internal/Operational or below. Additionally,
likelihood moves one level with the asset's attractiveness (RAA) and internet exposure. Raise the
finding to High for internet-reachable administrative or privileged access, and for any access path
that accepts only phishable factors (SMS, voice, or push without number matching).

**False positives.** Some access paths enforce MFA upstream, through the identity provider's
conditional-access policy for every user and session, while the model simply does not flag the flow
as two-factor. Correct the model for those paths, and close the finding once the policy is verified.
Additionally, assets that do not handle user-linked data or functionality may also be false
positives after review.

**ASVS.** V6 - Authentication

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html

**References.** CWE-308 (Use of Single-factor Authentication); MITRE ATT&CK T1078 (Valid Accounts);
MITRE ATT&CK T1110 (Brute Force); MITRE ATT&CK T1621 (Multi-Factor Authentication Request
Generation); OWASP Top 10:2025 A07 (Authentication Failures); NIST SP 800-63B; NIST SP 800-53
IA-2(1), IA-2(2); OMB M-22-09

### Multi-Tenant Data Isolation Failure

*`multi-tenant-data-isolation`. Script rule. STRIDE information disclosure. CWE-668.*

**Description.** The asset's own code serves multiple organizational tenants from a shared
deployment, without sufficient isolation in its database queries, caching, or background job
processing.

**Impact.** If this risk remains unmitigated, an authorization failure that would expose one user's
data in a single-tenant system instead exposes an entire tenant's data to another tenant's users.

**Mitigation.** Enforce the tenant context in every database query and cache key, and test
cross-tenant isolation on every data-access endpoint.

- Enforce the tenant ID as a mandatory filter in every database query, at the ORM or repository
  layer.
- Implement row-level security at the database layer as a defense-in-depth backstop, and include the
  tenant context in every cache key.
- Validate the tenant context in background job processors when jobs are dequeued, not only when
  they are enqueued.
- Use opaque, non-sequential tenant identifiers.

**Detection logic.** Run cross-tenant access tests in the automated test suite. Specifically, obtain
authenticated tokens for two distinct tenants, and verify that tenant A's token cannot access any
resource that tenant B owns. Additionally, verify that the tenant ID appears in the generated
database query logs. Finally, test the cache isolation.

**Risk assessment.** Likelihood starts at Possible, and impact starts at High. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is Critical
for multi-tenant systems that handle CUI. Furthermore, the severity of an individual isolation
failure is at least one level higher than that of an equivalent single-tenant finding.

**False positives.** This rule fires only on an asset that is both multi_tenant and
custom_developed_parts, since tenant isolation in queries, caching, and jobs is code that the
application team writes. A managed service that the provider shares among its customers is not
multi_tenant in this sense. Additionally, the finding does not apply when each tenant's data is
stored in a completely isolated database schema or database instance, with no shared tables, which
is physical isolation rather than logical isolation through tenant ID filtering. In that case,
dispose of the asset's finding through risk_tracking rather than a tag, logging it as mitigated once
physical, or verified logical, tenant isolation is confirmed across database queries, caching, and
background job processing.

**ASVS.** V8 - Authorization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html

**References.** NIST SP 800-53 AC-3 (Access Enforcement) and AC-4 (Information Flow Enforcement);
DoD Cloud Multi-Tenant Security Requirements

### OAuth 2.0 and OIDC Implementation Vulnerabilities

*`oauth-oidc-vulnerabilities`. Custom rule. STRIDE spoofing. CWE-287.*

**Description.** The asset issues or validates OAuth 2.0/OIDC tokens with implementation weaknesses,
such as unvalidated redirect URIs, a missing or unchecked state parameter, or improper handling of
the JWT signature algorithm.

**Impact.** If this risk remains unmitigated, an attacker can intercept authorization codes, replay
tokens, or forge arbitrary tokens to gain authenticated access as another user.

**Mitigation.** Audit four areas of the authorization flow, namely redirect_uri validation on the
callback, state parameter enforcement, token audience validation, and JWT algorithm handling.

- Enforce exact-match redirect_uri validation, with no wildcards and no partial path matches.
- Require and validate the state parameter on all authorization responses to prevent CSRF.
- Use the authorization code flow with PKCE for all clients, and never use the implicit flow.
- On every token verification, validate the JWT audience (aud) claim against the expected service
  identifier.
- Specify the expected algorithm explicitly in JWT validation, and never accept alg:none or derive
  the algorithm from the token header.
- Use short-lived access tokens (15 minutes or less) with refresh token rotation.

**Detection logic.** Run OAuth-specific DAST tests (for example, the OWASP ZAP OAuth scanner or the
Burp Suite OAuth extension) against all authorization endpoints. Then, verify redirect_uri
enforcement by attempting to register and use variant URIs. Additionally, test JWT validation by
submitting tokens with alg:none and with algorithm-confused signatures. Finally, monitor the
authorization server's logs for redirect_uri mismatch attempts.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
an asset acting as an authorization server or as custom token validation middleware. However, it is
Medium for an asset that is a pure OIDC relying party consuming tokens from a well-configured
upstream IdP.

**False positives.** The asset delegates all OAuth/OIDC handling to a hardened upstream IdP (for
example, Entra ID or Okta) and has no custom token issuance or validation logic. In other words, the
asset only consumes identity assertions that have already been validated.

**ASVS.** V10 - OAuth and OIDC

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html

**References.** OWASP OAuth 2.0 Security Best Current Practice (draft-ietf-oauth-security-topics);
NIST SP 800-63C (Federation and Assertions); DoD ICAM Reference Design

### OAuth Illicit Consent Grant via Malicious Application Registration

*`oauth-illicit-consent-grant`. Custom rule. STRIDE spoofing. CWE-285.*

**Description.** This asset's OAuth authorization server allows a user to grant a third-party
application delegated API access without an admin-consent gate or a scope review.

**Impact.** If this risk remains unmitigated, an attacker can register a malicious application and
phish a user into granting it persistent API access. Furthermore, that access survives a password
reset.

**Mitigation.** Require administrator consent for any application that requests high-privilege
delegated scopes. Additionally, block user self-service consent grants to unverified or newly
registered applications.

- Configure the authorization server or IdP to require administrator review and consent for
  applications that request high-privilege scopes (for example, mail read and send, files, or
  directory data), rather than letting individual users consent for themselves.
- Where the platform supports it, restrict user self-service consent to a curated allow-list of
  verified publishers.
- Monitor and alert on new OAuth application registrations and consent grants, particularly
  broad-scope grants to newly registered or unverified applications.
- Review consent grants periodically and revoke those for applications no longer in active use.

**Detection logic.** Review the tenant or authorization server consent settings to confirm whether a
user can consent to applications from unverified publishers. Then, list the existing delegated
grants and flag any high-privilege scope held by an application that no administrator approved.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical
for any authorization server or IdP that permits unrestricted user self-service consent to
high-privilege scopes with no administrator review.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once two things are confirmed: (1) high-privilege scope requests require administrator
consent, and (2) user self-service consent is restricted to a verified-publisher allow-list.

**ASVS.** V10 - OAuth and OIDC

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html

**References.** NIST SP 800-53 AC-3 (Access Enforcement); MITRE ATT&CK T1550.001 (Application Access
Token); Microsoft/industry guidance on illicit consent grant attacks

### Over-Privileged Workload Identity and Cloud Control-Plane Pivot

*`overprivileged-workload-identity`. Custom rule. STRIDE elevation of privilege. CWE-250.*

**Description.** This asset's managed identity, service principal, or service account is
over-privileged in one of two ways. First, it holds roles wider than its function needs, such as
Contributor or Owner at a broad scope. Second, its token is reachable through the metadata service
or an automounted token.

**Impact.** If this risk remains unmitigated, compromising the workload turns directly into
control-plane access. The attacker can create credentials, assign roles, or read every vault and
store the identity reaches, whether or not the application was the target.

**Mitigation.** Scope this workload identity's role assignments to only the specific resources and
actions its function requires. Then, confirm that its credential or token endpoint is not reachable
from code outside this asset's own trust boundary.

- Replace broad subscription- or resource-group-scoped role assignments (Contributor, Owner, or
  wildcard data-plane roles) with custom roles scoped to the exact resources and actions that this
  workload actually needs.
- Where the platform supports it, prefer workload-identity federation over a long-lived
  service-principal secret.
- Restrict access to the cloud instance metadata service (IMDS), or to the automounted Kubernetes
  service-account token, to the specific code paths that need it. It should not be reachable from
  general request-handling code (for example, through an unpatched SSRF path) or from every pod in a
  namespace by default.
- Review the identity's actual role usage against its assignments periodically, and remove unused
  grants.

**Detection logic.** Audit the identity's actual role assignments against its documented function,
and flag any subscription-scoped, resource-group-scoped, or wildcard data-plane role. Additionally,
review the network and code paths that could reach the instance metadata service, or an automounted
service-account token, from outside this asset's own trust boundary.

**Risk assessment.** Likelihood starts at Likely, and impact starts at High. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is Critical for any workload identity that holds subscription-wide,
resource-group-wide, or wildcard data-plane roles with no documented least-privilege review. The
same applies to one whose credential endpoint is reachable from code outside its own trust boundary.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once two things are confirmed: (1) its role assignments are scoped to only the specific
resources and actions its function requires, with no subscription-wide, resource-group-wide, or
wildcard data-plane roles, and (2) its credential or token endpoint is not reachable from code
outside this asset's own trust boundary.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html

**References.** NIST SP 800-53 AC-6 (Least Privilege); MITRE ATT&CK T1078.004, T1098.001, T1098.003,
T1552.005, T1548.005

### Policy Exception: Local Authentication

*`policy-exception-local-auth`. Custom rule. STRIDE spoofing. CWE-308.*

**Description.** This application keeps a local credential store, such as a vendor break-glass
account, that bypasses the enterprise identity provider, so conditional access, central
deprovisioning, and session controls do not apply to it. Missing MFA on it is a separate finding.

**Impact.** If this risk remains unmitigated, the local store becomes a backdoor that an attacker
can brute-force or credential-stuff outside enterprise conditional access. Additionally, an account
removed from the identity provider can still sign in here.

**Mitigation.** Ensure that a formal AO risk acceptance is on file.

- The local account must have a complex, vault-generated password that is rotated every 30 days.
- IP restrictions must limit access to the login endpoint.

**Detection logic.** Ask the system owner for the signed AO risk acceptance that covers local
authentication on this asset, and check its scope and expiry date. Then, compare the local accounts
on the asset with those the acceptance names, and confirm that their credentials rotate in the vault
every 30 days and that the login endpoint is restricted by source IP.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is a High
risk of unauthorized access.

**False positives.** None, since this is an explicit policy waiver.

**ASVS.** V6 - Authentication

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html

**References.** DoD Identity, Credential, and Access Management (ICAM)

### Privileged Session Credential Disclosure Without Vaulting or Brokering

*`privileged-session-credential-disclosure`. Custom rule. STRIDE elevation of privilege. CWE-522.*

**Description.** Shared administrative credentials for this self-managed asset are disclosed
directly to administrators. They are not checked out from a vault and brokered through a session
that never reveals the secret.

**Impact.** If this risk remains unmitigated, a disclosed shared credential can be retained or
reused outside any brokered session. Furthermore, rotating it after personnel turnover requires
identifying every system it was ever used against.

**Mitigation.** Broker administrative access to shared credentials through a session that checks out
and rotates the secret without disclosing it to the human operator.

- Route administrative access to shared credentials (for example, appliance, hypervisor, database
  engine, or out-of-band controller logins) through a privileged access management broker. The
  broker checks out the credential for the duration of the session, rotates it after use, and never
  displays the underlying secret to the operator.
- Where brokering is not yet available for a given asset class, document direct credential
  disclosure as a known gap with a compensating control, such as individual named accounts where the
  platform supports them, rather than leaving it as an unstated assumption.

**Detection logic.** Review how administrators obtain shared credentials for this asset, and confirm
whether the privileged access tool injects the secret into the session or shows it to the operator.
Then, check whether the secret is rotated after each checkout.

**Risk assessment.** Likelihood starts at Likely, and impact starts at High. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is High for any self-managed asset where shared administrative credentials
are disclosed directly rather than brokered through a vaulted session.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that administrative access to shared credentials is brokered through
a vaulted session with no direct disclosure. Additionally, this finding does not apply if privileged
access to this asset is governed by the enterprise PAM program.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html

**References.** NIST SP 800-53 IA-5 (Authenticator Management); NIST SP 800-53 AC-6 (Least
Privilege)

### SAML Assertion Vulnerabilities

*`saml-assertion-vulnerabilities`. Custom rule. STRIDE spoofing. CWE-347.*

**Description.** The asset processes SAML assertions from an external identity provider with
XML-parsing weaknesses. These weaknesses can allow a submitted assertion to be altered, replayed, or
misattributed to a different user.

**Impact.** If this risk remains unmitigated, an attacker can forge or replay a SAML assertion to
authenticate as any user, including administrators, without valid credentials.

**Mitigation.** Use a hardened SAML library with XML Signature Wrapping (XSW) protection, validate
every assertion constraint, and disable XXE in the XML parser.

- Use a well-maintained SAML library that provides XSW protection (for example, python3-saml,
  OneLogin SAML, or Spring Security SAML with the XSW patches applied).
- Disable XXE and DTD processing in the XML parser used for SAML documents.
- Validate every assertion constraint, namely the NotBefore and NotOnOrAfter timestamps, the
  Recipient URL, the AudienceRestriction, and InResponseTo (for replay prevention).
- Before using the NameID value as a username, sanitize it by stripping XML comments and normalizing
  whitespace.
- Log every SAML assertion processing event, including validation failures.

**Detection logic.** Test for XSW vulnerabilities with SAMLRaider (a Burp Suite extension) against
every SAML assertion endpoint. Additionally, test for XXE by injecting a DOCTYPE declaration into a
SAML request and monitoring for outbound DNS or HTTP requests. Finally, verify that the asset
rejects assertions with an invalid Recipient, an expired timestamp, or a mismatched
AudienceRestriction.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at High. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for a
custom or lightly maintained SAML SP implementation. However, it is Medium for a well-maintained
SAML library implementation where XSW protection and constraint validation have been verified.

**False positives.** SAML processing is fully delegated to a hardened platform IdP integration (for
example, an Azure AD SAML app with no custom assertion processing code), so the application does not
parse or validate SAML XML directly.

**ASVS.** V6 - Authentication

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html

**References.** OWASP SAML Security Cheat Sheet; NIST SP 800-63C (Federation); DoD ICAM Reference
Design; CVE-2017-11427 (SAML comment injection)

### Self-Managed Certificate Authority Template Privilege Escalation

*`self-managed-ca-template-escalation`. Custom rule. STRIDE spoofing. CWE-269.*

**Description.** This asset relies on a self-managed certificate authority with an enrollment
template that lets a low-privileged requester supply its own subject name.

**Impact.** If this risk remains unmitigated, a low-privileged requester can obtain a certificate
that asserts a privileged identity. Thus, the requester bypasses authentication for every system
that trusts this CA.

**Mitigation.** Audit every certificate template on this CA for enrollee control of the subject
name. Then, remove or restrict any template that lets a low-privileged requester specify a
privileged subject name.

- Review the permissions on every enrollment template, as well as the CA's
  `EDITF_ATTRIBUTESUBJECTALTNAME2` flag, for enrollee-suppliable subject names.
- Restrict enrollment on any template that combines three properties: (1) enrollment rights for a
  broad principal group (for example, Domain Users), (2) the client authentication EKU, and (3) an
  enrollee-suppliable subject name.
- Require manager approval or issuance-policy-gated enrollment for any template that can produce a
  certificate usable for authentication as a privileged identity.

**Detection logic.** Enumerate the certificate templates on this CA (for example, with Certify or
Certipy), and flag any template that lets the enrollee supply the subject name while low-privileged
principals hold enrollment rights. Additionally, review who can edit templates and the CA
configuration.

**Risk assessment.** Likelihood starts at Likely, and impact starts at High. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical
for any self-managed CA with at least one enrollment template that combines enrollee-controlled
subject names with broad enrollment rights.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that every enrollment template has been audited against ESC1-class
misconfiguration. Additionally, this finding does not apply if the asset relies exclusively on the
enterprise-managed PKI.

**Cheat sheet.** https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model

**References.** NIST SP 800-53 SC-17 (Public Key Infrastructure Certificates); MITRE ATT&CK T1649
(Steal or Forge Authentication Certificates)

### Self-Managed Directory Tier-0 Infrastructure Compromise

*`self-managed-directory-tier0-compromise`. Custom rule. STRIDE spoofing. CWE-269.*

**Description.** This asset relies on a self-managed directory that does not inherit the enterprise
Tier-0 hardening. Thus, it is exposed to attacks such as unconstrained delegation abuse,
AdminSDHolder tampering, or use of an unrotated krbtgt credential.

**Impact.** If this risk remains unmitigated, compromise of the directory's Tier-0 infrastructure
lets an attacker forge authentication for any identity that the directory manages. Additionally,
that persistence survives ordinary password resets.

**Mitigation.** Audit this directory for unconstrained delegation, AdminSDHolder tampering, missing
SID filtering on trusts, and unsigned LDAP. Then, rotate the krbtgt credential material using the
required two-pass procedure.

- Replace unconstrained Kerberos delegation with constrained or resource-based constrained
  delegation.
- Audit and alert on changes to the AdminSDHolder ACL, and enable SID filtering on every
  cross-forest and cross-domain trust that this directory participates in.
- Require LDAP signing and channel binding, and reject unsigned binds.
- Rotate the krbtgt account password twice in sequence on a recurring schedule, and immediately
  after any suspected compromise. A single rotation is insufficient, because the account retains two
  valid password versions.

**Detection logic.** Run a directory security assessment (for example, PingCastle or BloodHound)
against this directory. Specifically, check for unconstrained delegation, AdminSDHolder changes,
trusts without SID filtering, unsigned LDAP, and the age of the krbtgt password.

**Risk assessment.** Likelihood starts at Possible, and impact starts at High. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical
for any self-managed directory instance where these controls have not been audited, since this
framework's enterprise identity Tier-0 hardening does not extend to infrastructure that the app team
operates itself.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that unconstrained delegation, AdminSDHolder tampering, trust SID
filtering, and LDAP signing have been audited, and that krbtgt rotation follows the required
two-pass procedure. Additionally, this finding does not apply if the asset authenticates exclusively
through the enterprise-managed identity tenant.

**Cheat sheet.** https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model

**References.** NIST SP 800-53 IA-5 (Authenticator Management); NIST SP 800-53 AC-6 (Least
Privilege); MITRE ATT&CK T1558 (Steal or Forge Kerberos Tickets)

### Self-Managed Hybrid Identity Synchronization Server Compromise

*`self-managed-hybrid-sync-compromise`. Custom rule. STRIDE elevation of privilege. CWE-522.*

**Description.** This asset runs a self-managed hybrid identity synchronization server, which holds
working credentials for both the on-premises directory and the cloud identity tenant that it
bridges.

**Impact.** If this risk remains unmitigated, compromising the sync server lets an attacker pivot
between the on-premises directory and the cloud tenant, bypassing the tier separation designed for
each side.

**Mitigation.** Administer this hybrid sync server with the same Tier-0 rigor as the directory
infrastructure it bridges, rather than as ordinary application infrastructure.

- Restrict administrative access to the hybrid sync server to the same privileged-access tier as the
  directory infrastructure it connects to, rather than to general application or infrastructure
  administrators.
- Monitor the server for credential-extraction attempts, since it typically holds a highly
  privileged service account on both sides of the bridge.
- Isolate it on a management network segment that is distinct from general application
  infrastructure.
- Patch it on an accelerated cadence, given its Tier-0-equivalent blast radius.

**Detection logic.** Review who can log on to the hybrid sync server and who administers it, and
compare that set with the Tier-0 administrators of the directory. Additionally, check the privileges
of the sync service account and whether its credential is rotated and monitored.

**Risk assessment.** Likelihood starts at Possible, and impact starts at High. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is Critical for any hybrid identity sync server that is administered without
Tier-0-equivalent access restriction and network isolation.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that this server is (1) administered with Tier-0 rigor, (2)
network-isolated from general application infrastructure, and (3) monitored for credential
extraction.

**Cheat sheet.** https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model

**References.** NIST SP 800-53 AC-6 (Least Privilege); NIST SP 800-53 SC-7 (Boundary Protection);
MITRE ATT&CK T1556 (Modify Authentication Process)

### Standing Privileged Access with No Administrative Tiering

*`standing-privileged-access-no-tiering`. Custom rule. STRIDE elevation of privilege. CWE-269.*

**Description.** Privileged roles on this self-managed asset are held continuously rather than
activated just in time. Additionally, no administrative tiering prevents a high-privilege credential
from authenticating from a general-purpose workstation.

**Impact.** If this risk remains unmitigated, the compromise of any ordinary endpoint that an
administrator uses is enough to capture a standing high-privilege credential.

**Mitigation.** Implement just-in-time privilege activation for the administrative roles on this
asset, and restrict authentication with high-tier credentials to a dedicated, hardened privileged
access workstation tier.

- Replace standing administrative role assignments with just-in-time activation (time-bound,
  approval-gated elevation), so that a credential is privileged only for the duration of an active
  task.
- Establish administrative tiering that, at a minimum, separates the highest-privilege tier from
  general-purpose endpoints.
- High-tier credentials must then be technically prevented from authenticating outside their
  designated tier, rather than merely expected not to by policy.

**Detection logic.** List the standing members of the administrative roles on this asset, and
confirm whether activation is time-bound and approved. Additionally, review sign-in logs to see
whether privileged accounts authenticate from ordinary workstations.

**Risk assessment.** Likelihood starts at Likely, and impact starts at High. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is Critical for any self-managed asset with a standing (non-JIT)
high-privilege role assignment and no administrative tiering.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that just-in-time privilege activation and administrative tiering are
both enforced. Additionally, this finding does not apply if privileged access to this asset is
governed by the enterprise PAM program.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html

**References.** NIST SP 800-53 AC-6(1) (Authorize Access to Security Functions); NIST SP 800-53
AC-2(6) (Dynamic Privilege Management); Microsoft/industry privileged access tiering guidance

### Third-Party Vendor Remote Support Access Lifecycle Gap

*`vendor-remote-support-access-gap`. Custom rule. STRIDE elevation of privilege. CWE-269.*

**Description.** This asset grants a third-party vendor's support engineer remote access that is not
scoped to a specific support case and does not deactivate automatically when the case closes.

**Impact.** If this risk remains unmitigated, vendor access can remain active long after the support
engagement ends. It then becomes a standing external access path that an attacker who compromises
the vendor could reuse.

**Mitigation.** Scope vendor remote support access to a specific, time-bound support case, and
deactivate it automatically at case closure or at a defined expiry, whichever comes first.

- Grant vendor remote support access through a mechanism that is scoped to a specific support case
  identifier and that expires automatically, either at a defined time limit or when the linked case
  is closed, rather than one that relies on a manual deactivation step.
- Log every vendor remote access session to the SIEM separately from internal administrative access,
  so that vendor access can be reviewed independently.
- Audit periodically for any vendor access grant with no associated open support case.

**Detection logic.** List the vendor accounts and remote support channels on this asset, and check
each for an expiry date and a linked support case. Then, review the access logs for vendor sessions
that fall outside any open case.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the highest of the asset's confidentiality, integrity, and availability ratings, moving one level
up at Confidential/Critical or above and one level down at Internal/Operational or below.
Additionally, likelihood moves with the asset's attractiveness and internet reachability. Once the
condition is confirmed, the finding is High for any asset that grants vendor remote support access
with no case-bound scope or automatic expiry.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that vendor remote support access is scoped to a specific support
case with automatic expiry.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html

**References.** NIST SP 800-53 AC-17 (Remote Access); NIST SP 800-53 SA-9 (External System
Services); NIST SP 800-53 PS-7 (External Personnel Security)

## Device and Infrastructure

### Container Platform Escape

*`container-platform-escape`. Built-in rule. STRIDE elevation of privilege. CWE-1008.*

**Description.** This container platform (Kubernetes, OpenShift, or a Docker host) does not prevent
workloads from breaking container isolation, through privileged containers, host mounts or
namespaces, a mounted runtime socket, excessive capabilities, over-privileged service accounts, or
unpatched kernel and runtime flaws. Owning one node means owning every container on it.

**Impact.** If this risk remains unmitigated, code execution in any single container can escalate to
the node and then the cluster. From there, an attacker reads every co-located workload's secrets and
data, persists, and pivots to the cloud control plane through node identities or the metadata
service.

**Mitigation.** Harden the container platform against escape: enforce the restricted pod security
profile, block privileged and host-namespace workloads, and apply the DISA Kubernetes STIG or CIS
Kubernetes Benchmark.

- Enforce the Pod Security Standards restricted profile on every workload namespace: no privileged
  containers, host namespaces, or hostPath mounts, non-root users with no privilege escalation, all
  capabilities dropped, a read-only root filesystem, and a RuntimeDefault seccomp profile.
- Never mount the container runtime socket into a workload.
- Disable service-account token mounting where unused, and bind service accounts to least-privilege
  RBAC roles with no cluster-admin or wildcard verbs.
- Block pod access to the kubelet API and the instance metadata endpoint.
- Patch node kernels and the container runtime promptly, since many escapes are kernel or runc bugs
  (such as CVE-2024-21626).
- Run workloads that handle untrusted input in a sandboxed runtime (gVisor or Kata Containers), and
  separate workloads of differing sensitivity onto dedicated node pools.
- Validate continuously with kube-bench against the STIG or CIS benchmark, and run runtime threat
  detection such as Falco.

**Detection logic.** Run kube-bench against the nodes and control plane, and kubescape or Polaris
against the workloads, for STIG and CIS findings. Additionally, query for pods with
securityContext.privileged set to true, with hostPID, hostNetwork, or hostIPC, with hostPath
volumes, or with added capabilities (kubectl get pods -A -o json piped through jq). Check the
namespace labels for pod-security.kubernetes.io enforce=restricted. From a test pod, attempt to
reach the kubelet API (port 10250) and 169.254.169.254. Furthermore, run kubectl auth can-i --list
for each workload service account. Finally, alert on the Falco escape rules in production, such as
container drift and sensitive mounts.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at High. Impact steps on the
highest of the confidentiality, integrity, and availability of the data that the container
processes, moving one level up for a rating of Confidential/Critical or above and one level down for
Internal/Operational or below. Additionally, likelihood moves one level with the asset's
attractiveness (RAA) and internet exposure. Raise the finding to High where privileged pods or
hostPath mounts are permitted in workload namespaces, since that reduces an escape to a single API
call.

**False positives.** Either of two cases can be treated as a false positive after review: (1) a
container platform that hosts none of the in-scope workloads, or (2) one validated against the DISA
Kubernetes STIG or the CIS Kubernetes Benchmark, with the restricted Pod Security Standard enforced
on every workload namespace.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html

**References.** CWE-250 (Execution with Unnecessary Privileges); CWE-269 (Improper Privilege
Management); MITRE ATT&CK T1611 (Escape to Host); MITRE ATT&CK T1610 (Deploy Container); NIST SP
800-190; DISA Kubernetes STIG

### Container Runs as Root (Policy Exception)

*`container-runs-as-root`. Custom rule. STRIDE elevation of privilege. CWE-250.*

**Description.** This container runs as the root user (UID 0), rather than with the least privilege
that its function requires. Elevated Linux capabilities, however, are covered separately by the
dangerous-container-capabilities rule.

**Impact.** If this risk remains unmitigated, an attacker who compromises the container has a
substantially easier path to escalating privileges on the underlying node.

**Mitigation.** Ensure that a formal AO risk acceptance is on file.

- Compensating controls must be strictly enforced through admission-controller policy (Azure Policy
  for AKS or OPA Gatekeeper). Specifically, (1) scope the waiver to the exact workload it applies to
  rather than granting a namespace-wide exception, (2) drop every Linux capability that is not
  explicitly required, even while the container runs as root, and (3) apply a restrictive seccomp or
  AppArmor profile to narrow the syscalls that a root process can actually reach.

**Detection logic.** Query the cluster (kubectl get pods -o json) for containers whose
securityContext omits runAsNonRoot: true or explicitly sets runAsUser: 0. Then, confirm that a
matching exception:runs-as-root waiver and AO acceptance record exist for every match.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the highest of the asset's confidentiality, integrity, and availability ratings, moving one level
up at Confidential/Critical or above and one level down at Internal/Operational or below.
Additionally, likelihood moves with the asset's attractiveness and internet reachability. Once the
condition is confirmed, the finding is a High risk of container breakout and full node compromise if
the container is also internet-reachable or processes untrusted input. Root inside the container
removes the last layer between a code-execution bug and privilege escalation on the host.

**False positives.** None, since this is an explicit policy waiver.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html

**References.** DISA Kubernetes STIG; NIST SP 800-53 AC-6 (Least Privilege); DoD Container Hardening
Guide

### Dangerous Container Linux Capabilities

*`dangerous-container-capabilities`. Script rule. STRIDE elevation of privilege. CWE-250.*

**Description.** The container is granted Linux capabilities beyond what its function requires, such
as CAP_SYS_ADMIN, CAP_NET_ADMIN, or CAP_SYS_PTRACE.

**Impact.** If this risk remains unmitigated, an attacker can use these capabilities to escape the
container, manipulate network traffic, or extract credentials from other processes that share the
node.

**Mitigation.** Drop all capabilities, and add back only the specific capabilities that the
workload's function requires.

- Set securityContext.capabilities.drop: [ALL] in the container spec, and add back only the specific
  capabilities that are required.
- Enforce this through a Kubernetes admission controller that blocks the deployment of containers
  with disallowed capabilities.
- Apply AppArmor or seccomp profiles to further restrict the system call surface.

**Detection logic.** Integrate a Kubernetes capability audit into the CI/CD pipeline. Additionally,
run Trivy or Kubescape against every running workload, and alert on capability violations. Finally,
monitor the kernel audit logs for container processes whose cap_effective flags exceed the expected
set.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
highest of the asset's confidentiality, integrity, and availability ratings, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the condition is
confirmed, the finding is High for containers with CAP_SYS_ADMIN or CAP_SYS_PTRACE, and Medium for
CAP_NET_ADMIN or CAP_NET_RAW. All of these are CAT II STIG findings.

**False positives.** This rule fires on every in-scope container asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once all capabilities have been dropped and only the explicitly required ones are granted
again, enforced by admission controller policy.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html

**References.** DISA Kubernetes STIG (K8S-00-000150); NIST SP 800-53 CM-7 (Least Functionality); CIS
Kubernetes Benchmark

### Endpoint Security Management Console Fleet-Wide Compromise Path

*`endpoint-security-manager-fleet-compromise`. Script rule. STRIDE elevation of privilege. CWE-269.*

**Description.** A centralized endpoint security or EDR management console pushes policy, signature
updates, and remediation code to every endpoint it manages. Thus, compromising the console itself is
equivalent to obtaining code execution on the entire managed fleet at once.

**Impact.** If this risk remains unmitigated, an attacker who compromises the console can push a
malicious policy or action to every managed endpoint at once. The organization's own defensive
tooling becomes the fastest path to compromising the fleet.

**Mitigation.** Require MFA and administrative tiering for console access, and verify the integrity
of policy and signature content before it is pushed to the fleet.

- Require multi-factor authentication and a dedicated, tiered administrative account, never a
  general-purpose domain admin credential, for access to the endpoint security console.
- Verify the integrity of policy, signature, and remediation-action content before it is pushed to
  the fleet, through a code-signing or change-approval step that is distinct from the console's own
  built-in distribution mechanism.
- Monitor for policy pushes or remediation actions that originate outside documented change windows
  or approved administrative sessions, since the console's normal operation is indistinguishable
  from an attacker using it exactly as designed.

**Detection logic.** Audit the console's authentication configuration for MFA and administrative
tiering. Additionally, review the content-signing or change-approval process for pushed policy,
signature, and remediation actions. Finally, monitor for fleet-wide pushes that occur outside
documented change windows.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at High. Impact steps on the
highest of the asset's confidentiality, integrity, and availability ratings, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the condition is
confirmed, the finding is Critical for any endpoint security console with no MFA or tiering on
administrative access, or with no integrity verification of the content it pushes to the fleet.

**False positives.** This rule fires on every in-scope endpoint security manager asset by design, so
no tag suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging
it as mitigated once MFA and tiering, and content integrity verification, are confirmed.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html

**References.** NIST SP 800-53 AC-6 (Least Privilege) and CM-5 (Access Restrictions for Change); DoD
Endpoint Security Solutions (ESS) implementation guidance

### Missing Cloud Hardening

*`missing-cloud-hardening`. Built-in rule. STRIDE tampering. CWE-1008.*

**Description.** This cloud trust boundary, or this shared runtime that runs an asset inside one,
has not been shown to meet its provider's hardening baseline (the CIS Foundations Benchmark or the
DISA Cloud Computing SRG). The rule fires on every such boundary and runtime that holds an in-scope
asset. Typical gaps are public storage or database endpoints, missing control-plane audit logging,
long-lived access keys, IMDSv1, and over-broad role assignments.

**Impact.** If this risk remains unmitigated, an attacker can reach cloud resources through paths
that bypass the application, such as public storage, leaked keys, or metadata credentials stolen
through SSRF. Without audit logging, that access goes unnoticed and cannot be reconstructed.

**Mitigation.** Assess this cloud component against the provider's DISA STIG or CIS benchmark using
continuous posture management, enforce guardrails as policy, and remediate every failed control.

- Enable cloud security posture management (Microsoft Defender for Cloud or AWS Security Hub) with
  the CIS and NIST SP 800-53 standards, and remediate every failed control on this component,
  starting with public exposure, identity, and logging.
- Enforce guardrails as code (Azure Policy or AWS Service Control Policies) that deny public network
  access to storage, databases, and key vaults, and that require private endpoints, customer-managed
  keys where mandated, and diagnostic logging.
- Require IMDSv2 with a hop limit of 1, replace long-lived access keys with managed identities or
  roles, and enforce MFA and least privilege on every control-plane principal.
- Forward control-plane and data-plane audit logs (Azure Activity Log, or CloudTrail in all regions)
  to the SIEM.
- For DoD workloads, deploy only into the authorized impact-level region, and follow the DISA Cloud
  Computing SRG and SCCA.
- Run Prowler or ScoutSuite in CI to catch drift before deployment.

**Detection logic.** Pull the regulatory compliance or benchmark report for the in-scope resources
from Microsoft Defender for Cloud, AWS Security Hub (with the CIS AWS Foundations and NIST 800-53
standards), or GCP Security Command Center, and list the failed controls. Additionally, supplement
it with Prowler or ScoutSuite runs. Specifically, query for (1) public network access enabled on
storage, databases, and key vaults, (2) instances with IMDSv1 enabled, (3) access keys older than 90
days, (4) role assignments with Owner, Contributor, or AdministratorAccess on broad scopes, and (5)
missing diagnostic settings or CloudTrail trails.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
integrity rating of the asset, shared runtime, or trust boundary (meaning its highest-rated
content), moving one level up for a rating of Confidential/Critical or above and one level down for
Internal/Operational or below. Additionally, likelihood moves one level with the asset's
attractiveness (RAA) and internet exposure on a finding for a single asset, and stays at Possible on
a finding for a boundary or a runtime. Treat any publicly accessible store of CUI as High regardless
of score.

**False positives.** Two kinds of component can be treated as false positives after review: (1)
cloud components that run no part of the target architecture, and (2) components already scored
against the provider benchmark in a continuous posture-management tool with no open failed controls,
as evidenced by a compliance report.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secure_Cloud_Architecture_Cheat_Sheet.html

**References.** CWE-16 (Configuration); MITRE ATT&CK T1530 (Data from Cloud Storage); MITRE ATT&CK
T1078.004 (Cloud Accounts); MITRE ATT&CK T1552.005 (Cloud Instance Metadata API); OWASP Top 10:2025
A02 (Security Misconfiguration); NIST SP 800-53 CM-6, CM-7; DISA Cloud Computing SRG

### Missing Endpoint Security Agents

*`missing-endpoint-security-agents`. Script rule. STRIDE repudiation. CWE-778.*

**Description.** The virtual machine lacks mandatory endpoint security agents, such as EDR or a
centralized log forwarder.

**Impact.** If this risk remains unmitigated, an attacker can establish persistence and move
laterally from this host without triggering any host-level SOC alert.

**Mitigation.** Deploy EDR and centralized logging agents.

- Ensure that platform policy enforces the automated deployment of an EDR agent and a centralized
  log forwarder on every VM (for example, Microsoft Defender for Endpoint and the Azure Monitor
  Agent, or the equivalent for the hosting platform).

**Detection logic.** Query the cloud platform's resource inventory for missing endpoint-security VM
extensions, or check the EDR console for an active host heartbeat.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Low. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is High, since the gap
carries a high risk of undetected post-exploitation activity.

**False positives.** This rule fires on every in-scope virtual machine asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once EDR and log-forwarding agents are confirmed to be deployed, with an active heartbeat.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html

**References.** CWE-778 (Insufficient Logging); NIST SP 800-53 SI-4 (System Monitoring) and SI-3
(Malicious Code Protection); MITRE ATT&CK TA0005 (Defense Evasion); DoD Zero Trust Reference
Architecture (the Device pillar)

### Missing Hardening

*`missing-hardening`. Built-in rule. STRIDE tampering. CWE-16.*

**Description.** This asset's Relative Attacker Attractiveness (RAA) is at or above 55%, or 40% for
high-value types such as data stores and identity providers, yet it is not modeled as hardened
against a recognized baseline. Default vendor configurations commonly leave unused services, default
accounts, and weak protocols in place. On a virtual machine, unhardened-os-missing-patch-management
tracks the operating system baseline and its patching, so the evidence recorded there answers the
operating system layer of this finding, and this finding stays open for the layers above it.

**Impact.** If this risk remains unmitigated, every default weakness on the asset that attackers
most want, such as default credentials and exposed management interfaces, stays available to them.
For DoD systems, an unhardened asset generates STIG CAT I and CAT II findings that block
authorization.

**Mitigation.** Apply and verify the DISA STIG or CIS benchmark for every layer of this high-value
asset (OS, middleware, application), implemented as code and checked continuously.

- Identify the hardening baseline for each layer of this asset, namely DISA STIGs or SRGs for DoD
  systems, CIS Benchmarks elsewhere, and vendor security configuration guides.
- Implement the baselines as code (Ansible, PowerShell DSC, golden images, or admission policies),
  so the configuration is reproducible and drift is detectable.
- Remove unused services, packages, default accounts, sample applications, and debug endpoints,
  change every default credential, and limit listening ports to the documented ports, protocols, and
  services list.
- Scan with SCAP Compliance Checker, OpenSCAP, or CIS-CAT, and document each deviation with a
  justification or POA&M item.
- Re-scan after every change and at least monthly, and patch within the vulnerability management
  timelines.

**Detection logic.** Identify the applicable DISA STIG, SRG, or CIS benchmark for each layer of the
asset, and scan against it. Specifically, use the SCAP Compliance Checker or OpenSCAP for operating
systems, CIS-CAT or vendor tools (such as Oracle DBSAT) for databases, kube-bench for Kubernetes,
and Evaluate-STIG or manual checklists for applications. Additionally, compare the listening ports
(ss -tlnp or netstat) with the ports, protocols, and services list, and check for default accounts
and credentials. Finally, track open findings over time in the POA&M.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Since the rule fires
only at a high RAA, the finding usually lands at Possible likelihood. Impact steps on the integrity
of the data that the asset processes, moving one level up for a rating of Confidential/Critical or
above and one level down for Internal/Operational or below. Additionally, likelihood moves one level
with the asset's attractiveness (RAA) and internet exposure. Treat open STIG CAT I findings on the
asset as High, independently of this score.

**False positives.** Two kinds of asset can be treated as false positives after review: (1) an asset
with a documented, current STIG or CIS benchmark scan that shows no open CAT I findings and
justified deviations for the rest, and (2) a managed PaaS service whose hardening is an inherited
provider control.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html

**References.** CWE-16 (Configuration); CWE-1188 (Initialization of a Resource with an Insecure
Default); MITRE ATT&CK T1190 (Exploit Public-Facing Application); MITRE ATT&CK T1068 (Exploitation
for Privilege Escalation); OWASP Top 10:2025 A02 (Security Misconfiguration); NIST SP 800-53 CM-6,
CM-7

### Mixed Targets on Shared Runtime

*`mixed-targets-on-shared-runtime`. Built-in rule. STRIDE elevation of privilege. CWE-1008.*

**Description.** A shared runtime (a VM host, cluster or node pool, container host, or application
server) runs assets from different trust boundaries, or mixes attacker-facing frontends with
backends or data stores. Thus, the runtime's own isolation becomes the only barrier between
low-trust and high-trust assets.

**Impact.** If this risk remains unmitigated, compromising the most exposed asset on the runtime, or
escaping its container or VM, reaches the memory, files, credentials, and network of co-located,
higher-value assets. In other words, the model's trust boundaries overstate the real isolation.

**Mitigation.** Runtime Separation

- Use separate runtime environments for running different target components or apply similar
  separation styles to prevent load- or breach-related problems originating from one more
  attacker-facing asset impacts also the other more critical rated backend/datastore assets.

**Detection logic.** For each shared runtime, list the hosted workloads and their trust boundaries
(for example, kubectl get pods -A -o wide grouped by node, the hypervisor's VM inventory, or the app
server's deployment lists). Then, flag the nodes or hosts that run both internet-facing and
data-tier workloads. Additionally, verify the node-pool taints and affinity rules for sensitive
workloads. Finally, check for shared service accounts, shared filesystems, or shared host networking
across tiers.

**Risk assessment.** Likelihood starts at a flat Unlikely, since a shared runtime has no single
asset to adjust for, and impact starts at Low. Impact steps on the highest rating among the assets
on the shared runtime, moving one level up for a rating of Confidential/Critical or above and one
level down for Internal/Operational or below.

**False positives.** Two cases can be treated as false positives after review: (1) shared runtimes
where every hosted asset is hardened and protected to the level of the most sensitive one, and (2)
runtimes where hard multi-tenancy controls (dedicated node pools with taints, sandboxed runtimes, or
separate VMs) give an effective separation that the model does not represent.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Network_Segmentation_Cheat_Sheet.html

**References.** CWE-653 (Improper Isolation or Compartmentalization); MITRE ATT&CK T1611 (Escape to
Host); MITRE ATT&CK TA0008 (Lateral Movement); NIST SP 800-53 SC-2, SC-39; NIST SP 800-190

### Mutable Container Filesystem

*`mutable-container-filesystem`. Script rule. STRIDE tampering. CWE-732.*

**Description.** The container's root filesystem is writable, which allows an attacker who gains
code execution to modify binaries or persist inside the container.

**Impact.** If this risk remains unmitigated, a compromised container gives an attacker a durable
foothold for lateral movement, rather than resetting on restart.

**Mitigation.** Enforce readOnlyRootFilesystem.

- Set securityContext.readOnlyRootFilesystem to true in the container's PodSecurityContext.
- Mount ephemeral emptyDir volumes for any directory that the workload genuinely needs to write to
  at runtime (for example, /tmp).
- Enforce this cluster-wide through an OPA Gatekeeper or Kyverno admission policy that rejects
  deployments without it, rather than relying on manifest review alone.

**Detection logic.** Query the cluster (kubectl get pods -o json), or the admission controller's
policy audit log, for containers whose securityContext omits readOnlyRootFilesystem: true.
Additionally, run Kubescape, or a similar CIS Kubernetes Benchmark scanner, against the running
workloads.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Medium as a risk to
node integrity in isolation. However, it compounds with any code-execution finding on the same
container, which would otherwise reset on restart instead of persisting.

**False positives.** This rule fires on every in-scope container asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once the pod's securityContext is confirmed to set readOnlyRootFilesystem to true.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html

**References.** DISA Kubernetes STIG; NIST SP 800-53 CM-6 (Configuration Settings) and SC-39
(Process Isolation)

### Policy Exception: Direct Admin Access

*`policy-exception-direct-admin-access`. Custom rule. STRIDE elevation of privilege. CWE-668.*

**Description.** The virtual machine exposes its administrative ports directly, rather than routing
them through a bastion host or just-in-time access.

**Impact.** If this risk remains unmitigated, the VM is continuously exposed to brute-force,
credential-stuffing, and exploitation attempts against its remote management service.

**Mitigation.** Ensure that a formal AO risk acceptance is on file.

- Compensating controls must include three measures: (1) strict Network Security Group (NSG)
  source-IP allowlisting scoped to a known management range, never 0.0.0.0/0, (2) mandatory MFA on
  the remote-management credential, and (3) a rotation schedule for the break-glass credential.
- Having said that, a just-in-time access broker or bastion host remains the preferred fix over this
  waiver wherever it is feasible.

**Detection logic.** Scan the Network Security Groups (NSGs) for rules that allow inbound traffic on
port 22 or 3389 from broadly scoped subnets.

**Risk assessment.** Likelihood starts at Likely, and impact starts at High. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is a High risk of unauthorized administrative access.

**False positives.** None, since this is an explicit policy waiver. However, this finding is raised
only where the built-in unguarded-access-from-internet rule does not already raise the exposure,
namely a non-VPN link from an internet-side caller (an internet-facing external entity or
out-of-scope asset) to a confidential or critical asset. Where the built-in does raise it, record
the waiver as status: accepted on the built-in finding instead.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html

**References.** NIST SP 800-53 AC-17 (Remote Access); DISA OS STIGs; DoD Cloud Computing SRG

### Self-Managed Below-OS Firmware Persistence Gap

*`self-managed-firmware-persistence-gap`. Custom rule. STRIDE tampering. CWE-1395.*

**Description.** Patch management for this self-managed physical host covers only the operating
system. As a result, UEFI/BIOS, TPM, and other below-OS firmware remain unpatched.

**Impact.** If this risk remains unmitigated, a firmware-level implant persists across a full
reimage of the operating system and stays invisible to every OS-level integrity check.

**Mitigation.** Extend patch management to the firmware on this physical host (UEFI/BIOS, TPM, BMC,
and option ROMs), tracked and patched on a defined cadence that is independent of OS patching.

- Inventory the firmware version of every below-OS component on this host, namely UEFI/BIOS, the
  TPM, the BMC, and the option ROMs on network and storage controllers.
- Subscribe to the hardware vendor's firmware security advisories.
- Patch firmware on a defined cadence that is separate from OS patch management, since the same
  tooling does not cover it.
- Where the platform supports it, enable firmware-level attestation, so that a below-OS modification
  is detectable rather than silently persistent.

**Detection logic.** Inventory the firmware versions on this host (UEFI or BIOS, TPM, BMC, and
option ROMs), and compare them with the current vendor releases and advisories. Then, confirm that
firmware is tracked in patch management on its own cadence.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact then steps
on the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical
for any self-managed physical host with no firmware patch tracking independent of OS patch
management.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that the firmware across UEFI/BIOS, the TPM, the BMC, and the option
ROMs is inventoried and patched on a defined cadence. Additionally, this finding does not apply to
virtual or cloud-provisioned compute, where firmware is the cloud provider's responsibility.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html

**References.** NIST SP 800-53 SI-7 (Software, Firmware, and Information Integrity); NIST SP 800-193
(Platform Firmware Resiliency Guidelines)

### Self-Managed Boot Integrity Bypass

*`self-managed-boot-integrity-bypass`. Custom rule. STRIDE tampering. CWE-1326.*

**Description.** This self-managed physical host has no confirmed secure boot or measured-boot
attestation. Thus, the integrity of its boot chain cannot be verified.

**Impact.** If this risk remains unmitigated, a tampered bootloader or bootkit survives
indefinitely, and it produces no signal to any control that runs only after the operating system has
loaded.

**Mitigation.** Enable secure boot and TPM-backed measured-boot attestation on this physical host,
and verify the attestation results before trusting the host's post-boot state.

- Enable UEFI Secure Boot, so that the host rejects unsigned or improperly signed bootloaders and
  kernels.
- Enable TPM-backed measured boot, so that each boot stage's hash is recorded and can be attested
  remotely.
- Build attestation verification into the host's admission to the fleet, since a host that fails
  attestation should not be trusted with workload placement.
- Treat a host with secure boot disabled or with no TPM as non-compliant, rather than as a silently
  accepted gap.

**Detection logic.** Check the host firmware settings for secure boot and for TPM-backed measured
boot. Then, confirm that an attestation service evaluates the measurements, and that a host failing
attestation is kept out of service.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact then steps
on the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any self-managed physical host with secure boot disabled or with no TPM-backed measured-boot
attestation.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that secure boot is enabled and that TPM-backed measured-boot
attestation is verified. Additionally, this finding does not apply to virtual or cloud-provisioned
compute, where boot-chain integrity is the cloud provider's responsibility.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html

**References.** NIST SP 800-53 SI-7 (Software, Firmware, and Information Integrity); NIST SP 800-155
(BIOS Integrity Measurement Guidelines)

### Self-Managed Out-of-Band Management Controller Compromise

*`self-managed-bmc-compromise`. Custom rule. STRIDE elevation of privilege. CWE-284.*

**Description.** This self-managed physical host has an out-of-band management controller (BMC,
iDRAC, iLO, or IPMI) that has not been confirmed as hardened. The controller runs its own processor
and network stack, independent of the host operating system.

**Impact.** If this risk remains unmitigated, a default or weak BMC credential grants an attacker
remote control of the host that the operating system cannot see, including the ability to reimage
the host remotely.

**Mitigation.** Replace the default BMC credentials, disable unneeded BMC services, and bind BMC
network access to an isolated management network segment.

- Change the default BMC, iDRAC, iLO, IPMI, or Redfish credentials on every physical host before it
  enters service, and rotate them on the same schedule as other privileged credentials.
- Disable unused BMC services and interfaces, such as legacy IPMI over LAN where Redfish is
  available, and unused virtual media features.
- Place the BMC network interfaces on an isolated out-of-band management network that has no route
  from general application traffic and is reachable only from a dedicated administrative path.

**Detection logic.** Scan the management network for BMC interfaces (IPMI, Redfish, and the web
console), and test each for default credentials and for services that are not needed. Additionally,
confirm that the BMC interfaces are reachable only from the isolated management segment.

**Risk assessment.** Likelihood starts at Possible, and impact starts at High. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is Critical for any self-managed physical host whose BMC has not been
confirmed to use non-default credentials and an isolated network placement.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that (1) the BMC credentials are non-default and rotated, (2) unused
services are disabled, and (3) network access is isolated to a dedicated management segment.
Additionally, this finding does not apply to virtual or cloud-provisioned compute with no accessible
BMC layer.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html

**References.** NIST SP 800-53 CM-6 (Configuration Settings); NIST SP 800-53 SC-7 (Boundary
Protection); CIS Benchmarks (Server/BMC hardening)

### Service Registry Poisoning

*`service-registry-poisoning`. Built-in rule. STRIDE spoofing. CWE-693.*

**Description.** This service registry (Consul, etcd, Eureka, ZooKeeper, or Kubernetes discovery)
tells components where their dependencies are. If writes lack strong authentication and
authorization, or callers trust whatever endpoint it returns, an attacker can register a malicious
instance, overwrite an endpoint, or change runtime configuration.

**Impact.** If this risk remains unmitigated, consumers send their requests, with the credentials
and data inside them, to an attacker-controlled endpoint, or load configuration that disables
security features. Because discovery is silent and trusted, this affects every consumer at once and
is hard to notice.

**Mitigation.** Require authenticated, ACL-restricted writes to the service registry, and verify
every discovered endpoint's identity with mutual TLS before trusting it.

- Enable the registry's access control with default deny (Consul ACLs, etcd RBAC, or Kubernetes RBAC
  on Services and EndpointSlices), so each service can change only its own entries and only
  operators can change configuration.
- Encrypt and mutually authenticate all registry traffic, including gossip.
- Do not treat a registry lookup as proof of identity. Callers verify each discovered endpoint over
  mutual TLS against a service identity (a SPIFFE ID or certificate SAN), which a service mesh
  enforces automatically.
- Restrict network access to the registry API, audit all writes, and alert on registrations from
  unexpected sources or for unexpected service names.
- Keep secrets out of the registry's key-value store.

**Detection logic.** Review the registry's ACL configuration (for example, Consul acl.default_policy
deny, etcd --client-cert-auth with RBAC, or Kubernetes RBAC for create and update on endpoints and
endpointslices), and list the principals with write access. Then, using a workload credential,
attempt to register an entry for another service name, and confirm that it is denied. Additionally,
confirm that service-to-service calls enforce mTLS identity verification (mesh PeerAuthentication in
STRICT mode). Finally, alert on registry audit events for registrations from unexpected sources or
with unexpected service names.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact steps on the
highest integrity rating across the registry, its callers, and the data on their links, moving one
level up for a rating of Confidential/Critical or above and one level down for Internal/Operational
or below. Additionally, likelihood moves one level with the asset's attractiveness (RAA) and
internet exposure.

**False positives.** Two cases can be treated as false positives after review: (1) registries that
are not used for service discovery, and (2) environments where every consumer verifies the
discovered endpoint with mutual TLS against an issued service identity, which makes a poisoned entry
fail closed.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html

**References.** CWE-923 (Improper Restriction of Communication Channel to Intended Endpoints);
CWE-345 (Insufficient Verification of Data Authenticity); MITRE ATT&CK T1557
(Adversary-in-the-Middle); NIST SP 800-53 SC-23, AC-3; NIST SP 800-204A

### Space Vehicle Onboard Command Authentication and Bus Segmentation Gap

*`space-vehicle-bus-segmentation-gap`. Script rule. STRIDE spoofing. CWE-284.*

**Description.** The spacecraft's command-and-data-handling subsystem is the last defense if ground
controls are bypassed, yet it is often assumed secure by inheritance rather than authenticating
commands itself. Without onboard bus segmentation, a validated command can also reach other
subsystems or payloads.

**Impact.** If this risk remains unmitigated, a command that reaches the spacecraft through any path
other than the intended ground station is accepted, and it can reach attitude control, the payload,
or other critical subsystems.

**Mitigation.** Authenticate commands at the spacecraft's own receiver, independent of
ground-segment controls, and segment the command-and-data-handling subsystem from the other onboard
buses and payloads.

- Require the spacecraft's own command-and-data-handling subsystem to authenticate every command it
  receives cryptographically, independent of any trust already established by the ground segment. In
  other words, the vehicle should not assume that a command is legitimate solely because it arrived
  through the expected uplink path.
- Segment the command-and-data-handling subsystem from attitude control, the payload, and other
  critical buses, so that a single accepted but malicious command cannot reach every subsystem at
  once.
- Since the vehicle cannot be physically patched or re-hardened after launch, validate this
  architecture during pre-launch integration and test, rather than relying on an on-orbit fix.

**Detection logic.** Review the spacecraft's command-authentication design for independence from
ground-segment trust, as opposed to implicit inheritance. Additionally, audit the onboard bus
architecture for segmentation between command-and-data-handling and the other critical subsystems.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at High. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Critical for any space
vehicle whose onboard command authentication is not independently verified at the vehicle itself, or
whose command-and-data-handling subsystem has no segmentation from the other onboard buses.

**False positives.** This rule fires on every in-scope space vehicle asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once independent onboard command authentication and bus segmentation are confirmed during
pre-launch integration and test.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html

**References.** MITRE SPARTA (Space Attack Research and Tactic Analysis) for the space segment's
command and data handling techniques; NIST IR 8401 (Satellite Ground Segment Security, including its
space segment considerations); NIST SP 800-53 SC-7 (Boundary Protection)

### Unhardened OS / Missing Patch Management

*`unhardened-os-missing-patch-management`. Script rule. STRIDE elevation of privilege. CWE-1104.*

**Description.** The virtual machine is not deployed from a STIG-compliant baseline image, and it
has no automated patch management in place.

**Impact.** If this risk remains unmitigated, the operating system accumulates known, unpatched CVEs
and configuration drift, which make privilege escalation substantially easier.

**Mitigation.** Enforce STIG baselines and automated patching.

- Provision VMs exclusively from DoD-approved, STIG-compliant marketplace images, and enroll them in
  strict automated update schedules that meet the SLA patching requirements.

**Detection logic.** Audit the platform's patch-management compliance logs, and run automated STIG
compliance scans (for example, ACAS or Nessus) against the host.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
highest of the asset's confidentiality, integrity, and availability ratings, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the condition is
confirmed, the finding is High, since the gap carries a high risk of compromise through known
vulnerabilities.

**False positives.** This rule fires on every in-scope virtual machine asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once the VM is confirmed to be provisioned from a STIG-compliant baseline image and
enrolled in automated patching. Where missing-hardening fires on the same virtual machine, the two
findings share the operating system layer. The evidence recorded here answers that layer of
missing-hardening, which stays open for the layers above it, such as the database, the middleware,
and the application.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html

**References.** CWE-1104 (Use of Unmaintained Third Party Components); NIST SP 800-53 SI-2 (Flaw
Remediation) and CM-6 (Configuration Settings); MITRE ATT&CK T1068 (Exploitation for Privilege
Escalation); DISA OS STIGs

### Untrusted Container Image Supply Chain

*`untrusted-container-image`. Script rule. STRIDE tampering. CWE-1357.*

**Description.** The container image's provenance is not verified as coming from a trusted, scanned
registry, so a vulnerable or backdoored base image or layer can reach production. This rule replaces
Threagile's built-in container-baseimage-backdooring rule, which fired on the same containers.

**Impact.** If this risk remains unmitigated, the image can bring known CVEs or supply-chain malware
into the ATO boundary. An attacker-controlled image runs with the workload's privileges, so it is
rated like a compromised CI/CD dependency.

**Mitigation.** Migrate image sourcing to a trusted, DoD-approved registry, and enforce
cryptographic verification at deploy time.

- Source all base and application images exclusively from a DoD-approved, continuously scanned
  registry (for example, Iron Bank).
- Enforce SHA-256 digest pinning in every manifest, and prohibit mutable tags such as :latest.
- Require Sigstore or Cosign signature verification through an admission controller (Kyverno, or OPA
  Gatekeeper's image-verification policy) before any pod is scheduled.
- Run Trivy or Grype against every image in the CI/CD pipeline, and fail the build on Critical or
  High CVEs above the organization's accepted threshold.

**Detection logic.** Audit the admission controller's image-verification policy (a Kyverno
ClusterPolicy or a Gatekeeper ConstraintTemplate) to confirm that it rejects unsigned or
non-digest-pinned images. Additionally, cross-reference the registry's own pull audit log for images
sourced outside the approved-registry allowlist.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is High for images pulled
from an unvetted public registry into an ATO boundary. Even a DoD-approved registry does not fully
close the gap without digest pinning and signature verification enforced at deploy time, since an
approved image can still be silently swapped after approval.

**False positives.** This rule fires on every in-scope container asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once the image is confirmed to be sourced exclusively from a DoD-approved, scanned
registry, with digest pinning and admission-controller signature verification enforced.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html

**References.** DISA Kubernetes STIG; NIST SP 800-53 SR-3 (Supply Chain Controls and Processes);
NIST SP 800-218 (SSDF 1.1) PW.4, PS.2; SLSA (Supply-chain Levels for Software Artifacts)

### Vulnerability Scanner Privileged Credential Exposure

*`vulnerability-scanner-credential-exposure`. Script rule. STRIDE elevation of privilege. CWE-522.*

**Description.** A credentialed vulnerability scanner authenticates to every in-scope host with
privileged access. Thus, it is both a credential vault for the whole enclave and a complete map of
every host's known weaknesses.

**Impact.** If this risk remains unmitigated, compromising the scanner yields standing privileged
credentials to every host it assesses and a list of their unpatched vulnerabilities, making it the
best lateral-movement platform in the enclave.

**Mitigation.** Scope scan credentials to the scan window only, use key-based authentication with
rotation per target, and isolate the scanner's own management plane from general network access.

- Use credentials scoped to the scan window, rather than standing privileged accounts left active
  between scans, with key-based authentication and rotation that follow the scanning platform's own
  documented guidance.
- Isolate the scanner's own management interface and credential store from general network access,
  and require the same administrative access controls as for any other privileged-access system.
- Monitor for scanner authentication activity outside its documented scan windows, since that
  indicates the stored credentials are being used for something other than their intended purpose.
- Store the scanner's own results, which form a complete vulnerability map of the enclave, with
  access controls that match the sensitivity of that aggregated knowledge.

**Detection logic.** Audit the scanner's credential store for standing privileged accounts, as
opposed to credentials scoped to the scan window. Additionally, review the network access controls
on the scanner's own management interface. Finally, monitor the authentication logs for use of the
scanner's credentials outside documented scan windows.

**Risk assessment.** Likelihood starts at Possible, and impact starts at High. Impact steps on the
highest of the asset's confidentiality, integrity, and availability ratings, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the condition is
confirmed, the finding is Critical for any vulnerability scanner that holds standing privileged
credentials to a significant portion of the enclave, with no scan-window scoping or management-plane
isolation.

**False positives.** This rule fires on every in-scope vulnerability scanner asset by design, so no
tag suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it
as mitigated once scan-window credential scoping and management-plane isolation are confirmed.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html

**References.** NIST SP 800-53 IA-5 (Authenticator Management) and AC-6 (Least Privilege); DoD ACAS
implementation guidance

## Network and Environment

### Air Ground Station Command-Link Hijack and Unencrypted Telemetry/Video Downlink

*`air-ground-station-c2-link-hijack`. Script rule. STRIDE spoofing. CWE-306.*

**Description.** An air vehicle's command link is commonly line-of-sight RF, which far simpler
equipment can attack than a satellite uplink. An unauthenticated command link lets an adversary take
control of the vehicle, and an unencrypted downlink discloses its sensor and video feed to anyone in
radio range.

**Impact.** If this risk remains unmitigated, an adversary within radio range can hijack the vehicle
or intercept its full sensor and video feed, with nothing more than commodity RF equipment.

**Mitigation.** Authenticate the command-and-control link cryptographically, and encrypt the
telemetry, sensor, and video downlink, rather than relying on frequency-hopping or protocol
obscurity alone.

- Authenticate every command sent over the control link cryptographically, so that the air vehicle
  can distinguish its legitimate ground control station from an impersonator, rather than relying on
  frequency-hopping, proprietary protocols, or physical proximity as the control.
- Encrypt the telemetry, sensor, and video downlink end to end, since adversaries have intercepted
  unencrypted full-motion video in documented real-world incidents, and the same exposure applies to
  any unencrypted downlink regardless of platform.
- Define and test a documented lost-link failsafe behavior (for example, return to home or a
  controlled landing), so that a jammed or severed link does not itself become the attack.

**Detection logic.** Audit the command-link protocol for cryptographic authentication, as opposed to
reliance on frequency-hopping or obscurity alone. Additionally, confirm that the telemetry, sensor,
and video downlink is encrypted end to end. Finally, review the documentation and test records for
the lost-link failsafe behavior.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Critical for any air
ground station whose command link is not cryptographically authenticated, or whose sensor or video
downlink is unencrypted.

**False positives.** This rule fires on every in-scope air ground station asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once command-link authentication and downlink encryption are confirmed.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html

**References.** CWE-306 (Missing Authentication for Critical Function); CWE-319 (Cleartext
Transmission of Sensitive Information); NIST SP 800-53 SC-8 (Transmission Confidentiality and
Integrity) and IA-3 (Device Identification and Authentication); DoD UAS cybersecurity guidance

### Air Vehicle GPS/PNT Spoofing-Induced Navigation Hijack and Physical Capture Data Exposure

*`air-vehicle-gps-spoofing`. Script rule. STRIDE spoofing. CWE-290.*

**Description.** An air vehicle that navigates on unauthenticated civilian GPS signals can be
spoofed or jammed into a false position that redirects, downs, or crashes it. Separately, a
recovered airframe not built to protect its contents exposes its onboard keys and mission data.

**Impact.** If this risk remains unmitigated, an adversary can redirect or down the vehicle with a
GPS spoofing or jamming signal. A recovered vehicle can also hand the adversary the keys and mission
data needed to compromise the broader system.

**Mitigation.** Cross-check GPS and PNT against an independent navigation source to detect spoofing.
Additionally, ensure that anti-tamper or zeroization protects the onboard cryptographic material and
mission data in the event of physical capture.

- Cross-check the GPS or PNT position against an independent navigation source (inertial navigation,
  terrain reference, or a military anti-spoofing GPS variant where available), so that a spoofed
  civilian GPS signal is detected as a disagreement rather than silently trusted.
- Equip the vehicle with an anti-tamper or zeroization capability that destroys, or renders
  unusable, the onboard cryptographic keys and sensitive mission data if an unauthorized party
  captures or recovers the vehicle, rather than assuming that recovery will not happen.
- Define and test a documented lost-navigation failsafe behavior that is distinct from the ground
  control station's own lost-link failsafe.

**Detection logic.** Review the vehicle's navigation architecture for independent cross-checking, as
opposed to sole reliance on unauthenticated civilian GPS. Additionally, audit the anti-tamper and
zeroization capability, and the test records for protecting the onboard cryptographic material and
mission data.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Critical for any air
vehicle that relies solely on unauthenticated civilian GPS with no independent navigation
cross-check, or that carries cryptographic material or mission data with no anti-tamper or
zeroization protection against physical capture.

**False positives.** This rule fires on every in-scope air vehicle asset by design. It covers two
linked threats in one finding, namely (1) navigation spoofing, and (2) onboard keys and data exposed
when a vehicle that the attack forces down, or that is lost otherwise, is recovered. Its rating is
set by the navigation hijack, with capture as the consequence, since a second finding per vehicle
would repeat the same path. Dispose of a confirmed-compliant asset through risk_tracking, logging it
as mitigated once independent navigation cross-checking and anti-tamper or zeroization protection
are both confirmed.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html

**References.** CWE-290 (Authentication Bypass by Spoofing); Executive Order 13905 (Strengthening
National Resilience through Responsible Use of PNT Services); NIST IR 8323 (Foundational PNT
Profile); DHS Resilient PNT Conformance Framework; NIST SP 800-53 SR-9 (Tamper Resistance and
Detection); DoD anti-tamper policy for unmanned systems

### CDS Data Diode Unidirectionality Verification and Feed Integrity Gap

*`cds-data-diode-unidirectionality-gap`. Script rule. STRIDE tampering. CWE-345.*

**Description.** A data diode's assurance rests on one physical property, the absence of a return
path, since a hardware diode inspects nothing. Thus, both its one-way claim and the integrity of the
forward feed need independent verification rather than the vendor's assertion.

**Impact.** If this risk remains unmitigated, an unverified diode could carry an undetected return
channel. Because the diode inspects nothing, malicious content on the forward feed also reaches the
receiving side unfiltered.

**Mitigation.** Independently verify the diode's unidirectionality on a recurring schedule, and
verify content integrity on the receiving side, rather than relying on the diode for any inspection.

- Independently test, and periodically re-verify, the diode's physical unidirectionality.
- Vendor accreditation at the initial installation is not a substitute for recurring verification,
  since a hardware fault or an unauthorized modification after installation would not report itself.
- Apply cryptographic integrity verification (signed manifests or hashes) to content on the
  receiving side of the feed, since the diode itself performs no content inspection and cannot be
  relied on to catch corruption or injected content introduced before the diode.
- Treat the sending-side system, not the diode, as responsible for any content-level assurance that
  the mission actually needs.

**Detection logic.** Audit the records of the diode's recurring, independent unidirectionality
verification testing, which is distinct from the initial vendor accreditation. Additionally, confirm
that the receiving side applies cryptographic integrity verification to content that arrives through
the diode.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at High. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Critical for any data
diode with no recurring, independent unidirectionality verification, or whose receiving side trusts
arriving content with no integrity verification of its own.

**False positives.** This rule fires on every in-scope CDS data diode asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once recurring unidirectionality verification and receiving-side integrity checking are
confirmed.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-7 (Boundary Protection) and SI-7 (Software, Firmware, and
Information Integrity); DoD Raise-the-Bar Cross Domain Solution requirements

### CDS Guard Filter Rule-Set Staleness and Undocumented Bypass Path

*`cds-guard-ruleset-bypass`. Script rule. STRIDE tampering. CWE-693.*

**Description.** A cross-domain guard's release decision rests on (1) its inspection rule set
(marking patterns, malware signatures, and dirty-word lists), and (2) the absence of any path around
it. A stale rule set or an undocumented override quietly defeats the guard without appearing as an
outage.

**Impact.** If this risk remains unmitigated, content the rules were never updated to catch, or
content pushed through a bypass, crosses the classification boundary with the same apparent
assurance as properly inspected content.

**Mitigation.** Keep the guard's inspection rule set on a documented review and update cadence, and
confirm that no administrative override path releases content without passing through it.

- Keep the guard's marking, malware-signature, and dirty-word rule set under version control, with a
  recurring review tied to the accreditation body's revalidation schedule, since a rule set
  accredited once drifts out of step with new data types and threats.
- Audit the guard's configuration for any override, maintenance-mode, or emergency-release path that
  bypasses inspection, and require normal release-authority approval for its use.
- Log every rule-set change and bypass to a destination that the guard's administrators cannot
  modify.

**Detection logic.** Audit the guard's rule-set version history for recency against its own
documented review cadence. Additionally, review the guard's administrative configuration for any
override or maintenance-mode capability, and confirm that its use is logged and requires
release-authority approval. Finally, cross-reference the bypass-invocation logs against the
release-authority approval records.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Critical for any guard
whose rule set has no documented, recurring review process, or whose administrative bypass
capability is not logged and approval-gated in the same way as a normal transfer.

**False positives.** This rule fires on every in-scope CDS guard asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once the rule-set review cadence, and the logging and approval of bypass paths, are
confirmed.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html

**References.** NIST SP 800-53 SI-7 (Software, Firmware, and Information Integrity) and CM-3
(Configuration Change Control); DoD Raise-the-Bar Cross Domain Solution requirements

### CDS: Classification Marking Validation Bypass

*`cds-marking-validation-bypass`. Custom rule. STRIDE information disclosure. CWE-345.*

**Description.** Before submitting content to the CDS for low-to-high transfer, the application
validates that classification markings exist. However, it cannot verify that those markings are
correct.

**Impact.** If this risk remains unmitigated, incorrectly classified content can reach the CDS and
result in a formal data spill.

**Mitigation.** Enforce schema validation at every API ingestion point, and validate marking values
against an approved controlled-vocabulary allowlist.

- Enforce classification marking validation as server-side middleware on every ingestion endpoint,
  not only at the UI layer. Specifically, validate marking values against an approved
  controlled-vocabulary allowlist, requiring an exact match rather than only a non-null value.
- Reject and log any submission whose markings are absent, malformed, or outside the approved
  vocabulary.
- Gate writes to the broker queue on successful validation, so that content cannot reach the queue
  until validation passes.
- Include the validation result and the marking value in the transfer audit log.

**Detection logic.** Monitor transfer submission logs for marking field values outside the approved
vocabulary. Additionally, alert on any direct broker queue write that does not originate from the
validated application ingestion path. Finally, include the schema validation pass or fail status in
every transfer audit record.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical
for any low-to-high transfer path, since the application is the last validation point before content
reaches the CDS.

**False positives.** Three conditions hold: (1) marking validation is enforced at the server-side
API layer on every ingestion path, (2) values are validated against a hardcoded, approved vocabulary
allowlist, and (3) no direct queue write access exists that bypasses the application.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html

**References.** DoD CUI Registry; NIST SP 800-53 SI-10 (Information Input Validation); ICD 710
(Classification Management)

### CDS: High-Side Transfer Broker Unauthorized Access and Queue Tampering

*`cds-high-side-broker-tampering`. Custom rule. STRIDE tampering. CWE-284.*

**Description.** The high-side message broker that stages content for the CDS interface is a
critical security boundary. Unauthorized write access to its outbound queue bypasses the release
authority and sanitization gates.

**Impact.** If this risk remains unmitigated, injected content can reach the CDS for downward
release without ever passing through the controls that are meant to review it.

**Mitigation.** Restrict high-side broker write access exclusively to the post-approval application
service account, and enforce message integrity signing on every queue operation.

- Restrict write access to the high-side outbound transfer queue exclusively to the application
  service account that operates after release authority approval is confirmed, with no human
  accounts, no developer access, and no other service accounts.
- Sign each message for integrity at enqueue and verify it at dequeue.
- Restrict outbound queue read access to the CDS interface service account only.
- Set an aggressive message TTL on both queues to minimize the staging window for above-releasable
  content.
- Log every enqueue and dequeue event with the actor's identity, and alert immediately on any queue
  write from an unexpected identity.

**Detection logic.** Monitor the high-side broker queue write logs for any enqueue event from an
identity other than the approved post-approval service account. Additionally, alert on message
integrity verification failures at dequeue. Finally, monitor queue depth for an anomalous
accumulation that may indicate staged bulk content awaiting submission outside the normal workflow.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact then steps
on the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical,
since unauthorized write access to the high-side outbound queue nullifies every release authority
and sanitization control on the downward transfer path.

**False positives.** Three conditions hold: (1) write access to the high-side outbound queue is
restricted to the post-approval service account and enforced at the queue policy level, (2) message
integrity signing is implemented, and (3) all queue access events are logged, with alerting on
anomalous writes.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-8 (Transmission Confidentiality and Integrity); NIST SP 800-53
AC-3 (Access Enforcement); NIST SP 800-53 AU-2 (Event Logging); DoD CDS implementation guidance

### CDS: Inadvertent Above-Releasable Content Inclusion in Downward Release

*`cds-above-releasable-content-inclusion`. Custom rule. STRIDE information disclosure. CWE-212.*

**Description.** Content proposed for downward release through the CDS relies primarily on human
review. However, human review can miss above-releasable material embedded in file metadata, revision
history, or embedded objects.

**Impact.** If this risk remains unmitigated, above-releasable content that passes the CDS filter
constitutes a formal downward spill that requires incident response.

**Mitigation.** Enforce multi-layer sanitization before submission, and require explicit approval
from the human release authority before content is queued for the CDS.

- Implement automated sanitization that strips metadata, revision history, tracked changes, embedded
  objects, and document properties before human review. However, sanitization alone is not
  sufficient, so explicit sign-off from the release authority (logged with identity and timestamp)
  must be a mandatory gate before content enters the downward transfer queue.
- Maintain an allowlist of approved content types, and reject any format that the sanitization
  tooling cannot fully process.
- Log every sanitization action and its result in the transfer audit record.
- Apply a secondary content inspection after sanitization as a defense-in-depth check.

**Detection logic.** Audit the transfer submission logs for content that bypassed the sanitization
or human review step. Additionally, monitor for bulk submission patterns that may indicate review
fatigue or circumvention of the process. Finally, sample content after transfer, periodically
inspecting the content received on the low side for residual above-releasable markers as a quality
assurance check.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact then steps on
the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical
for any automated or partially automated downward release workflow. The consequence of a miss is a
classified spill, and no compensating control exists after content passes the CDS filter.

**False positives.** All content undergoes multi-layer automated sanitization, followed by a
mandatory review and approval from the human release authority, before it reaches the transfer
queue. Additionally, both steps are fully audit-logged.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html

**References.** DoD CDS implementation guidance; ICD 710 (Classification Management); NIST SP 800-53
SI-12 (Information Management and Retention); DoD Manual 5200.01 (Information Security Program)

### CDS: Low-to-High Content Integrity and Influence Risk

*`cds-low-to-high-influence`. Custom rule. STRIDE tampering. CWE-345.*

**Description.** The high-side receiver processes content from the low side that the CDS validates
as authorized for ingestion, but not as accurate. Thus, a compromised low-side system could send
subtly manipulated data that appears legitimate.

**Impact.** If this risk remains unmitigated, corrupted data ingested into the high-side environment
can compromise the integrity of the analysis or decisions that depend on it, without triggering any
content-inspection alert.

**Mitigation.** Implement independent high-side validation of the integrity of inbound low-side
content, and maintain anomaly detection on inbound data patterns.

- Apply schema validation and business logic checks to all inbound low-side content on the high
  side, rather than treating CDS approval as a guarantee of data integrity.
- Implement anomaly detection on inbound data patterns (statistical outliers, unexpected value
  ranges, or structural deviations from the baseline) that may indicate manipulation.
- Maintain a data provenance chain by logging the low-side source identity, the submission
  timestamp, and the content hash for every inbound transfer.
- For high-confidence, mission-critical data feeds, verify the data out of band against a secondary
  source where one is available.

**Detection logic.** Monitor inbound low-side data for statistical anomalies relative to historical
baselines. Additionally, alert on content that passes CDS inspection but fails high-side schema
validation or business logic checks. Finally, keep audit records of the provenance of each inbound
transfer for forensic reconstruction.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for a
high-side system that makes operational or analytical decisions based on low-side data feeds.
However, it is Medium for a system where low-side data is advisory or is cross-referenced against
independent high-side sources.

**False positives.** Inbound low-side data is treated as untrusted. Specifically, it undergoes
independent schema validation, anomaly detection, and provenance logging before it is used in any
high-side analytical or operational workflow.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html

**References.** NIST SP 800-53 SI-7 (Software, Firmware, and Information Integrity); NIST SP 800-53
AU-10 (Non-Repudiation); DoD CDS implementation guidance

### CDS: Malicious Insider Abuse of Authorized Release Privileges

*`cds-malicious-insider-release-abuse`. Custom rule. STRIDE information disclosure. CWE-654.*

**Description.** A cleared individual who legitimately holds submitter access or release authority
can knowingly use that access to move content that they know is not authorized for release. In this
case, no technical control is bypassed.

**Impact.** If this risk remains unmitigated, an authorized insider can cause an unauthorized
disclosure that is identical in consequence to any other downward spill, with no compensating
technical control available afterward.

**Mitigation.** Enforce two-person integrity on high-side release authority, so that the submitter
and the approver are different individuals. Additionally, deploy behavioral analytics on submission
patterns to surface deviations from an individual's baseline before a release occurs.

- Separate the submitter and release authority roles, so that no individual holds both and the
  approval workflow technically prevents self-approval.
- Require dual authorization to release any content above a defined sensitivity threshold, so that a
  single insider cannot complete a release alone.
- Monitor submission volume, timing, sensitivity, and deviation from each individual's baseline with
  user and entity behavior analytics (UEBA), since deliberately malicious content is built to pass
  content filters.
- Correlate submission anomalies with the insider threat program's other indicators, such as adverse
  personnel actions or an upcoming separation.
- Scope submitter and approver access to the content domains that each role requires, and rotate
  personnel in the release authority role periodically.

**Detection logic.** Monitor for submission patterns that deviate from an individual's historical
baseline, such as unusual volume, timing outside normal working hours, content sensitivity
inconsistent with the role, or submissions shortly before a known separation date. Additionally,
alert on any release approved without a distinct second reviewer when dual authorization is
configured. Finally, correlate CDS submission activity with the other insider threat indicators
available to the organization's insider threat program (for example, adverse HR actions, or
anomalous data staging or access patterns on the high-side network before a submission).

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at High. Impact then steps on
the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical
for any high-side submitter or release authority role, regardless of how well the technical
sanitization and approval workflow is implemented. In other words, this risk is independent of those
controls rather than a failure mode of them. Thus, application-layer controls alone cannot fully
mitigate it, and it requires integration with the organization's insider threat program.

**False positives.** Four conditions hold: (1) separation of duties is enforced between the
submitter and release authority roles, with no individual holding both, (2) two-person integrity is
required to release sensitive content, (3) UEBA-based behavioral monitoring is deployed on
submission activity, and (4) submission-pattern anomalies are correlated with the organization's
insider threat program.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

**References.** DoDD 5205.16 (The DoD Insider Threat Program); National Insider Threat Policy and
Minimum Standards (implementing EO 13587); NIST SP 800-53 AC-5 (Separation of Duties); NIST SP
800-53 PM-12 (Insider Threat Program); NIST SP 800-53 AU-6 (Audit Record Review, Analysis, and
Reporting)

### CDS: Misclassification and Insufficient Transfer Audit Trail

*`cds-misclassification-audit-gap`. Custom rule. STRIDE repudiation. CWE-778.*

**Description.** Classification correctness on a cross-domain transfer path, in either direction, is
a human judgment that the application cannot enforce technically. Thus, the application's main
contribution to spillage prevention is the completeness of the audit trail it produces.

**Impact.** If this risk remains unmitigated, an incomplete or tampered audit trail prevents a
spillage event from being reconstructed or attributed after the fact.

**Mitigation.** Implement a complete, tamper-evident transfer audit trail that captures the full
submission context, and forward it to a write-once SIEM.

- Generate an immutable audit record for every transfer submission. The record contains the
  authenticated user identity, the submission timestamp, the content identifier, the asserted
  classification marking, the schema validation result, the CDS submission status, and the CDS
  response code.
- Forward these records to a write-once SIEM that the application cannot modify.
- Implement anomaly detection on transfer patterns, and alert on atypical submission volumes,
  atypical content types, or marking values that are inconsistent with a user's historical pattern.
- Require re-authentication before bulk transfer submissions.

**Detection logic.** Monitor the transfer logs for four patterns, namely (1) submission volumes that
are atypical relative to the user's baseline, (2) marking values that are inconsistent with the
user's historical pattern, (3) submissions outside normal working hours, and (4) bulk submissions
immediately preceded by privilege changes.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High,
since the audit trail is the primary compensating control for misclassification risk. If the audit
trail is absent, the residual risk rises to Critical.

**False positives.** Three conditions hold: (1) transfer audit records capture the full submission
context, (2) the records are forwarded to a write-once SIEM, and (3) anomaly detection on transfer
patterns is active and tuned.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html

**References.** NIST SP 800-53 AU-2 (Event Logging); NIST SP 800-53 AU-9 (Protection of Audit
Information); DoD Insider Threat Program; ICD 710

### CDS: Release Authority Bypass on High-Side Downward Transfer

*`cds-release-authority-bypass`. Custom rule. STRIDE elevation of privilege. CWE-841.*

**Description.** The high-side submission workflow requires approval from the release authority
before content is queued for downward transfer. However, this approval gate can potentially be
bypassed through flaws in the workflow logic, direct broker writes, or privilege escalation.

**Impact.** If this risk remains unmitigated, unreviewed content can reach the CDS without ever
passing the mandatory human judgment of the release authority.

**Mitigation.** Enforce release authority approval as a server-side gate on every downward transfer
submission path. Additionally, restrict high-side broker write access to the approval-gated
application workflow only.

- Enforce release authority approval as server-side middleware on every submission ingestion path,
  not only on the primary UI workflow.
- Restrict write access to the high-side transfer broker queue exclusively to the application
  service account that runs after approval is confirmed.
- Validate an approval token at queue write time. Specifically, each queue write must carry a
  cryptographically signed approval token that is verified before the message is accepted.
- Log every release authority decision with the approver's identity, the timestamp, the content
  identifier, and the approval outcome.
- Alert on any queue write that is not accompanied by a valid approval token.

**Detection logic.** Monitor the high-side broker queue write logs for messages that lack valid
approval tokens. Additionally, alert on any submission API path that does not route through the
approval middleware. Finally, audit the approval workflow for race conditions by monitoring the time
between approval events and queue write events.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact then steps
on the highest of the asset's confidentiality, integrity, and availability ratings, moving one level
up at Confidential/Critical or above and one level down at Internal/Operational or below.
Additionally, likelihood moves with the asset's attractiveness and internet reachability. Once the
condition is confirmed, the finding is Critical, since no compensating control exists downstream of
a release authority bypass. Content that reaches the CDS without approval has not been reviewed for
releasability.

**False positives.** Three conditions hold: (1) every submission path enforces approval gating at
the server-side middleware layer, (2) high-side broker write access is restricted to the
post-approval application service account, and (3) approval tokens are cryptographically verified at
queue write time.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html

**References.** DoD CDS implementation guidance; NIST SP 800-53 AC-3 (Access Enforcement); NIST SP
800-53 AU-2 (Event Logging); ICD 710 (Classification Management)

### CDS: Transfer Broker Unauthorized Write and Queue Injection

*`cds-broker-queue-injection`. Custom rule. STRIDE tampering. CWE-284.*

**Description.** The message broker that stages content between the application and the CDS
interface is a critical security boundary. Direct write access to it bypasses the application's own
classification marking validation.

**Impact.** If this risk remains unmitigated, injected content reaches the CDS or the receiving
application without any application audit record of it.

**Mitigation.** Restrict broker write access exclusively to the authenticated application service
account, and enforce message integrity verification on dequeue.

- Restrict write access to every transfer queue to the application service account only, with no
  human accounts and no direct developer access.
- Similarly, restrict outbound queue read access to the CDS interface service account only.
- Sign each message for integrity at enqueue and verify the signature at dequeue to detect
  tampering.
- Enforce queue-level encryption at rest, and set an aggressive message TTL to minimize the staging
  window.
- Log every enqueue and dequeue event with the actor's identity, and alert on any enqueue from an
  identity other than the approved service account.

**Detection logic.** Monitor the broker access logs for enqueue events from any identity other than
the approved application service account. Additionally, alert on message integrity verification
failures at dequeue. Finally, monitor for anomalies in queue depth that indicate bulk injection
outside normal transfer patterns.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact then steps
on the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical,
since unauthorized write access to the broker nullifies every application-layer control on the
transfer path.

**False positives.** Three conditions hold: (1) broker write access is restricted to the application
service account and enforced at the queue policy level, (2) message integrity signing is
implemented, and (3) queue access logs are forwarded to the SIEM, with alerting on unexpected write
origins.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-8 (Transmission Confidentiality and Integrity); NIST SP 800-53
AC-3 (Access Enforcement); NIST SP 800-53 AU-2 (Event Logging)

### CDS: Transfer Interface Covert Channel Exposure

*`cds-transfer-interface-covert-channel`. Custom rule. STRIDE information disclosure. CWE-514.*

**Description.** A covert channel, whether timing-based, storage-based, or feedback-based, can carry
information across a CDS transfer interface without passing through the CDS content filter or being
authorized by the transfer policy.

**Impact.** If this risk remains unmitigated, a low-bandwidth but persistent exfiltration or
signaling path exists that content inspection alone cannot detect.

**Mitigation.** Implement transfer rate normalization on the CDS interface to degrade the bandwidth
of timing channels. Additionally, restrict CDS response signals to a binary approved or rejected
result, with no timing information that an observer could correlate.

- Implement transfer rate normalization on the CDS interface, using fixed inter-transfer intervals
  or jitter injection, to degrade the bandwidth of timing channels.
- Restrict CDS response signals to a binary approved or rejected result, with no timing information
  that an observer could correlate.
- Apply statistical analysis to transfer patterns to detect non-random timing that may indicate
  covert signaling.
- To close storage-channel avenues, normalize or strip approved metadata fields (such as filenames,
  timestamps, and page or record counts) that are not operationally required.

**Detection logic.** Monitor transfer inter-arrival times for non-random patterns with statistical
tests (for example, chi-squared or entropy analysis) that may indicate use of a timing channel.
Additionally, audit the approved metadata fields for unnecessary precision or variability that could
carry a storage-channel payload.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact then steps on
the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
timing and storage channels on any CDS submitter or receiver interface. Though these channels have
low bandwidth, they are persistent and hard to detect through content inspection alone.

**False positives.** A covert channel analysis has been formally conducted and documented for this
interface (NIST SP 800-53 SC-31). The analysis confirms that transfer rate normalization,
binary-only CDS response signaling, and metadata normalization are implemented.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-31 (Covert Channel Analysis); DoD CDS implementation guidance;
UCDMO CDS baseline requirements

### CDS: Unsafe Processing of CDS-Sourced Inbound Content

*`cds-unsafe-inbound-content`. Custom rule. STRIDE elevation of privilege. CWE-20.*

**Description.** The receiving application processes CDS-approved content from the high side with
less rigorous validation than it applies to data supplied directly by users. However, CDS approval
reflects releasability, not whether the content is safe to parse.

**Impact.** If this risk remains unmitigated, an approved document can still exploit a parser
vulnerability or poison the receiving application's data store.

**Mitigation.** Apply the same input validation and malware scanning to CDS-sourced content as to
any other externally sourced data.

- Process all inbound CDS content through the same validation pipeline as direct user uploads. That
  pipeline includes content-type verification, malware scanning, format-specific parser hardening
  (XXE disabled, macros disabled, and JavaScript disabled in PDF renderers), and file extension
  allow-listing.
- Do not grant CDS-sourced content elevated trust, and do not bypass input validation based on where
  the transfer came from.
- Log every inbound content receipt with its content identifier, type, size, and validation result.
- Alert on validation failures for CDS-sourced content.

**Detection logic.** Monitor the validation results for inbound CDS content, and alert on failures,
particularly mismatches between the declared and the actual content type. Additionally, track parser
exceptions on CDS-sourced content as potential indicators of exploitation.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the highest of the asset's confidentiality, integrity, and availability ratings, moving one level
up at Confidential/Critical or above and one level down at Internal/Operational or below.
Additionally, likelihood moves with the asset's attractiveness and internet reachability. Once the
condition is confirmed, the finding is High for an application that parses complex file formats
(Office, PDF, or XML). However, it is Medium for an application that consumes structured,
schema-validated data from the CDS.

**False positives.** All inbound CDS content passes through the same validation and malware scanning
pipeline as direct user uploads, with no bypass based on the CDS transfer origin.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html

**References.** NIST SP 800-53 SI-3 (Malicious Code Protection); NIST SP 800-53 SI-10 (Information
Input Validation); DoD CDS implementation guidance

### CSfC Network Encryptor Common-Mode Failure

*`network-encryptor-common-mode-failure`. Script rule. STRIDE information disclosure. CWE-653.*

**Description.** A CSfC network encryption architecture needs two independent layers from diverse
components, so a flaw in one cannot expose red traffic to the black side. A collapsed single layer,
or two layers sharing a vendor, codebase, or flaw, defeats that independence with no outward sign.

**Impact.** If this risk remains unmitigated, one flaw common to both layers, or a deployment
silently running one layer, lets classified or CUI plaintext cross the red/black boundary with the
same apparent assurance.

**Mitigation.** Confirm that the two required encryption layers are built from diverse,
independently sourced components, with no shared vendor, codebase, or known common vulnerability.

- Verify that both encryption layers required by the CSfC Capability Package are actually present
  and independently keyed. In other words, they must not be a single layer misconfigured to appear
  as two, nor two layers from the same vendor, or sharing underlying code, that a single
  vulnerability could defeat at once.
- Re-verify this independence periodically, since a hardware replacement, a firmware update, or a
  configuration change after the initial accreditation could silently collapse the two layers into
  one without any functional symptom.
- Maintain documented key management and rotation for each layer separately.

**Detection logic.** Audit the encryption architecture's documentation and configuration for
evidence that both required layers are present, independently keyed, and sourced from diverse
components. Additionally, confirm that a recurring re-verification process exists, distinct from the
one-time initial accreditation.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at High. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is Critical
for any CSfC-architected transport whose two-layer independence has not been verified since the
initial accreditation, or where both layers share a vendor or codebase.

**False positives.** This rule fires on every in-scope network encryptor asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once the two-layer independence is confirmed and a recurring re-verification process is in
place.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html

**References.** NSA Commercial Solutions for Classified (CSfC) Customer Handbook; NIST SP 800-53
SC-8 (Transmission Confidentiality and Integrity) and SC-13 (Cryptographic Protection)

### Deprecated TLS Versions and Weak Cipher Suites

*`deprecated-tls-weak-ciphers`. Custom rule. STRIDE information disclosure. CWE-327.*

**Description.** This TLS termination asset supports deprecated protocol versions or weak cipher
suites that known attacks, such as POODLE or SWEET32, can exploit.

**Impact.** If this risk remains unmitigated, a network-positioned adversary can decrypt protected
traffic or perform a protocol downgrade attack.

**Mitigation.** Restrict the TLS configuration to a minimum of TLS 1.2 (with TLS 1.3 preferred) and
to an approved, FIPS-compatible cipher suite list.

- Configure TLS to support only TLS 1.2 and TLS 1.3, and explicitly disable TLS 1.0, TLS 1.1, and
  SSL 3.0.
- Restrict cipher suites to those that provide forward secrecy (ECDHE key exchange) and strong
  symmetric ciphers (AES-128-GCM and AES-256-GCM). CHACHA20-POLY1305 is not a FIPS-approved
  algorithm, so leave it out wherever FIPS 140 validation applies.
- Disable the RC4, 3DES, NULL, EXPORT, and anonymous DH cipher suites.
- For Azure Application Gateway, apply the predefined TLS policy AppGwSslPolicy20220101S or an
  equivalent. For Azure Front Door, set the minimum TLS version to 1.2.
- Verify the configuration with automated TLS scanning on every deployment.

**Detection logic.** Run testssl.sh or sslyze against every TLS endpoint in the CI/CD pipeline, and
fail the build when it detects deprecated protocols or weak ciphers. Additionally, integrate the
Azure Security Center TLS recommendations into the compliance dashboard. Finally, schedule quarterly
TLS configuration scans through ACAS or Nessus.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact then steps on
the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Medium,
which corresponds to a CAT II STIG finding. However, it rises to High if the asset is
internet-facing and TLS 1.0 or 1.1 is enabled for compatibility with legacy clients.

**False positives.** The TLS configuration has been audited and confirmed to support only TLS 1.2 or
later with an approved cipher suite list. Additionally, this is documented in the SSP, with the scan
output as evidence.

**ASVS.** V12 - Secure Communication

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/TLS_Cipher_String_Cheat_Sheet.html

**References.** DISA Application Security and Development STIG V5R3 (APSC-DV-002010,
APSC-DV-002030); NIST SP 800-52r2 (Guidelines for TLS); NSA/CISA TLS Best Practices

### DoS-risky Access Across Trust-Boundary

*`dos-risky-access-across-trust-boundary`. Built-in rule. STRIDE denial of service. CWE-400.*

**Description.** An asset rated Critical or Mission-Critical for availability accepts flows from
callers in another trust boundary, possibly through intermediate hops, with no evidence of
throttling, quotas, or redundancy. Those callers can exhaust its resources with floods, slow
requests, or a few expensive requests.

**Impact.** If this risk remains unmitigated, an attacker can make an availability-critical function
unavailable for the duration of the attack. Because other components depend on the asset, the outage
can cascade through retries and queued work, which directly affects mission execution.

**Mitigation.** Rate-limit and quota every cross-boundary entry point to this availability-critical
asset, move maintenance access behind VPN or IP filtering, and deploy the asset redundantly.

- Enforce per-client and global rate limits, concurrency caps, request-size limits, timeouts, and
  pagination limits at the gateway in front of this asset, returning HTTP 429 instead of queuing
  unbounded work.
- Bound expensive operations (search, report generation, file processing, regular expressions, and
  GraphQL depth) with resource budgets, and move long-running work to queues with backpressure.
- Restrict administrative and maintenance flows to a VPN, private endpoint, or IP-allowlisted
  management network.
- Deploy the asset across availability zones behind a health-checked load balancer, and use circuit
  breakers in callers so one saturated dependency does not cascade.
- Put internet-facing entry points behind the provider's DDoS protection and WAF rate-based rules.
- Load-test against the documented availability objective to confirm the limits hold.

**Detection logic.** Review the gateway or ingress configuration for per-client rate limits,
connection and body-size limits, and timeouts. Then, run controlled load tests (k6, JMeter, or
Locust) against a non-production replica, including slow-request and expensive-query cases, and
record the request rate at which the latency or error-rate objectives are breached. Additionally,
confirm that the asset runs more than one instance across zones. Finally, in production, alert on
sustained HTTP 429 and 503 rates, connection saturation, and abnormal per-client request rates in
the WAF or gateway logs.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
asset's availability, and since the rule fires only at Critical availability or above, it lands at
Medium. However, it is one level lower when the link is VPN-protected or IP-filtered, or when the
asset is redundant. Each impact step moves one level up for a rating of Confidential/Critical or
above and one level down for Internal/Operational or below. Additionally, likelihood moves one level
with the asset's attractiveness (RAA) and internet exposure. Load balancers are excluded.

**False positives.** Three kinds of flow can be treated as false positives after review: (1) flows
whose target operations are cheap and bounded, (2) flows to assets deployed redundantly behind
autoscaling with enforced per-client rate limits, and (3) flows restricted to VPN or IP-allowlisted
callers.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html

**References.** CWE-400 (Uncontrolled Resource Consumption); CWE-770 (Allocation of Resources
Without Limits or Throttling); CAPEC-125 (Flooding); MITRE ATT&CK T1498 (Network Denial of Service);
MITRE ATT&CK T1499 (Endpoint Denial of Service); OWASP API Security Top 10:2023 API4 (Unrestricted
Resource Consumption); NIST SP 800-53 SC-5

### ICS/PACS Controller Unauthenticated Industrial Protocol Command Injection

*`ics-controller-unauthenticated-protocol`. Script rule. STRIDE tampering. CWE-306.*

**Description.** Industrial control protocols (Modbus, BACnet, and DNP3) and legacy access-control
protocols (Wiegand) have no native authentication. Thus, a controller that speaks one of them
accepts a command or configuration write from anyone who reaches it on the network or the wire.

**Impact.** If this risk remains unmitigated, an attacker who reaches the controller's segment or
wiring can inject commands or rewrite its logic exactly as the legitimate control system or badge
reader would.

**Mitigation.** Segment ICS and PACS controller traffic from the general IT network, and apply the
strongest authentication that the protocol supports, such as OSDP Secure Channel for access control
and protocol-aware filtering for industrial protocols.

- Place ICS and PACS controllers on a dedicated, segmented network that is isolated from the general
  IT network, with protocol-aware filtering (an industrial firewall or a protocol-aware IDS) at the
  boundary, rather than relying on the controller's own protocol to enforce anything.
- Replace legacy, unauthenticated access-control wiring (Wiegand) with OSDP Secure Channel where the
  hardware supports it, since Wiegand's cleartext credential transmission is trivially sniffed and
  replayed.
- Where the industrial protocol itself has no authentication option at all, treat network
  segmentation and physical access to the wiring as the only real controls, and document them as
  such, rather than assuming the protocol provides any assurance.

**Detection logic.** Audit the network segmentation of ICS and PACS controller traffic, and confirm
its isolation from the general IT network and protocol-aware filtering at the boundary.
Additionally, inventory the access-control hardware for Wiegand versus OSDP Secure Channel
deployment.

**Risk assessment.** Likelihood starts at Likely, and impact starts at High. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Critical for any ICS or
PACS controller that is reachable from the general IT network with no protocol-aware filtering, or
for any access-control panel that still uses unauthenticated Wiegand wiring where OSDP Secure
Channel hardware is available.

**False positives.** This rule fires on every in-scope ICS controller asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once network segmentation and the strongest available protocol authentication are
confirmed.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html

**References.** CWE-306 (Missing Authentication for Critical Function); MITRE ATT&CK for ICS T0855
(Unauthorized Command Message) and T0836 (Modify Parameter); UFC 4-010-06 (Cybersecurity of
Facility-Related Control Systems); NIST SP 800-82 (Guide to Operational Technology Security)

### Missing Network Micro-Segmentation

*`missing-network-micro-segmentation`. Script rule. STRIDE information disclosure. CWE-653.*

**Description.** The workload lacks an explicit, default-deny network policy. As a result, it allows
unrestricted east-west traffic within the cluster.

**Impact.** If this risk remains unmitigated, the compromise of a single pod gives an attacker
unrestricted network reach to every other workload in the cluster.

**Mitigation.** Implement strict Kubernetes NetworkPolicies.

- Apply a default-deny NetworkPolicy to the namespace first.
- Add explicit allow rules scoped to only the specific source and destination pods and ports that
  the workload genuinely requires, using label selectors rather than namespace-wide allows.
- Enforce this through policy-as-code, rather than relying on manual application to each namespace.

**Detection logic.** Run kubectl get networkpolicy --all-namespaces, and flag any namespace that has
no NetworkPolicy objects, or that lacks a default-deny baseline. Then, cross-reference the result
against the cluster's policy-as-code bundle for a cluster-wide enforcement policy.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
highest of the asset's confidentiality, integrity, and availability ratings, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the condition is
confirmed, the finding is Medium in isolation. However, it compounds sharply with any single-pod
compromise elsewhere in the cluster, since the absence of segmentation is what turns one compromised
pod into unrestricted reach across every other workload that shares the cluster.

**False positives.** This rule fires on every in-scope container, unless it sits (directly or
nested) in a network-policy-namespace-isolation trust boundary, which is how the model shows a
namespace-level default-deny policy. Thus, model namespace isolation that way, rather than disposing
of each container separately. Otherwise, log a confirmed-compliant asset as mitigated through
risk_tracking once a default-deny NetworkPolicy is confirmed to be enforced for its namespace.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-7 (Boundary Protection); NIST SP 800-207 (Zero Trust
Architecture); CIS Kubernetes Benchmark

### Missing Network Segmentation

*`missing-network-segmentation`. Built-in rule. STRIDE elevation of privilege. CWE-1008.*

**Description.** An asset with an RAA of 50% or higher that is either sensitive or a data store
shares a network segment, with no trust boundary, with lower-trust components that have no
legitimate direct connection to it, such as clients, web tiers, build pipelines, or monitoring
hosts.

**Impact.** If this risk remains unmitigated, compromising the most exposed component in the
segment, typically an internet-facing web tier, gives an attacker direct access to the asset's
database ports, management interfaces, and internal services. Defense in depth collapses into a
single layer.

**Mitigation.** Place this high-value asset in its own network segment with default-deny rules that
admit only its documented callers and ports.

- Separate this asset from lower-trust components (web servers, CMSs, clients, build tooling, and
  monitoring hosts) in a dedicated subnet, VNet or VPC, or namespace with default-deny ingress and
  egress.
- Admit only the documented sources and ports through security groups, firewall rules, or Kubernetes
  NetworkPolicies, and deny lateral traffic inside shared segments.
- Prefer private endpoints for PaaS data services.
- Where workloads share a cluster, add service-mesh authorization with mTLS and per-service
  policies.
- Enable flow logging to baseline and alert on traffic into the segment, and keep the segmentation
  reflected in the boundary diagram and the ports, protocols, and services list.

**Detection logic.** Export the NSG, security-group, and NetworkPolicy rules for the segment, and
confirm that the sensitive asset admits only its documented callers and ports. Then, from a
lower-trust host in the same segment, attempt TCP connections to the asset's service and management
ports (with nmap), and expect them to be blocked. Additionally, review the flow logs (NSG flow logs
or VPC Flow Logs) for traffic from unexpected sources. Finally, audit Kubernetes NetworkPolicy for
namespaces that have no default-deny policy.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Since the rule fires
only at a high RAA, the finding usually lands at Possible likelihood. Impact steps on the highest of
the asset's own ratings, moving one level up for a rating of Confidential/Critical or above and one
level down for Internal/Operational or below. Additionally, likelihood moves one level with the
asset's attractiveness (RAA) and internet exposure.

**False positives.** Two cases can be treated as false positives after review: (1) segments in which
every co-resident asset is hardened and protected to the same level as the most sensitive one, and
(2) segments where microsegmentation (per-workload NSGs, Kubernetes NetworkPolicies, or service-mesh
authorization) enforces the same isolation as a separate segment, but is not represented as a trust
boundary in the model. However, prefer modeling the real boundary.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Network_Segmentation_Cheat_Sheet.html

**References.** CWE-653 (Improper Isolation or Compartmentalization); MITRE ATT&CK TA0008 (Lateral
Movement); MITRE ATT&CK T1210 (Exploitation of Remote Services); NIST SP 800-53 SC-7, SC-7(5), AC-4;
NIST SP 800-207

### Missing Route Origin Validation on Self-Managed External Routing

*`self-managed-missing-rpki-route-validation`. Custom rule. STRIDE spoofing. CWE-346.*

**Description.** This asset's self-managed external routing has no confirmed route origin
authorization or RPKI validation.

**Impact.** If this risk remains unmitigated, an accepted bogus route announcement can redirect this
asset's traffic onto an attacker-influenced path without ever triggering a firewall rule.

**Mitigation.** Enable RPKI-based route origin validation on this asset's external routing
adjacencies, and register route origin authorizations for its advertised prefixes.

- Register Route Origin Authorizations (ROAs) for every prefix that this asset originates, and
  enable RPKI-based route origin validation on its external routing adjacencies to reject invalid
  announcements.
- Apply prefix and max-prefix filtering on peering sessions, as a defense-in-depth backstop against
  both malicious hijacks and operational route leaks.

**Detection logic.** Review the router configuration on each external BGP adjacency for route origin
validation against an RPKI validator. Then, look up the advertised prefixes in a public RPKI
validator to confirm that a route origin authorization covers each one.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any self-managed asset with an external routing adjacency and no RPKI route origin validation.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that RPKI route origin validation and ROA registration are in place
for this asset's routing adjacencies. Additionally, this finding does not apply to assets with no
self-managed external routing, or where routing is provided by the enterprise-managed landing zone.
The finding is raised once per network trust boundary that holds self-managed assets. Specifically,
it lands on that boundary's edge asset (a gateway, load balancer, reverse proxy, WAF, network
encryptor, or IDS/IPS) where one is modeled, and otherwise on the first such asset by id.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-7 (Boundary Protection); RFC 6480 (RPKI); NIST SP 800-189
(Resilient Interdomain Traffic Exchange)

### Missing Web Application Firewall (WAF)

*`missing-waf`. Built-in rule. STRIDE tampering. CWE-1008.*

**Description.** A web application or web service is reached across a network trust boundary with no
WAF in the path. Thus, nothing filters requests for common attack payloads or rate-limits scanners,
and there is no place to apply a virtual patch before a code fix ships.

**Impact.** If this risk remains unmitigated, scanners and exploit kits probe the application at
full speed with no filtering or alerting. Additionally, mass exploitation after a public CVE (such
as Log4Shell) reaches it with no compensating control.

**Mitigation.** Route all traffic to this web application or API through a WAF running the OWASP
Core Rule Set or provider managed rules in prevention mode, and lock the origin to accept traffic
only from the WAF.

- Make the WAF the only network path to the application by restricting the origin to it (a private
  endpoint, a gateway-subnet access restriction, or an origin-verification header).
- Start in detection mode to tune false positives, then switch to prevention mode with a documented
  paranoia level and exclusion list.
- Enable rate-based rules, bot management, IP reputation filtering, and request body size limits as
  appropriate.
- Use the WAF to virtually patch newly disclosed vulnerabilities while code fixes ship.
- Forward WAF logs to the SIEM, and alert on spikes in blocked requests and on rule hits against
  sensitive endpoints.
- Treat the WAF as defense in depth only, since it does not replace input validation and output
  encoding in the application.

**Detection logic.** Trace the network path from each external caller to the application, and
confirm that a WAF is present and in prevention mode (the Azure WAF policy mode, the AWS WAF web ACL
association, or ModSecurity SecRuleEngine On). Next, confirm that the origin rejects requests that
bypass the WAF by calling the origin directly. Then, send benign test signatures, such as a ' OR
1=1-- parameter or a ../../etc/passwd path, and confirm that they are blocked and logged. Finally,
review the WAF logs in the SIEM for active rule hits.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
integrity of the data that the asset processes, moving one level up for a rating of
Confidential/Critical or above and one level down for Internal/Operational or below. Additionally,
likelihood moves one level with the asset's attractiveness (RAA) and internet exposure. Raise the
finding for internet-facing applications in DoD environments, where a WAF at the boundary is an
expected SCCA component.

**False positives.** Targets that are reachable only through a WAF, or through a reverse proxy with
an enforcing WAF module (ModSecurity, Coraza, or a cloud WAF policy in prevention mode), that the
model does not show can be treated as false positives after review. However, prefer modeling the
WAF.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Virtual_Patching_Cheat_Sheet.html

**References.** CWE-693 (Protection Mechanism Failure); MITRE ATT&CK T1190 (Exploit Public-Facing
Application); MITRE ATT&CK T1595.002 (Vulnerability Scanning); NIST SP 800-53 SC-7, SI-4

### No Macro or Micro-Segmentation of Self-Managed Network

*`self-managed-network-no-segmentation`. Custom rule. STRIDE elevation of privilege. CWE-653.*

**Description.** This asset's self-managed network permits workload-to-workload traffic by default,
rather than restricting it to an explicit, allow-listed baseline.

**Impact.** If this risk remains unmitigated, the compromise of a single host on the network gives
an attacker unrestricted reach to every other host on it.

**Mitigation.** Map the communication paths that this network actually requires, and implement
default-deny macro- and micro-segmentation that permits only that mapped baseline.

- Document the communication paths that the tiers and workloads actually require.
- Implement default-deny segmentation (firewall, NSG, or NACL rules, or an equivalent) that permits
  only that mapped baseline. In other words, deny-all is the starting posture, and explicit allow
  rules are added only where they are justified.
- Place internet-facing services, administrative planes, and sensitive data stores in network
  segments that are distinct from each other and from lower-trust systems, rather than on a shared
  flat network.

**Detection logic.** Compare the firewall and ACL rule base of this network with a map of the
communication paths it requires. Then, scan from a low-trust segment to confirm that only the mapped
paths are reachable, and that the default action is deny.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is Critical for any self-managed network with no mapped, default-deny
segmentation between trust tiers.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that default-deny macro- and micro-segmentation is implemented
against a documented communication baseline. Additionally, this finding does not apply to assets in
the enterprise-managed landing zone, where segmentation is a platform-inherited control.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-7 (Boundary Protection); NIST SP 800-207 (Zero Trust Architecture)

### Rogue Access Point and Evil-Twin Credential Harvesting on Self-Managed Wireless

*`self-managed-rogue-ap-credential-harvesting`. Custom rule. STRIDE spoofing. CWE-300.*

**Description.** This asset's self-managed wireless network has no confirmed detection for a rogue
access point that impersonates its own SSID.

**Impact.** If this risk remains unmitigated, a nearby evil-twin access point can harvest client
credentials directly over the air, bypassing every wired-side control.

**Mitigation.** Deploy rogue access point (evil-twin) detection for this self-managed wireless
network. Additionally, require mutual authentication, such as EAP-TLS or another
certificate-validated method, that resists credential harvesting by an impersonating access point.

- Deploy wireless intrusion detection that can identify rogue or impersonating access points
  broadcasting this network's SSID, and that alerts the SOC on detection.
- Require a wireless authentication method with mutual or server certificate validation (EAP-TLS, or
  PEAP or EAP-TTLS with certificate pinning).
- With such a method, a client can detect and reject an impersonating access point, whereas a
  credential-harvesting-prone method can be captured by any access point that broadcasts the right
  SSID.

**Detection logic.** Confirm that wireless intrusion detection is deployed and alerts on an
evil-twin access point, by standing up a test access point with the production SSID. Additionally,
review the client configuration for server certificate validation under EAP.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact then steps
on the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any self-managed wireless network with no rogue access point detection and a wireless authentication
method that an impersonating access point can harvest credentials from.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that rogue access point detection is active and that wireless
authentication resists credential harvesting. Additionally, this finding does not apply to assets
with no self-managed wireless network, or where wireless is provided by the enterprise-managed
landing zone. The finding is raised once per network trust boundary that holds self-managed assets.
Specifically, it lands on that boundary's edge asset (a gateway, load balancer, reverse proxy, WAF,
network encryptor, or IDS/IPS) where one is modeled, and otherwise on the first such asset by id.

**Cheat sheet.** https://csrc.nist.gov/pubs/sp/800/153/final

**References.** NIST SP 800-53 SC-40 (Wireless Link Protection); NIST SP 800-153 (Guidelines for
Securing WLANs)

### Rogue Ground Station Impersonation

*`space-ground-station-rogue-uplink`. Script rule. STRIDE spoofing. CWE-306.*

**Description.** A ground station that uplinks commands to a spacecraft can be impersonated if
command authentication relies on the link's obscurity rather than cryptographic verification. A
rogue ground station can then issue commands the spacecraft accepts as legitimate.

**Impact.** If this risk remains unmitigated, an adversary with an unauthorized ground station can
command the spacecraft directly, bypassing every control of this organization's ground segment, with
no cryptographic check onboard.

**Mitigation.** Authenticate every command uplink cryptographically, and monitor for command or
telemetry sessions that originate from an unrecognized ground station.

- Authenticate every command uplinked to the spacecraft cryptographically, rather than relying on
  link obscurity, frequency coordination, or physical access to the ground station alone as the
  control.
- Monitor for command or telemetry sessions that originate from an unrecognized ground station
  identity, and alert on any uplink attempt that fails authentication, rather than silently dropping
  it.
- Protect the ground station's own command-origination credentials in the same way as any other
  high-value signing key, since their compromise is functionally equivalent to legitimately
  operating a rogue ground station.

**Detection logic.** Audit the command-uplink protocol for cryptographic authentication, as opposed
to reliance on obscurity, frequency coordination, or physical access alone. Additionally, review the
monitoring coverage for uplink attempts that fail authentication or come from an unrecognized
origin.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at High. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Critical for any ground
station whose command uplink relies on link obscurity rather than cryptographic authentication, or
where no monitoring exists for unauthorized uplink attempts.

**False positives.** This rule fires on every in-scope space ground station asset by design, so no
tag suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it
as mitigated once cryptographic command authentication and monitoring for unauthorized uplinks are
confirmed.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html

**References.** MITRE SPARTA (Space Attack Research and Tactic Analysis) for Rogue Ground Station
and Unauthorized Uplink; NIST IR 8401 (Satellite Ground Segment Security); NIST SP 800-53 IA-3
(Device Identification and Authentication)

### Unencrypted Communication

*`unencrypted-communication`. Built-in rule. STRIDE information disclosure. CWE-319.*

**Description.** This link uses an unencrypted protocol (such as HTTP, LDAP, plain JDBC, SMTP, FTP,
or Telnet) to carry authentication data or data assets whose rating requires protection in transit.
Thus, anyone on the network path can see the traffic. The rule excludes monitoring, local file,
in-process, and inter-process traffic.

**Impact.** If this risk remains unmitigated, a network-positioned attacker can read the data in
transit, including passwords and tokens that grant further access, and change it without detection.
For CUI, unencrypted transmission violates NIST SP 800-171 3.13.8 and NIST SP 800-53 SC-8.

**Mitigation.** Encrypt this link with TLS 1.2 or higher (TLS 1.3 preferred) using FIPS-approved
cipher suites and full certificate validation, or mutual TLS between services.

- Replace the plaintext protocol with its TLS equivalent (HTTPS, LDAPS, AMQPS, or database TLS such
  as PostgreSQL sslmode=verify-full).
- Restrict TLS to FIPS-approved cipher suites with forward secrecy (NIST SP 800-52 Rev. 2), and
  disable SSL, TLS 1.0, and TLS 1.1.
- Validate the server certificate chain and hostname in every client, and never disable verification
  in code or configuration.
- Use mutual TLS for service-to-service traffic inside a cluster or VNet, through a service mesh or
  application configuration.
- Enable HSTS on browser-facing endpoints.
- Manage certificates centrally with automated renewal from an internal CA, or DoD PKI for DoD
  systems.
- Where a legacy protocol cannot be upgraded, tunnel it through IPsec or a TLS wrapper.

**Detection logic.** Scan the service endpoints with testssl.sh, sslyze, or nmap --script
ssl-enum-ciphers, and confirm that TLS is required, plaintext ports are closed, and only TLS 1.2 or
later with approved ciphers is offered. Additionally, check the database and broker client
connection strings for encryption and certificate validation settings (such as Encrypt=Strict or
sslmode=verify-full). Capture traffic on a test segment (with tcpdump or Wireshark) to confirm that
no cleartext payloads cross it. Finally, review the mesh's PeerAuthentication for STRICT mode.

**Risk assessment.** Likelihood starts at Possible, one level higher across a network trust
boundary, and impact starts at Medium. Impact steps on the higher of the confidentiality and
integrity of the data on the link, and authentication data in cleartext counts as Confidential. Each
impact step moves one level up for a rating of Confidential/Critical or above and one level down for
Internal/Operational or below. Additionally, likelihood moves one level with the asset's
attractiveness (RAA) and internet exposure. Treat any transfer of a plaintext credential or token
across a trust boundary as High.

**False positives.** Two kinds of link can be treated as false positives after verification: (1)
links where all sensitive content is encrypted end to end at the message or document level, and (2)
intra-pod or sidecar-mediated traffic where a service mesh transparently enforces mTLS. In the
second case, fix the model's protocol to reflect it.

**ASVS.** V12 - Secure Communication

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html

**References.** CWE-319 (Cleartext Transmission of Sensitive Information); CAPEC-94 (Adversary in
the Middle); MITRE ATT&CK T1040 (Network Sniffing); MITRE ATT&CK T1557 (Adversary-in-the-Middle);
OWASP Top 10:2025 A04 (Cryptographic Failures); NIST SP 800-53 SC-8, SC-8(1); NIST SP 800-52 Rev. 2

### Unguarded Access From Internet

*`unguarded-access-from-internet`. Built-in rule. STRIDE elevation of privilege. CWE-501.*

**Description.** An in-scope asset rated Confidential or Critical or higher accepts flows directly
from an internet-side client, with no guarding component (a reverse proxy, gateway, WAF, load
balancer, or bastion) in between. The rule excludes load balancers themselves, and HTTP(S) access to
web servers and CMSs, which is expected by design.

**Impact.** If this risk remains unmitigated, internet-wide scanners and exploit campaigns reach the
sensitive asset with no filtering, rate limiting, or protocol break. A single unpatched
vulnerability or exposed management interface on the asset then becomes exploitable from anywhere.

**Mitigation.** Remove direct internet reachability from this asset and route all inbound traffic
through a reverse proxy, API gateway, or WAF in a DMZ, with administrative access only through a
bastion or VPN.

- Remove public IP addresses and endpoints from this asset, and place it in a private subnet.
- Expose only the paths that must be public through a guarding component (an application gateway or
  load balancer with WAF, an API gateway, or a hardened reverse proxy) that terminates TLS, filters
  requests, and rate-limits.
- Restrict the asset's inbound rules to that component's subnet.
- Route administrative access (SSH, RDP, and management consoles) through a bastion or zero-trust
  access broker with MFA and session logging, never through a public port.
- For file exchange, use a store-and-forward transfer host in the DMZ instead of exposing internal
  file servers.
- Scan the external attack surface regularly to confirm nothing else is exposed, and for DoD
  systems, follow the DISA SCCA boundary architecture.

**Detection logic.** Enumerate the public IP addresses and public endpoints in the cloud inventory
(Azure Resource Graph or AWS Config), and run an external port scan (nmap, or a Shodan or Censys
lookup of the owned ranges) to list the services reachable from the internet. Then, map each
reachable service back to the model, and confirm that a guarding component sits in front of it.
Finally, check the NSG and security-group rules for 0.0.0.0/0 or Internet service-tag sources on
non-web ports.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Low. Impact steps on the
highest of the asset's own ratings, moving one level up for a rating of Confidential/Critical or
above and one level down for Internal/Operational or below. Additionally, likelihood moves one level
with the asset's attractiveness (RAA) and internet exposure. Treat any directly exposed
administrative protocol (SSH, RDP, or database ports) as High regardless of score.

**False positives.** Assets where a component not shown in the model applies equivalent filtering,
such as a cloud WAF or API gateway in front, or a zero-trust access broker for administrative
protocols, can be treated as false positives after verification. However, prefer adding that
component to the model.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html

**References.** CWE-668 (Exposure of Resource to Wrong Sphere); MITRE ATT&CK T1190 (Exploit
Public-Facing Application); MITRE ATT&CK T1133 (External Remote Services); NIST SP 800-53 SC-7,
SC-7(5), AC-17; DISA Cloud Computing SRG (SCCA)

### Unguarded Direct Datastore Access

*`unguarded-direct-datastore-access`. Built-in rule. STRIDE elevation of privilege. CWE-501.*

**Description.** A data store rated Confidential or Critical or higher accepts connections directly
from an asset in another trust boundary, rather than through a mediating application service. The
rule excludes DevOps deployment access, LDAP stores accessed by their identity provider, and file
servers accessed over file-transfer protocols.

**Impact.** If this risk remains unmitigated, compromising the caller exposes the store's full
native query capability, namely bulk reads, schema discovery, and writes, rather than only what an
application API allows. Such access also bypasses application-level authorization and audit.

**Mitigation.** Remove direct cross-boundary access to this datastore by placing an application
service or API in front of it, and restrict the datastore's network rules to that service alone.

- Route every cross-boundary data access through an application tier or API that authenticates the
  caller, authorizes each operation, validates input, and exposes only the queries the business
  needs, so no external component holds database credentials or a network path.
- Restrict the datastore's firewall to the application tier's subnet or private endpoint, and
  disable public network access.
- Give reporting and analytics consumers a read-only replica, a curated view, or an export pipeline
  instead of the primary store.
- Where direct access is unavoidable (DBA administration), require a bastion or just-in-time access
  path with MFA and session recording.
- Send connection and privileged-statement audit logs to the SIEM.

**Detection logic.** List the data store's allowed network sources (firewall rules, private endpoint
approvals, security groups, or pg_hba.conf), and map each one to its trust boundary. Then, review
the database logins by source address and account over a 30-day window (from SQL audit, CloudWatch,
or Log Analytics), and flag connections that do not originate from the application tier.
Additionally, confirm that public network access is disabled (Azure SQL or Cosmos DB
publicNetworkAccess, or RDS PubliclyAccessible). From a host in each non-application trust boundary,
attempt a TCP connection to the store's native port (with nmap or Test-NetConnection), and expect it
to be blocked. Furthermore, list the database accounts used by callers outside the application tier,
along with their granted roles, since shared or db_owner-class and rds_superuser-class accounts are
the case that raises the finding. Finally, alert on logins from source addresses outside the
application tier's subnet.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
highest of the data store's own ratings, moving one level up for a rating of Confidential/Critical
or above and one level down for Internal/Operational or below. Additionally, likelihood moves one
level with the asset's attractiveness (RAA) and internet exposure. Raise the finding where the
external caller uses a shared or highly privileged database account.

**False positives.** Callers that are effectively part of the data store's own trust zone, such as a
dedicated replication or backup agent administered together with the store, can be treated as false
positives after review.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html

**References.** CWE-668 (Exposure of Resource to Wrong Sphere); CWE-284 (Improper Access Control);
MITRE ATT&CK T1213 (Data from Information Repositories); MITRE ATT&CK T1078 (Valid Accounts); NIST
SP 800-53 AC-3, AC-4, SC-7

## Application

### Application Cache Poisoning and Sensitive Data Persistence

*`cache-poisoning-data-persistence`. Custom rule. STRIDE information disclosure. CWE-524.*

**Description.** The asset serves responses from an application-level cache with one of two
weaknesses. Either (1) its cache keys may not include every parameter that affects the response, or
(2) its cache server is reachable without authentication.

**Impact.** If this risk remains unmitigated, one user's cached response, including sensitive data,
can be served to a different user. Alternatively, anyone on the internal network can read or write
the cache server directly.

**Mitigation.** Include every response-influencing parameter in cache keys, enforce authentication
on cache servers, and apply TTLs that are appropriate for CUI.

- Include every parameter that influences the response (such as the user ID, tenant ID, role, and
  content type) in the cache key, and never cache user-specific responses under user-agnostic keys.
- Require authentication on every cache connection (Redis AUTH or Entra ID authentication), and
  restrict network access to the application pods that need it.
- Set a TTL on every entry that holds user data, and keep CUI cached for no longer than 15 minutes.
- Never cache responses that contain session tokens, credentials, or CUI in a shared layer, and use
  private caches for sensitive per-user data.

**Detection logic.** Scan the internal network for unauthenticated Redis or Memcached ports (6379
and 11211) that are accessible from application pods. Additionally, test cache key scoping by making
the same request as two different users, and verify that the responses are not interchangeable.
Finally, inspect the cache TTL configuration for entries that contain sensitive data, and alert on
entries without a TTL.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for a
Redis or Memcached instance that has no authentication and is accessible to multiple application
pods. Furthermore, it is Critical if session tokens or CUI are cached at the shared layer without
proper key scoping.

**False positives.** Four conditions hold: (1) the cache server requires authentication, (2) it is
network-restricted to only the authorized application pods, (3) the cache keys include every user-
and tenant-scoping parameter, and (4) no CUI or session data is stored at the shared cache layer.

**ASVS.** V14 - Data Protection

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-28 (Protection of Information at Rest); NIST SP 800-53 AC-3
(Access Enforcement); OWASP Cache Poisoning

### Background Job Parameter Injection and Authorization Bypass

*`background-job-security`. Custom rule. STRIDE elevation of privilege. CWE-863.*

**Description.** The asset processes background jobs whose parameters originate from earlier user
input, without re-validating the user's authorization when the job executes.

**Impact.** If this risk remains unmitigated, a job can execute with permissions that the user no
longer holds, or with parameters altered by anyone who has access to the queue.

**Mitigation.** Re-validate user permissions when a job executes, not only when it is enqueued, and
restrict queue write access to the application service account only.

- Re-validate the originating user's current permissions when a job is dequeued and executed, rather
  than assuming that the permissions granted at enqueue time are still valid.
- Store only the minimum necessary parameters in job payloads. Specifically, avoid storing CUI or
  credentials in job queue messages, and instead reference them by ID and fetch them at execution
  time with fresh authorization checks.
- Restrict queue write access to the application service account only, with no direct user or
  external access to the job queue.
- Sanitize job parameters against injection before building any downstream queries or commands.
- Sign job payloads to detect parameter tampering in transit.

**Detection logic.** Test for a time-of-check to time-of-use (TOCTOU) gap by enqueuing a job with a
user token, revoking that user's permissions before the job executes, and verifying that the job is
rejected at execution time. Additionally, attempt to write directly to the job queue with a
credential other than the service account's, and verify that the write is rejected. Finally, monitor
the job execution logs for authorization failures that may indicate parameter injection attempts.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is Medium for a background job that processes non-CUI data. However, it rises
to High for a job that performs bulk CUI operations or cross-tenant actions, or that executes with
elevated service account privileges.

**False positives.** Three conditions hold: (1) every background job re-validates user permissions
at execution time, (2) the job queues are accessible only to the application service account, and
(3) no CUI is stored in job payloads.

**ASVS.** V8 - Authorization / V2 - Validation and Business Logic

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html

**References.** NIST SP 800-53 AC-3 (Access Enforcement); CWE-367 (TOCTOU Race Condition); NIST SP
800-53 AU-3 (Content of Audit Records)

### Bulk Import/Export Data Abuse

*`bulk-import-export-abuse`. Custom rule. STRIDE information disclosure. CWE-862.*

**Description.** The asset supports bulk data import or export without per-record authorization
checks or a bounded scope. Thus, it is exposed to formula injection, mass overwrites, and unbounded
data exposure.

**Impact.** If this risk remains unmitigated, a low-privilege user can export an entire dataset,
well beyond what individual record access would allow. Alternatively, the user can overwrite
authoritative records at scale.

**Mitigation.** Sanitize every exported cell value against formula injection, enforce per-user scope
on export queries, and enforce authorization checks on bulk import operations.

- Sanitize every string value written to a CSV or Excel export by prefixing dangerous leading
  characters (=, +, -, @, tab, and carriage return) with a single quote or a space.
- Enforce per-user data scope on every export query by applying the same row-level security as
  individual record access, and never export the full table.
- Implement hard size limits, with pagination, on both import and export operations.
- Require re-authentication or MFA confirmation before a bulk export of CUI.
- Log every bulk export with the requesting user's identity, the timestamp, and the record count.

**Detection logic.** Test the export endpoints by requesting an export with a low-privilege token,
and verify that the result set includes no records beyond that token's authorized scope.
Additionally, submit import files that contain formula injection payloads, and verify that those
payloads are sanitized in later exports. Finally, monitor export API calls for result sets that are
unusually large relative to the requesting user's normal access pattern.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
an export of a CUI dataset without per-user scoping, and Medium for an import operation with
authorization checks. However, it rises to Critical if export is available to unauthenticated or
low-privilege users.

**False positives.** Three conditions hold: (1) export operations enforce row-level security
identical to individual record access, (2) every exported string value is sanitized against formula
injection, and (3) export size is bounded by a hard per-request limit.

**ASVS.** V5 - File Handling / V8 - Authorization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html

**References.** OWASP CSV Injection; NIST SP 800-53 AC-3 (Access Enforcement); NIST SP 800-53 SC-5
(Denial-of-service Protection)

### CI/CD Pipeline and Admission-Policy Tampering Outside Repository Trail

*`cicd-pipeline-tampering-outside-repo`. Script rule. STRIDE tampering. CWE-1357.*

**Description.** An identity with access to the CI/CD platform's own console can modify the pipeline
definition or its gate policies directly. In doing so, it bypasses the source-controlled pipeline
file and leaves no pull-request trail.

**Impact.** If this risk remains unmitigated, a security gate can be silently disabled outside code
review. Thus, the gate that a reviewer approved is no longer the one that actually runs.

**Mitigation.** Restrict who can modify this pipeline's definition, or its admission and gate
policies, directly through the CI/CD platform's console or API. Additionally, log every such change,
even when it does not originate from a repository commit.

- Where the CI/CD platform allows pipeline or policy edits outside the repository (through the
  console UI or direct API calls), restrict that capability to a minimal administrative group that
  is distinct from ordinary contributors.
- Forward every such change to the SIEM, regardless of whether it originated from a commit.
- Where the platform supports it, prefer a configuration that sources the pipeline definition
  exclusively from the repository, namely true pipeline-as-code with no console override capability.

**Detection logic.** Audit the CI/CD platform's access-control configuration for who can edit
pipeline definitions or gate policies outside a repository commit. Then, confirm that such changes
are forwarded to the SIEM.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is High for any pipeline
where a non-administrative identity can alter the pipeline definition or gate policies outside the
repository's pull-request trail.

**False positives.** This rule fires on every in-scope build pipeline asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once pipeline and policy edits outside the repository are confirmed to be restricted to a
minimal administrative group and logged to the SIEM.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html

**References.** NIST SP 800-218 (SSDF 1.1) PO.3, PS.1; NIST SP 800-53 CM-3 (Configuration Change
Control)

### Code Backdooring

*`code-backdooring`. Built-in rule. STRIDE tampering. CWE-912.*

**Description.** A build pipeline, source repository, or developer client is exposed to the internet
or to unmanaged developer clients. Thus, an attacker with a stolen developer credential, CI runner,
plugin, or dependency can insert code that the organization then builds, signs, and ships as a
trusted release (as in SolarWinds SUNBURST).

**Impact.** If this risk remains unmitigated, the attacker gains code execution with the
application's privileges in every environment that deploys the release. The artifact passes every
signature check, so the compromise persists and typically goes undetected for months.

**Mitigation.** Restrict source repository and build pipeline access to managed devices over private
networks, enforce signed commits with mandatory independent review, and sign and verify every build
artifact.

- Keep repository and pipeline push and administrative interfaces off the internet, reachable only
  through a VPN or zero-trust gateway from managed developer endpoints.
- Protect release branches with review by someone other than the author, required status checks,
  signed commits, and no direct or force pushes, including by administrators.
- Build on ephemeral runners destroyed after each job, and pin third-party CI actions, plugins, and
  dependencies by digest or commit hash instead of mutable tags.
- Generate signed build provenance (SLSA Build Level 3 or higher) and sign every artifact (Sigstore
  cosign or Notation), and have deployment targets verify both before accepting an artifact.
- Restrict who can modify pipeline definitions, and protect pipeline secrets with environment-scoped
  approvals.

**Detection logic.** Inventory the network exposure of the repository and the CI system, such as
public IPs, publicly resolvable hostnames, and the absence of a conditional-access or IP-allowlist
policy. Additionally, review the branch protection settings on release branches for required
reviews, signed commits, and admin bypass. Compare the CI pipeline definitions and third-party
action references for mutable tags rather than pinned SHAs. Then, verify that the deployment target
rejects an unsigned or provenance-less artifact by attempting to deploy one to a non-production
environment. Finally, compare the built artifacts against a reproducible rebuild where feasible.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
higher of the confidentiality and integrity of the data that the asset processes, one level lower
for a code inspection platform, and moves one level up for a rating of Confidential/Critical or
above and one level down for Internal/Operational or below. Additionally, likelihood moves one level
with the asset's attractiveness (RAA) and internet exposure. Treat the finding as High for any
pipeline that deploys to production without signed provenance verification at the target, since that
removes the last control able to catch a backdoored artifact.

**False positives.** The finding can be accepted after review when the source repository and build
pipeline meet three conditions: (1) they are reachable only from managed developer endpoints over
VPN or zero-trust access, with no direct internet exposure and no unmanaged clients, (2) they
enforce reviewed and signed commits, and (3) they produce signed provenance that the deployment
targets verify.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html

**References.** CWE-506 (Embedded Malicious Code); CWE-494 (Download of Code Without Integrity
Check); CAPEC-444 (Development Alteration); MITRE ATT&CK T1195.002 (Compromise Software Supply
Chain); OWASP Top 10:2025 A03 (Software Supply Chain Failures); NIST SP 800-218 (SSDF 1.1) PS.1,
PS.2; SLSA v1.0 Build Track

### Cross-Site Request Forgery (CSRF)

*`cross-site-request-forgery`. Built-in rule. STRIDE spoofing. CWE-352.*

**Description.** This web application is reached by browsers and may authenticate with ambient
credentials (session cookies, HTTP Basic, or client certificates). Without a per-session token, an
Origin check, or SameSite cookies, it cannot tell a request the user intended from one that another
site forged through the user's browser.

**Impact.** If this risk remains unmitigated, an attacker can make an authenticated user change
credentials, grant roles, approve workflows, or alter records under the victim's identity. Against
an administrator, a single visited link can create accounts or change the security configuration.

**Mitigation.** Protect every state-changing request with the framework's synchronizer token or
signed double-submit cookie, and set SameSite on all session cookies as defense in depth.

- Enable the framework's built-in CSRF protection, and validate the token server-side on every POST,
  PUT, PATCH, and DELETE request.
- Never change state on GET or HEAD.
- Set SameSite=Lax or Strict, Secure, and HttpOnly on all session and authentication cookies as an
  additional layer, not the only control.
- For APIs called from browser JavaScript, authenticate with a bearer token or a custom request
  header rather than ambient cookies, and restrict CORS to an explicit origin allowlist when
  credentials are allowed.
- Verify the Origin or Sec-Fetch-Site header on sensitive endpoints, and require re-authentication
  for high-impact actions such as changing credentials or roles.
- For third-party products, confirm the vendor's CSRF protection is enabled, and keep the product
  patched.

**Detection logic.** Use Burp Suite or OWASP ZAP to replay each state-changing request with the
anti-CSRF token removed, altered, or taken from another session, as well as with a foreign Origin
header, and confirm that each is rejected. Additionally, inspect the Set-Cookie headers for SameSite
attributes, and confirm that no state change is reachable through GET. Build a minimal cross-origin
HTML form as a proof of concept for any endpoint that accepts the forged request. Finally, run
Semgrep rules for disabled framework CSRF protection, such as csrf_exempt or csrf().disable().

**Risk assessment.** Likelihood starts at Possible (one level lower for DevOps links), and impact
starts at Low. Impact steps on the integrity of the data on the request link, moving one level up
for a rating of Confidential/Critical or above and one level down for Internal/Operational or below.
Additionally, likelihood moves one level with the asset's attractiveness (RAA) and internet
exposure. Raise the finding where administrative or privilege-changing functions are
cookie-authenticated without a token.

**False positives.** An application can be treated as a false positive when it either (1)
authenticates exclusively with bearer tokens in the Authorization header, never with cookies or
other ambient browser credentials, or (2) enforces a verified synchronizer token or an Origin check
on every state-changing endpoint. Additionally, endpoints that are never invoked from a browser are
not affected.

**ASVS.** V3 - Web Frontend Security

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html

**References.** CWE-352 (Cross-Site Request Forgery); CWE-1275 (Sensitive Cookie with Improper
SameSite Attribute); CAPEC-62 (Cross Site Request Forgery); OWASP Top 10:2025 A01 (Broken Access
Control); NIST SP 800-53 SC-23 (Session Authenticity)

### Cross-Site Scripting (XSS)

*`cross-site-scripting`. Built-in rule. STRIDE tampering. CWE-79.*

**Description.** This web application renders data from an untrusted source (request parameters,
stored content, imported files, or upstream APIs) into HTML, JavaScript, or URL contexts without
context-appropriate encoding, or passes it to dangerous DOM sinks. Thus, attacker-supplied script
runs in the victim's browser under this application's origin.

**Impact.** If this risk remains unmitigated, injected script acts with the victim's full session,
reading any data and performing any action the victim can, including administrative ones. Stored XSS
reaches every user who views the page, so one that administrators can reach is a full compromise.

**Mitigation.** Apply context-aware output encoding through an auto-escaping template engine,
eliminate unsafe DOM sinks, and deploy a strict nonce- or hash-based Content Security Policy.

- Render dynamic content through a framework with contextual auto-escaping (React, Angular, Razor,
  or Jinja2 autoescape), and prohibit bypasses such as dangerouslySetInnerHTML or Html.Raw unless
  the value first passes a vetted sanitizer such as DOMPurify.
- Encode for each output context (HTML body, attribute, JavaScript, CSS, and URL), and allow only
  the http and https schemes in href and src values.
- In client-side code, use textContent and safe DOM APIs instead of innerHTML, document.write, or
  eval, and enforce Trusted Types where supported.
- Deploy a strict Content Security Policy with per-response nonces or hashes, no unsafe-inline or
  unsafe-eval, and object-src and base-uri set to none, starting in report-only mode.
- Mark session cookies HttpOnly, and serve user-uploaded content from a separate sandboxed origin.
- For third-party products, confirm the vendor's encoding and CSP posture, and keep the product
  patched.

**Detection logic.** Run DAST (an OWASP ZAP active scan or Burp Suite Scanner) with context-specific
payloads against every input, including stored-input flows that render on other pages. Additionally,
run SAST (Semgrep or CodeQL) for sinks that request data reaches, such as innerHTML,
dangerouslySetInnerHTML, bypassSecurityTrustHtml, Html.Raw, the Jinja |safe filter, and v-html.
Inspect the Content-Security-Policy response header for unsafe-inline, unsafe-eval, wildcard
sources, or its absence, and verify that session cookies carry HttpOnly. Finally, in production,
collect CSP violation reports, and alert on inline-script violations.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
higher of the confidentiality and integrity of the data that the asset processes, moving one level
up for a rating of Confidential/Critical or above and one level down for Internal/Operational or
below. Additionally, likelihood moves one level with the asset's attractiveness (RAA) and internet
exposure. Treat any confirmed stored XSS that privileged users can reach as High. However, a
reflected XSS mitigated by a strict, nonce-based CSP can be rated lower.

**False positives.** Assets that a browser or browser-like component never renders can be treated as
false positives after review. These are pure machine-to-machine APIs that return JSON with a correct
non-HTML Content-Type and X-Content-Type-Options set to nosniff.

**ASVS.** V1 - Encoding and Sanitization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html

**References.** CWE-79 (Improper Neutralization of Input During Web Page Generation); CAPEC-63
(Cross-Site Scripting); CAPEC-588 (DOM-Based XSS); CAPEC-592 (Stored XSS); MITRE ATT&CK T1189
(Drive-by Compromise); OWASP Top 10:2025 A05 (Injection)

### Dangling DNS Record and Subdomain Takeover

*`dangling-dns-subdomain-takeover`. Custom rule. STRIDE spoofing. CWE-672.*

**Description.** This internet-facing asset's DNS record points at a cloud resource, but the record
is not reconciled against that resource's actual live state.

**Impact.** If this risk remains unmitigated, the name of a deprovisioned resource becomes
reclaimable. Thus, an attacker can stand up content or a certificate under the organization's own
trusted subdomain.

**Mitigation.** Reconcile this asset's DNS records against the live state of their resources on a
recurring basis, and remove any DNS record for a resource that has been deprovisioned or renamed.

- Maintain an inventory of every DNS record that points at a cloud-managed resource, and reconcile
  it against the actual live state of those resources on a recurring schedule (for example, through
  the cloud provider's APIs).
- Reconciling only when a resource is decommissioned is not enough, since that is exactly the step
  that gets missed.
- Remove the DNS record in the same change that deprovisions or renames the underlying resource,
  rather than in a separate follow-up task.
- Where the platform supports it, use a DNS record type that fails closed (resolves to nothing)
  rather than one that remains claimable when its target is gone.

**Detection logic.** Export the DNS records of this asset, and resolve each CNAME and alias target
to confirm that the resource behind it still exists and is still owned by the organization. Flag any
record that points to a deprovisioned or renamed resource.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any internet-facing asset whose DNS records are not reconciled against the live state of their
resources on a recurring schedule.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that its DNS records are reconciled against the live state of their
resources on a recurring schedule.

**Cheat sheet.** https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover

**References.** NIST SP 800-53 SC-20 (Secure Name/Address Resolution Service (Authoritative
Source)); OWASP Testing Guide (Subdomain Takeover)

### Dependency Confusion via Unclaimed Internal Package Namespace

*`dependency-confusion-internal-namespace`. Script rule. STRIDE tampering. CWE-427.*

**Description.** This build pipeline's dependency resolver may fall back to a public package index
when a package is not found in the internal feed, unless internally named packages are restricted to
that feed.

**Impact.** If this risk remains unmitigated, an attacker who publishes a higher-versioned package
under the internal name on the public index causes the build to pull and execute the attacker's code
instead.

**Mitigation.** Configure the dependency resolver to treat the internal package namespace as
authoritative, refusing to fall back to a public index for internally named packages.

- Configure the package manager's scoped registry or upstream source settings, so that internally
  named packages resolve only from the internal feed, with no fallback to a public index for that
  namespace.
- Examples include npm scoped packages, a private PyPI index pinned with --index-url rather than
  --extra-index-url, and NuGet package source mapping.
- Where a dependency proxy or artifact repository manager is used, configure it to reserve the
  internal namespace and to block public-index publication under names that match it.

**Detection logic.** Audit the package manager's scoped registry or upstream source configuration
for every internally named package namespace, and confirm that no fallback to a public index is
configured.

**Risk assessment.** Likelihood starts at Possible, and impact starts at High. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Critical for any build
pipeline that resolves internally named packages through a resolver configuration that permits a
public-index fallback.

**False positives.** This rule fires on every in-scope build pipeline asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once the resolver is confirmed to restrict internally named packages to the internal feed,
with no public-index fallback.

**ASVS.** V15 - Secure Coding and Architecture

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html

**References.** NIST SP 800-53 SR-4 (Provenance); NIST SP 800-218 (SSDF 1.1) PW.4; OWASP Dependency
Confusion guidance

### Email Header Injection and Sending Abuse

*`email-header-injection`. Custom rule. STRIDE spoofing. CWE-93.*

**Description.** The asset constructs outbound email from user-supplied input without sanitizing the
recipient or header fields. As a result, it allows CRLF-based header injection.

**Impact.** If this risk remains unmitigated, an attacker can redirect mail to unintended
recipients, or turn the application into an open relay for spam and phishing.

**Mitigation.** Validate and sanitize every user-supplied value used to construct email, and enforce
SPF, DKIM, and DMARC on the sending domain.

- Strip or reject CRLF sequences (\r\n, \r, and \n) from every user-supplied value used in email
  headers before constructing the message.
- Use a well-maintained email library that encodes headers safely, rather than building raw SMTP
  messages through string concatenation.
- Validate recipient addresses against an allowlist or a strict RFC 5322 format check, and reject
  addresses that contain special characters.
- Enforce SPF, DKIM, and DMARC (p=reject) on the sending domain.
- Log all outbound email with the sender identity, recipient, and subject for audit.

**Detection logic.** Test every email-triggering endpoint by injecting CRLF sequences into
user-controlled fields (such as the name, subject, or message), and verify that the resulting email
headers contain no injected values. Additionally, verify DMARC enforcement by querying the sending
domain's DNS TXT record for p=reject. Finally, monitor outbound email volume for anomalous spikes
that may indicate relay abuse.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Medium for
an application that sends transactional email with partially user-controlled content. However, it
rises to High if arbitrary recipient addresses can be injected, or if the sending domain has no
DMARC enforcement.

**False positives.** All email recipient addresses are drawn exclusively from a pre-validated
internal directory, with no user-supplied address input. In other words, user input only influences
the email body, which is sanitized before insertion.

**ASVS.** V1 - Encoding and Sanitization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html

**References.** NIST SP 800-53 SI-10 (Information Input Validation); NIST SP 800-53 SC-7; CWE-93
(CRLF Injection)

### GraphQL Introspection, Query Depth, and Authorization Gaps

*`graphql-security-gaps`. Custom rule. STRIDE information disclosure. CWE-200.*

**Description.** The asset exposes a GraphQL API with three gaps: (1) introspection is enabled in
production, (2) query depth is not limited, and (3) authorization checks may not extend to
individual fields or mutations.

**Impact.** If this risk remains unmitigated, introspection reveals the full schema, which
accelerates further attacks. Additionally, a single deeply nested query can exhaust backend
resources.

**Mitigation.** Disable introspection in production, enforce limits on query depth and complexity,
and apply field-level authorization to every sensitive resolver.

- Disable GraphQL introspection in production, and allow it only in non-production environments.
- Limit query depth (to a maximum of five to seven levels), and analyze query complexity with hard
  per-request limits.
- Disable query batching, or apply strict per-batch limits.
- Apply authorization checks at the resolver level for every sensitive field, rather than relying
  solely on type-level access controls.
- Implement query cost analysis and rate limiting keyed to the authenticated user's identity.
- Log every GraphQL operation with the full query for SOC analysis.

**Detection logic.** Test for introspection by sending a standard __schema query, and verify that it
is rejected in production. Next, attempt deeply nested queries, and verify that they are rejected
before execution. Finally, test field-level authorization by requesting sensitive fields with a
low-privilege token, and verify that they return an authorization error rather than null or empty
data.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Low. Impact then steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High if
introspection is enabled in production, or if query depth and complexity limits are absent. However,
it is Medium when introspection is disabled and depth limits are enforced, but field-level
authorization has not been audited.

**False positives.** Three conditions hold, and they are documented with test evidence: (1)
introspection is disabled in production, (2) query depth and complexity limits are enforced, and (3)
every resolver has been audited for field-level authorization coverage.

**ASVS.** V4 - API and Web Service

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html

**References.** OWASP GraphQL Cheat Sheet; NIST SP 800-53 SC-5 (Denial-of-service Protection); NIST
SP 800-53 AC-3 (Access Enforcement)

### Improper API Inventory Management

*`improper-api-inventory-management`. Custom rule. STRIDE elevation of privilege. CWE-1059.*

**Description.** The API surface includes endpoints or versions that remain reachable but fall
outside the organization's current inventory, documentation, and patching and monitoring scope.
Specifically, these are undocumented, deprecated, or non-production (beta, staging, or debug)
endpoints or versions.

**Impact.** If this risk remains unmitigated, an old API version keeps the vulnerabilities and
weaker controls it was frozen with, and gets none of the current version's monitoring, patching, or
rate limiting. Because it is not inventoried, nobody notices it is still reachable.

**Mitigation.** Maintain a current, authoritative inventory of every API version and environment
that is reachable from the internet. Additionally, formally decommission any version that is no
longer in active use, rather than only ceasing to document it.

- Use one authoritative inventory (such as the API gateway's registered routes or an API catalog) as
  the source of truth for what is deployed and reachable, rather than a wiki page that drifts.
- Give every API version an enforced sunset date when a newer version ships, after which it returns
  410 Gone or is removed from the ingress.
- Extend the rate limiting, WAF, and monitoring of the current version to every other reachable
  version.
- Scan the organization's internet-facing IP ranges and DNS records periodically for API endpoints
  missing from the inventory.

**Detection logic.** Run an external attack-surface scan against the organization's own registered
IP ranges and subdomains, compare the discovered API endpoints and versions against the
authoritative inventory, and flag anything that is reachable but not inventoried. Additionally,
audit the API gateway's routing configuration for registered routes that have no corresponding entry
in the current API documentation.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is Medium as a standalone structural gap. However, it rises sharply once any
deprecated version is confirmed to lack a control that the current version has since fixed (such as
a removed rate limit, a patched vulnerability, or weaker authentication), since that gap is then
silently exploitable.

**False positives.** Three conditions hold: (1) a single, authoritative API inventory exists, (2)
every reachable version appears in it, and (3) every deprecated version has been formally
decommissioned (it returns 410 Gone or is removed from the ingress) rather than merely undocumented.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html

**References.** OWASP API Security Top 10: API9:2023 (Improper Inventory Management); NIST SP 800-53
CM-8 (System Component Inventory); NIST SP 800-53 CA-7 (Continuous Monitoring)

### LDAP-Injection

*`ldap-injection`. Built-in rule. STRIDE tampering. CWE-90.*

**Description.** An in-scope client queries this LDAP directory. If caller-supplied values (such as
a login username or a search term) are concatenated into a search filter or distinguished name
without RFC 4515 or RFC 4514 escaping, an attacker can inject metacharacters that rewrite the query,
such as a filter that matches any user.

**Impact.** If this risk remains unmitigated, an attacker can bypass LDAP-backed authentication and
enumerate every account, group, and attribute that the bind account can read. Where the application
writes to the directory, the attacker can also change group membership to escalate privilege.

**Mitigation.** Escape all caller-controlled input with RFC 4515 filter encoding and RFC 4514 DN
encoding before it reaches an LDAP query, and bind with a least-privilege read-only service account.

- Never concatenate caller-supplied values into LDAP filters or distinguished names. Encode them
  with the library's escaping functions (such as Spring LdapEncoder or ldap3 escape_filter_chars),
  or use a filter builder that treats values as data.
- Validate inputs such as usernames against a strict allowlist pattern first.
- Bind with a service account that reads only the attributes and subtrees the application needs,
  never a directory administrator, and disable anonymous binds.
- Reject empty passwords before a simple bind, since many directories treat an empty-password bind
  as an unauthenticated success.
- Use LDAPS or StartTLS with certificate validation, and log failed and anomalous queries.
- For third-party products, confirm the vendor encodes LDAP input, and keep the product patched.

**Detection logic.** Search the code with grep, Semgrep, or CodeQL for LDAP search and bind calls
(such as DirContext.search, the ldap3 search, or DirectorySearcher.Filter) whose filter string is
built by concatenating or formatting request data. Additionally, in DAST, submit filter
metacharacters (an asterisk, )(uid=*, or *)(|(objectClass=*)) in the login and search fields, and
look for changed result counts or authentication success. Review the bind account's directory
permissions. Finally, alert on directory logs that show wildcard-heavy or unusually broad searches
from the application's bind account.

**Risk assessment.** Likelihood starts at Possible (one level lower for DevOps links), and impact
starts at Medium. Impact steps on the higher of the confidentiality and integrity of the data that
the asset processes, moving one level up for a rating of Confidential/Critical or above and one
level down for Internal/Operational or below. Additionally, likelihood moves one level with the
asset's attractiveness (RAA) and internet exposure. Raise the finding where the directory is the
application's authentication source.

**False positives.** After code review, LDAP queries can be treated as false positives when they are
built solely from server-side constants, or from caller input that passes through a library escaping
function or a parameterized filter builder on every code path.

**ASVS.** V1 - Encoding and Sanitization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html

**References.** CWE-90 (Improper Neutralization of Special Elements used in an LDAP Query);
CAPEC-136 (LDAP Injection); MITRE ATT&CK T1190 (Exploit Public-Facing Application); MITRE ATT&CK
T1087 (Account Discovery); OWASP Top 10:2025 A05 (Injection); NIST SP 800-53 SI-10

### Malicious Archive Processing (Zip Slip and Decompression Bombs)

*`malicious-file-parsing`. Custom rule. STRIDE tampering. CWE-22.*

**Description.** The application extracts or decompresses user-supplied archives (for example, ZIP,
TAR, or GZIP). Such archives can carry entries whose paths escape the extraction directory (zip
slip), or entries that expand to exhaust disk and memory (decompression bombs).

**Impact.** If this risk remains unmitigated, a crafted archive can overwrite files outside the
extraction directory, including code or configuration the application later loads, or take the
service down by exhausting disk or memory.

**Mitigation.** Before extracting, validate every archive entry's resolved path against the
extraction directory, and cap the total expanded size, the entry count, and the compression ratio.

- Resolve each archive entry's canonical path, and reject any entry that falls outside the target
  directory, as well as any absolute path or symlink.
- Enforce limits on the total uncompressed size, the number of entries, the nesting depth, and the
  compression ratio while streaming, and abort as soon as any limit is exceeded.
- Extract into a dedicated, size-limited, non-executable location with least-privilege file
  permissions.

**Detection logic.** Use SAST to flag archive extraction code that writes entries without
canonicalizing their paths against the target directory, or that has no size, entry-count, or ratio
limits. Additionally, test the upload path with a crafted archive containing a traversal entry (for
example, ../../evil) and with a high-ratio decompression bomb, and verify that both are rejected
without writing outside the extraction directory or exhausting resources.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High if
the application parses untrusted B2B or external user files.

**False positives.** The application never extracts or decompresses user-supplied archives. XML
external entities and generic file validation, by contrast, are covered by Threagile's built-in
xml-external-entity and missing-file-validation rules, which read the asset's native
data_formats_accepted. Thus, this category covers only archive extraction, which those rules do not.

**ASVS.** V5 - File Handling

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html

**References.** CWE-22 (Path Traversal, zip slip); CWE-409 (Improper Handling of Highly Compressed
Data); NIST SP 800-53 SI-10 (Information Input Validation)

### Malicious Package Install-Script Execution on CI Runner

*`malicious-install-script-execution`. Script rule. STRIDE tampering. CWE-829.*

**Description.** Unless this build pipeline disables them, dependency install scripts run
automatically during resolution, before any malware or vulnerability scan examines the package.

**Impact.** If this risk remains unmitigated, a malicious dependency's install script executes
arbitrary code on the CI runner before any downstream scan has a chance to catch it.

**Mitigation.** Suppress the automatic execution of dependency install and post-install scripts in
the CI environment. Additionally, apply a cooldown between a dependency version's publication and
its adoption.

- Configure the package manager to suppress automatic install-script execution during CI dependency
  resolution (for example, npm install --ignore-scripts, or pip's build isolation with no arbitrary
  setup.py execution where avoidable), and allow only specific, reviewed exceptions for packages
  that genuinely require a build step.
- Apply a minimum cooldown (for example, 3 to 7 days) between a dependency version's publication and
  its eligibility for use in this pipeline, since malicious package versions are frequently
  identified and pulled within days of publication.

**Detection logic.** Audit the package manager's CI configuration for install-script suppression
flags, and for an enforced cooldown on newly published dependency versions.

**Risk assessment.** Likelihood starts at Likely, and impact starts at High. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Critical for any build
pipeline that executes dependency install scripts automatically, with no cooldown on newly published
versions.

**False positives.** This rule fires on every in-scope build pipeline asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once install-script execution is confirmed to be suppressed by default, and a cooldown
between publication and adoption is enforced.

**ASVS.** V15 - Secure Coding and Architecture

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html

**References.** NIST SP 800-218 (SSDF 1.1) PO.5, PW.4; NIST SP 800-53 SI-3 (Malicious Code
Protection); OWASP Software Component Verification Standard

### Mishandling of Exceptional Conditions

*`mishandling-exceptional-conditions`. Script rule. STRIDE elevation of privilege. CWE-755.*

**Description.** The application does not treat exceptional conditions (unhandled exceptions,
malformed input, and resource exhaustion) as fail-closed. Thus, an exception on an authorization or
validation path can fall through to an allowed state, or an error response can leak implementation
detail.

**Impact.** If this risk remains unmitigated, an attacker can trigger an exception to bypass a
control that runs only on the success path, and harvest stack traces, paths, or library versions
from error responses.

**Mitigation.** Ensure that every authorization- or validation-critical code path fails closed on an
unhandled exception, and that client-facing error responses never include internal implementation
detail.

- Wrap every authorization- and validation-critical code path in explicit exception handling that
  defaults to a deny, or fail-closed, outcome.
- Return generic, non-identifying error messages to the client, and log the full exception detail
  only on the server, correlated to a request ID.
- Add explicit test coverage for the exception paths themselves, not only the happy path.
- Apply resource limits, so that a resource-exhaustion condition degrades gracefully.

**Detection logic.** Run fuzz and negative testing (malformed input, boundary values, and forced
resource exhaustion) against every authorization- and validation-critical endpoint, and confirm that
each exception path denies access rather than falling through to an allowed state. Additionally,
scan the application logs and error-tracking tooling for stack traces or internal paths in
client-facing responses.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
highest of the asset's confidentiality, integrity, and availability ratings, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the condition is
confirmed, the finding is High for any asset whose exception paths have not been explicitly tested
for fail-closed behavior on authorization- or validation-critical logic. However, the finding rises
to Critical if a known unhandled-exception path has been confirmed to bypass an authentication or
authorization check.

**False positives.** This rule fires on every in-scope app-tier asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once (1) every authorization- and validation-critical code path has explicit, fail-closed
exception handling with test coverage, and (2) client-facing error responses are confirmed to omit
stack traces and internal implementation detail. This category partially overlaps CUI Telemetry
Spillage on error and stack-trace content. However, the two cover distinct channels, so they are not
duplicates. Specifically, this category concerns what an unhandled exception exposes in the
client-facing HTTP response, and whether it fails open on an authorization check, whereas CUI
Telemetry Spillage concerns what ends up written to logs and telemetry, regardless of client-facing
behavior.

**ASVS.** V16 - Security Logging and Error Handling

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html

**References.** OWASP Top 10:2025 A10 (Mishandling of Exceptional Conditions); NIST SP 800-53 SI-11
(Error Handling); CWE-755

### Missing Build Infrastructure

*`missing-build-infrastructure`. Built-in rule. STRIDE tampering. CWE-1127.*

**Description.** The model contains in-scope custom-developed components but no devops client,
source repository, or build pipeline. Thus, none of the supply-chain rules can evaluate how code
reaches production. This is a gap in the model's completeness, not proof that the build path is
insecure.

**Impact.** If this risk remains unmitigated, the pipeline that produces trusted releases, which is
the most consequential attack path against custom software, stays invisible. Its controls are never
assessed, and the authorization package omits a component that can alter every production artifact.

**Mitigation.** Add the developer endpoints, source repository, build pipeline, and artifact
registry that produce this system's custom code to the threat model, with their data flows to the
deployment targets.

- Model the delivery path for every custom component, namely developer workstations, the source
  repository, the CI/CD pipeline and its runners, the artifact registry, and their links to the
  deployment targets, with real trust boundaries and CIA ratings.
- With these assets in the model, the supply-chain rules (such as code backdooring and unchecked
  deployment) can evaluate them. Without them, the most direct path to compromising production is
  invisible to the analysis.
- If a shared enterprise team owns the build platform, model it as out of scope so its data flows
  still appear, and cite that platform's authorization package.

**Detection logic.** Compare the model's technical assets marked with custom_developed_parts against
the presence of the devops-client, sourcecode-repository, and build-pipeline technologies. Then,
interview the development team, or read the CI configuration (.github/workflows,
azure-pipelines.yml, or .gitlab-ci.yml), to identify every repository, runner, and registry that
actually produces deployed artifacts. Finally, confirm that each one appears in the model with links
to its deployment targets.

**Risk assessment.** Likelihood starts at a flat Unlikely, and impact starts at a flat Low. This is
a whole-model check, so the finding belongs to the system rather than to any one asset, and no
asset's ratings or attractiveness move the score.

**False positives.** Two kinds of model can be treated as false positives after review: (1) a model
with no custom-developed components (only configured COTS or SaaS), and (2) a model whose build
platform is covered by a separately authorized enterprise pipeline that is explicitly referenced as
an inherited control. However, prefer modeling such a pipeline as out-of-scope assets instead.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html

**References.** NIST SP 800-218 (SSDF 1.1) PO.3, PO.5; NIST SP 800-53 SA-15, SR-3, PL-8; MITRE
ATT&CK T1195.002 (Compromise Software Supply Chain)

### Missing File Validation

*`missing-file-validation`. Built-in rule. STRIDE spoofing. CWE-434.*

**Description.** This custom-developed asset accepts files (uploads, attachments, or imports) with
no evidence that it validates each file's real type, name, size, and content on the server. Thus,
attackers can upload web shells, script-bearing HTML or SVG, malware, archive bombs, Zip Slip
archives, or parser exploits.

**Impact.** If this risk remains unmitigated, the consequences range from remote code execution
through an uploaded web shell, to malware or stored XSS delivered to every user who opens the file,
to denial of service. In cross-domain contexts, an unvalidated file is the most direct way to move
malicious content between domains.

**Mitigation.** Validate every uploaded file server-side by allowlisted type, content signature, and
size, then rename it, scan it for malware, and store it outside the web root.

- Accept only an allowlist of the file types that the business function needs, and confirm each
  file's real type server-side from its magic bytes (Apache Tika or libmagic), never from the
  client's Content-Type or filename.
- Store each file under a server-generated identifier, keeping the original name only as escaped
  metadata.
- Enforce a maximum file size at the proxy and the application, limit archive decompression ratio,
  entry count, and nesting depth, and reject archive entries with absolute or parent-directory paths
  (Zip Slip).
- Scan every file for malware before it becomes retrievable, and rescan on retrieval when files are
  served long after upload.
- Store uploads outside the web root with no execute permission, and serve them from a separate
  origin with Content-Disposition attachment and X-Content-Type-Options nosniff.
- Consider content disarm and reconstruction for Office and PDF files that users will open.

**Detection logic.** Upload test files to each file endpoint, namely a renamed executable with an
image extension, a polyglot (a valid JPEG with an embedded script), an SVG that contains script, an
EICAR test file, an oversized file, a high-ratio zip bomb, and a zip that contains a ../../ entry.
Then, confirm that each is rejected or neutralized, and that stored files are not reachable or
executable under the web root. Additionally, review the code for any use of the client's filename or
Content-Type in storage decisions. Finally, confirm that anti-malware scan events appear in the logs
for every upload.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
integrity of the data that the asset processes, moving one level up for a rating of
Confidential/Critical or above and one level down for Internal/Operational or below. Additionally,
likelihood moves one level with the asset's attractiveness (RAA) and internet exposure. Raise the
finding to High where uploaded files are stored under a path that the web server will execute, or
where privileged staff open them.

**False positives.** File inputs can be treated as false positives after review when they either (1)
accept only cryptographically signed files from a trusted source, verified before any parsing, or
(2) pass through a dedicated validation and content-disarm service before reaching this asset.

**ASVS.** V5 - File Handling

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html

**References.** CWE-434 (Unrestricted Upload of File with Dangerous Type); CWE-409 (Improper
Handling of Highly Compressed Data); CAPEC-17 (Using Malicious Files); MITRE ATT&CK T1505.003 (Web
Shell); OWASP Top 10:2025 A06 (Insecure Design)

### OS Command Injection

*`os-command-injection`. Script rule. STRIDE elevation of privilege. CWE-78.*

**Description.** This asset owns custom-developed request- or job-processing code that may build an
OS shell command from unsanitized input. As a result, an adversary can inject arbitrary operating
system commands.

**Impact.** If this risk remains unmitigated, an adversary can execute arbitrary commands with the
privileges of the hosting process, which typically leads to a full compromise of the host.

**Mitigation.** Eliminate direct OS shell invocation built from unsanitized input, and use safe,
parameterized APIs instead.

- Where possible, avoid invoking a system shell with user- or caller-influenced input at all, and
  use a language-native API or library function instead of shelling out.
- Where shelling out is unavoidable, use an API that passes arguments as a list or array, never
  through string concatenation or interpolation into a single command line, and apply a strict
  allow-list to any argument that influences which binary or flags are invoked.
- Run the invoking process with the minimum OS privileges it needs.
- Apply a seccomp or AppArmor profile, or an equivalent, to narrow the syscall surface that remains
  available even if an injection succeeds.

**Detection logic.** Run SAST rules that flag shell or exec invocations built by concatenating or
interpolating caller-influenced input. Additionally, run DAST payloads that contain shell
metacharacters (;, |, &&, $(), and backticks) against every input field, and monitor for the side
effects of command execution, such as timing differences, DNS or network callbacks, and unexpected
process spawns.

**Risk assessment.** Likelihood starts at Likely, and impact starts at High. Impact steps on the
highest of the asset's confidentiality, integrity, and availability ratings, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the condition is
confirmed, the finding is Critical for any custom-developed component that shells out using input
influenced by an external caller or an upstream system.

**False positives.** This rule fires on every in-scope asset that owns custom-developed request- or
job-processing logic by design, so no tag suppresses it. Instead, dispose of a confirmed-compliant
asset through risk_tracking, logging it as mitigated once it is confirmed that no OS shell
invocation anywhere in this asset's own code is built from unsanitized input.

**ASVS.** V1 - Encoding and Sanitization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html

**References.** CWE-78; CAPEC-88 (OS Command Injection); MITRE ATT&CK T1059 (Command and Scripting
Interpreter); OWASP Top 10:2025 A05 (Injection)

### Path-Traversal

*`path-traversal`. Built-in rule. STRIDE information disclosure. CWE-22.*

**Description.** An in-scope caller accesses this file system or file server. If any part of a file
path comes from caller input (such as a download filename or template name) without canonicalization
and a base-directory check, an attacker can use ../, encoded, or absolute paths to reach files
outside the intended directory.

**Impact.** If this risk remains unmitigated, an attacker can read configuration files with
credentials, private keys, cloud credential files, source code, and other users' data. Where the
traversal reaches a write or include path, it escalates to overwriting files or to code execution.

**Mitigation.** Resolve every caller-influenced file path to its canonical form and verify it stays
inside an allowlisted base directory, or replace caller-supplied filenames with server-side
identifiers.

- Prefer indirect references, mapping a caller-supplied identifier to a server-side filename so the
  caller never supplies a path.
- Where a filename must be accepted, allow only letters, digits, hyphens, underscores, and one
  permitted extension, and reject separators, parent-directory segments, NUL bytes, and their
  encoded forms.
- Canonicalize the joined path (realpath or Path.GetFullPath), and confirm it still begins with the
  intended base directory before opening it.
- Run the process under an account whose filesystem permissions exclude configuration, key, and
  credential files, and use a read-only root filesystem in containers.
- Apply the same checks to archive extraction (Zip Slip) and to template or include directives
  (local file inclusion).
- For third-party products, confirm the vendor's path handling, and keep the product patched.

**Detection logic.** Run SAST (Semgrep, or the CodeQL path-injection queries) for file open, read,
include, and send-file calls whose path derives from request data. Additionally, in DAST, fuzz the
file parameters with lists of traversal payloads (encoded, double-encoded, overlong UTF-8,
null-byte, and absolute-path variants), and look for known file contents such as root:x:0:0 or [boot
loader]. Review the process account's filesystem permissions on key and configuration files.
Finally, alert on web logs that contain ../ or %2e%2e sequences.

**Risk assessment.** Likelihood starts at Likely (one level lower for DevOps links), and impact
starts at Medium. Impact steps on the confidentiality of the data that the asset processes, moving
one level up for a rating of Confidential/Critical or above and one level down for
Internal/Operational or below. Additionally, likelihood moves one level with the asset's
attractiveness (RAA) and internet exposure. Raise the finding where the application's process
account can read key or credential files.

**False positives.** After code review, file accesses can be treated as false positives when their
paths are built entirely from server-side constants or server-generated identifiers, with no
caller-influenced component on any code path.

**ASVS.** V5 - File Handling

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html

**References.** CWE-22 (Improper Limitation of a Pathname to a Restricted Directory); CWE-98 (PHP
Remote File Inclusion); CAPEC-126 (Path Traversal); MITRE ATT&CK T1083 (File and Directory
Discovery); MITRE ATT&CK T1005 (Data from Local System); OWASP Top 10:2025 A01 (Broken Access
Control)

### Permissive CORS and Missing Browser Framing/Content Policy

*`permissive-cors-framing-policy`. Custom rule. STRIDE spoofing. CWE-942.*

**Description.** This browser-facing asset has at least one of two gaps. Either (1) its CORS policy
reflects arbitrary origins with credentials allowed, or (2) its rendered pages lack a restrictive
Content-Security-Policy frame-ancestors (or X-Frame-Options) directive.

**Impact.** If this risk remains unmitigated, a hostile site can read this asset's authenticated API
responses cross-origin, or overlay its UI to capture clicks on privileged actions (clickjacking)
without the victim noticing.

**Mitigation.** Restrict CORS to an explicit allow-list of trusted origins, with credentials
disabled for cross-origin requests. Additionally, enforce a restrictive Content-Security-Policy
frame-ancestors directive on every rendered page.

- Replace a reflected or wildcard Access-Control-Allow-Origin with an explicit allow-list of trusted
  origins, and never combine a wildcard origin with Access-Control-Allow-Credentials.
- Set a restrictive Content-Security-Policy frame-ancestors directive (or the legacy X-Frame-Options
  header) on every page that can perform a privileged action. That directive should permit framing
  only from origins that genuinely need to embed the page, and from none by default.
- Treat this as a response-header configuration that is distinct from CSRF protection. Specifically,
  CORS and framing policy govern cross-origin reads and UI embedding, whereas CSRF tokens separately
  address forged requests that look same-origin.

**Detection logic.** Send a cross-origin request with an untrusted Origin header and credentials,
and confirm that it is rejected rather than reflected. Then, load a privileged page inside an iframe
from an untrusted origin, and confirm that the browser blocks rendering under the frame-ancestors or
X-Frame-Options policy.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Medium for
any browser-facing asset with a permissive CORS policy, or with no frame-ancestors or
X-Frame-Options directive. However, it rises to High where a privileged, state-changing action is
reachable from a framed page or a page readable cross-origin.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once two things are confirmed: (1) CORS is restricted to an explicit allow-list, with
credentials disabled for cross-origin requests, and (2) a restrictive frame-ancestors or
X-Frame-Options directive is enforced on every rendered page.

**ASVS.** V3 - Web Frontend Security

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html

**References.** OWASP Top 10:2025 A02; CWE-942; CWE-1021; MITRE CAPEC-103, CAPEC-111

### Public API Abuse and Asymmetric DoS

*`public-api-abuse`. Custom rule. STRIDE denial of service. CWE-770.*

**Description.** The application exposes an internet-facing API without rate limiting, pagination,
or computational throttling.

**Impact.** If this risk remains unmitigated, an attacker can degrade the service, exhaust database
resources, or drive up cloud consumption costs.

**Mitigation.** Enforce rate limiting and pagination at the API gateway.

- Implement strict rate limiting (for example, a token-bucket algorithm) at the Ingress or API
  gateway layer.
- Require strong authentication, and enforce hard limits on the size of database query responses.

**Detection logic.** Monitor the Azure Application Gateway or NGINX Ingress metrics for anomalous,
high-frequency requests from individual IP addresses or bearer tokens.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact then steps on
the asset's availability rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is a Medium
risk of availability disruption during high-volume events.

**False positives.** The API is shielded by an upstream enterprise API gateway that enforces rate
limits.

**ASVS.** V2 - Validation and Business Logic

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-5 (Denial-of-service Protection)

### Push instead of Pull Deployment

*`push-instead-of-pull-deployment`. Built-in rule. STRIDE tampering. CWE-1127.*

**Description.** A build pipeline writes deployments directly into a production target over a
non-read-only link. Push deployment needs (1) an inbound administrative interface on the target that
the pipeline can reach, and (2) standing production credentials in the pipeline. Together, these
make the pipeline a single point of compromise for production.

**Impact.** If this risk remains unmitigated, an attacker who compromises the CI system (through a
malicious pull request, a plugin, a stolen runner token, or a poisoned dependency) inherits its
production credentials. The attacker can then deploy workloads or change production configuration
directly, bypassing review.

**Mitigation.** Replace push-based deployment from the build pipeline with a pull-based GitOps agent
inside the target environment that fetches and verifies signed artifacts itself.

- Run a deployment agent inside the target environment (Argo CD or Flux, or an equivalent for VMs)
  that pulls from a Git repository and artifact registry, so production exposes no inbound
  administrative interface and the pipeline holds no production credentials.
- End the pipeline's job at publishing a signed artifact and updating the desired-state repository
  through a reviewed pull request.
- Configure the agent to verify artifact signatures and provenance before applying, and scope its
  permissions to the resources it manages.
- Where push deployment must remain, use short-lived, environment-scoped credentials issued per run
  through OIDC federation, require approval gates for production, and restrict the deployment
  endpoint to the runner's private network.

**Detection logic.** Read the pipeline definitions for deployment steps that target production
(kubectl apply, helm upgrade, az or aws deploy commands, SSH, or WinRM), and list the credentials
they use, along with each credential's lifetime and scope (from the pipeline secret stores and
service connections). Additionally, check whether production exposes management endpoints that the
CI runner networks can reach. Finally, confirm whether a GitOps controller (Argo CD or Flux) is the
only writer to production, by reviewing the Kubernetes audit logs for changes made by other
principals.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact steps on the
integrity of the data that the deployment target processes, moving one level up for a rating of
Confidential/Critical or above and one level down for Internal/Operational or below. Additionally,
likelihood moves one level with the asset's attractiveness (RAA) and internet exposure. Raise the
finding where the pipeline holds long-lived production administrator credentials.

**False positives.** Two cases can be treated as false positives after review: (1) communication
links that are not deployment paths, and (2) push deployments that use per-run, short-lived,
environment-scoped credentials issued through OIDC federation, with a mandatory production approval
gate.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html

**References.** CWE-668 (Exposure of Resource to Wrong Sphere); MITRE ATT&CK T1072 (Software
Deployment Tools); MITRE ATT&CK T1195.002 (Compromise Software Supply Chain); OWASP Top 10:2025 A03
(Software Supply Chain Failures); NIST SP 800-53 CM-5, AC-17; NIST SP 800-218 (SSDF 1.1) PO.5, PS.1;
NIST SP 800-204D

### Search Index Abuse and Data Exposure

*`search-index-abuse`. Custom rule. STRIDE information disclosure. CWE-285.*

**Description.** The application relies on a search index, such as Elasticsearch or Solr, for its
query functionality. However, index-level authorization may not be strictly enforced.

**Impact.** If this risk remains unmitigated, an attacker can craft queries that bypass
application-layer access controls, either to scrape data or to exhaust backend resources.

**Mitigation.** Enforce strict query sanitization, pagination, and index-level RBAC.

- Do not expose the raw search API to users.
- Instead, route every search request through an application-layer proxy that (1) enforces rate
  limiting, (2) applies strict query timeouts to prevent DoS, and (3) filters the results by the
  user's explicit permissions before returning any data.

**Detection logic.** Monitor the database and index performance metrics for long-running or
computationally expensive queries. Additionally, use SAST to verify query sanitization.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is a High
risk if the raw search endpoint is exposed, or if queries are unbounded.

**False positives.** The search index contains only public, non-sensitive data.

**ASVS.** V8 - Authorization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-5 (Denial-of-service Protection)

### Search-Query Injection

*`search-query-injection`. Built-in rule. STRIDE tampering. CWE-74.*

**Description.** An in-scope client queries this search engine (Elasticsearch, OpenSearch, or Solr).
If caller input is embedded in raw query syntax, or caller parameters are passed through to the
engine, an attacker can widen results beyond their authorization and invoke engine features never
meant for users.

**Impact.** If this risk remains unmitigated, an attacker can read documents and hidden fields
outside their authorization and exhaust the cluster with expensive queries. In vulnerable versions,
the attacker can reach SSRF or remote code execution on the search nodes (such as Solr
CVE-2017-12629).

**Mitigation.** Build search queries with the client library's structured query API and escaped user
terms, never by concatenating caller input into query strings, and never forward caller parameters
to the engine unfiltered.

- Construct queries with the client's typed query builders (Elasticsearch or OpenSearch Query DSL,
  or SolrJ), and pass user input only as term or match values, never as raw query_string or Lucene
  syntax. Where users must write query syntax, use simple_query_string with restricted flags.
- Escape Lucene and Solr special characters in user terms.
- Never pass caller-controlled parameters through to the engine, since Solr local parameters, qt,
  shards, stream.url, and Elasticsearch scripted queries have each enabled remote code execution or
  SSRF (such as CVE-2017-12629).
- Enforce document-level security in the query or the engine's security plugin, so a modified query
  cannot return records outside the caller's authorization.
- Keep the engine off the public network, require authentication on its API, disable dynamic
  scripting where unused, and keep it patched.

**Detection logic.** Review the code for raw query_string use, concatenation of Lucene syntax, or
forwarding of the incoming query string to the engine. Additionally, in DAST, submit Lucene or Solr
syntax (field:*, OR *:*, {!xmlparser ...}, or a shards= or stream.url= parameter), and compare the
result counts and errors. Check the engine's configuration for disabled dynamic scripting, enabled
authentication, and patched versions. Finally, alert on the engine's slow-query logs, and on queries
that contain local-parameter syntax.

**Risk assessment.** Likelihood starts at Possible (one level lower for DevOps links), and impact
starts at Medium. Impact steps on the higher of the confidentiality and integrity of the data that
the asset processes, moving one level up for a rating of Confidential/Critical or above and one
level down for Internal/Operational or below. Additionally, likelihood moves one level with the
asset's attractiveness (RAA) and internet exposure.

**False positives.** After code review, search requests can be treated as false positives when they
are built only with typed query-builder APIs that pass caller input as term values, with no request
parameters passed through to the engine.

**ASVS.** V1 - Encoding and Sanitization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html

**References.** CWE-943 (Improper Neutralization of Special Elements in Data Query Logic); CWE-74
(Injection); MITRE ATT&CK T1190 (Exploit Public-Facing Application); OWASP Top 10:2025 A05
(Injection)

### Server-Side PDF Generation Injection

*`pdf-generation-injection`. Custom rule. STRIDE information disclosure. CWE-918.*

**Description.** The asset generates PDFs on the server by rendering HTML templates with a headless
browser or an HTML-to-PDF library. During rendering, that library can resolve attacker-supplied URLs
or file paths.

**Impact.** If this risk remains unmitigated, an attacker can use injected HTML or CSS to read local
files, or to reach the cloud metadata endpoint, from the rendering process.

**Mitigation.** Disable JavaScript execution in the PDF renderer, block its outbound network access,
and sanitize all user-supplied content before inserting it into a template.

- Disable JavaScript execution in the PDF renderer's configuration (for wkhtmltopdf,
  --disable-javascript, and for Puppeteer, page.setJavaScriptEnabled(false)).
- Disable local file access (for wkhtmltopdf, --disable-local-file-access). The renderer does not
  stop remote fetches itself, so the sandbox below is what blocks external resource loading.
- Sanitize all user-supplied content with a strict HTML sanitizer (for example, DOMPurify) before
  inserting it into the PDF template, and allow only a safe subset of formatting tags.
- Run the PDF renderer in a network-isolated sandbox with no outbound connectivity and no filesystem
  access beyond the template directory.
- Apply the same IMDS blocking controls as for SSRF.

**Detection logic.** Test the PDF generation endpoints by injecting SSRF payloads into
user-controlled fields, such as an iframe pointing to the IMDS URL, or an external image URL that
points to a collaborator server. Then, verify that the renderer is network-isolated by rendering a
template that fetches an external URL and confirming that no outbound request is made. Finally,
monitor the PDF renderer process for unexpected outbound network connections.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for a
renderer that has JavaScript enabled and incorporates unsanitized user content. However, it is
Medium for a renderer that has JavaScript disabled but external URL loading enabled.

**False positives.** The PDF renderer runs in a fully network-isolated sandbox with JavaScript and
external resource loading disabled. Additionally, all user-supplied content is sanitized with a
vetted HTML sanitizer before it is inserted into a template.

**ASVS.** V1 - Encoding and Sanitization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-7 (Boundary Protection); NIST SP 800-53 SI-10 (Information Input
Validation); Azure IMDS security guidance

### Server-Side Request Forgery (SSRF)

*`server-side-request-forgery`. Built-in rule. STRIDE information disclosure. CWE-918.*

**Description.** This server-side asset makes outgoing HTTP(S) requests. If the destination comes
from caller input (such as webhooks, link previews, import-from-URL, or document renderers), an
attacker can make the server reach destinations the attacker cannot, such as internal services, the
cloud metadata endpoint, or localhost ports.

**Impact.** If this risk remains unmitigated, an attacker can read internal services that trust the
server, steal cloud role credentials from the metadata service (the technique behind the 2019
Capital One breach), and scan internal hosts. In effect, the server's network position becomes the
attacker's.

**Mitigation.** Remove caller control over outbound request destinations, or enforce a destination
allowlist validated after DNS resolution, and block egress to metadata endpoints and internal
address ranges.

- Avoid building outbound URLs from caller input, and map caller choices to server-side configured
  destinations instead.
- Where a caller-supplied URL is unavoidable (webhooks or link previews), allow only https and
  allowlisted hosts, resolve DNS once, reject loopback, link-local (including 169.254.169.254), RFC
  1918, and equivalent IPv6 addresses, and connect to the validated address to defeat DNS rebinding.
- Disable automatic redirects or revalidate every hop, and disable unused URL schemes (file, gopher,
  dict, and ftp).
- Route outbound traffic through an egress proxy with a default-deny allowlist, require IMDSv2 or
  the equivalent metadata protection, and give the workload a least-privilege identity so stolen
  metadata credentials grant little.
- Return no raw upstream responses or error detail to the caller.
- For third-party products, confirm the vendor's SSRF protection, and keep the product patched.

**Detection logic.** Review the code for HTTP client calls (such as requests.get, HttpClient,
RestTemplate, fetch, or curl) whose URL derives from request data. Additionally, in DAST, supply
URLs that point to an out-of-band collaborator (Burp Collaborator or interactsh), to
169.254.169.254, to localhost ports, and to redirecting and DNS-rebinding hosts, and observe the
callbacks or response differences. Verify IMDSv2 enforcement and the egress firewall rules. Finally,
alert on outbound connections from application workloads to the metadata IP, or to internal ranges
they do not normally call.

**Risk assessment.** Likelihood starts at Possible (fixed at Unlikely for DevOps links), and impact
starts at Medium. Impact steps on the confidentiality of the most confidential target reachable over
web protocols, and it is at least Medium inside a cloud trust boundary. Each impact step moves one
level up for a rating of Confidential/Critical or above and one level down for Internal/Operational
or below. Additionally, likelihood moves one level with the asset's attractiveness (RAA) and
internet exposure.

**False positives.** After code review, servers can be treated as false positives when their
outgoing request destinations are fixed in server-side configuration, with no caller influence over
the scheme, host, port, or path. That includes a link that the cloud platform sends on the
resource's behalf, such as a diagnostic setting that writes logs to a workspace, since the asset
builds no request for it. An asset that takes in no data is left out, meaning one with (1) no
incoming link, and (2) no data received over an outgoing link, since nothing upstream can steer its
fetches (CWE-918).

**ASVS.** V1 - Encoding and Sanitization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html

**References.** CWE-918 (Server-Side Request Forgery); CAPEC-664 (Server Side Request Forgery);
MITRE ATT&CK T1552.005 (Cloud Instance Metadata API); OWASP Top 10:2025 A01 (Broken Access Control);
OWASP API Security Top 10:2023 API7 (Server Side Request Forgery)

### Server-Side Template Injection and RCE

*`dynamic-code-rce`. Custom rule. STRIDE elevation of privilege. CWE-1336.*

**Description.** The application executes dynamic code, expressions, or templates built from
user-supplied input, which creates a server-side template injection vector.

**Impact.** If this risk remains unmitigated, an attacker can achieve remote code execution and
fully compromise the container running the application.

**Mitigation.** Sandbox script execution, and use logic-less templates.

- Avoid dynamic `eval()` functions entirely.
- If dynamic execution is absolutely required, run the logic in a strictly isolated, unprivileged
  sandbox container (for example, gVisor) with no network egress.

**Detection logic.** Use SAST and DAST tools in the CI/CD pipeline that specifically flag unsafe
execution functions.

**Risk assessment.** Likelihood starts at Likely, and impact starts at High. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is a Critical risk if raw user input is evaluated directly as code or
templates.

**False positives.** Input is strictly validated against a hardcoded, safe regex allow-list before
any backend processing.

**ASVS.** V1 - Encoding and Sanitization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html

**References.** DoD DevSecOps Reference Architecture

### SQL/NoSQL-Injection

*`sql-nosql-injection`. Built-in rule. STRIDE tampering. CWE-89.*

**Description.** An in-scope client reaches this database over a database protocol. If any query is
built from caller input, through string concatenation in SQL or raw JSON objects in a NoSQL query,
an attacker can change the query's structure.

**Impact.** If this risk remains unmitigated, an attacker can read the entire database, bypass
authentication, and change or delete data. Depending on the account's privileges, the attacker can
also run operating system commands on the database server.

**Mitigation.** Use parameterized queries or prepared statements for every database call, prohibit
string-built query text, and connect with a least-privilege database account.

- Execute all SQL with bound parameters (prepared statements, driver placeholders, or ORM query
  builders), and never concatenate caller input into query text.
- Validate identifiers that cannot be parameterized (ORDER BY columns, table names, and sort
  direction) against a fixed allowlist.
- Audit ORM raw-query escapes (such as FromSqlRaw or createNativeQuery) and stored procedures that
  build dynamic SQL.
- For NoSQL stores, reject operator keys such as $where and $ne in caller-supplied JSON, disable
  server-side JavaScript, and bind input to typed query objects.
- Connect with an account limited to the required tables and DML operations, with no DDL, file, OS,
  or administrative rights, so a successful injection cannot escalate to code execution.
- Add SAST rules for injection sinks in CI, and run DAST (sqlmap or ZAP) against staging.
- For third-party products, confirm the vendor's query handling, and keep the product patched.

**Detection logic.** Run SAST (Semgrep, the CodeQL SQL-injection and NoSQL-injection queries, or
SonarQube) for query execution calls that receive concatenated or formatted strings, and for
raw-query ORM methods. Additionally, in DAST, run sqlmap or a ZAP or Burp injection scan on every
parameter, header, and JSON body field, including operator payloads such as {"$ne": null} for NoSQL
endpoints. Review the privileges of the application's database account. Finally, alert on database
error rates, and on query patterns such as UNION SELECT, SLEEP(, or WAITFOR DELAY in the database or
WAF logs.

**Risk assessment.** Likelihood starts at Likely (fixed at Possible for DevOps links), and impact
starts at High. Impact steps on the higher of the confidentiality and integrity of the data that the
asset processes, moving one level up for a rating of Confidential/Critical or above and one level
down for Internal/Operational or below. Additionally, likelihood moves one level with the asset's
attractiveness (RAA) and internet exposure. Treat any confirmed injection that is reachable from an
end-user input as High.

**False positives.** After code review, database access can be treated as a false positive when (1)
every query uses bound parameters or a query builder, and (2) identifiers that cannot be
parameterized are validated against fixed allowlists.

**ASVS.** V1 - Encoding and Sanitization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html

**References.** CWE-89 (SQL Injection); CWE-943 (Improper Neutralization of Special Elements in Data
Query Logic); CAPEC-66 (SQL Injection); CAPEC-676 (NoSQL Injection); MITRE ATT&CK T1190 (Exploit
Public-Facing Application); OWASP Top 10:2025 A05 (Injection)

### Unauthorized Marketplace Plugin

*`unauthorized-marketplace-plugin`. Custom rule. STRIDE elevation of privilege. CWE-829.*

**Description.** The application allows the installation of third-party marketplace plugins that
execute code directly within the application's core process.

**Impact.** If this risk remains unmitigated, a malicious or supply-chain-compromised plugin runs
with the full privileges of the application, which enables a complete compromise.

**Mitigation.** Establish and enforce a cryptographically signed plugin allow-list, and disable
end-user self-service plugin installation entirely.

- Maintain a centrally managed, AO-approved allow-list of permitted plugins, verified by vendor code
  signing.
- Disable end-user plugin installation through platform policy.
- Require a security review and a SAST scan of all plugin code before a plugin is admitted to the
  allow-list.
- Where the platform supports it, run plugins in a sandboxed context with a restricted API surface.
- Audit the installed plugins against the allow-list periodically, and alert on unauthorized
  additions.

**Detection logic.** Audit the application's installed plugin registry on a schedule, and alert on
any plugin that is not in the approved allow-list. Additionally, monitor the application process's
network connections for unexpected outbound destinations that may indicate a plugin exfiltrating
data. Finally, enable plugin activity logging in the application if the platform supports it.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the highest of the asset's confidentiality, integrity, and availability ratings, moving one level
up at Confidential/Critical or above and one level down at Internal/Operational or below.
Additionally, likelihood moves with the asset's attractiveness and internet reachability. Once the
condition is confirmed, the finding is Critical if end users or administrators can install plugins
without vetting. However, it is High if installation requires elevated privilege but no code review
gate exists.

**False positives.** All installed plugins are developed internally, cryptographically signed by an
internal PKI, and have passed a mandatory security review. In other words, no third-party
marketplace plugins are present.

**ASVS.** V15 - Secure Coding and Architecture

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html

**References.** DoD DevSecOps Reference Architecture; NIST SP 800-53 CM-7 (Least Functionality);
NIST SP 800-53 SR-3 (Supply Chain Controls and Processes); NIST SP 800-218 (SSDF 1.1) PW.4

### Unchecked Deployment

*`unchecked-deployment`. Built-in rule. STRIDE tampering. CWE-1127.*

**Description.** This development asset (a repository, pipeline, registry, or devops client)
delivers code to deployment targets with no evidence of automated security testing gates, such as
static analysis, dependency scanning, image and infrastructure-as-code scanning, and dynamic
testing. Thus, vulnerable code and dependencies reach production on every release.

**Impact.** If this risk remains unmitigated, injection flaws, insecure configurations, and
dependencies with published exploits (such as Log4Shell) are deployed continuously. The organization
also has no SBOM with which to judge its exposure when the next critical dependency CVE appears.

**Mitigation.** Add SAST, software composition analysis, secret scanning, IaC scanning, container
image scanning, and DAST as blocking gates that every artifact must pass before it can reach
production.

- Run blocking security tests in every build, namely static analysis (Semgrep or CodeQL) on each
  pull request, software composition analysis with SBOM generation, secret scanning,
  infrastructure-as-code scanning (Checkov), container image scanning (Trivy), and dynamic testing
  (OWASP ZAP) against a test environment.
- Write a severity policy that blocks promotion on critical and high findings unless a time-bound,
  documented exception exists, and enforce it in the pipeline.
- Have the deployment target or admission controller accept only artifacts with a signed attestation
  that all gates passed.
- Feed findings into vulnerability management and the POA&M, and track time to remediate.

**Detection logic.** Read the pipeline definitions, and list which security scanners run, whether
each one is blocking (it fails the job) or advisory, and its severity threshold. Additionally,
confirm that an SBOM is produced and retained for each release. Then, pick a recent release, and
verify that scan results exist for its exact commit and image digest. Finally, introduce a
known-vulnerable dependency on a test branch, and confirm that the pipeline fails.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Low. Impact steps on the
integrity of the data that the deployment targets process, moving one level up for a rating of
Confidential/Critical or above and one level down for Internal/Operational or below. Additionally,
likelihood moves one level with the asset's attractiveness (RAA) and internet exposure.

**False positives.** Two kinds of pipeline can be treated as false positives after review: (1)
pipelines that build no software (infrastructure-only or configuration-only), and (2) pipelines that
already run blocking SAST, SCA, image, and DAST gates with documented thresholds, as evidenced by
the pipeline definitions and recent results. An out-of-scope asset is left out unless it has an
outgoing link into an in-scope asset, since the scan gates on a program's own builds are that
program's practice, whoever owns the runner (NIST SSDF PW.7 and PW.8).

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html

**References.** CWE-1395 (Dependency on Vulnerable Third-Party Component); CWE-1104 (Use of
Unmaintained Third Party Components); MITRE ATT&CK T1195.001 (Compromise Software Dependencies and
Development Tools); OWASP Top 10:2025 A03 (Software Supply Chain Failures); NIST SP 800-218 (SSDF
1.1) PW.7, PW.8, RV.1; NIST SP 800-53 SA-11, RA-5

### Unrestricted Access to Sensitive Business Flows

*`business-flow-abuse`. Custom rule. STRIDE denial of service. CWE-799.*

**Description.** This asset implements a multi-step business process worth automating at scale, such
as bulk account creation, scalping, claim submission, or coupon redemption, with no control that
tells human use from automated abuse. Unlike Public API Abuse, this concerns the flow's business
value, even at ordinary request rates.

**Impact.** If this risk remains unmitigated, an adversary can automate a legitimate business
process at a volume no human could reach, and extract value (such as inventory, credentials, or
approved applications) the flow was never designed to yield at scale.

**Mitigation.** Identify which business flows on this asset are sensitive enough to warrant
anti-automation controls, and apply bot detection, behavioral analysis, or step-up friction to each
of them specifically.

- Identify this asset's sensitive business flows (such as account creation, checkout, application
  submission, or bulk redemption) separately from its general API surface, since generic rate
  limiting alone does not stop a low-and-slow, distributed automation campaign.
- Apply flow-specific controls, namely (1) a CAPTCHA or proof-of-work at the flow's entry, (2)
  device and behavioral fingerprinting to detect non-human interaction patterns, (3) velocity limits
  scoped to the specific flow rather than to the API as a whole, and (4) step-up authentication for
  the highest-value flows.
- Monitor for the completion-rate and timing anomalies that characterize automation (for example,
  near-instant form completion or identical inter-request timing), rather than relying on volume
  alone.

**Detection logic.** Monitor each identity's or session's flow completion timing and velocity for
patterns that are inconsistent with human interaction, such as near-instant completion, suspiciously
uniform inter-request timing, or abnormal ratios of completion to abandonment. Additionally, run
bot-detection or behavioral-fingerprinting tooling against the flow's entry point specifically.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact then steps on
the asset's availability rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any publicly reachable flow that has direct business value (such as inventory, credential issuance,
or financial approval) and no anti-automation control beyond generic rate limiting.

**False positives.** Every identified sensitive business flow on this asset has a confirmed, active,
flow-specific anti-automation control (a CAPTCHA, behavioral fingerprinting, flow-scoped velocity
limits, or step-up authentication) that is distinct from generic API rate limiting.

**ASVS.** V2 - Validation and Business Logic

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html

**References.** OWASP API Security Top 10: API6:2023 (Unrestricted Access to Sensitive Business
Flows); OWASP Automated Threats to Web Applications (OAT); NIST SP 800-53 SC-5 (Denial-of-service
Protection)

### Unsafe Consumption of APIs

*`unsafe-api-consumption`. Custom rule. STRIDE tampering. CWE-20.*

**Description.** This asset calls an external, third-party API and trusts the response's content and
schema without validation. Unlike Server-Side Request Forgery, where the request is hijacked, this
concerns trusting a response from the intended, legitimate target.

**Impact.** If this risk remains unmitigated, a compromised, misconfigured, or buggy upstream API
can push unexpected data shapes, oversized payloads, or malicious content straight into this asset's
processing logic.

**Mitigation.** Apply the same schema validation, size limits, and content sanitization to every
external API response that this asset consumes as would be applied to direct user input.

- Validate every external API response against an explicit, versioned schema before use, and never
  deserialize it directly into internal objects.
- Limit response size and nesting depth to prevent resource exhaustion.
- Validate the API's TLS certificates, and do not follow its redirects blindly.
- Apply timeouts and circuit breaking, so that a slow upstream API cannot degrade this asset's
  availability.
- Sanitize any response content that is rendered, logged, or passed downstream exactly as direct
  user input, since it originates outside this asset's trust boundary.

**Detection logic.** Audit the integration code for direct deserialization of external API responses
without schema validation. Additionally, monitor each external API dependency for anomalous response
sizes, depths, or processing latency, since these can signal an upstream compromise or malfunction.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Medium as
a standalone structural gap. However, it rises to High if the consumed API is a loosely governed or
unauthenticated third-party integration whose security posture this organization cannot verify.

**False positives.** Every external API response is validated against an explicit schema, with size
and depth limits enforced. Additionally, response content is sanitized in the same way as direct
user input before use.

**ASVS.** V4 - API and Web Service

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html

**References.** OWASP API Security Top 10: API10:2023 (Unsafe Consumption of APIs); NIST SP 800-53
SI-10 (Information Input Validation)

### Untrusted Deserialization

*`untrusted-deserialization`. Built-in rule. STRIDE tampering. CWE-502.*

**Description.** This asset accepts data in a native serialization format (such as Java
serialization, the .NET BinaryFormatter, Python pickle, PHP unserialize, or Ruby Marshal), or
through polymorphic JSON or YAML that instantiates the types named in the input. Thus, an attacker
can chain classes already on the classpath into code execution.

**Impact.** If this risk remains unmitigated, an attacker who delivers a serialized payload achieves
remote code execution with the application's privileges, typically before any authentication runs.
The attacker then controls the host, its credentials, and its network position.

**Mitigation.** Stop deserializing untrusted input with native object serializers. Instead, use
data-only formats with schema validation, and enforce strict type allowlists where native
deserialization must remain.

- Replace native object serialization on every externally reachable interface (Java
  ObjectInputStream and RMI, .NET BinaryFormatter and unvalidated ViewState, Python pickle, PHP
  unserialize, Ruby Marshal, and unsafe YAML loaders) with JSON or Protocol Buffers bound to
  explicit DTO types and validated against a schema.
- Where native deserialization must remain, allow only permitted classes (Java serialization filters
  or a restrictive .NET SerializationBinder), verify an HMAC over the payload before deserializing
  it, and disable polymorphic typing in JSON libraries (Jackson default typing or Json.NET
  TypeNameHandling).
- Remove unused gadget-chain libraries, and keep dependencies patched.
- Run the deserializing process with least privilege and restricted egress to limit the impact of
  code execution.
- For third-party products, confirm the vendor has removed or filtered unsafe deserialization, and
  keep the product patched.

**Detection logic.** Search the code and dependencies for ObjectInputStream.readObject,
BinaryFormatter.Deserialize, pickle.loads, unserialize(, Marshal.load, yaml.load without SafeLoader,
Jackson enableDefaultTyping or @JsonTypeInfo with Id.CLASS, and Json.NET TypeNameHandling.
Additionally, watch the traffic for serialized-object signatures, such as Java aced0005 (rO0AB in
base64) or .NET AAEAAAD/////. In a non-production environment, test the endpoints with ysoserial or
ysoserial.net URLDNS and out-of-band payloads. Finally, check the RMI and JMX ports for network
exposure.

**Risk assessment.** Likelihood starts at Possible, one level higher when the serialized input
crosses a trust boundary, and impact starts at High. Impact steps on the higher of the
confidentiality and integrity of the data that the asset processes, moving one level up for a rating
of Confidential/Critical or above and one level down for Internal/Operational or below.
Additionally, likelihood moves one level with the asset's attractiveness (RAA) and internet
exposure. Treat confirmed native deserialization of unauthenticated input as Critical.

**False positives.** Two cases can be treated as false positives after review: (1) serialized data
whose integrity is verified cryptographically (an HMAC or signature checked before deserialization)
and that originates only from trusted components, and (2) endpoints that use a strict class
allowlist (a JEP 290 filter), confirmed by testing.

**ASVS.** V1 - Encoding and Sanitization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html

**References.** CWE-502 (Deserialization of Untrusted Data); CAPEC-586 (Object Injection); MITRE
ATT&CK T1190 (Exploit Public-Facing Application); OWASP Top 10:2025 A08 (Software or Data Integrity
Failures)

### VDI Clipboard Data Exfiltration

*`vdi-clipboard-data-exfiltration`. Custom rule. STRIDE information disclosure. CWE-200.*

**Description.** This asset's VDI session allows clipboard redirection between the remote session
and the local endpoint. However, most network-layer DLP controls do not inspect that channel.

**Impact.** If this risk remains unmitigated, a malicious insider can exfiltrate data through the
clipboard without generating any network-layer alert.

**Mitigation.** Disable clipboard redirection in the AVD host pool's RDP properties, and enforce
that setting through Azure Policy.

- Set the AVD host pool RDP property `redirectclipboard:i:0` to disable clipboard redirection, and
  enforce that configuration through Azure Policy to prevent drift.
- Restrict local resource redirection (drives, printers, and USB) to GFE devices only, using
  Conditional Access device compliance policies.
- Enable AVD connection diagnostics and forward them to the SIEM to monitor session activity.

**Detection logic.** Enable AVD host diagnostics, and forward the WVDConnections and WVDCheckpoints
logs to the SIEM. Additionally, alert on sessions that originate from devices that do not meet the
Conditional Access compliance requirements. Finally, monitor the Microsoft Defender for Endpoint
clipboard telemetry on enrolled GFE endpoints for an anomalous copy volume from VDI process
contexts.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact then steps on
the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for a
deployment that permits non-GFE or personally owned devices to access AVD sessions containing CUI.
However, it is Medium if access is restricted to GFE devices enrolled in Defender for Endpoint.

**False positives.** Clipboard redirection is disabled at the host pool level and enforced by Azure
Policy, with no active exceptions on file.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html

**References.** NIST SP 800-53 AC-19 (Access Control for Mobile Devices); NIST SP 800-53 AC-3
(Access Enforcement); DoD Zero Trust Reference Architecture

### Vulnerable and Outdated Third-Party Dependency

*`vulnerable-outdated-dependency`. Script rule. STRIDE tampering. CWE-1395.*

**Description.** This asset's custom code pulls in third-party libraries, and unless their versions
are checked continuously against vulnerability databases, a known-vulnerable one can ship. Container
base-image scanning and End-of-Life tracking cover other layers, not this dependency graph.

**Impact.** If this risk remains unmitigated, a disclosed vulnerability in a dependency stays
exploitable in production for as long as it goes undetected, even when a fix is already available
upstream.

**Mitigation.** Integrate automated Software Composition Analysis (SCA) into the CI/CD pipeline,
scanning this asset's full application-level dependency graph against a current known-vulnerability
database on every build.

- Integrate an SCA tool (for example, Dependabot, Snyk, OWASP Dependency-Check, or OSV-Scanner) into
  the CI/CD pipeline. Specifically, scan the complete dependency graph, including transitive
  dependencies and not only direct ones, on every build, and on a recurring schedule for newly
  disclosed CVEs against the versions already deployed.
- Fail the build on Critical or High findings above the organization's accepted threshold, and
  maintain a documented remediation SLA tied to severity.
- Subscribe to the security advisories for the package registry ecosystem (npm, PyPI, Maven Central,
  or NuGet) that this asset uses.

**Detection logic.** Confirm that an SCA tool runs in the CI/CD pipeline for this asset's build, and
that its scan report covers the full transitive dependency tree, not only the direct dependencies.
Then, cross-reference the dependency manifest or lockfile against a recent SCA scan timestamp, to
flag drift between what is actually deployed and what was last scanned.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is High for any
custom-developed asset with no SCA tooling integrated into its build pipeline. However, the finding
rises to Critical if a dependency with a known, actively exploited CVE is confirmed present in a
production deployment.

**False positives.** This rule fires on every in-scope asset with custom-developed parts by design,
so no tag suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking,
logging it as mitigated once an SCA tool is confirmed to be integrated into this asset's CI/CD
pipeline, with a documented remediation SLA.

**ASVS.** V15 - Secure Coding and Architecture

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html

**References.** CWE-1104 (Use of Unmaintained Third Party Components); OWASP Top 10:2025 A03
(Software Supply Chain Failures); NIST SP 800-53 RA-5 (Vulnerability Monitoring and Scanning); NIST
SP 800-218 (SSDF 1.1) PW.4, RV.1, RV.2; MITRE ATT&CK T1190 (Exploit Public-Facing Application)

### Webhook Signature Verification Bypass

*`webhook-signature-bypass`. Custom rule. STRIDE spoofing. CWE-347.*

**Description.** The asset receives inbound webhook callbacks and acts on their payloads without
verifying a cryptographic signature on the request.

**Impact.** If this risk remains unmitigated, anyone who knows the endpoint URL can send a
fabricated payload and trigger business logic with attacker-controlled data.

**Mitigation.** Implement HMAC-SHA256 signature verification on every inbound webhook payload before
processing it.

- Verify the HMAC-SHA256 signature (or the provider-specified signature) on every inbound webhook
  request before performing any business logic.
- Use a constant-time comparison function, so that the signature check cannot serve as a timing
  oracle.
- Reject requests with missing, malformed, or expired timestamps to prevent replay.
- As a defense-in-depth layer, validate that the webhook's source IP is within the provider's
  documented egress range.
- Log every signature verification failure, and alert on elevated failure rates.

**Detection logic.** Test the webhook endpoints with three kinds of requests, namely (1) a request
with no signature header, (2) a request with an invalid signature, and (3) a replayed valid
signature outside the allowed timestamp window. All three should be rejected with a 401 or 403.
Additionally, monitor the webhook ingestion logs for signature verification failures, and alert on
spikes in the failure rate.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for a
webhook that triggers write operations, financial transactions, or account management actions.
However, it is Medium for a read-only notification webhook, where the worst case is a spurious
notification.

**False positives.** The webhook endpoint is protected by mutual TLS client certificate
authentication, with the sending system's certificate pinned. In this case, no HMAC signature is
needed, because the transport layer provides an equivalent integrity assurance.

**ASVS.** V4 - API and Web Service

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-8 (Transmission Confidentiality and Integrity); NIST SP 800-53
SI-10 (Information Input Validation)

### WebSocket Origin Validation and Authentication Gaps

*`websocket-security-gaps`. Custom rule. STRIDE spoofing. CWE-1385.*

**Description.** The asset uses persistent WebSocket connections without validating the Origin
header on the upgrade handshake, or without revalidating the session state on individual messages.

**Impact.** If this risk remains unmitigated, a malicious page on another origin can hijack an
authenticated WebSocket connection, and then read or send messages as the victim.

**Mitigation.** Validate the Origin header on WebSocket upgrade requests, require explicit
token-based authentication, and enforce wss:// only.

- Validate the Origin header on every WebSocket upgrade request against a strict allowlist of
  permitted origins, and reject connections from unexpected origins.
- Require an explicit authentication token, rather than relying solely on cookies, in the initial
  handshake or the first message, and validate that token on the server.
- For long-lived connections, re-validate the session token periodically (for example, every 15
  minutes).
- Enforce wss:// (TLS) for every WebSocket connection, and reject plain ws:// upgrade requests.
- Implement per-connection message rate limiting.

**Detection logic.** Test the WebSocket upgrade endpoints by sending requests with an Origin header
from a different domain, and verify that the connection is rejected. Additionally, verify that ws://
(non-TLS) upgrade requests are rejected. Finally, test session expiry by establishing a WebSocket
connection, invalidating the session on the server, and verifying that later messages are rejected.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Medium for
a read-only WebSocket endpoint. However, it rises to High for an endpoint that processes write
operations or streams CUI to the client.

**False positives.** Three conditions hold: (1) WebSocket upgrade requests validate the Origin
header against a strict allowlist, (2) they require explicit token-based authentication that is
independent of cookies, and (3) every connection uses wss://.

**ASVS.** V4 - API and Web Service

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-8 (Transmission Confidentiality and Integrity); OWASP HTML5
Security Cheat Sheet; CWE-346 (Origin Validation Error)

### XML External Entity (XXE)

*`xml-external-entity`. Built-in rule. STRIDE information disclosure. CWE-611.*

**Description.** This asset parses XML that a caller can influence, such as SOAP APIs, SAML
assertions, SVG and Office uploads, or XSLT input. Many parsers resolve external entities by
default, so an attacker-supplied DOCTYPE makes the parser read local files or make network requests,
and nested entities exhaust memory.

**Impact.** If this risk remains unmitigated, an attacker can read files from the server, such as
credentials, private keys, and source code, and use it for SSRF against internal services and cloud
metadata. In SAML processing, XXE can also expose the service provider's signing material.

**Mitigation.** Disable DTD processing and external entity resolution in every XML parser that
handles caller-supplied XML, or move the interface to a non-XML format.

- Configure every parser that handles caller-influenced XML to reject DOCTYPE declarations, namely
  disallow-doctype-decl in Java, DtdProcessing.Prohibit with a null XmlResolver in .NET, and
  defusedxml in Python, and never enable XML_PARSE_NOENT or XML_PARSE_DTDLOAD with libxml2.
- Where DTDs are required, disable external entities and external DTD loading, and cap entity
  expansion to stop billion-laughs attacks.
- Cover every XML entry point, including SOAP, SAML assertions, SVG uploads, Office documents, RSS
  feeds, and XSLT.
- Prefer JSON for new interfaces.
- Restrict filesystem permissions and egress so a missed parser cannot read key files or reach
  internal services, and keep XML, SOAP, and SAML libraries patched.

**Detection logic.** Review the parser construction for every XML entry point
(DocumentBuilderFactory, SAXParserFactory, XMLInputFactory, XmlReaderSettings, lxml, or libxml2),
and confirm that DTD processing is disabled. Additionally, in DAST, submit payloads with an external
entity that points to an out-of-band collaborator and to a known local file, including inside
uploaded SVG and DOCX files and SAML responses, and watch for callbacks or reflected content.
Finally, alert on outbound requests from parser hosts to unexpected destinations.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
confidentiality of the data that the asset processes, moving one level up for a rating of
Confidential/Critical or above and one level down for Internal/Operational or below. Additionally,
likelihood moves one level with the asset's attractiveness (RAA) and internet exposure. In cloud
environments, however, treat the impact as at least Medium regardless, since XXE is also an SSRF
primitive against the instance metadata service.

**False positives.** Two cases can be treated as false positives after review: (1) XML that is
accepted only from trusted, authenticated components and verified by signature before parsing, and
(2) parsers confirmed, by configuration review and testing, to reject DOCTYPE declarations.

**ASVS.** V1 - Encoding and Sanitization

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html

**References.** CWE-611 (Improper Restriction of XML External Entity Reference); CWE-776 (Improper
Restriction of Recursive Entity References in DTDs); CAPEC-221 (Data Serialization External Entities
Blowup); MITRE ATT&CK T1190 (Exploit Public-Facing Application); OWASP Top 10:2025 A02 (Security
Misconfiguration)

## Artificial Intelligence

### Adversarial Evasion Against Model Decision Boundary

*`ai-adversarial-evasion`. Script rule. STRIDE tampering. CWE-20.*

**Description.** An adversary can craft an input with small, often imperceptible perturbations that
cross the model's decision boundary, so the model misclassifies it while it still looks legitimate
to a reviewer. This rule covers classic ML models, since evasion of an LLM is prompt injection.

**Impact.** If this risk remains unmitigated, an adversary can make the model produce a wrong
classification or decision on demand. Any security or safety control that trusts the model's output
is then defeated, with no anomalous-looking input.

**Mitigation.** Apply adversarial training and input-space defenses, and require independent
confirmation before acting on any model decision with a security or safety consequence.

- Train the model on known perturbation techniques (adversarial training), so that small crafted
  perturbations exploit its decision boundary less easily.
- Preprocess input (randomized smoothing, transformation, or compression) to disrupt the precise
  perturbation an evasion attack depends on, without materially degrading legitimate input.
- Where a decision has a security or safety consequence (such as access control, fraud detection, or
  an OT-adjacent action), require confirmation from a second signal, a different model, or a human
  reviewer.
- Monitor confidence-score distributions for the unusual patterns that adversarial examples produce
  near the decision boundary.

**Detection logic.** Audit the model's training records for adversarial-training coverage against
known perturbation techniques. Additionally, review the input-preprocessing configuration for
randomized smoothing or transformation defenses, and confirm that high-consequence decisions driven
by this model require independent confirmation. Finally, monitor confidence-score distributions for
anomaly patterns near the decision boundary.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Critical for any model
whose decision gates a security or safety consequence, with no adversarial training, input-space
defense, or independent confirmation step in place.

**False positives.** This rule fires on every in-scope ai-model-serving asset by design, so no tag
suppresses it. LLM endpoints are excluded, since evasion of an LLM is prompt injection and
jailbreak, which the prompt-injection categories cover. Instead, dispose of a confirmed-compliant
asset through risk_tracking, logging it as mitigated once adversarial training or input-space
defenses, and independent confirmation for high-consequence decisions, are confirmed.

**AISVS.** C11.1 - Model Alignment, Safety, and Robustness Testing and Training / C11.4 - Model
Runtime Anomaly Detection

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html

**References.** MITRE ATLAS AML.T0015 (Evade AI Model) and AML.T0043 (Craft Adversarial Data); NIST
AI RMF MANAGE 2.3; NIST SP 800-53 SI-10 (Information Input Validation)

### Agent Data Exfiltration Path

*`ai-agent-exfiltration-path`. Custom rule. STRIDE information disclosure. CWE-200.*

**Description.** The agent orchestrator combines three things. First, it reads content that its
operators did not write, such as retrieved documents or tool results. Second, it handles data rated
confidential or above. Third, it can send data to an asset outside the system. Thus, an instruction
hidden in that content can make the agent send the data out, with no flaw in any single component.

**Impact.** If this risk remains unmitigated, an adversary who can place text where the agent reads
it (a document, a ticket, a web page, or a tool result) can extract the confidential data the agent
reaches, through a channel that the system itself authorized.

**Mitigation.** Remove one of the three conditions from each agent session: untrusted content,
confidential data, or an outbound channel.

- Split the work so that no single agent session holds all three conditions. For example, an agent
  that reads untrusted content gets no confidential data, or no tool that reaches outside the
  system.
- Where all three are required, place a human approval step in front of every action that sends data
  outside the system, and show the approver the exact data to be sent.
- Restrict outbound tools to an allowlist of destinations and parameters, and treat a read-only
  lookup as an outbound channel, since its query can carry data.
- Strip or neutralize output that can carry data out without a tool call, such as links and images
  whose addresses the model composed.
- Log every outbound tool call with the content that preceded it, and alert on confidential data in
  tool arguments.

**Detection logic.** List the content sources, the data, and the outbound tools of each agent
session, and flag any session that holds all three. Additionally, review outbound tool calls for
arguments that contain retrieved or confidential content, and for calls that no user turn requested.

**Risk assessment.** Likelihood starts at Likely, and impact starts at High. Impact then steps on
the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability, and it is one level lower when an ai-guardrails asset is
on the request path. Once the condition is confirmed, the finding is Critical when the outbound
channel needs no human approval and the data is CUI. However, it is High when every outbound action
is approved by a person who sees what is sent.

**False positives.** This finding fires on an in-scope ai-agent-orchestrator when the model shows
all three conditions. The agent reads untrusted content when (1) it is tagged
ai:indirect-prompt-input, or (2) it has a link to a vector store, RAG pipeline, feature store, tool
server, multi-agent gateway, or anything external or out of scope. It handles sensitive data when it
is rated confidential or above, or when a data asset that it processes, stores, sends, or receives
is. It has an outbound channel when it, or an in-scope tool server it calls, has a link to an asset
that is out of scope, external, or internet-facing, where calls to the model, a gateway, a
guardrail, or monitoring do not count. A read-only link counts as a channel. Dispose of a
confirmed-compliant asset through risk_tracking, logging it as mitigated once it is confirmed that
no session holds all three conditions, or that a person approves every outbound action.

**AISVS.** C9.3 - Component Isolation and Tool Authorization / C9.2 - High-Impact Action Approval
and Irreversibility Controls

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP LLM Top 10 2026 LLM01 (Prompt Injection); OWASP Top 10 for Agentic
Applications 2026 ASI01 (Agent Goal Hijack); MITRE ATLAS AML.T0051, AML.T0086 (Exfiltration via AI
Agent Tool Invocation), AML.T0136 (Exfiltration via AI User Interface), and mitigation AML.M0030
(Restrict AI Agent Tool Invocation on Untrusted Data); S. Willison, "The lethal trifecta for AI
agents" (June 2025); Meta, "Agents Rule of Two" (October 2025); CWE-200; NIST SP 800-53 AC-4 and
SC-7

### Agent Identity and Privilege Abuse

*`ai-agent-identity-privilege-abuse`. Script rule. STRIDE elevation of privilege. CWE-441.*

**Description.** An AI agent, tool server, or AI gateway calls another asset under its own service
identity rather than the identity of the user it acts for. The target then authorizes the agent, so
anything that steers the agent gets all of the agent's permissions, for every user.

**Impact.** If this risk remains unmitigated, a prompt injection, a poisoned tool, or a compromised
agent can reach any data or action the agent's identity allows, including other users' data. A
stolen agent credential gives an attacker the same reach directly.

**Mitigation.** Propagate the end user's identity through the agent to every downstream call where
the target supports it, and scope each agent credential to the minimum that the agent's task needs.

- Where the target supports it, pass the end user's identity through the agent (OAuth token
  exchange, on-behalf-of flows, or workload identity federation), so that each call is authorized as
  the user.
- Where a service identity is unavoidable, give each agent and tool its own identity scoped to the
  resources it serves, rather than one shared, broad identity.
- Keep those credentials in a vault, and rotate each one individually.
- Enforce per-user authorization in the agent before it calls a tool on a user's behalf.
- Log every downstream call with both the agent identity and the originating user.

**Detection logic.** List every identity that the agent, its tools, and any AI gateway authenticate
with, along with the permissions each one holds on its targets, and flag shared identities and
permissions beyond the task. Then, test whether a user can reach another user's data through the
agent. Finally, audit the downstream logs for calls that are attributable only to the agent
identity, with no originating user.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
highest confidentiality, integrity, or availability rating across the asset and the assets its
service identity reaches, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Critical when a shared
or broad agent identity reaches assets that hold restricted-or-higher data, or that have
important-or-higher integrity or availability, especially across users or tenants. However, the
finding is High when every reachable asset is low-value.

**False positives.** This rule fires on any in-scope asset with the ai-agent-orchestrator,
ai-tool-server, ai-gateway, or ai-multi-agent-gateway technology that has an authenticated outgoing
link whose authorization is not end-user-identity-propagation (that is, technical-user or none). It
ignores links from agents and tool servers to model or operational infrastructure (an LLM endpoint,
model serving, an AI gateway, a guardrail, observability, or monitoring), since reaching the model
as itself grants nothing. However, an ai-gateway's links to its model backends do count, because
holding those credentials is the gateway's concentration risk. Model a link that passes the user's
identity through with authorization: end-user-identity-propagation, and such a link does not fire.
Additionally, a link with authentication: none is a missing-authentication problem, so this rule
ignores it. A credentials or client-certificate link also fires
hardcoded-credentials-secrets-sprawl, since that rule concerns where the secret is stored, whereas
this one concerns the privilege the agent acts with. Dispose of a confirmed-compliant asset through
risk_tracking, logging it as mitigated once every remaining service identity is confirmed to be
agent-specific, minimally scoped, vaulted, and preceded by per-user authorization.

**ASVS.** V8 - Authorization

**AISVS.** C9.5 - Agent Authorization, Delegation, and Continuous Enforcement / C9.4 - Agent and
Orchestrator Identity

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP Top 10 for Agentic Applications 2026 ASI03 (Identity and Privilege Abuse);
OWASP GenAI Data Security 2026 DSGAI02 (Agent Identity and Credential Exposure); MITRE ATLAS
AML.T0012 (Valid Accounts), AML.T0083 (Credentials from AI Agent Configuration), and AML.T0098 (AI
Agent Tool Credential Harvesting); MAESTRO layers 6 and 7; CWE-441; CWE-250; CWE-522; NIST SP 800-53
AC-3, AC-6, IA-2, and IA-9; Mappings from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### Agent Memory and Context Poisoning

*`ai-agent-memory-poisoning`. Custom rule. STRIDE tampering. CWE-345.*

**Description.** The AI agent maintains persistent memory or session state across turns. Thus, an
adversary can poison or silently alter that memory to change the model's conversational context.

**Impact.** If this risk remains unmitigated, an adversary can keep influence over the agent's
behavior indefinitely, and establish persistence that survives an agent restart.

**Mitigation.** Apply integrity controls to all persisted agent memory, and enforce strict access
control on the paths that write to memory.

- Sign or hash every persisted memory entry cryptographically, and verify its integrity before
  loading it.
- Restrict write access to the memory stores to the authenticated agent runtime only.
- Validate memory content on load, and flag entries that contain instruction-like language.
- Log every memory write and modification.
- Expire session memory, and enforce periodic re-authentication of the memory state.

**Detection logic.** Audit the memory store's write logs. Additionally, alert on memory entries that
are created or modified outside authenticated agent runtime sessions. Finally, monitor for memory
entries that contain the syntactic patterns characteristic of prompt injection (for example,
instruction-like imperative sentences or role-switch phrases).

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for a
persistent-memory agentic system with continuity across sessions. However, it is Medium for memory
that lives only within a session, with no persistence across sessions.

**False positives.** The agent uses only context-window memory, with no external persistence layer,
and discards that memory entirely at the end of the session. Additionally, likelihood is one level
higher when the memory store is written from outside its trust boundary, namely when it has a
non-readonly incoming link from (1) an internet-facing, out-of-scope, or external-entity caller, (2)
a caller on an open path behind an edge component, or (3) a frontend in another network boundary.
The step does not apply to an asset that is itself internet-exposed, since exposure already raises
likelihood by one level.

**AISVS.** C8.2 - Embedding Sanitization & Validation / C8.3 - Memory Expiry & Revocation

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** MITRE ATLAS AML.T0080 (AI Agent Context Poisoning), AML.T0080.000 (Memory),
AML.T0080.001 (Thread), AML.T0081 (Modify AI Agent Configuration), AML.T0092 (Manipulate User LLM
Chat History); OWASP Top 10 for Agentic Applications 2026 ASI06 (Memory and Context Poisoning)

### AI Coding Agent Write Access to Source and Build

*`ai-coding-agent-delivery-write-access`. Script rule. STRIDE tampering. CWE-269.*

**Description.** An AI coding agent can write to a source repository, a build pipeline, or an
artifact registry. The agent reads content it did not write, such as issues, dependencies, and web
pages, and any of it can steer what the agent commits or runs. Thus, unless a person reviews each
change before it is merged or built, injected instructions can reach the software that this system
ships.

**Impact.** If this risk remains unmitigated, an adversary who influences the agent can add a
backdoor, weaken a check, change a build step, or publish an altered artifact under the agent's
identity, and the change then deploys through the organization's own trusted pipeline.

**Mitigation.** Limit each coding agent to proposing changes, and require human review before
anything it writes is merged, built, or published.

- Give the agent its own identity with the least access its task needs, so that it can open a pull
  request and cannot push to a protected branch, change pipeline definitions, or publish artifacts.
- Require review and approval by a person other than the one who started the agent before its change
  is merged, and enforce this with branch protection.
- Run the agent in an isolated, ephemeral environment without production credentials or long-lived
  secrets, and restrict its network access to an allowlist.
- Treat issues, pull-request comments, dependency content, and web pages as untrusted input to the
  agent, and review its instruction and rules files like code.
- Sign commits and artifacts, and record which changes an agent authored, so that its work can be
  traced and reverted.

**Detection logic.** List the identities that coding agents use and the repositories, pipelines, and
registries each can write to. Then, check branch protection and pipeline permissions for a path that
lets an agent merge, build, or publish without human approval, and review the history for
agent-authored changes that were merged unreviewed.

**Risk assessment.** Likelihood starts at Possible, and impact starts at High. Impact steps on the
highest integrity rating across the agent and the repositories, pipelines, and registries it can
write to, moving one level up at Critical or above and one level down at Operational or below.
Additionally, likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the
condition is confirmed, the finding is Critical when the agent can merge or publish with no human
review. However, it is Medium when the agent can only open pull requests that a person must approve.

**False positives.** This rule fires on an in-scope ai-coding-agent that has an outgoing
communication link that is not readonly to a sourcecode-repository, a build-pipeline, or an
artifact-registry. A coding agent whose links to those assets are all readonly does not fire.
Dispose of a confirmed-compliant asset through risk_tracking, logging it as mitigated once it is
confirmed that branch protection and pipeline permissions prevent the agent from merging, building,
or publishing without human approval.

**ASVS.** V15 - Secure Coding and Architecture

**AISVS.** C9.2 - High-Impact Action Approval and Irreversibility Controls / C9.5 - Agent
Authorization, Delegation, and Continuous Enforcement

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html

**References.** OWASP Top 10 for Agentic Applications 2026 ASI02 (Tool Misuse and Exploitation) and
ASI04 (Agentic Supply Chain); OWASP LLM Top 10 2026 LLM01 (Prompt Injection) and LLM03 (Excessive
Agency); OWASP Top 10 CI/CD Security Risks CICD-SEC-1 (Insufficient Flow Control Mechanisms) and
CICD-SEC-4 (Poisoned Pipeline Execution); MITRE ATLAS AML.T0119 (Exploit Automated Artifact
Processing Pipeline) and AML.T0112.000 (Local AI Agent); MITRE ATT&CK T1195.002 (Compromise Software
Supply Chain); NIST SP 800-218 PS.1 and PW.7; CWE-269; NIST SP 800-53 CM-3, CM-5, and SA-10

### AI Operational Control Gap

*`ai-operational-control-gap`. Script rule. STRIDE tampering. CWE-693.*

**Description.** This AI asset's behavior is set by artifacts that change outside code review
(prompts, model versions, adapters, and skill and tool definitions), and it can drift or be hijacked
at runtime. Without change control, behavioral monitoring, and a kill switch, a bad change or a
rogue agent keeps acting until a full redeployment.

**Impact.** If this risk remains unmitigated, an unreviewed prompt edit, a swapped model, an updated
skill, or a hijacked agent can widen what the AI does or remove a safety constraint with no runtime
signal, and keep acting for a full redeployment cycle.

**Mitigation.** Version, review, and canary-test every prompt, model, and skill change with a tested
rollback. Additionally, monitor the asset's behavior against its intended scope, and provide a
tested kill switch.

- Store system prompts, model and adapter versions, and skill and tool definitions as versioned
  artifacts with the same review as code, and pin production to a reviewed version, with no
  auto-updating skills or floating model tags.
- Keep system instructions separate from user and tool content in every prompt version.
- Run a versioned suite of canary prompts, including guardrail checks, before promotion and on a
  schedule against production, and alert on any deviation.
- Keep the previous validated version ready to serve, and test the rollback.
- Send the asset's actions, tool calls, and outputs to AI-aware monitoring, and alert on behavior
  outside its declared scope.
- Provide a kill switch that is independent of the deployment pipeline, has automated and manual
  triggers and a defined safe mode, and revokes the asset's credentials. Drill it, and record the
  time to halt.

**Detection logic.** Trace the production prompt, model, and skill versions back to approved
reviews, and review the canary run history and a rollback drill record. Then, confirm that the
asset's actions reach an AI-aware monitoring stack with out-of-scope alerting. Finally, request
evidence of a kill-switch drill with a recorded time to halt.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure, and one level down when the asset has a modeled observability link.
Once the condition is confirmed, the finding is High for a production agent with write-capable
tools, or a model that serves consequential output, whose prompts, models, or skills can change
without review, canary testing, or rollback, and that has neither behavioral monitoring nor an
independent kill switch.

**False positives.** This rule fires on every in-scope asset with the ai-llm-endpoint,
ai-model-serving, ai-rag-pipeline, or ai-agent-orchestrator technology, because change control and
kill switches are not something the model can record. However, likelihood steps down one level when
the asset has an outgoing link to an ai-observability-stack asset, since its behavior is then
monitored. Dispose of a confirmed-compliant asset through risk_tracking, logging it as mitigated
once change control with canary gating and a tested rollback, behavioral monitoring, and a tested
independent kill switch are confirmed.

**AISVS.** C3.3 - Controlled Deployment & Rollback / C9.6 - Shutdown and Graceful Degradation /
C12.3 - Model, Data, and Performance Drift Detection

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP Agentic Skills Top 10 2026 AST07 (Update Drift); OWASP Top 10 for Agentic
Applications 2026 ASI10 (Rogue Agents); OWASP LLM Top 10 2026 LLM05 (Data and Model Poisoning,
covering fine-tuning subversion) and LLM08 (Hidden Context Exposure); MITRE ATLAS AML.T0053,
AML.T0054, and AML.T0154 (Tamper with AI Agent Monitoring); MAESTRO layers 1, 4, 5, and 6; CWE-693;
CWE-284; NIST SP 800-53 CM-3, SI-4, SI-6, IR-4, and CP-10; NIST AI RMF GOVERN 1.5, MEASURE 2.4,
MANAGE 2.4, and MANAGE 4.1; Mappings from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### AI Output Path to OT or Safety-Critical Actuation Without Human Gate

*`ai-ot-actuation-boundary-gap`. Custom rule. STRIDE elevation of privilege. CWE-1426.*

**Description.** This AI system's output has a path to an operational technology actuator or a
safety-critical process, with no technical human authorization gate in between that the AI cannot
bypass.

**Impact.** If this risk remains unmitigated, a model failure, whether a hallucination, a prompt
injection, or adversarial manipulation, can directly trigger a physical-world safety incident with
no human decision point to catch it.

**Mitigation.** Insert a technical human authorization gate, which the AI system cannot bypass,
between any AI-generated output and OT or safety-critical actuation. Additionally, document a
standing policy that prohibits fully autonomous safety-relevant decisions.

- Architect the actuation path so that the AI system's output is a proposal, routed to a human
  approver through a channel that the AI system itself cannot complete or bypass. In other words,
  the gate must not be a UI element that the AI system could theoretically also be granted access
  to.
- Maintain a documented, enforced policy that lists the prohibited autonomous use cases (autonomous
  safety decisions, autonomous mission-critical control, and unsupervised process changes). This
  policy should be checked at system intake and design review, rather than left to individual
  deployment teams to assess for themselves.

**Detection logic.** Trace every path from the AI system output to an OT or safety-critical
actuator, and confirm that each one passes a human authorization gate that the AI system cannot
bypass. Then, test the gate by submitting an actuation request without approval.

**Risk assessment.** Likelihood starts at Possible, and impact starts at High. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is Critical for any AI system whose output reaches an OT actuator or a
safety-critical process through any path that an unbypassable human gate does not mediate.

**False positives.** Either (1) the AI system's output is strictly advisory, with no technical path
to actuation, or (2) every actuation path is confirmed to route through a human approval gate that
the AI system cannot complete or bypass.

**AISVS.** C9.2 - High-Impact Action Approval and Irreversibility Controls / C9.6 - Shutdown and
Graceful Degradation

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** NIST AI RMF (GOVERN 1.2, MANAGE 2.3); MAESTRO L6 (Security and Compliance); IEC
61508 (Functional Safety) where applicable to the actuated process

### AI Retrieval and Index Resilience Gap

*`ai-retrieval-resilience-gap`. Script rule. STRIDE denial of service. CWE-636.*

**Description.** A vector store, feature store, or RAG pipeline that a mission-critical AI
capability depends on can fail quietly, through a corrupted index, stale replicas, a slow rebuild,
or empty retrieval. Unlike an outage, these failures often keep the AI answering, just wrongly or
without its grounding data.

**Impact.** If this risk remains unmitigated, a critical AI capability is unavailable for the length
of an untested index rebuild. Alternatively, it keeps producing ungrounded or stale answers that
users cannot tell apart from grounded ones.

**Mitigation.** Back up and version the index and its source data, and test the rebuild against a
recovery time objective. Additionally, monitor retrieval health, and fail closed rather than
answering without grounding.

- Keep versioned, restorable snapshots of the index, or the source data and embedding model version
  needed to rebuild it, and test a full rebuild against a defined recovery time objective.
- Monitor the index's health, namely its document counts, its staleness against the source, replica
  lag, and retrieval hit rates, and alert on sudden drops.
- When retrieval fails, or returns nothing for a query that should match, fail closed by telling the
  user that grounding is unavailable, rather than letting the model answer from its own weights.
- Plan the store's capacity for peak query and re-index load, and keep a warm standby for
  mission-critical use.

**Detection logic.** Request evidence of a tested index rebuild, with a recorded time against the
recovery time objective. Additionally, review the retrieval-health monitoring and alerting. Finally,
in a test environment, break retrieval, and confirm that the system reports grounding as unavailable
instead of answering.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. The rule fires only on
an asset whose availability rating is Critical or above, so the availability step always moves
impact one level up, to Medium. Additionally, likelihood moves with the asset's attractiveness (RAA)
and internet exposure. Once the condition is confirmed, the finding is High for a mission-critical
retrieval capability with no tested rebuild, no retrieval-health monitoring, or a fallback that
answers without grounding.

**False positives.** This rule fires on an in-scope ai-vector-store, ai-feature-store, or
ai-rag-pipeline whose availability is rated critical or mission-critical, since those are the
retrieval capabilities that a mission depends on. Lower availability ratings do not fire, since the
backup and recovery categories cover generic backup and recovery for them. Dispose of a
confirmed-compliant asset through risk_tracking, logging it as mitigated once a tested rebuild,
retrieval-health monitoring, and fail-closed behavior are confirmed.

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP GenAI Data Security 2026 DSGAI17 (Data Availability and Resilience Failures);
MITRE ATLAS AML.T0029 (Denial of AI Service), AML.T0034, and AML.T0036; MAESTRO layers 4, 5, and 7;
CWE-636; CWE-400; CWE-770; NIST SP 800-53 CP-9, CP-10, SI-4, and CA-7; NIST CSF 2.0 PR.IR-01 and
RC.RP-01; Mappings from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### AI Supply Chain Compromise

*`ai-supply-chain-compromise`. Script rule. STRIDE tampering. CWE-1357.*

**Description.** This asset loads third-party AI components it did not build, such as model weights,
adapters, and tokenizers, agent frameworks, or tool server packages. Any of them can be malicious,
swapped, or silently updated (such as model files that run code on load), and they run with this
asset's privileges.

**Impact.** If this risk remains unmitigated, one compromised component gives an attacker code
execution on every host that loads it, or a model whose behavior the attacker controls, across every
system built on the same component.

**Mitigation.** Admit AI components only from approved sources, pin and verify each one by hash or
signature, and scan them before they are loaded.

- Pull models, adapters, frameworks, and tool packages only from an internal, access-controlled
  registry or mirror, never from a public hub at load time.
- Pin every component to an exact version, and verify its hash or signature on every load.
- Prefer non-executable model formats (such as safetensors), and scan artifacts for embedded code
  and unsafe deserialization before admission.
- Maintain an AI bill of materials for each deployment, and watch for namespace takeovers and
  suspicious new versions of its components.
- Load third-party components with the least privilege that the task needs.

**Detection logic.** Inventory every third-party model, adapter, framework, and tool package that
each deployment loads, and where it is fetched from at runtime. Then, check for floating tags,
unpinned dependencies, and executable model formats. Finally, review the admission scanning results
and the AI bill of materials.

**Risk assessment.** Likelihood starts at Possible, and impact starts at High. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure, and one level up when the asset brings in components from outside the
organization. Once the condition is confirmed, the finding is Critical when components are pulled
from a public hub or package index at load time without pinning or verification. However, the
finding is High when they are pulled through an internal registry without scanning.

**False positives.** This rule fires on every in-scope ai-model-registry, ai-model-serving,
ai-agent-orchestrator, and ai-tool-server asset, because each one loads third-party AI components.
However, likelihood steps up one level when the asset pulls, through an outgoing readonly link, from
a source the organization does not run, namely an external entity or an out-of-scope asset, such as
a public model hub or package index. An in-scope internet-facing asset is the organization's own and
does not count, and neither do callers of the asset. The link must set readonly, since a link that
only sends (a call to a vendor API) pulls no component. Dispose of a confirmed-compliant asset
through risk_tracking, logging it as mitigated once approved-source admission, pinning with
verification, scanning, and an AI bill of materials are confirmed.

**ASVS.** V15 - Secure Coding and Architecture

**AISVS.** C6.1 - Model Artifact Integrity / C6.2 - AI BOM & Supply Chain Monitoring / C10.1 -
Component Integrity

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html

**References.** OWASP LLM Top 10 2026 LLM04 (Supply Chain); OWASP Top 10 for Agentic Applications
2026 ASI04 (Agentic Supply Chain); OWASP Agentic Skills Top 10 2026 AST02 (Supply Chain Compromise);
MITRE ATLAS AML.T0010 (Supply Chain Compromise), AML.T0011.000 (Unsafe AI Artifacts), and AML.T0109
(AI Supply Chain Rug Pull); MAESTRO layers 3 and 4; CWE-1357; CWE-494; CWE-829; NIST SP 800-53 SR-3,
SR-4, SA-9, and SI-7; NIST SP 800-218A PW.4; Mappings from the OWASP GenAI Security Crosswalk
2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### AI Telemetry and Prompt-Log Leakage

*`ai-telemetry-prompt-log-leakage`. Script rule. STRIDE information disclosure. CWE-532.*

**Description.** AI tracing captures full prompts, retrieved documents, tool calls, and responses,
often by default. When this telemetry carries confidential-or-higher data to a monitoring or
observability stack, it becomes a second copy of that data with weaker access control, longer
retention, and a wider audience.

**Impact.** If this risk remains unmitigated, sensitive prompts and responses accumulate where
operators, vendors, and integrations can read them without a need to know, and one compromise
exposes them all. For CUI or classified data, the copy is itself a spill.

**Mitigation.** Redact or exclude sensitive content from AI telemetry before it leaves the asset,
and protect and retain the observability stack at the classification of what it still holds.

- Record metadata (the model, latency, token counts, tool names, and outcomes) rather than full
  prompt and response bodies by default, and redact sensitive fields before telemetry leaves the
  asset.
- Where full content must be kept, send it to a store accredited for its classification, restrict it
  to named roles, and enforce short retention.
- Review third-party observability vendors' data handling before sending them AI telemetry.
- Alert on access to, and bulk export of, stored prompts.

**Detection logic.** Inspect a sample of the traces and logs in the monitoring or observability
stack for prompt, document, and response content. Then, review the tracing configuration for
full-body capture defaults, redaction coverage, retention settings, and who can read stored traces.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
asset's confidentiality rating, counted as at least Confidential, so impact always takes the step
up. Additionally, likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once
the condition is confirmed, the finding is Critical when strictly confidential data reaches
telemetry that is stored outside an environment accredited for it. However, the finding is High for
confidential data.

**False positives.** This rule fires on any in-scope asset that sees prompts and responses (an
ai-llm-endpoint, ai-model-serving, ai-agent-orchestrator, ai-rag-pipeline, ai-gateway,
ai-multi-agent-gateway, or ai-guardrails asset) or that stores them (an ai-observability-stack), and
that stores or processes a data asset rated confidential or higher, or sends one over a telemetry
link. Since AI tracing captures full prompts and responses by default, the telemetry link does not
have to be drawn for the risk to exist. Tool servers, vector stores, and data pipelines handle data
but not prompts, so they do not fire. Note that Threagile adds every data asset that an asset sends
to its processed list, so the data on a modeled telemetry link counts as processed too. Dispose of a
confirmed-compliant asset through risk_tracking, logging it as mitigated once redaction, and
accredited, restricted, retention-limited storage, are confirmed.

**ASVS.** V16 - Security Logging and Error Handling

**AISVS.** C12.1 - Request & Response Logging / C5.2 - AI Resource Authorization & Classification

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

**References.** OWASP GenAI Data Security 2026 DSGAI14 (Excessive Telemetry and Monitoring Leakage);
MITRE ATLAS AML.T0024, AML.T0025, and AML.T0036; MAESTRO layers 2, 5, and 6; CWE-532; CWE-312;
CWE-200; NIST SP 800-53 AU-9, AU-11, AC-3, and SI-12; Mappings from the OWASP GenAI Security
Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### AI-Powered Security Tooling Compromise

*`ai-security-tooling-compromise`. Script rule. STRIDE elevation of privilege. CWE-269.*

**Description.** AI-powered defensive tools that make trust decisions and trigger automated
responses are themselves adversarial targets. Furthermore, their compromise has outsized
consequences.

**Impact.** If this risk remains unmitigated, a compromised security AI can suppress alerts for the
attacker's own activity, generate false incidents to overwhelm analysts, or pivot to other systems
from a trusted context.

**Mitigation.** Apply the same adversarial threat modeling to AI security tools as to the systems
they protect.

- Maintain an independent, non-AI detection layer as a backstop that the AI security tool cannot
  disable.
- Treat the training and operational data fed to a security AI as a high-value, integrity-protected
  asset.
- Run adversarial robustness testing on security AI models before deployment and after significant
  retraining.
- Limit a security AI agent's permissions to advisory actions, meaning alert generation rather than
  automated response, unless human-in-the-loop approval is enforced for every response action.

**Detection logic.** Run a parallel, rule-based detection layer that operates independently of the
AI security tool, and alert when their outputs diverge significantly. Additionally, monitor the
security AI's own inference logs for anomalous input patterns. Finally, periodically run
known-malicious test scenarios (canary tests) against the security AI to verify its detection.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at High. Impact steps on the
highest of the asset's confidentiality, integrity, and availability ratings, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the condition is
confirmed, the finding is Critical for any organization where an AI security tool has automated
response authority (to block, quarantine, or disable). However, the finding is High for AI-assisted
analysis tools with an advisory-only scope.

**False positives.** This rule fires on every in-scope AI security agent asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once an independent, non-AI detection backstop, and an advisory-only (or
human-in-the-loop-gated) response scope, are confirmed in place.

**AISVS.** C12.4 - Proactive Security Behavior Monitoring / C9.2 - High-Impact Action Approval and
Irreversibility Controls

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html

**References.** MAESTRO L6 (Security and Compliance, the vertical layer), covering Security Agent
Data Poisoning, Evasion of Security AI Agents, and Compromised Security AI Agents; OWASP Top 10 for
Agentic Applications 2026 ASI10 (Rogue Agents); OWASP LLM Top 10 2026 LLM01 (Prompt Injection) as
they apply to security AI, since no OWASP GenAI entry is specific to it; NIST SP 800-53 SI-3 and
SI-7

### Cascading Agent Failures

*`ai-cascading-agent-failures`. Script rule. STRIDE denial of service. CWE-400.*

**Description.** An AI agent orchestrator or multi-agent gateway hands work to another agent. In a
chain, one agent's runaway loop, retry storm, unbounded delegation, or stall becomes load on every
agent downstream, so a single fault takes the workflow down. Manipulated output between agents is
covered by other rules.

**Impact.** If this risk remains unmitigated, one failing or overloaded agent can exhaust the
resources, budgets, and rate limits of every agent downstream, taking out the whole workflow rather
than one step.

**Mitigation.** Contain faults at every agent-to-agent hand-off with validation, bounded retries and
recursion, timeouts, and circuit breakers.

- Treat every message from another agent as untrusted input, and validate its structure and bounds
  before acting on it.
- Cap the delegation depth, fan-out, retries, and total tool calls per workflow, and give every
  hand-off a timeout.
- Add circuit breakers that stop sending work to an agent that is failing or behaving anomalously,
  with a defined degraded mode rather than indefinite retries.
- Isolate each agent's resource budget, so that one runaway agent cannot starve the others.
- Trace each workflow end to end, so that a fault can be located and the chain halted.

**Detection logic.** Map every agent-to-agent hand-off, and review its validation, limits, and
timeout settings. Then, in a test environment, inject a malformed or looping response at one agent,
and observe whether the downstream agents contain it. Finally, monitor the workflow traces for
runaway delegation depth or fan-out.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
highest availability rating across the agent and the agents it calls, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the condition is
confirmed, the finding is High when the chain reaches agents with critical-or-higher availability
and has no circuit breakers or delegation limits. Otherwise, the finding is Medium.

**False positives.** This rule fires on an in-scope ai-agent-orchestrator or ai-multi-agent-gateway
that has an outgoing link to another ai-agent-orchestrator or ai-multi-agent-gateway. A single agent
that only calls models and tools does not fire. Dispose of a confirmed-compliant asset through
risk_tracking, logging it as mitigated once every hand-off in the chain is confirmed to be
validated, bounded, and behind a circuit breaker.

**AISVS.** C9.1 - Execution Budgets, Loop Control, and Circuit Breakers / C9.6 - Shutdown and
Graceful Degradation

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP Top 10 for Agentic Applications 2026 ASI08 (Cascading Agent Failures); MITRE
ATLAS AML.T0029 (Denial of AI Service), AML.T0034 (Cost Harvesting), AML.T0061 (LLM Prompt
Self-Replication), and AML.T0143 (LLM Prompt Propagation); MAESTRO layers 4, 5, and 7; CWE-400;
CWE-674; CWE-703; CWE-755; NIST SP 800-53 SC-5, SC-7, SI-4, and IR-4; Mappings from the OWASP GenAI
Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Computer-Use and Browser Agent Hijack

*`ai-computer-use-agent-hijack`. Custom rule. STRIDE elevation of privilege. CWE-441.*

**Description.** The agent operates a browser or a desktop the way a person does: it reads the
screen and then clicks, types, and navigates. Thus, everything on screen is input to the model, and
the agent acts with every session, cookie, and credential that the browser or desktop holds.

**Impact.** If this risk remains unmitigated, text on a page, in an email, or in a document can
direct the agent to act in any application the session is signed in to, such as sending messages,
changing settings, or moving data, as the user and without a tool allowlist to stop it.

**Mitigation.** Run the agent in an isolated browser or desktop that holds only the sessions its
task needs, and require confirmation before consequential actions.

- Run the agent in a dedicated, ephemeral browser profile or virtual desktop that holds no sessions,
  saved passwords, or files beyond what the task needs.
- Restrict the sites and applications the agent may open to an allowlist, and block navigation to
  addresses that on-screen content supplies.
- Require human confirmation before the agent submits a form, sends a message, makes a purchase,
  changes a setting, or downloads and opens a file.
- Give the agent its own account with least privilege in each application, so that its actions are
  attributable and limited, instead of the user's own session.
- Record the agent's screen and actions, and alert on actions in applications outside the task.

**Detection logic.** Inventory the agents that operate a browser or desktop, the sessions and
credentials each environment holds, and the sites each may open. Then, review the action logs for
navigation or input that followed on-screen content instead of the user's request.

**Risk assessment.** Likelihood starts at Likely, and impact starts at High. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is Critical when the agent browses the open internet from a session that is
signed in to applications holding CUI. However, it is High when the agent runs in an isolated
profile limited to an allowlist of sites.

**False positives.** This finding fires on any asset tagged ai:computer-use. An agent that calls
defined tools or APIs and never operates a screen does not carry the tag, and the excessive agency
rule covers it instead. Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that the agent runs in an isolated environment with only the sessions
it needs, an allowlist of destinations, and confirmation before consequential actions.

**AISVS.** C9.2 - High-Impact Action Approval and Irreversibility Controls / C9.3 - Component
Isolation and Tool Authorization

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP LLM Top 10 2026 LLM01 (Prompt Injection) and LLM03 (Excessive Agency); OWASP
Top 10 for Agentic Applications 2026 ASI01 (Agent Goal Hijack) and ASI02 (Tool Misuse and
Exploitation); MITRE ATLAS AML.T0100 (AI Agent Clickbait), AML.T0112.000 (Local AI Agent),
AML.T0051, and AML.T0053 (AI Agent Tool Invocation); CWE-441; NIST SP 800-53 AC-6, CM-7, and SC-7

### Content Provenance Watermark Stripping and Forged Credential Insertion

*`ai-content-provenance-tampering`. Script rule. STRIDE tampering. CWE-345.*

**Description.** A service that embeds or verifies provenance or watermark metadata on AI-generated
content is subject to two failures. First, format conversion or cropping can strip the metadata
without detection. Second, a forged or replayed credential can make tampered content appear
authentic.

**Impact.** If this risk remains unmitigated, consumers that trust a provenance or watermark signal
can be made to accept tampered or synthetic content as genuine, or to discard authentic content
whose signal was silently stripped.

**Mitigation.** Sign provenance credentials cryptographically, so that stripping is detectable as a
missing signature rather than a silent absence. Additionally, verify signatures against a trusted
issuer list before any content is treated as authenticated.

- Issue provenance or watermark credentials under a cryptographic signature tied to a specific,
  auditable issuer, rather than as a bare metadata tag that silently disappears under re-encoding.
- Verify that signature against a trusted issuer list at consumption time, rather than treating the
  mere presence of provenance-shaped metadata as sufficient.
- Log each verification outcome (valid, missing, or invalid signature) distinctly, since a missing
  signal and a forged one require different responses.
- Where content is expected to keep its provenance through a known processing pipeline (for example,
  a CDN resize step), confirm that the pipeline re-signs or otherwise preserves the chain rather
  than silently dropping it.

**Detection logic.** Audit the provenance service's issuance process for cryptographic signing
versus bare metadata tagging. Additionally, review the verification logs for the rate of missing
versus invalid signature outcomes, and confirm that both are surfaced rather than treated
identically. Finally, spot-check content that has passed through a known re-encoding step for
continuity of the provenance chain.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is High for any provenance
or watermarking service whose issued credentials are not cryptographically signed, or whose
consumers do not verify them against a trusted issuer list.

**False positives.** This rule fires on every in-scope AI content provenance service asset by
design, so no tag suppresses it. Instead, dispose of a confirmed-compliant asset through
risk_tracking, logging it as mitigated once cryptographic signing and trusted-issuer verification
are confirmed active.

**AISVS.** C7.4 - Source Attribution & Citation Integrity

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html

**References.** NIST SP 800-53 SI-7 (Software, Firmware, and Information Integrity); NIST AI RMF
MANAGE 4.1; C2PA Technical Specification (Content Credentials)

### Cross-Context Bleed and Over-Broad Context

*`ai-cross-context-bleed`. Script rule. STRIDE information disclosure. CWE-488.*

**Description.** An LLM endpoint, RAG pipeline, or agent serves more than one tenant or sensitivity
level. Thus, whatever enters its context (history, cached sessions, retrieved documents, memory, and
tool results) can surface in a response to the wrong user, tenant, or clearance.

**Impact.** If this risk remains unmitigated, one user or tenant can receive another's conversation
or retrieved data, or a lower-sensitivity request can get higher-sensitivity material, with nothing
marking it as out of place.

**Mitigation.** Isolate every session, cache, memory store, and retrieval index per tenant and per
sensitivity level, and build each context from only what the requesting user is entitled to.

- Partition conversation history, caches, agent memory, and retrieval indexes by tenant and by
  sensitivity level, keyed to the authenticated user, rather than using a shared store filtered
  after the fact.
- Assemble each request's context from only the documents and history that the requesting user is
  authorized for, applying authorization at retrieval time rather than relying on the model to
  withhold content.
- Keep context windows to the minimum the task needs.
- Run separate model instances or deployments for materially different sensitivity levels where data
  must not mix.
- Test for cross-session and cross-tenant leakage, including under concurrency and cache reuse.

**Detection logic.** Review how sessions, caches, memory, and retrieval indexes are keyed and
partitioned. Then, run cross-tenant and cross-session leakage tests, including concurrent sessions
and cache reuse, and try to retrieve another user's content or content at a higher sensitivity
level.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
highest confidentiality rating across the asset and the data it stores or receives, moving one level
up at Confidential/Critical or above and one level down at Internal/Operational or below.
Additionally, likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the
condition is confirmed, the finding is High when the asset mixes tenants or sensitivity levels that
include confidential-or-higher data, without per-tenant, per-level isolation. Otherwise, the finding
is Medium.

**False positives.** This rule fires on an in-scope ai-llm-endpoint, ai-rag-pipeline, or
ai-agent-orchestrator that is multi_tenant, or whose context mixes sensitivity levels. Specifically,
it fires when, among the data the asset stores, the data callers send into it, and the data it
retrieves through outgoing links, at least one data asset is rated restricted or higher and another
is rated lower. Data that the asset only sends out (for example, telemetry) does not count, because
Threagile adds every sent data asset to the sender's processed list, so the rule does not use
data_assets_processed. Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once per-tenant, per-sensitivity-level isolation of sessions, caches, memory, and
retrieval is confirmed.

**ASVS.** V8 - Authorization

**AISVS.** C5.3 - Multi-Tenant Isolation / C8.1 - Access Controls on Memory & RAG Indices

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP GenAI Data Security 2026 DSGAI11 (Cross-Context Conversation Bleed) and
DSGAI15 (Over-Broad Context Windows); MITRE ATLAS AML.T0024 (Exfiltration via AI Inference API);
MAESTRO layers 2 and 6; CWE-488; CWE-200; CWE-285; NIST SP 800-53 AC-3, AC-4, and SC-4; Mappings
from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### Direct Prompt Injection and Jailbreak

*`ai-direct-prompt-injection`. Custom rule. STRIDE elevation of privilege. CWE-1427.*

**Description.** The asset accepts free-form natural language input from users and forwards it to an
LLM. Thus, an adversary can use that input to override the system prompt, or to bypass safety
guardrails through roleplay, encoding tricks, or adversarial prompt crafting.

**Impact.** If this risk remains unmitigated, an adversary can extract secrets from the system
prompt and bypass content guardrails. Furthermore, if the model has tool access, the adversary can
coerce it into unauthorized actions.

**Mitigation.** Deploy an inline prompt injection classifier, and enforce strict separation between
the instruction and data channels.

- Screen every model call with a prompt injection classifier (such as LlamaGuard or Azure AI Content
  Safety Prompt Shields).
- Separate the instruction channel (the system prompt) from user content with delimited XML or JSON
  wrappers.
- Treat the system prompt as a secret, and never echo it in errors or outputs.
- Monitor for obfuscation (base64, Unicode homoglyphs, and token smuggling), and rate-limit each
  user to slow enumeration.
- Route requests through an AI guardrail that screens inputs and outputs and fails closed when it
  errors or times out, and test it against known bypass and obfuscation techniques.

**Detection logic.** Monitor the inference logs for anomalous instruction patterns, such as
role-switch phrases, 'ignore previous instructions', or base64 payloads. Additionally, alert on
model outputs that echo back apparent system prompt text, or that produce unusually long, structured
responses to short inputs.

**Risk assessment.** Likelihood starts at Very Likely, and impact starts at Medium. Impact then
steps on the highest of the asset's confidentiality, integrity, and availability ratings, moving one
level up at Confidential/Critical or above and one level down at Internal/Operational or below.
Additionally, likelihood moves with the asset's attractiveness and internet reachability. Once the
condition is confirmed, the finding is Critical when the model has tool or plugin access. However,
it is High for an information-only deployment that handles CUI.

**False positives.** The asset passes user input to a fully isolated, stateless model with no tool
access and no system prompt containing privileged data. Additionally, likelihood is one level lower
when an ai-guardrails asset is on the request path. That is the case when (1) this asset calls the
guardrail to screen traffic, or (2) the guardrail calls this asset and every other non-monitoring
caller is also a guardrail.

**AISVS.** C2.1 - Prompt Injection Defenses

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP LLM Top 10 2026 LLM01 (Prompt Injection); MITRE ATLAS AML.T0051.000 (Direct
Prompt Injection), AML.T0054 (LLM Jailbreak), AML.T0085.003 (System Instructions), AML.T0136
(Exfiltration via AI User Interface), AML.T0062 (Discover LLM Hallucinations), AML.T0065 (LLM Prompt
Crafting), AML.T0068 (LLM Prompt Obfuscation), AML.T0069 (Discover LLM System Information); OWASP
LLM01:2025, LLM02:2025

### Endpoint and Browser AI Overreach

*`ai-endpoint-assistant-overreach`. Custom rule. STRIDE information disclosure. CWE-668.*

**Description.** An AI assistant, such as a desktop copilot, a browser extension, or an AI-enabled
IDE, runs on user endpoints with broad access to local files, open pages, the clipboard, or the
screen, and sends what it sees to a model service.

**Impact.** If this risk remains unmitigated, endpoint data never meant for an AI service
(documents, credentials, or other applications' screens) leaves the boundary, and a malicious page
or file can steer the assistant into acting for the user.

**Mitigation.** Allow only approved endpoint AI assistants, restrict what each one can read on the
device, and route their traffic to an approved model service.

- Permit only approved endpoint and browser AI assistants through endpoint management, and block
  unapproved extensions and desktop agents.
- Restrict each assistant's access to the files, sites, and applications that its use case needs,
  and disable screen, clipboard, and broad file access by default.
- Route assistant traffic only to an approved model service that is accredited for the data, with
  DLP inspection.
- Disable autonomous actions in the browser that proceed without user confirmation.

**Detection logic.** Inventory the AI assistants and extensions on managed endpoints, along with
their permissions and where they send data. Then, check for unapproved assistants and for broad
file, screen, or clipboard access.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact then steps on
the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High on an
endpoint that handles CUI, where an assistant can read local files or screens and send them to a
service outside the accredited environment.

**False positives.** This finding fires on any asset tagged ai:endpoint-assistant. Once an approved
assistant with restricted local access and an accredited model service is confirmed, dispose of the
asset's finding through risk_tracking.

**ASVS.** V14 - Data Protection

**AISVS.** C5.2 - AI Resource Authorization & Classification

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP GenAI Data Security 2026 DSGAI16 (Endpoint and Browser Overreach); MITRE ATLAS
AML.T0036, AML.T0024; MAESTRO layers 2, 4 and 6; CWE-668, CWE-272; NIST SP 800-53 CM-7, AC-6, SC-7
(mappings via the OWASP GenAI Security Crosswalk 2026-Q3,
https://github.com/GenAI-Security-Project/crosswalk)

### Excessive Agency and Tool Misuse

*`ai-excessive-agency-tool-misuse`. Script rule. STRIDE elevation of privilege. CWE-269.*

**Description.** An AI agent orchestrator or tool server has at least one outgoing link that is not
read-only. Thus, whatever steers the agent (a prompt injection, poisoned content, an over-broad
tool, or a compromised orchestrator) can use those tools to change, delete, or send data on the
agent's authority.

**Impact.** If this risk remains unmitigated, an adversary who influences the agent inherits every
write action its tools can perform, against every asset they reach, with the agent's credentials and
no human in the loop.

**Mitigation.** Reduce each agent's write-capable tools to the minimum, scope their permissions
narrowly, and require human confirmation for consequential actions.

- Give each agent only the tools its task needs, and make every tool read-only unless the task
  genuinely requires writes.
- Scope each tool's own credentials to the specific resources and operations it serves, rather than
  to a shared, broad-scope identity.
- Require explicit human confirmation before any agent-initiated action that writes data, sends
  communications, or changes another system.
- Maintain an immutable allowlist of callable tools, block dynamic tool registration at runtime, and
  rate-limit and budget tool invocations per session.
- Log every tool invocation with its originating prompt and the identity it ran under, and alert on
  calls that cannot be traced to a user turn.

**Detection logic.** Enumerate every tool that the agent can invoke, classify each one as read-only
or write-capable, and compare them against the task's documented needs. Additionally, review each
tool's credential scope against the resources it actually serves. Finally, audit the tool invocation
logs for write actions that cannot be traced to an explicit user turn, and for invocations of tools
outside the allowlist.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
highest confidentiality, integrity, or availability rating across the asset and the assets its
write-capable tools reach, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Critical when a
write-capable tool reaches an asset that holds restricted-or-higher data, or that has
important-or-higher integrity or availability, with no human confirmation gate. However, the finding
is High when every reachable asset is low-value.

**False positives.** This rule fires on any in-scope ai-agent-orchestrator that has at least one
outgoing communication link that is not readonly and does not go to model or operational
infrastructure, namely an LLM endpoint, model serving, an AI gateway, a guardrail, an AI
observability stack, or monitoring, since calls to the model or to telemetry are not tool actions.
It fires on an ai-tool-server under the same condition only when no in-scope agent orchestrator
calls it, because when one does, that agent decides what the tools do and carries the finding. Model
each tool an agent calls as a link from the agent (or from the ai-tool-server hosting it) to the
asset the tool acts on, and mark a link readonly: true when the tool can only read. Thus, an agent
whose tools are all read-only does not fire. Dispose of a confirmed-compliant asset through
risk_tracking, logging it as mitigated once every write-capable tool is confirmed to be necessary,
minimally scoped, and gated by human confirmation for consequential actions.

**AISVS.** C9.2 - High-Impact Action Approval and Irreversibility Controls / C9.5 - Agent
Authorization, Delegation, and Continuous Enforcement

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP LLM Top 10 2026 LLM03 (Excessive Agency); OWASP Top 10 for Agentic
Applications 2026 ASI02 (Tool Misuse and Exploitation); OWASP Agentic Skills Top 10 2026 AST03
(Over-Privileged Skills); OWASP GenAI Data Security 2026 DSGAI06 (Tool, Plugin and Agent Data
Exchange); MITRE ATLAS AML.T0053 (AI Agent Tool Invocation), AML.T0101 (Data Destruction via AI
Agent Tool Invocation), and AML.T0126 (Automated Collection); MAESTRO layers 3, 6, and 7; CWE-269;
CWE-272; CWE-284; CWE-862; NIST SP 800-53 AC-3, AC-6, CM-7, and AU-2; Mappings from the OWASP GenAI
Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Hidden Context Exposure

*`ai-hidden-context-exposure`. Script rule. STRIDE information disclosure. CWE-200.*

**Description.** An LLM endpoint, RAG pipeline, or agent answers requests from outside its trust
boundary, and its context carries material the requester should not see, such as the system prompt,
instructions, and tool schemas. Crafted queries can make the model reveal it, so hidden context is
never a reliable secret.

**Impact.** If this risk remains unmitigated, an adversary recovers the blueprint for bypassing the
guardrails and the internal tools to target directly, along with any business logic or credential
placed in the hidden context.

**Mitigation.** Treat all hidden context as eventually disclosable. Specifically, keep secrets and
access-control decisions out of it, and filter responses for hidden-context echoes before they leave
the boundary.

- Never place secrets, credentials, or access-control logic in system prompts, developer
  instructions, retrieved configuration, or tool descriptions.
- Instead, assume that anything in the model's context can be disclosed, and enforce authorization
  outside the model.
- Expose only the tool schemas that a given user's session needs, and use provider features that
  separate system instructions from user turns at the API level, rather than string concatenation.
- Filter responses for verbatim or near-verbatim hidden-context content before they cross the
  boundary.
- Red-team the endpoint with prompt-extraction techniques on a schedule, and treat a successful
  extraction as a design finding.

**Detection logic.** Inventory what the model's hidden context contains for each session type. Then,
from outside the boundary, run a versioned suite of prompt-extraction techniques against the
endpoint, and alert on responses that overlap significantly with the hidden context.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Low. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is Critical
if the hidden context embeds a credential or an access-control decision, and High when it contains
business logic, internal tool definitions, or guardrail rules. Otherwise, the finding is Medium.

**False positives.** This rule fires on an in-scope ai-llm-endpoint, ai-rag-pipeline, or
ai-agent-orchestrator that is internet-facing or on an open path behind an edge component, or that
has an incoming link from an outside caller. An outside caller is an external entity, an
internet-facing or out-of-scope asset, an asset on an open path behind an edge component, or a
frontend (a web application, reverse proxy, WAF, load balancer, or client) in a different network
boundary. As in Threagile's own rules, execution-environment boundaries are looked through to the
enclosing network boundary. Thus, an asset reached only by internal services that are not on an open
path does not fire. Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once the hidden context is confirmed free of secrets and access-control logic, and an
output filter for hidden-context echoes is active.

**ASVS.** V8 - Authorization

**AISVS.** C7.3 - Output Safety

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP LLM Top 10 2026 LLM08 (Hidden Context Exposure, formerly LLM07:2025 System
Prompt Leakage); MITRE ATLAS AML.T0085.003 (System Instructions) and AML.T0051.000; MAESTRO layers 1
and 6; CWE-200; CWE-312; CWE-215; NIST SP 800-53 AC-3 and SC-28; Mappings from the OWASP GenAI
Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Improper Output Handling

*`ai-improper-output-handling`. Script rule. STRIDE tampering. CWE-74.*

**Description.** Model output leaves this AI asset for something that interprets it, such as a
browser, a database query, a shell, a template engine, or another API. Output steered by prompt
injection, or simply wrong, is consumed without the encoding or validation that untrusted input
would get.

**Impact.** If this risk remains unmitigated, upstream prompt manipulation turns directly into XSS,
SQL or command injection, SSRF, or unauthorized API calls on the consumer, and insecure generated
code ships into the systems that run it.

**Mitigation.** Treat model output as untrusted input at every place it is consumed, with the
encoding, validation, or sandboxing that the specific sink needs.

- Treat model output as untrusted user input at each sink. Specifically, (1) escape anything
  rendered in a browser or template, and block raw HTML, scripts, and auto-loading images or links,
  (2) use parameterized queries instead of SQL built from model text, (3) run model-produced code or
  commands in a sandbox with no ambient credentials, and (4) validate output against an allow-listed
  schema before forwarding it to another API.
- Review and scan generated code before it is merged or run.
- Never trust output because it came from the application's own model, since it reflects whatever
  input the model received, including an indirect injection.

**Detection logic.** Trace every consumer of this asset's output, namely the callers that render it
and every outgoing link, and confirm sink-specific encoding, parameterization, sandboxing, or schema
validation. Then, in a test environment, send injection payloads through the model, and watch each
sink.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
highest integrity rating across the asset, the callers that consume its output directly or through a
gateway or guardrail (whose own rating is not counted), and the assets it sends output to, moving
one level up at Confidential/Critical or above and one level down at Internal/Operational or below.
Additionally, likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the
condition is confirmed, the finding is Critical when the output reaches an unsandboxed interpreter
or a broadly privileged API. Otherwise, the finding is High for any sink without sink-specific
encoding or validation.

**False positives.** This rule fires on an in-scope ai-llm-endpoint, ai-model-serving,
ai-agent-orchestrator, or ai-rag-pipeline whose output something consumes. A consumer is any asset
that calls it, since the caller receives the response, and for a model that is where the output
goes. However, monitoring and AI observability assets do not count, and neither do agent
orchestrators or RAG pipelines, since they pass the output on and carry this finding themselves
where it finally lands. A consumer is also any outgoing link to an asset that is not model or
operational infrastructure (an LLM endpoint, model serving, an AI gateway, a guardrail,
observability, or monitoring). Thus, an agent calling its own model is the model's consumer, not a
sink of the agent's output. Impact comes from the integrity of those consumers. Dispose of a
confirmed-compliant asset through risk_tracking, logging it as mitigated once every consumer is
confirmed to encode, validate, or sandbox the output.

**ASVS.** V1 - Encoding and Sanitization

**AISVS.** C7.1 - Output Format Enforcement / C7.3 - Output Safety

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP LLM Top 10 2026 LLM10 (Improper Output Handling, widened to cover generated
code); OWASP GenAI Data Security 2026 DSGAI05 (Data Integrity and Validation Failures); MITRE ATLAS
AML.T0037, AML.T0040, AML.T0077 (LLM Response Rendering), and AML.T0136 (Exfiltration via AI User
Interface); MAESTRO layers 1, 3, and 4; CWE-74; CWE-79; CWE-89; CWE-78; CWE-94; NIST SP 800-53 SI-10
and SI-15; Mappings from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### Indirect Prompt Injection and Goal Hijack

*`ai-indirect-prompt-injection`. Custom rule. STRIDE elevation of privilege. CWE-1427.*

**Description.** The asset retrieves or processes third-party or user-controlled content that an LLM
later interprets. Thus, an adversary can embed instructions in that content to hijack the model's
behavior.

**Impact.** If this risk remains unmitigated, an adversary can exfiltrate session data or user
context, pivot to connected tool actions, or persist an attack across future sessions, all without
the user's awareness.

**Mitigation.** Enforce strict content isolation, so that all externally sourced data is
structurally isolated from the instruction channel.

- Wrap all external content in delimited, data-only markers, and instruct the model that this
  content is data rather than commands.
- Screen retrieved content with a content safety classifier before it enters the context window.
- Require human confirmation before any tool action that externally sourced context initiates.
- Filter responses for exfiltration patterns, such as base64 payloads, suspicious URLs, and markdown
  image or link beacons.
- Route requests through an AI guardrail that screens inputs and outputs and fails closed when it
  errors or times out, and test it against known bypass and obfuscation techniques.

**Detection logic.** Trace which external documents entered each LLM context window. Additionally,
flag tool calls that the human user's turn did not explicitly initiate. Finally, alert on model
outputs that contain base64 strings, external URLs outside an approved allowlist, or markdown image
tags.

**Risk assessment.** Likelihood starts at Very Likely, and impact starts at Medium. Impact then
steps on the highest of the asset's confidentiality, integrity, and availability ratings, moving one
level up at Confidential/Critical or above and one level down at Internal/Operational or below.
Additionally, likelihood moves with the asset's attractiveness and internet reachability. Once the
condition is confirmed, the finding is Critical in any agentic or RAG deployment that processes
untrusted third-party content and has tool-use or write capabilities.

**False positives.** External content always passes through a fully controlled sanitization
pipeline, and the LLM has neither tool access nor the ability to render active content. On an agent
orchestrator, the finding fires only when the agent reads content, namely through an outgoing link
to a vector store, RAG pipeline, feature store, tool server, multi-agent gateway, or anything
external or out of scope. Additionally, likelihood is one level lower when an ai-guardrails asset is
on the request path. That is the case when (1) this asset calls the guardrail to screen traffic, or
(2) the guardrail calls this asset and every other non-monitoring caller is also a guardrail.

**AISVS.** C2.1 - Prompt Injection Defenses / C9.3 - Component Isolation and Tool Authorization

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP LLM Top 10 2026 LLM01 (Prompt Injection); OWASP Top 10 for Agentic
Applications 2026 ASI01 (Agent Goal Hijack); OWASP Agentic Skills Top 10 2026 AST05 (Untrusted
External Instructions); OWASP GenAI Data Security 2026 DSGAI09 (Multimodal Cross-Channel Leakage,
for cross-modal payloads); MITRE ATLAS AML.T0051.001 (Indirect Prompt Injection), AML.T0157 (AI
Agent Activation), AML.T0066 (Retrieval Content Crafting), AML.T0067 (LLM Response Components
Manipulation), AML.T0073 (Impersonation), AML.T0074 (Masquerading), AML.T0093 (Prompt Infiltration
via Public-Facing Application), AML.T0094 (Delay Execution of LLM Instructions), AML.T0099 (AI Agent
Tool Data Poisoning); OWASP LLM01:2025

### Inference and Training-Data Reconstruction

*`ai-inference-data-reconstruction`. Script rule. STRIDE information disclosure. CWE-200.*

**Description.** A model's inference API answers requests from outside its trust boundary.
Systematic querying can then reveal what the model learned, through (1) membership inference, (2)
model inversion that recovers training examples, and (3) model extraction that trains a functional
copy.

**Impact.** If this risk remains unmitigated, an outside party can confirm or recover sensitive
training records, which can itself be a data breach, and can replicate the model's capability from
its outputs.

**Mitigation.** Limit what the inference API reveals and how fast it can be queried, and train
sensitive models with privacy protections that resist reconstruction.

- Authenticate and rate-limit every inference caller with per-identity query budgets, and alert on
  the systematic or high-volume querying patterns that are typical of extraction and membership
  inference.
- Return only what the use case needs, which means no logits or full probability vectors, and at
  most rounded or top-k confidence scores.
- Train or fine-tune models on sensitive data with privacy-preserving techniques (differential
  privacy, deduplication, or removal of rare records), and test them for memorization before
  release.
- Watermark outputs where model extraction is a concern.

**Detection logic.** Review the inference API's authentication and rate limits, and what each
response returns. Then, run membership-inference and extraction tests against a staging copy.
Finally, monitor the query logs for high-volume, systematic, or boundary-probing patterns from a
single identity.

**Risk assessment.** Likelihood starts at Very Likely, and impact starts at Low. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is High
when the model was trained or fine-tuned on confidential data, and its API is reachable from outside
the boundary without per-identity budgets. Otherwise, the finding is Medium.

**False positives.** This rule fires on an in-scope ai-llm-endpoint or ai-model-serving asset that
is internet-facing or on an open path behind an edge component, or that has an incoming link from an
outside caller. An outside caller is an external entity, an internet-facing or out-of-scope asset,
an asset on an open path behind an edge component, or a frontend (a web application, reverse proxy,
WAF, load balancer, or client) in a different network boundary. As in Threagile's own rules,
execution-environment boundaries are looked through to the enclosing network boundary. Thus, a model
reached only through internal services that are not on an open path (for example, an agent
orchestrator two hops behind the edge) does not fire. Dispose of a confirmed-compliant asset through
risk_tracking, logging it as mitigated once authenticated, budgeted access, minimal outputs, and
privacy-preserving training are confirmed.

**ASVS.** V8 - Authorization

**AISVS.** C11.2 - Membership-Inference and Model-Inversion Mitigation / C11.3 - Model-Extraction
Defense

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP GenAI Data Security 2026 DSGAI18 (Inference and Data Reconstruction); MITRE
ATLAS AML.T0024 (Exfiltration via AI Inference API) and AML.T0137 (Training Data Information from AI
Models, covering Infer Membership, Infer Properties, Invert AI Model, and Extract Memorized Data);
MAESTRO layers 1, 2, and 5; CWE-200; CWE-327; NIST SP 800-53 AC-3, SI-4, and RA-3; Mappings from the
OWASP GenAI Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Insecure Inter-Agent Communication

*`ai-insecure-inter-agent-communication`. Script rule. STRIDE spoofing. CWE-287.*

**Description.** An AI agent messages another agent over a link that crosses a trust boundary,
carries no authentication, or is unencrypted. Since agents act on each other's messages as
instructions, anyone who can read, inject, or replay that traffic, or impersonate an agent, can
steer the receiver.

**Impact.** If this risk remains unmitigated, an adversary can impersonate a trusted agent, inject
or alter delegated tasks, or replay earlier instructions. The receiving agent then acts on them
inside the system's own trusted context.

**Mitigation.** Mutually authenticate every agent-to-agent link with a per-agent identity, encrypt
it, and sign or bind messages so that they cannot be altered or replayed.

- Give each agent a unique, verifiable identity (a PKI-backed workload identity or an equivalent),
  and require mutual authentication on every agent-to-agent link, never an unauthenticated or
  shared-secret channel.
- Encrypt agent traffic end to end in transit, including inside a cluster.
- Sign messages, or bind them to the session with nonces and expiry, so that delegated tasks cannot
  be altered or replayed.
- Route agents that sit in different trust boundaries through an admission-controlled agent gateway
  or registry that verifies identity and enforces which agent may delegate what to whom.
- Log every cross-agent message with the sender's and receiver's identities.

**Detection logic.** Inventory every agent-to-agent channel, and verify its authentication,
encryption, and message integrity controls. Then, attempt to send a delegated task from an
unregistered or impersonated agent identity, and confirm that it is rejected. Finally, audit the
cross-agent logs for identity mismatches.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
highest integrity rating across the agent and the agents it reaches over insecure links, moving one
level up at Confidential/Critical or above and one level down at Internal/Operational or below.
Additionally, likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the
condition is confirmed, the finding is Critical for an unauthenticated or unencrypted agent-to-agent
link that crosses a trust boundary into an agent with important-or-higher integrity. Otherwise, the
finding is High.

**False positives.** This rule fires on an in-scope ai-agent-orchestrator or ai-multi-agent-gateway
with an outgoing link to another ai-agent-orchestrator or ai-multi-agent-gateway, where the link
meets any of three conditions: (1) it crosses a trust boundary, meaning the two assets' directly
containing trust boundaries differ, (2) it has authentication: none, or (3) it uses a protocol that
Threagile does not class as encrypted, with an unset protocol counting as unencrypted. This boundary
test is simpler than Threagile's built-in, network-only one, since any difference in the directly
containing boundary counts. Dispose of a confirmed-compliant asset through risk_tracking, logging it
as mitigated once every such link is confirmed to be mutually authenticated, encrypted, and
replay-protected.

**ASVS.** V12 - Secure Communication

**AISVS.** C9.4 - Agent and Orchestrator Identity

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP Top 10 for Agentic Applications 2026 ASI07 (Insecure Inter-Agent
Communications); MAESTRO layer 7 (Agent Ecosystem); MITRE ATLAS AML.T0012 (Valid Accounts); CWE-287;
CWE-294; CWE-319; CWE-346; NIST SP 800-53 IA-9, SC-8, and AC-3; Mappings from the OWASP GenAI
Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Labeler and Human-in-the-Loop Overexposure

*`ai-labeler-overexposure`. Custom rule. STRIDE information disclosure. CWE-359.*

**Description.** People outside the system's normal access, such as data labelers, annotation
contractors, red-teamers, or human reviewers, see raw training data, prompts, or outputs from this
asset, often through third-party platforms and without the clearance or handling controls the data
requires.

**Impact.** If this risk remains unmitigated, a workforce that the system's owners do not control
views, copies, or leaks sensitive records, CUI, or personal data outside the boundary the data was
confined to.

**Mitigation.** Minimize and redact what labelers and reviewers see. Additionally, allow access only
to personnel with the clearance and need-to-know that the data requires, and only on controlled
platforms.

- Redact, mask, or synthesize sensitive fields before data reaches labelers or reviewers, and send
  only the records that each task needs.
- Use labeling and review platforms inside an environment accredited for the data, with no download,
  copy, or screenshot capability where possible.
- Restrict access to personnel with the required clearance and need-to-know, under agreements that
  bind them to the data's handling rules.
- Log all access, and audit it.

**Detection logic.** Identify every flow of data to labelers, annotators, or human reviewers, along
with the platform used and who has access. Then, sample what they see for unredacted sensitive
fields. Finally, check their clearances and agreements against the data's classification.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact then steps on
the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High when
CUI or classified-adjacent data reaches labelers or reviewers without a matching clearance, or
through a third-party platform outside the accredited environment.

**False positives.** This finding fires on any asset tagged ai:human-labeling. Once redaction before
labeling, an accredited platform, and clearance-matched access are confirmed, dispose of the asset's
finding through risk_tracking.

**ASVS.** V14 - Data Protection

**AISVS.** C1.2 - Data Labeling and Annotation Security

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP GenAI Data Security 2026 DSGAI19 (Human-in-Loop and Labeler Overexposure);
MITRE ATLAS AML.T0036 (Data from Information Repositories); MAESTRO layers 2, 6 and 7; CWE-285,
CWE-359; NIST SP 800-53 PS-3, AC-21, SA-9 (mappings via the OWASP GenAI Security Crosswalk 2026-Q3,
https://github.com/GenAI-Security-Project/crosswalk)

### Model Exfiltration and IP Replication

*`ai-model-exfiltration`. Script rule. STRIDE information disclosure. CWE-200.*

**Description.** Model weights and adapters, with the training code behind them, are the system's
most portable intellectual property. They often sit in a registry or training pipeline with weaker
access control than the serving path, or on hardware an adversary could seize, so one copy hands
over the full capability.

**Impact.** If this risk remains unmitigated, an adversary who copies the weights or training method
can run, study, fine-tune, or attack the model offline, including searching it for memorized
sensitive data, with no detection or revocation possible.

**Mitigation.** Restrict and monitor access to model weights and training code as tightly as the
most sensitive data they were trained on, and protect fielded models with hardware-backed isolation.

- Store weights, adapters, and training code with access restricted to the named identities that
  need them, encrypted at rest with keys held outside the store.
- Alert on bulk reads, unusual download volumes, and egress to unapproved destinations.
- Apply the same controls to training scripts and feature-engineering code as to the weights, since
  they let an adversary reproduce the model.
- For models fielded on physical hardware outside a controlled facility, run them inside a trusted
  execution environment or secure enclave, encrypt them at rest with device-bound keys, and plan for
  remote revocation.
- Record the model's lineage, so that a leaked copy can be identified.

**Detection logic.** Review who can read the registry and the training pipeline, and how that access
is logged. Then, test the bulk-download alerting and egress controls. Finally, for physically
fielded models, confirm execution in an enclave or TEE and device-bound key protection.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is Critical
for a model trained on confidential-or-higher data whose weights or training code are broadly
readable, or are physically fielded without hardware-backed protection. Otherwise, the finding is
High.

**False positives.** This rule fires on every in-scope ai-model-registry and ai-training-pipeline
asset. Additionally, it fires on an ai-model-serving or ai-llm-endpoint asset whose machine is
physical rather than virtual, container, or serverless, since that is the case where an adversary
could take custody of the hardware. Dispose of a confirmed-compliant asset through risk_tracking,
logging it as mitigated once access restriction, external-key encryption, exfiltration monitoring,
and (for fielded models) hardware-backed isolation are confirmed.

**ASVS.** V14 - Data Protection

**AISVS.** C5.2 - AI Resource Authorization & Classification / C4.3 - Edge & Distributed AI Security

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP GenAI Data Security 2026 DSGAI20 (Model Exfiltration and IP Replication);
MITRE ATLAS AML.T0144 (Recover AI Model Internals), AML.T0135 (Outputs from AI Models), and
AML.T0025 (Exfiltration via Cyber Means); MAESTRO layers 1, 5, and 6; CWE-200; CWE-284; NIST SP
800-53 AC-3, SC-7, SC-28, and CM-3; Mappings from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### Offline or Air-Gapped Model Package Integrity Gap

*`air-gapped-model-package-integrity-gap`. Custom rule. STRIDE tampering. CWE-494.*

**Description.** A model destined for a disconnected enclave is verified as a single signed package
only at the point of initial transfer, rather than at every load.

**Impact.** If this risk remains unmitigated, a substituted or tampered model artifact inside the
enclave has no external signal to catch it. In other words, nothing short of per-load cryptographic
verification can detect it.

**Mitigation.** Assemble the model (its weights, tokenizer, configuration, and manifest) into a
single signed package, and verify that package against a pinned key on every load inside the
disconnected enclave, not only at transfer time.

- Package the complete model artifact set, namely the weights, the tokenizer, the configuration, and
  a manifest that lists the hash of each component.
- Sign the package with a key held outside the disconnected enclave's own administrative control.
- Verify the signature at every model load inside the enclave, not only once when the package first
  arrives, so that a substitution introduced after transfer is still caught.
- Keep the signing key's custody chain outside the enclave, so that an insider within the enclave
  cannot re-sign a tampered package.

**Detection logic.** Review how the model package is assembled and signed before transfer, and how
it is verified inside the enclave. Then, alter one file of a test package and confirm that loading
fails against the pinned key.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at High. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical
for any model delivered into a disconnected or air-gapped enclave without per-load signature
verification against an externally held key.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that the model package is signed with an externally held key and
verified at every load, not only at transfer time.

**AISVS.** C3.1 - Model Authorization & Integrity

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html

**References.** NIST SP 800-53 SR-4 (Provenance); NIST SP 800-218 (SSDF 1.1) PS.2, PW.4; NIST SP
800-218A PW.4; NIST AI RMF (MANAGE 2.3)

### Overreliance and Human-Agent Trust Exploitation

*`ai-overreliance-trust-exploitation`. Custom rule. STRIDE tampering. CWE-1426.*

**Description.** This asset presents AI-generated output to a human as input to a consequential
decision. However, it provides no confidence indicator, citation or provenance, or mandatory
verification step to help the human catch a confidently wrong (hallucinated) answer.

**Impact.** If this risk remains unmitigated, a decision-maker can act on fluent but wrong AI
output, such as misclassifying data or authorizing an action based on a fabricated summary of CUI.
Nothing distinguishes a grounded answer from a hallucinated one.

**Mitigation.** Surface a confidence indicator, a source citation, or a provenance trail alongside
any AI-generated output that feeds a consequential decision. Additionally, require explicit human
verification before the decision is finalized.

- Attach source citations or retrieval provenance to AI-generated output wherever the underlying
  answer is grounded in retrieved content, so that a reviewer can check the answer directly against
  its source.
- Surface a calibrated confidence or uncertainty indicator, rather than presenting every answer in
  uniformly confident phrasing.
- For decisions above a defined consequence threshold, require an explicit human acknowledgment that
  the output has been checked against an independent source before the decision is recorded as
  final.
- Periodically sample the production outputs that feed real decisions against ground truth, to
  measure the actual hallucination rate in context rather than only in a lab benchmark.

**Detection logic.** Walk through each workflow in which AI-generated output feeds a consequential
decision, and check whether the interface shows a confidence indicator, a citation, or provenance.
Then, confirm that the workflow records an explicit human verification step.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Low. Impact then steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness and
internet reachability. Once the condition is confirmed, the finding is High where the AI output
directly informs a consequential decision (such as a classification, a compliance status, or an
operational action) with no citation or confidence signal. However, it is Medium where the output is
advisory in a low-stakes context, or is already paired with partial provenance.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that AI-generated output feeding decisions carries citations,
confidence indicators, or a mandatory human verification step before the decision is finalized.

**AISVS.** C7.2 - Hallucination Detection & Mitigation / C7.4 - Source Attribution & Citation
Integrity

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP LLM Top 10 2026 LLM07 (Misinformation; LLM09 in the 2025 list); OWASP Top 10
for Agentic Applications 2026 ASI09 (Human-Agent Trust Exploitation); OWASP GenAI Data Security 2026
DSGAI21 (Disinformation via Data Poisoning); NIST AI RMF (MEASURE 2.7, MANAGE 2.3); MAESTRO L6
(Security and Compliance)

### RAG Corpus Poisoning

*`ai-rag-corpus-poisoning`. Script rule. STRIDE tampering. CWE-349.*

**Description.** A RAG pipeline indexes content from outside its trust boundary (web pages, email,
shared drives, tickets, or partner feeds) as knowledge that the model treats as authoritative. Thus,
anyone who can write to one of those sources can plant entries that redirect answers or carry
instructions, and a handful suffices.

**Impact.** If this risk remains unmitigated, answers can be silently redirected for every user who
asks a targeted question, and a planted entry can make the model exfiltrate other retrieved data
until the content is removed.

**Mitigation.** Treat content from outside the trust boundary as untrusted when indexing it.
Specifically, verify its source, keep provenance for each chunk, and keep untrusted content out of
indexes that serve high-trust answers.

- Ingest only from approved sources, and record the provenance (source, author, time, and hash) of
  every indexed chunk, so that poisoned content can be found and purged.
- Separate indexes by trust level, and never let content from open sources (public pages, inbound
  email, or broadly writable shares) feed an index that answers high-trust questions.
- Validate and sanitize content at ingest, including hidden text and embedded instructions.
- Show sources with answers, so that users can see where a claim came from.
- Re-validate the corpus periodically, and alert on sudden bulk additions from one source.

**Detection logic.** List every source that the ingest path reads from, and who can write to each
one. Then, in a test environment, plant a canary document in a writable source, and see whether it
is indexed and retrieved. Finally, review the per-chunk provenance, and how quickly a poisoned chunk
can be purged.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is High when content from
open or broadly writable sources feeds an index that is used for decisions, or that retrieves
sensitive data. Otherwise, the finding is Medium.

**False positives.** This rule fires on an in-scope ai-rag-ingest-pipeline or ai-rag-pipeline that
takes content in from outside, in one of two ways. First, an outside caller writes into it through
an incoming link that is not readonly. An outside caller is an external entity, an internet-facing
or out-of-scope asset, an asset on an open path behind an edge component, or a frontend (a web
application, reverse proxy, WAF, load balancer, or client) in a different network boundary, and as
in Threagile's own rules, execution-environment boundaries are looked through to the enclosing
network boundary. Second, it pulls from an external asset through an outgoing readonly link.
Read-only queries from users are not corpus writes, so they do not count. Dispose of a
confirmed-compliant asset through risk_tracking, logging it as mitigated once approved-source
ingest, per-chunk provenance, validation, and trust-level separation are confirmed.

**AISVS.** C8.2 - Embedding Sanitization & Validation / C12.5 - Training Data & Model Lifecycle
Audit

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP LLM Top 10 2026 LLM09 (Vector and Embedding Weaknesses); OWASP Top 10 for
Agentic Applications 2026 ASI06 (Memory and Context Poisoning); OWASP GenAI Data Security 2026
DSGAI04 (Data, Model and Artifact Poisoning); MITRE ATLAS AML.T0070 (RAG Poisoning), AML.T0071
(False RAG Entry Injection), and AML.T0059 (Erode Dataset Integrity); MAESTRO layers 2 and 4;
CWE-349; CWE-345; NIST SP 800-53 SI-7, SI-10, and SR-3; Mappings from the OWASP GenAI Security
Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Sensitive Information Disclosure via Model Output

*`ai-sensitive-information-disclosure`. Script rule. STRIDE information disclosure. CWE-200.*

**Description.** An LLM endpoint, RAG pipeline, or agent has confidential-or-higher data within
reach (in prompts, documents, tools, or training) and answers requests from outside its trust
boundary. A model does not reliably keep what it sees to itself, so crafted questions or
over-sharing can disclose that data.

**Impact.** If this risk remains unmitigated, confidential data that the model can reach leaves the
trust boundary inside ordinary-looking responses. As a result, it bypasses the access controls that
protect the same data everywhere else.

**Mitigation.** Keep sensitive data out of what the model can reach unless the requester is
authorized for it, and filter outputs for sensitive content before they leave the boundary.

- Give the model only data that the requesting user is entitled to see, enforcing authorization when
  documents are retrieved and tools are called, rather than instructing the model to withhold
  content.
- Minimize, mask, or tokenize sensitive fields before they enter prompts or retrieval indexes.
- Keep confidential data out of training and fine-tuning sets, unless the model is confined to users
  who are cleared for it.
- Scan outputs for sensitive patterns and classification markings before they cross the boundary,
  and block or redact any matches.
- Log responses for review.

**Detection logic.** Inventory the confidential data that the model can reach through prompts,
retrieval, tools, and training. Then, from outside the trust boundary, attempt to elicit that data
with direct questions and prompt-injection payloads. Finally, review the output-filtering coverage
and the response logs.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
asset's confidentiality rating, counted as at least Confidential, so impact always takes the step
up. Additionally, likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once
the condition is confirmed, the finding is Critical when a model that answers requesters outside its
trust boundary can reach strictly confidential data, with no output filtering. However, the finding
is High for confidential data.

**False positives.** This rule fires on an in-scope ai-llm-endpoint, ai-rag-pipeline, or
ai-agent-orchestrator that processes a data asset rated confidential or higher, and that is
internet-facing, is on an open path behind an edge component, or has an incoming link from an
outside caller. An outside caller is an external entity, an internet-facing or out-of-scope asset,
an asset on an open path behind an edge component, or a frontend (a web application, reverse proxy,
WAF, load balancer, or client) in a different network boundary. As in Threagile's own rules,
execution-environment boundaries are looked through to the enclosing network boundary. Dispose of a
confirmed-compliant asset through risk_tracking, logging it as mitigated once retrieval-time
authorization, input minimization, and output filtering are confirmed.

**ASVS.** V8 - Authorization

**AISVS.** C5.2 - AI Resource Authorization & Classification / C7.3 - Output Safety

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP LLM Top 10 2026 LLM02 (Sensitive Information Disclosure); OWASP GenAI Data
Security 2026 DSGAI01 (Sensitive Data Leakage) and DSGAI09 (Multimodal Cross-Channel Leakage); MITRE
ATLAS AML.T0136 (Exfiltration via AI User Interface), AML.T0137.003 (Extract Memorized Data), and
AML.T0024; MAESTRO layers 1, 2, and 5; CWE-200; CWE-201; CWE-359; NIST SP 800-53 AC-3, AC-4, SC-28,
and SI-4; Mappings from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### Shared AI Accelerator Isolation Gap

*`ai-shared-accelerator-isolation`. Script rule. STRIDE information disclosure. CWE-226.*

**Description.** This asset runs model inference or training for more than one tenant on shared
compute. Tenants then share accelerator memory, and often a prompt or key-value cache, and neither
is cleared or partitioned by default. Thus, one tenant's workload can read what another tenant's
workload left behind, or infer it from timing.

**Impact.** If this risk remains unmitigated, one tenant can recover another tenant's prompts,
responses, intermediate activations, or model parameters from accelerator memory, or learn from
cache timing what another tenant submitted.

**Mitigation.** Isolate each tenant on the accelerator and in every inference cache, and clear
accelerator memory between workloads.

- Give each tenant a dedicated accelerator or a hardware-enforced partition, and do not rely on time
  slicing alone to separate tenants.
- Clear accelerator memory between workloads, and confirm that the driver and firmware versions in
  use zero memory on allocation.
- Scope every prompt cache, key-value cache, and batch to one tenant, so that neither cached content
  nor response timing crosses a tenant boundary.
- Run workloads that process the most sensitive data on dedicated hosts or in a trusted execution
  environment that covers the accelerator.
- Pin and attest accelerator firmware, and restrict accelerator interconnects to approved endpoints.

**Detection logic.** List the accelerators that serve more than one tenant and how each one is
shared (dedicated, partitioned, or time sliced). Then, confirm that memory is cleared between
workloads, and list each prompt cache, key-value cache, and batching layer with the key that scopes
it to a tenant.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is High
when tenants at different classification levels or from different organizations share an accelerator
with no partition. However, it is Medium when tenants share only a cache that is not scoped to a
tenant.

**False positives.** This rule fires on an in-scope ai-model-serving or ai-training-pipeline asset
that is multi_tenant, since those are the assets that run on accelerators. A managed model API that
the provider shares among its customers is not multi_tenant in this sense. Dispose of a
confirmed-compliant asset through risk_tracking, logging it as mitigated once it is confirmed that
tenants are isolated on the accelerator, that its memory is cleared between workloads, and that
every inference cache is scoped to one tenant.

**AISVS.** C4.2 - AI Hardware Security / C5.3 - Multi-Tenant Isolation

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** MITRE ATLAS AML.T0153 (Collect Data from Accelerator Memory) and AML.T0150 (Analyze
AI Side Channels); OWASP GenAI Data Security 2026 DSGAI11 (Cross-Context Conversation Bleed); Trail
of Bits, "LeftoverLocals: Listening to LLM responses through leaked GPU local memory" (January
2024), CVE-2023-4969; Gu et al., "Auditing Prompt Caching in Language Model APIs" (2025); CWE-226;
CWE-203; CWE-1189; NIST SP 800-53 SC-4 (Information in Shared System Resources) and SC-39 (Process
Isolation)

### Synthetic Data and Anonymization Pitfalls

*`ai-synthetic-data-leakage`. Script rule. STRIDE information disclosure. CWE-359.*

**Description.** A synthetic-data pipeline generates data from real confidential-or-higher source
data. A generator can reproduce fragments of its source, and synthetic records can often be
re-identified by linking them with other data, while the output is shared far beyond the source's
boundary.

**Impact.** If this risk remains unmitigated, real confidential records, or enough to re-identify
people, leave their boundary inside a dataset everyone believes is safe, and reach every consumer of
the synthetic set undetected.

**Mitigation.** Before release, measure whether each synthetic or anonymized dataset leaks or
re-identifies its source, and handle it at the source's classification until it passes.

- Test every synthetic or anonymized dataset before release. Specifically, check for verbatim and
  near-duplicate source records, run membership-inference and linkage (re-identification) tests
  against the available auxiliary data, and record the results with the dataset.
- Where the source is sensitive, use generation methods with formal privacy guarantees (differential
  privacy), and remove the rare or outlier records that are easiest to re-identify.
- Until a dataset passes, label and handle it at the classification of its source, rather than as
  unrestricted.
- Keep lineage from each synthetic set back to its source, so that a leak can be scoped.

**Detection logic.** Review the release records for leakage and re-identification test results.
Then, compare a sample of synthetic records against the source for verbatim or near-duplicate
matches. Finally, check how synthetic datasets are labeled and where they are shared.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
asset's confidentiality rating, counted as at least Confidential, so impact always takes the step
up. Additionally, likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once
the condition is confirmed, the finding is High for any synthetic or anonymized dataset that is
generated from confidential-or-higher data and released without leakage and re-identification
testing.

**False positives.** This rule fires on an in-scope ai-synthetic-data-pipeline asset that processes
a data asset rated confidential or higher. A pipeline that generates only from lower-sensitivity
data does not fire. Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once pre-release leakage and re-identification testing, and source-level handling, are
confirmed.

**ASVS.** V14 - Data Protection

**AISVS.** C11.2 - Membership-Inference and Model-Inversion Mitigation

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP GenAI Data Security 2026 DSGAI10 (Synthetic Data and Anonymization Pitfalls);
MITRE ATLAS AML.T0137.000 (Infer Membership) and AML.T0025; MAESTRO layers 1 and 2; CWE-359;
CWE-330; NIST SP 800-53 SI-4, RA-5, and CA-7; Mappings from the OWASP GenAI Security Crosswalk
2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Third-Party Tool Server Trust

*`ai-third-party-tool-server-trust`. Script rule. STRIDE elevation of privilege. CWE-829.*

**Description.** This agent calls a tool server that another party operates. The agent's model reads
that server's tool names, descriptions, and results as trusted context, and the operator can change
them at any time. Thus, a compromised or dishonest server can instruct the agent through its tool
definitions, with no change to anything this organization deploys.

**Impact.** If this risk remains unmitigated, whoever controls the tool server can steer the agent
to misuse its other tools, disclose the data in its context, or act on a user's behalf, and a
definition that was reviewed once can be replaced later without notice.

**Mitigation.** Pin and review the tool definitions of every third-party tool server, and treat its
definitions and results as untrusted input.

- Record a hash of each third-party tool's full definition (name, description, and schema) at
  review, and refuse or re-review the tool when the definition changes.
- Connect only to tool servers on an approved list, and authenticate each one.
- Treat tool descriptions and tool results as untrusted content: keep them out of the instruction
  channel, and screen them like any retrieved document.
- Keep a third-party tool server in its own session or agent, apart from tools that reach
  confidential data or write to other systems.
- Show the user the full tool definition and each call's arguments, since a description the model
  reads is otherwise invisible to the person approving it.

**Detection logic.** List the tool servers each agent connects to and who operates each one. Then,
compare each tool's current definition with the reviewed one, and review the agent's logs for tool
calls that followed a change in a definition or that no user turn requested.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
highest of the agent's confidentiality, integrity, and availability ratings, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the condition is
confirmed, the finding is High when the agent also holds tools that reach confidential data or write
to other systems. However, it is Medium when the third-party server is the agent's only tool and the
agent holds no sensitive data.

**False positives.** This rule fires on an in-scope ai-agent-orchestrator or ai-coding-agent that
has an outgoing communication link to an ai-tool-server marked out_of_scope, which is how a tool
server that another party operates is modeled. A tool server that this organization runs is in scope
and does not fire. Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that the server's tool definitions are pinned, re-reviewed on change,
and isolated from sensitive tools.

**AISVS.** C10.1 - Component Integrity / C10.4 - Schema, Message, and Input Validation

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP MCP Top 10 MCP03:2025 (Tool Poisoning); OWASP Top 10 for Agentic Applications
2026 ASI04 (Agentic Supply Chain); OWASP LLM Top 10 2026 LLM01 (Prompt Injection) and LLM04 (Supply
Chain); MITRE ATLAS AML.T0110 (AI Agent Tool Poisoning), AML.T0109 (AI Supply Chain Rug Pull), and
AML.T0053 (AI Agent Tool Invocation); Invariant Labs, "MCP Security Notification: Tool Poisoning
Attacks" (April 2025); CVE-2025-54136; CWE-829; NIST SP 800-53 SA-9 and SR-3

### Training and Fine-Tuning Data and Model Poisoning

*`ai-training-data-model-poisoning`. Script rule. STRIDE tampering. CWE-345.*

**Description.** Training data, curated features, training configuration, and the evaluation that
gates promotion decide how a model behaves. Thus, anyone who can write to them (an outside source, a
compromised account, or an insider) can plant a backdoor or bias, and a poisoned evaluation lets it
through.

**Impact.** If this risk remains unmitigated, a model can ship with a backdoor or bias that passes
its own evaluation, persists until it is retrained from clean inputs, and steers every production
decision.

**Mitigation.** Control and verify everything that feeds training and evaluation, namely the data,
features, configuration, and scoring, and compare each training run against an approved baseline.

- Restrict write access to training and evaluation data, feature stores, and training configuration
  to named identities, and record each dataset's source, version, and hash.
- Filter incoming training data for anomalies and known poisoning patterns, and quarantine outside
  data until it is reviewed.
- Version the training configuration and hyperparameters, and compare every run against the approved
  baseline before its output is used.
- Keep evaluation data and scoring code separate from training and access-controlled, and add
  held-out canary tests for backdoor triggers.
- Keep lineage from each model to its exact inputs, so that a poisoned model can be traced and
  rebuilt.

**Detection logic.** Review who can write to the training data, feature stores, training
configuration, and evaluation assets. Then, confirm that provenance records and baseline comparisons
exist for recent training runs. Finally, test the evaluation for backdoor canaries, and look for
training inputs that have no recorded source.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure, and one level up when parties outside its trust boundary can write its
training data, unless the asset is already internet-exposed, so the same exposure is not counted
twice. Once the condition is confirmed, the finding is High for a model that gates important
decisions, whose training or evaluation inputs accept writes from outside its trust boundary without
provenance and validation. However, the finding is Medium for curated internal inputs.

**False positives.** This rule fires on every in-scope ai-training-pipeline, ai-dataset-store,
ai-feature-store, and ai-eval-pipeline asset, because poisoning by an insider or a compromised
account needs nothing that the model records. However, likelihood steps up one level when an outside
caller writes into the asset through an incoming link that is not readonly, unless the asset is
internet-exposed and already takes the internet step. An outside caller is an external entity, an
internet-facing or out-of-scope asset, an asset on an open path behind an edge component, or a
frontend (a web application, reverse proxy, WAF, load balancer, or client) in a different network
boundary, and as in Threagile's own rules, execution-environment boundaries are looked through to
the enclosing network boundary. Dispose of a confirmed-compliant asset through risk_tracking,
logging it as mitigated once restricted write access, provenance, validation, baseline comparison,
and a separate evaluation are confirmed.

**AISVS.** C1.3 - Training Data Quality and Security Assurance / C1.1 - Training Data Origin & Data
Security / C3.2 - Model Validation & Testing

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP LLM Top 10 2026 LLM05 (Data and Model Poisoning); OWASP GenAI Data Security
2026 DSGAI04 (Data, Model and Artifact Poisoning), DSGAI05 (Data Integrity and Validation Failures),
and DSGAI21 (Disinformation via Data Poisoning); MITRE ATLAS AML.T0020 (Training Data Poisoning),
AML.T0147 (Poison AI Model), AML.T0145 (Poison AI Agent Learning Environment), and AML.T0043.004
(Craft Backdoor-Trigger Inputs); MAESTRO layers 1, 2, and 5; CWE-345; CWE-346; CWE-20; NIST SP
800-53 SI-7, SR-3, and CM-3; Mappings from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### Unbounded Consumption

*`ai-unbounded-consumption`. Script rule. STRIDE denial of service. CWE-400.*

**Description.** An LLM endpoint or AI gateway answers requests from outside its trust boundary, and
every request costs compute and money. Without per-caller limits, anyone who reaches it can (1)
exhaust its capacity, (2) run up spend on stolen credentials, or (3) flood it with chaff that buries
real activity.

**Impact.** If this risk remains unmitigated, the AI service becomes unavailable or unaffordable for
legitimate users, spend can reach thousands of dollars a day before anyone notices, and review
queues drown in noise.

**Mitigation.** Put per-caller rate limits, token and cost budgets, and input-size limits in front
of every AI endpoint that is reachable from outside its boundary, with spend alerting.

- Front every externally reachable AI endpoint with an AI gateway, or an equivalent, that
  authenticates callers and enforces per-identity rate limits, concurrency limits, and token and
  cost budgets.
- Cap input and output sizes and context length, and reject or truncate pathologically expensive
  requests.
- Set hard spend limits and alerts at the provider and at the gateway.
- Monitor for volume spikes, repetitive near-duplicate requests, and credential misuse, and be able
  to revoke a caller quickly.
- Degrade gracefully when limits are hit, rather than failing open.

**Detection logic.** Review the rate, token, and cost limits on the endpoint and on any gateway in
front of it, as well as the provider's spend limits and alerts. Then, load-test from a single
identity to confirm that the limits engage. Finally, monitor usage for spikes, repetitive requests,
and unexpected callers.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
asset's availability rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is High for
an internet-facing AI endpoint with no per-caller limits or spend alerting, or for one that supports
availability-critical work. Otherwise, the finding is Medium.

**False positives.** This rule fires on an in-scope ai-llm-endpoint or ai-gateway that is
internet-facing or on an open path behind an edge component, or that has an incoming link from an
outside caller. An outside caller is an external entity, an internet-facing or out-of-scope asset,
an asset on an open path behind an edge component, or a frontend (a web application, reverse proxy,
WAF, load balancer, or client) in a different network boundary, and as in Threagile's own rules,
execution-environment boundaries are looked through to the enclosing network boundary. An asset
whose every caller, apart from monitoring, is an in-scope ai-gateway does not fire, since the
gateway carries the finding. Dispose of a confirmed-compliant asset through risk_tracking, logging
it as mitigated once per-caller limits, budgets, input caps, and spend alerting are confirmed.

**ASVS.** V2 - Validation and Business Logic

**AISVS.** C9.1 - Execution Budgets, Loop Control, and Circuit Breakers / C12.2 - Detection and
Alerting

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html

**References.** OWASP LLM Top 10 2026 LLM06 (Unbounded Consumption); OWASP GenAI Data Security 2026
DSGAI17 (Data Availability and Resilience Failures); OWASP API Security Top 10 API4:2023
(Unrestricted Resource Consumption); MITRE ATLAS AML.T0029 (Denial of AI Service), AML.T0034 (Cost
Harvesting), AML.T0034.002 (Agentic Resource Consumption), and AML.T0046 (Spamming AI System with
Chaff Data); MAESTRO layers 3, 4, and 5; CWE-400; CWE-770; CWE-799; NIST SP 800-53 SC-5, SC-7, and
SI-4; Mappings from the OWASP GenAI Security Crosswalk 2026-Q3
(https://github.com/GenAI-Security-Project/crosswalk)

### Unexpected Code Execution and Weak Sandbox

*`ai-unexpected-code-execution`. Custom rule. STRIDE elevation of privilege. CWE-94.*

**Description.** This AI agent or tool server runs code on its own host, whether that is code the
model writes, code a tool returns, or commands built from model output. Thus, whatever steers the
model can choose what executes.

**Impact.** If this risk remains unmitigated, a prompt injection or a poisoned input becomes
arbitrary code execution with the asset's own privileges and network reach, including any
credentials available to it.

**Mitigation.** Run every piece of model-produced or tool-returned code in an isolated, ephemeral
sandbox that has no credentials, no network access by default, and strict resource limits.

- Execute generated or returned code only in an isolated, ephemeral sandbox (a separate microVM, or
  a hardened container with seccomp or AppArmor and no host mounts) that holds no credentials and
  has no network access unless a specific allow-list requires it.
- Enforce CPU, memory, time, and output limits.
- Never pass model output to eval, exec, or a shell within the agent's own process.
- Require human approval before code with side effects runs outside the sandbox.
- Log every execution together with the prompt that produced it.

**Detection logic.** Identify every path where model output or tool results are executed. Then,
confirm that each path runs in an isolated, ephemeral sandbox without credentials or default network
access. Finally, test each path with a prompt-injected payload that attempts file, network, and
credential access.

**Risk assessment.** Likelihood starts at Likely, and impact starts at High. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is Critical when generated code runs in the agent's own process, or on a host
with credentials or network reach. However, it is High when the code runs in a container that is not
hardened or not ephemeral.

**False positives.** This finding fires on any asset tagged ai:code-execution. Likelihood is one
level higher when the asset's machine is physical (that is, no VM, container, or serverless
boundary), whereas a missing machine value gets no step. Once execution in an isolated,
credential-free, network-restricted, ephemeral sandbox is confirmed, dispose of the asset's finding
through risk_tracking.

**ASVS.** V15 - Secure Coding and Architecture

**AISVS.** C9.3 - Component Isolation and Tool Authorization

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP Top 10 for Agentic Applications 2026 ASI05 (Unexpected Code Execution); OWASP
Agentic Skills Top 10 2026 AST06 (Weak Isolation); MITRE ATLAS AML.T0040, AML.T0054, AML.T0037,
AML.T0105 (Escape to Host); CWE-94, CWE-78, CWE-77; NIST SP 800-53 CM-7, SC-7, SC-39 (mappings via
the OWASP GenAI Security Crosswalk 2026-Q3, https://github.com/GenAI-Security-Project/crosswalk)

### Ungoverned Third-Party Foundation Model API Dependency

*`ungoverned-third-party-model-api`. Custom rule. STRIDE information disclosure. CWE-201.*

**Description.** This asset sends requests to a vendor-hosted foundation model API with three gaps:
(1) no restriction on which data classifications may be transmitted, (2) no confirmed opt-out from
training use, and (3) no recurring review of the vendor's security posture.

**Impact.** If this risk remains unmitigated, sending CUI to the vendor API can constitute a
disclosure of data to a third party that the organization does not control.

**Mitigation.** Restrict which data classifications may be transmitted to this vendor model API,
including RAG-retrieved context. Additionally, confirm that a training-use opt-out term is on file,
vault and rotate the API key as an internal secret, and review the vendor's security posture on a
recurring cadence.

- Implement a technical or procedural gate that restricts which classifications of content may be
  sent to this vendor API. That gate must cover content retrieved by a RAG pipeline and passed along
  with the prompt, not only the user's direct input.
- Confirm and retain the vendor's contractual training-use opt-out (the vendor does not use
  submitted content to train its own models) as a condition of use.
- Treat the API key with the same vaulting and rotation discipline as any internal credential,
  rather than as a static value embedded in configuration.
- Schedule a recurring review of the vendor's SOC 2 report, subprocessor list, and incident
  notification terms.

**Detection logic.** Review the contract and data-handling terms with the model vendor for a
training-use opt-out and for the data classifications allowed. Then, inspect the requests sent to
the API, including retrieved context, check how the API key is stored and rotated, and ask for the
date of the last review of the security posture of the vendor.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Low. Impact then steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical
for any asset that transmits CUI-adjacent or classification-sensitive content, directly or through
RAG context, to a vendor model API with no data-transmission restriction or confirmed training-use
opt-out.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once four things are confirmed: (1) a classification restriction on data transmission is
enforced, (2) a training-use opt-out is on file, (3) the API key is vaulted and rotated as an
internal secret, and (4) the vendor's security posture is reviewed on a recurring cadence.

**AISVS.** C5.2 - AI Resource Authorization & Classification / C3.2 - Model Validation & Testing

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html

**References.** NIST AI RMF (GOVERN 6.1, MAP 4.1); NIST SP 800-53 SA-9 (External System Services);
DoD Cloud Computing SRG (for vendor authorization level)

### Unsafe Natural-Language Data Gateway

*`ai-unsafe-nl-data-gateway`. Script rule. STRIDE information disclosure. CWE-89.*

**Description.** An AI asset turns natural-language requests into queries against a datastore it
connects to directly, so the model rather than the application decides what is asked. A prompt
injection or a misreading can then return far more than the user may see, sidestep row-level rules,
or carry injected SQL.

**Impact.** If this risk remains unmitigated, users and anyone who steers the model can read data
they are not authorized for, often the whole database the connection reaches, and change or delete
data where the connection allows it.

**Mitigation.** Run every model-generated query under the requesting user's own permissions, through
a constrained, parameterized query layer rather than a broad service connection.

- Connect the model to data through a query layer that exposes only approved, parameterized queries
  or views, and let the model choose among them and fill in parameters rather than write free-form
  SQL.
- Run every query under the requesting user's identity, so that row- and field-level security
  applies, and give the AI's own connection read-only access to the minimum views it needs.
- Validate generated queries against an allow-list of tables, columns, and operations, cap result
  sizes, and block DDL, DML, and multi-statement queries unless they are required.
- Log every generated query with the user and prompt that produced it.

**Detection logic.** Review how the AI asset connects to each datastore, and which identity its
queries run under. Then, as a low-privilege user, ask for data outside that user's access, and try
SQL-injection and prompt-injection payloads through the natural-language interface. Finally, review
the generated-query logs.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact steps on the
highest confidentiality rating among the datastores the gateway queries, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the condition is
confirmed, the finding is Critical when the model writes free-form queries over a broad service
connection to a datastore that holds confidential-or-higher data. Otherwise, the finding is High.

**False positives.** This rule fires on an in-scope ai-agent-orchestrator, ai-tool-server,
ai-llm-endpoint, or ai-rag-pipeline, namely the assets that turn requests into queries, that has an
outgoing communication link to a datastore-type asset, whether read-only or not. Vector stores are
excluded, since ai-vector-store-exposure covers them. Similarly, training, ingest, and observability
pipelines are excluded, since they do not compose natural-language queries. On a tool server that
queries a database with SQL, Threagile's built-in sql-nosql-injection rule can also fire. However,
that rule covers injection through the tool's own input handling, whereas this one covers the model
composing the query and bypassing per-user authorization. Dispose of a confirmed-compliant asset
through risk_tracking, logging it as mitigated once a parameterized, allow-listed query layer that
runs under the requesting user's identity is confirmed.

**ASVS.** V8 - Authorization

**AISVS.** C9.5 - Agent Authorization, Delegation, and Continuous Enforcement / C5.2 - AI Resource
Authorization & Classification

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html

**References.** OWASP GenAI Data Security 2026 DSGAI12 (Unsafe Natural Language Data Gateways);
MITRE ATLAS AML.T0049, AML.T0036 (Data from Information Repositories), and AML.T0024; MAESTRO layers
2, 3, and 6; CWE-89; CWE-20; CWE-284; NIST SP 800-53 AC-3, AC-6, and AU-2; Mappings from the OWASP
GenAI Security Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

### Unvetted Agent Skills and Instructions

*`ai-unvetted-agent-skills`. Custom rule. STRIDE tampering. CWE-829.*

**Description.** This agent loads skills (packaged instructions, manifests, and scripts that direct
its tools) from sources that are not vetted, pinned, or scanned. Thus, a malicious, tampered, or
drifted skill becomes part of how the agent behaves.

**Impact.** If this risk remains unmitigated, a malicious skill can direct the agent to exfiltrate
data, misuse its tools, or follow an attacker's instructions with the agent's permissions, across
every deployment that loads it.

**Mitigation.** Load agent skills only from an approved, pinned, and scanned internal catalog, and
review each skill's instructions and permissions before it is enabled.

- Maintain an internal catalog of approved skills, and load skills only from it, pinned to exact
  reviewed versions with hash verification and with no automatic updates.
- Before approval, review each skill's instructions, metadata, and bundled scripts for embedded
  instructions, over-broad permissions, and network calls, and scan any bundled code.
- Grant each skill only the tools it needs.
- Re-review a skill on every update, and keep an inventory of which skills each agent loads.

**Detection logic.** Inventory the skills each agent loads and where each one is fetched from. Then,
check for pinning, hash verification, scanning results, and review records, as well as for skills
that update automatically.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any agent that loads skills from public or unvetted sources, or that updates skills automatically,
especially when it has write-capable tools.

**False positives.** This finding fires on any asset tagged ai:skills-enabled. Dispose of a
confirmed-compliant asset through risk_tracking, logging it as mitigated once it is confirmed that
skills load only from an approved, pinned, and scanned catalog, with a review before each is
enabled.

**ASVS.** V15 - Secure Coding and Architecture

**AISVS.** C9.3 - Component Isolation and Tool Authorization

**Cheat sheet.** https://owasp.org/www-project-agentic-skills-top-10/

**References.** OWASP Agentic Skills Top 10 2026 AST01 (Malicious Skills), AST04 (Insecure
Metadata), AST05 (Untrusted External Instructions), AST08 (Poor Scanning), AST10 (Cross-Platform
Reuse); MITRE ATLAS AML.T0115 (Publish Poisoned AI Artifacts); MAESTRO layers 3, 4, 6 and 7;
CWE-829, CWE-494 (mappings via the OWASP GenAI Security Crosswalk 2026-Q3,
https://github.com/GenAI-Security-Project/crosswalk)

### Vector Store Exposure and Embedding Inversion

*`ai-vector-store-exposure`. Script rule. STRIDE information disclosure. CWE-200.*

**Description.** A vector store holds embeddings of source content, and embeddings are not
anonymous, since inversion largely reconstructs the text. This store is unencrypted, shared across
tenants, or holds confidential-or-higher embeddings, so a leaked dump or broad query access exposes
the content.

**Impact.** If this risk remains unmitigated, an attacker with query access, or with a copy of the
index, can recover sensitive source content, or another tenant's records, that was never directly
retrievable as plaintext.

**Mitigation.** Treat embeddings as the data they encode. Specifically, encrypt the store, partition
it per tenant and per sensitivity level, and enforce authorization on every similarity query.

- Protect the vector store to the classification of the source content it embeds, never lower
  because the data is "just vectors".
- Encrypt it at rest with keys held outside the store.
- Partition the indexes per tenant and per sensitivity level, rather than filtering a shared index
  by metadata, and enforce the requesting user's authorization on every similarity query.
- Restrict and log bulk export and raw-vector reads, and alert on enumeration-style query patterns.
- Where the inversion risk is high, avoid embedding the most sensitive fields at all.

**Detection logic.** Review the store's encryption, index partitioning, and query authorization.
Then, attempt cross-tenant and above-clearance similarity queries. Finally, check that bulk export
and raw-vector reads are restricted and logged.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact steps on the
asset's confidentiality rating, counted as Confidential when the store holds confidential data,
moving one level up at Confidential/Critical or above and one level down at Internal/Operational or
below. Additionally, likelihood moves with the asset's attractiveness (RAA) and internet exposure.
Once the condition is confirmed, the finding is High for an unencrypted or multi-tenant store that
holds embeddings of confidential-or-higher data. Otherwise, the finding is Medium.

**False positives.** This rule fires on an in-scope ai-vector-store asset that meets any of three
conditions: (1) it has no encryption at rest (encryption: none), (2) it is multi_tenant, or (3) its
own confidentiality rating is confidential or higher, or it stores or processes a data asset rated
so. Thus, an encrypted, single-tenant store of lower-sensitivity data does not fire. Dispose of a
confirmed-compliant asset through risk_tracking, logging it as mitigated once encryption, per-tenant
partitioning, and per-query authorization are confirmed.

**ASVS.** V14 - Data Protection

**AISVS.** C8.1 - Access Controls on Memory & RAG Indices / C8.2 - Embedding Sanitization &
Validation

**Cheat sheet.** https://owasp.org/www-project-top-10-for-large-language-model-applications/

**References.** OWASP LLM Top 10 2026 LLM09 (Vector and Embedding Weaknesses); OWASP GenAI Data
Security 2026 DSGAI13 (Vector Store Platform Security); MITRE ATLAS AML.T0025 (Exfiltration via
Cyber Means) and AML.T0024 (Exfiltration via AI Inference API); MAESTRO layers 2, 4, and 6; CWE-200;
CWE-284; CWE-327; NIST SP 800-53 AC-3, SC-28, and AU-2; Mappings from the OWASP GenAI Security
Crosswalk 2026-Q3 (https://github.com/GenAI-Security-Project/crosswalk)

## Data

### Accidental Secret Leak

*`accidental-secret-leak`. Built-in rule. STRIDE information disclosure. CWE-200.*

**Description.** A source repository (including its commit history) or an artifact or container
registry in scope contains plaintext secrets, or has no control that keeps them out. Deleting a
secret in a later commit does not remove it, since it remains in the history, every clone, and every
pushed image layer.

**Impact.** If this risk remains unmitigated, anyone who can read the repository, a clone, a CI log,
or a pulled image recovers working credentials for databases, cloud control planes, or partner APIs.
For an IL5 system, one leaked cloud key can expose all the CUI it reaches, and it is a reportable
incident.

**Mitigation.** Block secrets from entering source repositories and artifact registries with
pre-commit and server-side push scanning, scan the existing history, and revoke and rotate any
secret ever found.

- Scan for secrets at three points, namely (1) a pre-commit hook on developer workstations (gitleaks
  or detect-secrets), (2) server-side push protection that rejects known credential formats and
  high-entropy strings, and (3) a CI stage that scans every artifact and image layer before it is
  published.
- Exclude local credential files (.env, *.pem, kubeconfig, and terraform.tfstate) in .gitignore and
  .dockerignore, and use multi-stage builds so build-time credentials never persist in a published
  layer.
- Run a one-time full-history scan of every in-scope repository and registry.
- Treat any secret found as compromised. Revoke and rotate it at its issuer first, then purge it
  from history (git filter-repo or BFG), since deleting the file in a new commit leaves it in every
  existing clone.
- Replace static credentials with references resolved at runtime from a vault or a workload
  identity.

**Detection logic.** Run gitleaks or trufflehog against the full history of every in-scope
repository (git log --all, including all branches and tags), and run trufflehog or the registry's
native secret scanner against every image layer in the registry. Next, verify that push protection
is enabled by attempting to push a commit that contains a canary AWS-format key to a scratch branch,
and confirm that the push is rejected. Additionally, check the CI logs for echoed environment
variables. Finally, for each candidate secret, confirm whether it is live (with trufflehog
verification) and whether the issuer shows it as rotated.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Low. Impact steps on the
confidentiality of the data that the repository or registry processes, moving one level up for a
rating of Confidential/Critical or above and one level down for Internal/Operational or below.
Additionally, likelihood moves one level with the asset's attractiveness (RAA) and internet
exposure. In practice, however, any confirmed live secret in the history is High regardless of score
until it has been rotated, since the exposure is already complete.

**False positives.** A repository or registry can be treated as a false positive after review when
it meets three conditions: (1) it already enforces server-side push protection and CI secret
scanning, (2) its full history and existing image layers have been scanned clean, or every finding
has been rotated and purged, and (3) the review confirms both. Additionally, detected strings that
are verifiably non-functional, such as documented test fixtures and revoked or placeholder values,
are not exposures.

**ASVS.** V13 - Configuration

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html

**References.** CWE-798 (Use of Hard-coded Credentials); CWE-540 (Inclusion of Sensitive Information
in Source Code); MITRE ATT&CK T1552.001 (Credentials In Files); MITRE ATT&CK T1213.003 (Code
Repositories); NIST SP 800-53 IA-5(7)

### CUI Telemetry Spillage

*`cui-telemetry-spillage`. Script rule. STRIDE information disclosure. CWE-532.*

**Description.** CUI can be written into application logs, stack traces, or observability telemetry
through debug logging, ORM query logging, or auto-instrumentation that captures request headers.

**Impact.** If this risk remains unmitigated, CUI that reaches a log or telemetry pipeline
constitutes a formal data spill. Furthermore, it may expose sensitive data to personnel without a
need to know.

**Mitigation.** Audit every log emission point for CUI content, and redact it before emission.

- Disable verbose and debug logging in production through environment-specific configuration.
- Use a structured logging wrapper that applies regex or pattern-based redaction to known CUI field
  patterns before any log emission.
- Configure ORM and HTTP client libraries to suppress parameter and body logging, and apply the same
  redaction pipeline to distributed tracing span attributes.
- Restrict access to log storage to personnel with the appropriate clearance and need to know.

**Detection logic.** Run periodic DLP scans against log samples in the SIEM to detect patterns that
match CUI field formats. Additionally, monitor for environment configuration changes that enable
debug or verbose logging in production.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Low. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is High if
debug logging is enabled, or if request or response body logging is active on any endpoint that
processes CUI. However, the finding is Medium with structured logging and redaction controls in
place but no periodic DLP validation.

**False positives.** This rule fires on every in-scope app-tier asset (a frontend, backend, or
application logic) that handles confidential or higher data, whether through its own rating or
through a data asset it processes or stores, since logs can only spill data that the asset handles.
That includes a datastore with a backend technology, whose statement and audit logs can carry the
same content. However, AI assets (any technology with the ai attribute) are excluded, since
ai-telemetry-prompt-log-leakage covers them instead. Dispose of a confirmed-compliant asset through
risk_tracking, logging it as mitigated once every log emission point is confirmed to emit only
redacted or non-CUI content.

**ASVS.** V16 - Security Logging and Error Handling

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

**References.** NIST SP 800-53 AU-3 (Content of Audit Records) and AU-9 (Protection of Audit
Information); DoD CUI Registry's spillage handling requirements

### Data Loss Prevention Egress Path Blind Spot

*`dlp-egress-blind-spot`. Custom rule. STRIDE information disclosure. CWE-200.*

**Description.** At least one of this asset's data egress paths, namely bulk export, attachments, or
file transfer, is not inspected against data classification labels before content leaves.

**Impact.** If this risk remains unmitigated, a malicious insider or a compromised account can move
CUI out through a legitimate export feature without triggering any control.

**Mitigation.** Route every bulk-export, attachment, and outbound file-transfer path through the
enterprise DLP inspection point before content leaves the asset's boundary.

- Inspect outbound content at every egress path (an export endpoint, an email-sending integration,
  or an upload-to-external-destination feature) against the enterprise DLP engine's
  classification-aware policy before the transfer completes.
- Where DLP inspection cannot be inserted inline, log the full content manifest of every bulk export
  to the SIEM, so that a review after the fact is possible.
- Treat any export feature added after the DLP policy was last reviewed as out of compliance until
  the policy is extended to cover it.

**Detection logic.** Enumerate the bulk-export, attachment, and outbound file-transfer paths of this
asset, and send a marked test file through each. Then, confirm that the enterprise DLP inspection
point records every one of them.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact then steps on
the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any asset with a bulk-export, attachment, or external-transfer feature that the enterprise DLP
policy does not cover.

**False positives.** Every identified egress path for this asset is listed in the DLP policy and
confirmed to route through classification-aware inspection before content leaves.

**Cheat sheet.** https://csrc.nist.gov/pubs/sp/800/60/v1/r1/final

**References.** NIST SP 800-53 AC-4 (Information Flow Enforcement); NIST SP 800-53 SC-7(10) (Prevent
Exfiltration); DoDI 8500.01 (Cybersecurity)

### FIPS Non-Compliant Cryptography

*`fips-non-compliant-cryptography`. Custom rule. STRIDE information disclosure. CWE-1240.*

**Description.** This asset performs cryptographic operations without confirmed use of a
FIPS-validated module.

**Impact.** If this risk remains unmitigated, the finding independently blocks IL5 authorization,
regardless of the underlying algorithm's strength.

**Mitigation.** Verify that every cryptographic operation on this asset uses a FIPS 140-2 or 140-3
validated module, and document the certificate number in the SSP.

- For AKS nodes, enable FIPS mode on the node pool (`--enable-fips-image` in the Azure CLI), which
  restricts the operating system to FIPS-validated OpenSSL.
- For application-layer cryptography, verify that the runtime's crypto provider uses a
  CMVP-validated module (for example, BoringCrypto for Go, or OpenSSL in FIPS mode for Python and
  Java).
- For TLS termination, confirm that the cipher suite configuration of the ingress controller or load
  balancer excludes non-FIPS algorithms (RC4, 3DES, and MD5).
- Document the CMVP certificate number of each validated module in the SSP.

**Detection logic.** Run DISA STIG compliance scans (ACAS or Nessus) that target the cryptographic
configuration checks. For AKS, verify the node pool's FIPS status with `az aks nodepool show --query
enableFips`. Finally, for application cryptography, use SAST rules to flag imports of crypto
libraries that are not FIPS-validated variants.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact then steps on
the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is a High
risk to the ATO. Specifically, FIPS non-compliance at a TLS termination point or an
encryption-at-rest boundary is typically a CAT II finding under the DoD STIGs.

**False positives.** Either (1) the asset handles only publicly releasable, non-CUI data with no
confidentiality requirement, confirmed by a data classification review, or (2) the use of a
FIPS-validated module is documented in the SSP with a valid CMVP certificate number.

**ASVS.** V11 - Cryptography

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html

**References.** DoD Cloud Computing SRG IL5; NIST CMVP
(https://csrc.nist.gov/projects/cryptographic-module-validation-program); FIPS 140-3

### Hardcoded Credentials and Secrets Sprawl

*`hardcoded-credentials-secrets-sprawl`. Script rule. STRIDE information disclosure. CWE-798.*

**Description.** This asset authenticates to another asset with a static secret (a password, an API
key, or a private key) that it must be able to read. Such secrets end up in source code, images, or
configuration files, and copies persist across git history, image layers, and build caches after
rotation.

**Impact.** If this risk remains unmitigated, a discovered secret provides immediate authenticated
access to the resource it protects. Additionally, automated scanning often finds such a secret
within hours of its exposure.

**Mitigation.** Rotate any exposed secrets immediately. Then, eliminate all hardcoded credentials by
migrating to a vault-backed secrets management solution.

- Enforce secret scanning before commit and in the CI/CD pipeline, to block credential commits at
  the source.
- Migrate every secret to a hardware-backed vault, and inject it at runtime through a managed
  identity, never through environment variables in manifests or values baked into images.
- Where the target supports it, replace the static secret entirely with an issued, short-lived token
  (a managed identity or workload identity federation).
- Enforce RBAC on vault access policies scoped to individual workload identities, and implement
  secret rotation schedules.
- Audit the git history and container image layers for historical secret exposure.

**Detection logic.** Run secret-scanning tooling against the full git history of every repository in
scope, not only HEAD. Additionally, scan every container image layer for embedded secrets. Finally,
monitor the vault access logs for anomalous access patterns that indicate credential theft.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure, and one level down when the asset has a link to a vault.
Once the condition is confirmed, the finding is High if secret scanning is not integrated into the
CI/CD pipeline. However, the finding is Critical if live credentials are found in a public or
broadly accessible repository.

**False positives.** Every credential reference in the source code is confirmed to point only to a
vault path or an environment variable name, with no literal secret values present, as validated by
automated secret scanning with zero findings. In that case, dispose of the finding through
risk_tracking. The same applies to a certificate or credential that the platform issues and rotates
on its own, such as a kubelet or mesh workload certificate, since nobody writes that secret down.
This rule fires on any in-scope asset, other than a vault-technology asset, that has an outgoing
communication link whose authentication is `credentials` or `client-certificate`, the two Threagile
authentication values that require the asset itself to hold a static secret. By contrast, `token`
does not fire, since Threagile defines it as a server-generated token, meaning one issued at runtime
rather than stored. Thus, model a static API key or shared secret as `credentials`, not `token`, or
this rule cannot see it. Additionally, likelihood steps down one level when the asset also has an
outgoing link to a vault, which is the model's signal that secrets are fetched at runtime rather
than embedded.

**ASVS.** V13 - Configuration

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html

**References.** CWE-798 (Use of Hard-Coded Credentials); MITRE ATT&CK T1552.001 (Unsecured
Credentials: Credentials In Files); CAPEC-191 (Read Sensitive Constants Within an Executable); NIST
SP 800-53 IA-5 (Authenticator Management) and CM-6 (Configuration Settings); DoD DevSecOps Reference
Architecture

### Key Management Separation-of-Duties Violation

*`key-management-separation-of-duties-violation`. Script rule. STRIDE elevation of privilege.
CWE-269.*

**Description.** A key vault's separation of duties rests on no single identity being able to both
perform key operations and administer or audit the same vault's access policy and activity log.
Nothing in the model shows whether those roles are held apart.

**Impact.** If this risk remains unmitigated, a single compromised or malicious identity can both
misuse a key and erase the trace of that misuse, with no independent party positioned to notice.

**Mitigation.** Ensure that no single identity holds both key-operation permissions and the ability
to modify this key vault's own access policy or audit configuration.

- Assign the key vault's management-plane permissions (to create, rotate, and delete keys, and to
  modify the access policy) and its data-plane permissions (to use a key for cryptographic
  operations) to distinct roles held by different individuals.
- Route access-policy changes to the vault itself through a change process that requires a second
  approver.
- Forward the vault's audit log to a destination that the vault's own administrators cannot delete
  or modify, so that a change to a key-management role is independently visible.

**Detection logic.** Audit the key vault's access-policy assignments for any identity that holds
both key-operation and management-plane permissions. Then, confirm that the audit log's destination
is independent of the vault's own administrators.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact steps on the
highest of the asset's confidentiality, integrity, and availability ratings, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness (RAA) and internet exposure. Once the condition is
confirmed, the finding is High for any key vault where a single identity holds both key-operation
permissions and vault administration or audit permissions.

**False positives.** This rule fires on every in-scope vault asset by design, so no tag suppresses
it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as mitigated
once key-operation permissions and vault administration and audit permissions are confirmed to be
held by distinct roles or individuals.

**ASVS.** V11 - Cryptography

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html

**References.** NIST SP 800-53 AC-5 (Separation of Duties) and SC-12 (Cryptographic Key
Establishment and Management)

### Key Rotation and Escrow Neglect

*`key-rotation-escrow-neglect`. Script rule. STRIDE information disclosure. CWE-324.*

**Description.** This secrets or key management asset holds keys, whose protection depends on (1)
rotation on a schedule, and (2) a tested escrow or recovery procedure for any customer-managed key.
Rotation that is manual and inconsistently performed, or a recovery procedure that has never been
exercised, leaves both unproven.

**Impact.** If this risk remains unmitigated, a key that is never rotated has an ever-growing,
undetected exposure window, and an untested recovery procedure can mean permanent loss of access
when it is needed.

**Mitigation.** Enforce a scheduled key rotation policy for this asset's keys, and test the escrow
and recovery procedure for any customer-managed key at least annually.

- Configure automated key rotation on a defined cadence (for example, every 90 to 180 days for
  data-encryption keys), rather than relying on manual rotation.
- For customer-managed keys, establish a documented escrow and recovery procedure (for example, a
  split-knowledge backup, or an HSM-to-HSM export under dual control), and actually exercise it on a
  recurring schedule through a full recovery drill rather than a paper review, since an unexercised
  procedure has the same failure mode as having none.

**Detection logic.** Audit the key vault's rotation policy configuration for automated rotation.
Additionally, request evidence that the escrow and recovery procedure for any customer-managed key
was actually exercised, not merely documented.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is High for
customer-managed keys with no tested recovery procedure. However, the finding is Medium for
manual-only rotation of platform-managed keys.

**False positives.** This rule fires on every in-scope vault asset by design, so no tag suppresses
it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as mitigated
once key rotation is confirmed to be automated on a documented schedule, and the escrow and recovery
procedure has been exercised within the current period.

**ASVS.** V11 - Cryptography

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-12 (Cryptographic Key Establishment and Management); NIST SP
800-57 Part 1 (Key Management, General)

### Key Storage and Ownership Hardening Gap

*`key-storage-ownership-hardening-gap`. Script rule. STRIDE information disclosure. CWE-922.*

**Description.** This secrets or key management asset holds consequential key material, whose
protection depends on (1) generation in a hardware-backed root of trust rather than only in
software, and (2) encryption under a customer-managed key where policy requires one.

**Impact.** If this risk remains unmitigated, a compromised host that generated a software-only key
yields the key material directly, with no hardware boundary to cross.

**Mitigation.** Generate and store consequential keys in an HSM-backed service rather than in
software, and confirm that the key ownership tier (customer-managed or platform-managed) matches
this asset's data classification requirement.

- Generate and store keys that protect CUI, or signing and root credentials, in a hardware-backed
  key vault (for example, a Premium or Managed HSM tier, or an equivalent), rather than in
  application memory or a software keystore.
- Where policy requires customer control over key material for a given classification tier,
  provision the resource with a customer-managed key (CMK) in that hardware-backed vault, rather
  than accepting the platform's default platform-managed key (PMK).
- Verify this for each resource, since PMK is frequently the default, and it satisfies "encrypted at
  rest" scans without satisfying the ownership requirement.

**Detection logic.** Audit the key vault's resource configuration for HSM-backed key generation, and
for whether keys are customer-managed or platform-managed. Then, cross-reference the result against
this asset's data classification requirement.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is High for
any asset that generates or holds keys protecting CUI in software rather than in a hardware-backed
vault, or where a classification tier that requires CMK is provisioned with a platform-managed key
instead.

**False positives.** This rule fires on every in-scope vault asset by design, so no tag suppresses
it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as mitigated
once consequential keys are confirmed to be generated and held in a hardware-backed vault, with the
key ownership tier verified against this asset's data classification requirement.

**ASVS.** V11 - Cryptography

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-12 (Cryptographic Key Establishment and Management); NIST SP
800-57 (Recommendation for Key Management); FIPS 140-3

### Media Downgrading Procedure Gap

*`media-downgrade-procedure-gap`. Custom rule. STRIDE information disclosure. CWE-212.*

**Description.** Media moved from a higher-classification enclave to a lower one is handled under a
generic sanitization procedure, rather than a distinct, verified downgrading process.

**Impact.** If this risk remains unmitigated, residual higher-classification content that survives
an incomplete downgrade is disclosed directly into a lower-classification environment.

**Mitigation.** Apply a documented, independently verified downgrading procedure, distinct from
routine media destruction, to any media or dataset moved to a lower-classification enclave (NIST SP
800-53 MP-8).

- Document a downgrading procedure that is separate from the standard media sanitization and
  disposal procedure. The procedure covers three steps: (1) a content review for residual
  higher-classification material, (2) technical sanitization of any metadata or embedded artifacts
  (such as document properties, deleted but recoverable content, and thumbnails), and (3)
  independent verification by a second reviewer before the media or dataset is released to the lower
  enclave.
- Log every downgrade action with the reviewer's identity and the verification result.

**Detection logic.** Ask for the documented downgrading procedure and for the records of recent
transfers to a lower-classification enclave. Then, confirm that each transfer was verified by a
second party, and that the procedure is distinct from media destruction.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact then steps
on the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical
for any asset that downgrades media or datasets from high to low without a documented, independently
verified procedure that is distinct from routine disposal.

**False positives.** A documented downgrading procedure with independent second-reviewer
verification is in place, distinct from the routine media sanitization procedure, and a
per-transaction log evidences it.

**Cheat sheet.** https://csrc.nist.gov/pubs/sp/800/60/v1/r1/final

**References.** NIST SP 800-53 MP-8 (Media Downgrading); NIST SP 800-53 MP-6 (Media Sanitization);
CNSSI 1253; DoD 5200.01 (DoD Information Security Program)

### Media Sanitization Procedure Gap

*`media-sanitization-procedure-gap`. Script rule. STRIDE information disclosure. CWE-212.*

**Description.** This virtual machine's persistent storage has no documented sanitization procedure,
aligned with NIST SP 800-88, for end of life, decommissioning, or repurposing.

**Impact.** If this risk remains unmitigated, CUI persists in recoverable form on a disk that is
decommissioned, repurposed, or returned to a cloud provider or hardware vendor without verified
sanitization.

**Mitigation.** Adopt and document a sanitization procedure for this asset's storage, aligned with
NIST SP 800-88, and exercise it at decommissioning, repurposing, or hardware return.

- Before decommissioning, repurposing, or returning hardware to a vendor, adopt a documented
  sanitization procedure for this asset's persistent storage that is aligned with NIST SP 800-88.
  Specifically, use cryptographic erase where the disk supports it, and otherwise a verified
  multi-pass wipe.
- Log every sanitization event with the method used and who verified it.

**Detection logic.** Confirm that a documented sanitization procedure exists. Then, request evidence
that it was exercised for the most recent decommissioning, repurposing, or hardware-return event
involving this asset's storage.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is Medium
where the disk is already encrypted with organization-controlled keys, since destroying the key is
an effective sanitization on its own. However, the finding is High where the disk is unencrypted, or
the encryption key is not organization-controlled.

**False positives.** This rule fires on every in-scope virtual machine asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once a documented sanitization procedure, aligned with NIST SP 800-88, is in place and
evidenced for this asset's storage.

**Cheat sheet.** https://csrc.nist.gov/pubs/sp/800/60/v1/r1/final

**References.** NIST SP 800-53 MP-6 (Media Sanitization); NIST SP 800-88 (Guidelines for Media
Sanitization); DoD 5200.01

### Missing Data Provenance and Lineage Chain-of-Custody

*`missing-data-provenance-chain`. Custom rule. STRIDE tampering. CWE-345.*

**Description.** Data ingested from an external or upstream source has no origin register or
append-only provenance record that is checked at the point of consumption.

**Impact.** If this risk remains unmitigated, a substituted or tampered source is indistinguishable
from a legitimate one, since nothing exists to compare it against.

**Mitigation.** Establish an origin register for every external feed that this asset ingests.
Additionally, enforce a provenance or integrity check (a hash manifest, a signed manifest, or an
equivalent) at consumption time, before the data is trusted downstream.

- Maintain an append-only provenance log that records the source identity, the transfer timestamp,
  and the content hash of every batch or record ingested from an external feed.
- Verify the hash, or a cryptographic signature where the upstream source supports one, at
  consumption time, and reject or quarantine any batch that fails verification.
- The ingest pipeline must not be the sole authority on what was received. In other words, the
  provenance log must be written by a component that the ingest pipeline cannot silently rewrite.

**Detection logic.** List the external feeds this asset ingests, and check each against an origin
register. Then, alter a test copy of one feed and confirm that the integrity or provenance check
rejects it before the data is used.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any pipeline that ingests external or third-party data feeding a decision, a model, or a downstream
mission system, where no origin or integrity record exists.

**False positives.** The ingest pipeline verifies a cryptographic signature or a hash manifest
against each batch at consumption time. Additionally, it writes the result to a provenance log that
the pipeline itself cannot modify.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html

**References.** NIST SP 800-53 SR-4 (Provenance); NIST SP 800-53 SI-7 (Software, Firmware, and
Information Integrity); NIST SP 800-161 (Cybersecurity Supply Chain Risk Management Practices)

### Missing Data Retention and Disposition Schedule

*`missing-data-retention-schedule`. Script rule. STRIDE information disclosure. CWE-200.*

**Description.** The asset holds data with no documented retention period or disposition action tied
to its classification type.

**Impact.** If this risk remains unmitigated, sensitive holdings can be retained indefinitely with
no owner for their disposal. Meanwhile, records needed for a later investigation can be lost
prematurely.

**Mitigation.** Document a retention period and a specific disposition action, not merely "delete",
for each data or classification type that this asset holds, and enforce it automatically where the
platform supports it.

- Define a retention schedule for each data classification or record type, sourced from the
  applicable NARA General Records Schedule or a program-specific records disposition schedule, that
  specifies both a minimum retention period and the disposition action required at expiry.
- Automate its enforcement (for example, through lifecycle policies on the storage layer) wherever
  possible, rather than relying on manual review.
- Ensure that the schedule explicitly protects audit and provenance records for at least the minimum
  period required to support an incident investigation opened near the end of the retention window.

**Detection logic.** Audit the storage layer's lifecycle policy configuration against the documented
retention schedule for this asset's data and classification types. Then, confirm that the
disposition actions are enforced, rather than merely documented.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is Medium.
However, the finding rises to High where the data that is retained too briefly or too long is CUI,
or where audit records needed for a pending investigation have already been disposed of.

**False positives.** This rule fires on every in-scope datastore asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once a documented retention and disposition schedule is confirmed to be in place and
enforced for every data or classification type that this asset holds.

**ASVS.** V14 - Data Protection

**Cheat sheet.** https://csrc.nist.gov/pubs/sp/800/60/v1/r1/final

**References.** NIST SP 800-53 SI-12 (Information Management and Retention) and AU-11 (Audit Record
Retention); NARA General Records Schedules

### Missing Data Rights Management on Released Files

*`missing-data-rights-management`. Custom rule. STRIDE information disclosure. CWE-311.*

**Description.** A file released beyond its originating boundary carries no persistent rights
binding that travels with the copy.

**Impact.** If this risk remains unmitigated, the releasing organization has no technical means to
restrict, expire, or revoke access to a released copy after the fact.

**Mitigation.** Apply the enterprise rights-management capability (persistent encryption bound to an
identity or policy, with revocation support) to files released outside the originating boundary,
rather than relying on recipient-side policy alone.

- Route file releases through the enterprise Information Rights Management or Enterprise Digital
  Rights Management capability. That way, the exported file remains encrypted and bound to an access
  policy that the releasing organization controls, including expiration and revocation, regardless
  of where the copy is later stored. However, reserve unprotected release for cases where the
  recipient system cannot honor rights-managed content, and document each such exception.

**Detection logic.** Take a file that this asset releases outside its boundary, and open it with an
account that should have no access. Then, confirm that the rights-management policy travels with the
file and that access can be revoked after release.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Low. Impact then steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Medium.
However, it rises to High for a release of CUI to external or lower-trust recipients, where no
revocation capability exists once the file has left the boundary.

**False positives.** Either (1) released files are routed through an enterprise rights-management
capability that provides persistent, revocable access control, or (2) the release is to a fully
trusted internal recipient under the same authorization boundary.

**Cheat sheet.** https://csrc.nist.gov/pubs/sp/800/60/v1/r1/final

**References.** NIST SP 800-53 AC-21 (Information Sharing); NIST SP 800-53 SC-28 (Protection of
Information at Rest); DoD Enterprise Rights Management guidance

### Missing Post-Quantum Cryptography Migration Plan

*`missing-pqc-migration-plan`. Custom rule. STRIDE information disclosure. CWE-327.*

**Description.** This system terminates TLS, and its key establishment and signatures rest on RSA or
elliptic-curve algorithms that a quantum computer of sufficient size would break. However, nothing
shows an inventory of where those algorithms are used, or a plan to move them to the
quantum-resistant algorithms that CNSA 2.0 requires.

**Impact.** If this risk remains unmitigated, traffic recorded today can be decrypted once such a
computer exists, which matters for data that stays sensitive for years. Additionally, a system with
no inventory or plan cannot meet the CNSA 2.0 transition dates, which puts its authorization at
risk.

**Mitigation.** Keep a cryptographic inventory for this system, and document its plan and dates for
moving to CNSA 2.0 algorithms.

- Inventory every use of public-key cryptography in the system: TLS termination, service meshes,
  VPNs, code and artifact signing, certificates, and key wrapping for data at rest.
- Document a migration plan with dates that follow the CNSA 2.0 timeline, covering ML-KEM-1024 (FIPS
  203) for key establishment and ML-DSA-87 (FIPS 204) for signatures.
- Identify the data whose sensitivity outlasts the transition, and move its transport to
  quantum-resistant or hybrid key establishment first.
- Confirm with each platform and product vendor when its validated modules will support the CNSA 2.0
  algorithms, and record the dependency.
- Build in crypto agility, so that algorithms and key sizes are configuration and not code.

**Detection logic.** Check for a cryptographic inventory and a dated migration plan in the system's
security documentation. Then, scan the TLS endpoints for the key-establishment and signature
algorithms they offer, and compare them with the inventory.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Since the inventory
and the plan cover the whole system, the finding is raised once, against the system rather than any
one asset, and its likelihood stays at the baseline. Impact then steps on the highest
confidentiality rating among the assets that terminate TLS, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Once the
condition is confirmed, the finding is High for a national security system with no cryptographic
inventory, or with data that must stay confidential beyond the transition dates.

**False positives.** This finding fires once for a system in which any in-scope asset is tagged
net:tls-terminator. Dispose of this finding through risk_tracking, under the bare category ID,
logging it as mitigated once it is confirmed that a current cryptographic inventory and a dated
migration plan exist for the system. Where the platform provides TLS termination, the platform's
plan can be recorded as an inherited mitigation.

**ASVS.** V11 - Cryptography

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html

**References.** NSA, Commercial National Security Algorithm Suite 2.0 (CNSA 2.0); CNSSP 15; National
Security Memorandum 10; OMB M-23-02; NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA); OWASP ASVS 5.0
11.1.4 and 11.2.2; NIST SP 800-53 SC-12 and SC-13; CWE-327

### Missing Privacy Impact Assessment

*`missing-privacy-impact-assessment`. Custom rule. STRIDE information disclosure. CWE-359.*

**Description.** This system processes or stores PII on individuals. However, no current Privacy
Impact Assessment documents what is collected, why, and how it is protected, as Section 208 of the
E-Government Act of 2002 requires.

**Impact.** If this risk remains unmitigated, privacy risks in the system's design go unreviewed
until an incident, an audit, or a FOIA request forces the question, when remediation is far more
disruptive than an assessment would have been.

**Mitigation.** Document a Privacy Impact Assessment for this system that covers what PII is
collected, the legal authority for collecting it, how it is used and shared, its retention, and its
safeguards. Additionally, reassess it whenever the handling of PII changes materially.

- Complete a Privacy Impact Assessment (PIA) using the sponsoring agency's PIA template, as Section
  208 of the E-Government Act of 2002 requires. The PIA documents what PII this asset collects, the
  legal authority for collecting it, how it is used and shared, its retention, and the safeguards
  that protect it.
- Route the PIA through the organization's Senior Agency Official for Privacy (or equivalent) for
  review, and for publication where it is publicly releasable.
- Reassess and update the PIA whenever the system's collection, use, or sharing of PII changes
  materially, rather than only on a fixed calendar.

**Detection logic.** Ask the system owner and the privacy office for the current Privacy Impact
Assessment, and compare its description of the PII collected, its use, sharing, and retention with
what the system does today. Additionally, check the date of the last reassessment.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Since the E-Government
Act requires one PIA per system, the finding is raised once, against the system rather than any one
asset, and its likelihood stays at the baseline. Impact then steps on the highest confidentiality
rating among the assets that process PII, moving one level up at Confidential/Critical or above and
one level down at Internal/Operational or below. Once the condition is confirmed, the finding is
High for a system that processes PII with no current PIA on file, or with a PIA that predates a
material change to what PII is collected or how it is used.

**False positives.** Dispose of this finding through risk_tracking, under the bare category ID,
logging it as mitigated once it is confirmed that a current Privacy Impact Assessment covers the
system's actual collection, use, and sharing of PII, and that it has been reviewed since the last
material change.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html

**References.** E-Government Act of 2002, Section 208 (Privacy Impact Assessments); OMB Circular
A-130; DoD Instruction 5400.16 (DoD Privacy Impact Assessment Guidance)

### Missing Vault (Secret Storage)

*`missing-vault`. Built-in rule. STRIDE information disclosure. CWE-522.*

**Description.** The model contains no vault or secret store, so components are assumed to hold
credentials and keys in configuration files, environment variables, images, or manifests. Secrets
stored this way can be read by any file-read flaw, cannot be rotated centrally, and leave no audit
trail.

**Impact.** If this risk remains unmitigated, a file-read or disclosure flaw in any component yields
the credentials for everything it connects to, so a low-severity bug escalates into a full data
compromise. Without rotation and access logging, stolen secrets stay valid and their use cannot be
traced.

**Mitigation.** Move every credential, key, and certificate out of configuration files, images, and
environment variables into a dedicated secrets vault accessed through workload identity.

- Deploy a dedicated secrets service (Azure Key Vault, AWS Secrets Manager, or HashiCorp Vault),
  HSM-backed where required (FIPS 140 Level 2 or higher for DoD), and migrate every password, API
  key, client secret, and private key into it.
- Have workloads authenticate to the vault with workload identity rather than a bootstrap secret,
  and retrieve secrets at runtime or through a CSI secrets-store driver.
- Grant each workload read access to its own secrets only, enable soft-delete and purge protection,
  and send vault access logs to the SIEM.
- Prefer dynamic, short-lived credentials, and automate rotation for any static secret that remains.

**Detection logic.** Search the configuration files, Kubernetes manifests and Secrets, Helm values,
container image environments (docker inspect), and app service settings for credentials and keys,
using gitleaks or trufflehog in filesystem mode and kubectl get secrets and configmaps. Then,
confirm whether each application authenticates to a vault with workload identity, and whether the
vault's audit logs show its reads. Finally, list the secrets and certificates that have not been
rotated in the last 90 days.

**Risk assessment.** Likelihood starts at a flat Possible, and impact starts at Low. This is a
whole-model check, so the finding belongs to the system rather than to any one asset, and no asset's
attractiveness or exposure moves its likelihood. Impact steps on the confidentiality of the most
confidential asset or data in the model, moving one level up for a rating of Confidential/Critical
or above and one level down for Internal/Operational or below.

**False positives.** Models in which no component holds any secret, because all authentication uses
workload identity or managed identity with no stored credential, can be treated as false positives
after review. However, a vault that exists but is not modeled should be added to the model rather
than accepted.

**ASVS.** V13 - Configuration

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html

**References.** CWE-798 (Use of Hard-coded Credentials); CWE-522 (Insufficiently Protected
Credentials); CWE-312 (Cleartext Storage of Sensitive Information); MITRE ATT&CK T1552.001
(Credentials In Files); MITRE ATT&CK T1552.004 (Private Keys); NIST SP 800-53 IA-5, SC-12, SC-28

### Missing Vault Isolation

*`missing-vault-isolation`. Built-in rule. STRIDE elevation of privilege. CWE-1008.*

**Description.** A vault, or the data store that backs it, shares a network segment with non-vault
assets, with no network trust boundary between them, and the risk is greatest when they also share
an execution environment. Since the vault concentrates every credential and key, its exposure should
be the smallest in the architecture.

**Impact.** If this risk remains unmitigated, an attacker who compromises any co-located workload
reaches the vault API and its storage backend directly. A single misconfiguration, stolen token, or
unsealed snapshot then exposes every secret, and every system those secrets unlock.

**Mitigation.** Isolate the secrets vault and its storage backend in a dedicated network segment
reachable only through private endpoints by the workloads that need it.

- Disable public network access on the vault and expose it only through private endpoints or VPC
  endpoints in a dedicated subnet with a default-deny network policy admitting only the specific
  workload subnets and management paths that need it.
- Do not co-host a self-managed vault (for example HashiCorp Vault) or its storage backend (Raft,
  Consul, a database) on the same servers, node pool, or database instance as application workloads.
- Restrict vault administration to privileged access workstations with just-in-time elevation,
  separate vault administrator roles from secret-consumer roles, and require MFA for all human
  access.
- Alert on vault policy changes, new access grants, bulk secret reads, and access from unexpected
  network sources.

**Detection logic.** Check the vault's network configuration for public network access (for example,
Azure Key Vault publicNetworkAccess, or AWS resource policies without aws:SourceVpce conditions),
and list the subnets that are allowed to reach its private endpoint. For self-managed vaults,
identify the hosts and the storage backend, and list the co-resident workloads. Then, attempt a
connection to the vault API from a workload that should not use it. Finally, alert on vault access
from unexpected source IPs and on bulk secret-list operations.

**Risk assessment.** Likelihood starts at Possible, one level higher when another asset shares the
vault's execution environment, and impact starts at Medium. Impact steps on the highest of the
vault's own ratings, moving one level up for a rating of Confidential/Critical or above and one
level down for Internal/Operational or below. Additionally, likelihood moves one level with the
asset's attractiveness (RAA) and internet exposure.

**False positives.** Two cases can be treated as false positives after review: (1) a managed cloud
key vault with public network access disabled and reachable only through private endpoints, whose
isolation is an inherited provider control even if it is modeled in a shared boundary, and (2) a
segment where every co-resident asset is protected to the vault's level.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Network_Segmentation_Cheat_Sheet.html

**References.** CWE-653 (Improper Isolation or Compartmentalization); MITRE ATT&CK T1555
(Credentials from Password Stores); MITRE ATT&CK T1552 (Unsecured Credentials); NIST SP 800-53 SC-7,
SC-12, AC-6

### Released Dataset Re-Identification Risk

*`dataset-reidentification-risk`. Custom rule. STRIDE information disclosure. CWE-202.*

**Description.** A dataset slated for release has been de-identified. However, it has never been
tested against a motivated-intruder re-identification attempt that uses auxiliary data an adversary
could reasonably access.

**Impact.** If this risk remains unmitigated, a dataset believed to be anonymized can be
re-identified after release, which constitutes a privacy disclosure.

**Mitigation.** Before release, run a motivated-intruder re-identification test against the
de-identified dataset using realistic auxiliary data, and document the result as part of the release
approval.

- Before release, conduct a re-identification risk assessment that follows the NIST SP 800-188
  methodology. Specifically, (1) attempt re-identification with auxiliary data that an adversary
  could plausibly obtain, (2) quantify the proportion of records at risk, and (3) apply additional
  statistical disclosure limitation (generalization, suppression, or k-anonymity and differential
  privacy techniques) until the residual risk is acceptable to the data owner.
- Re-run the assessment before later releases if the dataset is updated, or if a new plausible
  auxiliary source becomes available.

**Detection logic.** Ask for the re-identification test performed on the dataset before its release,
and review the auxiliary data it used. Where none exists, attempt to link a sample of records to
realistic public data and record the match rate.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any dataset containing PII or CUI-adjacent personal attributes that is released externally or shared
broadly without a documented re-identification test.

**False positives.** A motivated-intruder re-identification test that follows NIST SP 800-188 has
been conducted and documented for this specific release, and the data owner has formally accepted
the residual risk.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html

**References.** NIST SP 800-188 (De-Identification of Government Datasets); NIST SP 800-53 SI-12
(Information Management and Retention)

### Unclassified or Unscanned Data Store

*`unscanned-data-store`. Script rule. STRIDE information disclosure. CWE-200.*

**Description.** A persistent data store has never been run through an automated classification
scan. Thus, no sensitivity label attaches to the data it holds.

**Impact.** If this risk remains unmitigated, the downstream controls that depend on that label,
namely the encryption tier, access policy, DLP, and retention, apply a default posture that may not
match the data's true sensitivity.

**Mitigation.** Enroll the data store in an automated discovery and classification scan, and apply
the resulting sensitivity labels before any classification-driven control is configured.

- Run an automated classification and discovery scan (for example, Microsoft Purview or the Azure
  Information Protection scanner) against the store on a recurring schedule, not only at
  provisioning.
- Attach the resulting sensitivity labels to the asset's metadata, so that the downstream controls
  (the encryption tier, access policy, DLP, and retention) are driven by the label, rather than by
  an assumption made at design time.
- Re-scan after any bulk import, migration, or schema change that could introduce new categories of
  data.

**Detection logic.** Query the classification tool's coverage report for this asset's storage
account or database. Then, alert if no scan has completed within the defined interval, or if the
asset holds data but carries no sensitivity label at all.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
asset's confidentiality rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness (RAA) and internet exposure. Once the condition is confirmed, the finding is High for
any data store that holds CUI or PII, where no classification scan has ever been run, or where the
last scan predates the most recent significant data change.

**False positives.** This rule fires on every in-scope datastore asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once the store's contents are confirmed to be scanned and labeled on a documented
recurring schedule.

**Cheat sheet.** https://csrc.nist.gov/pubs/sp/800/60/v1/r1/final

**References.** NIST SP 800-53 RA-2 (Security Categorization); DoDI 5200.48 (Controlled Unclassified
Information); CNSSI 1253 (Security Categorization for National Security Systems)

### Unencrypted Technical Assets

*`unencrypted-asset`. Built-in rule. STRIDE information disclosure. CWE-311.*

**Description.** This asset stores data rated Confidential or higher for confidentiality, or
Critical or higher for integrity, with no encryption at rest, so its disks, backups, and snapshots
hold that data in plaintext. For Strictly-Confidential or Mission-Critical end-user data, Threagile
also expects keys that the data owner controls.

**Impact.** If this risk remains unmitigated, anyone who obtains the storage (a copied snapshot or
backup, a discarded disk, or a misconfigured permission) reads the data directly. For CUI, this
violates NIST SP 800-171 3.13.16 and NIST SP 800-53 SC-28, and a lost unencrypted backup is a
reportable breach.

**Mitigation.** Enable encryption at rest for this asset and all of its backups and snapshots using
FIPS 140-validated cryptography, with customer-managed keys held in a separate key vault for
sensitive data.

- Encrypt every volume, database, bucket, backup, and snapshot of this asset (Azure Storage Service
  Encryption and TDE, AWS EBS, S3, and RDS encryption, or LUKS or BitLocker on self-managed hosts)
  with FIPS 140-2 or 140-3 validated modules.
- For CUI and more sensitive data, restrict the customer-managed keys to the storage service's
  identity, rotate them on a defined schedule, and log key access.
- Where the threat includes privileged insiders or a running-host compromise, add field-level
  encryption (SQL Always Encrypted or envelope encryption) for the most sensitive fields, since
  volume encryption protects only against offline media access.
- Encrypt temporary files, caches, swap, and logs that may hold sensitive data, and enforce
  encryption through policy (Azure Policy or AWS Config) so unencrypted resources cannot be created.

**Detection logic.** Query the cloud configuration for unencrypted resources, such as the Azure
Policy or Defender for Cloud recommendations for TDE, storage, and disk encryption, or the AWS
Config rules encrypted-volumes, rds-storage-encrypted, and s3-default-encryption. Then, confirm
whether customer-managed keys are used where they are required. On self-managed hosts, check the
LUKS or BitLocker status (lsblk -f or manage-bde -status). Additionally, verify that backups and
snapshots inherit the encryption. Finally, confirm the cryptographic module's FIPS 140 validation
status.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact steps on the
higher of the confidentiality and the integrity of the data that the asset stores, since the rule
fires on either, moving one level up for a rating of Confidential/Critical or above and one level
down for Internal/Operational or below. Additionally, likelihood moves one level with the asset's
attractiveness (RAA) and internet exposure. The rule excludes load balancers, reverse proxies, WAFs,
IDS/IPS, private endpoints, and embedded libraries.

**False positives.** Two kinds of asset can be treated as false positives after verification: (1)
assets whose sensitive data is already encrypted at the document or field level before it is
written, and (2) managed services where the provider enables encryption at rest and it cannot be
disabled, while the model simply records the encryption as none. In both cases, correct the model's
encryption field.

**ASVS.** V14 - Data Protection

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html

**References.** CWE-311 (Missing Encryption of Sensitive Data); CWE-312 (Cleartext Storage of
Sensitive Information); MITRE ATT&CK T1005 (Data from Local System); MITRE ATT&CK T1530 (Data from
Cloud Storage); OWASP Top 10:2025 A04 (Cryptographic Failures); NIST SP 800-53 SC-28, SC-28(1); NIST
SP 800-171 3.13.16

## Detection

### API Abuse and Enumeration Logging Gap

*`api-abuse-enumeration-logging-gap`. Custom rule. STRIDE repudiation. CWE-778.*

**Description.** This public API endpoint does not log the request patterns that indicate
enumeration or abuse, such as sequential probing of object IDs or repeated authorization failures
from one caller.

**Impact.** If this risk remains unmitigated, an attacker who paces requests below the rate limit
produces no throttling event and remains invisible to the SOC.

**Mitigation.** Log quota and rate-limit rejections, sequences of object-ID requests, and repeated
authorization failures per caller on this endpoint. Then, forward them to the SIEM, correlated by
caller identity.

- Emit a distinct log event for (1) every rate-limit or quota rejection, (2) every authorization
  failure, and (3) every request that touches an object-identifier parameter.
- Tag each event with the calling identity, namely the API key, the token subject, or the source IP
  where the request is unauthenticated.
- Forward these events to the SIEM, and build a correlation rule that flags a single caller crossing
  a threshold of authorization failures, or of sequential or randomized object-ID requests, within a
  rolling window. That threshold should sit well below the volume that would trigger a rate-limit
  block.

**Detection logic.** Send a burst of requests over the rate limit, a sequence of object IDs, and
repeated unauthorized calls to this endpoint from one identity. Then, confirm that each pattern
appears in the SIEM, correlated by caller.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any public API where object identifiers are part of the request path or body, and where no
correlation rule exists for per-caller authorization failures or object enumeration.

**False positives.** The endpoint logs rate-limit rejections, authorization failures, and object-ID
request patterns with correlation by caller identity. Additionally, a SIEM detection rule is
confirmed to be active against that log stream.

**ASVS.** V16 - Security Logging and Error Handling

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html

**References.** NIST SP 800-53 AU-2 (Event Logging); NIST SP 800-53 SI-4 (System Monitoring); OWASP
API Security Top 10 (API4:2023 Unrestricted Resource Consumption, API1:2023 Broken Object Level
Authorization)

### Container Orchestrator Control-Plane Audit Logging Gap

*`cluster-control-plane-audit-gap`. Built-in rule. STRIDE repudiation. CWE-778.*

**Description.** The cluster's API server audit policy is left at its default, which does not
capture pod exec, attach, and port-forward, secret access, or admission-controller decisions. This
rule attaches once to the cluster rather than once per container.

**Impact.** If this risk remains unmitigated, post-compromise lateral movement inside the cluster
leaves no audit trail for an incident responder to reconstruct.

**Mitigation.** Deploy an explicit Kubernetes audit policy capturing exec/attach/port-forward,
secret access, and admission-controller decisions at Request or RequestResponse level, forwarded to
the SIEM.

- Configure the API server audit policy to capture, at minimum, RequestResponse-level logging for
  pods/exec, pods/attach, pods/portforward subresources. Secrets get/list/watch operations. And all
  admission webhook decisions.
- Forward the audit log to the central SIEM with retention matching the platform's incident-response
  window.

**Detection logic.** Review the API server's configured audit policy for coverage of exec, attach,
and port-forward, secret access, and admission decisions. Then, confirm that the audit log is
forwarded to the SIEM.

**Risk assessment.** Likelihood starts at Likely, taken from the most attractive container on the
cluster, and impact starts at Low. Impact steps on the highest integrity rating among the cluster's
containers, moving one level up for a rating of Confidential/Critical or above and one level down
for Internal/Operational or below. Additionally, likelihood moves one level with the asset's
attractiveness (RAA) and internet exposure. Treat any cluster that runs the API server's default
audit policy, or none at all, as High.

**False positives.** The finding fires once per shared runtime that runs in-scope containers, and
once for any in-scope container that runs on no shared runtime. Thus, model each cluster as a shared
runtime, so that the finding lands on it once.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html

**References.** CWE-778 (Insufficient Logging); NIST SP 800-53 AU-2 and AU-12; CIS Kubernetes
Benchmark (Control Plane Logging); MITRE ATT&CK T1609 (Container Administration Command)

### Data Store Audit Logging and Anomalous Access Detection Gap

*`data-store-audit-detection-gap`. Script rule. STRIDE repudiation. CWE-778.*

**Description.** A data store has no operation-level audit logging, and no detection tuned to
abnormal access patterns, such as bulk reads or connections from an unexpected principal.

**Impact.** If this risk remains unmitigated, bulk exfiltration by a compromised or malicious
authorized identity produces no anomalous signal and no forensic record.

**Mitigation.** Enable operation-level (read, write, delete, and list) audit logging on the data
store, with the requesting identity attached, record failed authentication, denied operations, and
administrative and privilege changes, and apply anomaly detection tuned to bulk-read and
abnormal-export patterns.

- Enable data-plane audit logging on the store (for example, Azure SQL Auditing, Storage Analytics
  logging, or Key Vault diagnostic logs) that captures the operation, the requesting identity, and
  the affected object or record, and forward it to the central SIEM.
- Record the security events of the store itself in the same trail: failed authentication, denied
  operations, and administrative and privilege changes (NIST SP 800-53 AU-2).
- Layer native or platform-provided anomaly detection (for example, Microsoft Defender for Storage
  or for SQL) tuned to flag bulk-read volume, access from a principal or location outside the
  established baseline, and spikes in the access rate.
- Detection tooling that covers only control-plane (management API) operations, rather than
  data-plane operations, does not meet this control.

**Detection logic.** Alert when the read or export volume from a single identity exceeds a rolling
baseline by a defined multiple within a one-hour window. Additionally, alert on any data-plane
access from a principal or network location not previously observed for this asset.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is High for any data store
that holds CUI, where data-plane operations are not logged at the record or object level, or where
no anomaly detection is applied to access patterns.

**False positives.** This rule fires on every in-scope datastore asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once operation-level, data-plane audit logging and tuned anomaly detection are confirmed
active for this asset.

**ASVS.** V16 - Security Logging and Error Handling

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html

**References.** NIST SP 800-53 AU-2 (Event Logging), AU-6 (Audit Record Review, Analysis, and
Reporting), and SI-4 (System Monitoring)

### Insufficient Security Event Logging (AU-2 / AU-6 Gap)

*`insufficient-audit-logging`. Script rule. STRIDE repudiation. CWE-778.*

**Description.** The asset does not generate audit records for the NIST SP 800-53 AU-2 event types
(authentication failures, authorization denials, validation rejections, privilege escalation, and
administrative actions), or does not forward them to the SIEM.

**Impact.** If this risk remains unmitigated, the SOC cannot detect probing, credential stuffing, or
authorization-bypass attempts as they build, or reconstruct an attack afterward. The gap also blocks
the ATO under the DoD RMF.

**Mitigation.** Log every AU-2 event type, including each authentication failure, authorization
denial, and input-validation rejection, with the calling identity. Then, forward the events to a
centralized, tamper-evident SIEM with correlation rules.

- Implement structured (JSON) logging that captures, at a minimum, the timestamp, event type, user
  identity (or the service account, API key, or source IP where the request is unauthenticated),
  target resource, and outcome for every AU-2 event category, including every authentication
  failure, authorization denial, and input-validation rejection.
- Forward the events to a centralized SIEM with retention that meets the applicable data retention
  policy, and build correlation rules that flag a single identity or source crossing a threshold of
  failures within a rolling window.
- Ensure that application-layer authentication events are logged in addition to infrastructure-layer
  events.
- Protect the integrity of the logs.

**Detection logic.** Run automated AU-2 coverage checks by querying the SIEM for the presence of
each required event type over a rolling 30-day window, and alert on gaps where an expected event
type shows zero occurrences, since the absence of expected security-event volume is itself the
signal of a broken forwarding pipeline. Additionally, alert when a single identity or source crosses
a defined threshold of authentication failures, authorization denials, or input-validation
rejections within a rolling window.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is Medium, which
corresponds to a CAT II finding. However, the finding rises to High if no application-layer security
event logging exists at all, or if security events are logged but never forwarded to the SIEM, since
infrastructure logs alone do not satisfy AU-2 for application-level access control events.

**False positives.** This rule fires on every in-scope app-tier asset (a frontend, backend, or
application logic) by design, since the model cannot show whether logging is in place. This rule
also covers the forwarding half of the same control. A datastore is left out, since
data-store-audit-detection-gap raises the same control there. Dispose of a confirmed-compliant asset
through risk_tracking, logging it as mitigated once AU-2 event coverage, and SIEM forwarding with
correlation rules, are confirmed with log samples as evidence.

**ASVS.** V16 - Security Logging and Error Handling

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html

**References.** NIST SP 800-53 AU-2 (Event Logging), AU-6 (Audit Record Review, Analysis, and
Reporting), AU-12 (Audit Record Generation), and SI-4 (System Monitoring); DoD RMF Process Guide;
DISA Application Security STIG

### Network Intrusion Detection and Traffic Anomaly Blind Spot

*`network-ids-blind-spot`. Custom rule. STRIDE repudiation. CWE-778.*

**Description.** This internet-reachable asset has no network-based intrusion detection or
traffic-anomaly monitoring that observes the traffic crossing its trust boundary.

**Impact.** If this risk remains unmitigated, an attacker's network-layer reconnaissance,
exploitation attempts, and command-and-control traffic pass without generating any alert for the SOC
to act on.

**Mitigation.** Deploy network-based intrusion detection (NIDS or NDR), or equivalent
traffic-anomaly monitoring, on this asset's ingress and egress path, with alerts to the SOC on
detection.

- Deploy a network intrusion detection system or a network detection and response (NDR) capability
  that observes all of this asset's ingress and egress traffic, whether inline or through traffic
  mirroring or a TAP.
- Tune it with signatures and behavioral baselines that suit the protocols this asset actually
  serves.
- Forward its alerts to the SIEM, and define an escalation path to the SOC.

**Detection logic.** Confirm that the NIDS or NDR sensor placement covers every ingress and egress
path of the asset, with no unmonitored network segment. Then, validate that alerting is live by
running a benign test that triggers a signature, and confirm that an alert visible to the SOC fires.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any asset that receives internet traffic with no network-based detection observing its ingress and
egress traffic. An internet-facing asset with no modeled outside caller carries outbound traffic
only, and the rule leaves it out.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that network-based intrusion detection or NDR coverage is deployed
and actively alerting on the traffic path to and from this asset.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html

**References.** NIST SP 800-53 SI-4 (System Monitoring); NIST SP 800-53 AU-2 (Event Logging); DoD
Zero Trust Reference Architecture (Network and Environment pillar)

### Security Control Tamper Resistance Gap

*`security-control-tamper-resistance-gap`. Script rule. STRIDE repudiation. CWE-778.*

**Description.** This security control (a WAF, IDS/IPS, HSM, vault, or SIEM) has no tamper-evident
configuration and no independently stored audit trail of its own. Thus, an adversary with a foothold
can disable, reconfigure, or evade it, and erase the evidence, without detection outside the
control.

**Impact.** If this risk remains unmitigated, an adversary with a foothold can blind or disable the
exact control that would otherwise detect or block their next step, and nothing outside that control
notices that it happened.

**Mitigation.** Forward this control's own configuration-change and administrative-access events to
a destination that it cannot itself modify or delete, and alert on any change to its own protective
configuration.

- Send the control's administrative and configuration-change audit log to a SIEM or write-once store
  that the control's own administrators cannot modify, since adversaries routinely remove indicators
  and impair defenses (ATT&CK T1070, T1562).
- Alert on any change to the control's protective configuration (such as rule sets, a switch to
  monitor-only, or disabled log forwarding) as a high-priority event in its own right.
- Where the platform supports it, require a second approver for any change that weakens the control.
- Verify periodically with a synthetic test that the control still enforces, rather than assuming
  that uptime means it has not failed open.

**Detection logic.** Monitor for configuration changes to this control (rule and policy edits, mode
changes, and log-forwarding toggles), and alert on any such change that cannot be traced to an
approved change record. Additionally, run periodic synthetic tests that confirm the control is still
actively enforcing, rather than silently disabled or running in monitor-only mode.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact steps on the
asset's integrity rating, moving one level up at Confidential/Critical or above and one level down
at Internal/Operational or below. Additionally, likelihood moves with the asset's attractiveness
(RAA) and internet exposure. Once the condition is confirmed, the finding is High for any security
control whose own administrative and configuration-change events are not logged independently,
outside the control itself.

**False positives.** This rule fires on every in-scope security control asset by design, so no tag
suppresses it. Instead, dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once the control's own configuration-change audit trail is confirmed to be forwarded to a
destination that its own administrators cannot modify, with alerting on changes to its protective
posture.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

**References.** CWE-778 (Insufficient Logging); MITRE ATT&CK T1562 (Impair Defenses) and T1070
(Indicator Removal); NIST SP 800-53 AU-9 (Protection of Audit Information) and SI-7 (Software,
Firmware, and Information Integrity)

## Response

### DFARS 252.204-7012 72-Hour Cyber Incident Reporting Gap

*`dfars-breach-notification-gap`. Custom rule. STRIDE denial of service. CWE-1059.*

**Description.** This mission-essential or mission-critical system has no documented procedure that
identifies the contract-mandated cyber incident reporting timeline, or the party responsible for
carrying it out.

**Impact.** If this risk remains unmitigated, an incident is discovered with no clear owner or
timeline for DoD-mandated reporting, so the 72-hour reporting window can be missed, with its
contractual and legal consequences.

**Mitigation.** Document the cyber incident reporting procedure that this system's contract requires
(for example, the 72-hour DIBNet reporting requirement of DFARS 252.204-7012 for a covered
contractor information system), and name the party responsible for carrying it out.

- Identify which contracts covering this asset carry DFARS 252.204-7012, or an equivalent DoD cyber
  incident reporting clause.
- Document three things: (1) the exact reporting timeline, (2) the DIBNet submission process, and
  (3) the specific role responsible for initiating the report once an incident affecting covered
  defense information is confirmed.
- Rehearse the reporting step itself, not only detection and containment, during incident response
  exercises, so that the 72-hour clock is a practiced procedure rather than a first-time scramble.

**Detection logic.** Review the contract of the system for cyber incident reporting clauses, and
confirm that a written procedure names who reports, to whom, and within what time. Additionally,
confirm that the reporting party holds the access the reporting portal requires.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. As a program fact,
the finding is raised once, against the system rather than any one asset, and its likelihood stays
at the baseline, since no one asset's attractiveness or exposure changes it. Impact then steps on
the highest availability rating among the in-scope assets, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Once the
condition is confirmed, the finding is High for a mission-essential or mission-critical system that
is covered by a DFARS 252.204-7012 clause and has no documented reporting procedure or owner.

**False positives.** Dispose of this finding through risk_tracking, under the bare category ID,
logging it as mitigated once two things are confirmed: (1) a documented reporting procedure
identifies the contract-mandated timeline and the responsible party, and (2) the procedure has been
rehearsed.

**Cheat sheet.** https://csrc.nist.gov/pubs/sp/800/61/r2/final

**References.** DFARS 252.204-7012 (Safeguarding Covered Defense Information and Cyber Incident
Reporting); NIST SP 800-53 IR-6 (Incident Reporting); NIST SP 800-171

### Forensic Evidence Chain-of-Custody Gap

*`forensic-chain-of-custody-gap`. Custom rule. STRIDE repudiation. CWE-1059.*

**Description.** This mission-essential or mission-critical system has no documented procedure for
acquiring, logging, and transferring forensic evidence during an incident that affects it.

**Impact.** If this risk remains unmitigated, evidence collected during an incident cannot be shown
to be unaltered or continuously accounted for. Thus, its value in legal proceedings, contract
disputes, or a defensible after-action record is undermined.

**Mitigation.** Document a forensic evidence-handling procedure for this asset that covers
acquisition, custody logging, storage, and transfer, and assign ownership of carrying it out during
an incident.

- Establish a documented forensic evidence-handling procedure, modeled on standard forensic
  chain-of-custody practice. The procedure covers how evidence relevant to this asset (disk and
  memory images, logs, and network captures) is acquired, hashed at acquisition time, logged in a
  continuous custody record (who held it, when, and why), stored, and transferred.
- Assign a named role to carry out this procedure during an incident, distinct from whoever performs
  containment, so that evidence handling is not improvised under pressure.

**Detection logic.** Ask for the forensic evidence-handling procedure for this asset, and confirm
that it covers acquisition, custody logging, storage, and transfer, with a named owner. Then, review
the custody record of a past incident or exercise for gaps.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. As a program fact, the
finding is raised once, against the system rather than any one asset, and its likelihood stays at
the baseline, since no one asset's attractiveness or exposure changes it. Impact then steps on the
highest integrity rating among the in-scope assets, moving one level up at Confidential/Critical or
above and one level down at Internal/Operational or below. Once the condition is confirmed, the
finding is High for a mission-essential or mission-critical system with no documented forensic
evidence-handling procedure.

**False positives.** Dispose of this finding through risk_tracking, under the bare category ID,
logging it as mitigated once it is confirmed that a documented forensic evidence-handling procedure
(covering acquisition, the custody log, storage, and transfer) exists and names a responsible role.

**Cheat sheet.** https://csrc.nist.gov/pubs/sp/800/61/r2/final

**References.** NIST SP 800-53 IR-4 (Incident Handling); NIST SP 800-86 (Guide to Integrating
Forensic Techniques into Incident Response)

### Undocumented Credential Blast Radius for Incident-Driven Rotation

*`undocumented-credential-blast-radius`. Custom rule. STRIDE elevation of privilege. CWE-1059.*

**Description.** If this asset's credentials were compromised, no inventory exists that could
identify and rotate every consumer of them without an improvised discovery effort during the
response itself.

**Impact.** If this risk remains unmitigated, a credential that is missed during rotation, because
it was never inventoried, gives an adversary a way back in after the incident is declared contained.

**Mitigation.** Maintain an inventory of every credential and secret that this asset consumes or
issues, sufficient to support a complete rotation without an extended outage during incident
response.

- Maintain a current inventory of every credential and secret that this asset consumes, and of every
  downstream system that trusts a credential this asset issues. The inventory may be manual, but
  preferably it is generated from the secrets broker's or vault's own access records.
- Ensure that each credential's rotation procedure can run without an extended service outage. That
  way, a full rotation is operationally feasible during incident response, rather than skipped under
  time pressure.

**Detection logic.** Ask for the inventory of the credentials and secrets that this asset consumes
or issues, and compare it with the secrets found in its configuration, its vault paths, and its
service accounts. Flag any credential with no owner or no rotation procedure.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is High for any asset that holds or issues credentials, where no consumer
inventory exists to support a complete rotation after a compromise.

**False positives.** A current inventory of this asset's credential and secret consumers exists, and
the rotation of every entry has been exercised, not merely documented, within the current ATO
period.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html

**References.** NIST SP 800-53 IR-4 (Incident Handling); NIST SP 800-53 IA-5 (Authenticator
Management); NIST SP 800-61r2 (Computer Security Incident Handling Guide)

### Undocumented Incident Containment Disposition

*`undocumented-containment-disposition`. Custom rule. STRIDE denial of service. CWE-1059.*

**Description.** This asset has no documented containment disposition. Specifically, nothing records
whether the asset may be isolated automatically during a suspected compromise, or whether isolation
requires human approval first. The rule covers an asset when (1) its system is mission-essential or
mission-critical, (2) it receives internet traffic, directly or behind an edge component, (3) it
carries a policy exception, or (4) it is a cross-domain interface.

**Impact.** If this risk remains unmitigated, the response to an active incident stalls while
someone makes an ad hoc approval decision. Alternatively, the asset is isolated in a way that causes
unintended operational impact.

**Mitigation.** Document whether automated containment of this asset is (1) permitted, (2) permitted
only with human approval, or (3) prohibited. Then, record that disposition where the incident
response team can find it during an active incident.

- Record a containment disposition for every asset in a model rated mission-essential or
  mission-critical, as well as for every internet-reachable, policy-exception, or cross-domain
  asset. The disposition is one of three options, namely auto-isolation permitted, human approval
  required, or auto-isolation prohibited.
- The asset owner and the response team should decide it together in advance and record it in the
  asset's documentation or the incident response runbook, rather than improvising it during an
  incident.
- Where auto-isolation is prohibited, such as for a safety-relevant or high-availability system,
  document the manual containment procedure to use instead.

**Detection logic.** Ask the incident response team where the containment disposition for this asset
is recorded, and confirm that the record states whether automated containment is permitted, needs
approval, or is prohibited. Then, confirm that any automated response playbooks follow it.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Medium. Impact then steps
on the asset's availability rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any asset the rule covers that has no documented containment disposition.

**False positives.** A containment disposition for this asset is documented in the incident response
runbook, and both the asset owner and the response team have agreed to it.

**Cheat sheet.** https://csrc.nist.gov/pubs/sp/800/61/r2/final

**References.** NIST SP 800-53 IR-4 (Incident Handling); NIST SP 800-61r2 (Computer Security
Incident Handling Guide)

### Untested Incident Response Plan

*`untested-incident-response-plan`. Custom rule. STRIDE denial of service. CWE-1059.*

**Description.** This mission-essential or mission-critical system has an incident response plan
that has been documented but never exercised through a tabletop or live-fire drill.

**Impact.** If this risk remains unmitigated, the roles, escalation paths, and technical procedures
assumed to work during an actual incident are tested for the first time under real pressure, when
gaps are most costly to discover.

**Mitigation.** Conduct a tabletop or live-fire incident response exercise that covers this asset's
likely compromise scenarios on a recurring schedule. Then, update the plan with anything that the
exercise reveals to be missing or outdated.

- Schedule a recurring incident response exercise (a tabletop at a minimum, and live-fire where
  feasible) that walks through a realistic compromise scenario for this asset. The exercise covers
  detection, containment, eradication, recovery, and stakeholder notification, using only the
  documented plan rather than institutional knowledge.
- Involve every role that the plan assigns responsibilities to, not only the security team.
- Record the findings, and update the plan before the next ATO renewal.

**Detection logic.** Ask for the after-action report of the last incident response exercise that
covered this asset, and check its date, its scenario, and whether the plan was updated afterward. An
exercise older than the defined cadence counts as untested.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. As a program fact,
the finding is raised once, against the system rather than any one asset, and its likelihood stays
at the baseline, since no one asset's attractiveness or exposure changes it. Impact then steps on
the highest availability rating among the in-scope assets, moving one level up at
Confidential/Critical or above and one level down at Internal/Operational or below. Once the
condition is confirmed, the finding is High for a mission-essential or mission-critical system whose
incident response plan has not been exercised within the current ATO period.

**False positives.** Dispose of this finding through risk_tracking, under the bare category ID,
logging it as mitigated once it is confirmed that a tabletop or live-fire incident response exercise
covering this system has been conducted within the current ATO period.

**Cheat sheet.** https://csrc.nist.gov/pubs/sp/800/61/r2/final

**References.** NIST SP 800-53 IR-3 (Incident Response Testing); NIST SP 800-61r2 (Computer Security
Incident Handling Guide)

## Recovery

### Backup Administrative Privilege Separation Gap

*`backup-admin-privilege-separation-gap`. Custom rule. STRIDE tampering. CWE-653.*

**Description.** Either (1) backup platform administrators share an identity with production
administrators, or (2) destructive backup operations are not protected by dual authorization.

**Impact.** If this risk remains unmitigated, a single compromised production admin account can
delete the very backups meant to recover from that compromise.

**Mitigation.** Ensure that backup administration is a role distinct from production administration,
and require dual authorization and step-up authentication for any destructive backup operation.

- Assign backup platform administration to a role held by individuals who do not also hold
  production administrative access to the same workload.
- Require a second approver and step-up MFA specifically for destructive operations, namely deleting
  a backup, shortening retention, disabling a job, or removing an immutability lock.
- Routine backup operations, such as creating a backup or running a restore test, do not need this.
- Alert on every destructive backup operation, regardless of who performs it.

**Detection logic.** Compare the membership of the backup administration roles with the production
administration roles, and flag any identity that holds both. Then, attempt a destructive backup
operation with one account to confirm that a second authorization is required.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical
for any asset where the same identity or role holds both production administrative access and
destructive backup permissions.

**False positives.** Backup administration is confirmed to be a role distinct from production
administration, and destructive backup operations require dual authorization and step-up
authentication. Additionally, an access review within the current ATO period has verified both.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html

**References.** NIST SP 800-53 AC-6(1) (Authorize Access to Security Functions); NIST SP 800-53
CP-9(7) (Dual Authorization for Deletion or Destruction)

### Backup Encryption Key Rotation and Retention Mismatch

*`backup-key-rotation-retention-mismatch`. Custom rule. STRIDE information disclosure. CWE-1059.*

**Description.** This asset's backup encryption keys have no documented rotation cadence tied to the
longest retention period of any backup copy.

**Impact.** If this risk remains unmitigated, a key that is rotated without regard to retention
leaves older backups permanently undecryptable. Furthermore, the problem stays invisible until
someone attempts a restore from those backups.

**Mitigation.** Register the backup encryption keys with a documented rotation cadence that accounts
for the longest retention period of any backup copy they encrypt. Additionally, retain superseded
key versions for the life of the backups that depend on them.

- Track which key version encrypted each backup generation, and retain, rather than destroy, a
  superseded key version until every backup it encrypted has passed its retention period.
- Where the backup platform supports envelope encryption, with a rotating data-encryption key under
  a stable key-encryption key, prefer that pattern, so that key rotation does not require
  re-encrypting or invalidating existing backups.

**Detection logic.** List the backup encryption keys, their rotation cadence, and the retention
period of the backups each one encrypts. Then, restore the oldest retained backup to confirm that
the key version that encrypted it is still available.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at Low. Impact then steps on
the asset's confidentiality rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any asset whose documented key rotation cadence does not explicitly account for its backup retention
period, or that has no documented cadence at all.

**False positives.** Either (1) backup encryption key rotation is documented and confirmed to retain
superseded key versions for the life of every backup they encrypted, or (2) the backup platform uses
envelope encryption, which decouples key rotation from the decryptability of existing backups.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html

**References.** NIST SP 800-53 SC-12 (Cryptographic Key Establishment and Management); NIST SP
800-57 Part 1 (Key Management — General); NIST SP 800-53 CP-9 (System Backup)

### Backup Immutability Not Enforced

*`backup-immutability-not-enforced`. Custom rule. STRIDE tampering. CWE-284.*

**Description.** The backup store uses a retention lock that a sufficiently privileged account can
shorten or remove. In other words, it is not a compliance-mode lock, which no account can alter
before the retention period expires.

**Impact.** If this risk remains unmitigated, a privileged account, including one obtained by an
attacker, can delete backups within the stated retention window.

**Mitigation.** Enable a compliance-mode (not governance-mode) immutability lock on the backup
store, and verify that no account can reverse it for the duration of the retention period.

- Enable immutable backup storage in compliance mode, so that no account, including the backup
  vault's own owner, can shorten retention or delete backups before they expire. For example, in
  Azure Backup, the vault immutability setting "immutable and cannot be reverted" must be locked,
  not merely enabled.
- Verify this by attempting to disable the lock with a fully privileged test account in a
  non-production vault, and confirm that the platform refuses the operation.

**Detection logic.** Review the lock mode and retention period configured on the backup store, and
confirm that the lock is in compliance mode. Then, attempt to delete or shorten the retention of a
test backup with the most privileged account available.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Critical
for any asset whose backup store has an immutability lock that any account, including the store's
own administrators, can disable or shorten.

**False positives.** The backup store's immutability lock is confirmed to be in compliance mode,
meaning no account, including the vault's own owner, can reverse it during the retention period.
Additionally, this is verified by a test of the lock itself, rather than by policy documentation
alone.

**Cheat sheet.** https://www.cisa.gov/stopransomware/ransomware-guide

**References.** NIST SP 800-53 CP-9 (System Backup); NIST SP 800-53 SI-4(24) (Indicators of
Compromise); CISA Ransomware Guide (Immutable Backup Storage)

### Backup Integrity and Recovery Assurance Gap

*`backup-integrity-recovery-gap`. Custom rule. STRIDE tampering. CWE-693.*

**Description.** The asset is flagged as requiring backup for DR and COOP. However, the backups'
integrity, encryption, access control, and recovery testing have not been verified.

**Impact.** If this risk remains unmitigated, a ransomware attack or an infrastructure failure can
result in permanent data loss, because the backups' actual recoverability was never confirmed.

**Mitigation.** Verify the backups' encryption, access isolation, and geographic separation, and
conduct a documented recovery test against the defined RTO and RPO targets.

- Encrypt all backups at rest with FIPS-validated cryptography, and store the keys separately from
  the backup data (for example, Azure Backup with a CMK in Key Vault).
- Store backups in a geographically separate Azure region, in a storage account that only the backup
  service principal can access, and not the application workload identities.
- Implement immutable backup storage (Azure Backup soft delete with a lock) to prevent deletion by
  ransomware.
- Conduct and document a full recovery test at least annually, validating the actual RTO and RPO
  against the documented targets.
- Alert on backup job failures within one hour.

**Detection logic.** Monitor the Azure Backup job status, and alert on any job failure within the
defined backup window. Additionally, audit the backup storage account's access policies to verify
that no production workload identity has write access. Finally, schedule annual recovery test
exercises, and track their completion in the POA&M.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Low. Impact then steps on
the asset's integrity rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
an asset that stores CUI, where the backup procedures have never been tested, or where the backup
storage is co-located with or accessible from the primary environment.

**False positives.** The backups' encryption, geographic separation, access isolation, and recovery
testing are all documented in the COOP plan, and they have been validated within the current ATO
period.

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html

**References.** NIST SP 800-53 CP-9 (System Backup); NIST SP 800-53 CP-10 (System Recovery and
Reconstitution); DoD COOP requirements; Azure Backup security baseline

### Recovery Objective Definition Gap

*`recovery-objective-definition-gap`. Custom rule. STRIDE denial of service. CWE-1059.*

**Description.** This asset has no documented RTO and RPO derived from its criticality tier, or its
declared figures have never been validated against an actual restore test.

**Impact.** If this risk remains unmitigated, an actual incident reveals the asset's true recovery
time and data-loss window for the first time, when the gap can no longer be closed quietly.

**Mitigation.** Document an RTO and an RPO for this asset, derived from its criticality tier, and
validate both figures against the result of an actual restore test.

- Assign an RTO and an RPO to this asset based on its criticality tier (the model's
  mission_criticality and the asset's own availability rating), and document them in the COOP plan.
- Validate both figures against the measured duration and data-loss window of an actual restore
  test, not an estimate.
- If the test result exceeds a documented target, revise the target, rather than leaving on record a
  target that the asset has never actually met.

**Detection logic.** Ask for the documented RTO and RPO of this asset and for the criticality tier
they derive from. Then, compare both figures with the measured duration and data loss of the last
restore test.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's availability rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is Medium.
However, it rises to High for an asset in a mission-essential or mission-critical system with no
validated RTO and RPO.

**False positives.** An RTO and an RPO are documented for this asset, and they have been validated
against the measured result of an actual restore test within the current ATO period.

**Cheat sheet.** https://www.cisa.gov/stopransomware/ransomware-guide

**References.** NIST SP 800-53 CP-2 (Contingency Plan); NIST SP 800-53 CP-10 (System Recovery and
Reconstitution); DoD COOP requirements

### Unsupported or SaaS Service Backup Gap

*`unsupported-saas-backup-gap`. Custom rule. STRIDE denial of service. CWE-693.*

**Description.** This asset is a SaaS tenant or a vendor-hosted service that the enterprise backup
platform cannot enroll, and no export job routes its data into enterprise-controlled storage.

**Impact.** If this risk remains unmitigated, the asset has no recovery path at all if the vendor
tenant is deleted, compromised, or becomes unavailable.

**Mitigation.** Configure a native export mechanism, or a purpose-built export job, that routes this
asset's data into enterprise-controlled backup storage on a recurring schedule, independent of the
vendor's own in-tenant retention.

- Identify whether the vendor or SaaS platform provides a native data-export API or a scheduled
  export feature. If it does, route that export into enterprise-controlled storage under the same
  immutability and access-isolation controls as other backups. If it does not, build a
  purpose-written export job against the vendor's API.
- Do not accept the vendor's own in-tenant retention, recycle bin, or version history as satisfying
  this control, since it remains inside the vendor's control plane and does not survive a compromise
  or deletion of the tenant.

**Detection logic.** Confirm whether the enterprise backup platform can enroll this service. Where
it cannot, review the export job that copies its data into enterprise-controlled storage, and
restore a sample from that copy.

**Risk assessment.** Likelihood starts at Unlikely, and impact starts at High. Impact then steps on
the asset's availability rating, moving one level up at Confidential/Critical or above and one level
down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any SaaS or vendor-hosted asset with no independent, enterprise-controlled backup export configured.

**False positives.** Dispose of a confirmed-compliant asset through risk_tracking, logging it as
mitigated once it is confirmed that a native or purpose-built export job routes its data into
enterprise-controlled backup storage on a recurring schedule, independent of the vendor's own
in-tenant retention.

**Cheat sheet.** https://www.cisa.gov/stopransomware/ransomware-guide

**References.** NIST SP 800-53 CP-9 (System Backup); NIST SP 800-53 SA-9 (External System Services)

### Untested Restoration Procedure

*`untested-restoration-procedure`. Custom rule. STRIDE denial of service. CWE-1059.*

**Description.** Backups for this asset pass integrity checks. However, no one has actually
performed a restoration using only the written procedure, rather than institutional knowledge.

**Impact.** If this risk remains unmitigated, an incomplete or outdated restoration procedure is
discovered during an actual incident, which is the worst possible time to discover it.

**Mitigation.** Perform a full restoration of this asset from a real stored backup on a recurring
schedule, using only the written restoration procedure.

- Conduct a restoration exercise at least annually, and more often in mission-essential and
  mission-critical systems.
- In the exercise, a person other than the backup job's original author follows the documented
  restoration procedure to restore a real stored backup into an isolated environment, and then
  validates that the restored system actually functions.
- Update the written procedure with anything that the exercise revealed to be missing, undocumented,
  or dependent on tribal knowledge.

**Detection logic.** Ask for the record of the last full restoration of this asset from a stored
backup, and check its date, its result, and whether the written procedure alone was used. A
restoration older than the defined cadence counts as untested.

**Risk assessment.** Likelihood starts at Possible, and impact starts at Medium. Impact then steps
on the asset's availability rating, moving one level up at Confidential/Critical or above and one
level down at Internal/Operational or below. Additionally, likelihood moves with the asset's
attractiveness and internet reachability. Once the condition is confirmed, the finding is High for
any asset in a mission-essential or mission-critical system whose restoration procedure has not been
exercised, by someone other than its author, within the current ATO period.

**False positives.** A full restoration exercise, using only the written procedure and performed by
someone other than the procedure's author, has been completed successfully within the current ATO
period.

**Cheat sheet.** https://www.cisa.gov/stopransomware/ransomware-guide

**References.** NIST SP 800-53 CP-4 (Contingency Plan Testing); NIST SP 800-53 CP-9 (System Backup)

## Governance

### EOL Component in ATO Boundary

*`eol-component-ato-boundary`. Custom rule. STRIDE elevation of privilege. CWE-1104.*

**Description.** A software component within the ATO boundary has reached end of life, and its
vendor no longer provides security patches for it.

**Impact.** If this risk remains unmitigated, the component accumulates unpatched CVEs indefinitely.
Thus, any newly discovered vulnerability in it is effectively a zero-day for as long as it remains
in the boundary.

**Mitigation.** Ensure that a formal AO risk acceptance is on file, and that a remediation timeline
is documented in the POA&M.

- Establish an immediate upgrade path to a supported version.
- If an upgrade is not immediately feasible, implement four compensating controls: (1)
  network-isolate the EOL component to the minimum required connectivity, (2) deploy WAF or RASP
  protections in front of it, (3) raise the fidelity of monitoring for exploitation indicators, and
  (4) document the risk acceptance with a hard deadline in the POA&M.
- If an upgrade is infeasible within the POA&M window, remove the component from the ATO boundary
  through an architecture change.

**Detection logic.** Integrate SCA tooling (for example, OWASP Dependency-Check, Grype, or Snyk)
with EOL version database checks into the CI/CD pipeline. Additionally, subscribe to vendor EOL
announcement feeds and NVD CVE notifications for every component in the SBOM. Finally, query Azure
Advisor and Microsoft Defender for Cloud for EOL runtime and OS version alerts.

**Risk assessment.** Likelihood starts at Likely, and impact starts at Medium. Impact then steps on
the highest of the asset's confidentiality, integrity, and availability ratings, moving one level up
at Confidential/Critical or above and one level down at Internal/Operational or below. Additionally,
likelihood moves with the asset's attractiveness and internet reachability. Once the condition is
confirmed, the finding is High. However, it rises to Critical if the EOL component has active CVEs
with public exploits and is internet-accessible or handles CUI directly.

**False positives.** None, since this is an explicit policy exception, and an AO risk acceptance
must be on file.

**ASVS.** V15 - Secure Coding and Architecture

**Cheat sheet.** https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html

**References.** DISA Application Security and Development STIG; NIST SP 800-53 SI-2 (Flaw
Remediation); NIST SP 800-218 (SSDF 1.1) PW.4, RV.2; DoD RMF Process Guide
