# Symaira product and execution boundaries

**Contract ID: PB-2026-09-09. Revision: 12 (the name Symaira, the command `symaira` and its directories move to the new Symaira; the revision 11 product becomes Symaira Legacy, 2026-12-18). Status: accepted architecture; section 10 is an accepted target whose implementation is staged and not yet released; Browse, Operate and Scope source/consumer cutover completed 2026-09-13; release-distribution migration remains pending.**

This decision governs product ownership, optional modules, credential UI, distribution and migration gates. Browse, Operate and Scope sources are now in Brain; `symaira-browse` is archived and Cockpit is tune-only. No signed Brain-built module release artifact, package-manager replacement or Vault-management-UI retirement is claimed by this revision. Existing tagged artifacts remain supported migration inputs until their explicit release cutovers.

The canonical workspace text is `docs/product-boundaries.md`. Repository-local copies of this contract are identical, versioned snapshots for standalone checkouts. Change the canonical contract deliberately, then update all snapshots together and verify byte equality; do not maintain independent variants. Product-specific implementation instructions remain in their owning repositories. This document does not move domain ownership into CoreKit.

## 1. Product ownership

| Owner | Owns | Does not own |
|---|---|---|
| **Symaira Desktop** (`symdesk`) | Documents, notes, document retrieval, ingest/OCR, meeting artifacts, voice input into the focused application through the Desktop app on macOS and the Desktop keyboard extension on iOS, contacts, PDF output and project journals; human knowledge-work UI plus CLI/MCP/API | A universal tool launcher, a duplicate agent-memory store, credential cryptography or Mac hardware control |
| **Symaira Brain** (`symbrain`) | Portable agent context, memory/entities, skills, harness profiles/inventory, exposure control, audit and the separate guard layer; human administration UI and CLI; optional Browse, Operate and Scope modules | Document ownership, an autonomous replacement for every harness, compulsory system-wide mediation or credential master-key storage |
| **Symaira Cockpit** (`symcockpit`) | Mac hardware, system state and system maintenance: thermals, power, display, sensors/HUD and process/resource monitoring (formerly Tune); storage health and maintenance (SMART, speed test, space analysis, cleanup, duplicates, app uninstall); audio and MIDI devices including per-app volume; Bluetooth devices; human input enhancements; Finder integration (Quick Look, context actions); a human-only clipboard history | Long-term ownership of Operate, Scope or harness-configuration inventory; window control or synthetic input for agents; ports, containers and daemons; PDF output |
| **Symaira Vault** (`symvault`) | Independently usable credential CLI/service, encryption/storage, unlock, authorization, grants, credential execution and recovery | A separate long-term general-purpose management app or a dependency on Brain to use credentials |
| **Symaira EraseMe** (`symeraseme`) | Privacy/data-broker removal workflows and their user interface | Generic agent context or machine management |
| **Symaira Fritz** (`symfritz`) | FRITZ!Box/network-device administration | Generic agent context or a mandatory Brain dependency |
| **Symaira Media** (`symmedia`) | Self-hosted media platform any household can run: acquisition, library, streaming server, web administration, accounts and invitations, CLI/MCP; App Store client apps for iOS, iPadOS, macOS and tvOS; absorbs Symaira Watch (`symaira-watch`) | Documents, agent memory, credential master-key storage, hosted content, bundled indexer or source lists |
| **Symaira** (`symaira`) | Intents, checks, cases, evidence, decisions, permissions and the protocol of a tenant (household or business); one responsible instance per tenant with devices as windows; human apps on macOS, iOS and web plus CLI and MCP | Document ownership (until its stages 3 to 6 decide otherwise), credential cryptography or master-key storage of the credential service, Mac hardware control |
| **Symaira Legacy** (`symaira-legacy`) | The unified Desktop and Brain product of section 10 under revision 11 until its data migration into Symaira | New product scope; its documents, retrieval and memory become building blocks of Symaira by later decision |

Desktop and Brain are the two primary products until the unification in section 10 completes; the target is one primary product named Symaira Desktop. Cockpit, EraseMe, Fritz and Media remain specialized products. Browse, Operate and Scope are optional Brain capabilities, not additional primary products. Vault remains an independently distributable technical service/CLI; its normal graphical management experience belongs to Brain. CoreKit, including its Swift AppKit package, is an infrastructure library, not a user-facing application.

A human-facing UI and an agent-facing API may coexist in any product. Data ownership follows the domain, not the caller. Desktop remains usable without Brain; Brain remains usable without Desktop, Browse, Operate, Scope or Vault.

## 2. Browse, Operate and Scope belong to Brain

**Revision 8 changes the delivery model, not the ownership.** Browse, Operate and Scope are built-in capabilities that ship with every release on the platforms that support them (section 10). Where this section says optional, it now describes activation and permission: a capability stays off, starts no worker and holds no permission until the user enables it. It no longer describes a separately selectable installation.

**Browse remains actively developed.** Its source ownership is now the optional web module at `symaira-brain/browse/`; `symaira-browse` was archived after accepted Brain source, direct-consumer, lifecycle and managed-installation checks. Static fetch, browser engines, sessions, human handoff, extraction and automation retain explicit internal boundaries. Do not retire Browse merely because a harness includes browser tools.

**Operate is retained as an optional Brain module.** Its source ownership moved from Cockpit to `symaira-brain/operate/`. This decision supersedes the earlier proposal to discontinue Operate's generic driver development. It does not require replacing its implementation with Cua Driver, nor forbid a later evidence-backed backend adapter. External computer-use tools remain valid alternatives; no mandatory Hermes or Cua dependency is introduced.

**Scope is retained as an optional Brain module.** Its source ownership moved from Cockpit to `symaira-brain/scope/`, covering ports, containers, daemons, local service health and machine diagnostics. Brain owns its administration UI and CLI/MCP exposure. Enabling Scope must not automatically enable Operate, Browse, hardware control or privileged writes. OS-specific probes run behind bounded platform adapters/helpers; Scope-disabled Brain starts no probes, watchers or diagnostics workers. Separate read-only inventory from state-changing actions, require explicit capabilities for the latter, and redact credentials and sensitive process arguments. Do not make macOS tooling a prerequisite for the portable Brain core. Direct documented diagnostics access remains usable without Brain memory or an agent profile.

Optional means independently selectable, installable where appropriate, disabled without starting its workers, and permission-scoped. Browser automation runs in a worker with its own session lifecycle; native desktop automation runs in an OS-specific helper with its own permission identity. Neither native automation frameworks nor a browser runtime become prerequisites for the portable Brain core. Unsupported platforms report the capability as unavailable without breaking context, skills or profiles.

Direct non-agent consumers, including Desktop web clipping, call documented `symbrowse`, `symoperate` and `symscope` worker/CLI/MCP surfaces built from Brain-owned sources; they do not require Brain memory, the gateway or an agent profile. `symbrain setup --from-source … --modules …` is the verified managed source-installation route. Cockpit source aliases `symcockpit operate` and `symcockpit scope` were removed with the tune-only cutover; historical released artifacts remain migration inputs only. No signed Brain-side replacement artifact is established by this contract.

Do not duplicate policy hops or create a loop between a module, Brain's gateway and guard. Each supported route declares its controlling policy layer and failure behavior. Governance only covers calls on that route; it is not an OS sandbox against a harness with independent shell/network access.

## 3. Credential service and Brain management UI

Keep `symaira-vault` as the independently testable/releasable credential-service repository. Preserve the standalone `symvault` CLI and its documented API/MCP surfaces; users who only need credentials do not install Brain. Existing TUI/editor integrations are not removed by this UI consolidation decision.

Brain GUI and CLI become the normal integrated entrypoints for credential management. The management UI belongs to Brain and talks to the separate credential service; do not copy the crypto/store into Brain or CoreKit. Human management capabilities must not automatically appear in an agent's MCP profile. Service-side authorization remains authoritative regardless of whether a request came from Brain GUI, Brain CLI or a direct client.

**The separate Vault management GUI is retired only after replacement is verified.** Until then it remains supported transitional functionality; no release asset, cask, app target or signing identity is removed just because this document exists. Freeze duplicate GUI expansion and implement new shared management work toward Brain; retain security, compatibility and usability fixes needed by existing users during the transition.

The retirement gate inventories and verifies the actual existing workflows: initialization/unlock/relock, search and metadata, create/edit/delete, generation, intentional reveal/copy with expiry, import/review where exposed, TOTP, grants/approval, errors, backup/export and recovery. Unsupported or out-of-scope capabilities must be explicitly accounted for rather than silently dropped. Reuse existing UI concepts/code where appropriate, but do not put credential-domain views in AppKit merely to bridge the move.

A secure unlock/input dialog, biometric helper or approval companion is not a second general management GUI. Keep such minimal trusted UI if required to preserve authorization or avoid sending passphrases through Brain, logs or chat. Default automation returns references, handles or sanitized results; explicit human reveal is short-lived and never copied into memory, telemetry or general audit payloads. Existing value/unseal exceptions must be documented and capability-gated, not described as impossible.

Separate processes are defense-in-depth, not complete isolation against a compromised same-user account. Preserve authorization, scoped grants, authenticated/restricted IPC, OS permissions, revocation, safe logging and threat-model testing. Credential unlock is never a global Symaira unlock. Browser sessions, desktop input permission and credential grants are independent.

## 4. Desktop, Cockpit and data boundaries

Desktop owns original work artifacts; Brain may store explicitly promoted, provenance-bearing context and references, not a second independently editable document source of truth. Define deletion/refresh behavior for derived context. Secret values must not enter either product's general search index or durable memory.

Voice input is a human-initiated input surface owned by Desktop, not an automation capability. On macOS it is hosted in the Desktop app (the former Meet agent was folded into the app, section 10); on iOS, audio capture and recognition run in the Desktop app and the keyboard extension only sends start and stop requests and inserts returned text. It records only while the user holds or has explicitly toggled the dictation control, keeps no audio or text history unless the user enables it, and respects secure text entry. No raw audio crosses an app group. The permissions needed to insert text stay confined to the Desktop app process and the Desktop keyboard extension; the `symdesk` command line, MCP server and HTTP API never hold or use them, and no MCP tool, agent profile or Brain capability may trigger dictation or text insertion. This rule is enforced in code and covered by a test once the separate agent process is gone. Dictation settings live as Markdown in the document vault. Optional post-processing by an external model requires a separate, visible opt-in per destination.

Cockpit remains the independent Mac hardware, system-state and maintenance product (revision 9): thermals, power, display, sensors, HUD and process/resource monitoring; storage health and maintenance; audio, MIDI and Bluetooth devices; human input enhancements; Finder integration; and a clipboard history. Its functionality does not require Brain or the optional Scope module. Destructive maintenance (cleanup, duplicate removal, uninstall, process termination, fan and charge control) runs for agents only as a two-step plan and confirmation. The clipboard history, Finder actions, input enhancements and trackpad haptics are human surfaces: no MCP tool, agent profile or Brain capability may read the clipboard history or trigger them, and `symcockpit serve` never opens the clipboard store. Process and resource monitoring and hardware health are Cockpit; ports, containers, daemons and local service health stay with Scope; window control and synthetic input stay with Operate; PDF compression belongs to Desktop's PDF output. Scope owns ports, containers, daemons, local service health and machine diagnostics in Brain; harness inventory remains Brain-owned, not duplicated. Neither Scope nor Operate transfers hardware-control ownership or Cockpit privileged helpers into Brain. Shared facts must use a bounded interface rather than duplicate a domain store.

The sole target product name is **Symaira Cockpit**, with `symcockpit` as CLI and `symaira-cockpit` as repository. Tune/SymTune ceases to be a separate product or visible module name. The redundant `symcockpit tune …` layer is retired toward direct Cockpit commands only through a reviewed command map with collision checks, help/completion/MCP tests and a documented deprecation window. Existing spellings below describe current implementation, not new target commands. Internal `SymTune*` targets, source paths and legacy identifiers are migration work, not a permanent naming exception; preserve compatibility until their consumers are migrated. Do not cosmetically rename shipped helper, signing, Keychain, bundle or data identifiers without an explicit tested migration and rollback.

Keep browser session/profile data and optional activity episodes separate from long-lived agent memory. Observation or action history is opt-in, bounded, redacted and provenance-bearing. Moving code does not authorize screenshots, keylogging, clipboard capture or automatic memory promotion.

## 5. Shared libraries and contracts

CoreKit is the single shared-library repository. It owns shared backend infrastructure (Rust crates), the language-neutral wire fixtures and, since revision 6, the genuinely shared Swift/native foundations formerly kept in the separate `symaira-appkit` repository. That Swift package keeps the name AppKit, lives under `swift/` and is resolved from the CoreKit repository root; Rust crates and Swift products share one tag series, while every consumer still pins its own exact revision or version. The Go-to-Rust transition does not change domain ownership. Read actual manifests for implementation language and supported platforms; do not treat historical Go-only descriptions as perpetual requirements.

A module belongs in a kit only when at least two real consumers need the same semantics and coordination costs are justified. No credential cryptography, document business rules, browser engine, hardware control or agent policy is moved to a kit merely to bypass a product boundary. Product-specific views, models and IPC adapters remain product-owned.

Use immutable dependency pins and explicit compatibility tests. Cross-language schema fixtures have one authoritative source (CoreKit `contracts/`); CoreKit's Rust and Swift tests read it directly and other repositories use verified snapshots. A shared repository tag does not force Rust and Swift consumers to move their pins together. No new shared service, account, billing system or commercial edition is introduced.

## 6. Standalone-first and failure policy

Standalone-first applies to independently delivered products and to the expressly retained credential CLI/service and direct worker contracts. Absorbed internal modules do not need their own application, setup wizard, repository or release pipeline. Internal interfaces and tests remain required.

Repository, product, package, process, permission identity and release boundaries are separate decisions. Sharing a repository does not require sharing an address space. Separate products do not import each other's implementation; shared infrastructure belongs in kits. Internal modules may link in-process only where doing so preserves the specified trust and platform boundaries.

A missing optional feature may degrade visibly. A required authorization, signature, integrity or policy check must fail closed. Never fall back from rejected verification to an unverified binary or silently bypass a configured guard. Retain existing naming, JSON/MCP, secret-reference, data-format and storage contracts unless a separately reviewed migration changes them.

## 7. Onboarding and distribution

Target onboarding: install Brain, choose context/skills and optional web, desktop-control, machine-inventory/diagnostics and credential capabilities, review the exact components and permissions, then connect selected harnesses through an explicit profile. No mandatory manual multi-tool setup for the integrated path.

Reuse existing managed-runtime, discovery and configuration-writing machinery rather than creating another installer or inventory. Detect existing installations and respect their update owner. Never overwrite a Homebrew-managed binary with an app-managed update. Verify publisher/signature/checksum, platform and protocol compatibility before use; checksum alone does not establish publisher trust.

Defaults are least-privilege: no background capture, browser attachment to logged-in profiles, system input permission, credential unlock or write-capable tool exposure merely from installation. Request permissions when enabling the relevant capability, explain their scope and make revocation visible.

Harness changes must be previewable, backed up, idempotent and restricted to selected managed entries; preserve unrelated MCP servers and user content. GUI and CLI configure the same state, not parallel stores. Provide a noninteractive CLI route with explicit flags and useful errors, without requiring native UI for ordinary standalone CLI use. A policy that requires human approval still requires it.

Disabling/uninstalling a module stops its workers and revokes relevant grants; it does not delete credentials, documents, browser profiles or recovery material by default. Updates and rollback preserve data and ownership.

## 8. Cutover gates and non-goals

The completed source/consumer cutover is recorded in §2; a future source refresh or release-distribution migration still requires its own verification and must not be inferred from a documentation-only change.

The 2026-09-13 source/consumer cutover completed the Brain source move, managed local installation, direct-client verification, Browse archival and Cockpit's tune-only source removal. It did not publish or sign replacement packages. Avoid coupling future release/distribution work with unverified backend, protocol, storage or identifier changes.

Before retiring a historical Browse/Cockpit release artifact, creating a signed Brain-built module release, retiring the Tune naming layer, or removing the Vault management app, verify: direct CLI/MCP clients and migration guidance; relevant native GUI replacement; data backup/restore and rollback; worker lifecycle/cancellation; secure-field behavior and permission denial; schema/version handshakes; signed release artifacts and package-manager migration. Action results must distinguish submitted from confirmed.

Specifically test Brain with each optional component absent, Desktop without Brain, direct `symvault` without Brain, direct web-worker access, independent restarts and revocation, and fail-closed behavior when required policy is unavailable. Also verify Scope-disabled Brain starts no probes, Scope works without Operate/Browse, diagnostics retain redaction and permission-denial behavior, direct Brain-managed `symscope` clients work, and Cockpit tuning/HUD work with Brain completely absent.

Do not rename shipped bundle identifiers, Keychain namespaces, `symvault://` references, CLI/MCP names or data directories as a cosmetic side effect. The actual UI retirement needs release notes, existing-install migration, TCC/Keychain/signing checks and an explicit rollback path.

## 9. Supersession

This contract supersedes conflicting product-placement/UI rules in the workspace `repo-konsolidierung.md` (Browse independence, Operate/Scope-in-Cockpit, separate credential-product UI), `desk-brain-vault-merge-design.md` (separate management product), and the earlier architecture consultation (Operate retirement recommendation). It retains Desktop/Brain separation, independent credential execution, independent Cockpit hardware/system tuning, and, until revision 6, separate CoreKit/AppKit repositories.

Brain ADR 0001 remains applicable to controlled MCP forwarding and the distinction between exposure policy and call-time guard enforcement. Its historical state-core-only examples do not prohibit the optional modules accepted here. Existing language-port parity, safety and data contracts remain in force; historical rationale is preserved with supersession notices, not rewritten into fictitious history.

Revision 5 (2026-11-09, Daniel) adds Symaira Media as a specialized product after its approved architecture plan (`symaira-media/docs/`, decisions D04 and D33). `symaira-watch` is absorbed into Media and is archived after Media milestone M4. No other ownership changes.

Revision 6 (2026-11-10, Daniel) merges the `symaira-appkit` repository into `symaira-corekit` with its full history (CoreKit ADR 0006). AppKit's module rules (two genuine consumers, no product-domain views, no third-party dependencies) are unchanged; Swift consumers switch their exact pin from the archived AppKit repository to the CoreKit repository. No other ownership changes.

Revision 7 (2026-11-18, Daniel) adds voice input (push-to-talk dictation into the focused application) to Desktop, hosted in the Meet agent on macOS and in the Desktop app with its keyboard extension on iOS. It is a human input surface, not an Operate capability, and grants agents no insertion rights. No other ownership changes.

Revision 9 (2026-11-20, Daniel) extends Cockpit from tuning to Mac hardware, system state and system maintenance after its approved architecture plan (`symaira-cockpit/docs/plans/2026-11-20-cockpit-2/`, decisions D02 to D05 and D13; ADR 0002 there): storage, audio and MIDI, Bluetooth, human input enhancements, Finder integration and a human-only clipboard history. PDF compression goes to Desktop's PDF output; Automator and Cyberduck replacements are not adopted. Scope keeps ports, containers and daemons, Operate keeps window control. No other ownership changes; no release is implied.

Revision 10 (2026-11-26, Daniel) adds the naming convention in section 11 and records `symeraseme` as the EraseMe command. No ownership changes; no rename of a shipped identifier is implied.

Revision 11 (2026-11-26, Daniel) names the unified primary product of section 10 **Symaira** with the single command `symaira`, which absorbs `symbrain`. Unlike revision 10, this is a deliberate rename of shipped names and identifiers with migration: `symdesk`, `symbrain` and `symroom` stay for exactly one release as hidden aliases with a deprecation notice on stderr and are removed in the following release; bundle identifiers, configuration and data directories and environment variables move to the new name with a one-time migration and a documented way back. The repository `symaira-desktop` becomes `symaira`. No ownership changes.

Revision 12 (2026-12-18, Daniel) gives the name Symaira, the command `symaira`, the Homebrew formula `symaira`, the MCP server name and the directory stem `symaira` to the new Symaira built in the repository `Symaira` (planning baseline 1.0 and architecture baseline 1.0 there). The unified product of revision 11 becomes Symaira Legacy with the command `symaira-legacy`; like revision 11 this is a deliberate rename of shipped names with migration and a documented way back, an exception to section 11 (tracked in symaira-legacy#1626). The bundle identifiers `com.symaira` and `com.symaira.ios` stay with Symaira Legacy until the data migration and then move to Symaira, which ships as `com.symaira.next` until then; the credential service accepts that identifier as a caller. Documents, retrieval and memory of Symaira Legacy become building blocks of Symaira by later decision; until then Symaira Legacy remains authoritative for documents. The credential service remains a separate service; Symaira stores a tenant's master key there and receives no key material of the credential service. Section 10 gates apply unchanged.

Revision 8 (2026-11-18, Daniel) replaces separately installable modules and companion apps with built-in capabilities, folds the Meet agent into the Desktop app and sets the staged unification of Desktop and Brain into one primary product as the target (section 10). The credential service keeps its repository, process and CLI. Where sections 1 to 8 conflict with section 10, section 10 applies; their gates and safety rules remain in force.

## 10. Revision 8: built-in capabilities and one primary product

**Delivery model.** A primary product contains no separately installable module and no companion app. One install, one version and one release carry every capability of the product. A capability that needs an operating-system permission, a browser runtime or a background worker stays off until the user enables it; the permission is requested at that moment and never at installation. On a platform that cannot support a capability it reports itself as unavailable and nothing else breaks.

A process boundary may remain where it serves permission identity, session lifecycle or crash isolation. Such a helper ships inside the product, has no installer, cask, product name or version of its own and is not presented to the user as a separate tool.

**Desktop.** The Meet agent ceases to exist as an application. Meeting recording, its consent and menu-bar controls and voice input are hosted by the Desktop app, which keeps running in the menu bar while one of them is enabled. The project journal is reached as `symdesk room`; `symroom` remains a compatibility name for the same program. No separate meeting or ingest application or binary is shipped.

**Brain.** Browse, Operate and Scope ship in every release for the platforms that support them. The managed download and the per-module installation choice are retired once a release that bundles them is published and verified. `symbrowse`, `symoperate` and `symscope` remain the documented worker names for direct consumers and keep their own processes.

**Unification.** The target is one primary product, named Symaira by revision 11 and Symaira Legacy by revision 12: one macOS app, one iOS app, one repository and one release. The order is fixed:

1. Built-in delivery in Desktop and in Brain.
2. The Brain sources move with their full history into the Desktop repository; one tag produces every artifact.
3. Brain's administration interface becomes an area of the Desktop app, and the separate Brain apps are retired. The credential-management interface of section 3 lands in this app.
4. The Rust cores are joined only where that removes a runtime seam: memory access from Desktop, one MCP entry point, one self-hosted server.

The command names `symdesk` and `symbrain`, MCP tool names, configuration and data directories and the bundle identifiers `com.symaira.desktop` and `com.symaira.desktop.ios` are retained through every step up to the unification release. Revision 11 supersedes this for that release: the command becomes `symaira`, the bundle identifiers become `com.symaira` and `com.symaira.ios` (share and widget extensions below them), and configuration and data directories move with a one-time migration. MCP tool names stay unchanged. The credential service names a caller verified only for the new identifier; builds signed as `com.symaira.desktop` are shown as not authenticated. Revision 11 replaces this retention for the final step: the product ships as Symaira with the command `symaira` under the migration rules of that revision; MCP tool names are retained unless the design of that step decides otherwise with re-sealed recordings.

**Unchanged.** The credential service remains a separate repository, process and independently usable CLI; no master key, credential cryptography or store enters the unified product. Exposure policy still decides what each agent profile may see, now including document tools, and call-time enforcement stays a separate layer behind a module boundary. Documents remain authoritative; promoted context keeps its provenance, deletion and refresh behavior. Cockpit, EraseMe, Fritz, Media and CoreKit are unaffected.

**Conditions.** An app that renders untrusted content may show a credential only after a per-operation approval by the credential service. No agent profile gains dictation, text insertion or a human administration privilege through the unification. Agent-facing areas of the interface appear only when a harness is detected or the user turns them on.

**Gates.** No shipped artifact, install path or application is removed before its replacement is published and verified. Each step needs passing frozen-fixture checks, an upgrade of an existing installation without data loss and a documented way back to the previous release. Archiving a repository and changing a store record remain maintainer decisions.

## 11. Naming

Every Symaira product uses one scheme: product name `Symaira <Name>`, repository `symaira-<name>` and command `sym<stem>`. The stem is the lowercase product name. It is shortened only when the full name is impractical to type; a shortened stem is then used identically for the command, the MCP server name and the configuration and data directory names. The unified primary product is the one exception to the `Symaira <Name>` form: it carries the brand name alone, **Symaira**, with command, MCP server name and directory stem `symaira` (revision 11). `symdesk` is a retired stem kept only as a one-release alias. Products outside section 1 follow the same scheme; naming them does not add them to this contract. Revision 12 moves the brand name and the stem `symaira` to the new Symaira; the revision 11 product carries `symaira-legacy` until its migration.

macOS apps, App Store records, the website and window titles show the full product name. On iOS, iPadOS and tvOS the home-screen name (`CFBundleDisplayName`) is the product word alone, for example `Vault` or `Media`, because the full name is truncated there; the icon carries the brand.

Former product names such as SymDesk, SymBrain or SymTune no longer appear in user-visible text, menus or documentation. Section 8 still governs identifiers: bundle identifiers, Keychain namespaces, target and module names, data directories and shipped command names are not renamed as a cosmetic side effect, and a shipped command is never renamed only to fit this scheme.
