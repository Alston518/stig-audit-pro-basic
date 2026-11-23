# STIG Audit Basic and SteelCloud ConfigOS

23 November 2026 | Cisco switch assessment and enterprise compliance operations

## Buying decision

For a network team that must deliver reviewable Layer 2 and Network Device Management (NDM) checklists for Catalyst switches under read-only access, Basic has a directly inspectable workflow. An operator selects the building and devices, collects approved show output, reviews findings, and exports protected reports. For a security organization responsible for continuously enforcing baselines on Windows and Linux, handling deviations and feeding enterprise reporting, ConfigOS MPO has the stronger documented fit. An organization using MPO for endpoints could still evaluate Basic for its switch team.

SteelCloud explicitly included Cisco network devices in its 2022 product literature. Its MPO 2025.1 sheet identifies Windows and Linux Shield agents. Neither source identifies the current Cisco collection mechanism, supported IOS XE switch benchmark revisions, or a per-rule coverage matrix. A buyer should request a current Cisco demonstration before concluding that either product has better switch coverage. [SteelCloud Cisco statement, p. 4](https://www.steelcloud.com/wp-content/uploads/ZeroTrustWPaper4.13.22-OL-2022.pdf) · [MPO 2025.1 data sheet](https://www.steelcloud.com/wp-content/uploads/ConfigOS-MPO-2025.1-DataSht-12.18.25OL-PP.pdf)

## Basic build examined

The [release README](https://github.com/Alston518/stig-audit-pro-basic/blob/6d864fc1fb7ff734615039f33d988359f7416fcf/README.md) identifies `STIG_Audit_Basic_2026-11-10-GOLDEN.zip` with SHA-256 `9e8ecb2d883eba70c9dc0a2674faa58ba1f0d71a2a684ee71cce3bfbe62d81f`. This review used branch source at `6d864fc1fb7ff734615039f33d988359f7416fcf`. The release record reports 386 tests passed, one skipped, packaged application smoke checks, and live IOS and IOS XE scans. This research did not independently execute the ZIP or ConfigOS. Test-suite results and successful connections provide different evidence from per-finding accuracy.

| Golden check pack | Definitions | Flagged automated | Flagged manual | Revision recorded in pack |
|---|---:|---:|---:|---|
| [IOS XE L2](https://github.com/Alston518/stig-audit-pro-basic/blob/6d864fc1fb7ff734615039f33d988359f7416fcf/data/checks/iosxe_l2.yaml) | 22 | 21 | 1 | R2, July 2025 |
| [IOS XE NDM](https://github.com/Alston518/stig-audit-pro-basic/blob/6d864fc1fb7ff734615039f33d988359f7416fcf/data/checks/iosxe_ndm.yaml) | 42 | 37 | 5 | R6, April 2026 |
| [IOS L2](https://github.com/Alston518/stig-audit-pro-basic/blob/6d864fc1fb7ff734615039f33d988359f7416fcf/data/checks/ios_l2.yaml) | 22 | 22 | 0 | V3R2, starter |
| [IOS NDM](https://github.com/Alston518/stig-audit-pro-basic/blob/6d864fc1fb7ff734615039f33d988359f7416fcf/data/checks/ios_ndm.yaml) | 35 | 32 | 3 | V3R8, starter |

Counts reflect finding definitions and their automation flags in this snapshot. IOS XE has 58 automated definitions out of 64 included. The denominator for a claim of full benchmark coverage would be every applicable finding in the corresponding DISA release. Both classic IOS packs explicitly await finding-by-finding validation.

One meaningful behavior is visible in the source. The IOS XE NDM pack contains site-specific text for V-220566 (configuration backups) and V-220567 (certificate policy). Both use the manual-review check type. The evaluator returns **Not Reviewed** before testing pass/fail conditions. A switch scan alone therefore does not award credit for an external backup or decide certificate applicability. The distinction matters when reusing a profile at a different customer site. [NDM definitions](https://github.com/Alston518/stig-audit-pro-basic/blob/6d864fc1fb7ff734615039f33d988359f7416fcf/data/checks/iosxe_ndm.yaml) · [Evaluation logic](https://github.com/Alston518/stig-audit-pro-basic/blob/6d864fc1fb7ff734615039f33d988359f7416fcf/stig_audit_pro/core/check_engine.py)

## Operational comparison

| Buyer requirement | STIG Audit Basic golden build | SteelCloud published capability |
|---|---|---|
| Collect switch evidence | Read-only SSH, approved show commands, host-key review, site profiles and reusable inventories. For example, V-220649 evaluates physical access ports and profile-defined RADIUS servers. | Cisco equipment explicitly named historically. Request the current edition, connector, privileges, command list and IOS XE benchmark revisions. |
| Operate disconnected | Windows desktop, local vault and signed license verified offline. One selected device per free run. A licensed batch can use multiple devices. | MPO supports disconnected deployments. Shield can continue scheduled work offline and synchronize with Commander on reconnection. |
| Hand evidence to an assessor | Per-device TXT and CKL, encrypted PDF/HTML/CSV run summaries, and an encrypted manifest recording operator, version, STIG release, time and report hashes. Readable export is explicit. Golden Basic documents CKL output. | MPO documents CKL and CKLB, JSON, and ASR/ARF outputs. Results templates combine manual entries, waivers and machine results. SteelCloud describes exports for eMASS and SIEM workflows. |
| Manage change | Read-only scans can be repeated after a network engineer completes an approved change. The two runs can support a before-and-after review. | Forge supports versioned baselines, approvals and exceptions. Commander schedules endpoint scans and remediation. Rollback history supports reversal of prior endpoint changes. Applicability to a particular switch requires confirmation. |
| Deploy and support | Desktop installation, no central Commander prerequisite, offline batch entitlement. The documented golden executable is unsigned. Package hashes provide integrity checking, while publisher identity needs separate verification. | Central Commander and managed agents for supported endpoints. The 2025.1 sheet specifies Windows Server for Commander and recommends an external database above 500 endpoints. SteelCloud lists federal purchasing channels. |

Sources for the table: [Basic release and evidence handling](https://github.com/Alston518/stig-audit-pro-basic/blob/6d864fc1fb7ff734615039f33d988359f7416fcf/README.md) · [Basic licensing](https://github.com/Alston518/stig-audit-pro-basic/blob/6d864fc1fb7ff734615039f33d988359f7416fcf/docs/03_Basic_Licensing.md) · [MPO architecture and outputs](https://www.steelcloud.com/wp-content/uploads/ConfigOS-MPO-2025.1-DataSht-12.18.25OL-PP.pdf) · [Forge governance](https://www.steelcloud.com/configos-mpo/) · [Rollback operations](https://www.steelcloud.com/wp-content/uploads/ConfigOS_MPO_ConOps_Guide.pdf) · [eMASS workflow](https://www.steelcloud.com/video-emass-reimagine-rmf-accreditation-through-emass-automation/)

## Cost and procurement

SteelCloud lists GSA contract GS-35F-270DA and reseller channels. The February 2026 schedule directs buyers to GSA Advantage for item prices. No comparable Cisco switch SKU or current quote was established in this review. Windows or Linux per-endpoint prices cannot establish a Cisco fleet price. For a 150-switch comparison, request the Cisco module, device entitlement, required platform, deployment labor, annual support and content updates as separate line items. Price Basic against the same number of sites, installations and devices per run. A site that already owns ConfigOS should compare its incremental cost to add Cisco assessments. [GSA schedule](https://www.gsaadvantage.gov/ref_text/GS35F270DA/GS35F270DA_Steelcloud_Schedule_Mod_30.pdf) · [SteelCloud purchasing](https://www.steelcloud.com/howtobuy/)

## A repeatable head-to-head demonstration

1. Agree on an IOS XE model, software version, DISA release, site variables and read-only account. Have an assessor establish expected results independently. Record each tool's edition and content revision.
2. Score identical cases covering a trunk carrying VLAN 1, an access port missing an expected control, a site-specific management session limit, a missing command output, and the external backup and certificate-policy manual checks. Include compliant and noncompliant examples plus incomplete evidence.
3. Count correct findings, false passes, false opens, unsupported rules and items correctly deferred. Require a reviewer to identify the affected interface or management setting from each result. Record any manual correction needed before handoff.
4. Open the delivered checklist in the buyer's STIG Viewer version. Verify asset identity, benchmark revision, finding IDs, status and evidence survive import. Time device onboarding, collection, review and export separately. Repeat after one authorized change to test reproducibility.
5. Compare total annual cost and assessor minutes per accepted checklist. Report fleet run time separately from finding accuracy. For an enterprise enforcement purchase, run a separate supported-endpoint demonstration of policy approval, scheduled remediation, rollback and evidence export.

## Product priorities

The strongest next investment for Basic is a published per-finding coverage matrix backed by paired fixtures, including insufficient-evidence cases and evidence from representative IOS hardware. Next, demonstrate the packaged executable's checklist interchange against the buyer's requested CKL or CKLB format and document the result. Code signing addresses a separate deployment hurdle for buyers validating publisher identity. These improvements strengthen the Cisco audit workflow without requiring a new endpoint-management platform.
