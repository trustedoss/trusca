---
title: Company-wide DevSecOps view
description: See which security checks run in every project you can see, how far each project has come, what failed recently, and the ISO/IEC 18974 records across the organization.
---

# Company-wide DevSecOps view

The **DevSecOps** page shows the six security checks (secret detection, SAST,
SCA, container, IaC and DAST) across every project you can see, grouped by team.
Open it from **Portfolio > DevSecOps** in the sidebar, under **Projects**. It
has two views: **Overview** and **ISO/IEC 18974 evidence**. Archived projects
are not counted.

The state of each check comes from the same records as a project's
[DevSecOps tab](./devsecops.md). Pass and failure are the values CI reported.

<!-- docs-uat: id=devsecops-overview-in-nav kind=ui harness=devsecopsOverviewInNav tier=nightly -->
- The sidebar entry opens the overview and is marked as the current page.

## Summary cards {#summary}

| Card | What it counts |
|------|----------------|
| Check coverage | Cells that are Applied or Stale, out of the cells not declared not applicable. The note says how many not applicable cells were left out. |
| Projects at level 3 or above | Projects that reached maturity level 3. Level 4 has no rule yet. |
| Cells with no runs | Project and check pairs that never received a run. Their state is unknown; they are not zero results. |
| Failures | Failed runs in the period chosen in the failure list. The note counts the cells whose last run failed. |

The cards always count every project, also when the matrix below is cut short.

## Checks by project {#matrix}

Each row is a project, each column a check. A cell shows the check's state with
an icon and a label, so the state can be read without colour:

| State | Meaning |
|-------|---------|
| Applied | A completed run arrived within the applied period (30 days by default). |
| Stale | There was such a run, but the last one is older than the period. Stale still counts toward maturity. |
| Last run failed | The most recent run failed processing or the tool did not finish, and nothing succeeded after it. |
| No runs | Nothing has arrived for this check. |
| Not applicable | A team admin declared that the check does not apply, with a reason. |

The **Maturity** column shows the project's level, and how many checks were
declared not applicable on the way there. **Last success** is the newest
successful run of any check. Select a project name to open its DevSecOps tab.

The filters above the table narrow the rows by project name, team, maturity
level, and a check state that at least one cell of the row has.

### When the matrix is cut short {#truncation}

The matrix shows at most 50 teams and 500 projects, lowest maturity first. When
it leaves some out, a notice above the table says how many teams and projects it
shows out of how many, and a team row cut short says so beside its name. The
cards and panels still count every project.

## Maturity distribution {#maturity}

The panel counts projects per level. Level 3 needs secret detection, SCA, SAST,
container and IaC applied; DAST is shown but not required. Level 3 is listed
twice: projects that run every required check, and projects that reached it
with a check declared not applicable. A project that declared SAST, container
and IaC not applicable reaches level 3 on secret detection and SCA alone, so the
two are kept apart.

<!-- docs-uat: id=devsecops-overview-level3-split kind=ui harness=devsecopsLevelThreeSplit tier=nightly -->
- The distribution lists level 3 with and without not applicable declarations.

## Recent failures {#failures}

The list shows the newest 20 failed runs of the last 7 or 30 days. A run is
listed when processing failed, when the tool reported that it did not finish,
or when CI reported the job as failed (usually because the tool found
something). Each entry names the check, the project, the tool, the trigger, the
branch and the critical and high counts. Select the project to open its
DevSecOps tab. When more runs failed than the list holds, it says how many.

<!-- docs-uat: id=devsecops-overview-days-30 kind=api auth=admin url=/v1/dashboard/devsecops?days=30 expect=status:200 tier=nightly -->
- The 30 day period is accepted.

## ISO/IEC 18974 evidence {#evidence}

The overview's last panel counts the ISO/IEC 18974 items by evidence state.
**View evidence by item** opens the **ISO/IEC 18974 evidence** view, which lists
each item with its state, how many projects have the records, and the
organization documents to prepare outside the portal.

A notice at the top says that this is not a certification or conformance
assessment. The view lists records the portal keeps; it does not judge whether
a requirement is met.

| State | Across projects |
|-------|-----------------|
| Recorded | Every project has the records. |
| Partly recorded | Some projects have some of the records. |
| None | No project has any of the records. |
| Out of scope | The item is met with organization documents. The view names the Trusted OSS agent that drafts each one and the file it writes. |

Which records count for each item is listed in the
[admin guide](../admin-guide/security-check-uploads.md#company-wide).

Below the items, checks that count toward no item are listed in two groups.
SAST, IaC and DAST are hardening **beyond the standard**. Secret detection has
**no linked item in the Trusted OSS mapping**. Each check shows how many
projects apply it.

<!-- docs-uat: id=devsecops-evidence-notice kind=ui harness=devsecopsEvidenceNotice tier=nightly -->
- The evidence view shows the not-a-certification notice and lists secret detection apart from the checks beyond the standard.

The same items for one project are on the project's DevSecOps tab, under
[Evidence](./devsecops.md#evidence-view).
