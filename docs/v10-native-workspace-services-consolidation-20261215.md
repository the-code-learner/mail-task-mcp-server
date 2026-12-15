# Consolidated v10 native workspace and service candidate (2026-12-15)

Supersedes independent validation branches of #582 and #587–590 for
the next canonical integration. Already merged #583–586 remain unchanged.
No release, live migration or deployment is authorized.

Combine the previously reviewed workspace changes with the native
fresh ninth database, progressive SDK projections, Knowledge history/
restore/export and Tasks calendar/history/preview. The only overlapping
file is the OCI workflow trigger list: retain both sets of paths and
trigger also on the migration probe and inventory tests.

The full OCI runs for #587–589 failed at the synthetic migration
rehearsal before executing its test suite: the explicitly pinned module
inventory expected 23 tests but #585 expanded it to 27. Update the exact
module count and total floor from 70 to 74, without weakening test
ownership, exact counts, no-skip or failfast checks. This includes the
four new ninth-store native backup, absence, invalid schema and unknown
plugin/key refusal regressions. Dedicated native SDK workflows passed
but are not a substitute for full OCI validation.

The cumulative candidate must pass the full isolated OCI, including all
74 migration tests and existing signed fresh/upgrade regressions.
Do not claim original ninth-store upgrade generation integration, shared
resource activation, Mail provider operations, complete WebGUI panels,
plugin UI execution or complete product parity from these changes.
Once this exact cumulative tree passes and merges, retire the superseded
drafts with a link to the canonical merge.
