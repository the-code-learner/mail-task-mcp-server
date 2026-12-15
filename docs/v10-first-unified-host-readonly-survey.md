# First unified operator host survey

Run this one diagnostic on the actual Linux Docker host from a reviewed
checkout with existing local Docker access. All paths and sizes below
are placeholders. Use only existing directories, and do not stop v9,
remount, create volumes, expose Docker TCP or change permissions to
make the checks pass.

    python3 operator/v10_host_readonly_survey.py \
      --source /actual/source-root \
      --data /actual/source-root/DATA \
      --code /actual/source-root/CODE \
      --backup /actual/existing/backup-directory \
      --candidate /actual/existing/candidate-directory \
      --minimum-backup-bytes 10737418240 \
      --minimum-candidate-bytes 10737418240 \
      --explicit-readonly-observation

The report combines the existing storage and Docker read-only checks.
It reads no source payloads or container environment, and makes no
host or Docker mutations. It retains directory identities, mountinfo
and namespace observations across both components; if they change,
both reports are discarded. A component refusal is explicit and the
other successful observation remains visible. Docker refusals include
only a fixed diagnostic phase, never raw exception text or API content. Output is redacted JSON
on stdout. Exit 0 means only visible checks passed; 72 means observed
blockers; 71 means a refused/incomplete observation. A running v9 will
normally report blockers. This is diagnostic only, never authorization
to migrate, create a backup, stop writers, or deploy.

The report cannot establish native-process writer absence, global
quiescence, physical disk independence, backup integrity, actual
operator host identity, or readiness for production. The distinct
real-engine CI case creates and removes only disposable synthetic
containers on GitHub Actions to test the GET-only observation.
