#!/usr/bin/env node
/**
 * Syncs interconnected milestone Issue labels (`status:done`, `status:blocked`,
 * `status:in-progress`, `status:ready`) and optionally edits a single pinned
 * Discord #status-board embed message.
 *
 * Zero external dependencies — uses Node 22 native fetch.
 * Never fails PR checks even if Discord webhook secrets are unset.
 */

const GITHUB_API = 'https://api.github.com';
const REPO = process.env.GITHUB_REPOSITORY;
const TOKEN = process.env.GITHUB_TOKEN;
const RAW_WEBHOOK_URL = (process.env.DISCORD_STATUS_WEBHOOK_URL || '').trim();
const MESSAGE_ID = (process.env.DISCORD_STATUS_MESSAGE_ID || '').trim();

if (!REPO || !TOKEN) {
  console.error('Missing GITHUB_REPOSITORY or GITHUB_TOKEN.');
  process.exit(1);
}

const [OWNER, NAME] = REPO.split('/');
const STATUS_LABELS = ['status:done', 'status:ready', 'status:in-progress', 'status:blocked'];
const MEMBERS = [
  { key: 'yug', label: 'Yug (Backend Lead)' },
  { key: 'nisharg', label: 'Nisharg (ML & DPDP)' },
  { key: 'mitansh', label: 'Mitansh (Docker & Prof)' },
  { key: 'samiya', label: 'Samiya (Frontend Edge AI)' },
  { key: 'karan', label: 'Karan (Frontend UI)' },
];

async function gh(path, options = {}) {
  const res = await fetch(`${GITHUB_API}${path}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${TOKEN}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {}),
    },
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`GitHub API ${res.status} ${path}: ${text.slice(0, 300)}`);
  }
  return res.status === 204 ? null : res.json();
}

function parseBlockedBy(body = '') {
  const match = body.match(/^Blocked-By:\s*(.+)$/im);
  if (!match) return [];
  const val = match[1].trim();
  if (/^none$/i.test(val)) return [];
  return [...val.matchAll(/#(\d+)/g)].map((m) => Number(m[1]));
}

function parseMilestone(issue) {
  for (const label of issue.labels) {
    if (/^M[0-3]$/.test(label.name)) return label.name;
  }
  const m = issue.title.match(/\[(M[0-3][a-b]?)\]/i);
  return m ? m[1].toUpperCase() : 'M?';
}

function parseOwners(issue) {
  return issue.labels
    .map((l) => l.name)
    .filter((n) => n.startsWith('owner:'))
    .map((n) => n.slice('owner:'.length));
}

function shortTitle(title) {
  return title
    .replace(/^\[[^\]]+\]\s*[^:]+:\s*/, '')
    .slice(0, 52)
    .trim();
}

function truncateField(text, max = 1020) {
  if (text.length <= max) return text;
  return text.slice(0, max - 3) + '...';
}

function normalizeWebhookUrl(raw) {
  return raw.replace(/\/github\/?$/i, '').replace(/\/+$/, '');
}

async function main() {
  // 1. Fetch tracked issues (filter out PRs) and open PRs
  const rawIssues = await gh(
    `/repos/${OWNER}/${NAME}/issues?labels=milestone-tracker&state=all&per_page=100`,
  );
  const issues = rawIssues
    .filter((i) => !i.pull_request)
    .sort((a, b) => a.number - b.number);
  const issueByNum = new Map(issues.map((i) => [i.number, i]));

  const openPrs = await gh(`/repos/${OWNER}/${NAME}/pulls?state=open&per_page=50`);

  // 2. Inspect reviews and CI check runs for each open PR
  const prStatuses = [];
  for (const pr of openPrs) {
    const reviews = await gh(`/repos/${OWNER}/${NAME}/pulls/${pr.number}/reviews?per_page=100`);
    const latestReviewByUser = new Map();
    for (const r of reviews) {
      if (r.state === 'APPROVED' || r.state === 'CHANGES_REQUESTED' || r.state === 'DISMISSED') {
        latestReviewByUser.set(r.user?.login || 'unknown', r.state);
      }
    }
    const reviewStates = [...latestReviewByUser.values()];
    const hasChangesRequested = reviewStates.includes('CHANGES_REQUESTED');
    const isApproved = reviewStates.includes('APPROVED') && !hasChangesRequested;

    const checksData = await gh(
      `/repos/${OWNER}/${NAME}/commits/${pr.head.sha}/check-runs?per_page=50`,
    );
    const ciRun = (checksData.check_runs || []).find((c) => c.name === 'ci');
    let ciState = 'PENDING';
    if (ciRun) {
      if (ciRun.status !== 'completed') ciState = 'RUNNING';
      else if (ciRun.conclusion === 'success') ciState = 'PASS';
      else ciState = 'FAIL';
    }

    const referencedIssues = new Set();
    const refMatches = (pr.body || '').matchAll(/(?:closes|fixes|resolves|refs?)\s+#(\d+)/gi);
    for (const m of refMatches) referencedIssues.add(Number(m[1]));

    prStatuses.push({
      number: pr.number,
      title: pr.title,
      url: pr.html_url,
      author: pr.user?.login || 'unknown',
      branch: pr.head.ref,
      ciState,
      hasChangesRequested,
      isApproved,
      referencedIssues,
    });
  }

  // 3. Compute status for every issue and sync GitHub status:* labels idempotently
  const enriched = [];
  for (const issue of issues) {
    const blockers = parseBlockedBy(issue.body || '');
    const openBlockers = blockers.filter((num) => issueByNum.get(num)?.state !== 'closed');
    const owners = parseOwners(issue);
    const milestone = parseMilestone(issue);

    const linkedPrs = prStatuses.filter((pr) => {
      if (pr.referencedIssues.has(issue.number)) return true;
      const branchLower = pr.branch.toLowerCase();
      return owners.some(
        (o) =>
          branchLower.startsWith(`feat/${o}-${milestone.toLowerCase()}`) ||
          branchLower.startsWith(`feat/${o}-${milestone.toLowerCase().replace(/[ab]$/, '')}`),
      );
    });

    let computedStatus;
    if (issue.state === 'closed') {
      computedStatus = 'status:done';
    } else if (openBlockers.length > 0) {
      computedStatus = 'status:blocked';
    } else if (linkedPrs.length > 0) {
      computedStatus = 'status:in-progress';
    } else {
      computedStatus = 'status:ready';
    }

    const currentLabels = issue.labels.map((l) => l.name);
    const currentStatusLabels = currentLabels.filter((n) => STATUS_LABELS.includes(n));
    const needsUpdate =
      currentStatusLabels.length !== 1 || currentStatusLabels[0] !== computedStatus;

    if (needsUpdate) {
      const nextLabels = [...currentLabels.filter((n) => !STATUS_LABELS.includes(n)), computedStatus];
      await gh(`/repos/${OWNER}/${NAME}/issues/${issue.number}`, {
        method: 'PATCH',
        body: JSON.stringify({ labels: nextLabels }),
      });
      console.log(`Updated #${issue.number} labels -> ${computedStatus}`);
    }

    enriched.push({
      ...issue,
      milestone,
      owners,
      blockers,
      openBlockers,
      computedStatus,
      linkedPrs,
    });
  }

  // 4. Build Discord Embed
  const fields = [];
  for (const member of MEMBERS) {
    const mine = enriched.filter((i) => i.owners.includes(member.key));
    const done = mine.filter((i) => i.computedStatus === 'status:done');
    const active = mine.filter(
      (i) => i.computedStatus === 'status:in-progress' || i.computedStatus === 'status:ready',
    );
    const blocked = mine.filter((i) => i.computedStatus === 'status:blocked');

    const lines = [];
    if (done.length) {
      lines.push(`**[DONE]** ${done.map((i) => `[#${i.number} ${i.milestone}](${i.html_url})`).join(', ')}`);
    }
    for (const i of active) {
      if (i.computedStatus === 'status:in-progress') {
        const prTag = i.linkedPrs
          .map((p) => {
            const alert = p.hasChangesRequested
              ? ' CHANGES_REQUESTED'
              : p.ciState === 'FAIL'
                ? ' CI_FAIL'
                : p.ciState === 'PASS'
                  ? ' CI_PASS'
                  : '';
            return `PR #${p.number}${alert}`;
          })
          .join(', ');
        lines.push(`**[IN PROGRESS]** [${i.milestone} #${i.number}](${i.html_url}) ${shortTitle(i.title)} (${prTag})`);
      } else {
        lines.push(`**[READY]** [${i.milestone} #${i.number}](${i.html_url}) ${shortTitle(i.title)}`);
      }
    }
    for (const i of blocked.slice(0, 2)) {
      const waitList = i.openBlockers.map((n) => `#${n}`).join(', ');
      lines.push(`**[BLOCKED]** [${i.milestone} #${i.number}](${i.html_url}) waiting on ${waitList}`);
    }
    if (blocked.length > 2) {
      lines.push(`... +${blocked.length - 2} later blocked task(s)`);
    }
    if (!lines.length) {
      lines.push('No tracked tasks found.');
    }

    fields.push({
      name: member.label,
      value: truncateField(lines.join('\n')),
      inline: false,
    });
  }

  // Open PRs & Alerts
  const prLines = prStatuses.map((p) => {
    let badge = '[OPEN]';
    if (p.hasChangesRequested) badge = '[BUGS / CHANGES REQUESTED]';
    else if (p.ciState === 'FAIL') badge = '[CI FAIL]';
    else if (p.isApproved && p.ciState === 'PASS') badge = '[READY TO MERGE]';
    return `**${badge}** [PR #${p.number}](${p.url}) by \`${p.author}\` — CI: \`${p.ciState}\` — ${p.title.slice(0, 60)}`;
  });
  fields.push({
    name: `Open PRs & Bug / CI Alerts (${prStatuses.length})`,
    value: truncateField(prLines.length ? prLines.join('\n') : 'No open PRs right now.'),
    inline: false,
  });

  // Key interconnected unblock gates
  const gateIssues = enriched.filter((i) =>
    /Parity Gate|M1b|Full 18\/18 Security Gate/i.test(i.title),
  );
  if (gateIssues.length) {
    const gateLines = gateIssues.map((g) => {
      if (g.computedStatus === 'status:done') {
        return `**[OPEN / DONE]** [#${g.number}](${g.html_url}) ${shortTitle(g.title)}`;
      }
      if (g.openBlockers.length === 0) {
        return `**[UNBLOCKED]** [#${g.number}](${g.html_url}) ${shortTitle(g.title)}`;
      }
      return `**[LOCKED]** [#${g.number}](${g.html_url}) ${shortTitle(g.title)} — needs ${g.openBlockers.map((n) => `#${n}`).join(', ')}`;
    });
    fields.push({
      name: 'Interconnected Unblock Gates',
      value: truncateField(gateLines.join('\n')),
      inline: false,
    });
  }

  const doneCount = enriched.filter((i) => i.computedStatus === 'status:done').length;
  const readyCount = enriched.filter((i) => i.computedStatus === 'status:ready').length;
  const inProgCount = enriched.filter((i) => i.computedStatus === 'status:in-progress').length;
  const blockedCount = enriched.filter((i) => i.computedStatus === 'status:blocked').length;

  const embed = {
    title: 'Proctoring System — Live Team Status Board',
    url: `https://github.com/${REPO}/issues?q=label%3Amilestone-tracker`,
    color: prStatuses.some((p) => p.hasChangesRequested || p.ciState === 'FAIL')
      ? 0xd93f0b
      : 0x0052cc,
    description:
      `Progress: **${doneCount}/${enriched.length} Done** | **${inProgCount} In Progress** | **${readyCount} Ready** | **${blockedCount} Blocked**\n` +
      `All teammates: put \`Closes #<issue>\` in your PR description so downstream gates unlock automatically on merge.`,
    fields,
    footer: { text: `${REPO} • Auto-updated by GitHub Actions` },
    timestamp: new Date().toISOString(),
  };

  console.log(
    `Board computed: ${doneCount}/${enriched.length} done, ${inProgCount} in-progress, ${readyCount} ready, ${blockedCount} blocked, ${prStatuses.length} open PR(s).`,
  );

  // 5. Post or edit Discord webhook message (skip cleanly if secret not configured)
  if (!RAW_WEBHOOK_URL) {
    console.log(
      'DISCORD_STATUS_WEBHOOK_URL secret is not set yet — skipping Discord post (GitHub Issue labels are synced).',
    );
    return;
  }

  const webhookBase = normalizeWebhookUrl(RAW_WEBHOOK_URL);
  const body = JSON.stringify({
    username: 'Proctor Status Board',
    embeds: [embed],
    allowed_mentions: { parse: [] },
  });

  if (MESSAGE_ID) {
    const patchRes = await fetch(`${webhookBase}/messages/${MESSAGE_ID}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body,
    });
    if (patchRes.ok) {
      console.log(`Updated existing Discord status board message ${MESSAGE_ID}.`);
      return;
    }
    if (patchRes.status !== 404) {
      const text = await patchRes.text().catch(() => '');
      throw new Error(`Discord PATCH ${patchRes.status}: ${text.slice(0, 300)}`);
    }
    console.log(`Previous Discord message ${MESSAGE_ID} not found (404) — posting a new one.`);
  }

  const postRes = await fetch(`${webhookBase}?wait=true`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body,
  });
  if (!postRes.ok) {
    const text = await postRes.text().catch(() => '');
    throw new Error(`Discord POST ${postRes.status}: ${text.slice(0, 300)}`);
  }
  const posted = await postRes.json();
  console.log(`Posted Discord status board message!`);
  console.log(`NEW DISCORD_STATUS_MESSAGE_ID=${posted.id}`);
  console.log(
    'Save this value as repository secret DISCORD_STATUS_MESSAGE_ID so future updates edit this same pinned message.',
  );
}

main().catch((err) => {
  console.error('Status board update failed:', err);
  process.exit(1);
});
