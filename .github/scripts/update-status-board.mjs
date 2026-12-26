#!/usr/bin/env node
/**
 * Syncs interconnected milestone Issue labels (`status:done`, `status:blocked`,
 * `status:in-progress`, `status:ready`) and optionally edits a single pinned
 * Discord #status-board message with 3 clean, scannable embeds.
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
  { key: 'yug', name: 'Yug' },
  { key: 'nisharg', name: 'Nisharg' },
  { key: 'mitansh', name: 'Mitansh' },
  { key: 'samiya', name: 'Samiya' },
  { key: 'karan', name: 'Karan' },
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
  const mTitle = issue.title.match(/\[(M[0-3][a-b]?)\]/i);
  if (mTitle) return mTitle[1];
  for (const label of issue.labels) {
    if (/^M[0-3]$/.test(label.name)) return label.name;
  }
  return 'M?';
}

function parseOwners(issue) {
  return issue.labels
    .map((l) => l.name)
    .filter((n) => n.startsWith('owner:'))
    .map((n) => n.slice('owner:'.length));
}

function shortTitle(title, max = 38) {
  const cleaned = title
    .replace(/^\[[^\]]+\]\s*[^:]+:\s*/, '')
    .replace(/^Spike\s+[A-Z]\s*[—-]\s*/i, '')
    .trim();
  return cleaned.length > max ? `${cleaned.slice(0, max - 1)}…` : cleaned;
}

function capitalOwner(key) {
  return MEMBERS.find((m) => m.key === key)?.name || key;
}

function progressBar(done, total, width = 10) {
  if (total <= 0) return '░'.repeat(width);
  const filled = Math.round((done / total) * width);
  return '▓'.repeat(filled) + '░'.repeat(Math.max(0, width - filled));
}

function normalizeWebhookUrl(raw) {
  return raw.replace(/\/github\/?$/i, '').replace(/\/+$/, '');
}

function truncateDesc(text, max = 4000) {
  if (text.length <= max) return text;
  return text.slice(0, max - 3) + '...';
}

function formatCiShort(ciState) {
  if (ciState === 'PASS') return 'CI Pass';
  if (ciState === 'FAIL') return 'CI Fail';
  if (ciState === 'RUNNING') return 'CI Running';
  return 'CI Pending';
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
      const login = r.user?.login || 'unknown';
      if (r.user?.type === 'Bot' || login.endsWith('[bot]')) continue;
      if (r.state === 'APPROVED' || r.state === 'CHANGES_REQUESTED' || r.state === 'DISMISSED') {
        latestReviewByUser.set(login, r.state);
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
      if (pr.referencedIssues.size > 0) {
        return pr.referencedIssues.has(issue.number);
      }
      if (owners.length !== 1) return false;
      const owner = owners[0];
      const ms = milestone.toLowerCase();
      const branchLower = pr.branch.toLowerCase();
      if (branchLower.startsWith(`feat/${owner}-${ms}`)) return true;
      if (ms === 'm1a' && branchLower.startsWith(`feat/${owner}-m1`)) return true;
      return false;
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

  const enrichedByNum = new Map(enriched.map((i) => [i.number, i]));
  const doneCount = enriched.filter((i) => i.computedStatus === 'status:done').length;
  const readyCount = enriched.filter((i) => i.computedStatus === 'status:ready').length;
  const inProgCount = enriched.filter((i) => i.computedStatus === 'status:in-progress').length;
  const blockedCount = enriched.filter((i) => i.computedStatus === 'status:blocked').length;
  const totalCount = enriched.length;
  const pct = totalCount > 0 ? Math.round((doneCount / totalCount) * 100) : 0;

  // 4. Build 3 clean, compact Discord embeds inside ONE message
  // Card 1: Team Live Status (1 line per member — ONLY their current active/next step)
  const memberLines = MEMBERS.map((member) => {
    const mine = enriched.filter((i) => i.owners.includes(member.key));
    const inProg = mine.find((i) => i.computedStatus === 'status:in-progress');
    if (inProg) {
      const pr = inProg.linkedPrs[0];
      const hasIssue = pr && (pr.hasChangesRequested || pr.ciState === 'FAIL');
      const dot = hasIssue ? '🔴' : '🟡';
      const stateText = pr?.hasChangesRequested
        ? 'Changes Requested'
        : pr?.ciState === 'FAIL'
          ? 'CI Failed'
          : 'In Review';
      const prLink = pr ? `[PR #${pr.number}](${pr.url}) · ${formatCiShort(pr.ciState)}` : `[#${inProg.number}](${inProg.html_url})`;
      return `${dot} **${member.name}** · \`${inProg.milestone}\` ${stateText} — ${prLink}`;
    }

    const ready = mine.find((i) => i.computedStatus === 'status:ready');
    if (ready) {
      return `🔵 **${member.name}** · \`${ready.milestone}\` Ready — [#${ready.number} ${shortTitle(ready.title)}](${ready.html_url})`;
    }

    const blocked = mine.find((i) => i.computedStatus === 'status:blocked');
    if (blocked) {
      const waitingLabels = blocked.openBlockers.slice(0, 2).map((num) => {
        const bi = enrichedByNum.get(num);
        const ownerName = bi && bi.owners.length ? capitalOwner(bi.owners[0]) : 'Task';
        return `${ownerName} (#${num})`;
      });
      const more = blocked.openBlockers.length > 2 ? ` +${blocked.openBlockers.length - 2}` : '';
      return `🔒 **${member.name}** · \`${blocked.milestone}\` Blocked — [#${blocked.number}](${blocked.html_url}) waiting on ${waitingLabels.join(', ')}${more}`;
    }

    return `🟢 **${member.name}** · All milestones done`;
  });

  const teamEmbed = {
    title: 'Proctoring System · Live Team Status',
    url: `https://github.com/${REPO}/issues?q=label%3Amilestone-tracker`,
    color: doneCount === totalCount && totalCount > 0 ? 0x16a34a : 0x2563eb,
    description: truncateDesc(
      `\`${progressBar(doneCount, totalCount)}\` **${doneCount}/${totalCount} Done (${pct}%)** · [All Issues](https://github.com/${REPO}/issues?q=label%3Amilestone-tracker)\n\n` +
        memberLines.join('\n'),
    ),
  };

  // Card 2: Open PRs & Bug Alerts
  const anyPrAlert = prStatuses.some((p) => p.hasChangesRequested || p.ciState === 'FAIL');
  const prColor = anyPrAlert ? 0xdc2626 : prStatuses.length > 0 ? 0xd97706 : 0x16a34a;
  const prLines = prStatuses.map((p) => {
    let icon = '🟡';
    let label = 'Needs Review';
    if (p.hasChangesRequested) {
      icon = '🔴';
      label = 'Changes Requested';
    } else if (p.ciState === 'FAIL') {
      icon = '🔴';
      label = 'CI Failed';
    } else if (p.isApproved && p.ciState === 'PASS') {
      icon = '🟢';
      label = 'Ready to Merge';
    }
    return `${icon} [PR #${p.number}](${p.url}) · \`${p.author}\` · ${formatCiShort(p.ciState)} · ${label}`;
  });

  const prEmbed = {
    title: `Open PRs & Bug Alerts (${prStatuses.length})`,
    color: prColor,
    description: truncateDesc(
      prLines.length ? prLines.join('\n') : '✅ No open PRs right now — all clear.',
    ),
  };

  // Card 3: Interconnected Unblock Gates
  const gateDefs = [
    { match: /Parity Gate/i, label: 'Live SFace Parity' },
    { match: /M1b/i, label: 'M1b Integration' },
    { match: /Full 18\/18 Security Gate/i, label: 'Final M3 Pitch Gate' },
  ];

  const gateLines = [];
  let allGatesUnlocked = true;
  for (const def of gateDefs) {
    const g = enriched.find((i) => def.match.test(i.title));
    if (!g) continue;
    const mergedCount = g.blockers.length - g.openBlockers.length;
    const ratio = g.blockers.length > 0 ? `\`${mergedCount}/${g.blockers.length}\` merged` : 'no blockers';
    if (g.computedStatus === 'status:done') {
      gateLines.push(`🟢 **${def.label}** ([#${g.number}](${g.html_url})) · Done`);
    } else if (g.openBlockers.length === 0) {
      gateLines.push(`🔵 **${def.label}** ([#${g.number}](${g.html_url})) · Unlocked & Ready!`);
    } else {
      allGatesUnlocked = false;
      const waitNames = [
        ...new Set(
          g.openBlockers.map((num) => {
            const bi = enrichedByNum.get(num);
            return bi && bi.owners.length ? capitalOwner(bi.owners[0]) : `#${num}`;
          }),
        ),
      ];
      gateLines.push(
        `🔒 **${def.label}** ([#${g.number}](${g.html_url})) · ${ratio} · waiting on ${waitNames.join(', ')}`,
      );
    }
  }

  const gatesEmbed = {
    title: 'Interconnected Unblock Gates',
    color: allGatesUnlocked ? 0x16a34a : 0x7c3aed,
    description: truncateDesc(gateLines.length ? gateLines.join('\n') : 'No gates configured.'),
    footer: {
      text: `${REPO} • Auto-updated by GitHub Actions • Put "Closes #<issue>" in PR descriptions`,
    },
    timestamp: new Date().toISOString(),
  };

  console.log(
    `Board computed: ${doneCount}/${totalCount} done, ${inProgCount} in-progress, ${readyCount} ready, ${blockedCount} blocked, ${prStatuses.length} open PR(s).`,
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
    embeds: [teamEmbed, prEmbed, gatesEmbed],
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
  console.log('Posted Discord status board message!');
  console.log(`NEW DISCORD_STATUS_MESSAGE_ID=${posted.id}`);
  console.log(
    'Save this value as repository secret DISCORD_STATUS_MESSAGE_ID so future updates edit this same pinned message.',
  );
}

main().catch((err) => {
  console.error('Status board update failed:', err);
  process.exit(1);
});
