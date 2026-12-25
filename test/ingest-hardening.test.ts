import { describe, expect, it, vi } from 'vitest';
import {
  computeRetryDelayMs,
  extractClosingIssueRefs,
  findMergedPullRequests,
  ingestCycle,
  IngestError,
  isBotAuthor,
  isRateLimitError,
  withRateLimitRetry,
  type Octokit,
} from '../src/ingest.js';
import type { RepoRef } from '../schemas/splitstream.schema.js';

interface StubPr {
  number: number;
  title: string;
  body: string | null;
  merged_at: string | null;
  updated_at: string;
  user: { login: string; type?: string } | null;
}

function pr(number: number, login = 'octocat', body: string | null = 'Closes #1'): StubPr {
  return {
    number,
    title: `PR ${number}`,
    body,
    merged_at: '2026-08-05T00:00:00Z',
    updated_at: '2026-08-05T00:00:00Z',
    user: login === '' ? null : { login },
  };
}

/** REST-only Octokit stand-in, with optional commit messages per PR number. */
function restOctokit(
  prs: StubPr[],
  commitsByPr: Record<number, string[]> = {},
  calls: Array<{ method: string; params: Record<string, unknown> }> = [],
): Octokit {
  return {
    rest: {
      pulls: {
        list: async (params: Record<string, unknown>) => {
          calls.push({ method: 'list', params });
          return { data: params.page === 1 ? prs : [] };
        },
        listCommits: async (params: { pull_number: number }) => {
          calls.push({ method: 'listCommits', params });
          const messages = commitsByPr[params.pull_number] ?? [];
          return { data: messages.map((message) => ({ commit: { message } })) };
        },
      },
    },
  } as unknown as Octokit;
}

const REPOS: RepoRef[] = [{ owner: 'acme', name: 'app' }];
const SINCE = '2026-08-01T00:00:00Z';

describe('cross-repo closing references (#74)', () => {
  const context = { owner: 'Acme', repo: 'App' };

  it('resolves owner/repo#N only when it names the PR repo (case-insensitive)', () => {
    expect(extractClosingIssueRefs('Closes acme/app#42', context)).toEqual([42]);
    expect(extractClosingIssueRefs('Fixes ACME/APP#7', context)).toEqual([7]);
  });

  it('ignores a reference to another repo instead of counting its number', () => {
    expect(extractClosingIssueRefs('Closes acme/other#42', context)).toEqual([]);
    expect(extractClosingIssueRefs('Closes other-org/app#42', context)).toEqual([]);
  });

  it('normalises full GitHub issue and pull URLs the same way', () => {
    expect(
      extractClosingIssueRefs(
        'Fixes https://github.com/acme/app/issues/5 and https://github.com/acme/other/issues/6',
        context,
      ),
    ).toEqual([5]);
    expect(extractClosingIssueRefs('Resolves https://github.com/acme/app/pull/8', context)).toEqual([
      8,
    ]);
  });

  it('keeps bare #N and /issues/N references resolving to the PR repo', () => {
    expect(extractClosingIssueRefs('Closes #1 and fixes /issues/2', context)).toEqual([1, 2]);
  });

  it('treats owner/repo#N as ignored when there is no PR context (historical rule)', () => {
    expect(extractClosingIssueRefs('closes your-org/other#42')).toEqual([]);
  });

  it('applies the same normalisation to ingested PR bodies', async () => {
    const cycle = await ingestCycle(
      restOctokit([
        pr(
          1,
          'octocat',
          'Closes acme/app#5, closes acme/other#6, fixes https://github.com/acme/app/issues/7',
        ),
      ]),
      REPOS,
      SINCE,
    );
    expect(cycle.contributions.map((c) => c.issueNumber).sort((a, b) => a - b)).toEqual([5, 7]);
  });
});

describe('closing keywords in commit messages (#70)', () => {
  it('counts a closing keyword that appears only in a PR commit message', async () => {
    const octokit = restOctokit([pr(1, 'octocat', 'No keyword here')], {
      1: ['Add parser', 'Closes #9\n\nLonger explanation'],
    });
    const cycle = await ingestCycle(octokit, REPOS, SINCE);
    expect(cycle.contributions).toEqual([
      {
        owner: 'acme',
        repo: 'app',
        prNumber: 1,
        prAuthor: 'octocat',
        prTitle: 'PR 1',
        issueNumber: 9,
      },
    ]);
  });

  it('merges body and commit references without double-counting', async () => {
    const cycle = await ingestCycle(
      restOctokit([pr(1, 'octocat', 'Closes #1')], {
        1: ['Fixes #1', 'Resolves #2'],
      }),
      REPOS,
      SINCE,
    );
    expect(cycle.contributions.map((c) => c.issueNumber).sort((a, b) => a - b)).toEqual([1, 2]);
  });

  it('reads commit messages from the GraphQL search response', async () => {
    const graphql = vi.fn().mockResolvedValue({
      search: {
        pageInfo: { hasNextPage: false, endCursor: null },
        nodes: [
          {
            number: 3,
            title: 'Commit-only close',
            body: null,
            mergedAt: '2026-08-02T00:00:00Z',
            updatedAt: '2026-08-02T00:00:00Z',
            author: { login: 'alice', __typename: 'User' },
            commits: { nodes: [{ commit: { message: 'Fixes #4' } }] },
          },
        ],
      },
    });
    const octokit = {
      graphql,
      rest: { pulls: { list: vi.fn() } },
    } as unknown as Octokit;

    const { prs } = await findMergedPullRequests(octokit, REPOS, SINCE);
    expect(prs[0]?.commitMessages).toEqual(['Fixes #4']);
    expect(graphql).toHaveBeenCalledWith(
      expect.stringContaining('commits(last: 100)'),
      expect.any(Object),
    );
  });

  it('wraps commit-fetch failures in IngestError', async () => {
    const octokit = {
      rest: {
        pulls: {
          list: vi.fn().mockResolvedValue({ data: [pr(1)] }),
          listCommits: vi.fn().mockRejectedValue(new Error('boom')),
        },
      },
    } as unknown as Octokit;
    await expect(findMergedPullRequests(octokit, REPOS, SINCE)).rejects.toThrow(IngestError);
  });
});

describe('skip bot authors (#73)', () => {
  it('detects GitHub App bots by login suffix and by type', () => {
    expect(isBotAuthor('dependabot[bot]')).toBe(true);
    expect(isBotAuthor('renovate[bot]', 'User')).toBe(true);
    expect(isBotAuthor('github-actions', 'Bot')).toBe(true);
    expect(isBotAuthor('octocat', 'User')).toBe(false);
  });

  it('skips bot PRs and keeps human PRs when skipBots is true', async () => {
    const cycle = await ingestCycle(
      restOctokit([
        pr(1, 'dependabot[bot]', 'Closes #1'),
        pr(2, 'octocat', 'Closes #2'),
      ]),
      REPOS,
      SINCE,
      { skipBots: true },
    );
    expect(cycle.mergedPrCount).toBe(1);
    expect(cycle.contributions.map((c) => c.issueNumber)).toEqual([2]);
    expect(cycle.warnings.some((warning) => warning.includes("authored by bot 'dependabot[bot]'"))).toBe(
      true,
    );
  });

  it('keeps bot PRs when skipBots is not set (opt-in config)', async () => {
    const cycle = await ingestCycle(
      restOctokit([pr(1, 'dependabot[bot]', 'Closes #1')]),
      REPOS,
      SINCE,
    );
    expect(cycle.mergedPrCount).toBe(1);
    expect(cycle.contributions).toHaveLength(1);
  });
});

describe('rate-limit retry with backoff (#71)', () => {
  function rateLimitError(headers: Record<string, string> = {}): Error {
    return Object.assign(new Error('You have exceeded a secondary rate limit'), {
      status: 403,
      response: { status: 403, headers },
    });
  }

  it('recognises primary and secondary rate limits, but not ordinary failures', () => {
    expect(isRateLimitError(rateLimitError())).toBe(true);
    expect(isRateLimitError(Object.assign(new Error('slow down'), { status: 429 }))).toBe(true);
    expect(
      isRateLimitError(
        Object.assign(new Error('GraphQL error'), { errors: [{ type: 'RATE_LIMITED' }] }),
      ),
    ).toBe(true);
    expect(isRateLimitError(Object.assign(new Error('Not Found'), { status: 404 }))).toBe(false);
    expect(isRateLimitError(new Error('boom'))).toBe(false);
  });

  it('honors Retry-After seconds and caps it at maxDelayMs', () => {
    expect(computeRetryDelayMs(rateLimitError({ 'retry-after': '7' }), 1)).toBe(7000);
    expect(
      computeRetryDelayMs(rateLimitError({ 'retry-after': '3600' }), 1, { maxDelayMs: 10_000 }),
    ).toBe(10_000);
  });

  it('uses exponential backoff when no headers are present', () => {
    expect(computeRetryDelayMs(rateLimitError(), 1, { baseDelayMs: 100 })).toBe(100);
    expect(computeRetryDelayMs(rateLimitError(), 3, { baseDelayMs: 100 })).toBe(400);
    expect(computeRetryDelayMs(rateLimitError(), 10, { baseDelayMs: 100, maxDelayMs: 500 })).toBe(500);
  });

  it('retries a rate-limited call, sleeping for Retry-After', async () => {
    const waits: number[] = [];
    let attempts = 0;
    const result = await withRateLimitRetry(
      async () => {
        attempts += 1;
        if (attempts === 1) throw rateLimitError({ 'retry-after': '2' });
        return 'ok';
      },
      { maxAttempts: 2, sleep: async (ms) => void waits.push(ms) },
    );
    expect(result).toBe('ok');
    expect(attempts).toBe(2);
    expect(waits).toEqual([2000]);
  });

  it('stops after maxAttempts and rethrows the rate-limit error', async () => {
    let attempts = 0;
    await expect(
      withRateLimitRetry(
        async () => {
          attempts += 1;
          throw rateLimitError({ 'retry-after': '0' });
        },
        { maxAttempts: 3, sleep: async () => {} },
      ),
    ).rejects.toThrow(/rate limit/i);
    expect(attempts).toBe(3);
  });

  it('does not retry a non-rate-limit error', async () => {
    let attempts = 0;
    await expect(
      withRateLimitRetry(
        async () => {
          attempts += 1;
          throw new Error('boom');
        },
        { maxAttempts: 3, sleep: async () => {} },
      ),
    ).rejects.toThrow('boom');
    expect(attempts).toBe(1);
  });

  it('retries a rate-limited PR listing instead of aborting the cycle', async () => {
    const list = vi
      .fn()
      .mockRejectedValueOnce(rateLimitError({ 'retry-after': '0' }))
      .mockResolvedValue({ data: [] });
    const octokit = { rest: { pulls: { list } } } as unknown as Octokit;

    const { prs } = await findMergedPullRequests(octokit, REPOS, SINCE, {
      retry: { maxAttempts: 2, sleep: async () => {} },
    });
    expect(prs).toEqual([]);
    expect(list).toHaveBeenCalledTimes(2);
  });
});
