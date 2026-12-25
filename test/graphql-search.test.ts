import { describe, expect, it, vi } from 'vitest';
import { findMergedPullRequests, IngestError, type Octokit } from '../src/ingest.js';

describe('findMergedPullRequests GraphQL search', () => {
  it('uses GraphQL search with cursor pagination when octokit.graphql is available', async () => {
    const graphql = vi
      .fn()
      .mockResolvedValueOnce({
        search: {
          pageInfo: { hasNextPage: true, endCursor: 'cursor-1' },
          nodes: [
            {
              number: 10,
              title: 'First PR',
              body: 'Closes #1',
              mergedAt: '2026-01-02T00:00:00Z',
              updatedAt: '2026-01-02T00:00:00Z',
              author: { login: 'alice' },
            },
          ],
        },
      })
      .mockResolvedValueOnce({
        search: {
          pageInfo: { hasNextPage: false, endCursor: null },
          nodes: [
            {
              number: 11,
              title: 'Second PR',
              body: 'Fixes #2',
              mergedAt: '2026-01-03T00:00:00Z',
              updatedAt: '2026-01-03T00:00:00Z',
              author: { login: 'bob' },
            },
          ],
        },
      });

    const listPulls = vi.fn();
    const octokit = {
      graphql,
      rest: { pulls: { list: listPulls } },
    } as unknown as Octokit;

    const { prs, warnings } = await findMergedPullRequests(
      octokit,
      [{ owner: 'org', name: 'repo' }],
      '2026-01-01T00:00:00Z',
    );

    expect(warnings).toEqual([]);
    expect(listPulls).not.toHaveBeenCalled();
    expect(graphql).toHaveBeenCalledTimes(2);
    expect(graphql).toHaveBeenNthCalledWith(
      1,
      expect.stringContaining('search(query: $q'),
      { q: 'repo:org/repo is:pr is:merged merged:>=2026-01-01T00:00:00Z', cursor: null },
    );
    expect(graphql).toHaveBeenNthCalledWith(
      2,
      expect.stringContaining('search(query: $q'),
      { q: 'repo:org/repo is:pr is:merged merged:>=2026-01-01T00:00:00Z', cursor: 'cursor-1' },
    );
    expect(prs).toHaveLength(2);
    expect(prs[0]?.author).toBe('alice');
    expect(prs[1]?.author).toBe('bob');
  });

  it('wraps GraphQL errors in IngestError', async () => {
    const octokit = {
      graphql: vi.fn().mockRejectedValue(new Error('rate limited')),
      rest: { pulls: { list: vi.fn() } },
    } as unknown as Octokit;

    await expect(
      findMergedPullRequests(
        octokit,
        [{ owner: 'org', name: 'repo' }],
        '2026-01-01T00:00:00Z',
        // No retry here: this test covers the error wrapping, and retry/backoff
        // itself is covered by test/ingest-hardening.test.ts.
        { retry: { maxAttempts: 1 } },
      ),
    ).rejects.toThrow(IngestError);
  });
});
