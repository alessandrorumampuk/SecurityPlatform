import type { Citation } from "@/types";

/**
 * Web search using Google News RSS + Wikipedia API.
 * Both endpoints work server-side without API keys. DuckDuckGo HTML scraping
 * is unreliable from Node (returns bot-detection anomaly pages), so it was
 * replaced. Google News RSS is excellent for current events / news queries,
 * while Wikipedia covers factual / encyclopedic queries.
 */

export interface WebSearchOptions {
  /**
   * When true, prioritizes the freshest results available for the query
   * instead of Google News' default relevance ranking.
   *
   * Deliberately NOT a fixed day-window filter (no "last 30 days" / "last 90
   * days" cutoff) — the model or user may ask for "terbaru" / "akhir-akhir"
   * at any point in time, and a fixed window would wrongly exclude fresh
   * results just outside it, or wrongly include stale ones inside it if
   * nothing fresher exists. Instead we fetch a larger pool of candidates and
   * sort them by actual publish date (newest first), so "latest" always
   * means "the most recent thing that actually exists right now".
   */
  sortByRecency?: boolean;
}

export async function webSearch(
  query: string,
  limit = 3,
  options: WebSearchOptions = {}
): Promise<Citation[]> {
  const { sortByRecency = false } = options;

  const [newsResults, wikiResults] = await Promise.allSettled([
    searchGoogleNews(query, limit, sortByRecency),
    searchWikipedia(query, 1),
  ]);

  const results: Citation[] = [];
  if (newsResults.status === "fulfilled") results.push(...newsResults.value);
  if (wikiResults.status === "fulfilled") results.push(...wikiResults.value);

  return results.slice(0, limit);
}

/** Google News RSS — rich source for current events / news. */
async function searchGoogleNews(
  query: string,
  limit: number,
  sortByRecency: boolean
): Promise<Citation[]> {
  const url = `https://news.google.com/rss/search?q=${encodeURIComponent(
    query
  )}&hl=id&gl=ID&ceid=ID:id`;

  const res = await fetch(url, {
    headers: {
      "User-Agent":
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
      Accept: "application/rss+xml, application/xml, text/xml",
    },
    cache: "no-store",
  });

  if (!res.ok) {
    throw new Error(`Google News RSS failed with status ${res.status}`);
  }

  const xml = await res.text();
  // When recency matters, pull a larger candidate pool from the feed so
  // sorting by pubDate has enough fresh items to surface, then trim to limit.
  const poolSize = sortByRecency ? Math.max(limit * 4, 12) : limit;
  const items = parseRssItems(xml, poolSize);

  if (sortByRecency) {
    items.sort((a, b) => (b.timestamp ?? 0) - (a.timestamp ?? 0));
  }

  return items.slice(0, limit).map(({ timestamp, ...citation }) => citation);
}

/** Wikipedia API — covers factual / encyclopedic queries. */
async function searchWikipedia(query: string, limit: number): Promise<Citation[]> {
  const url =
    `https://id.wikipedia.org/w/api.php?action=query&list=search&format=json` +
    `&srlimit=${limit}&srsearch=${encodeURIComponent(query)}`;

  const res = await fetch(url, {
    headers: { "User-Agent": "AI-Voice-Chat/1.0 (server-side search)" },
    cache: "no-store",
  });

  if (!res.ok) {
    throw new Error(`Wikipedia API failed with status ${res.status}`);
  }

  const data = await res.json();
  const items: unknown[] = data?.query?.search ?? [];

  return items.map((item) => {
    const entry = item as { title: string; snippet: string };
    return {
      title: entry.title,
      url: `https://id.wikipedia.org/wiki/${encodeURIComponent(
        entry.title.replace(/ /g, "_")
      )}`,
      snippet: stripTags(entry.snippet),
    };
  });
}

interface RssCitation extends Citation {
  /** Parsed pubDate timestamp (ms), used for recency sorting; not returned to callers. */
  timestamp?: number;
}

/** Parses <item> blocks out of an RSS/Atom feed. */
function parseRssItems(xml: string, limit: number): RssCitation[] {
  const results: RssCitation[] = [];
  const itemRegex = /<item>([\s\S]*?)<\/item>/g;
  let match: RegExpExecArray | null;

  while ((match = itemRegex.exec(xml)) !== null && results.length < limit) {
    const block = match[1];
    const title = extractTag(block, "title");
    const link = extractTag(block, "link");
    const description = extractTag(block, "description");
    const date = extractTag(block, "pubDate");

    if (!title || !link) continue;

    const timestamp = date ? Date.parse(date) : NaN;

    results.push({
      title: decodeEntities(title),
      url: link,
      snippet: stripTags(decodeEntities(description)) + (date ? ` (${date})` : ""),
      timestamp: Number.isNaN(timestamp) ? undefined : timestamp,
    });
  }

  return results;
}

function extractTag(block: string, tag: string): string {
  const regex = new RegExp(`<${tag}[^>]*><!\\[CDATA\\[([\\s\\S]*?)\\]\\]></${tag}>|<${tag}[^>]*>([\\s\\S]*?)</${tag}>`, "i");
  const m = regex.exec(block);
  return (m?.[1] ?? m?.[2] ?? "").trim();
}

function stripTags(input: string): string {
  return input
    .replace(/<[^>]*>/g, "")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&nbsp;/g, " ")
    .trim();
}

function decodeEntities(input: string): string {
  return stripTags(input);
}

/**
 * Detects whether a user query is time-sensitive and should automatically
 * trigger recency-sorted search results. Matches Indonesian + English
 * keywords that imply the user wants fresh / current information rather
 * than historical or encyclopedic content.
 */
const TIME_SENSITIVE_KEYWORDS = [
  // Indonesian
  "terbaru",
  "terkini",
  "terupdate",
  "akhir-akhir",
  "akhir akhir",
  "baru",
  "hari ini",
  "kemarin",
  "minggu ini",
  "bulan ini",
  "tahun ini",
  "sekarang",
  "update",
  "kabar terbaru",
  "perkembangan",
  "situasi saat ini",
  // English
  "latest",
  "recent",
  "today",
  "yesterday",
  "this week",
  "this month",
  "this year",
  "now",
  "current",
  "updated",
  "news",
  "happening",
];

export function isTimeSensitiveQuery(query: string): boolean {
  const lower = query.toLowerCase();
  return TIME_SENSITIVE_KEYWORDS.some((keyword) => lower.includes(keyword));
}
