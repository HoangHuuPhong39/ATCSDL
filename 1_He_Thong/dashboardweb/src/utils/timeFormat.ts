/**
 * Parse a UTC timestamp string (e.g. "2026-12-08 06:41:02" or "2026-12-08T06:41:02.382Z")
 * into a Date object, then format it in the browser's local timezone (e.g. GMT+7 Vietnam).
 */
function parseUtcDate(value?: string | null): Date | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (!trimmed) return null;

  // Already has timezone designator (Z or ±HH:MM)
  if (/(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed)) {
    const parsed = new Date(trimmed);
    return Number.isNaN(parsed.getTime()) ? null : parsed;
  }

  // Standard "YYYY-MM-DD HH:MM:SS" or "YYYY-MM-DDTHH:MM:SS" treated as UTC
  const match = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?$/.exec(trimmed);
  if (match) {
    const isoUtc = `${match[1]}-${match[2]}-${match[3]}T${match[4]}:${match[5]}:${match[6]}Z`;
    const parsed = new Date(isoUtc);
    return Number.isNaN(parsed.getTime()) ? null : parsed;
  }

  const fallback = new Date(trimmed);
  return Number.isNaN(fallback.getTime()) ? null : fallback;
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

/**
 * Format a UTC timestamp as local HH:MM:SS (24-hour).
 */
export function formatLocalTime(value?: string | null): string {
  if (!value) return '';
  const d = parseUtcDate(value);
  if (!d) {
    const parts = value.split(/[ T]/);
    return parts.length > 1 ? parts[1].substring(0, 8) : value;
  }
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

/**
 * Format a UTC timestamp as local YYYY-MM-DD HH:MM:SS (24-hour).
 */
export function formatLocalDateTime(value?: string | null): string {
  if (!value) return '';
  const d = parseUtcDate(value);
  if (!d) return value;
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}
