export function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return "0 B";
  }

  if (bytes < 1024) {
    return `${bytes} B`;
  }

  const kilobytes = bytes / 1024;
  if (kilobytes < 1024) {
    return `${kilobytes.toFixed(kilobytes >= 100 ? 0 : 1)} KB`;
  }

  const megabytes = kilobytes / 1024;
  return `${megabytes.toFixed(megabytes >= 10 ? 1 : 2)} MB`;
}

/**
 * Formats a PDF date string (e.g. "D:20260412153045+05'30'") into a readable UTC/local string.
 * Falls back to the raw value if it does not follow the PDF date format.
 */
export function formatPdfDate(raw: string | null): string | null {
  if (!raw) {
    return null;
  }

  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }

  const match =
    /^D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?([Z+\-])?(?:(\d{2})'?(\d{2})'?)?/.exec(
      trimmed,
    );

  if (!match) {
    return trimmed;
  }

  const year = Number(match[1]);
  const month = Number(match[2] ?? "01");
  const day = Number(match[3] ?? "01");
  const hour = Number(match[4] ?? "00");
  const minute = Number(match[5] ?? "00");
  const second = Number(match[6] ?? "00");
  const tzSign = match[7];
  const tzHour = Number(match[8] ?? "0");
  const tzMinute = Number(match[9] ?? "0");

  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    return trimmed;
  }

  let utcMs = Date.UTC(year, month - 1, day, hour, minute, second);
  if (tzSign === "+" || tzSign === "-") {
    const offsetMs = (tzHour * 60 + tzMinute) * 60 * 1000;
    utcMs += tzSign === "+" ? -offsetMs : offsetMs;
  }

  const date = new Date(utcMs);
  if (Number.isNaN(date.getTime())) {
    return trimmed;
  }

  return new Intl.DateTimeFormat("en-US", {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    timeZoneName: "short",
  }).format(date);
}
