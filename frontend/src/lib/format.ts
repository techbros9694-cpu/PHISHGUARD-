export function formatDateTime(isoDate: string): string {
  const date = new Date(isoDate);
  if (Number.isNaN(date.getTime())) {
    return 'Unknown date';
  }
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  }).format(date);
}

export function shortenUrl(url: string, maxLength = 64): string {
  if (url.length <= maxLength) {
    return url;
  }
  const keep = Math.max(8, Math.floor((maxLength - 3) / 2));
  return `${url.slice(0, keep)}...${url.slice(-keep)}`;
}
