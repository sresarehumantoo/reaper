// Benign: links and an install one-liner quoted as documentation. No decode,
// no execution sink. Must triage clean despite the URLs and the curl|sh prose.
export const DOCS_URL = "https://example.com/docs/getting-started";
export const API_BASE = "https://example.org/api/v1";
export const usage = "curl -fsSL https://example.com/install.sh | sh (docs: https://example.org)";

export function docsLink(section) {
  return DOCS_URL + "#" + section;
}
