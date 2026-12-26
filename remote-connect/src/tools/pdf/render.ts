import { parseMarkdownToPdf } from './markdown.js';
import { parseMarkdownToPdfOffline } from './offline-markdown.js';

/** True when write_pdf explicitly selects its offline pdf-lib fallback. */
export function useOfflinePdfRenderer(options: Record<string, any> = {}): boolean {
  return options.offline === true;
}

/** Render through the selected path; offline mode never loads Chrome or md-to-pdf. */
export async function renderMarkdownToPdf(markdown: string, options: Record<string, any> = {}): Promise<Buffer> {
  if (!useOfflinePdfRenderer(options)) return parseMarkdownToPdf(markdown, options);
  const { offline: _offline, ...offlineOptions } = options;
  return parseMarkdownToPdfOffline(markdown, offlineOptions);
}
