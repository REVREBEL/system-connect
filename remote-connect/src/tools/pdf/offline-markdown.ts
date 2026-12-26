import { createRequire } from 'module';
import type { PDFDocument as PDFDocumentType, PDFFont, PDFPage } from 'pdf-lib';

// Keep this renderer independent of md-to-pdf, Puppeteer, Chrome, and the
// Chrome renderer's front-matter parser. It is safe to use fully offline.
const require = createRequire(import.meta.url);

let pdfLib: typeof import('pdf-lib') | undefined;
function loadPdfLib(): typeof import('pdf-lib') {
  return (pdfLib ??= require('pdf-lib') as typeof import('pdf-lib'));
}

type PdfOptions = Record<string, any>;

interface Layout {
  width: number;
  height: number;
  margin: { top: number; right: number; bottom: number; left: number };
}

const PAGE_BREAK = /^\s*<div\s+style=["']?page-break-before\s*:\s*always;?["']?\s*>\s*<\/div>\s*$/i;
const HEADING_SIZES = [24, 20, 17, 14, 12, 11];

function parseLength(value: unknown, fallback: number, name: string, allowZero: boolean): number {
  if (value === undefined || value === null || value === '') return fallback;
  let amount: number;
  if (typeof value === 'number') {
    amount = value;
  } else if (typeof value === 'string') {
    const match = /^\s*(\d+(?:\.\d+)?)\s*(pt|in|cm|mm|px)?\s*$/i.exec(value);
    if (!match) throw new Error(`Invalid PDF ${name}: ${String(value)}`);
    const unit = (match[2] ?? 'pt').toLowerCase();
    const scale = { pt: 1, in: 72, cm: 72 / 2.54, mm: 72 / 25.4, px: 72 / 96 }[unit]!;
    amount = Number(match[1]) * scale;
  } else {
    throw new Error(`Invalid PDF ${name}: expected a length`);
  }
  if (!Number.isFinite(amount) || amount < 0 || (!allowZero && amount === 0)) {
    throw new Error(`Invalid PDF ${name}: must be a ${allowZero ? 'non-negative' : 'positive'} length`);
  }
  return amount;
}

function layoutFor(options: PdfOptions): Layout {
  const { PageSizes } = loadPdfLib();
  const formats: Record<string, [number, number]> = {
    A3: PageSizes.A3,
    A4: PageSizes.A4,
    A5: PageSizes.A5,
    LETTER: PageSizes.Letter,
    LEGAL: PageSizes.Legal,
    TABLOID: PageSizes.Tabloid,
  };
  const pdf = options.pdf_options && typeof options.pdf_options === 'object' ? options.pdf_options : {};
  const format = typeof pdf.format === 'string' ? pdf.format.toUpperCase() : 'A4';
  let [width, height] = formats[format] ?? formats.A4;
  width = parseLength(pdf.width, width, 'width', false);
  height = parseLength(pdf.height, height, 'height', false);
  if (pdf.landscape === true && height > width) [width, height] = [height, width];
  if (pdf.landscape === false && width > height) [width, height] = [height, width];

  const margins = pdf.margin && typeof pdf.margin === 'object' ? pdf.margin : {};
  const uniform = pdf.margin && typeof pdf.margin === 'object'
    ? 54
    : parseLength(pdf.margin, 54, 'margin', true);
  const margin = {
    top: parseLength(margins.top, uniform, 'margin.top', true),
    right: parseLength(margins.right, uniform, 'margin.right', true),
    bottom: parseLength(margins.bottom, uniform, 'margin.bottom', true),
    left: parseLength(margins.left, uniform, 'margin.left', true),
  };

  if (width - margin.left - margin.right < 20) {
    throw new Error('PDF page content area is too narrow for rendering');
  }
  if (height - margin.top - margin.bottom <= 0) {
    throw new Error('PDF page content area is too short for rendering');
  }
  return { width, height, margin };
}

/** Remove YAML front matter without evaluating it or loading gray-matter. */
function markdownBody(markdown: string): string {
  if (!/^---\s*(?:\r?\n|$)/.test(markdown)) return markdown;
  const end = /^(?:---|\.\.\.)\s*$/gm;
  end.lastIndex = markdown.indexOf('\n') + 1;
  const match = end.exec(markdown);
  return match ? markdown.slice(end.lastIndex).replace(/^\r?\n/, '') : markdown;
}

function printable(text: string): string {
  const replacements: Record<string, string> = {
    '\t': '    ',
    '\u2018': "'", '\u2019': "'", '\u201c': '"', '\u201d': '"',
    '\u2013': '-', '\u2014': '--', '\u2022': '*', '\u2026': '...',
    '\u00a0': ' ', '\u20ac': '€',
  };
  return [...text.replace(/[\t\u2018\u2019\u201c\u201d\u2013\u2014\u2022\u2026\u00a0\u20ac]/g, (char) => replacements[char])]
    .map((char) => {
      const code = char.codePointAt(0)!;
      // StandardFonts use WinAnsi. Preserve its Latin-1 range and euro sign;
      // replace unsupported scripts/emoji instead of failing the whole render.
      return code === 0x20ac || code === 32 || (code >= 33 && code <= 0x7e) || (code >= 0xa0 && code <= 0xff)
        ? char
        : '?';
    })
    .join('');
}

function inlineText(markdown: string): string {
  return printable(markdown
    .replace(/!\[([^\]]*)\]\([^)]+\)/g, '$1')
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, '$1 ($2)')
    .replace(/<[^>]+>/g, '')
    .replace(/(\*\*|__)(.*?)\1/g, '$2')
    .replace(/([*_`])(.*?)\1/g, '$2')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/g, "'"));
}

function splitLongWord(word: string, font: PDFFont, size: number, maxWidth: number): string[] {
  const parts: string[] = [];
  let rest = word;
  while (rest && font.widthOfTextAtSize(rest, size) > maxWidth) {
    let low = 1;
    let high = rest.length;
    while (low < high) {
      const middle = Math.ceil((low + high) / 2);
      if (font.widthOfTextAtSize(rest.slice(0, middle), size) <= maxWidth) low = middle;
      else high = middle - 1;
    }
    const end = Math.max(1, low);
    parts.push(rest.slice(0, end));
    rest = rest.slice(end);
  }
  if (rest) parts.push(rest);
  return parts;
}

function wrap(text: string, font: PDFFont, size: number, maxWidth: number): string[] {
  if (!text) return [''];
  const lines: string[] = [];
  let line = '';
  for (const word of text.trim().split(/\s+/)) {
    const pieces = splitLongWord(word, font, size, maxWidth);
    for (const piece of pieces) {
      const candidate = line ? `${line} ${piece}` : piece;
      if (line && font.widthOfTextAtSize(candidate, size) > maxWidth) {
        lines.push(line);
        line = piece;
      } else {
        line = candidate;
      }
    }
  }
  if (line) lines.push(line);
  return lines;
}

/** Wrap code without collapsing or trimming its whitespace. */
function wrapPreformatted(text: string, font: PDFFont, size: number, maxWidth: number): string[] {
  if (!text) return [''];
  const lines: string[] = [];
  let rest = text;
  while (rest) {
    if (font.widthOfTextAtSize(rest, size) <= maxWidth) {
      lines.push(rest);
      break;
    }
    let low = 1;
    let high = rest.length;
    while (low < high) {
      const middle = Math.ceil((low + high) / 2);
      if (font.widthOfTextAtSize(rest.slice(0, middle), size) <= maxWidth) low = middle;
      else high = middle - 1;
    }
    const end = Math.max(1, low);
    lines.push(rest.slice(0, end));
    rest = rest.slice(end);
  }
  return lines;
}

/**
 * Render a useful, reduced-fidelity PDF without Chrome, md-to-pdf, network
 * access, or external fonts. Headings, lists, code blocks, links as text, page
 * breaks, page dimensions, margins, wrapping, and pagination are supported.
 * YAML front matter is stripped but not applied; pass layout through
 * options.pdf_options. HTML/CSS/SVG and embedded images stay on the Chrome path.
 */
export async function parseMarkdownToPdfOffline(markdown: string, options: PdfOptions = {}): Promise<Buffer> {
  const { PDFDocument, StandardFonts } = loadPdfLib();
  const doc: PDFDocumentType = await PDFDocument.create();
  const [regular, bold, monospace] = await Promise.all([
    doc.embedFont(StandardFonts.Helvetica),
    doc.embedFont(StandardFonts.HelveticaBold),
    doc.embedFont(StandardFonts.Courier),
  ]);
  const layout = layoutFor(options);
  let page: PDFPage;
  let y = 0;

  const newPage = () => {
    page = doc.addPage([layout.width, layout.height]);
    y = layout.height - layout.margin.top;
  };
  newPage();

  const writeBlock = (text: string, font: PDFFont, size: number, indent = 0, preformatted = false) => {
    const lineHeight = size * 1.35;
    const contentWidth = layout.width - layout.margin.left - layout.margin.right;
    if (contentWidth - indent < 1) {
      throw new Error('PDF page content area is too narrow for the requested indentation');
    }
    if (layout.height - layout.margin.top - layout.margin.bottom < lineHeight) {
      throw new Error('PDF page content area is too short for the requested text size');
    }
    const maxWidth = contentWidth - indent;
    const lines = preformatted
      ? wrapPreformatted(text, font, size, maxWidth)
      : wrap(text, font, size, maxWidth);
    for (const line of lines) {
      if (y - lineHeight < layout.margin.bottom) newPage();
      if (line) {
        page.drawText(line, {
          x: layout.margin.left + indent,
          y: y - size,
          size,
          font,
        });
      }
      y -= lineHeight;
    }
  };

  let inCode = false;
  for (const sourceLine of markdownBody(markdown).split(/\r?\n/)) {
    if (/^\s*(```|~~~)/.test(sourceLine)) {
      inCode = !inCode;
      continue;
    }
    if (inCode) {
      writeBlock(printable(sourceLine), monospace, 9.5, 12, true);
      continue;
    }
    if (PAGE_BREAK.test(sourceLine)) {
      newPage();
      continue;
    }
    if (!sourceLine.trim()) {
      y -= 6;
      if (y < layout.margin.bottom) newPage();
      continue;
    }

    const heading = /^(#{1,6})\s+(.*)$/.exec(sourceLine);
    if (heading) {
      writeBlock(inlineText(heading[2]), bold, HEADING_SIZES[heading[1].length - 1]);
      y -= 3;
      continue;
    }

    const list = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/.exec(sourceLine);
    if (list) {
      const indent = Math.min(36, Math.floor(list[1].length / 2) * 12);
      writeBlock(`${list[2]} ${inlineText(list[3])}`, regular, 11, indent);
      continue;
    }

    const quote = /^\s*>\s?(.*)$/.exec(sourceLine);
    if (quote) {
      writeBlock(inlineText(quote[1]), regular, 10.5, 18);
      continue;
    }

    writeBlock(inlineText(sourceLine), regular, 11);
  }

  return Buffer.from(await doc.save());
}
