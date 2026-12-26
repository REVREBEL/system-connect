#!/usr/bin/env node

import assert from 'assert';
import fs from 'fs/promises';
import path from 'path';
import { createRequire } from 'module';
import { inflateSync } from 'zlib';
import { configManager } from '../dist/config-manager.js';
import { writePdf } from '../dist/tools/filesystem.js';
import { mdToPdfPackage, parseMarkdownToPdfOffline, parsePdfToMarkdown } from '../dist/tools/pdf/index.js';
import { createTempDir, isTestHome } from './helpers/test-env.js';
import { runIfMain, skip } from './helpers/run-if-main.js';

const require = createRequire(import.meta.url);
const { PDFDocument } = require('pdf-lib');

/** Text strings drawn by pdf-lib, before any extractor whitespace normalization. */
async function drawnText(bytes) {
  const doc = await PDFDocument.load(bytes);
  const lines = [];
  for (const page of doc.getPages()) {
    const contents = page.node.Contents();
    const refs = typeof contents.asArray === 'function' ? contents.asArray() : [contents];
    for (const ref of refs) {
      const stream = doc.context.lookup(ref);
      const operators = inflateSync(stream.contents).toString('latin1');
      for (const match of operators.matchAll(/<([0-9A-Fa-f]+)> Tj/g)) {
        lines.push(Buffer.from(match[1], 'hex').toString('latin1'));
      }
    }
  }
  return lines;
}

async function run() {
  if (!isTestHome()) return skip('Offline PDF tests: run through the test runner (it uses a temporary home)');

  const workspace = createTempDir('dc-test-pdf-offline-');
  const originalConfig = await configManager.getConfig();
  await configManager.setValue('allowedDirectories', [workspace]);
  try {
    const markdown = `---\ntitle: offline\n---\n# Offline Renderer\n\nA **portable** document with a [link](https://example.com) and Café text.\n\n- one\n- two\n\n\`\`\`js\nfunction f() {\n  if (x) {\n\treturn 1;\n  }\n}\n\`\`\`\n\n\`\`\`\n<div style="page-break-before: always;"></div>\n\`\`\`\n\n<div style="page-break-before: always;"></div>\n\n# Second Page\n\n${'wrap'.repeat(200)} 😀`;
    const bytes = await parseMarkdownToPdfOffline(markdown, {
      pdf_options: { format: 'A3', landscape: true, margin: { top: '1in', left: '20mm' } },
    });
    const doc = await PDFDocument.load(bytes);
    assert.strictEqual(doc.getPageCount(), 2, 'explicit markdown page breaks create pages; a code-fence page-break string does not');
    const { width, height } = doc.getPage(0).getSize();
    assert(Math.round(width) === 1191 && Math.round(height) === 842, 'A3 landscape dimensions are honored');
    const output = path.join(workspace, 'direct.pdf');
    await fs.writeFile(output, bytes);
    const parsed = await parsePdfToMarkdown(output);
    assert.match(parsed.pages[0].text, /Offline Renderer/);
    assert.match(parsed.pages[0].text, /Café text/);
    const drawn = await drawnText(bytes);
    assert(drawn.includes('function f() {'));
    assert(drawn.includes('  if (x) {'), 'code indentation is preserved in the PDF content stream');
    assert(drawn.includes('    return 1;'), 'tabs in code become spaces without collapsing indentation');
    assert(drawn.includes('<div style="page-break-before: always;"></div>'), 'page-break-looking text inside code stays as code');
    assert.match(parsed.pages[1].text, /Second Page/);
    console.log('✓ direct pdf-lib rendering handles markdown, code whitespace, Unicode fallback, layout, and page breaks');

    await assert.rejects(
      () => parseMarkdownToPdfOffline('# Narrow', { pdf_options: { margin: { left: '300pt', right: '300pt' } } }),
      /content area is too narrow/,
    );
    await assert.rejects(
      () => parseMarkdownToPdfOffline('# Short', { pdf_options: { margin: { top: '500pt', bottom: '500pt' } } }),
      /content area is too short/,
    );
    await assert.rejects(
      () => parseMarkdownToPdfOffline('# Zero', { pdf_options: { width: '0' } }),
      /Invalid PDF width/,
    );
    await assert.rejects(
      () => parseMarkdownToPdfOffline('# Too short', { pdf_options: { width: '200pt', height: '30pt', margin: 0 } }),
      /content area is too short for the requested text size/,
    );
    console.log('✓ degenerate offline dimensions and margins are rejected before drawing');

    // Prove the selected path cannot fall back to md-to-pdf or Chrome, even by
    // resolving render options after the file is written.
    const originalLoad = mdToPdfPackage.load;
    mdToPdfPackage.load = () => { throw new Error('md-to-pdf must not load in offline mode'); };
    try {
      const viaTool = path.join(workspace, 'via-tool.pdf');
      await writePdf(viaTool, '# Tool Offline\n\nNo browser required.', undefined, { offline: true });
      assert((await fs.stat(viaTool)).size > 0);

      const inserted = path.join(workspace, 'inserted.pdf');
      await writePdf(viaTool, [{ type: 'insert', pageIndex: 1, markdown: '# Offline Insert' }], inserted, { offline: true });
      const insertedDoc = await PDFDocument.load(await fs.readFile(inserted));
      assert.strictEqual(insertedDoc.getPageCount(), 2);
      const insertedText = await parsePdfToMarkdown(inserted);
      assert.match(insertedText.pages[1].text, /Offline Insert/);
    } finally {
      mdToPdfPackage.load = originalLoad;
    }
    console.log('✓ write_pdf options.offline bypasses md-to-pdf for creation and insertion');
  } finally {
    await configManager.updateConfig(originalConfig);
    await fs.rm(workspace, { recursive: true, force: true });
  }
}

runIfMain(import.meta.url, run);
