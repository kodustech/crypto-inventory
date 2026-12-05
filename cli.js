#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { scan } from './scan.js';

try {
  const { values, positionals } = parseArgs({
    options: { json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } },
    allowPositionals: true
  });
  if (values.help) {
    console.log('Usage: crypto-inventory [directory] [--json]');
  } else {
    if (positionals.length > 1) throw new Error('Expected one directory.');
    const report = scan(positionals[0] ?? '.');
    if (values.json) console.log(JSON.stringify(report, null, 2));
    else {
      for (const item of report.findings) {
        const location = item.line ? item.file + ':' + item.line : item.file;
        console.log(location, item.kind, item.property ?? item.section, item.name);
      }
      console.log(report.filesScanned, 'files scanned,', report.findings.length, 'indicators');
    }
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
