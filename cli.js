#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { scan } from './scan.js';

try {
  const { values, positionals } = parseArgs({
    options: { json: { type: 'boolean' }, 'fail-on-findings': { type: 'boolean' }, help: { type: 'boolean', short: 'h' } },
    allowPositionals: true
  });
  if (values.help) {
    console.log('Usage: crypto-inventory [directory] [--json] [--fail-on-findings]');
  } else {
    if (positionals.length > 1) throw new Error('Expected one directory.');
    const report = await scan(positionals[0] ?? '.');
    if (values['fail-on-findings'] && report.findings.length) process.exitCode = 2;
    if (values.json) console.log(JSON.stringify(report, null, 2));
    else {
      for (const item of report.findings) {
        const location = item.line ? item.file + ':' + item.line : item.file;
        if (item.kind === 'jwt-operation') {
          const via = item.via.map(step => step.symbol + ':' + step.line);
          console.log(location, item.api, item.name, '←', [...via, item.file + ':' + item.definitionLine].join(' ← '));
        } else {
          console.log(location, item.kind, item.api ?? item.property ?? item.section, item.name);
        }
      }
      console.log(report.filesScanned, 'files scanned,', report.findings.length, 'indicators');
    }
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
