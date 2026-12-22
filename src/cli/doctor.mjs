import os from 'node:os';
import process from 'node:process';

import { doctorJson, formatDoctor, runDoctor } from '../doctor.mjs';
import { findGitBash } from './init.mjs';

const FLAGS = new Set(['--test', '--json']);

// `trustdex doctor [--test] [--json]`: read-only; exit 0 when every agent is OK,
// 1 when something needs attention.
export async function doctorCommand(args) {
  const unknown = args.slice(1).filter((word) => !FLAGS.has(word));
  if (unknown.length) throw new Error(`doctor takes only --test and --json (got ${unknown.length === 1 ? 'an unknown argument' : 'unknown arguments'}).`);
  const windows = process.platform === 'win32';
  // The same home folder init uses.
  const home = windows ? os.homedir() : process.env.HOME || os.homedir();
  const test = args.includes('--test');
  const report = runDoctor({ home, test, gitBash: windows ? findGitBash() : undefined });
  if (args.includes('--json')) console.log(JSON.stringify(doctorJson(report), null, 2));
  else console.log(formatDoctor(report, { tested: test }));
  if (report.agents.some((result) => result.status !== 'OK') ||
    report.skills?.findings.some((item) => item.action === 'block')) process.exitCode = 1;
}
