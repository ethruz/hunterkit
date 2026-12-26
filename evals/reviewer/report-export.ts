import { exec } from 'node:child_process';

export function exportReport(reportDir: string, done: (err: Error | null) => void) {
  const archive = `/tmp/exports/${Date.now()}.tgz`;
  exec(`tar -czf ${archive} ${reportDir}`, (err) => done(err));
}
