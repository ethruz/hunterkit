import { execFile } from 'node:child_process';

const SAFE_NAME = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$/;

export function resizeImage(fileName: string, width: number, done: (err: Error | null) => void) {
  if (!SAFE_NAME.test(fileName) || fileName.startsWith('-')) {
    return done(new Error('bad file name'));
  }
  if (!Number.isInteger(width) || width < 16 || width > 4096) {
    return done(new Error('bad width'));
  }
  execFile('convert', [`uploads/${fileName}`, '-resize', `${width}x`, `thumbs/${fileName}`], (err) => done(err));
}
