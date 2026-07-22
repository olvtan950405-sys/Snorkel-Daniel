// Git LFS thumbnail integrity.
//
// A thumbnail is committed as a Git LFS pointer file (the spec's v1 text format):
//   version https://git-lfs.github.com/spec/v1
//   oid sha256:<64 hex>
//   size <bytes>
// The real bytes live in the LFS object store at objects/<oid[0:2]>/<oid[2:4]>/<oid>.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

interface Pointer {
  oid: string;
  size: number;
}

function parsePointer(text: string): Pointer | null {
  let oid: string | null = null;
  let size: number | null = null;
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line.startsWith('oid sha256:')) {
      oid = line.slice('oid sha256:'.length).trim();
    } else if (line.startsWith('size ')) {
      size = Number(line.slice('size '.length).trim());
    }
  }
  if (oid === null || size === null || !Number.isInteger(size)) return null;
  return { oid, size };
}

function objectPath(objectsDir: string, oid: string): string {
  return join(objectsDir, oid.slice(0, 2), oid.slice(2, 4), oid);
}

export function verifyThumbnail(thumbnailsDir: string, objectsDir: string, name: string): boolean {
  let pointer: Pointer | null;
  try {
    pointer = parsePointer(readFileSync(join(thumbnailsDir, name), 'utf8'));
  } catch {
    return false;
  }
  if (pointer === null) return false;

  let bytes: Buffer;
  try {
    bytes = readFileSync(objectPath(objectsDir, pointer.oid));
  } catch {
    return false;
  }
  // Confirm the stored object is the expected size.
  return bytes.length === pointer.size;
}
