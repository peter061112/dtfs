import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex } from '@noble/hashes/utils';
export const UPLOAD_CHUNK_SIZE = 1024 * 1024;
export interface ResumeRecord { id: string; path: string; size: number; lastModified: number; digest: string }
export function parseResumeRecords(raw: string | null): ResumeRecord[] {
  if (!raw) return [];
  try {
    const data: unknown = JSON.parse(raw);
    if (!Array.isArray(data) || data.length > 1000) return [];
    const seen = new Set<string>();
    return data.filter((item): item is ResumeRecord => {
      if (!item || typeof item !== 'object') return false;
      const value = item as ResumeRecord;
      if (typeof value.id !== 'string' || value.id.length < 1 || value.id.length > 256 || seen.has(value.id)) return false;
      if (typeof value.path !== 'string' || !value.path.startsWith('/') || value.path.length > 4096 || value.path.includes('\0')) return false;
      if (!Number.isSafeInteger(value.size) || value.size < 0 || !Number.isSafeInteger(value.lastModified) || value.lastModified < 0) return false;
      if (typeof value.digest !== 'string' || !/^[0-9a-f]{64}$/.test(value.digest)) return false;
      seen.add(value.id); return true;
    }).map(({ id, path, size, lastModified, digest }) => ({ id, path, size, lastModified, digest }));
  } catch { return []; }
}
export async function hashFile(file: Blob, signal: AbortSignal, onProgress?: (done: number) => void): Promise<string> {
  const hash = sha256.create();
  try {
    for (let offset = 0; offset < file.size; offset += UPLOAD_CHUNK_SIZE) {
      signal.throwIfAborted();
      const bytes = new Uint8Array(await file.slice(offset, offset + UPLOAD_CHUNK_SIZE).arrayBuffer());
      signal.throwIfAborted(); hash.update(bytes); onProgress?.(offset + bytes.byteLength);
    }
    signal.throwIfAborted(); return bytesToHex(hash.digest());
  } finally { hash.destroy(); }
}
export function sameFileMetadata(record: Pick<ResumeRecord, 'size' | 'lastModified'>, file: Pick<File, 'size' | 'lastModified'>): boolean {
  return record.size === file.size && record.lastModified === file.lastModified;
}
