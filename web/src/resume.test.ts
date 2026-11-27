import { describe, expect, it } from 'vitest';
import { hashFile, parseResumeRecords, sameFileMetadata, UPLOAD_CHUNK_SIZE } from './resume';
describe('cross-refresh upload recovery', () => {
  const valid = { id: 'upload-1', path: '/ci/a.bin', size: 3, lastModified: 42, digest: 'a'.repeat(64) };
  it('loads only bounded validated metadata and strips unexpected fields', () => {
    expect(parseResumeRecords(JSON.stringify([{ ...valid, token: 'must-not-survive' }, valid, { ...valid, id: 'bad', size: -1 }]))).toEqual([valid]);
    expect(parseResumeRecords('{')).toEqual([]); expect(parseResumeRecords(JSON.stringify(Array.from({ length: 1001 }, () => valid)))).toEqual([]);
    expect(parseResumeRecords(JSON.stringify([{ ...valid, digest: 'invalid' }]))).toEqual([]);
  });
  it('requires both size and modification time before digest verification', () => {
    expect(sameFileMetadata(valid, { size: 3, lastModified: 42 })).toBe(true);
    expect(sameFileMetadata(valid, { size: 3, lastModified: 43 })).toBe(false);
  });
  it('uses independent standard SHA-256 vectors', async () => {
    const signal = new AbortController().signal;
    expect(await hashFile(new Blob(['abc']), signal)).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(await hashFile(new Blob(), signal)).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  });
  it('never reads a whole large file and stops on cancellation', async () => {
    const source = new Blob([new Uint8Array(UPLOAD_CHUNK_SIZE * 2 + 3)]);
    const abort = new AbortController(); const progress: number[] = [];
    await expect(hashFile(source, abort.signal, done => { progress.push(done); abort.abort(); })).rejects.toThrow();
    expect(progress).toEqual([UPLOAD_CHUNK_SIZE]);
  });
});
