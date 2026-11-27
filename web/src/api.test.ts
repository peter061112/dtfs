import { describe, expect, it } from 'vitest';
import { ApiError, base64ToBytes, bytesToBase64, checkedDownloadUrl, childPath, errorMessage, formatBytes, normalizePath, safeReturnTo } from './api';
describe('path and transport contracts', () => {
  it('preserves names and refuses ambiguous paths', () => {
    expect(normalizePath('/目录/a b/')).toBe('/目录/a b');
    expect(childPath('/', 'x')).toBe('/x');
    expect(() => childPath('/', '../x')).toThrow();
    expect(() => normalizePath('/a/../b')).toThrow();
    expect(() => normalizePath('/a/\0')).toThrow();
  });
  it('does not allow external or protocol relative login redirects', () => {
    for (const s of ['//host/x', 'https://host/x', '/\\host/x', '/login?next=x']) expect(safeReturnTo(s)).toBe('/files/default');
    expect(safeReturnTo('/files/default?path=%2Fa')).toBe('/files/default?path=%2Fa');
  });
  it('roundtrips arbitrary binary bytes without text transcoding', () => {
    const bytes = Uint8Array.from({ length: 70000 }, (_, n) => n % 256);
    expect(base64ToBytes(bytesToBase64(bytes))).toEqual(bytes);
    expect(bytesToBase64(new Uint8Array())).toBe('');
  });
  it('distinguishes directory guard and permission errors from empty results', () => {
    expect(errorMessage(new ApiError(75, 'limit'))).toContain('准确路径');
    expect(errorMessage(new ApiError(13, 'denied'))).toContain('没有权限');
    expect(errorMessage(new ApiError(116, 'stale'))).toContain('版本');
  });
  it('accepts only same-origin short-lived download tickets', () => {
    expect(checkedDownloadUrl('/api/v1/download?ticket=abc', 'https://dtfs.test')).toBe('https://dtfs.test/api/v1/download?ticket=abc');
    for (const url of ['https://other.test/api/v1/download?ticket=abc', '/api/v1/download', '/api/v1/download?token=secret', '/api/v1/download?ticket=abc#x']) expect(() => checkedDownloadUrl(url, 'https://dtfs.test')).toThrow();
  });
  it('formats zero and missing values without inventing usage', () => {
    expect(formatBytes(0)).toBe('0 B'); expect(formatBytes(1048576)).toBe('1.0 MiB'); expect(formatBytes(NaN)).toBe('—');
  });
});
