export type FileKind = 'file' | 'dir' | 'symlink';
export interface FileStat { ino: number; kind: FileKind; size: number; mode: number; uid: number; gid: number; nlink: number; atime_ns: number; mtime_ns: number; ctime_ns: number }
export interface Entry { name: string; stat: FileStat }
export interface Snapshot { name: string; path: string; created_ns: number }
export interface Acl { owner: number; group: number; mode: number; users: Record<string, number>; groups: Record<string, number> }
export interface User { name?: string; username?: string; uid?: number; gid?: number }
export class ApiError extends Error {
  constructor(public code: number, message: string, public status = 0) { super(message); this.name = 'ApiError'; }
}
const TOKEN_KEY = 'dtfs.session';
export function getToken(): string { return sessionStorage.getItem(TOKEN_KEY) ?? ''; }
export function setToken(token: string): void { if (token) sessionStorage.setItem(TOKEN_KEY, token); else sessionStorage.removeItem(TOKEN_KEY); }
export async function request<T>(path: string, method = 'GET', body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal });
  if (response.status === 204) return undefined as T;
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    if (response.status === 401) { setToken(''); window.dispatchEvent(new Event('dtfs:unauthorized')); }
    throw new ApiError(data?.error?.code ?? response.status, data?.error?.message ?? data?.message ?? `请求失败（${response.status}）`, response.status);
  }
  return data as T;
}
export async function rpc<T>(op: string, args: Record<string, unknown> = {}, signal?: AbortSignal): Promise<T> {
  const data = await request<{ ok: boolean; result?: T; error?: { code: number; message: string } }>('/api/v1/rpc', 'POST', { op, args }, signal);
  if (!data.ok) throw new ApiError(data.error?.code ?? 5, data.error?.message ?? '请求未完成');
  return data.result as T;
}
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let start = 0; start < bytes.length; start += 8192) binary += String.fromCharCode(...bytes.subarray(start, start + 8192));
  return btoa(binary);
}
export function base64ToBytes(text: string): Uint8Array { return Uint8Array.from(atob(text), value => value.charCodeAt(0)); }
export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === 75) return '目录超过浏览上限，请输入准确路径访问文件。';
    if (error.code === 13 || error.code === 1 || error.status === 403) return '没有权限执行此操作，请联系目录所有者。';
    if (error.code === 116) return '文件版本已变化，请刷新后重试。';
  }
  return error instanceof Error ? error.message : '请求失败，请刷新后重试。';
}
export function normalizePath(raw: string): string {
  const parts = raw.split('/').filter(Boolean);
  if (parts.some(part => part === '.' || part === '..' || part.includes('\0'))) throw new Error('路径不能包含 .、.. 或空字符。');
  return `/${parts.join('/')}`;
}
export function childPath(parent: string, name: string): string {
  if (!name || name.includes('/') || name === '.' || name === '..' || name.includes('\0')) throw new Error('名称不能为空或包含路径分隔符。');
  return `${parent === '/' ? '' : normalizePath(parent)}/${name}`;
}
export function safeReturnTo(raw: string | null): string {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.includes('\\') || raw.startsWith('/login')) return '/files/default';
  return raw;
}
export function formatBytes(value: number): string {
  if (!Number.isFinite(value) || value < 0) return '—';
  if (value < 1024) return `${value} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB']; let n = value / 1024; let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(1)} ${units[i]}`;
}
export function checkedDownloadUrl(raw: string, origin: string): string {
  const url = new URL(raw, origin);
  if (url.origin !== origin || url.username || url.password || url.pathname !== '/api/v1/download' || url.hash || !url.searchParams.get('ticket') || [...url.searchParams.keys()].some(key => key !== 'ticket')) throw new Error('服务器返回了无效的下载地址。');
  return url.href;
}
