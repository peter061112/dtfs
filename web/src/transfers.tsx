import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { ApiError, bytesToBase64, childPath, errorMessage, rpc } from './api';
import { hashFile, parseResumeRecords, sameFileMetadata, UPLOAD_CHUNK_SIZE, type ResumeRecord } from './resume';
export type TransferState = 'awaiting-file' | 'queued' | 'verifying' | 'uploading' | 'accepted' | 'durable' | 'failed' | 'cancelling' | 'cancelled';
export interface Transfer { key: string; path: string; total: number; done: number; state: TransferState; error?: string; id?: string }
interface Item { file: File | null; record: Transfer; cancel: AbortController; lastModified: number; digest?: string; committed?: boolean }
interface Context { rows: Transfer[]; storageError: string; enqueue: (files: File[], parent: string) => void; cancel: (key: string) => void; retry: (key: string) => void; resume: (key: string, file: File) => void; clear: () => void }
const TransferContext = createContext<Context | null>(null);
function storageKey(actor: string) { return `dtfs.uploads.v1.${encodeURIComponent(actor)}`; }
function restoredItems(key: string): Map<string, Item> {
  let records: ResumeRecord[] = [];
  try { records = parseResumeRecords(localStorage.getItem(key)); } catch { /* Browsers can disable local storage; report this on persistence. */ }
  return new Map(records.map(saved => [saved.id, {
    file: null, cancel: new AbortController(), lastModified: saved.lastModified, digest: saved.digest,
    record: { key: saved.id, id: saved.id, path: saved.path, total: saved.size, done: 0, state: 'awaiting-file' },
  }]));
}
export function TransferProvider({ actor, children }: { actor: string; children: ReactNode }) {
  const key = storageKey(actor);
  const [items] = useState(() => restoredItems(key));
  const busy = useRef(false); const disposed = useRef(false);
  const [rows, setRows] = useState<Transfer[]>(() => Array.from(items.values(), item => ({ ...item.record })));
  const [storageError, setStorageError] = useState('');
  const publish = () => {
    const saved = Array.from(items.values()).filter(item => item.record.id && item.digest && !item.committed).map(item => ({ id: item.record.id!, path: item.record.path, size: item.record.total, lastModified: item.lastModified, digest: item.digest! }));
    try { saved.length ? localStorage.setItem(key, JSON.stringify(saved)) : localStorage.removeItem(key); if (!disposed.current) setStorageError(''); }
    catch { if (!disposed.current) setStorageError('浏览器无法保存续传记录；关闭或刷新页面后需要重新上传。'); }
    if (!disposed.current) setRows(Array.from(items.values(), item => ({ ...item.record })));
  };
  useEffect(() => {
    disposed.current = false;
    return () => { disposed.current = true; for (const item of items.values()) item.cancel.abort('view-disposed'); };
  }, [items]);
  async function cleanup(item: Item) {
    item.record.state = 'cancelling'; publish();
    try { if (item.record.id) await rpc('upload_abort', { id: item.record.id }); item.record.id = undefined; item.record.error = undefined; }
    catch (error) {
      if (error instanceof ApiError && error.code === 116 && item.record.id) {
        try { const state = await rpc<{ completed: boolean }>('upload_query', { id: item.record.id }); if (state.completed) { item.committed = true; item.record.id = undefined; item.record.state = 'failed'; item.record.error = '取消前文件已发布，无法撤回。点击重试仅完成持久化。'; publish(); return; } } catch { /* Keep the original cleanup failure and the resumable ID. */ }
      }
      item.record.error = `取消清理未确认：${errorMessage(error)}`;
    }
    item.record.state = 'cancelled'; publish();
  }
  async function pump() {
    if (busy.current || disposed.current) return;
    busy.current = true;
    try {
      for (const item of items.values()) {
        if (disposed.current) break;
        if (item.record.state !== 'queued' || !item.file) continue;
        const { record, file, cancel } = item;
        try {
          if (item.committed) {
            record.state = 'accepted'; publish();
            await rpc('fsync', { path: record.path }, cancel.signal);
            record.state = 'durable'; record.error = undefined; publish(); continue;
          }
          record.state = 'verifying'; record.done = 0; publish();
          const digest = await hashFile(file, cancel.signal, done => { record.done = done; publish(); });
          if (item.digest && item.digest !== digest) throw new Error('选择的文件内容与原上传不一致，已拒绝续传。请重新选择原文件。');
          item.digest = digest;
          record.state = 'uploading'; record.done = 0; publish();
          const parts = record.path.split('/').filter(Boolean); let parent = '';
          for (const part of parts.slice(0, -1)) {
            parent += '/' + part;
            try { await rpc('mkdir', { path: parent, mode: 0o755 }, cancel.signal); }
            catch (error) { if (!(error instanceof ApiError) || error.code !== 17) throw error; }
          }
          if (record.id) {
            const info = await rpc<{ received: number; size: number; path: string; completed?: boolean }>('upload_query', { id: record.id }, cancel.signal);
            if (info.size !== file.size || info.path !== record.path || !Number.isSafeInteger(info.received) || info.received < 0 || info.received > file.size) throw new Error('服务端上传状态不匹配，请取消后重新上传。');
            record.done = info.received;
            if (info.completed) {
              record.id = undefined; item.committed = true; record.state = 'accepted'; publish();
              await rpc('fsync', { path: record.path }, cancel.signal); record.state = 'durable'; publish(); continue;
            }
          } else {
            const result = await rpc<{ id: string }>('upload_begin', { path: record.path, size: file.size }, cancel.signal);
            record.id = result.id; record.done = 0; publish();
          }
          for (let offset = record.done; offset < file.size; offset += UPLOAD_CHUNK_SIZE) {
            cancel.signal.throwIfAborted();
            const bytes = new Uint8Array(await file.slice(offset, offset + UPLOAD_CHUNK_SIZE).arrayBuffer());
            const response = await rpc<{ offset: number; written: number }>('upload_part', { id: record.id, offset, data: bytesToBase64(bytes) }, cancel.signal);
            if (response.offset !== offset + bytes.byteLength || response.written !== bytes.byteLength) throw new Error('服务端未确认完整分片，上传已停止。');
            record.done = response.offset; publish();
          }
          await rpc('upload_commit', { id: record.id, expected_digest: item.digest }, cancel.signal);
          record.id = undefined; item.committed = true; record.state = 'accepted'; publish();
          await rpc('fsync', { path: record.path }, cancel.signal);
          record.state = 'durable'; record.error = undefined;
        } catch (error) {
          if (disposed.current) { publish(); break; }
          if (cancel.signal.aborted) await cleanup(item);
          else { record.state = 'failed'; record.error = errorMessage(error); }
        }
        publish();
      }
    } finally {
      busy.current = false;
      // A previously visited row may have been queued again while another row ran.
      if (!disposed.current && Array.from(items.values()).some(item => item.record.state === 'queued' && item.file)) void pump();
    }
  }
  function enqueue(files: File[], parent: string) {
    if (items.size + files.length > 1000) throw new Error('单次页面最多保留 1000 个传输，请先清理已完成记录。');
    const additions = files.map(file => {
      const relative = file.webkitRelativePath || file.name;
      const path = relative.split('/').reduce((acc, part) => childPath(acc, part), parent);
      const itemKey = crypto.randomUUID(); return { itemKey, file, path };
    });
    for (const { itemKey, file, path } of additions) items.set(itemKey, { file, lastModified: file.lastModified, cancel: new AbortController(), record: { key: itemKey, path, total: file.size, done: 0, state: 'queued' } });
    publish(); void pump();
  }
  function cancel(itemKey: string) {
    const item = items.get(itemKey); if (!item || item.record.state === 'durable' || item.committed) return;
    if (['verifying', 'uploading'].includes(item.record.state)) item.cancel.abort('user-cancelled');
    else void cleanup(item);
  }
  function retry(itemKey: string) {
    const item = items.get(itemKey); if (!item || !['failed', 'cancelled'].includes(item.record.state)) return;
    if (!item.file) { item.record.state = 'awaiting-file'; publish(); return; }
    item.cancel = new AbortController(); item.record.state = 'queued'; item.record.error = undefined; publish(); void pump();
  }
  function resume(itemKey: string, file: File) {
    const item = items.get(itemKey); if (!item || !['awaiting-file', 'failed', 'cancelled'].includes(item.record.state)) return;
    if (!sameFileMetadata({ size: item.record.total, lastModified: item.lastModified }, file)) {
      item.record.error = '文件大小或修改时间与原上传不一致，请选择原文件。'; publish(); return;
    }
    item.file = file; item.cancel = new AbortController(); item.record.state = 'queued'; item.record.error = undefined; publish(); void pump();
  }
  function clear() {
    for (const [itemKey, item] of items) if (item.record.state === 'durable' || (item.record.state === 'cancelled' && !item.record.id)) items.delete(itemKey);
    publish();
  }
  return <TransferContext.Provider value={{ rows, storageError, enqueue, cancel, retry, resume, clear }}>{children}</TransferContext.Provider>;
}
export function useTransfers() { const value = useContext(TransferContext); if (!value) throw new Error('TransferProvider missing'); return value; }
