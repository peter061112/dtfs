import { createContext, useCallback, useContext, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link, NavLink, Navigate, Outlet, Route, Routes, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import Alert from '@mui/material/Alert';
import Button from '@mui/material/Button';
import CircularProgress from '@mui/material/CircularProgress';
import Dialog from '@mui/material/Dialog';
import DialogActions from '@mui/material/DialogActions';
import DialogContent from '@mui/material/DialogContent';
import DialogTitle from '@mui/material/DialogTitle';
import LinearProgress from '@mui/material/LinearProgress';
import Menu from '@mui/material/Menu';
import MenuItem from '@mui/material/MenuItem';
import Pagination from '@mui/material/Pagination';
import Stack from '@mui/material/Stack';
import Table from '@mui/material/Table';
import TableBody from '@mui/material/TableBody';
import TableCell from '@mui/material/TableCell';
import TableHead from '@mui/material/TableHead';
import TableRow from '@mui/material/TableRow';
import TextField from '@mui/material/TextField';
import Typography from '@mui/material/Typography';
import { ApiError, type Acl, type Entry, type FileStat, type Snapshot, type User, checkedDownloadUrl, childPath, errorMessage, formatBytes, getToken, normalizePath, request, rpc, safeReturnTo, setToken } from './api';
import { TransferProvider, useTransfers } from './transfers';

interface Auth { user: User | null; loading: boolean; refresh: () => Promise<void>; logout: () => Promise<void> }
const AuthContext = createContext<Auth | null>(null);
function useAuth() { const value = useContext(AuthContext); if (!value) throw new Error('Auth missing'); return value; }
function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null); const [loading, setLoading] = useState(true);
  const refresh = useCallback(async () => {
    if (!getToken()) { setUser(null); setLoading(false); return; }
    try { const result = await request<{ user: User }>('/api/v1/session'); setUser(result.user); }
    catch { setUser(null); } finally { setLoading(false); }
  }, []);
  useEffect(() => { void refresh(); const clear = () => setUser(null); window.addEventListener('dtfs:unauthorized', clear); return () => window.removeEventListener('dtfs:unauthorized', clear); }, [refresh]);
  async function logout() { await request('/api/v1/session', 'DELETE'); setToken(''); setUser(null); }
  return <AuthContext.Provider value={{ user, loading, refresh, logout }}>{children}</AuthContext.Provider>;
}
function useTitle(title: string) { useEffect(() => { document.title = `${title} | DTFS`; }, [title]); }
function ErrorAlert({ error }: { error: unknown }) { return error ? <Alert severity="error" sx={{ mb: 2 }} role="alert">{errorMessage(error)}</Alert> : null; }
function Protected() {
  const { user, loading } = useAuth(); const location = useLocation();
  if (loading) return <div className="empty"><CircularProgress aria-label="正在验证会话"/></div>;
  return user ? <TransferProvider key={String(user.uid ?? user.username ?? user.name)} actor={String(user.uid ?? user.username ?? user.name)}><Shell/></TransferProvider> : <Navigate replace to={`/login?returnTo=${encodeURIComponent(location.pathname + location.search)}`}/>;
}
function Shell() {
  const { user, logout } = useAuth(); const { rows: transferRows } = useTransfers(); const activeTransfer = transferRows.some(row => ['queued', 'verifying', 'uploading', 'accepted', 'cancelling'].includes(row.state)); const [collapsed, setCollapsed] = useState(false); const [error, setError] = useState<unknown>();
  const tabs = [['/files/default', '文件'], ['/transfers', '传输'], ['/snapshots/default', '快照'], ['/status', '状态'], ['/help', '帮助']];
  return <div className={`shell ${collapsed ? 'collapsed' : ''}`}>
    <a href="#main" className="skip-link">跳到主要内容</a>
    <aside className="sidebar"><div className="brand"><strong>DTFS</strong><Button aria-label={collapsed ? '展开导航' : '收起导航'} onClick={() => setCollapsed(!collapsed)}>{collapsed ? '+' : '−'}</Button></div>
      <nav className="navigation" aria-label="主导航">{tabs.map(([to, text]) => <NavLink key={to} to={to}>{text}</NavLink>)}</nav></aside>
    <main id="main" className="workspace"><div className="topbar"><span aria-label="当前用户">{user?.name ?? user?.username ?? `用户 ${user?.uid ?? ''}`}</span><Button disabled={activeTransfer} onClick={() => void logout().catch(setError)}>退出登录</Button></div><ErrorAlert error={error}/><Outlet/></main>
  </div>;
}
function LoginPage() {
  useTitle('登录'); const { user, refresh } = useAuth(); const [params] = useSearchParams(); const navigate = useNavigate();
  const [username, setUsername] = useState(''); const [password, setPassword] = useState(''); const [error, setError] = useState<unknown>(); const [busy, setBusy] = useState(false);
  const returnTo = safeReturnTo(params.get('returnTo'));
  if (user) return <Navigate replace to={returnTo}/>;
  async function submit(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError(undefined);
    try { const result = await request<{ token: string; user: User }>('/api/v1/session', 'POST', { username, password }); setToken(result.token); setPassword(''); await refresh(); navigate(returnTo, { replace: true }); }
    catch (error) { setError(error); } finally { setBusy(false); }
  }
  return <main className="login"><Typography variant="h1" sx={{ mb: 3 }}>登录 DTFS</Typography><ErrorAlert error={error}/><form onSubmit={submit}>
    <TextField label="账号" name="username" autoComplete="username" required value={username} onChange={e => setUsername(e.target.value)}/>
    <TextField label="密码" name="password" type="password" autoComplete="current-password" required value={password} onChange={e => setPassword(e.target.value)}/>
    <Button variant="contained" type="submit" disabled={busy}>{busy ? '正在登录…' : '登录'}</Button>
  </form></main>;
}
interface Action { op: 'mkdir' | 'rename' | 'clone' | 'unlink' | 'rmdir' | 'snapshot' | 'acl'; path: string; title: string }
function FilesPage() {
  const [params, setParams] = useSearchParams(); const navigate = useNavigate();
  const path = params.get('path') || '/'; const query = params.get('q') || ''; const page = Math.max(1, Number(params.get('page')) || 1);
  useTitle(`${path} · 文件`);
  const [pathInput, setPathInput] = useState(path); const [entries, setEntries] = useState<Entry[]>([]); const [loading, setLoading] = useState(false); const [error, setError] = useState<unknown>(); const [notice, setNotice] = useState('');
  const [fileView, setFileView] = useState(false);
  const [revision, setRevision] = useState(0); const [action, setAction] = useState<Action | null>(null); const [menu, setMenu] = useState<{ anchor: HTMLElement; entry: Entry } | null>(null);
  const fileInput = useRef<HTMLInputElement>(null); const directoryInput = useRef<HTMLInputElement>(null); const transfers = useTransfers();
  useEffect(() => { setPathInput(path); }, [path]);
  useEffect(() => {
    const controller = new AbortController(); setLoading(true); setError(undefined); setEntries([]); setFileView(false);
    rpc<Entry[]>('list', { path }, controller.signal).then(result => { if (!controller.signal.aborted) setEntries(result); }).catch(async error => {
      if (controller.signal.aborted) return;
      if (error instanceof ApiError && error.code === 20) {
        try { const stat = await rpc<FileStat>('stat', { path }, controller.signal); if (!controller.signal.aborted) { setEntries([{ name: path.split('/').at(-1)!, stat }]); setFileView(true); } }
        catch (failure) { if (!controller.signal.aborted) setError(failure); }
      } else setError(error);
    }).finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [path, revision]);
  const filtered = entries.filter(entry => entry.name.toLocaleLowerCase().includes(query.toLocaleLowerCase())).sort((a, b) => (a.stat.kind === 'dir' ? 0 : 1) - (b.stat.kind === 'dir' ? 0 : 1) || a.name.localeCompare(b.name));
  const pages = Math.max(1, Math.ceil(filtered.length / 100)); const actualPage = Math.min(page, pages); const visible = filtered.slice((actualPage - 1) * 100, actualPage * 100);
  function entryPath(entry: Entry) { return fileView ? path : childPath(path, entry.name); }
  function openPath(event: FormEvent) { event.preventDefault(); try { setParams({ path: normalizePath(pathInput) }); } catch (error) { setError(error); } }
  function addFiles(files: File[]) { try { if (fileView) throw new Error('请前往目标目录后上传。'); transfers.enqueue(files, path); navigate('/transfers'); } catch (error) { setError(error); } }
  async function download(entry: Entry) {
    setError(undefined);
    try {
      const result = await rpc<{ url: string }>('download_ticket', { path: entryPath(entry) });
      const url = checkedDownloadUrl(result.url, window.location.origin);
      const anchor = document.createElement('a');
      anchor.href = url; anchor.download = entry.name; anchor.rel = 'noreferrer'; anchor.referrerPolicy = 'no-referrer';
      // A short-lived server ticket lets the browser stream directly to disk.
      // Neither a bearer token nor the response body is copied into application storage.
      document.body.appendChild(anchor); anchor.click(); anchor.remove();
    } catch (error) { setError(error); }
  }
  function begin(op: Action['op'], entry?: Entry) {
    const selectedPath = entry ? entryPath(entry) : path;
    const titles = { mkdir: '新建目录', rename: '重命名', clone: '克隆到新路径', unlink: '删除文件', rmdir: '删除空目录', snapshot: '创建持久快照', acl: '路径权限' };
    setAction({ op, path: selectedPath, title: titles[op] }); setMenu(null);
  }
  const crumbs = path.split('/').filter(Boolean);
  return <>
    <div className="topbar"><Typography variant="h1">文件</Typography><Stack direction="row" spacing={1}><Button disabled={fileView} onClick={() => begin('mkdir')}>新建目录</Button><Button disabled={fileView} onClick={() => directoryInput.current?.click()}>上传目录</Button><Button disabled={fileView} variant="contained" onClick={() => fileInput.current?.click()}>上传文件</Button></Stack></div>
    <nav className="breadcrumbs" aria-label="路径"><Link to="/files/default">根目录</Link>{crumbs.map((name, i) => <span key={i}> / <Link to={`/files/default?path=${encodeURIComponent('/' + crumbs.slice(0, i + 1).join('/'))}`}>{name}</Link></span>)}</nav>
    <div className="toolbar"><form onSubmit={openPath}><TextField label="准确路径" fullWidth value={pathInput} onChange={e => setPathInput(e.target.value)}/><Button type="submit">前往</Button></form><TextField label="筛选当前目录" value={query} onChange={e => { const next = new URLSearchParams(params); e.target.value ? next.set('q', e.target.value) : next.delete('q'); next.delete('page'); setParams(next, { replace: true }); }}/><Button onClick={() => setRevision(n => n + 1)}>刷新</Button></div>
    <input className="upload-input" ref={fileInput} type="file" multiple aria-label="选择上传文件" onChange={e => { addFiles(Array.from(e.target.files ?? [])); e.target.value = ''; }}/>
    <input className="upload-input" ref={directoryInput} type="file" multiple aria-label="选择上传目录" {...({ webkitdirectory: '' } as Record<string, string>)} onChange={e => { addFiles(Array.from(e.target.files ?? [])); e.target.value = ''; }}/>
    <div className="dropzone" onDragOver={e => e.preventDefault()} onDrop={e => { e.preventDefault(); addFiles(Array.from(e.dataTransfer.files)); }}><Button onClick={() => fileInput.current?.click()}>选择文件</Button> 或将文件拖到这里</div>
    <ErrorAlert error={error}/>{notice && <Alert severity="success" onClose={() => setNotice('')} sx={{ mb: 2 }}>{notice}</Alert>}
    {loading ? <LinearProgress aria-label="正在读取目录"/> : !error && <>
      {visible.length === 0 ? <div className="empty">{query ? '没有匹配的文件，请调整筛选。' : '目录为空，可以上传文件或新建目录。'}</div> : <div className="table-wrap"><Table aria-label="文件列表"><TableHead><TableRow><TableCell>名称</TableCell><TableCell>类型</TableCell><TableCell align="right">大小</TableCell><TableCell>权限</TableCell><TableCell>修改时间</TableCell><TableCell>操作</TableCell></TableRow></TableHead><TableBody>
        {visible.map(entry => <TableRow key={entry.name}><TableCell className="name">{entry.stat.kind === 'dir' ? <Link to={`/files/default?path=${encodeURIComponent(childPath(path, entry.name))}`}>{entry.name}/</Link> : entry.name}</TableCell><TableCell>{{ dir: '目录', file: '文件', symlink: '链接' }[entry.stat.kind]}</TableCell><TableCell align="right" className="number">{entry.stat.kind === 'dir' ? '—' : formatBytes(entry.stat.size)}</TableCell><TableCell>{(entry.stat.mode & 0o7777).toString(8)}</TableCell><TableCell>{new Date(entry.stat.mtime_ns / 1000000).toLocaleString()}</TableCell><TableCell><div className="row-actions">{entry.stat.kind === 'file' && <Button aria-label={`下载 ${entry.name}`} onClick={() => void download(entry)}>下载</Button>}<Button aria-label={`操作 ${entry.name}`} onClick={e => setMenu({ anchor: e.currentTarget, entry })}>更多</Button></div></TableCell></TableRow>)}
      </TableBody></Table></div>}
      {pages > 1 && <Pagination sx={{ mt: 2 }} page={actualPage} count={pages} onChange={(_, value) => { const next = new URLSearchParams(params); next.set('page', String(value)); setParams(next); }}/>}<Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>{filtered.length} 项</Typography>
    </>}
    <Menu anchorEl={menu?.anchor} open={!!menu} onClose={() => setMenu(null)}>{menu ? [<MenuItem key="rename" onClick={() => begin('rename', menu.entry)}>重命名</MenuItem>, <MenuItem key="clone" onClick={() => begin('clone', menu.entry)}>克隆</MenuItem>, <MenuItem key="snapshot" onClick={() => begin('snapshot', menu.entry)}>创建快照</MenuItem>, <MenuItem key="acl" onClick={() => begin('acl', menu.entry)}>权限</MenuItem>, <MenuItem key="delete" onClick={() => begin(menu.entry.stat.kind === 'dir' ? 'rmdir' : 'unlink', menu.entry)}>删除</MenuItem>] : []}</Menu>
    {action && <ActionDialog action={action} onClose={() => setAction(null)} onComplete={() => { setNotice('操作已完成'); setAction(null); setRevision(n => n + 1); }}/>}
  </>;
}
function ActionDialog({ action, onClose, onComplete }: { action: Action; onClose: () => void; onComplete: () => void }) {
  const [value, setValue] = useState(''); const [acl, setAcl] = useState<Acl | null>(null); const [mode, setMode] = useState(''); const [users, setUsers] = useState('{}'); const [groups, setGroups] = useState('{}'); const [error, setError] = useState<unknown>(); const [busy, setBusy] = useState(false);
  useEffect(() => { if (action.op !== 'acl') return; const abort = new AbortController(); rpc<Acl>('acl_get', { path: action.path }, abort.signal).then(value => { setAcl(value); setMode((value.mode & 0o7777).toString(8)); setUsers(JSON.stringify(value.users)); setGroups(JSON.stringify(value.groups)); }).catch(error => { if (!abort.signal.aborted) setError(error); }); return () => abort.abort(); }, [action]);
  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError(undefined);
    try {
      if (action.op === 'mkdir') await rpc('mkdir', { path: childPath(action.path, value), mode: 0o755 });
      else if (action.op === 'rename' || action.op === 'clone') await rpc(action.op, { source: action.path, target: normalizePath(value) });
      else if (action.op === 'snapshot') await rpc('snapshot', { path: action.path, name: value });
      else if (action.op === 'acl') {
        if (!acl || !/^[0-7]{3,4}$/.test(mode)) throw new Error('权限必须是 3–4 位八进制值。');
        const parse = (raw: string) => { const result: unknown = JSON.parse(raw); if (!result || typeof result !== 'object' || Array.isArray(result) || Object.entries(result).some(([key, value]) => !/^\d+$/.test(key) || !Number.isInteger(value) || Number(value) < 0 || Number(value) > 7)) throw new Error('ACL 条目需为用户/组 ID 到 0–7 权限值的 JSON 对象。'); return result as Record<string, number>; };
        await rpc('acl_set', { path: action.path, acl: { ...acl, mode: parseInt(mode, 8), users: parse(users), groups: parse(groups) } });
      } else await rpc(action.op, { path: action.path });
      onComplete();
    } catch (error) { setError(error); } finally { setBusy(false); }
  }
  const deletion = action.op === 'unlink' || action.op === 'rmdir';
  return <Dialog open onClose={busy ? undefined : onClose} aria-labelledby="action-title"><form onSubmit={submit}><DialogTitle id="action-title">{action.title}</DialogTitle><DialogContent><Typography sx={{ mb: 2, overflowWrap: 'anywhere' }}>{action.path}</Typography><ErrorAlert error={error}/>
    {deletion ? <Alert severity="warning">删除后当前路径将不可访问，请确认目标。目录仅允许删除空目录。</Alert> : action.op === 'acl' ? <Stack spacing={2}>{!acl ? <CircularProgress aria-label="读取权限"/> : <><TextField label="权限（八进制）" value={mode} onChange={e => setMode(e.target.value)}/><TextField label="用户 ACL（JSON）" multiline value={users} onChange={e => setUsers(e.target.value)}/><TextField label="组 ACL（JSON）" multiline value={groups} onChange={e => setGroups(e.target.value)}/></>}</Stack> : <TextField autoFocus fullWidth required label={action.op === 'mkdir' ? '目录名称' : action.op === 'snapshot' ? '快照名称' : '目标完整路径'} value={value} onChange={e => setValue(e.target.value)}/>}
  </DialogContent><DialogActions><Button onClick={onClose} disabled={busy}>取消</Button><Button variant="contained" color={deletion ? 'error' : 'primary'} type="submit" disabled={busy || (action.op === 'acl' && !acl)}>{busy ? '处理中…' : deletion ? '确认删除' : '确认'}</Button></DialogActions></form></Dialog>;
}
function TransfersPage() {
  useTitle('传输'); const { rows, storageError, cancel, retry, resume, clear } = useTransfers();
  const labels = { 'awaiting-file': '等待重新选择原文件', queued: '排队中', verifying: '校验文件内容', uploading: '上传中', accepted: '已接收，正在持久化', durable: '已持久化', failed: '失败', cancelling: '正在取消', cancelled: '已取消' };
  return <><div className="topbar"><Typography variant="h1">传输</Typography><Button onClick={clear}>清理已完成记录</Button></div>
    {storageError && <Alert severity="warning" sx={{ mb: 2 }}>{storageError}</Alert>}
    {rows.length === 0 ? <div className="empty">没有传输任务。<Link to="/files/default">前往文件页上传</Link></div> : <div className="table-wrap"><Table aria-label="传输列表"><TableHead><TableRow><TableCell>路径</TableCell><TableCell>进度</TableCell><TableCell>状态</TableCell><TableCell>操作</TableCell></TableRow></TableHead><TableBody>{rows.map(row => <TableRow key={row.key}><TableCell className="name">{row.path}</TableCell><TableCell>{formatBytes(row.done)} / {formatBytes(row.total)}<LinearProgress variant="determinate" value={row.total === 0 ? 100 : row.done / row.total * 100}/></TableCell><TableCell>{labels[row.state]}{row.error && <Typography color="error" variant="body2" role="alert">{row.error}</Typography>}</TableCell><TableCell>
      {['awaiting-file', 'queued', 'verifying', 'uploading', 'failed', 'cancelled'].includes(row.state) && (row.state !== 'cancelled' || row.id) && <Button onClick={() => cancel(row.key)}>{row.state === 'cancelled' ? '重试清理' : '取消'}</Button>}
      {['failed', 'cancelled'].includes(row.state) && <Button onClick={() => retry(row.key)}>重试</Button>}
      {['awaiting-file', 'failed'].includes(row.state) && <Button component="label">选择原文件<input className="upload-input" type="file" aria-label={`继续上传 ${row.path}`} onChange={event => { const file = event.target.files?.[0]; if (file) resume(row.key, file); event.target.value = ''; }}/></Button>}
    </TableCell></TableRow>)}</TableBody></Table></div>}</>;
}
function SnapshotsPage() {
  useTitle('快照'); const [snapshots, setSnapshots] = useState<Snapshot[]>([]); const [error, setError] = useState<unknown>(); const [loading, setLoading] = useState(true); const [revision, setRevision] = useState(0); const [selected, setSelected] = useState<Snapshot | null>(null); const [restore, setRestore] = useState<Action | null>(null);
  useEffect(() => { const abort = new AbortController(); setLoading(true); setError(undefined); rpc<Snapshot[]>('snapshots', {}, abort.signal).then(setSnapshots).catch(error => { if (!abort.signal.aborted) setError(error); }).finally(() => { if (!abort.signal.aborted) setLoading(false); }); return () => abort.abort(); }, [revision]);
  async function remove() { if (!selected) return; try { await rpc('snapshot_delete', { name: selected.name }); setSelected(null); setRevision(n => n + 1); } catch (error) { setError(error); setSelected(null); } }
  return <><div className="topbar"><Typography variant="h1">快照</Typography><Button onClick={() => setRevision(n => n + 1)}>刷新</Button></div><ErrorAlert error={error}/>{loading ? <LinearProgress/> : snapshots.length === 0 ? <div className="empty">没有快照，请在文件页的“更多”菜单中创建。</div> : <div className="table-wrap"><Table aria-label="快照列表"><TableHead><TableRow><TableCell>名称</TableCell><TableCell>来源路径</TableCell><TableCell>创建时间</TableCell><TableCell>操作</TableCell></TableRow></TableHead><TableBody>{snapshots.map(snapshot => <TableRow key={snapshot.name}><TableCell>{snapshot.name}</TableCell><TableCell>{snapshot.path}</TableCell><TableCell>{new Date(snapshot.created_ns / 1000000).toLocaleString()}</TableCell><TableCell><Button onClick={() => setRestore({ op: 'clone', path: `snapshot:${snapshot.name}`, title: '恢复快照到新路径' })}>恢复</Button><Button color="error" onClick={() => setSelected(snapshot)}>删除</Button></TableCell></TableRow>)}</TableBody></Table></div>}<Dialog open={!!selected} onClose={() => setSelected(null)}><DialogTitle>删除快照</DialogTitle><DialogContent>删除快照 {selected?.name}？仍被克隆引用的数据不会被删除。</DialogContent><DialogActions><Button onClick={() => setSelected(null)}>取消</Button><Button color="error" onClick={() => void remove()}>确认删除</Button></DialogActions></Dialog>{restore && <ActionDialog action={restore} onClose={() => setRestore(null)} onComplete={() => { setRestore(null); setRevision(n => n + 1); }}/>}</>;
}
function StatusPage() {
  useTitle('状态'); const [data, setData] = useState<Record<string, unknown> | null>(null); const [error, setError] = useState<unknown>(); const [at, setAt] = useState(''); const [revision, setRevision] = useState(0);
  useEffect(() => { const abort = new AbortController(); rpc<Record<string, unknown>>('status', {}, abort.signal).then(value => { if (!abort.signal.aborted) { setData(value); setAt(new Date().toLocaleString()); setError(undefined); } }).catch(error => { if (!abort.signal.aborted) setError(error); }); return () => abort.abort(); }, [revision]);
  const labels: Record<string, string> = { logical_bytes: '逻辑空间', physical_bytes: '物理空间', unique_bytes: '去重后空间', dirty_bytes: '待持久化数据', cache_bytes: '缓存占用', inode_count: '文件节点数', memory_used: '内存占用', memory_limit: '内存上限', oldest_dirty_age: '最早未持久化时长', nodes: '服务节点' };
  return <><div className="topbar"><Typography variant="h1">服务状态</Typography><Button onClick={() => setRevision(n => n + 1)}>刷新</Button></div><ErrorAlert error={error}/>{data ? <><Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>采集时间：{at}</Typography><dl className="status-grid">{Object.entries(data).map(([key, value]) => <div style={{ display: 'contents' }} key={key}><dt>{labels[key] ?? key}</dt><dd>{typeof value === 'number' && /bytes|memory/.test(key) ? formatBytes(value) : typeof value === 'object' ? <pre className="metric-json">{JSON.stringify(value, null, 2)}</pre> : String(value)}</dd></div>)}</dl></> : !error && <LinearProgress aria-label="读取状态"/>}</>;
}
function HelpPage() {
  useTitle('帮助');
  return <article className="help"><Typography variant="h1" sx={{ mb: 2 }}>使用帮助</Typography><Typography variant="h2">文件与持久化</Typography><p>在文件页输入准确路径，或通过目录链接浏览。上传过程中可查看进度、取消和重试。已接收表示服务端已完成文件发布；已持久化表示同步屏障成功，数据已保存到最终存储。</p><Typography variant="h2">上传恢复</Typography><p>失败上传可按服务端确认的分片继续。刷新后，在传输页重新选择原文件；系统核对大小、修改时间和完整 SHA-256 摘要后恢复。浏览器只保存续传标识与元数据，不保存文件内容或登录令牌。文件上传期间请勿退出登录。</p><Typography variant="h2">权限与目录限制</Typography><p>路径权限由服务器检查，管理员可在“更多 → 权限”编辑用户和组 ACL。超过浏览上限的目录不能列举，但可以输入已知准确路径。默认命名空间由登录身份决定。</p><Typography variant="h2">挂载与其他客户端</Typography><p>DTFS 提供 CLI、FUSE、原生内核客户端、CSI 和 S3 接口。单个挂载会话内保持文件系统语义；独立客户端之间通过发布与刷新观察变化。具体可用能力以该部署版本说明为准。</p><Typography variant="h2">常见错误</Typography><ul><li>权限不足：联系目录所有者调整 ACL。</li><li>文件版本变化：刷新后重新执行修改。</li><li>资源不足或服务不可用：保留失败上传记录，恢复后重试。</li><li>网页下载由浏览器直接流式写入下载目录；短期下载链接失效后重新点击下载，不要分享该链接。</li></ul><Typography variant="h2">接口文档</Typography><p>文档版本：v1。<a href="/openapi.json" download>下载 OpenAPI</a> · <a href="/usage.md" download>下载 usage.md</a></p></article>;
}
export function App() {
  return <AuthProvider><Routes><Route path="/login" element={<LoginPage/>}/><Route element={<Protected/>}><Route index element={<Navigate replace to="/files/default"/>}/><Route path="/files/default" element={<FilesPage/>}/><Route path="/transfers" element={<TransfersPage/>}/><Route path="/snapshots/default" element={<SnapshotsPage/>}/><Route path="/status" element={<StatusPage/>}/><Route path="/help" element={<HelpPage/>}/><Route path="*" element={<><Typography variant="h1">页面不存在</Typography><Link to="/files/default">返回文件页</Link></>}/></Route></Routes></AuthProvider>;
}
