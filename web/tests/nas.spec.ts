import { test, expect, type Page, type Locator } from '@playwright/test';
import { createHash, randomUUID } from 'node:crypto';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

function required(name: string): string { const value = process.env[name]; if (!value) throw new Error(`必须配置 ${name}，不得跳过真实验收。`); return value; }
async function sensitive(locator: Locator, value: string) {
  await locator.evaluate((node, text) => {
    const input = node as HTMLInputElement;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, text);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, value);
}
async function login(page: Page, target = '/files/default') {
  required('DTFS_TEST_BASE_URL');
  await page.goto(target);
  await sensitive(page.getByRole('textbox', { name: '账号', exact: true }), required('DTFS_TEST_USERNAME'));
  await sensitive(page.getByLabel('密码', { exact: true }), required('DTFS_TEST_PASSWORD'));
  await page.getByRole('button', { name: '登录', exact: true }).click();
  await expect(page.getByLabel('当前用户')).toBeVisible();
}
async function rpc<T>(page: Page, op: string, args: Record<string, unknown> = {}): Promise<T> {
  const token = await page.evaluate(() => sessionStorage.getItem('dtfs.session'));
  const response = await page.request.post('/api/v1/rpc', { headers: { Authorization: `Bearer ${token}` }, data: { op, args } });
  if (!response.ok()) throw new Error(`RPC ${op} HTTP ${response.status()}`);
  const result = await response.json();
  if (!result.ok) throw new Error(`RPC ${op} errno ${result.error?.code}`);
  return result.result as T;
}
async function fixture(page: Page) {
  const path = `/nas-${randomUUID()}`;
  await rpc(page, 'mkdir', { path, mode: 0o755 });
  await page.goto(`/files/default?path=${encodeURIComponent(path)}`);
  await expect(page.getByRole('textbox', { name: '准确路径' })).toHaveValue(path);
  return path;
}
async function readBytes(page: Page, path: string, size: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for (let offset = 0; offset < size; offset += 1024 * 1024) {
    const response = await rpc<{ data: string }>(page, 'read', { path, offset, size: Math.min(1024 * 1024, size - offset) });
    const bytes = Buffer.from(response.data, 'base64');
    expect(bytes.length).toBe(Math.min(1024 * 1024, size - offset)); chunks.push(bytes);
  }
  return Buffer.concat(chunks);
}
const digest = (data: Buffer) => createHash('sha256').update(data).digest('hex');

test('dtfs_nas__login [TC-PW-LOGIN]', async ({ page, browser }) => {
  await login(page, '/help'); await expect(page).toHaveURL(/\/help$/);
  await page.reload(); await expect(page.getByRole('heading', { name: '使用帮助' })).toBeVisible();
  await page.getByRole('button', { name: '退出登录' }).click();
  await expect(page.getByRole('button', { name: '登录', exact: true })).toBeVisible();
  await sensitive(page.getByRole('textbox', { name: '账号', exact: true }), required('DTFS_TEST_USERNAME'));
  await sensitive(page.getByLabel('密码', { exact: true }), randomUUID());
  await page.getByRole('button', { name: '登录', exact: true }).click();
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(page.getByLabel('当前用户')).toHaveCount(0);
  // A distinct deployment must reject the dedicated nonproduction identity.
  const production = required('DTFS_PRODUCTION_BASE_URL');
  const context = await browser.newContext({ baseURL: production });
  try {
    const response = await context.request.post('/api/v1/session', { data: { username: required('DTFS_TEST_USERNAME'), password: required('DTFS_TEST_PASSWORD') } });
    expect([401, 403]).toContain(response.status());
  } finally { await context.close(); }
});

test('dtfs_nas__uploads', async ({ page }) => {
  await login(page); const path = await fixture(page);
  const content = Buffer.alloc(3 * 1024 * 1024 + 47); for (let i = 0; i < content.length; i++) content[i] = (i * 31 + i % 17) % 256;
  let injected = false;
  await page.route('**/api/v1/rpc', async route => {
    const body = route.request().postDataJSON();
    if (!injected && body.op === 'upload_part' && body.args.offset > 0) { injected = true; await route.abort('connectionreset'); }
    else await route.continue();
  });
  const temp = await mkdtemp(join(tmpdir(), 'dtfs-nas-upload-'));
  await writeFile(join(temp, 'large.bin'), content); await writeFile(join(temp, 'small.txt'), 'second file');
  await page.getByLabel('选择上传文件', { exact: true }).setInputFiles([join(temp, 'large.bin'), join(temp, 'small.txt')]);
  await expect(page).toHaveURL(/\/transfers$/);
  const large = page.getByRole('row').filter({ hasText: `${path}/large.bin` });
  await expect(large).toContainText('失败');
  await expect(page.getByRole('row').filter({ hasText: `${path}/small.txt` })).toContainText('已持久化');
  await page.reload();
  await expect(large).toContainText('等待重新选择原文件');
  await page.getByLabel(`继续上传 ${path}/large.bin`).setInputFiles(join(temp, 'large.bin'));
  await expect(large).toContainText('已持久化');
  expect(injected).toBe(true);
  expect(digest(await readBytes(page, `${path}/large.bin`, content.length))).toBe(digest(content));
  await page.goto(`/files/default?path=${encodeURIComponent(path)}`);
  const downloadEvent = page.waitForEvent('download'); await page.getByRole('button', { name: '下载 large.bin' }).click();
  const download = await downloadEvent; const filename = await download.path(); expect(filename).not.toBeNull();
  expect(digest(await readFile(filename!))).toBe(digest(content));
  await rpc(page, 'unlink', { path: `${path}/large.bin` }); await rpc(page, 'unlink', { path: `${path}/small.txt` }); await rpc(page, 'rmdir', { path }); await rm(temp, { recursive: true, force: true });
});

test('dtfs_nas__management', async ({ page }) => {
  await login(page); const path = await fixture(page);
  await rpc(page, 'create', { path: `${path}/source`, mode: 0o600 });
  await rpc(page, 'write', { path: `${path}/source`, offset: 0, data: Buffer.from('persistent content').toString('base64') });
  await page.getByRole('button', { name: '刷新', exact: true }).click();
  await page.getByRole('button', { name: '操作 source' }).click(); await page.getByRole('menuitem', { name: '重命名', exact: true }).click();
  await page.getByLabel('目标完整路径').fill(`${path}/renamed`); await page.getByRole('button', { name: '确认', exact: true }).click();
  await expect(page.getByRole('button', { name: '操作 renamed' })).toBeVisible();
  await page.getByRole('button', { name: '操作 renamed' }).click(); await page.getByRole('menuitem', { name: '克隆', exact: true }).click();
  await page.getByLabel('目标完整路径').fill(`${path}/copy`); await page.getByRole('button', { name: '确认', exact: true }).click();
  await expect(page.getByRole('button', { name: '操作 copy' })).toBeVisible();
  expect((await readBytes(page, `${path}/copy`, 18)).toString()).toBe('persistent content');
  await page.getByRole('button', { name: '操作 copy' }).click(); await page.getByRole('menuitem', { name: '权限', exact: true }).click();
  await page.getByLabel('权限（八进制）').fill('640'); await page.getByRole('button', { name: '确认', exact: true }).click();
  const stat = await rpc<{ mode: number }>(page, 'stat', { path: `${path}/copy` }); expect(stat.mode & 0o777).toBe(0o640);
  const snapshot = `snapshot-${randomUUID()}`;
  await page.getByRole('button', { name: '操作 copy' }).click(); await page.getByRole('menuitem', { name: '创建快照' }).click();
  await page.getByLabel('快照名称').fill(snapshot); await page.getByRole('button', { name: '确认', exact: true }).click();
  const snapshots = await rpc<Array<{ name: string }>>(page, 'snapshots'); expect(snapshots.some(item => item.name === snapshot)).toBe(true);
  await page.goto('/snapshots/default');
  const snapshotRow = page.getByRole('row').filter({ hasText: snapshot }); await snapshotRow.getByRole('button', { name: '恢复', exact: true }).click();
  await page.getByLabel('目标完整路径').fill(`${path}/restored`); await page.getByRole('button', { name: '确认', exact: true }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  expect((await readBytes(page, `${path}/restored`, 18)).toString()).toBe('persistent content');
  await rpc(page, 'snapshot_delete', { name: snapshot }); await rpc(page, 'unlink', { path: `${path}/restored` }); await rpc(page, 'unlink', { path: `${path}/copy` }); await rpc(page, 'unlink', { path: `${path}/renamed` }); await rpc(page, 'rmdir', { path });
});

test('dtfs_nas__states', async ({ page }) => {
  await login(page); const path = await fixture(page);
  await expect(page.getByText('目录为空，可以上传文件或新建目录。')).toBeVisible();
  await rpc(page, 'mkdir', { path: `${path}/child`, mode: 0o755 }); await page.getByRole('button', { name: '刷新', exact: true }).click();
  await page.getByRole('link', { name: 'child/', exact: true }).click(); await expect(page.getByRole('textbox', { name: '准确路径' })).toHaveValue(`${path}/child`);
  await page.reload(); await expect(page.getByRole('textbox', { name: '准确路径' })).toHaveValue(`${path}/child`);
  await page.goBack(); await expect(page.getByRole('textbox', { name: '准确路径' })).toHaveValue(path);
  await page.getByRole('textbox', { name: '准确路径' }).fill(`/missing-${randomUUID()}`); await page.getByRole('button', { name: '前往', exact: true }).click();
  await expect(page.getByRole('alert')).toBeVisible(); await expect(page.getByText('目录为空，可以上传文件或新建目录。')).toHaveCount(0);
  await rpc(page, 'rmdir', { path: `${path}/child` }); await rpc(page, 'rmdir', { path });
});

test('dtfs_nas__help', async ({ page }) => {
  await login(page, '/help'); await expect(page.getByRole('heading', { name: '使用帮助' })).toBeVisible();
  const openapi = await page.request.get('/openapi.json'); expect(openapi.ok()).toBe(true); expect(openapi.headers()['content-type']).toContain('json'); expect((await openapi.json()).openapi).toMatch(/^3\./);
  const usage = await page.request.get('/usage.md'); expect(usage.ok()).toBe(true); expect(usage.headers()['content-type']).not.toContain('text/html'); expect(await usage.text()).toContain('DTFS');
  const path = await fixture(page); const name = '<img src=x onerror=alert(1)>';
  await rpc(page, 'create', { path: `${path}/${name}`, mode: 0o600 }); await page.getByRole('button', { name: '刷新', exact: true }).click();
  await expect(page.getByRole('cell', { name, exact: true })).toBeVisible(); await expect(page.locator('table img')).toHaveCount(0);
  await rpc(page, 'unlink', { path: `${path}/${name}` }); await rpc(page, 'rmdir', { path });
});
