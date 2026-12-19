const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const os = require('node:os');
const { startTestBackend, mockServices, mockCredentials } = require('@backstage/backend-test-utils');
const YAML = require('yaml');

test('actual Backstage Scaffolder dry-run renders and validates the AIGov template', { timeout: 90000 }, async () => {
  const root = path.resolve(__dirname, '..');
  const template = YAML.parse(await fs.readFile(path.join(root, 'template.yaml'), 'utf8'));
  const directoryContents = [];
  for (const relativePath of (await fs.readdir(path.join(root, 'skeleton'), { recursive: true, withFileTypes: true }))
    .filter(x => x.isFile()).map(x => path.relative(root, path.join(x.parentPath, x.name))).sort()) {
    directoryContents.push({ path: relativePath, base64Content: (await fs.readFile(path.join(root, relativePath))).toString('base64') });
  }
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'aigov-scaffolder-'));
  let backend;
  try {
    backend = await startTestBackend({ features: [
      mockServices.rootConfig.factory({ data: { integrations: { gitlab: [{host:'gitlab.com'}] },
        scaffolder: { workingDirectory: temp }, backend: { database: { client: 'better-sqlite3', connection: ':memory:' } } } }),
      import('@backstage/plugin-scaffolder-backend'),
      import('@backstage/plugin-scaffolder-backend-module-gitlab'),
      import('@backstage/plugin-catalog-backend')
    ] });
    const url = `http://127.0.0.1:${backend.server.port()}/api/scaffolder/v2/dry-run`;
    const good = { name:'aigov-smoke', owner:'platform-demo', repoUrl:'gitlab.com?owner=synthetic-local&repo=do-not-create' };
    const dryRun = values => fetch(url, { method:'POST', headers:{ 'Content-Type':'application/json',
        Authorization: mockCredentials.service.header() }, body: JSON.stringify({template,values,directoryContents}),
      signal: AbortSignal.timeout(30000) });
    const result = await dryRun(good);
    const body = await result.json();
    assert.equal(result.status, 200, JSON.stringify(body));
    assert(body.log.some(x => x.body.stepId === 'fetch' && x.body.status === 'completed'));
    assert(body.log.some(x => x.body.stepId === 'publish' && x.body.status === 'skipped' &&
      x.body.message.includes('does not support dry-run')));
    const actualPaths = body.directoryContents.map(x => x.path).sort();
    assert.deepEqual(actualPaths, ['README.md', 'aigov.tool-policy.yaml', 'test_policy.py']);
    for (const file of body.directoryContents) {
      assert(actualPaths.includes(file.path));
      await fs.writeFile(path.join(temp,file.path), Buffer.from(file.base64Content,'base64'));
    }
    const policy = await fs.readFile(path.join(temp,'aigov.tool-policy.yaml'),'utf8');
    assert.match(policy, /aigov-smoke/);
    assert.match(policy, /platform-demo/);
    const python = spawnSync('python3',['test_policy.py'],{cwd:temp,encoding:'utf8'});
    assert.equal(python.status,0,python.stderr);
    const invalid = await dryRun({...good, owner:'Invalid Team'});
    assert.equal(invalid.status,400,await invalid.text());
    console.log('Backstage actual Scaffolder dry-run: rendered files, policy smoke and invalid-input control verified');
  } finally {
    try { if (backend) await backend.stop(); } finally { await fs.rm(temp,{recursive:true,force:true}); }
  }
});
