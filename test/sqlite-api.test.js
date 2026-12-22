'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const https = require('node:https');
const { test, before, after } = require('node:test');
const vm = require('node:vm');

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'projecthub-api-test-'));
const databasePath = path.join(tempDir, 'projecthub.db');
process.env.SQLITE_DB_PATH = databasePath;
process.env.NEXT_PUBLIC_SUPABASE_URL = 'https://test.supabase.co';
process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY = 'test-anon-key';
process.env.SUPABASE_SERVICE_ROLE_KEY = 'sb_secret_test-service-role-key';

const { DatabaseSync } = require('node:sqlite');
const initialDb = new DatabaseSync(databasePath);
initialDb.exec(`
  CREATE TABLE projects (
    project_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_name TEXT NOT NULL,
    owner_user_id TEXT,
    team_members TEXT,
    status TEXT,
    description TEXT,
    progress INTEGER
  );
  CREATE TABLE team_members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    team_member_id INTEGER,
    project_id INTEGER NOT NULL,
    email TEXT,
    phone TEXT,
    user_id TEXT,
    name TEXT,
    role TEXT
  );
  CREATE TABLE weekly_reports (
    weekly_report_id INTEGER,
    project_id INTEGER NOT NULL,
    week_start TEXT,
    summary TEXT
  );
  CREATE TABLE tasks (
    task_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    task_name TEXT,
    status TEXT
  );
`);
initialDb.prepare('INSERT INTO team_members (project_id, email, name, role) VALUES (?, ?, ?, ?)').run(
  1, 'member-a@example.test', 'Member A', 'Member'
);
initialDb.prepare('INSERT INTO team_members (project_id, email, name, role) VALUES (?, ?, ?, ?)').run(
  2, 'member-b@example.test', 'Member B', 'Member'
);
initialDb.prepare('INSERT INTO weekly_reports (project_id, week_start, summary) VALUES (?, ?, ?)').run(
  1, '2026-03-30', 'Legacy weekly report'
);
initialDb.close();

const tokens = new Map();
const remoteProfiles = new Map([
  ['member-a', {
    user_id: 'member-a',
    email: 'member-a@example.test',
    full_name: 'Member A',
    role: 'TEAM_MEMBER',
  }],
  ['admin-id', {
    user_id: 'admin-id',
    email: 'admin@example.test',
    full_name: 'Administrator',
    role: 'ADMIN',
  }],
  ['other-admin-id', {
    user_id: 'other-admin-id',
    email: 'other-admin@example.test',
    full_name: 'Other Administrator',
    role: 'ADMIN',
  }],
  ['pm-target-id', {
    user_id: 'pm-target-id',
    email: 'pm-target@example.test',
    full_name: 'Project Manager Target',
    role: 'TEAM_MEMBER',
  }],
]);
const originalHttpsRequest = https.request;
https.request = (options, callback) => {
  const request = new EventEmitter();
  request.setTimeout = () => request;
  request.destroy = () => request;
  let requestBody = '';
  request.write = (chunk) => {
    requestBody += chunk.toString();
    return request;
  };
  request.end = () => {
    const bearer = options.headers && options.headers.Authorization
      ? options.headers.Authorization.replace(/^Bearer\s+/i, '')
      : '';
    const tokenInfo = tokens.get(bearer);
    const serviceKey = process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY;
    let statusCode = 401;
    let responseBody = { message: 'Invalid token' };

    if (
      options.headers.apikey === serviceKey &&
      (!serviceKey.startsWith('sb_secret_') || !options.headers.Authorization) &&
      options.path.startsWith('/rest/v1/profiles')
    ) {
      const endpoint = new URL(options.path, 'https://test.supabase.co');
      if (options.method === 'GET') {
        const emailFilter = endpoint.searchParams.get('email');
        const email = emailFilter && emailFilter.startsWith('eq.') ? emailFilter.slice(3).toLowerCase() : '';
        responseBody = Array.from(remoteProfiles.values())
          .filter((profile) => profile.email.toLowerCase() === email)
          .slice(0, 2);
        statusCode = 200;
      } else if (options.method === 'PATCH') {
        const userFilter = endpoint.searchParams.get('user_id');
        const roleFilter = endpoint.searchParams.get('role');
        const userId = userFilter && userFilter.startsWith('eq.') ? userFilter.slice(3) : '';
        const expectedRole = roleFilter && roleFilter.startsWith('eq.') ? roleFilter.slice(3) : '';
        const profile = remoteProfiles.get(userId);
        if (profile && profile.role === expectedRole) {
          Object.assign(profile, JSON.parse(requestBody));
          responseBody = [profile];
        } else {
          responseBody = [];
        }
        statusCode = 200;
      }
    } else if (tokenInfo && tokenInfo.accepted && options.path === '/auth/v1/user') {
      statusCode = 200;
      responseBody = tokenInfo.user;
    } else if (tokenInfo && tokenInfo.accepted && options.path.startsWith('/rest/v1/profiles')) {
      statusCode = 200;
      responseBody = [{ role: tokenInfo.role }];
    }

    const response = new EventEmitter();
    response.statusCode = statusCode;
    setImmediate(() => {
      callback(response);
      response.emit('data', Buffer.from(JSON.stringify(responseBody)));
      response.emit('end');
    });
  };
  return request;
};

const { handleSqliteRequest } = require('../sqlite-api');
const { getDb } = require('../sqlite-db');
const db = getDb();
let tokenSequence = 0;

const users = {
  memberA: {
    id: 'member-a',
    email: 'member-a@example.test',
    email_confirmed_at: '2026-01-01T00:00:00.000Z',
    aud: 'authenticated',
    role: 'authenticated',
  },
  memberB: {
    id: 'member-b',
    email: 'member-b@example.test',
    email_confirmed_at: '2026-01-01T00:00:00.000Z',
    aud: 'authenticated',
    role: 'authenticated',
  },
  manager: {
    id: 'manager-id',
    email: 'manager@example.test',
    email_confirmed_at: '2026-01-01T00:00:00.000Z',
    aud: 'authenticated',
    role: 'authenticated',
  },
  admin: {
    id: 'admin-id',
    email: 'admin@example.test',
    email_confirmed_at: '2026-01-01T00:00:00.000Z',
    aud: 'authenticated',
    role: 'authenticated',
  },
};

function createToken(user, role = 'TEAM_MEMBER', overrides = {}) {
  const claims = {
    sub: user.id,
    aud: 'authenticated',
    role: 'authenticated',
    exp: Math.floor(Date.now() / 1000) + 3600,
    jti: String(++tokenSequence),
    ...overrides,
  };
  const token = `header.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.signature`;
  tokens.set(token, { user, role, accepted: true });
  return token;
}

function createResponse() {
  return {
    statusCode: null,
    headers: {},
    setHeader(name, value) {
      this.headers[name] = value;
    },
    end(body) {
      this.body = body;
    },
  };
}

async function callApi(method, url, token, body) {
  const req = {
    method,
    url,
    headers: token ? { authorization: `Bearer ${token}` } : {},
    body,
    socket: {},
  };
  const res = createResponse();
  const pathname = new URL(url, 'http://localhost').pathname;
  const handled = await handleSqliteRequest(pathname, req, res);
  return {
    handled,
    status: res.statusCode,
    json: res.body ? JSON.parse(res.body) : null,
  };
}

before(() => {
  db.prepare('INSERT INTO projects (project_id, project_name) VALUES (?, ?)').run(1, 'Assigned');
  db.prepare('INSERT INTO projects (project_id, project_name) VALUES (?, ?)').run(2, 'Private');
  db.prepare('INSERT INTO tasks (project_id, task_name, status) VALUES (?, ?, ?)').run(1, 'Assigned task', 'Open');
  db.prepare('INSERT INTO tasks (project_id, task_name, status) VALUES (?, ?, ?)').run(2, 'Private task', 'Open');
});

after(() => {
  https.request = originalHttpsRequest;
  db.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

test('projects are filtered by the verified assignment identity on the server', async () => {
  const token = createToken(users.memberA);
  const response = await callApi('GET', '/api/projects/mine', token);

  assert.equal(response.status, 200);
  assert.deepEqual(response.json.data.map((project) => project.project_id), [1]);
  assert.equal(
    db.prepare('SELECT supabase_user_id FROM team_members WHERE email = ?').get(users.memberA.email).supabase_user_id,
    users.memberA.id
  );

  const narrowed = await callApi(
    'GET',
    `/api/projects/mine?q=${encodeURIComponent(JSON.stringify({
      filters: [{ column: 'project_id', op: 'eq', value: 2 }],
    }))}`,
    token
  );
  assert.deepEqual(narrowed.json.data, []);

  const tasks = await callApi('GET', '/api/tasks', token);
  assert.deepEqual(tasks.json.data.map((task) => task.task_name), ['Assigned task']);
});

test('team members cannot search accounts through privileged routes', async () => {
  const token = createToken(users.memberA, 'TEAM_MEMBER');
  const response = await callApi('GET', '/api/admin/users?email=member-a%40example.test', token);

  assert.equal(response.status, 403);
  assert.match(response.json.error.message, /Project Manager or Admin/i);
});

test('admins can look up an existing account by exact email', async () => {
  const token = createToken(users.admin, 'ADMIN');
  const response = await callApi('GET', '/api/admin/users?email=member-a%40example.test', token);

  assert.equal(response.status, 200);
  assert.equal(response.json.data.user_id, 'member-a');
  assert.equal(response.json.data.email, 'member-a@example.test');
  assert.equal(response.json.data.role, 'TEAM_MEMBER');
});

test('Project Managers can use the Admin-equivalent user-management routes', async () => {
  const token = createToken(users.manager, 'PROJECT_MANAGER');
  const lookup = await callApi('GET', '/api/admin/users?email=pm-target%40example.test', token);
  assert.equal(lookup.status, 200);
  assert.equal(lookup.json.data.role, 'TEAM_MEMBER');

  const promotion = await callApi('POST', '/api/admin/users/promote', token, {
    email: 'pm-target@example.test',
  });
  assert.equal(promotion.status, 200);
  assert.equal(promotion.json.data.role, 'PROJECT_MANAGER');
  assert.equal(remoteProfiles.get('pm-target-id').role, 'PROJECT_MANAGER');
});

test('admins cannot change another administrator role', async () => {
  const token = createToken(users.admin, 'ADMIN');
  const beforeAuditCount = db.prepare('SELECT COUNT(*) AS count FROM role_change_audit').get().count;
  const response = await callApi('POST', '/api/admin/users/promote', token, {
    email: 'other-admin@example.test',
  });

  assert.equal(response.status, 409);
  assert.match(response.json.error.message, /only TEAM_MEMBER/i);
  assert.equal(remoteProfiles.get('other-admin-id').role, 'ADMIN');
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM role_change_audit').get().count, beforeAuditCount);
});

test('admins cannot promote themselves and successful promotions are audited', async () => {
  const token = createToken(users.admin, 'ADMIN');
  const beforeAuditCount = db.prepare('SELECT COUNT(*) AS count FROM role_change_audit').get().count;
  const selfPromotion = await callApi('POST', '/api/admin/users/promote', token, {
    email: 'admin@example.test',
  });
  assert.equal(selfPromotion.status, 409);
  assert.match(selfPromotion.json.error.message, /own account/i);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM role_change_audit').get().count, beforeAuditCount);

  const promotion = await callApi('POST', '/api/admin/users/promote', token, {
    email: 'member-a@example.test',
  });
  assert.equal(promotion.status, 200);
  assert.equal(promotion.json.data.role, 'PROJECT_MANAGER');
  assert.equal(remoteProfiles.get('member-a').role, 'PROJECT_MANAGER');

  const audit = db.prepare(`
    SELECT actor_user_id, target_user_id, old_role, new_role, status
    FROM role_change_audit
    ORDER BY id DESC
    LIMIT 1
  `).get();
  assert.deepEqual({ ...audit }, {
    actor_user_id: 'admin-id',
    target_user_id: 'member-a',
    old_role: 'TEAM_MEMBER',
    new_role: 'PROJECT_MANAGER',
    status: 'SUCCESS',
  });

  const history = await callApi('GET', '/api/admin/role-changes', token);
  assert.equal(history.status, 200);
  assert.equal(history.json.data[0].target_email, 'member-a@example.test');
  assert.equal(history.json.data[0].status, 'SUCCESS');
});

test('legacy team-member identifiers are backfilled from the existing row IDs', () => {
  const rows = db.prepare('SELECT id, team_member_id FROM team_members ORDER BY id').all();
  assert.deepEqual(rows.map((row) => row.team_member_id), rows.map((row) => row.id));
});

test('legacy weekly reports receive identifiers before new reports are written', () => {
  const report = db.prepare('SELECT rowid, weekly_report_id FROM weekly_reports WHERE week_start = ?')
    .get('2026-03-30');
  assert.equal(report.weekly_report_id, report.rowid);
});

test('unverified email cannot claim a project assignment', async () => {
  const user = { ...users.memberB, id: 'unverified-member', email: 'pending@example.test', email_confirmed_at: null };
  db.prepare('INSERT INTO team_members (project_id, email, name, role) VALUES (?, ?, ?, ?)').run(
    2, user.email, 'Pending', 'Member'
  );
  const token = createToken(user);
  const response = await callApi('GET', '/api/projects/mine', token);

  assert.equal(response.status, 200);
  assert.deepEqual(response.json.data, []);
  assert.equal(
    db.prepare('SELECT supabase_user_id FROM team_members WHERE email = ?').get(user.email).supabase_user_id,
    null
  );
});

test('Project Managers can list all projects through the fixed mine endpoint', async () => {
  const token = createToken(users.manager, 'PROJECT_MANAGER');
  const response = await callApi('GET', '/api/projects/mine', token);

  assert.equal(response.status, 200);
  assert.deepEqual(response.json.data.map((project) => project.project_id), [1, 2]);
});

test('the current-user endpoint returns identity from the verified token', async () => {
  const token = createToken(users.memberA);
  const response = await callApi('GET', '/api/me', token);

  assert.equal(response.status, 200);
  assert.equal(response.json.data.id, users.memberA.id);
  assert.equal(response.json.data.email, users.memberA.email);
});

test('expired, wrong-audience, and remotely rejected tokens are denied', async () => {
  const expired = createToken(users.memberA, 'TEAM_MEMBER', { exp: 1 });
  const wrongAudience = createToken(users.memberA, 'TEAM_MEMBER', { aud: 'other' });
  const rejected = createToken(users.memberA);
  tokens.get(rejected).accepted = false;

  for (const token of [expired, wrongAudience, rejected]) {
    const response = await callApi('GET', '/api/projects/mine', token);
    assert.equal(response.status, 401);
  }
});

test('team-member writes cannot supply their own Supabase account link', async () => {
  const token = createToken(users.manager, 'PROJECT_MANAGER');
  const response = await callApi('POST', '/api/team-members', token, {
    values: {
      project_id: 1,
      email: 'new-member@example.test',
      name: 'New Member',
      user_id: 'forged-user-id',
      supabase_user_id: 'forged-user-id',
    },
  });

  assert.equal(response.status, 200);
  const row = response.json.data[0];
  assert.ok(Number.isSafeInteger(row.team_member_id));
  assert.equal(row.user_id, null);
  assert.equal(row.supabase_user_id, null);
  assert.ok(db.prepare('SELECT 1 FROM team_members WHERE team_member_id = ?')
    .get(row.team_member_id), `Inserted team member ${row.team_member_id} was not stored.`);

  const listed = await callApi(
    'GET',
    `/api/team-members?q=${encodeURIComponent(JSON.stringify({
      filters: [{ column: 'team_member_id', op: 'eq', value: row.team_member_id }],
    }))}`,
    token
  );
  assert.equal(listed.status, 200);
  assert.equal(listed.json.data.length, 1, JSON.stringify(listed.json));

  const updated = await callApi('PATCH', '/api/team-members', token, {
    filters: [{ column: 'team_member_id', op: 'eq', value: row.team_member_id }],
    values: { role: 'Updated Role' },
    single: true,
  });
  assert.equal(updated.status, 200);
  assert.equal(updated.json.data && updated.json.data.role, 'Updated Role', JSON.stringify(updated.json));

  const deleted = await callApi('DELETE', '/api/team-members', token, {
    filters: [{ column: 'team_member_id', op: 'eq', value: row.team_member_id }],
    single: true,
  });
  assert.equal(deleted.status, 200);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM team_members WHERE team_member_id = ?')
    .get(row.team_member_id).count, 0);
});

test('project creation and member synchronization commit or roll back together', async () => {
  const token = createToken(users.manager, 'PROJECT_MANAGER');
  const created = await callApi('POST', '/api/projects/with-members', token, {
    values: [{
      project_name: 'Atomic project',
      description: 'Original description',
      team_members: ['Team A', '{"name":"Team B","email":"team-b@example.test"}'],
    }],
    single: true,
  });

  assert.equal(created.status, 200);
  const projectId = created.json.data.project_id;
  assert.ok(Number.isSafeInteger(projectId));
  assert.deepEqual(
    db.prepare('SELECT name FROM team_members WHERE project_id = ? ORDER BY name')
      .all(projectId).map((row) => row.name),
    ['Team A', 'Team B']
  );

  db.exec(`
    CREATE TRIGGER fail_member_sync
    BEFORE INSERT ON team_members
    WHEN NEW.email = 'reject@example.test'
    BEGIN
      SELECT RAISE(FAIL, 'injected Team Member write failure');
    END;
  `);
  try {
    const failedCreate = await callApi('POST', '/api/projects/with-members', token, {
      values: [{
        project_name: 'Project that must roll back',
        team_members: ['First partial member', '{"name":"Rejected member","email":"reject@example.test"}'],
      }],
      single: true,
    });
    assert.equal(failedCreate.status, 500);
    assert.equal(
      db.prepare('SELECT COUNT(*) AS count FROM projects WHERE project_name = ?')
        .get('Project that must roll back').count,
      0
    );
    assert.equal(
      db.prepare('SELECT COUNT(*) AS count FROM team_members WHERE name = ?')
        .get('First partial member').count,
      0
    );

    const failedEdit = await callApi('PATCH', '/api/projects/with-members', token, {
      filters: [{ column: 'project_id', op: 'eq', value: projectId }],
      values: {
        project_name: 'Changed project name',
        description: 'Changed description',
        team_members: ['Replacement member', '{"name":"Rejected member","email":"reject@example.test"}'],
      },
      single: true,
    });
    assert.equal(failedEdit.status, 500);
    const savedProject = db.prepare('SELECT project_name, description FROM projects WHERE project_id = ?').get(projectId);
    assert.equal(savedProject.project_name, 'Atomic project');
    assert.equal(savedProject.description, 'Original description');
    assert.deepEqual(
      db.prepare('SELECT name FROM team_members WHERE project_id = ? ORDER BY name')
        .all(projectId).map((row) => row.name),
      ['Team A', 'Team B']
    );
  } finally {
    db.exec('DROP TRIGGER IF EXISTS fail_member_sync;');
  }
});

test('weekly reports receive stable IDs that support update and delete', async () => {
  const token = createToken(users.manager, 'PROJECT_MANAGER');
  const inserted = await callApi('POST', '/api/weekly-reports', token, {
    values: { project_id: 1, week_start: '2026-04-06', summary: 'Weekly update' },
  });

  assert.equal(inserted.status, 200);
  const reportId = inserted.json.data[0].weekly_report_id;
  assert.ok(Number.isSafeInteger(reportId));

  const updated = await callApi('PATCH', '/api/weekly-reports', token, {
    filters: [
      { column: 'weekly_report_id', op: 'eq', value: reportId },
      { column: 'project_id', op: 'eq', value: 1 },
    ],
    values: { summary: 'Updated weekly update' },
    single: true,
  });
  assert.equal(updated.status, 200);
  assert.equal(updated.json.data.summary, 'Updated weekly update');

  const deleted = await callApi('DELETE', '/api/weekly-reports', token, {
    filters: [
      { column: 'weekly_report_id', op: 'eq', value: reportId },
      { column: 'project_id', op: 'eq', value: 1 },
    ],
    single: true,
  });
  assert.equal(deleted.status, 200);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM weekly_reports WHERE weekly_report_id = ?').get(reportId).count, 0);
});

test('project ownership is taken from the verified account, not the request body', async () => {
  const token = createToken(users.manager, 'PROJECT_MANAGER');
  const response = await callApi('POST', '/api/projects', token, {
    values: { project_name: 'New project', owner_user_id: 'forged-user-id' },
  });

  assert.equal(response.status, 200);
  assert.equal(response.json.data[0].owner_user_id, users.manager.id);
});

test('team members can add diary entries only to assigned projects', async () => {
  const token = createToken(users.memberA);
  const allowed = await callApi('POST', '/api/diary-logs', token, {
    values: { project_id: 1, title: 'Entry', created_by: 'forged-user-id', author: 'Forged' },
  });
  assert.equal(allowed.status, 200);
  assert.equal(allowed.json.data[0].created_by, users.memberA.id);
  assert.equal(allowed.json.data[0].author, users.memberA.email);

  const denied = await callApi('POST', '/api/diary-logs', token, {
    values: { project_id: 2, title: 'Unauthorized' },
  });
  assert.equal(denied.status, 403);
});

test('the generic SQLite query endpoint is no longer routed', async () => {
  const response = await callApi('POST', '/api/sqlite/query', createToken(users.memberA), {});
  assert.equal(response.handled, false);

  const genericProjectList = await callApi('GET', '/api/projects', createToken(users.memberA));
  assert.equal(genericProjectList.status, 404);
});

test('the client refreshes an expired token and uses the fixed project endpoint', async () => {
  const requests = [];
  let refreshCount = 0;
  const rawClient = {
    auth: {
      async getSession() {
        return { data: { session: { access_token: 'expired-token' } }, error: null };
      },
      async refreshSession() {
        refreshCount += 1;
        return { data: { session: { access_token: 'refreshed-token' } }, error: null };
      },
    },
  };
  const fakeWindow = {
    location: { origin: 'https://project.example.test' },
    __PROJECT_HUB_CONFIG__: { useSqlite: true },
    supabase: { createClient: () => rawClient },
  };
  const fakeFetch = async (url, init) => {
    requests.push({ url: String(url), init });
    const expired = requests.length === 1;
    return {
      ok: !expired,
      status: expired ? 401 : 200,
      async json() {
        return expired
          ? { data: null, error: { message: 'Unauthorized.' } }
          : { data: [{ project_id: 1 }], error: null, count: 1 };
      },
    };
  };
  const configPath = path.join(__dirname, '..', 'config.js');
  const source = fs.readFileSync(configPath, 'utf8');
  vm.runInNewContext(source, { window: fakeWindow, URL, fetch: fakeFetch, Promise });

  const client = fakeWindow.supabase.createClient();
  const result = await client.from('projects').select('*');

  assert.equal(refreshCount, 1);
  assert.equal(requests.length, 2);
  assert.equal(new URL(requests[0].url).pathname, '/api/projects/mine');
  assert.equal(requests[0].init.headers.Authorization, 'Bearer expired-token');
  assert.equal(requests[1].init.headers.Authorization, 'Bearer refreshed-token');
  assert.equal(result.data[0].project_id, 1);

  await client.from('projects').insert([{
    project_name: 'Atomic project',
    team_members: ['Team A'],
  }]).select().single();
  await client.from('projects').update({
    project_name: 'Updated atomic project',
    team_members: [],
  }).eq('project_id', 1);
  assert.equal(new URL(requests[2].url).pathname, '/api/projects/with-members');
  assert.equal(requests[2].init.method, 'POST');
  assert.equal(new URL(requests[3].url).pathname, '/api/projects/with-members');
  assert.equal(requests[3].init.method, 'PATCH');
});

test('active-project resolution preserves valid choices and asks when multiple projects exist', async () => {
  const configPath = path.join(__dirname, '..', 'config.js');
  const source = fs.readFileSync(configPath, 'utf8');
  const projects = [
    { project_id: 1, project_name: 'First project' },
    { project_id: 2, project_name: 'Second project' },
  ];

  function createProjectClient(rows) {
    return {
      from(table) {
        assert.equal(table, 'projects');
        const builder = {
          select() { return builder; },
          order() { return Promise.resolve({ data: rows, error: null }); },
        };
        return builder;
      },
    };
  }

  function createProjectWindow(activeProject, choice) {
    const stored = new Map();
    if (activeProject) stored.set('active_project', JSON.stringify(activeProject));
    const fakeWindow = {
      location: { origin: 'https://project.example.test' },
      __PROJECT_HUB_CONFIG__: {},
      localStorage: {
        getItem(key) { return stored.get(key) || null; },
        setItem(key, value) { stored.set(key, value); },
        removeItem(key) { stored.delete(key); },
      },
      prompt: () => choice,
    };
    vm.runInNewContext(source, { window: fakeWindow, URL, Promise });
    return { fakeWindow, stored };
  }

  const remembered = createProjectWindow({ project_id: 2 }, null);
  const rememberedContext = await remembered.fakeWindow.resolveActiveProjectContext(createProjectClient(projects));
  assert.equal(rememberedContext.projectId, 2);

  const selected = createProjectWindow(null, '2');
  const selectedContext = await selected.fakeWindow.resolveActiveProjectContext(createProjectClient(projects));
  assert.equal(selectedContext.projectId, 2);
  assert.equal(JSON.parse(selected.stored.get('active_project')).project_id, 2);

  const cancelled = createProjectWindow(null, null);
  await assert.rejects(
    cancelled.fakeWindow.resolveActiveProjectContext(createProjectClient(projects)),
    /Project selection cancelled/
  );

  const singleProject = createProjectWindow(null, null);
  const singleContext = await singleProject.fakeWindow.resolveActiveProjectContext(createProjectClient([projects[0]]));
  assert.equal(singleContext.projectId, 1);
});
