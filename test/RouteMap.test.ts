import { test } from 'node:test';
import assert from 'node:assert/strict';
import { authName, formatRoutes, inputIds, mapRoutes, maskComments, objectRefs, pathParams, Route, routesInFile, useLines } from '../src/engine/RouteMap';
import { readFileSync } from 'fs';
import path from 'path';
import { authzCandidates } from '../src/engine/AuthzReviewer';

const pick = (rs: Route[]) => rs.map((r) => `${r.method} ${r.path} ${r.auth.kind}${r.auth.evidence ? `:${r.auth.evidence}` : ''}`);

test('pathParams: every common syntax', () => {
  assert.deepEqual(pathParams('/a/:id/b/{postId}/c/{n:int}/d/<int:uid>/e/[slug]/f/[...rest]'), ['id', 'postId', 'n', 'uid', 'slug', 'rest']);
  assert.deepEqual(pathParams('/^users/(?P<pk>\\d+)/$'), ['pk']);
  assert.deepEqual(pathParams('/health'), []);
});

test('Express-style: routes, inline middleware, router-wide use(); client calls and config objects are not routes', () => {
  const src = [
    "const router = express.Router();",
    "router.get('/public', (req, res) => res.send('ok'));",
    "router.get('/invoices/:id', requireAuth, async (req, res) => {",
    "  res.json(await db.invoice.findUnique({ where: { id: req.params.id } }));",
    "});",
    "router.use(verifyToken);",
    "router.delete('/invoices/:id', async (req, res) => {});",
    "router.route('/items/:itemId').get(listItem).put(updateItem);",
    "const r = await axios.get('/api/users', { headers });",
    "api.get('/api/users', { params: { q } });",
    "app.post('/upload', async function (req, res) {",
    "  if (!isLoggedIn(req)) return res.sendStatus(401);",
    "});"
  ].join('\n');
  assert.deepEqual(pick(routesInFile('src/routes.js', src)), [
    'GET /public none',
    'GET /invoices/:id route:requireAuth',
    'DELETE /invoices/:id file:verifyToken',
    'GET /items/:itemId file:verifyToken',
    'PUT /items/:itemId file:verifyToken',
    'POST /upload route:in handler: isLoggedIn()'
  ]);
});

test('Next.js app router: path from folders (route groups and slots dropped), one route per exported method, body checks', () => {
  const src = [
    'export async function GET(req, { params }) {',
    '  const session = await getServerSession(authOptions);',
    '  return Response.json({});',
    '}',
    'export async function DELETE(req, { params }) {',
    '  return Response.json({});',
    '}'
  ].join('\n');
  assert.deepEqual(pick(routesInFile('src/app/(dashboard)/api/notes/[id]/route.ts', src)), [
    'GET /api/notes/[id] route:in handler: getServerSession()',
    'DELETE /api/notes/[id] none'
  ]);
  assert.deepEqual(pick(routesInFile('pages/api/users/[uid].ts', 'export default async function handler(req, res) {\n  res.json({});\n}')), ['ANY /api/users/[uid] none']);
  assert.deepEqual(routesInFile('src/app/page.tsx', 'export default function Page() {}'), []);
});

test('Next.js global middleware/proxy with auth: routes without their own check are "auth set elsewhere", with its matcher in the notes', async () => {
  const files: Record<string, string> = {
    'src/proxy.js': 'export default async function proxy(req) {\n  if (!(await isAuthenticated(req))) return deny();\n}\nexport const config = { matcher: ["/api/:path*"] };',
    'src/app/api/keys/[id]/route.js': 'export async function GET(req) {\n  return x;\n}',
    'src/app/api/status/route.js': 'export async function GET(req) {\n  const s = await getDashboardAuthSession(req);\n}'
  };
  const r = await mapRoutes({ files: Object.keys(files), read: async (f) => files[f]! });
  assert.deepEqual(pick(r.routes).sort(), ['GET /api/keys/[id] elsewhere:src/proxy.js: isAuthenticated', 'GET /api/status route:in handler: getDashboardAuthSession()']);
  assert.ok(r.notes.some((n) => /src\/proxy\.js has auth-like code \(isAuthenticated\) with matcher \["\/api\/:path\*"\]/.test(n)));
});

test('only check-like CALLS in a handler count — auth-related names are not checks', () => {
  const src = "export async function POST(req) {\n  const authMode = cfg.authMode;\n  setDashboardAuthCookie(res);\n}";
  assert.deepEqual(pick(routesInFile('app/api/login/route.js', src)), ['POST /api/login none']);
});

test('NestJS: controller prefix, method and class guards', () => {
  const src = [
    "@UseGuards(JwtAuthGuard)",
    "@Controller('orders')",
    "export class OrdersController {",
    "  @Get(':id')",
    "  findOne(@Param('id') id: string) {}",
    "  @Public()",
    "  @Post()",
    "  create() {}",
    "}"
  ].join('\n');
  assert.deepEqual(pick(routesInFile('src/orders.controller.ts', src)), ['GET /orders/:id class:UseGuards', 'POST /orders class:UseGuards']);
});

test('Python: Flask methods, FastAPI Depends in the signature, Django urls.py', () => {
  const flask = "@app.route('/notes/<int:note_id>', methods=['GET', 'DELETE'])\n@login_required\ndef note(note_id):\n    pass\n@bp.route('/ping')\ndef ping():\n    pass";
  assert.deepEqual(pick(routesInFile('app.py', flask)), ['GET /notes/<int:note_id> route:login_required', 'DELETE /notes/<int:note_id> route:login_required', 'GET /ping none']);
  const fastapi = "@router.get('/items/{item_id}')\nasync def read_item(item_id: int, user: User = Depends(get_current_user)):\n    pass\n@router.post('/open')\nasync def open_route():\n    pass";
  assert.deepEqual(pick(routesInFile('api/items.py', fastapi)), ['GET /items/{item_id} route:get_current_user', 'POST /open none']);
  const django = "urlpatterns = [\n    path('invoices/<int:pk>/', views.InvoiceDetail.as_view()),\n]";
  assert.deepEqual(pick(routesInFile('billing/urls.py', django)), ['ANY /invoices/<int:pk>/ elsewhere:view views.InvoiceDetail.as_view']);
  assert.deepEqual(routesInFile('billing/views.py', django), []);
});

test('Rails routes.rb and Laravel: resources expand to the standard actions; a Laravel auth group covers only its own routes', () => {
  const rails = "Rails.application.routes.draw do\n  resources :projects\n  get '/health', to: 'health#show'\nend";
  const r = pick(routesInFile('config/routes.rb', rails));
  assert.ok(r.includes('DELETE /projects/:id elsewhere:controller before_action'));
  assert.ok(r.includes('GET /health elsewhere:controller before_action'));
  assert.equal(r.length, 7);
  const php = "Route::middleware('auth:sanctum')->group(function () {\n    Route::get('/user/{id}', [UserController::class, 'show']);\n});\nRoute::apiResource('posts', PostController::class);\nRoute::get('/open', fn () => 1);";
  const l = pick(routesInFile('routes/api.php', php));
  assert.ok(l.includes('GET /user/{id} group:auth'), l.join(' | '));
  // apiResource and /open are OUTSIDE the auth group: no auth-like name for them.
  assert.ok(l.includes('DELETE /posts/{id} none'));
  assert.ok(l.includes('GET /open none'));
});

test('Go: gin/echo, chi, net/http and Go 1.22 method patterns', () => {
  const src = [
    'r.GET("/users/:id", AuthRequired(), getUser)',
    'r.Get("/open", openHandler)',
    'mux.HandleFunc("GET /notes/{id}", getNote)',
    'http.HandleFunc("/healthz", health)',
    'log.Printf("GET /x")'
  ].join('\n');
  assert.deepEqual(pick(routesInFile('main.go', src)), ['GET /users/:id route:AuthRequired', 'GET /open none', 'GET /notes/{id} none', 'ANY /healthz none']);
});

test('Spring and ASP.NET: class prefixes, method annotations, class/method auth, explicit anonymous, minimal APIs', () => {
  const java = [
    '@RestController',
    '@PreAuthorize("hasRole(\'USER\')")',
    '@RequestMapping("/api/accounts")',
    'public class AccountController {',
    '  @GetMapping("/{accountId}")',
    '  public Account get(@PathVariable String accountId) { return null; }',
    '  @RequestMapping(value = "/export", method = RequestMethod.POST)',
    '  public void export() {}',
    '}'
  ].join('\n');
  assert.deepEqual(pick(routesInFile('src/main/java/AccountController.java', java)), ['GET /api/accounts/{accountId} class:PreAuthorize', 'POST /api/accounts/export class:PreAuthorize']);
  const cs = [
    '[Authorize]',
    '[Route("api/[controller]")]',
    'public class OrdersController : ControllerBase {',
    '    [HttpGet("{id}")]',
    '    public IActionResult Get(int id) => Ok();',
    '    [AllowAnonymous]',
    '    [HttpGet("public")]',
    '    public IActionResult Pub() => Ok();',
    '}',
    'app.MapDelete("/items/{id}", (int id) => Results.Ok()).RequireAuthorization();'
  ].join('\n');
  assert.deepEqual(pick(routesInFile('Controllers/OrdersController.cs', cs)), [
    'GET /api/orders/{id} class:Authorize',
    'GET /api/orders/public anonymous:AllowAnonymous',
    'DELETE /items/{id} route:RequireAuthorization'
  ]);
});

test('mapRoutes: test files skipped, unreadable files counted, nothing found says the framework may be unknown', async () => {
  const files: Record<string, string> = { 'src/a.js': "app.get('/a', h);", 'test/a.test.js': "app.get('/t', h);" };
  const r = await mapRoutes({ files: [...Object.keys(files), 'secret.js'], read: async (f) => { if (!(f in files)) throw new Error('no'); return files[f]!; } });
  assert.deepEqual(pick(r.routes), ['GET /a none']);
  assert.ok(r.notes.includes('1 test file(s) skipped'));
  assert.ok(r.notes.some((n) => /1 file\(s\) not read/.test(n)));
  const empty = await mapRoutes({ files: ['x.js'], read: async () => 'const x = 1;' });
  assert.ok(empty.notes.some((n) => /framework may be outside the pattern library/.test(n)));
});

test('formatRoutes: counts, hints in words, never "safe" or "unprotected"', async () => {
  const r = await mapRoutes({ files: ['r.js'], read: async () => "app.get('/n/:id', requireAuth, h);\napp.delete('/n/:id', h);" });
  const out = formatRoutes(r);
  assert.match(out, /Routes: 2 in 1 file\(s\) searched — 2 take an object id \(path, query or body\), 1 have no auth-like name nearby/);
  assert.match(out, /DELETE \/n\/:id \[id\]  no auth-like name  — r\.js:2/);
  assert.match(out, /leads, not findings/);
  assert.doesNotMatch(out, /\bsafe\b|unprotected|unauthenticated/i);
});

test('mapping only a subfolder still applies the project-root Next.js proxy/middleware (real case)', async () => {
  const all: Record<string, string> = {
    'src/proxy.js': 'export default async function proxy(req) {\n  if (!(await isAuthenticated(req))) return deny();\n}',
    'src/app/api/keys/[id]/route.js': 'export async function GET(req) {\n  return x;\n}'
  };
  // Only the subfolder's files are listed; the reader can still read anything under the project root.
  const r = await mapRoutes({ files: ['src/app/api/keys/[id]/route.js'], read: async (f) => { if (!(f in all)) throw new Error('nf'); return all[f]!; } });
  assert.deepEqual(pick(r.routes), ['GET /api/keys/[id] elsewhere:src/proxy.js: isAuthenticated']);
});

// Fixture project (src/proxy.js → src/routeGuard.js).
const GUARD_PROJECT: Record<string, string> = {
  'src/proxy.js': 'import { proxy as routeProxy, isAuthenticated } from "./routeGuard";\nimport { originOf } from "./lib/session";\nexport default async function proxy(request) {\n  return routeProxy(request);\n}',
  'src/routeGuard.js': [
    'const PUBLIC_API_PATHS = [',
    '  "/api/health",',
    '  "/api/auth/login",',
    '  "/api/version",',
    '];',
    'const ALWAYS_PROTECTED = ["/api/version/shutdown"];',
    'const PROTECTED_API_PATHS = ["/api/keys", "/api/settings"];',
    'const LOCAL_ONLY_PATHS = ["/api/tunnel/proxy"];',
    'export async function isAuthenticated(req) {',
    '  const variants = ["/api/x", "/api/y"];',
    '  return Boolean(req);',
    '}'
  ].join('\n'),
  'src/lib/session.js': 'const APP_PREFIXES = ["/", "/api/", "/dashboard"];\nexport const originOf = (r) => r;',
  'src/app/api/health/route.js': 'export async function GET() {\n  return ok();\n}',
  'src/app/api/version/shutdown/route.js': 'export async function POST() {\n  return ok();\n}',
  'src/app/api/keys/[id]/route.js': 'export async function GET(req, { params }) {\n  return ok();\n}',
  'src/app/api/plugins/install/route.js': 'export async function POST() {\n  return ok();\n}',
  'src/app/api/tunnel/proxy/[...path]/route.js': 'export async function GET() {\n  return ok();\n}'
};
const guardRead = async (f: string) => { if (!(f in GUARD_PROJECT)) throw new Error('nf'); return GUARD_PROJECT[f]!; };

test('guard path lists: read from the middleware and the files it imports; top-level only; "/" ignored; named lists classified', async () => {
  const r = await mapRoutes({ files: Object.keys(GUARD_PROJECT), read: guardRead });
  const byName = new Map(r.lists.map((l) => [l.name, l]));
  assert.equal(byName.get('PUBLIC_API_PATHS')!.kind, 'public');
  assert.equal(byName.get('PUBLIC_API_PATHS')!.line, 1);
  assert.equal(byName.get('ALWAYS_PROTECTED')!.kind, 'protected');
  assert.equal(byName.get('LOCAL_ONLY_PATHS')!.kind, 'protected');
  assert.equal(byName.get('APP_PREFIXES')!.kind, 'other');
  assert.deepEqual(byName.get('APP_PREFIXES')!.entries, ['/api/', '/dashboard']); // bare "/" dropped
  assert.equal(byName.has('variants'), false, 'a temporary list inside a function is not policy');
});

test('gates: public, protected, both (precedence), and in no list; unnamed "other" lists never gate', async () => {
  const r = await mapRoutes({ files: Object.keys(GUARD_PROJECT), read: guardRead });
  const gate = (p: string) => r.routes.find((x) => x.path === p)!.gate!;
  assert.deepEqual(gate('/api/health'), { kind: 'public', list: 'PUBLIC_API_PATHS', file: 'src/routeGuard.js', line: 1, entry: '/api/health' });
  const both = gate('/api/version/shutdown');
  assert.equal(both.kind, 'protected');
  assert.deepEqual((both as any).alsoIn, ['PUBLIC_API_PATHS']);
  assert.equal(gate('/api/keys/[id]').kind, 'protected');
  assert.equal(gate('/api/tunnel/proxy/[...path]').kind, 'protected');
  // APP_PREFIXES contains "/api/" but is not named public/protected: the route stays "in no list".
  assert.deepEqual(gate('/api/plugins/install'), { kind: 'unlisted' });
});

test('compact output: counts, then only the groups worth a look; --all lists everything', async () => {
  const r = await mapRoutes({ files: Object.keys(GUARD_PROJECT), read: guardRead });
  const out = formatRoutes(r);
  assert.match(out, /guard lists: public 1 · protected 3 · in no public\/protected list 1/);
  assert.match(out, /▸ Named in both a public and a protected list.*\(1\)\n.*\/api\/version\/shutdown/);
  assert.match(out, /▸ Public by the guard's own list.*\(1\)\n.*\/api\/health/);
  assert.match(out, /▸ In no public\/protected guard list.*\(1\)\n.*\/api\/plugins\/install/);
  assert.match(out, /▸ Take an object id \(path, query or body\).*\(2\)/);
  assert.equal(out.split('\n').filter((l) => l.includes('POST   /api/version/shutdown')).length, 1, 'each route appears in one group only');
  const all = formatRoutes(r, (s) => s, { all: true });
  for (const p of ['/api/health', '/api/version/shutdown', '/api/keys/[id]', '/api/plugins/install', '/api/tunnel/proxy/[...path]']) assert.ok(all.includes(p));
  assert.doesNotMatch(all, /▸/);
});

// Shaped like a real Express app (server/src/app.js mounting server/src/routes/*):
// one app.use('/api', requireUser) before every router except auth/public/dev.
const EXPRESS_APP: Record<string, string> = {
  'server/src/app.js': [
    "import express from 'express';",
    "import { requireUser, requireAdmin } from './middleware/auth.js';",
    "import authRoutes from './routes/auth.js';",
    "import publicRoutes from './routes/public.js';",
    "import taskRoutes from './routes/tasks.js';",
    "import postRoutes from './routes/posts.js';",
    "import adminRoutes from './routes/admin.js';",
    "export function createApp() {",
    "  const app = express();",
    "  app.use(helmet());",
    "  app.use(express.json({ limit: '1mb' }));",
    "  if (env.NODE_ENV !== 'production') app.use('/api/dev', require('./routes/dev.js'));",
    "  app.use('/api/auth', authRoutes);",
    "  app.use('/api/public', publicRoutes);",
    "  app.use('/api/admin', requireAdmin, adminRoutes);",
    "  app.use('/api', requireUser);",
    "  app.use('/api/tasks', taskRoutes);",
    "  app.use('/api', postRoutes); // /posts, /achievements",
    "  return app;",
    "}"
  ].join('\n'),
  'server/src/middleware/auth.js': 'export function requireUser(req, res, next) { next(); }\nexport function requireAdmin(req, res, next) { next(); }',
  'server/src/routes/auth.js': "const router = Router();\nrouter.post('/login', authLimiter, async (req, res) => {});\nrouter.get('/oauth/:provider/start', authLimiter, h);\nexport default router;",
  'server/src/routes/public.js': "const router = Router();\nrouter.get('/projects', h);\nexport default router;",
  'server/src/routes/dev.js': "const router = Router();\nrouter.post('/seed', h);\nmodule.exports = router;",
  'server/src/routes/admin.js': "const router = Router();\nrouter.delete('/users/:id', h);\nexport default router;",
  'server/src/routes/tasks.js': "const router = Router();\nrouter.get('/:id', async (req, res) => {\n  res.json(await prisma.task.findUnique({ where: { id: req.params.id } }));\n});\nexport default router;",
  'server/src/routes/posts.js': "const router = Router();\nconst canEdit = (p, u) => p.authorId === u.id;\nrouter.use(express.json());\nrouter.patch('/posts/:id', async (req, res) => { if (!canEdit(post, req.user)) return; });\nexport default router;"
};
const expressRead = (files: Record<string, string>) => async (f: string) => { if (!(f in files)) throw new Error('nf'); return files[f]!; };

test('Express mounts: prefixes added; app-level middleware applies only to routers mounted after it (real app.js shape)', async () => {
  const r = await mapRoutes({ files: Object.keys(EXPRESS_APP), read: expressRead(EXPRESS_APP) });
  assert.deepEqual(pick(r.routes).sort(), [
    'DELETE /api/admin/users/:id elsewhere:server/src/app.js:15 requireAdmin',
    'GET /api/oauth/:provider/start none'.replace('/api/', '/api/auth/'),
    'GET /api/public/projects none',
    'GET /api/tasks/:id elsewhere:server/src/app.js:16 requireUser',
    'PATCH /api/posts/:id elsewhere:server/src/app.js:16 requireUser',
    'POST /api/auth/login none',
    'POST /api/dev/seed none'
  ].sort());
  const task = r.routes.find((x) => x.path === '/api/tasks/:id')!;
  assert.equal(task.mount, 'server/src/app.js:17');
  assert.deepEqual(task.params, ['id']);
  assert.ok(r.notes.some((n) => /Express mounts read from 1 file/.test(n)));
  // In the compact view only the routes mounted before requireUser remain "no auth-like name".
  const out = formatRoutes(r);
  assert.match(out, /No auth-like name nearby \(4\)/);
  assert.match(out, /auth set elsewhere \(server\/src\/app\.js:16 requireUser\)/);
});

test('Express mounts: mapping only the routes folder says prefixes and app middleware were not applied', async () => {
  const files = Object.keys(EXPRESS_APP).filter((f) => f.startsWith('server/src/routes/'));
  const r = await mapRoutes({ files, read: expressRead(EXPRESS_APP) });
  assert.ok(pick(r.routes).includes('GET /:id none'));
  assert.ok(r.notes.some((n) => /no app\.use\('\/prefix', router\) line for these routers was found/.test(n)));
});

test('useLines: prefix, middleware and routers per line; trailing comments, require() and client receivers', () => {
  const u = useLines('a.js', "app.use('/api', requireUser); // all below\nrouter.use(verifyToken);\napp.use('/x', require('./x.js'));\naxios.use(y);");
  assert.deepEqual(u.map((x) => [x.line, x.recv, x.prefix, x.args.map((a) => a.name ?? a.spec)]), [
    [1, 'app', '/api', ['requireUser']],
    [2, 'router', '/', ['verifyToken']],
    [3, 'app', '/x', ['./x.js']]
  ]);
});

test('authName: fields, rate limiters and auth routers are not checks; real check names still are', () => {
  for (const n of ['authorId', 'oauthDiscordId', 'authLimiter', 'authRoutes', 'authRouter', 'author', "'/api/auth'".slice(1, -1).split('/').pop()! + 'Config']) {
    assert.equal(authName(`x(${n})`), null, n);
  }
  for (const n of ['requireAuth', 'isAuthenticated', 'authorize', 'authorized', 'requireUser', 'verifyJwt', 'AuthGuard']) {
    assert.equal(authName(`x(${n})`), n, n);
  }
  assert.equal(authName('authLimiter, requireAuth, h'), 'requireAuth');
  assert.equal(authName('requireAdmin, h'), 'requireAdmin');
});

test('comments never hold routes (real case: /routes listed GET /x from an example comment in HunterKit\'s own AuthzReviewer.ts)', () => {
  const own = readFileSync(path.resolve(__dirname, '..', 'src', 'engine', 'AuthzReviewer.ts'), 'utf-8');
  assert.deepEqual(routesInFile('src/engine/AuthzReviewer.ts', own), []);
  const js = [
    "// router.get('/old/:id', h);",
    "/* app.post('/gone', h);",
    "   app.delete('/gone/:id', h); */",
    "router.get('/live', h); // app.get('/after-comment', h)",
    "const u = 'http://example.com/path'; router.get('/url-ok', h);"
  ].join('\n');
  assert.deepEqual(routesInFile('r.js', js).map((r) => `${r.method} ${r.path} :${r.line}`), ['GET /live :4', 'GET /url-ok :5']);
  assert.deepEqual(routesInFile('app.py', '# @app.get("/old")\n@app.get("/live")\ndef f():\n    return 1\n').map((r) => r.path), ['/live']);
  // Line numbers are kept and strings with // or # survive.
  const masked = maskComments("a('/x') // c\nb('#y', \"//z\") /* d\ne */ f()", 'r.js');
  assert.equal(masked.split('\n').length, 3);
  assert.equal(masked, "a('/x')     \nb('#y', \"//z\")     \n     f()");
  assert.match(maskComments("#[Route('/x')]\n# old\n$a = 1;", 'C.php'), /^#\[Route\('\/x'\)\]\n {5}\n\$a = 1;$/);
});

test('ids in the query or body (real case: GET /api/attachments?ownerType=task&ownerId=… was not reviewed)', async () => {
  const files: Record<string, string> = {
    'server/src/app.js': "import attachmentRoutes from './routes/attachments.js';\napp.use('/api', requireUser);\napp.use('/api/attachments', attachmentRoutes);",
    'server/src/routes/attachments.js': [
      "const router = Router();",
      "router.get('/', async (req, res) => {",
      "  const { ownerType, ownerId } = req.query;",
      "  const page = Number(req.query.page);",
      "  res.json(await Attachment.find({ ownerType, ownerId }).skip(page));",
      "});",
      "router.get('/list', async (req, res) => { res.json(await Attachment.find().limit(req.query.limit)); });",
      "export default router;"
    ].join('\n')
  };
  const read = async (f: string) => files[f]!;
  const r = await mapRoutes({ files: Object.keys(files), read });
  const att = r.routes.find((x) => x.path === '/api/attachments')!;
  assert.deepEqual(att.inputs, ['query.ownerId'], 'ownerId is an object id; ownerType and page are not');
  assert.deepEqual(objectRefs(att), ['query.ownerId']);
  assert.equal(r.routes.find((x) => x.path === '/api/attachments/list')!.inputs, undefined);
  assert.match(formatRoutes(r), /GET {4}\/api\/attachments \[query\.ownerId\]/);
  assert.deepEqual(authzCandidates(r.routes).map((x) => x.path), ['/api/attachments'], '/authz now reviews it');
});

test('ids in the query or body, other stacks: Flask, Go, Laravel, Next.js, Express body', () => {
  assert.deepEqual(inputIds(['org = request.args.get("org_id")', 'page = request.args.get("page")', 'x = request.json["invoice_id"]']), ['body.invoice_id', 'query.org_id']);
  assert.deepEqual(inputIds(['id := c.Query("projectId")', 'n := c.Query("limit")', 'f := r.FormValue("fileId")']), ['body.fileId', 'query.projectId']);
  assert.deepEqual(inputIds(["$id = $request->input('invoice_id');", "$q = $_GET['customerId'];", "$s = $request->query('sort');"]), ['body.invoice_id', 'query.customerId']);
  assert.deepEqual(inputIds(["const id = url.searchParams.get('noteId');", "const { taskId, title } = req.body;"]), ['body.taskId', 'query.noteId']);
  const py = routesInFile('api.py', '@app.get("/files")\ndef files():\n    fid = request.args.get("file_id")\n    return get(fid)\n');
  assert.deepEqual(py[0]!.inputs, ['query.file_id']);
});
