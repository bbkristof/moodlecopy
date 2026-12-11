'use strict';

require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cookieParser = require('cookie-parser');

const { db, bcrypt, logActivity, storage } = require('./db');
const { generateQuestions, MODEL } = require('./ai');

const app = express();
const PORT = process.env.PORT || 3000;
const COOKIE = 'mc_session';

app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());

// ─────────────────────────── helpers ───────────────────────────

const ROLES = ['admin', 'teacher', 'student'];

function publicUser(u) {
  return { id: u.id, name: u.name, email: u.email, role: u.role };
}

function serializeTest(t) {
  const qs = db
    .prepare('SELECT * FROM questions WHERE test_id = ? ORDER BY position, id')
    .all(t.id)
    .map((q) => ({
      id: q.id,
      type: q.type,
      text: q.text,
      options: JSON.parse(q.options),
      correct: JSON.parse(q.correct),
      correct_text: q.correct_text,
      multiCorrect: !!q.multi_correct,
      explanation: q.explanation,
    }));
  return {
    id: t.id,
    name: t.name,
    courseId: t.course_id,
    timeLimit: t.time_limit,
    infinite: !!t.infinite,
    createdBy: t.created_by,
    questions: qs,
  };
}

// Validate + normalize a question coming from the client or an import.
function validateQuestion(q) {
  if (!q || typeof q !== 'object') throw httpError(400, 'Hibás kérdés.');
  const type = ['multiple', 'truefalse', 'fillin'].includes(q.type) ? q.type : null;
  if (!type) throw httpError(400, 'Ismeretlen kérdéstípus.');
  const text = String(q.text || '').trim();
  if (!text) throw httpError(400, 'A kérdés szövege kötelező.');
  const explanation = String(q.explanation || '').trim();

  if (type === 'truefalse') {
    const correct = Array.isArray(q.correct) && q.correct.includes(1) ? [1] : [0];
    return { type, text, options: ['Igaz', 'Hamis'], correct, correct_text: '', multiCorrect: false, explanation };
  }
  if (type === 'fillin') {
    const correct_text = String(q.correct_text || '').trim();
    if (!correct_text) throw httpError(400, 'Add meg a kitöltős kérdés helyes válaszát.');
    return { type, text, options: [], correct: [], correct_text, multiCorrect: false, explanation };
  }
  const options = (Array.isArray(q.options) ? q.options : []).map((o) => String(o).trim()).filter(Boolean);
  if (options.length < 2) throw httpError(400, 'Legalább 2 válaszlehetőség kell.');
  const correct = (Array.isArray(q.correct) ? q.correct : [])
    .map((i) => Number(i))
    .filter((i) => Number.isInteger(i) && i >= 0 && i < options.length);
  if (!correct.length) throw httpError(400, 'Jelölj meg legalább egy helyes választ.');
  return {
    type,
    text,
    options,
    correct: [...new Set(correct)].sort((a, b) => a - b),
    correct_text: '',
    multiCorrect: correct.length > 1,
    explanation,
  };
}

const insertQuestion = db.prepare(`
  INSERT INTO questions (test_id, type, text, options, correct, correct_text, multi_correct, explanation, position)
  VALUES (@test_id, @type, @text, @options, @correct, @correct_text, @multi_correct, @explanation, @position)
`);

function addQuestionRow(testId, q, position) {
  insertQuestion.run({
    test_id: testId,
    type: q.type,
    text: q.text,
    options: JSON.stringify(q.options),
    correct: JSON.stringify(q.correct),
    correct_text: q.correct_text,
    multi_correct: q.multiCorrect ? 1 : 0,
    explanation: q.explanation,
    position,
  });
}

const createTestTx = db.transaction((name, courseId, timeLimit, infinite, createdBy, questions) => {
  const info = db
    .prepare('INSERT INTO tests (name, course_id, time_limit, infinite, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(name, courseId, timeLimit, infinite ? 1 : 0, createdBy, Date.now());
  const testId = info.lastInsertRowid;
  questions.forEach((q, i) => addQuestionRow(testId, q, i));
  return testId;
});

function ensureCourseId(courseId) {
  if (courseId) {
    const c = db.prepare('SELECT id FROM courses WHERE id = ?').get(courseId);
    if (c) return c.id;
  }
  const first = db.prepare('SELECT id FROM courses ORDER BY id LIMIT 1').get();
  if (first) return first.id;
  const info = db
    .prepare('INSERT INTO courses (name, description, created_at) VALUES (?, ?, ?)')
    .run('Importált kurzus', 'Automatikusan létrehozva', Date.now());
  return info.lastInsertRowid;
}

function httpError(status, message) {
  const e = new Error(message);
  e.status = status;
  return e;
}

// ─────────────────────────── auth ───────────────────────────

function currentUser(req) {
  const token = req.cookies[COOKIE];
  if (!token) return null;
  const sess = db.prepare('SELECT * FROM sessions WHERE token = ?').get(token);
  if (!sess) return null;
  return db.prepare('SELECT * FROM users WHERE id = ?').get(sess.user_id) || null;
}

function requireAuth(req, res, next) {
  const u = currentUser(req);
  if (!u) return res.status(401).json({ error: 'Nincs bejelentkezve.' });
  req.user = u;
  next();
}

// Anyone may create courses/tests; only the creator (or an admin) may change or delete them.
function canManage(user, createdBy) {
  return user.role === 'admin' || (createdBy != null && createdBy === user.id);
}
const FORBIDDEN_OWN = 'Csak a saját kurzusodat / tesztedet módosíthatod.';

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role))
      return res.status(403).json({ error: 'Nincs jogosultságod ehhez a művelethez.' });
    next();
  };
}

app.post('/api/auth/register', (req, res) => {
  const name     = String(req.body.name     || '').trim();
  const email    = String(req.body.email    || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!name || !email || !password) return res.status(400).json({ error: 'Tölts ki minden mezőt.' });
  if (password.length < 6) return res.status(400).json({ error: 'A jelszó legalább 6 karakter legyen.' });
  if (db.prepare('SELECT 1 FROM users WHERE lower(email) = ?').get(email))
    return res.status(409).json({ error: 'Ez az email cím már foglalt.' });
  db.prepare('INSERT INTO users (name, email, pass_hash, role, status, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(
    name, email, bcrypt.hashSync(password, 10), 'student', 'pending', Date.now()
  );
  logActivity(`📝 Új regisztrációs kérelem: ${name}`);
  res.json({ ok: true });
});

app.post('/api/auth/login', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const u = db.prepare('SELECT * FROM users WHERE lower(email) = ?').get(email);
  if (!u || !bcrypt.compareSync(password, u.pass_hash))
    return res.status(401).json({ error: 'Hibás email vagy jelszó.' });
  if (u.status === 'pending')
    return res.status(403).json({ error: 'A fiókod még nem lett jóváhagyva. Várj az admin visszajelzésére!' });
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)').run(token, u.id, Date.now());
  res.cookie(COOKIE, token, { httpOnly: true, sameSite: 'lax', path: '/', maxAge: 30 * 24 * 3600 * 1000 });
  res.json({ user: publicUser(u) });
});

app.post('/api/auth/logout', (req, res) => {
  const token = req.cookies[COOKIE];
  if (token) db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
  res.clearCookie(COOKIE, { path: '/' });
  res.json({ ok: true });
});

app.post('/api/auth/password', requireAuth, (req, res) => {
  const current = String(req.body.current || '');
  const next = String(req.body.next || '');
  if (!bcrypt.compareSync(current, req.user.pass_hash))
    return res.status(400).json({ error: 'A jelenlegi jelszó hibás.' });
  if (next.length < 6) return res.status(400).json({ error: 'Az új jelszó legalább 6 karakter legyen.' });
  db.prepare('UPDATE users SET pass_hash = ? WHERE id = ?').run(bcrypt.hashSync(next, 10), req.user.id);
  // Log out every other device that was signed in with the old password.
  db.prepare('DELETE FROM sessions WHERE user_id = ? AND token != ?').run(req.user.id, req.cookies[COOKIE]);
  res.json({ ok: true });
});

app.get('/api/auth/me', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.status(401).json({ error: 'Nincs bejelentkezve.' });
  res.json({ user: publicUser(u) });
});

// ─────────────────────────── state (bootstrap) ───────────────────────────

app.get('/api/state', requireAuth, (req, res) => {
  const me = req.user;
  const isStaff = me.role !== 'student';
  const courses = db.prepare('SELECT * FROM courses ORDER BY id').all().map((c) => ({
    id: c.id,
    name: c.name,
    desc: c.description,
    createdBy: c.created_by,
  }));
  const tests = db.prepare('SELECT * FROM tests ORDER BY id').all().map(serializeTest);
  const numbered = `SELECT *, ROW_NUMBER() OVER (PARTITION BY user_id, test_id ORDER BY id) AS attempt FROM results`;
  const results = (isStaff
    ? db.prepare(`${numbered} ORDER BY id DESC`).all()
    : db.prepare(`SELECT * FROM (${numbered}) WHERE user_id = ? ORDER BY id DESC`).all(me.id)
  ).map((r) => ({
    id: r.id,
    userId: r.user_id,
    userName: r.user_name,
    testId: r.test_id,
    testName: r.test_name,
    score: r.score,
    total: r.total,
    pct: r.pct,
    attempt: r.attempt,
    ts: r.created_at,
  }));
  const progress = db.prepare('SELECT test_id, data, updated_at FROM progress WHERE user_id = ?').all(me.id).map((p) => {
    const d = JSON.parse(p.data);
    return { testId: p.test_id, answered: Object.keys(d.answers || {}).length, total: (d.order || []).length, updatedAt: p.updated_at };
  });
  const users = isStaff ? db.prepare("SELECT * FROM users WHERE status = 'active' ORDER BY id").all().map(publicUser) : [];
  const pendingUsers = me.role === 'admin'
    ? db.prepare("SELECT * FROM users WHERE status = 'pending' ORDER BY id").all().map(publicUser)
    : [];
  const activity = isStaff
    ? db.prepare('SELECT message FROM activity ORDER BY id DESC LIMIT 20').all().map((a) => a.message)
    : [];
  const storageInfo = me.role === 'admin' ? storage : undefined;
  res.json({ me: publicUser(me), courses, tests, results, progress, users, pendingUsers, activity, aiModel: MODEL, storage: storageInfo });
});

// ─────────────────────────── users (admin) ───────────────────────────

app.post('/api/users', requireAuth, requireRole('admin'), (req, res) => {
  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const role = ROLES.includes(req.body.role) ? req.body.role : 'student';
  if (!name || !email || !password) return res.status(400).json({ error: 'Tölts ki minden mezőt.' });
  if (db.prepare('SELECT 1 FROM users WHERE lower(email) = ?').get(email))
    return res.status(409).json({ error: 'Ez az email már foglalt.' });
  db.prepare('INSERT INTO users (name, email, pass_hash, role, created_at) VALUES (?, ?, ?, ?, ?)').run(
    name, email, bcrypt.hashSync(password, 10), role, Date.now()
  );
  logActivity(`✅ Új felhasználó: ${name} (${role})`);
  res.json({ ok: true });
});

app.post('/api/users/:id/approve', requireAuth, requireRole('admin'), (req, res) => {
  const id = Number(req.params.id);
  const u = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!u) return res.status(404).json({ error: 'Nincs ilyen felhasználó.' });
  if (u.status !== 'pending') return res.status(400).json({ error: 'Ez a felhasználó már aktív.' });
  db.prepare("UPDATE users SET status = 'active' WHERE id = ?").run(id);
  logActivity(`✅ Felhasználó jóváhagyva: ${u.name}`);
  res.json({ ok: true });
});

app.delete('/api/users/:id', requireAuth, requireRole('admin'), (req, res) => {
  const id = Number(req.params.id);
  if (id === req.user.id) return res.status(400).json({ error: 'Magadat nem törölheted.' });
  const u = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!u) return res.status(404).json({ error: 'Nincs ilyen felhasználó.' });
  if (u.role === 'admin') {
    const admins = db.prepare("SELECT COUNT(*) AS n FROM users WHERE role='admin'").get().n;
    if (admins <= 1) return res.status(400).json({ error: 'Az utolsó admin nem törölhető.' });
  }
  db.prepare('DELETE FROM users WHERE id = ?').run(id);
  logActivity(`🗑️ Felhasználó törölve: ${u.name}`);
  res.json({ ok: true });
});

// ─────────────────────────── courses ───────────────────────────

app.post('/api/courses', requireAuth, (req, res) => {
  const name = String(req.body.name || '').trim();
  if (!name) return res.status(400).json({ error: 'Add meg a kurzus nevét.' });
  db.prepare('INSERT INTO courses (name, description, created_by, created_at) VALUES (?, ?, ?, ?)').run(
    name, String(req.body.desc || req.body.description || '').trim(), req.user.id, Date.now()
  );
  logActivity(`📗 Új kurzus: ${name} (${req.user.name})`);
  res.json({ ok: true });
});

app.delete('/api/courses/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const c = db.prepare('SELECT * FROM courses WHERE id = ?').get(id);
  if (!c) return res.status(404).json({ error: 'Nincs ilyen kurzus.' });
  if (!canManage(req.user, c.created_by)) return res.status(403).json({ error: FORBIDDEN_OWN });
  // Deleting a course cascades to its tests: a non-admin may not take other people's tests with it.
  if (req.user.role !== 'admin') {
    const foreign = db.prepare('SELECT COUNT(*) AS n FROM tests WHERE course_id = ? AND (created_by IS NULL OR created_by != ?)').get(id, req.user.id).n;
    if (foreign) return res.status(400).json({ error: 'A kurzusban mások tesztjei is vannak, ezért nem törölheted.' });
  }
  db.prepare('DELETE FROM courses WHERE id = ?').run(id); // cascade deletes tests + questions
  logActivity(`🗑️ Kurzus törölve: ${c.name}`);
  res.json({ ok: true });
});

// ─────────────────────────── tests ───────────────────────────

app.post('/api/tests', requireAuth, (req, res) => {
  const name = String(req.body.name || '').trim();
  if (!name) return res.status(400).json({ error: 'Add meg a teszt nevét.' });
  const courseId = ensureCourseId(Number(req.body.courseId));
  const infinite = !!req.body.infinite;
  const timeLimit = Math.max(1, parseInt(req.body.timeLimit, 10) || 60);
  const info = db
    .prepare('INSERT INTO tests (name, course_id, time_limit, infinite, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(name, courseId, timeLimit, infinite ? 1 : 0, req.user.id, Date.now());
  logActivity(`📋 Új teszt: ${name}`);
  res.json({ id: info.lastInsertRowid });
});

app.delete('/api/tests/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const t = db.prepare('SELECT * FROM tests WHERE id = ?').get(id);
  if (!t) return res.status(404).json({ error: 'Nincs ilyen teszt.' });
  if (!canManage(req.user, t.created_by)) return res.status(403).json({ error: FORBIDDEN_OWN });
  db.prepare('DELETE FROM tests WHERE id = ?').run(id);
  logActivity(`🗑️ Teszt törölve: ${t.name}`);
  res.json({ ok: true });
});

app.post('/api/tests/import', requireAuth, (req, res, next) => {
  try {
    const d = req.body || {};
    const raw = Array.isArray(d.questions) ? d.questions : [];
    if (!raw.length) return res.status(400).json({ error: 'Üres vagy hibás kérdéslista.' });
    const questions = raw.map((q, i) => {
      try { return validateQuestion(q); }
      catch (e) { e.message = `${i + 1}. kérdés: ${e.message}`; throw e; }
    });
    const name = String(d.title || d.name || 'Importált teszt').trim();
    const courseId = ensureCourseId(Number(d.courseId));
    const testId = createTestTx(name, courseId, Math.max(1, parseInt(d.timeLimit, 10) || 60), !!d.infinite, req.user.id, questions);
    logActivity(`📥 Importálva: ${name} (${questions.length} kérdés)`);
    res.json({ id: testId, count: questions.length });
  } catch (e) {
    next(e);
  }
});

// ─────────────────────────── questions ───────────────────────────

app.post('/api/tests/:testId/questions', requireAuth, (req, res, next) => {
  try {
    const testId = Number(req.params.testId);
    const t = db.prepare('SELECT * FROM tests WHERE id = ?').get(testId);
    if (!t) return res.status(404).json({ error: 'Nincs ilyen teszt.' });
    if (!canManage(req.user, t.created_by)) return res.status(403).json({ error: FORBIDDEN_OWN });
    const q = validateQuestion(req.body.question || req.body);
    const max = db.prepare('SELECT COALESCE(MAX(position), -1) AS p FROM questions WHERE test_id = ?').get(testId).p;
    addQuestionRow(testId, q, max + 1);
    logActivity(`📝 Kérdés hozzáadva: ${t.name}`);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});

app.put('/api/questions/:id', requireAuth, (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db.prepare('SELECT q.*, t.created_by AS owner FROM questions q JOIN tests t ON t.id = q.test_id WHERE q.id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Nincs ilyen kérdés.' });
    if (!canManage(req.user, existing.owner)) return res.status(403).json({ error: FORBIDDEN_OWN });
    const q = validateQuestion(req.body.question || req.body);
    db.prepare(
      'UPDATE questions SET type=?, text=?, options=?, correct=?, correct_text=?, multi_correct=?, explanation=? WHERE id=?'
    ).run(q.type, q.text, JSON.stringify(q.options), JSON.stringify(q.correct), q.correct_text, q.multiCorrect ? 1 : 0, q.explanation, id);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});

app.delete('/api/questions/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const q = db.prepare('SELECT t.created_by AS owner FROM questions q JOIN tests t ON t.id = q.test_id WHERE q.id = ?').get(id);
  if (!q) return res.status(404).json({ error: 'Nincs ilyen kérdés.' });
  if (!canManage(req.user, q.owner)) return res.status(403).json({ error: FORBIDDEN_OWN });
  db.prepare('DELETE FROM questions WHERE id = ?').run(id);
  res.json({ ok: true });
});

// ─────────────────────────── results ───────────────────────────

app.post('/api/results', requireAuth, (req, res) => {
  const testId = Number(req.body.testId);
  const t = db.prepare('SELECT * FROM tests WHERE id = ?').get(testId);
  if (!t) return res.status(404).json({ error: 'Nincs ilyen teszt.' });
  const total = Math.max(0, parseInt(req.body.total, 10) || 0);
  const score = Math.min(total, Math.max(0, parseInt(req.body.score, 10) || 0));
  const pct = total ? Math.round((score / total) * 100) : 0;
  db.prepare(
    'INSERT INTO results (user_id, user_name, test_id, test_name, score, total, pct, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
  ).run(req.user.id, req.user.name, testId, t.name, score, total, pct, Date.now());
  db.prepare('DELETE FROM progress WHERE user_id = ? AND test_id = ?').run(req.user.id, testId);
  logActivity(`📊 ${req.user.name} beadta: ${t.name} — ${pct}%`);
  res.json({ ok: true, pct, score, total });
});

// ─────────────────────────── quiz progress (resume later) ───────────────────────────

app.get('/api/progress/:testId', requireAuth, (req, res) => {
  const row = db.prepare('SELECT data FROM progress WHERE user_id = ? AND test_id = ?').get(req.user.id, Number(req.params.testId));
  res.json({ progress: row ? JSON.parse(row.data) : null });
});

app.put('/api/progress/:testId', requireAuth, (req, res) => {
  const testId = Number(req.params.testId);
  if (!db.prepare('SELECT 1 FROM tests WHERE id = ?').get(testId)) return res.status(404).json({ error: 'Nincs ilyen teszt.' });
  const b = req.body || {};
  const order = (Array.isArray(b.order) ? b.order : []).map(Number).filter(Number.isInteger);
  const answers = b.answers && typeof b.answers === 'object' && !Array.isArray(b.answers) ? b.answers : {};
  const timeLeft = b.timeLeft == null ? null : Math.max(0, parseInt(b.timeLeft, 10) || 0);
  db.prepare(`
    INSERT INTO progress (user_id, test_id, data, updated_at) VALUES (?, ?, ?, ?)
    ON CONFLICT(user_id, test_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at
  `).run(req.user.id, testId, JSON.stringify({ order, answers, timeLeft }), Date.now());
  res.json({ ok: true });
});

app.delete('/api/progress/:testId', requireAuth, (req, res) => {
  db.prepare('DELETE FROM progress WHERE user_id = ? AND test_id = ?').run(req.user.id, Number(req.params.testId));
  res.json({ ok: true });
});

// ─────────────────────────── AI generation ───────────────────────────

app.post('/api/ai/generate', requireAuth, requireRole('admin', 'teacher'), async (req, res, next) => {
  try {
    const d = req.body || {};
    const { questions, model, usage } = await generateQuestions({
      topic: d.topic,
      sourceText: d.sourceText,
      count: d.count,
      types: d.types,
      difficulty: d.difficulty,
      language: d.language,
    });

    let testId = null;
    const name = String(d.testName || d.topic || 'AI teszt').trim().slice(0, 120);
    if (d.save !== false) {
      const courseId = ensureCourseId(Number(d.courseId));
      testId = createTestTx(name, courseId, Math.max(1, parseInt(d.timeLimit, 10) || 60), d.infinite !== false, req.user.id, questions);
      logActivity(`🤖 AI teszt generálva: ${name} (${questions.length} kérdés)`);
    }
    res.json({ id: testId, name, count: questions.length, questions, model, usage });
  } catch (e) {
    next(e);
  }
});

// ─────────────────────────── static + errors ───────────────────────────

app.use(express.static(path.join(__dirname, 'public')));

app.use('/api', (req, res) => res.status(404).json({ error: 'Ismeretlen API végpont.' }));

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  const status = err.status || (err.code === 'NO_API_KEY' ? 503 : err.code === 'BAD_INPUT' ? 400 : 500);
  if (status >= 500 && err.code !== 'NO_API_KEY') console.error(err);
  res.status(status).json({ error: err.message || 'Szerverhiba.' });
});

app.listen(PORT, () => {
  console.log(`MoodleCopy fut: http://localhost:${PORT}`);
  console.log(`AI modell: ${MODEL}`);
  if (!process.env.ANTHROPIC_API_KEY)
    console.log('⚠️  Nincs ANTHROPIC_API_KEY — az AI generálás le lesz tiltva, amíg be nem állítod a .env-ben.');
});
