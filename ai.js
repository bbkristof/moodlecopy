'use strict';

const Anthropic = require('@anthropic-ai/sdk');

const MODEL = process.env.AI_MODEL || 'claude-sonnet-4-6';

// Lazily construct the client so the server can boot even without a key
// (only /api/ai/generate then fails, with a clear message).
let _client = null;
function client() {
  if (!process.env.ANTHROPIC_API_KEY) {
    const e = new Error('Hiányzik az ANTHROPIC_API_KEY. Add meg a .env fájlban.');
    e.code = 'NO_API_KEY';
    throw e;
  }
  if (!_client) _client = new Anthropic();
  return _client;
}

// Stable instructions → eligible for prompt caching (cache_control below).
const SYSTEM_PROMPT = `Tapasztalt tananyagfejlesztő vagy, aki kiváló minőségű, vizsgaszintű kvízkérdéseket ír.

A feladatod: a megadott témából (és ha van, a forrásszövegből) pontos, egyértelmű kérdéseket generálni.

KÉRDÉSTÍPUSOK és a HOZZÁJUK TARTOZÓ MEZŐK:
- "multiple"  (feleletválasztós): "options" 3–5 elemű szöveglista; "correct" a helyes opció(k) 0-alapú indexei; "multiCorrect" = true, ha több helyes válasz van, különben false. "correct_text" = "".
- "truefalse" (igaz/hamis): "options" pontosan ["Igaz","Hamis"]; "correct" = [0] ha igaz, [1] ha hamis; "multiCorrect" = false; "correct_text" = "".
- "fillin"    (kitöltős): "correct_text" a pontos helyes válasz (rövid, néhány szó); "options" = []; "correct" = []; "multiCorrect" = false.

SZABÁLYOK:
- MINDEN kérdésnél töltsd ki MINDEN mezőt a séma szerint (a nem használtakat üres értékkel: [] vagy "").
- A helyes válasz(ok) legyenek tényszerűen helyesek; a hibás opciók legyenek hihetők, de egyértelműen helytelenek.
- Az "explanation" mező 1 rövid mondatban indokolja a helyes választ (a tanuló helytelen válasz után látja).
- Ne ismételj kérdéseket; minden kérdés egyedi szempontot fedjen le.
- Ha forrásszöveget kapsz, KIZÁRÓLAG abból dolgozz; ne találj ki a szövegben nem szereplő tényt.
- A kérdéseket és válaszokat a kért nyelven írd (alapértelmezés: magyar).
- Csak a kért típusokat használd, lehetőleg egyenletesen elosztva.`;

const SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    questions: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        properties: {
          type: { type: 'string', enum: ['multiple', 'truefalse', 'fillin'] },
          text: { type: 'string' },
          options: { type: 'array', items: { type: 'string' } },
          correct: { type: 'array', items: { type: 'integer' } },
          correct_text: { type: 'string' },
          multiCorrect: { type: 'boolean' },
          explanation: { type: 'string' },
        },
        required: ['type', 'text', 'options', 'correct', 'correct_text', 'multiCorrect', 'explanation'],
      },
    },
  },
  required: ['questions'],
};

const DIFF_LABEL = { easy: 'könnyű', medium: 'közepes', hard: 'nehéz' };

function normalize(q) {
  const type = ['multiple', 'truefalse', 'fillin'].includes(q.type) ? q.type : 'multiple';
  const text = String(q.text || '').trim();
  if (!text) return null;
  const explanation = String(q.explanation || '').trim();

  if (type === 'truefalse') {
    const correct = Array.isArray(q.correct) && q.correct.includes(1) ? [1] : [0];
    return { type, text, options: ['Igaz', 'Hamis'], correct, correct_text: '', multiCorrect: false, explanation };
  }
  if (type === 'fillin') {
    const correct_text = String(q.correct_text || '').trim();
    if (!correct_text) return null;
    return { type, text, options: [], correct: [], correct_text, multiCorrect: false, explanation };
  }
  // multiple
  const options = (Array.isArray(q.options) ? q.options : []).map((o) => String(o).trim()).filter(Boolean);
  if (options.length < 2) return null;
  const correct = (Array.isArray(q.correct) ? q.correct : [])
    .map((i) => Number(i))
    .filter((i) => Number.isInteger(i) && i >= 0 && i < options.length);
  if (!correct.length) return null;
  const multiCorrect = correct.length > 1;
  return { type, text, options, correct: [...new Set(correct)].sort((a, b) => a - b), correct_text: '', multiCorrect, explanation };
}

async function generateQuestions({ topic, sourceText, count, types, difficulty, language }) {
  topic = String(topic || '').trim();
  sourceText = String(sourceText || '').trim();
  count = Math.max(1, Math.min(30, parseInt(count, 10) || 5));
  const allowed = (Array.isArray(types) ? types : []).filter((t) =>
    ['multiple', 'truefalse', 'fillin'].includes(t)
  );
  const useTypes = allowed.length ? allowed : ['multiple'];
  const diff = DIFF_LABEL[difficulty] || 'közepes';
  const lang = (language || 'magyar').trim();

  if (!topic && !sourceText) {
    const e = new Error('Adj meg egy témát vagy forrásszöveget.');
    e.code = 'BAD_INPUT';
    throw e;
  }

  const userParts = [
    `Generálj pontosan ${count} kérdést.`,
    `Nyelv: ${lang}.`,
    `Nehézség: ${diff}.`,
    `Engedélyezett kérdéstípusok: ${useTypes.join(', ')}.`,
    topic ? `Téma: ${topic}` : null,
    sourceText ? `Forrásszöveg, amelyből dolgozz:\n"""\n${sourceText}\n"""` : null,
  ].filter(Boolean);

  const response = await client().messages.create({
    model: MODEL,
    max_tokens: 8000,
    system: [{ type: 'text', text: SYSTEM_PROMPT, cache_control: { type: 'ephemeral' } }],
    messages: [{ role: 'user', content: userParts.join('\n') }],
    output_config: { format: { type: 'json_schema', schema: SCHEMA } },
  });

  if (response.stop_reason === 'refusal') {
    const e = new Error('Az AI biztonsági okból visszautasította a kérést. Próbálj más témát.');
    e.code = 'REFUSAL';
    throw e;
  }

  const textBlock = response.content.find((b) => b.type === 'text');
  if (!textBlock) {
    const e = new Error('Az AI nem adott vissza választ.');
    e.code = 'EMPTY';
    throw e;
  }

  let parsed;
  try {
    parsed = JSON.parse(textBlock.text);
  } catch {
    const e = new Error('Az AI válasza nem volt érvényes JSON.');
    e.code = 'PARSE';
    throw e;
  }

  const questions = (Array.isArray(parsed.questions) ? parsed.questions : [])
    .map(normalize)
    .filter(Boolean);

  if (!questions.length) {
    const e = new Error('Az AI nem generált használható kérdést. Próbáld újra.');
    e.code = 'EMPTY';
    throw e;
  }

  return { questions, model: MODEL, usage: response.usage };
}

module.exports = { generateQuestions, MODEL };
