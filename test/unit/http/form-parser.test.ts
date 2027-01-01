import Fastify, { type FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { registerFormParser } from '#http/form-parser.js';

// Analyse des formulaires avant toute authentification : coût linéaire et nombre de champs borné (SEC-22).

const MAX_FIELDS = 100;
const HEADERS = { 'content-type': 'application/x-www-form-urlencoded' };

let app: FastifyInstance;
beforeEach(() => {
  app = Fastify();
  registerFormParser(app);
  app.post('/', async (request) => request.body);
});
afterEach(async () => {
  vi.restoreAllMocks();
  await app.close();
});

const post = (payload: string) => app.inject({ method: 'POST', url: '/', headers: HEADERS, payload });
const distinct = (count: number) => Array.from({ length: count }, (_, index) => `c${index}=1`).join('&');

describe('champs', () => {
  it('décode les valeurs et rend une liste pour un champ répété', async () => {
    const response = await post('a=1&b=%C3%A9+x&a=2&c=&a=3&d');
    expect(response.json()).toEqual({ a: ['1', '2', '3'], b: 'é x', c: '', d: '' });
  });

  it('garde les noms du prototype comme champs ordinaires', async () => {
    const response = await post('__proto__=x&constructor=y&toString=z&toString=t');
    expect(response.body).toBe('{"__proto__":"x","constructor":"y","toString":["z","t"]}');
  });
});

describe('nombre de champs', () => {
  it(`accepte ${MAX_FIELDS} champs, distincts ou répétés`, async () => {
    expect(Object.keys((await post(distinct(MAX_FIELDS))).json())).toHaveLength(MAX_FIELDS);
    expect((await post(Array(MAX_FIELDS).fill('a=1').join('&'))).json().a).toHaveLength(MAX_FIELDS);
  });

  it.each([
    ['un champ de trop', distinct(MAX_FIELDS + 1)],
    ['des milliers de noms distincts', distinct(8000)],
    ['un nom répété des milliers de fois', Array(16_000).fill('a=1').join('&')],
    ['des séparateurs seuls', '&'.repeat(60_000)],
  ])('refuse %s en 400, avant de découper le corps', async (_label, payload) => {
    const analysed = vi.spyOn(globalThis, 'URLSearchParams');
    expect((await post(payload)).statusCode).toBe(400);
    expect(analysed.mock.calls.filter(([init]) => init === payload)).toEqual([]);
  });
});
