// The same small API in every framework that docs/integrations/frameworks.md shows: tokens from the contract's server,
// decisions from a server here in the place of an agent. What each framework needs is between the lines "// ---".
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import 'reflect-metadata';
import express from 'express';
import fastify, { type FastifyRequest } from 'fastify';
import { Hono } from 'hono';
import { Controller, Get, HttpException, Injectable, Module, Param, Req, UseGuards, type CanActivate, type ExecutionContext } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { Client, Refusal, type Access, type Authenticated } from '../src/index.ts';

const cases: any = await (await fetch(process.env['WARDREEVE_CONTRACT'] + '/cases')).json();
const good = cases.verify.find((x: any) => x.name === 'good'), away = cases.verify.find((x: any) => x.unavailable);

let answer: object | undefined, asked: any;
const agent = createServer((req, res) => {
  let body = '';
  req.on('data', d => { body += d; }).on('end', () => {
    asked = JSON.parse(body).requests[0];
    res.statusCode = answer ? 200 : 500;
    res.end(JSON.stringify({ decisions: [answer] }));
  });
});
const listen = (s: Server) => new Promise<string>(done => s.listen(0, '127.0.0.1', () => done(`http://127.0.0.1:${(s.address() as AddressInfo).port}`)));
const decisions = await listen(agent);

type App = { get: (path: string, headers: Record<string, string>) => Promise<Response>; close: () => unknown };
const through = (address: string, close: () => unknown): App => ({ get: (path, headers) => fetch(address + path, { headers }), close });
const documentOf = (id: string) => ({ type: 'docs.document', id });

const apps: Record<string, (wardreeve: Client) => Promise<App>> = {
  async express(wardreeve) {
    const app = express();
    // ---
    app.get('/documents/:id', wardreeve.authenticate(), wardreeve.authorize('read', (req: Authenticated & express.Request) => documentOf(String(req.params['id'])), ['mask']), (req: Authenticated & express.Request, res) => {
      res.json({ id: req.params['id'], sub: req.wardreeve!.claims.sub, must: req.wardreeve!.decision!.obligations });
    });
    // ---
    const may = (action: string) => wardreeve.authorize(action, (req: Authenticated & express.Request) => documentOf(String(req.params['id'])), ['mask']);
    app.get('/both/:id', wardreeve.authenticate(), may('read'), may('list'), (req: Authenticated, res) => { res.json(req.wardreeve!.decision!.obligations); });
    const s = createServer(app);
    return through(await listen(s), () => s.close());
  },

  async fastify(wardreeve) {
    const app = fastify();
    // ---
    const access = new WeakMap<FastifyRequest, Access>();
    const may = (action: string, type: string, supports: string[] = []) => async (req: FastifyRequest<{ Params: { id: string } }>) => {
      access.set(req, await wardreeve.admit(req, { action, resource: { type, id: req.params.id }, supports }));
    };
    app.setErrorHandler((e, _req, reply) => e instanceof Refusal ? reply.code(e.status).headers(e.headers).send(JSON.stringify(e.problem)) : reply.send(e));
    app.get<{ Params: { id: string } }>('/documents/:id', { preHandler: may('read', 'docs.document', ['mask']) }, async req => {
      const { claims, decision } = access.get(req)!;
      return { id: req.params.id, sub: claims.sub, must: decision!.obligations };
    });
    // ---
    return through(await app.listen({ port: 0, host: '127.0.0.1' }), () => app.close());
  },

  async hono(wardreeve) {
    const app = new Hono();
    // ---
    app.onError((e, c) => e instanceof Refusal ? e.response() : c.text('Internal Server Error', 500));
    app.get('/documents/:id', async c => {
      const id = c.req.param('id');
      const { claims, decision } = await wardreeve.admit(c.req.raw, { action: 'read', resource: { type: 'docs.document', id }, supports: ['mask'] });
      return c.json({ id, sub: claims.sub, must: decision!.obligations });
    });
    // ---
    return { get: async (path, headers) => app.request(path, { headers }), close() {} };
  },

  // A route handler of the App Router: app/documents/[id]/route.ts. Tried as the function that it is, without Next.js around it.
  async nextjs(wardreeve) {
    // ---
    async function GET(request: Request, { params }: { params: Promise<{ id: string }> }) {
      const { id } = await params;
      try {
        const { claims, decision } = await wardreeve.admit(request, { action: 'read', resource: { type: 'docs.document', id }, supports: ['mask'] });
        return Response.json({ id, sub: claims.sub, must: decision!.obligations });
      } catch (e) {
        if (e instanceof Refusal) return e.response();
        throw e;
      }
    }
    // ---
    return { get: (path, headers) => GET(new Request('http://x' + path, { headers }), { params: Promise.resolve({ id: path.split('/').pop()! }) }), close() {} };
  },

  async nestjs(wardreeve) {
    // ---
    class MayRead implements CanActivate {
      async canActivate(context: ExecutionContext) {
        const http = context.switchToHttp(), req = http.getRequest();
        try {
          req.wardreeve = await wardreeve.admit(req, { action: 'read', resource: { type: 'docs.document', id: req.params.id }, supports: ['mask'] });
          return true;
        } catch (e) {
          if (!(e instanceof Refusal)) throw e;
          http.getResponse().set(e.headers);
          throw new HttpException(e.problem, e.status);
        }
      }
    }
    // ---
    class Documents { get(id: string, req: any) { return { id, sub: req.wardreeve.claims.sub, must: req.wardreeve.decision.obligations }; } }
    class Main {}
    // Decorators by hand, because Node.js runs TypeScript only without them.
    const method = Object.getOwnPropertyDescriptor(Documents.prototype, 'get')!;
    Injectable()(MayRead); Controller('documents')(Documents); Get(':id')(Documents.prototype, 'get', method); UseGuards(MayRead)(Documents.prototype, 'get', method); Param('id')(Documents.prototype, 'get', 0); Req()(Documents.prototype, 'get', 1);
    Module({ controllers: [Documents] })(Main);
    const app = await NestFactory.create(Main, { logger: false });
    await app.listen(0, '127.0.0.1');
    return through((await app.getUrl()).replace('localhost', '127.0.0.1'), () => app.close());
  },
};

for (const [name, start] of Object.entries(apps)) test(name, async () => {
  const app = await start(new Client(good.issuer, { audience: cases.audience, agent: decisions, attempts: 1 }));
  const get = (path: string, token?: string) => app.get(path, token === undefined ? {} : { authorization: 'Bearer ' + token });
  const how = (r: Response) => [r.status, r.headers.get('www-authenticate')];

  answer = { allowed: true, obligations: [{ kind: 'mask' }] };
  const r = await get('/documents/7', good.token);
  assert.equal(r.status, 200);
  assert.deepEqual(await r.json(), { id: '7', sub: good.subject, must: [{ kind: 'mask' }] });
  assert.deepEqual(asked, { token: good.token, action: 'read', resource: { type: 'docs.document', id: '7' }, supports: ['mask'] });

  asked = undefined;
  assert.deepEqual(how(await get('/documents/7')), [401, 'Bearer']);
  assert.deepEqual(how(await get('/documents/7', 'x')), [401, 'Bearer error="invalid_token"']);
  assert.equal(asked, undefined, 'a decision without a good token');

  answer = { allowed: false, message: 'Ask Olga.' };
  const no = await get('/documents/7', good.token);
  assert.deepEqual(how(no), [403, null]);
  assert.match(await no.text(), /Ask Olga\./);
  answer = { allowed: false, required: [{ kind: 'require_aal', args: ['2'] }] };
  assert.deepEqual(how(await get('/documents/7', good.token)), [401, 'Bearer error="insufficient_user_authentication", acr_values="aal2"']);
  answer = undefined;
  assert.deepEqual(how(await get('/documents/7', good.token)), [503, null]);
  await app.close();

  const lost = await start(new Client(away.issuer, { audience: cases.audience, agent: decisions, attempts: 1 }));
  assert.deepEqual(how(await lost.get('/documents/7', { authorization: 'Bearer ' + away.token })), [503, null]);
  await lost.close();
});

test('the end', () => { agent.close(); });
