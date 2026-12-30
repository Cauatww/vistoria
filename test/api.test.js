import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import worker, { chaveDoVisitante } from "../src/index.js";

const fetchOriginal = globalThis.fetch;
afterEach(() => { globalThis.fetch = fetchOriginal; });

const libera = { limit: async () => ({ success: true }) };
const bloqueia = { limit: async () => ({ success: false }) };

function pedir(caminho, { env = {}, ...opcoes } = {}) {
  return worker.fetch(new Request(`https://vistoria.exemplo.com${caminho}`, opcoes), {
    LIMITE_VISITANTE: libera, LIMITE_SITE: libera,
    ASSETS: { fetch: async () => new Response("arquivo", { status: 404 }) },
    ...env,
  });
}

test("leva quem entra por http para https", async () => {
  const resposta = await worker.fetch(new Request("http://vistoria.exemplo.com/?site=a.com"), {});
  assert.equal(resposta.status, 301);
  assert.equal(resposta.headers.get("location"), "https://vistoria.exemplo.com/?site=a.com");
});

function fingirInternet(responder) {
  const visitados = [];
  globalThis.fetch = async (url) => {
    visitados.push(String(url));
    if (String(url).includes("dns-query")) return Response.json({ Status: 3 });
    return responder(url);
  };
  return visitados;
}

test("devolve o laudo", async () => {
  fingirInternet(() => new Response("oi", { headers: { "X-Frame-Options": "DENY" } }));
  const resposta = await pedir("/api/analisar?site=exemplo.com/pagina?x=1");
  const dados = await resposta.json();
  assert.equal(resposta.status, 200);
  assert.equal(dados.site, "exemplo.com");
  assert.equal(dados.itens.length, 12);
  assert.equal(resposta.headers.get("cache-control"), "no-store");
  assert.equal(resposta.headers.get("x-content-type-options"), "nosniff");
});

test("recusa sem acessar nada", async () => {
  const visitados = fingirInternet(() => new Response("oi"));
  const casos = [
    [await pedir("/api/analisar?site=127.0.0.1"), 400],
    [await pedir("/api/analisar"), 400],
    [await pedir("/outra"), 404],
    [await pedir("/api/analisar?site=exemplo.com", { method: "POST" }), 405],
    [await pedir("/api/analisar?site=exemplo.com", { headers: { "Sec-Fetch-Site": "cross-site" } }), 403],
    [await pedir("/api/analisar?site=exemplo.com", { env: { LIMITE_VISITANTE: bloqueia } }), 429],
    [await pedir("/api/analisar?site=exemplo.com", { env: { LIMITE_SITE: bloqueia } }), 429],
  ];
  for (const [resposta, status] of casos) assert.equal(resposta.status, status);
  assert.deepEqual(visitados, []);
});

test("site fora do ar vira erro claro", async () => {
  fingirInternet(() => { throw new TypeError("detalhe interno"); });
  const resposta = await pedir("/api/analisar?site=exemplo.com");
  assert.equal(resposta.status, 502);
  assert.doesNotMatch((await resposta.json()).erro, /detalhe interno/);
});

test("subdomínios do mesmo site dividem o limite", async () => {
  fingirInternet(() => new Response("oi"));
  const chaves = [];
  const LIMITE_SITE = { limit: async ({ key }) => { chaves.push(key); return { success: true }; } };
  await pedir("/api/analisar?site=a.exemplo.com", { env: { LIMITE_SITE } });
  await pedir("/api/analisar?site=b.exemplo.com", { env: { LIMITE_SITE } });
  assert.deepEqual(chaves, ["exemplo.com", "exemplo.com"]);
});

test("endereços IPv6 do mesmo bloco contam como um visitante", () => {
  assert.equal(chaveDoVisitante("203.0.113.5"), "203.0.113.5");
  assert.equal(chaveDoVisitante("2001:db8:1:2:aaaa::1"), chaveDoVisitante("2001:db8:1:2:bbbb:0:0:9"));
  assert.equal(chaveDoVisitante("2001:db8::1"), "2001:db8:0:0");
  assert.equal(chaveDoVisitante("::1"), "0:0:0:0");
});
