import assert from "node:assert/strict";
import { test } from "node:test";
import * as regras from "../src/regras.js";

/** Monta uma coleta com os cabeçalhos informados. */
function coleta(cabecalhos = {}, { url = "https://exemplo.com/", cookies = [], email = null, comum } = {}) {
  const pagina = { url, status: 200, cabecalhos: new Headers(cabecalhos), cookies };
  return { seguro: pagina, comum: comum ?? { url }, email, pagina };
}

/** Confere uma tabela de [entrada, situação esperada]. */
function conferir(regra, montar, casos) {
  for (const [entrada, esperado] of casos) {
    assert.equal(regra(montar(entrada))[0], esperado, `${regra.name}: ${JSON.stringify(entrada)}`);
  }
}

const cabecalho = (nome) => (valor) => coleta(valor === null ? {} : { [nome]: valor });

test("HTTPS e redirecionamento", () => {
  assert.equal(regras.https(coleta())[0], "ok");
  assert.equal(regras.https(coleta({}, { url: "http://exemplo.com/" }))[0], "falta");
  assert.equal(regras.redirecionamento(coleta())[0], "ok");
  assert.equal(regras.redirecionamento(coleta({}, { comum: { url: "http://exemplo.com/" } }))[0], "falta");
  assert.equal(regras.redirecionamento(coleta({}, { comum: { erro: new Error() } }))[0], "na");
});

test("HSTS", () => {
  conferir(regras.hsts, cabecalho("Strict-Transport-Security"), [
    [null, "falta"],
    ["max-age=0", "falta"],
    ["includeSubDomains", "falta"],
    ["max-age=3600", "parcial"],
    ["max-age=31536000; includeSubDomains; preload", "ok"],
    ['includeSubDomains; MAX-AGE="31536000"', "ok"],
    ["max-age=0, max-age=31536000", "falta"],
  ]);
  const semHttps = coleta({ "Strict-Transport-Security": "max-age=31536000" }, { url: "http://exemplo.com/" });
  assert.equal(regras.hsts(semHttps)[0], "falta");
});

test("CSP", () => {
  conferir(regras.csp, cabecalho("Content-Security-Policy"), [
    [null, "falta"],
    [";", "falta"],
    ["default-src 'self'", "ok"],
    ["upgrade-insecure-requests", "parcial"],
    ["script-src 'self' 'unsafe-inline'", "parcial"],
    ["script-src 'self' 'unsafe-eval'", "parcial"],
    ["default-src 'self'; script-src *", "parcial"],
    ["script-src 'nonce-abc' 'unsafe-inline'", "ok"],
    ["script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'", "ok"],
    ["script-src 'self'; script-src *", "ok"],
    ["script-src *, script-src 'self'", "ok"],
  ]);
  const teste = coleta({ "Content-Security-Policy-Report-Only": "default-src 'self'" });
  assert.match(regras.csp(teste)[1], /modo de teste/);
});

test("clickjacking", () => {
  conferir(regras.moldura, (c) => coleta(c), [
    [{}, "falta"],
    [{ "X-Frame-Options": "SAMEORIGIN" }, "ok"],
    [{ "X-Frame-Options": "ALLOW-FROM https://a.com" }, "falta"],
    [{ "Content-Security-Policy": "frame-ancestors 'none'" }, "ok"],
    [{ "Content-Security-Policy": "frame-ancestors *", "X-Frame-Options": "DENY" }, "falta"],
  ]);
});

test("cabeçalhos menores", () => {
  conferir(regras.tipoDeArquivo, cabecalho("X-Content-Type-Options"), [[null, "falta"], ["NoSniff", "ok"], ["sim", "falta"]]);
  conferir(regras.permissoes, cabecalho("Permissions-Policy"), [[null, "falta"], ["camera=()", "ok"]]);
  conferir(regras.referencia, cabecalho("Referrer-Policy"), [
    [null, "parcial"],
    ["no-referrer", "ok"],
    ["unsafe-url", "falta"],
    ["no-referrer, valor-novo", "ok"],
  ]);
  conferir(regras.versao, (c) => coleta(c), [
    [{}, "ok"],
    [{ Server: "cloudflare" }, "ok"],
    [{ Server: "nginx/1.18.0" }, "falta"],
    [{ "X-Powered-By": "PHP/8.1.2" }, "falta"],
    [{ "X-Powered-By": "Express" }, "parcial"],
  ]);
});

test("cookies", () => {
  conferir(regras.cookies, (cookies) => coleta({}, { cookies }), [
    [[], "na"],
    [["id=1; Secure; HttpOnly; SameSite=Lax"], "ok"],
    [["id=1; Secure"], "parcial"],
    [["id=1; Secure; HttpOnly", "b=2; HttpOnly"], "falta"],
    [["id=secure; HttpOnly"], "falta"],
  ]);
});

test("nunca mostra o valor de um cookie", () => {
  assert.doesNotMatch(regras.cookies(coleta({}, { cookies: ["sessao=segredo123"] }))[1], /segredo/);
});

test("SPF", () => {
  const comSpf = (spf) => coleta({}, { email: { dominio: "exemplo.com", spf, dmarc: [] } });
  conferir(regras.spf, comSpf, [
    [null, "na"],
    [["outro texto"], "falta"],
    [["v=spf1 include:a.com -all"], "ok"],
    [["v=spf1 include:a.com ~all"], "ok"],
    [["v=spf1 +all"], "falta"],
    [["v=spf1 include:a.com ?all"], "parcial"],
    [["v=spf1 redirect=_spf.a.com"], "ok"],
    [["v=spf1 -all", "v=spf1 ~all"], "falta"],
  ]);
  assert.equal(regras.spf(coleta())[0], "na");
});

test("DMARC", () => {
  const comDmarc = (dmarc) => coleta({}, { email: { dominio: "exemplo.com", spf: [], dmarc } });
  conferir(regras.dmarc, comDmarc, [
    [null, "na"],
    [[], "falta"],
    [["v=DMARC1; p=none; sp=reject"], "parcial"],
    [["v=DMARC1; p=quarantine"], "ok"],
    [["v=DMARC1;p=reject"], "ok"],
    [["v=DMARC1; sp=reject"], "parcial"],
  ]);
});

test("nota: site completo tira A, site sem HTTPS tira E", () => {
  const completo = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
  };
  const melhor = regras.avaliar(coleta(completo));
  assert.deepEqual([melhor.nota, melhor.pontos], ["A", 100]);
  assert.equal(regras.avaliar(coleta(completo, { url: "http://exemplo.com/" })).nota, "E");
});

test("limites das notas", () => {
  const esperado = [[90, "A"], [89, "B"], [75, "B"], [74, "C"], [55, "C"], [54, "D"], [35, "D"], [34, "E"], [0, "E"]];
  for (const [pontos, nota] of esperado) assert.equal(regras.notaPara(pontos), nota);
});
