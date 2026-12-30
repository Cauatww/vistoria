import assert from "node:assert/strict";
import { test } from "node:test";
import { ErroDeAcesso, acessar, coletar, consultarTxt } from "../src/coleta.js";
import { ErroDeEndereco } from "../src/endereco.js";

/** Uma internet de mentira: devolve respostas prontas para cada endereço. */
function internet(paginas) {
  const visitados = [];
  const buscar = async (url) => {
    visitados.push(url);
    const pagina = paginas[url] ?? (url.includes("dns-query") ? () => Response.json({ Status: 3 }) : null);
    if (!pagina) throw new TypeError("sem conexão");
    return pagina();
  };
  return { buscar, visitados };
}

const redireciona = (destino) => () => new Response(null, { status: 301, headers: { Location: destino } });
const pagina = (headers) => () => new Response("oi", { headers });

test("segue redirecionamentos, inclusive relativos", async () => {
  const { buscar } = internet({
    "http://exemplo.com/": redireciona("https://exemplo.com/"),
    "https://exemplo.com/": redireciona("/inicio"),
    "https://exemplo.com/inicio": pagina({ "X-Teste": "1" }),
  });
  const resultado = await acessar("http://exemplo.com/", buscar);
  assert.equal(resultado.url, "https://exemplo.com/inicio");
  assert.equal(resultado.cabecalhos.get("x-teste"), "1");
});

test("não segue redirecionamento para a rede interna", async () => {
  for (const alvo of ["http://169.254.169.254/", "http://localhost/", "http://10.0.0.1:8080/", "file:///etc/passwd"]) {
    const { buscar, visitados } = internet({ "https://exemplo.com/": redireciona(alvo) });
    await assert.rejects(acessar("https://exemplo.com/", buscar), ErroDeEndereco);
    assert.deepEqual(visitados, ["https://exemplo.com/"]);
  }
});

test("desiste de redirecionamentos sem fim", async () => {
  const { buscar, visitados } = internet({ "https://exemplo.com/": redireciona("https://exemplo.com/") });
  await assert.rejects(acessar("https://exemplo.com/", buscar), ErroDeAcesso);
  assert.equal(visitados.length, 6);
});

test("explica certificado inválido", async () => {
  const { buscar } = internet({ "https://exemplo.com/": () => new Response(null, { status: 526 }) });
  await assert.rejects(acessar("https://exemplo.com/", buscar), /certificado/);
});

test("lê registros TXT divididos em pedaços", async () => {
  const buscar = async () => Response.json({
    Status: 0,
    Answer: [
      { type: 16, data: '"v=spf1 include:a.com" " -all"' },
      { type: 5, data: "outro.com." },
    ],
  });
  assert.deepEqual(await consultarTxt("exemplo.com", buscar), ["v=spf1 include:a.com -all"]);
});

test("DNS fora do ar é diferente de registro que não existe", async () => {
  await assert.rejects(consultarTxt("exemplo.com", async () => Response.json({ Status: 2 })));
  assert.deepEqual(await consultarTxt("exemplo.com", async () => Response.json({ Status: 3 })), []);
});

test("usa a versão http quando o https não responde", async () => {
  const { buscar } = internet({ "http://exemplo.com/": pagina({}) });
  const coleta = await coletar("exemplo.com", buscar);
  assert.equal(coleta.pagina.url, "http://exemplo.com/");
  assert.ok(coleta.seguro.erro);
});

test("avisa quando o site não responde de jeito nenhum", async () => {
  await assert.rejects(coletar("exemplo.com", internet({}).buscar), ErroDeAcesso);
});
