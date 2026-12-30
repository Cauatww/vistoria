// Servidor para testar no próprio computador: node dev.js
// Não vai para a internet. Em produção, quem faz este papel é a Cloudflare.

import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import worker from "./src/index.js";

const PORTA = 8787;
const ARQUIVOS = {
  "/": ["index.html", "text/html; charset=utf-8"],
  "/app.js": ["app.js", "text/javascript; charset=utf-8"],
  "/estilo.css": ["estilo.css", "text/css; charset=utf-8"],
  "/icone.svg": ["icone.svg", "image/svg+xml"],
};

const ler = (nome) => readFile(new URL(`./public/${nome}`, import.meta.url));

/** Imita o limite de uso da Cloudflare: tantas chamadas por minuto. */
function criarLimite(maximo) {
  let contagem = new Map();
  setInterval(() => { contagem = new Map(); }, 60_000).unref();
  return {
    async limit({ key }) {
      contagem.set(key, (contagem.get(key) ?? 0) + 1);
      return { success: contagem.get(key) <= maximo };
    },
  };
}

const env = {
  LIMITE_VISITANTE: criarLimite(10),
  LIMITE_SITE: criarLimite(10),
  // Os arquivos que existem são entregues abaixo, em responder().
  ASSETS: { fetch: async () => new Response("Página não encontrada.", { status: 404 }) },
};

async function responder(req) {
  const url = new URL(req.url, `http://localhost:${PORTA}`);
  const arquivo = ARQUIVOS[url.pathname];
  if (!arquivo) {
    const headers = new Headers({ "CF-Connecting-IP": req.socket.remoteAddress });
    if (req.headers["sec-fetch-site"]) headers.set("Sec-Fetch-Site", req.headers["sec-fetch-site"]);
    return worker.fetch(new Request(url, { method: req.method, headers }), env);
  }
  const headers = new Headers({ "Content-Type": arquivo[1], "Cache-Control": "no-store" });
  for (const linha of (await ler("_headers")).toString().split(/\r?\n/).slice(1)) {
    const corte = linha.indexOf(":");
    if (corte > 0) headers.set(linha.slice(0, corte).trim(), linha.slice(corte + 1).trim());
  }
  return new Response(await ler(arquivo[0]), { headers });
}

createServer(async (req, res) => {
  try {
    const resposta = await responder(req);
    res.writeHead(resposta.status, Object.fromEntries(resposta.headers));
    res.end(Buffer.from(await resposta.arrayBuffer()));
  } catch (erro) {
    console.error(erro);
    res.writeHead(500).end();
  }
}).listen(PORTA, "127.0.0.1", () => console.log(`Vistoria em http://localhost:${PORTA}`));
