// Entrada do servidor (Cloudflare Worker).
// Leva quem entra por http:// para https://, entrega a página e responde a API.

import { ErroDeAcesso, coletar } from "./coleta.js";
import { ErroDeEndereco, dominioPrincipal, lerEndereco } from "./endereco.js";
import { avaliar } from "./regras.js";

const CABECALHOS = {
  "Cache-Control": "no-store",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=31536000",
  "X-Content-Type-Options": "nosniff",
};

function responder(dados, status = 200, extras = {}) {
  return Response.json(dados, { status, headers: { ...CABECALHOS, ...extras } });
}

/**
 * Identifica o visitante para o limite de uso.
 * Em IPv6, uma pessoa controla bilhões de endereços, então conta o bloco /64.
 */
export function chaveDoVisitante(ip) {
  if (!ip.includes(":")) return ip;
  const [inicio, fim] = ip.toLowerCase().split("::");
  const antes = inicio ? inicio.split(":") : [];
  const depois = fim ? fim.split(":") : [];
  const zeros = fim === undefined ? 0 : Math.max(0, 8 - antes.length - depois.length);
  return [...antes, ...Array(zeros).fill("0"), ...depois].slice(0, 4).join(":");
}

async function analisar(request, env) {
  if (request.method !== "GET") {
    return responder({ erro: "Use o método GET." }, 405, { Allow: "GET" });
  }
  // Impede que outros sites usem os visitantes deles para disparar análises.
  if (request.headers.get("Sec-Fetch-Site") === "cross-site") {
    return responder({ erro: "Faça a análise pela página da Vistoria." }, 403);
  }

  const espere = () =>
    responder({ erro: "Muitas análises seguidas. Espere um minuto e tente de novo." }, 429, { "Retry-After": "60" });

  const ip = request.headers.get("CF-Connecting-IP") ?? "desconhecido";
  if (!(await env.LIMITE_VISITANTE.limit({ key: chaveDoVisitante(ip) })).success) return espere();

  const { hostname } = lerEndereco(new URL(request.url).searchParams.get("site"));

  // Protege o site analisado de receber acessos demais por aqui.
  if (!(await env.LIMITE_SITE.limit({ key: dominioPrincipal(hostname) })).success) return espere();

  const coleta = await coletar(hostname, (url, opcoes) => fetch(url, opcoes));
  return responder({
    site: hostname,
    endereco: coleta.pagina.url,
    status: coleta.pagina.status,
    ...avaliar(coleta),
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.protocol === "http:" && url.hostname !== "localhost") {
      url.protocol = "https:";
      return new Response(null, { status: 301, headers: { ...CABECALHOS, Location: url.href } });
    }
    // Página, estilo e script, com os cabeçalhos de public/_headers.
    if (url.pathname !== "/api/analisar") return env.ASSETS.fetch(request);

    try {
      return await analisar(request, env);
    } catch (erro) {
      if (erro instanceof ErroDeEndereco) return responder({ erro: erro.message }, 400);
      if (erro instanceof ErroDeAcesso) return responder({ erro: erro.message }, 502);
      // O detalhe fica só no registro interno, nunca na resposta.
      console.error(erro);
      return responder({ erro: "Algo deu errado na análise. Tente de novo." }, 500);
    }
  },
};
