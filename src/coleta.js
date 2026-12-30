// Busca as informações públicas do site: cabeçalhos e registros de DNS.
// O conteúdo das páginas nunca é lido.

import { conferirDestino, dominioPrincipal, ehHospedagem } from "./endereco.js";

export class ErroDeAcesso extends Error {}

const MAXIMO_DE_SALTOS = 5;
const TEMPO_LIMITE = 8000; // milissegundos

/** Acessa um endereço e segue os redirecionamentos, conferindo cada um. */
export async function acessar(endereco, buscar, tempo = TEMPO_LIMITE) {
  const sinal = AbortSignal.timeout(tempo);
  let url = new URL(endereco);

  for (let salto = 0; salto <= MAXIMO_DE_SALTOS; salto++) {
    conferirDestino(url);

    let resposta;
    try {
      resposta = await buscar(url.href, {
        redirect: "manual",
        signal: sinal,
        headers: { "User-Agent": "Vistoria/1.0", Accept: "text/html" },
      });
    } catch {
      throw new ErroDeAcesso("O site não respondeu ou recusou a conexão segura.");
    }
    // Só os cabeçalhos interessam, então o conteúdo é descartado.
    await resposta.body?.cancel().catch(() => {});

    // Códigos que a Cloudflare devolve quando não consegue falar com o site.
    if (resposta.status === 525 || resposta.status === 526) {
      throw new ErroDeAcesso("O certificado HTTPS do site é inválido.");
    }
    if (resposta.status >= 520 && resposta.status <= 530) {
      throw new ErroDeAcesso("O site não respondeu.");
    }

    const destino = resposta.headers.get("location");
    const redireciona = [301, 302, 303, 307, 308].includes(resposta.status);
    if (redireciona && destino) {
      try {
        url = new URL(destino, url);
      } catch {
        throw new ErroDeAcesso("O site redireciona para um endereço inválido.");
      }
      continue;
    }

    return {
      url: url.href,
      status: resposta.status,
      cabecalhos: resposta.headers,
      cookies: resposta.headers.getSetCookie(),
    };
  }
  throw new ErroDeAcesso("O site redireciona vezes demais.");
}

/** Consulta registros TXT usando DNS sobre HTTPS. */
export async function consultarTxt(nome, buscar) {
  const url = new URL("https://cloudflare-dns.com/dns-query");
  url.searchParams.set("name", nome);
  url.searchParams.set("type", "TXT");
  const resposta = await buscar(url.href, {
    headers: { Accept: "application/dns-json" },
    signal: AbortSignal.timeout(TEMPO_LIMITE),
  });
  if (!resposta.ok) throw new Error(`DNS respondeu ${resposta.status}`);

  const dados = await resposta.json();
  // 0 = encontrou; 3 = o nome não existe. O resto é falha na consulta.
  if (dados.Status !== 0 && dados.Status !== 3) throw new Error(`DNS: ${dados.Status}`);

  return (dados.Answer ?? [])
    .filter((registro) => registro.type === 16)
    .map((registro) => {
      // Textos longos chegam em pedaços: "parte 1" "parte 2".
      const pedacos = registro.data.match(/"(?:\\.|[^"\\])*"/g);
      return pedacos ? pedacos.map((p) => p.slice(1, -1)).join("") : registro.data;
    });
}

async function coletarEmail(host, buscar) {
  if (ehHospedagem(host)) return null;
  const dominio = dominioPrincipal(host);
  const [spf, dmarc] = await Promise.allSettled([
    consultarTxt(dominio, buscar),
    consultarTxt(`_dmarc.${dominio}`, buscar),
  ]);
  return {
    dominio,
    // null quer dizer "não consegui consultar", que é diferente de "não existe".
    spf: spf.status === "fulfilled" ? spf.value : null,
    dmarc: dmarc.status === "fulfilled" ? dmarc.value : null,
  };
}

/** Junta tudo o que as regras precisam para avaliar o site. */
export async function coletar(host, buscar) {
  const [seguro, comum, email] = await Promise.all([
    acessar(`https://${host}/`, buscar).catch((erro) => ({ erro })),
    // Alguns sites ignoram http:// em vez de recusar, então a espera é menor.
    acessar(`http://${host}/`, buscar, TEMPO_LIMITE / 2).catch((erro) => ({ erro })),
    coletarEmail(host, buscar),
  ]);

  if (seguro.erro && comum.erro) throw seguro.erro;
  return { seguro, comum, email, pagina: seguro.erro ? comum : seguro };
}
