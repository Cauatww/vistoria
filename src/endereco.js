// Valida os endereços antes de qualquer acesso.
// Sem isso, alguém poderia usar o servidor para alcançar redes internas (SSRF).

export class ErroDeEndereco extends Error {}

const FINAIS_INTERNOS = [
  "localhost", "local", "internal", "lan", "home", "corp", "intranet",
  "arpa", "test", "example", "invalid", "onion",
];

// Serviços em que cada cliente recebe um subdomínio.
// O domínio principal é do serviço, então o e-mail dele não diz nada sobre o site.
const HOSPEDAGENS = [
  "pages.dev", "workers.dev", "github.io", "vercel.app", "netlify.app",
  "herokuapp.com", "onrender.com", "web.app", "firebaseapp.com",
];

/** Transforma o que a pessoa digitou em um endereço seguro de acessar. */
export function lerEndereco(texto) {
  const limpo = String(texto ?? "").trim();
  if (!limpo) throw new ErroDeEndereco("Digite o endereço de um site.");
  if (limpo.length > 2000) throw new ErroDeEndereco("Esse endereço é longo demais.");

  const temProtocolo = /^[a-z][a-z0-9+.-]*:\/\//i.test(limpo);
  let url;
  try {
    url = new URL(temProtocolo ? limpo : `https://${limpo}`);
  } catch {
    throw new ErroDeEndereco("Esse endereço não é válido. Exemplo: meusite.com.br");
  }
  conferirDestino(url);
  return url;
}

/** Recusa destinos perigosos. Também é usada em cada redirecionamento. */
export function conferirDestino(url) {
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new ErroDeEndereco("Só é possível analisar endereços http ou https.");
  }
  if (url.username || url.password) {
    throw new ErroDeEndereco("O endereço não pode ter usuário e senha.");
  }
  // A URL já remove as portas padrão (80 e 443), então sobra só o que é incomum.
  if (url.port) throw new ErroDeEndereco("Só é possível analisar as portas 80 e 443.");

  // A URL já converte formas disfarçadas de IP: 2130706433 vira 127.0.0.1.
  const host = url.hostname.replace(/\.$/, "");
  const ehIp = host.startsWith("[") || /^\d+(\.\d+){3}$/.test(host);
  if (ehIp) throw new ErroDeEndereco("Use o nome do site, não o número de IP.");

  const partes = host.split(".");
  if (partes.length < 2 || partes.includes("") || host.length > 253) {
    throw new ErroDeEndereco("Esse endereço não é válido. Exemplo: meusite.com.br");
  }
  if (FINAIS_INTERNOS.includes(partes.at(-1))) {
    throw new ErroDeEndereco("Esse endereço é de uma rede interna.");
  }
}

/**
 * Descobre o domínio principal: www.loja.com.br vira loja.com.br.
 * É uma aproximação. A regra exata depende da Public Suffix List.
 */
export function dominioPrincipal(host) {
  const partes = host.replace(/\.$/, "").split(".");
  const finalDuplo = /^(com|net|org|gov|edu|co|ac|jus|leg|mil|art|blog|app|dev|eco|ind|adv|eng|med)\.[a-z]{2}$/;
  const tamanho = finalDuplo.test(partes.slice(-2).join(".")) ? 3 : 2;
  return partes.slice(-tamanho).join(".");
}

export function ehHospedagem(host) {
  return HOSPEDAGENS.includes(dominioPrincipal(host));
}
