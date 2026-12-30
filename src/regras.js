// As regras da vistoria. Cada função recebe o que foi coletado e devolve
// [situação, o que foi encontrado]. Nenhuma delas acessa a internet.
//
// Situações: "ok", "parcial" (vale metade), "falta" e "na" (não conta na nota).

const SEIS_MESES = 15552000; // segundos

const usaHttps = (coleta) => coleta.pagina.url.startsWith("https://");

// ---------- Conexão ----------

export function https(coleta) {
  if (coleta.seguro.erro) return ["falta", coleta.seguro.erro.message];
  if (!usaHttps(coleta)) return ["falta", "O site abre em HTTPS, mas manda o visitante para HTTP."];
  return ["ok", "O site abre com conexão segura."];
}

export function redirecionamento(coleta) {
  if (coleta.comum.erro) return ["na", "O endereço http:// não respondeu."];
  return coleta.comum.url.startsWith("https://")
    ? ["ok", "Quem entra por http:// é levado para https://."]
    : ["falta", "Quem entra por http:// continua sem proteção."];
}

export function hsts(coleta) {
  if (!usaHttps(coleta)) return ["falta", "O HSTS só funciona em sites com HTTPS."];
  const valor = coleta.pagina.cabecalhos.get("strict-transport-security");
  if (!valor) return ["falta", "O cabeçalho não existe."];

  // Se o cabeçalho vier repetido, o navegador usa só o primeiro.
  const achado = valor.split(",")[0].match(/(?:^|;)\s*max-age\s*=\s*"?(\d+)"?\s*(?:;|$)/i);
  const segundos = achado ? Number(achado[1]) : 0;
  if (segundos === 0) return ["falta", "O cabeçalho existe, mas está desligado."];

  const dias = Math.floor(segundos / 86400);
  if (segundos < SEIS_MESES) return ["parcial", `Vale por ${dias} dias. O recomendado é 180 ou mais.`];
  return ["ok", `Ativo por ${dias} dias.`];
}

// ---------- Navegador ----------

/** Transforma o texto da CSP em uma lista de políticas. */
export function lerCsp(texto) {
  return (texto ?? "").split(",").map((politica) => {
    const regras = new Map();
    for (const trecho of politica.split(";")) {
      const [nome, ...valores] = trecho.trim().toLowerCase().split(/\s+/);
      // Se uma regra se repete, só a primeira vale.
      if (nome && !regras.has(nome)) regras.set(nome, valores);
    }
    return regras;
  }).filter((regras) => regras.size > 0);
}

/** Lista os pontos fracos de uma política no controle de scripts. */
function fraquezasDeScript(regras) {
  const fontes = regras.get("script-src") ?? regras.get("default-src");
  if (!fontes) return ["não limita scripts"];

  const estrita = fontes.includes("'strict-dynamic'");
  const temNonceOuHash = fontes.some((f) => /^'(nonce|sha256|sha384|sha512)-/.test(f));
  const fraquezas = [];
  // Com nonce, hash ou strict-dynamic, o navegador ignora o unsafe-inline.
  if (fontes.includes("'unsafe-inline'") && !temNonceOuHash && !estrita) {
    fraquezas.push("permite scripts escritos na página ('unsafe-inline')");
  }
  if (fontes.includes("'unsafe-eval'")) {
    fraquezas.push("permite transformar texto em código ('unsafe-eval')");
  }
  if (!estrita && fontes.some((f) => ["*", "http:", "https:", "data:"].includes(f))) {
    fraquezas.push("aceita scripts de qualquer endereço");
  }
  return fraquezas;
}

export function csp(coleta) {
  const politicas = lerCsp(coleta.pagina.cabecalhos.get("content-security-policy"));
  if (politicas.length === 0) {
    return coleta.pagina.cabecalhos.has("content-security-policy-report-only")
      ? ["falta", "Está em modo de teste: avisa, mas não bloqueia nada."]
      : ["falta", "O cabeçalho não existe."];
  }
  // Todas as políticas valem ao mesmo tempo, então conta a mais forte.
  const fraquezas = politicas
    .map(fraquezasDeScript)
    .sort((a, b) => a.length - b.length)[0];
  if (fraquezas.length === 0) return ["ok", "Limita de onde os scripts podem vir."];
  return ["parcial", `Existe, mas ${fraquezas.join("; ")}.`];
}

export function moldura(coleta) {
  const { cabecalhos } = coleta.pagina;
  const listas = lerCsp(cabecalhos.get("content-security-policy"))
    .map((regras) => regras.get("frame-ancestors"))
    .filter(Boolean);
  if (listas.length > 0) {
    // Quando existe, frame-ancestors substitui o X-Frame-Options.
    const aberta = (fontes) => fontes.some((f) => ["*", "http:", "https:"].includes(f));
    return listas.every(aberta)
      ? ["falta", "A CSP deixa qualquer site abrir este."]
      : ["ok", "A CSP controla quem pode abrir o site."];
  }
  const valor = cabecalhos.get("x-frame-options")?.trim().toLowerCase();
  if (valor === "deny" || valor === "sameorigin") {
    return ["ok", "Outros sites não conseguem abrir este."];
  }
  return ["falta", valor ? "O valor do X-Frame-Options não é válido." : "Qualquer site pode abrir este dentro dele."];
}

export function tipoDeArquivo(coleta) {
  const valor = coleta.pagina.cabecalhos.get("x-content-type-options");
  return valor?.split(",")[0].trim().toLowerCase() === "nosniff"
    ? ["ok", "O navegador respeita o tipo informado."]
    : ["falta", "O navegador pode tentar adivinhar o tipo."];
}

export function referencia(coleta) {
  const conhecidas = [
    "no-referrer", "same-origin", "origin", "strict-origin", "origin-when-cross-origin",
    "strict-origin-when-cross-origin", "no-referrer-when-downgrade", "unsafe-url",
  ];
  // O navegador usa o último valor que ele conhece.
  const valor = (coleta.pagina.cabecalhos.get("referrer-policy") ?? "")
    .toLowerCase().split(",").map((v) => v.trim())
    .filter((v) => conhecidas.includes(v)).at(-1);
  if (!valor) return ["parcial", "Não está definida. O site depende do padrão de cada navegador."];
  if (valor === "unsafe-url" || valor === "no-referrer-when-downgrade") {
    return ["falta", `O valor ${valor} envia o endereço completo para outros sites.`];
  }
  return ["ok", `Definida como ${valor}.`];
}

export function permissoes(coleta) {
  return coleta.pagina.cabecalhos.get("permissions-policy")?.trim()
    ? ["ok", "O site define o que pode ser usado."]
    : ["falta", "O cabeçalho não existe."];
}

// ---------- Exposição ----------

export function cookies(coleta) {
  const lista = coleta.pagina.cookies.map((texto) => {
    const [par, ...atributos] = texto.split(";");
    return {
      nome: par.split("=")[0].trim().slice(0, 40),
      atributos: atributos.map((a) => a.split("=")[0].trim().toLowerCase()),
    };
  });
  if (lista.length === 0) return ["na", "A página inicial não criou cookies."];

  const sem = (atributo) =>
    lista.filter((c) => !c.atributos.includes(atributo)).map((c) => c.nome);
  const mostrar = (nomes) =>
    nomes.slice(0, 3).join(", ") + (nomes.length > 3 ? ` e mais ${nomes.length - 3}` : "");

  const semSecure = sem("secure");
  if (semSecure.length > 0) return ["falta", `Sem Secure: ${mostrar(semSecure)}.`];
  const semHttpOnly = sem("httponly");
  if (semHttpOnly.length > 0) {
    return ["parcial", `Sem HttpOnly: ${mostrar(semHttpOnly)}. Confira se o JavaScript precisa deles.`];
  }
  return ["ok", "Os cookies da página inicial usam Secure e HttpOnly."];
}

export function versao(coleta) {
  const { cabecalhos } = coleta.pagina;
  const reveladores = ["server", "x-powered-by", "x-aspnet-version"]
    .filter((nome) => /\d+\.\d+/.test(cabecalhos.get(nome) ?? ""))
    .map((nome) => `${nome}: ${cabecalhos.get(nome).slice(0, 60)}`);
  if (reveladores.length > 0) return ["falta", `O site mostra ${reveladores.join("; ")}.`];
  if (cabecalhos.has("x-powered-by")) return ["parcial", "O site mostra a tecnologia, mas não a versão."];
  return ["ok", "Nenhuma versão aparece nos cabeçalhos."];
}

// ---------- E-mail ----------

const SEM_EMAIL = ["na", "O domínio principal pertence ao serviço de hospedagem."];
const SEM_DNS = ["na", "Não foi possível consultar o DNS agora."];

export function spf(coleta) {
  if (!coleta.email) return SEM_EMAIL;
  if (!coleta.email.spf) return SEM_DNS;
  const registros = coleta.email.spf.filter((t) => /^v=spf1(\s|$)/i.test(t));
  if (registros.length === 0) return ["falta", `${coleta.email.dominio} não tem registro SPF.`];
  if (registros.length > 1) return ["falta", "Há mais de um registro SPF, e isso anula todos."];

  const termos = registros[0].toLowerCase().split(/\s+/);
  const final = termos.find((t) => /^[+?~-]?all$/.test(t));
  if (final === "-all" || final === "~all") return ["ok", `Termina em ${final}.`];
  if (final === "all" || final === "+all") return ["falta", "Autoriza qualquer servidor a enviar e-mails."];
  if (!final && termos.some((t) => t.startsWith("redirect="))) {
    return ["ok", "Usa as regras de outro domínio (redirect)."];
  }
  return ["parcial", "Existe, mas não diz para recusar os outros servidores."];
}

export function dmarc(coleta) {
  if (!coleta.email) return SEM_EMAIL;
  if (!coleta.email.dmarc) return SEM_DNS;
  const registros = coleta.email.dmarc.filter((t) => /^v=DMARC1\s*(;|$)/i.test(t));
  if (registros.length === 0) return ["falta", `${coleta.email.dominio} não tem registro DMARC.`];
  if (registros.length > 1) return ["falta", "Há mais de um registro DMARC, e isso anula todos."];

  const politica = registros[0].match(/;\s*p\s*=\s*([a-z]+)/i)?.[1].toLowerCase();
  if (politica === "reject") return ["ok", "E-mails falsos são recusados."];
  if (politica === "quarantine") return ["ok", "E-mails falsos vão para o spam."];
  return ["parcial", "Só observa: e-mails falsos ainda são entregues."];
}

// ---------- Nota ----------

export const ITENS = [
  { id: "https", nome: "HTTPS", grupo: "Conexão", peso: 20, regra: https,
    porque: "Sem HTTPS, quem está na mesma rede pode ler e alterar o que passa entre a pessoa e o site.",
    correcao: "Ative um certificado na sua hospedagem. O Let's Encrypt e a Cloudflare oferecem de graça." },
  { id: "redirecionamento", nome: "Redirecionamento para HTTPS", grupo: "Conexão", peso: 10, regra: redirecionamento,
    porque: "Muita gente digita o endereço sem https. O site precisa levar essa pessoa para a versão segura.",
    correcao: "Ative a opção \"sempre usar HTTPS\" na hospedagem ou crie um redirecionamento 301." },
  { id: "hsts", nome: "HSTS", grupo: "Conexão", peso: 15, regra: hsts,
    porque: "Depois da primeira visita, o navegador passa a usar só HTTPS. Isso impede que um atacante force a versão sem proteção.",
    correcao: "Envie o cabeçalho abaixo. Comece com um tempo curto e aumente quando tiver certeza de que tudo funciona em HTTPS.",
    exemplo: "Strict-Transport-Security: max-age=31536000" },
  { id: "csp", nome: "Política de conteúdo (CSP)", grupo: "Navegador", peso: 20, regra: csp,
    porque: "Se alguém conseguir colocar um script malicioso na página (XSS), a CSP pode impedir que ele rode.",
    correcao: "Comece em modo de teste, com Content-Security-Policy-Report-Only, veja o que quebra e depois ative.",
    exemplo: "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" },
  { id: "moldura", nome: "Proteção contra clickjacking", grupo: "Navegador", peso: 10, regra: moldura,
    porque: "Um golpista pode abrir seu site escondido dentro do dele e fazer a pessoa clicar sem perceber.",
    correcao: "Use frame-ancestors na CSP ou o cabeçalho abaixo.",
    exemplo: "X-Frame-Options: DENY" },
  { id: "tipo", nome: "Tipo de arquivo (nosniff)", grupo: "Navegador", peso: 5, regra: tipoDeArquivo,
    porque: "Evita que um arquivo enviado como imagem ou texto seja executado como script.",
    correcao: "Envie o cabeçalho abaixo em todas as respostas.",
    exemplo: "X-Content-Type-Options: nosniff" },
  { id: "referencia", nome: "Política de referência", grupo: "Navegador", peso: 5, regra: referencia,
    porque: "Ao clicar em um link, o navegador conta de onde a pessoa veio. O endereço completo pode ter dados privados.",
    correcao: "Envie o cabeçalho abaixo.",
    exemplo: "Referrer-Policy: strict-origin-when-cross-origin" },
  { id: "permissoes", nome: "Permissões do navegador", grupo: "Navegador", peso: 5, regra: permissoes,
    porque: "Desliga recursos que o site não usa, como câmera e microfone, também para conteúdo de terceiros.",
    correcao: "Bloqueie o que seu site não usa.",
    exemplo: "Permissions-Policy: camera=(), microphone=(), geolocation=()" },
  { id: "cookies", nome: "Cookies", grupo: "Exposição", peso: 10, regra: cookies,
    porque: "Secure impede o envio sem HTTPS. HttpOnly impede que um script malicioso leia o cookie de login.",
    correcao: "Crie os cookies com os três atributos abaixo.",
    exemplo: "Set-Cookie: sessao=...; Secure; HttpOnly; SameSite=Lax" },
  { id: "versao", nome: "Versão dos programas", grupo: "Exposição", peso: 5, regra: versao,
    porque: "Saber a versão exata ajuda um atacante a procurar falhas conhecidas nela.",
    correcao: "Esconda a versão na configuração do servidor e, principalmente, mantenha tudo atualizado." },
  { id: "spf", nome: "SPF", grupo: "E-mail", peso: 5, regra: spf,
    porque: "Diz quais servidores podem enviar e-mails em nome do seu domínio.",
    correcao: "Crie um registro TXT no DNS com os serviços que você usa. Se o domínio não envia e-mails, use o exemplo.",
    exemplo: "v=spf1 -all" },
  { id: "dmarc", nome: "DMARC", grupo: "E-mail", peso: 10, regra: dmarc,
    porque: "Diz o que fazer com e-mails falsos que usam seu domínio. Sem ele, fica mais fácil se passar por você.",
    correcao: "Crie um registro TXT em _dmarc.seudominio. Comece com p=none, confira os relatórios e depois mude para quarantine ou reject.",
    exemplo: "v=DMARC1; p=quarantine" },
];

const VALOR = { ok: 1, parcial: 0.5, falta: 0 };

export function notaPara(pontos) {
  if (pontos >= 90) return "A";
  if (pontos >= 75) return "B";
  if (pontos >= 55) return "C";
  if (pontos >= 35) return "D";
  return "E";
}

/** Aplica todas as regras e calcula a nota. */
export function avaliar(coleta) {
  const itens = ITENS.map(({ regra, ...item }) => {
    const [situacao, achado] = regra(coleta);
    return { ...item, situacao, achado };
  });

  const contam = itens.filter((item) => item.situacao !== "na");
  const total = contam.reduce((soma, item) => soma + item.peso, 0);
  const feitos = contam.reduce((soma, item) => soma + item.peso * VALOR[item.situacao], 0);
  // Arredonda para baixo, para 89,9 não virar nota A.
  const pontos = Math.floor((feitos / total) * 100);

  // Sem HTTPS, o resto não compensa.
  const nota = usaHttps(coleta) ? notaPara(pontos) : "E";
  return { nota, pontos, itens };
}
