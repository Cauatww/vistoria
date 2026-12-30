// Página da Vistoria.
// Tudo que vem do site analisado entra com textContent, nunca como HTML.

const formulario = document.querySelector("#formulario");
const campo = document.querySelector("#site");
const botao = document.querySelector("#botao");
const aviso = document.querySelector("#aviso");
const titulo = document.querySelector("#titulo");
const resumo = document.querySelector("#resumo");
const laudo = document.querySelector("#laudo");
const ponteiro = document.querySelector("#ponteiro");

const NOMES = { ok: "Certo", parcial: "Melhorar", falta: "Falta", na: "Não conta" };

const GRUPOS = [
  { titulo: "Para corrigir", situacoes: ["falta", "parcial"] },
  { titulo: "Já está certo", situacoes: ["ok"] },
  { titulo: "Não entrou na nota", situacoes: ["na"] },
];

function criar(tag, { classe, texto } = {}, filhos = []) {
  const elemento = document.createElement(tag);
  if (classe) elemento.className = classe;
  if (texto) elemento.textContent = texto;
  elemento.append(...filhos);
  return elemento;
}

function criarItem(item) {
  const detalhe = criar("div", { classe: "detalhe" }, [criar("p", { texto: item.porque })]);
  if (item.situacao === "falta" || item.situacao === "parcial") {
    detalhe.append(criar("p", { texto: item.correcao }));
    if (item.exemplo) detalhe.append(criar("pre", { texto: item.exemplo }));
  }
  return criar("details", { classe: "item" }, [
    criar("summary", {}, [
      criar("span", { classe: `situacao ${item.situacao}`, texto: NOMES[item.situacao] }),
      criar("div", {}, [
        criar("h3", { texto: item.nome }),
        criar("p", { texto: item.achado }),
      ]),
    ]),
    detalhe,
  ]);
}

function apontarNota(nota) {
  const faixa = document.querySelector(`.faixa-${nota.toLowerCase()}`);
  ponteiro.textContent = nota;
  if (ponteiro.hidden) {
    // Começa embaixo e sobe até a nota.
    const ultima = document.querySelector(".faixa-e");
    ponteiro.style.transform = `translateY(${ultima.offsetTop}px)`;
    ponteiro.hidden = false;
    ponteiro.getBoundingClientRect(); // faz o navegador registrar a posição inicial
  }
  ponteiro.style.transform = `translateY(${faixa.offsetTop}px)`;
}

function mostrarLaudo(dados) {
  const problemas = dados.itens.filter((i) => i.situacao === "falta" || i.situacao === "parcial").length;
  titulo.textContent = `${dados.site} tirou nota ${dados.nota}`;
  resumo.textContent =
    `Fez ${dados.pontos} de 100 pontos. ` +
    (problemas === 0 ? "Nada para corrigir nestas 12 proteções."
      : problemas === 1 ? "Falta corrigir 1 item."
      : `Falta corrigir ${problemas} itens.`);

  const partes = [];
  if (dados.status >= 400) {
    partes.push(criar("p", {
      classe: "atencao",
      texto: `O site respondeu com o erro ${dados.status}. Ele pode ter bloqueado a análise, e o resultado pode ser o da página de bloqueio.`,
    }));
  }
  for (const grupo of GRUPOS) {
    const itens = dados.itens
      .filter((item) => grupo.situacoes.includes(item.situacao))
      .sort((a, b) => b.peso - a.peso);
    if (itens.length > 0) {
      partes.push(criar("div", { classe: "grupo" }, [
        criar("h2", { texto: grupo.titulo }),
        ...itens.map(criarItem),
      ]));
    }
  }
  laudo.replaceChildren(...partes);
  laudo.hidden = false;
  apontarNota(dados.nota);
  titulo.focus();
}

function avisar(texto, erro = false) {
  aviso.textContent = texto;
  aviso.classList.toggle("erro", erro);
}

async function analisar(site) {
  botao.disabled = true;
  avisar("Analisando. Pode levar alguns segundos.");
  try {
    const resposta = await fetch(`/api/analisar?site=${encodeURIComponent(site)}`);
    const dados = await resposta.json();
    if (!resposta.ok) {
      avisar(dados.erro, true);
      return;
    }
    avisar("");
    mostrarLaudo(dados);
    history.replaceState(null, "", `/?site=${encodeURIComponent(dados.site)}`);
  } catch {
    avisar("Não foi possível falar com o servidor. Confira sua internet e tente de novo.", true);
  } finally {
    botao.disabled = false;
  }
}

formulario.addEventListener("submit", (evento) => {
  evento.preventDefault();
  analisar(campo.value);
});

// Permite compartilhar o link de um resultado.
const compartilhado = new URLSearchParams(location.search).get("site");
if (compartilhado) {
  campo.value = compartilhado;
  analisar(compartilhado);
}
