# Vistoria

Digite o endereço de um site e receba uma nota de segurança de A a E, com o que está faltando e como corrigir.

**Use agora:** [vistoria.cauaamorim.workers.dev](https://vistoria.cauaamorim.workers.dev)

Feito com JavaScript puro e publicado em Cloudflare Workers. Não usa nenhuma dependência externa.

## O que é conferido

| Grupo | Itens |
| --- | --- |
| Conexão | HTTPS, redirecionamento para HTTPS, HSTS |
| Navegador | CSP, clickjacking, nosniff, política de referência, permissões |
| Exposição | Atributos dos cookies, versão dos programas |
| E-mail | SPF, DMARC |

A análise olha o valor, não só se o cabeçalho existe. Por exemplo, uma CSP com `'unsafe-inline'` vale metade, mas conta inteira se tiver um nonce, porque nesse caso o navegador ignora o `'unsafe-inline'`.

## Como funciona

1. O endereço digitado é validado.
2. O servidor acessa a página inicial por `https://` e por `http://` e consulta o DNS.
3. Doze regras avaliam o que foi coletado. Elas não acessam a internet, então são fáceis de testar.
4. A página mostra o laudo.

```
public/          página, estilo e cabeçalhos de segurança
src/endereco.js  validação do endereço
src/coleta.js    acesso ao site e ao DNS
src/regras.js    regras e nota
src/index.js     API e limites de uso
test/            testes
```

## Segurança da própria ferramenta

Um servidor que acessa qualquer endereço pedido por um visitante é um alvo. Estes são os riscos tratados:

| Risco | Proteção |
| --- | --- |
| Usar o servidor para alcançar redes internas (SSRF) | Recusa IPs, inclusive disfarçados como `http://2130706433`, portas incomuns e nomes internos |
| Redirecionar para um destino interno | Cada redirecionamento passa pela mesma validação, com no máximo 5 |
| Usar a ferramenta para sobrecarregar um site | Limite por visitante e por site analisado, e só a página inicial é acessada |
| Site malicioso devolver código na resposta (XSS) | Tudo entra na página como texto, e a CSP só aceita scripts do próprio site |
| Expor dados do site analisado | O conteúdo das páginas não é lido e os valores dos cookies não são mostrados |

A validação não confere para qual IP um nome aponta. Em produção, a Cloudflare bloqueia destinos em redes privadas. Quem rodar o projeto em outro servidor precisa cuidar disso.

## Rodar no seu computador

Precisa do Node.js 22 ou mais novo.

```
npm run dev
npm test
```

## Limites

- A nota mede só configuração pública. Não procura falhas no código e não substitui um teste de invasão.
- Só a página inicial é analisada. Sites que bloqueiam robôs podem mostrar outro resultado, e a página avisa quando recebe um erro.
- Os pesos da nota são uma escolha deste projeto, não um padrão oficial.
- O domínio principal é descoberto por uma lista pequena de finais, como `.com.br`, e não pela Public Suffix List completa.
- O limite de uso da Cloudflare é aproximado e vale por região.

## Sobre

Projeto de Cauã Amorim Costa, estudante de Engenharia de Software, desenvolvido com apoio de IA (Claude Code).
