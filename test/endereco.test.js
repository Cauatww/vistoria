import assert from "node:assert/strict";
import { test } from "node:test";
import { ErroDeEndereco, dominioPrincipal, ehHospedagem, lerEndereco } from "../src/endereco.js";

test("aceita endereços comuns", () => {
  assert.equal(lerEndereco(" Exemplo.com.br/pagina ").hostname, "exemplo.com.br");
  assert.equal(lerEndereco("http://exemplo.com").protocol, "http:");
  assert.equal(lerEndereco("https://exemplo.com:443").hostname, "exemplo.com");
});

test("recusa endereços perigosos ou inválidos", () => {
  const recusados = [
    "", null, "   ", "semponto", "ftp://exemplo.com", "file:///etc/passwd", "javascript:alert(1)",
    "localhost", "http://localhost:3000", "impressora.local", "servidor.internal", "localhost.",
    "127.0.0.1", "http://169.254.169.254/latest/meta-data", "http://[::1]/",
    // Formas disfarçadas de escrever 127.0.0.1
    "http://2130706433", "http://0x7f.1", "http://0177.0.0.1", "http://127.1",
    "https://usuario:senha@exemplo.com", "https://exemplo.com:8080", "https://a..com",
  ];
  for (const endereco of recusados) {
    assert.throws(() => lerEndereco(endereco), ErroDeEndereco, `deveria recusar: ${endereco}`);
  }
});

test("descobre o domínio principal", () => {
  assert.equal(dominioPrincipal("www.loja.com.br"), "loja.com.br");
  assert.equal(dominioPrincipal("a.b.exemplo.com"), "exemplo.com");
  assert.equal(dominioPrincipal("exemplo.com."), "exemplo.com");
  assert.equal(ehHospedagem("meu-site.pages.dev"), true);
  assert.equal(ehHospedagem("exemplo.com"), false);
});
