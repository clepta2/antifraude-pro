# AntiFraude Pro — sinais heurísticos de risco

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

API pública (Cloudflare Worker, JavaScript) de **sinais heurísticos** de risco para transações e cadastros: score de risco com fatores, validação de formato de cartão (Luhn/bandeira), telefone, e-mail descartável, reputação básica de IP e sanitização anti-XSS. É sinal de apoio à decisão humana, não prova de fraude.

Host vivo: `https://antifraude-pro-api.sharlayout.workers.dev`

## Uso

Sem chave: não é preciso cadastro nem `x-api-key`. Chave enviada é ignorada e **não** eleva limite nem plano — o campo `plano` responde sempre `Gratuito`.

```bash
curl -X POST https://antifraude-pro-api.sharlayout.workers.dev/api/antifraude/analisar \
  -H 'Content-Type: application/json' \
  -d '{"valor": 249.90, "email": "pessoa@exemplo.com.br", "telefone": "11987654321"}'
curl https://antifraude-pro-api.sharlayout.workers.dev/api/antifraude/health
```

Rotas vivas:

- `POST /api/antifraude/analisar` e `POST /api/antifraude/transacao` — avaliação heurística da transação (score, nível, fatores de risco, recomendação).
- `POST /api/antifraude/cartao` — formato/Luhn/bandeira do cartão. Só via POST; nunca mande número de cartão na URL. Não processa pagamento.
- `GET|POST /api/antifraude/telefone` — formato/DDD e faixas de spam telefônico.
- `GET|POST /api/antifraude/email` — formato e domínio descartável.
- `GET /api/antifraude/device-id` — identificador heurístico de navegador/rede (não é identidade).
- `GET /api/reputacao-ip?ip=...` — sinais básicos de ASN/datacenter do IP consultado.
- `POST /api/sanitizar-xss` — sanitização de texto/HTML.
- `GET /api/antifraude/health` — `{ "ok": true, "status": "online" }`.
- Sincronização de bases é só por agendamento interno: a rota pública de sync responde `403`. Consulta de vazamentos sem fonte conectada responde `501` (não inventa resultado).

## Limites e antiabuso

- Rate limit nativo do Cloudflare por IP: **120/min** geral e **30/min** nas rotas pesadas (`analisar`, `transacao`, `cartao`, `sanitizar`), igual com ou sem chave. A conta Cloudflare deste Worker é dividida com outra API do mesmo dono, então a cota da conta é compartilhada.
- A raiz `GET /` responde a documentação das rotas (sem chave); e-mail/telefone são só via POST, para não mandar dado pessoal na URL.
- A base de domínios descartáveis é a embutida no código: o R2 ainda não está habilitado/ligado nesta conta, então o cron semanal não busca fonte externa nem grava snapshot até o binding existir.
- Respostas trazem `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` (expostos via `Access-Control-Expose-Headers`) e `Cache-Control: no-store`.
- Método errado numa rota responde `405` com `Allow`. Corpo acima de 16 KB responde `413`. Acima do teto, `429` com `Retry-After`.

## Falso positivo e privacidade — leia antes de usar

- **Score alto não é fraude comprovada.** Corpo vazio ou com poucos sinais já pode pontuar alto por falta de dados; VPN, IP de datacenter, e-mail novo e rede compartilhada geram falso positivo. Nunca bloqueie cadastro, compra ou acesso de uma pessoa só por este score — use como um sinal entre outros, com revisão humana e caminho de contestação.
- Esta API não está ligada a nenhum cadastro e não promete decisão automática sobre pessoas.
- Envie só o mínimo necessário: evite CPF, número completo de cartão e outros dados sensíveis reais em testes; prefira dados fictícios. As respostas podem ecoar sinais da conexão de quem chama (IP, ASN, cidade aproximada, device-id heurístico) — trate como dado pessoal, não grave nem compartilhe sem necessidade e base legal.
- `device-id` é derivado de sinais de navegador/rede: muda com rede/navegador, colide entre pessoas atrás do mesmo IP e não deve ser usado para bloqueio nem como identidade.

## Desenvolvimento

```bash
npm test   # node test.js
```

O `worker.js` deste repositório é a fonte do Worker e `antifraude-pro.js` é o motor de regras (SDK). Antes de publicar uma nova versão, confira o comportamento no host vivo (rotas, métodos, tetos e headers acima).

## Licença

MIT — veja [LICENSE](LICENSE).
