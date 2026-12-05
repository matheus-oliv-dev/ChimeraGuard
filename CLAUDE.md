# ChimeraGuard — instruções para o Claude

CLI open source de DevSecOps em TypeScript (ESM, Node ≥ 18), publicada no npm, com UI e API na Vercel.

## Comandos
- Testes (compacto): `npx vitest run --reporter=dot 2>&1 | tail -80`
- Um teste: `npx vitest run tests/security/<nome>.test.ts --reporter=dot`
- Typecheck: `npx tsc --noEmit --pretty false 2>&1 | head -60`
- Build da CLI: `npm run build` (esbuild gera `bin/cli.mjs`)
- Erro "installed esbuild for another platform" ou MODULE_NOT_FOUND nativo = `node_modules` de outro SO. Solução: `npm ci`. Não é bug de código.

## Mapa
- `src/cli-source.ts`: entrada da CLI. `src/lib/security/*`: um analisador por arquivo, reexportado em `src/lib/security/index.ts`.
- `src/scanner/`: scanner web. `src/server/`: dashboard local. `api/*.ts`: funções serverless da Vercel.
- `tests/security/*.test.ts`: Vitest. `scripts/`: utilitários manuais, fora do pacote npm.
- `bin/cli.mjs` e `bin/cli.bundle.mjs` são GERADOS: edite `src/` e rode o build. Nunca edite o bundle.

## Invariantes (violar = bug)
- Todo caminho que faz requisição a um alvo valida antes da primeira requisição: CLI e `src/server/` com `validateTargetScope()`; `api/audit.ts` e `api/badge.ts` com `checkHostedTarget()`/`guardedFetch()` (escopo + SSRF + revalidação de redirect); `api/dns.ts` com a blocklist.
- Funções de `api/` são autocontidas: de `src/` só `import type` (import em tempo de execução quebra na Vercel). O bloco TARGET GUARD existe em `api/audit.ts` e `api/badge.ts` e deve continuar idêntico (teste `api_target_guard`).
- Testes novos não fazem requisição a domínios reais de terceiros: use mock ou `localhost`.
- Novo analisador = arquivo em `src/lib/security/` + teste em `tests/security/` + export no `index.ts` + linha na tabela do README.
- Nunca ler ou imprimir `.env`. As chaves esperadas estão em `.env.example`.
- Não rodar `npm publish` nem deploy de produção sem pedido explícito (o hook pede confirmação).

## Subagentes (.claude/agents/)
- `explorer` (Haiku): buscas e "onde fica X". Prefira-o ao Explore embutido.
- `test-runner` (Haiku): rodar testes/build e resumir falhas.
- `code-reviewer` (Sonnet): revisão antes de commit ou PR.
- `architect` (Opus): só para mudanças em mais de ~5 arquivos ou de estrutura.
Não delegue o que se resolve em 2-3 chamadas diretas. Não crie subagente para revisar o próprio trabalho.

## Estilo
- Entregue exatamente o escopo pedido, sem refatorações ou abstrações não solicitadas.
- Comece a resposta pelo resultado e pela evidência (comando + saída). Sem preâmbulo nem resumo repetido.

## Compactação
Ao compactar, preserve: arquivos modificados, decisões confirmadas, comandos de verificação exatos e falhas ainda abertas.

## Handoff
Ao encerrar uma etapa longa, escreva `.claude/session-handoff.md` com objetivo, arquivos alterados, decisões, testes falhando e próximo passo.
