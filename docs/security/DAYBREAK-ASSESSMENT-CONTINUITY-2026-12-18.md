# RDVAULT — registo integral da primeira avaliação Daybreak e continuidade

**Registo:** 2026-12-18  
**Repositório:** `pestoura/RDVAULT`  
**Ramo analisado:** `main`  
**Commit de referência do relatório original:** `15bcab79c7492d8bfbbf4e53e350a42929eb2656`  
**Versão identificada no contexto da análise:** 1.7.0  
**PR de documentação:** #1 — https://github.com/pestoura/RDVAULT/pull/1

Este documento consolida o material disponibilizado nesta conversa e as verificações efetuadas no repositório. O objetivo é permitir retomar o trabalho sem depender do histórico da conversa. Não contém segredos, tokens, credenciais ou dados de utilizadores.

## 1. Resultado original fornecido pelo primeiro teste Daybreak

O utilizador forneceu o seguinte resultado da revisão do repositório:

- Revisão concluída em `pestoura/RDVAULT`, ramo `main`, commit `15bcab79c7492d8bfbbf4e53e350a42929eb2656`.
- Não foram efetuadas modificações ao repositório.
- Verificação estática dos fluxos Electron/IPC, extensão, Vault local, TLS, SQL e processos externos.
- `node --check` passou nos módulos críticos.
- Foi executado `npm audit --omit=dev --package-lock-only`, com resultado comunicado de 12 vulnerabilidades altas e 7 moderadas.
- Não foi executada a suite completa porque as dependências não estavam instaladas na cópia efémera.

### Findings originais comunicados

**F01 — Alta: confiança na extensão e bearer token**

Referências indicadas:
- `electron/main.js#L673-L717`
- `chrome-extension/vault-autofill-extension/manifest.json#L5`

Descrição recebida: um processo malicioso no mesmo utilizador poderia forjar `Origin`/`X-Vault-Extension-Id` com o ID de uma extensão emparelhada, obter bearer token em `/auth/token` e ler passwords, TOTP e passkeys enquanto a aplicação estivesse desbloqueada.

Recomendação original: substituir o servidor HTTP local por Native Messaging; proteger o registo/manifest do host com ACL de instalação; revogar emparelhamentos na migração.

**F02 — Alta: TLS / certificados**

Referências indicadas:
- `electron/main.js#L364-L415`
- `configLoader.js#L38-L42`

Descrição recebida: sem `TRUSTED_CERT_FINGERPRINTS`, seria aceite um certificado autoassinado para domínio confiado, incluindo erros de cadeia/autoridade, possibilitando interceção de tokens e segredos Vault em determinadas condições de rede.

Recomendação original: pinning obrigatório em produção ou CA privada instalada no sistema; rejeitar erros de certificado sem pin válido.

**F03 — Média: isolamento multiutilizador / owner NULL**

Referências indicadas:
- `localVaultServer.js#L19-L24`
- `database.js#L21-L25`

Descrição recebida: no modo local multiutilizador, recursos com `owner = NULL` seriam acessíveis a qualquer utilizador autenticado; migração TOTP adicionaria `owner` sem preencher registos antigos.

Recomendação original: atribuir explicitamente proprietário aos registos legados; até à conclusão, negar acesso a recursos sem proprietário.

**F04 — Média: exposição de metadados de engines**

Referências indicadas:
- `localVaultServer.js#L367-L382`
- `secretsService.js#L57-L63`

Descrição recebida: qualquer utilizador autenticado no cofre local receberia nomes, descrições e versões de todos os engines, sem filtro por proprietário.

Recomendação original: filtrar `sys/mounts` e `sys/internal/ui/mounts` por `canAccess(engine, session)`.

**F05 — Alta: dependências**

Resultado comunicado: 12 altas e 7 moderadas. Dependências citadas no resumo:
- `axios 1.20.0`
- `follow-redirects 1.16.1`
- `extract-zip 2.0.1`
- `ws 7.5.13`
- `zod 3.25.76`

Riscos descritos: fuga de cabeçalhos em redirecionamentos, traversal em extract-zip e DoS em dependências Puppeteer/WebSocket. Foi recomendada atualização das dependências diretas/lockfile, gates CI para High/Critical e, como mitigação transitória a avaliar, `maxRedirects: 0` nas chamadas Axios autenticadas ao Vault.

### Observações positivas originais

O relatório indicou ainda:
- Não foram encontradas credenciais reais hardcoded fora de material de teste.
- Não foi encontrado SQL interpolado nas consultas analisadas; operações SQLite usavam parâmetros.
- A criptografia do cofre local foi descrita como AES-256-GCM, IVs aleatórios de 96 bits, AAD e scrypt para contas novas.

Estas observações são resultados comunicados pelo relatório original, não uma certificação independente de todos os fluxos criptográficos.

## 2. Confrontação posterior com o código/documentação de main

Foi consultado o código de `main` e, para alguns módulos, foram abertas secções específicas. A triagem detalhada e as decisões encontram-se em `DAYBREAK-FINDINGS-TRIAGE-1.7.0.md`.

Disposição consolidada:

| ID | Disposição | Estado |
|---|---|---|
| F01 | `KNOWN` | Limitação já reconhecida em SECURITY.md; risco residual continua aberto. |
| F02 | `PARTIALLY_MITIGATED` | Pinning existe quando configurado; fallback menos forte quando ausente. |
| F03 | `KNOWN` | Autorização permissiva para owner nulo e migração legada sem backfill; aberto. |
| F04 | `NEW` | Listagem de engines sem filtro por sessão; novo face à documentação consultada. |
| F05 | `UNVERIFIED` | Audit original não reproduzido nesta revisão. |

### F01 — contexto adicional

A implementação/documentação já reconhece que `Origin` e `X-Vault-Extension-Id` podem ser forjados por processo local. `SECURITY.md` descreve o cenário de processo no mesmo utilizador a apresentar o ID de extensão aprovada e obter token enquanto a aplicação está desbloqueada. Native Messaging permanece uma direção arquitetural possível; não deve ser assumido como proteção completa contra malware no mesmo contexto de utilizador.

### F02 — contexto adicional

Foi observado `vaultCertVerifyDecision()` em `electron/main.js`, com pinning para o host exato de `VAULT_URL` quando `TRUSTED_CERT_FINGERPRINTS` está configurado. Também foi observado o fallback de certificado autoassinado para domínios confiados quando não existe pin. `configLoader.js` define a configuração vazia por omissão e `SECURITY.md` documenta o comportamento. O finding original deve, portanto, ser qualificado como risco de configuração/fallback e não como ausência absoluta de pinning.

### F03 — contexto adicional

`canAccess()` em `electron/localVault/localVaultServer.js` permite acesso a objetos sem `owner` para sessões não administradoras. A migração v2 em `electron/localVault/database.js` adiciona `owner TEXT` a `totp_keys` sem backfill. Não atribuir automaticamente registos legados a um utilizador sem evidência; desenhar migração/quarentena e testar engines, segredos e TOTP separadamente.

### F04 — contexto adicional

`handleSys()` em `electron/localVault/localVaultServer.js` autentica a sessão mas constrói a resposta de mounts com os resultados globais de `secretsService.listEngines()`. A função `listEngines()` em `electron/localVault/secretsService.js` não filtra por proprietário. A evidência suporta exposição de metadados, mas não prova por si só leitura de segredos de outros engines.

### F05 — contexto adicional

O resultado de audit foi fornecido pelo utilizador, mas não foram reproduzidos nesta triagem o comando, advisories, versões resolvidas, caminhos transitivos ou intervalos afetados. Não atualizar dependências com base apenas no resumo. Reproduzir audit em cópia isolada e guardar JSON/SBOM antes de decidir.

## 3. Estado do trabalho e artefactos

- PR #1: https://github.com/pestoura/RDVAULT/pull/1
- Branch: `assessment/daybreak-findings-triage`
- Documento de triagem: `docs/security/DAYBREAK-FINDINGS-TRIAGE-1.7.0.md`
- Commit que adicionou o documento de triagem: `b789beee61eedca51cfa5e58321d4867e4d9f54a`
- Baseline do PR: `main` no commit `15bcab79c7492d8bfbbf4e53e350a42929eb2656`
- O PR está em Draft e contém apenas documentação; não altera código funcional.
- Não foram criados PRs de correção para F01–F05.
- Não foram executados testes dinâmicos de exploração nesta triagem.
- Não foi executada a suite completa nesta triagem.
- O audit de dependências não foi reproduzido nesta triagem.

## 4. Decisões já tomadas

1. Não criar automaticamente cinco PRs a partir dos cinco findings.
2. Não duplicar informação já documentada em `SECURITY.md`; distinguir finding conhecido de finding novo.
3. Não tratar F02 como ausência total de pinning; reconhecer a implementação condicional e avaliar a política de produção.
4. Não migrar dados sem proprietário atribuindo-os por suposição a um utilizador.
5. Não declarar F04 como acesso a segredos; a evidência observada demonstra exposição de metadados.
6. Não atualizar dependências antes de reproduzir e mapear os advisories.
7. PRs futuros devem referenciar o finding F01–F05 e conter evidência antes/depois, testes positivos/negativos, impacto em dados e limitações residuais.
8. Um finding só passa a resolvido após reproduzir o cenário e demonstrar a mitigação.

## 5. Próximas ações quando o trabalho for retomado

Ordem recomendada, sem assumir execução já realizada:

1. **F05 — reproduzir audit:** executar `npm audit --omit=dev` com lockfile e dependências da baseline; guardar saída JSON, advisories e árvore afetada; confirmar se as versões citadas ainda são as resolvidas.
2. **F03 — validar isolamento:** construir testes multiutilizador para recursos com owner válido, owner diferente, owner nulo e dados TOTP legados; confirmar todos os caminhos de leitura/listagem.
3. **F04 — validar mounts:** testes de integração para `sys/mounts` e `sys/internal/ui/mounts` com dois utilizadores e engines de proprietários diferentes; confirmar se outras rotas expõem metadados/dados.
4. **F01 — rever fronteira local:** documentar modelo de ameaça e prova reproduzível da falsificação; comparar Native Messaging com alternativas e explicitar limites perante malware no mesmo utilizador; só depois desenhar migração.
5. **F02 — decisão de política:** inventariar configurações suportadas de produção e laboratório, confirmar presença/ausência de fingerprints sem expor valores; decidir se pinning passa a obrigatório e como gerir rotação.
6. Só depois abrir PRs de implementação separados por alteração coerente, com referência ao documento e ao ID do finding.

## 6. Critério de conclusão

O trabalho só deve ser considerado concluído quando cada finding tiver:
- cenário original reproduzido ou justificação documentada para não reprodução;
- disposição contextual aprovada;
- alteração implementada, quando aplicável;
- testes positivos e negativos;
- evidência de regressão e compatibilidade;
- risco residual explícito;
- PR associado e estado de revisão/merge atualizado.

---

**Estado no fecho de 2026-12-18:** triagem documental criada; cinco findings classificados; nenhum corrigido por esta atividade; F05 por reproduzir; F03/F04 carecem de testes dinâmicos; F01 requer decisão arquitetural; F02 requer decisão de configuração/política.
