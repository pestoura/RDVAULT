# Daybreak — primeira avaliação de segurança: classificação contextual dos findings

- Repositório: `pestoura/RDVAULT`
- Baseline: `main`, versão 1.7.0
- Commit analisado: `15bcab79c7492d8bfbbf4e53e350a42929eb2656`
- Âmbito: confrontação dos cinco grupos de findings fornecidos pelo primeiro teste Daybreak com código e documentação de `main`.

> Esta triagem não representa correções implementadas. É uma classificação contextual baseada em inspeção estática. Não foi executada a suite completa nem reproduzido o audit de dependências.

## Disposição executiva

| ID | Finding | Disposição | Estado |
|---|---|---|---|
| F01 | Headers da extensão / bearer token | `KNOWN` | Limitação documentada; risco residual aberto. |
| F02 | TLS / certificados / pinning | `PARTIALLY_MITIGATED` | Pinning implementado para o host Vault quando configurado; fallback menos forte quando ausente. |
| F03 | Isolamento multiutilizador / owner NULL | `KNOWN` | Falha de autorização potencialmente real em dados sem proprietário; aberto. |
| F04 | Listagem de engines / metadados | `NEW` | Listagem não filtrada por sessão; novo face à documentação consultada. |
| F05 | Dependências vulneráveis | `UNVERIFIED` | Resultado npm audit não reproduzido nesta revisão. |

## F01 — Extensão: headers forjáveis e bearer token

**Disposição: KNOWN — aberto / risco residual documentado.**

- Em `electron/main.js`, a identificação aceita `Origin` ou `X-Vault-Extension-Id`; o próprio código reconhece que ambos são forjáveis por um processo local.
- `SECURITY.md` documenta expressamente que um processo no mesmo utilizador pode apresentar o ID de uma extensão previamente aprovada e obter o token sem novo convite, enquanto a aplicação está desbloqueada.
- O emparelhamento explícito reduz o risco de extensão desconhecida, mas não autentica criptograficamente o processo que apresenta um ID já aprovado.
- Native Messaging é uma possível alteração arquitetural, mas não deve ser tratado isoladamente como fronteira contra malware executado no mesmo contexto de utilizador.

**Decisão:** manter como finding conhecido e aberto. Antes de PR, definir protocolo de confiança, migração/revogação dos emparelhamentos e testes de abuso/regressão.

## F02 — TLS / pinning

**Disposição: PARTIALLY_MITIGATED — dependente da configuração.**

- `electron/main.js` contém `vaultCertVerifyDecision()`, que aplica pinning ao host exato de `VAULT_URL` quando `TRUSTED_CERT_FINGERPRINTS` está configurado, incluindo certificados confiados pelo trust store do Windows.
- O handler `certificate-error` aceita certificados autoassinados para domínios confiados quando não existe pin configurado; o código identifica este fallback como menos seguro.
- `configLoader.js` define `TRUSTED_CERT_FINGERPRINTS` vazio por omissão.
- `SECURITY.md` documenta o pinning opcional, o comportamento fail-closed quando a variável está definida mas inválida e a confiança do sistema quando não há pin.

**Decisão:** não abrir PR alegando ausência de pinning. Confirmar a configuração efetiva dos ambientes suportados e decidir se o pinning deve ser obrigatório em produção. Reformular o finding como risco de configuração/fallback.

## F03 — Isolamento multiutilizador / owner NULL

**Disposição: KNOWN — aberto / risco confirmado no código.**

- `electron/localVault/localVaultServer.js`: `canAccess()` permite acesso a objetos sem `owner` quando a sessão não é administradora (`!ownedObject.owner`).
- `electron/localVault/database.js`: a migração v2 adiciona `owner TEXT` a `totp_keys`, sem backfill dos registos existentes.
- O esquema permite owner nulo; a combinação da autorização permissiva com dados legados sem proprietário pode permitir acesso transversal.

**Decisão:** manter como finding conhecido e aberto. Desenhar migração transacional, inventário de registos sem owner e política de quarentena/atribuição. Não atribuir automaticamente dados a um utilizador sem evidência. Testar engines, segredos e TOTP separadamente.

## F04 — Listagem de engines

**Disposição: NEW — novo face à documentação consultada.**

- `electron/localVault/localVaultServer.js`: `handleSys()` autentica a sessão, mas constrói a resposta de mounts com todos os resultados de `secretsService.listEngines()`.
- `electron/localVault/secretsService.js`: `listEngines()` executa uma consulta sem filtro de proprietário.
- A resposta expõe nomes, descrições e versões dos engines a qualquer sessão autenticada que invoque o endpoint.
- Esta evidência demonstra exposição de metadados; não demonstra, por si só, leitura dos segredos de outros engines. As rotas de dados devem ser avaliadas separadamente.

**Decisão:** validar com testes de integração multiutilizador. Corrigir a listagem por proprietário e assegurar que endpoints de mounts/UI e operações subsequentes aplicam a mesma política.

## F05 — Dependências

**Disposição: UNVERIFIED — evidência insuficiente para decisão.**

- Foi fornecido um resultado de `npm audit --omit=dev --package-lock-only` com 12 altas e 7 moderadas.
- Nesta revisão não foram reproduzidos `npm audit` nem os advisories completos, versões transitivas resolvidas, intervalos afetados ou caminhos de dependência.
- `maxRedirects: 0` pode ser mitigação pontual para chamadas autenticadas, mas não substitui a atualização de dependências afetadas e exige validação funcional.

**Decisão:** não atualizar versões com base apenas no resumo. Reproduzir o audit numa cópia isolada, guardar JSON/SBOM, mapear advisories à árvore resolvida e avaliar breaking changes antes de PR.

## Critérios para PRs

1. Um PR por correção coerente; não é obrigatório um PR por finding se a alteração exigir decomposição arquitetural.
2. Cada PR referencia esta avaliação e o ID F01–F05.
3. Incluir evidência antes/depois, testes positivos e negativos, impacto em dados existentes e limitações residuais.
4. Não marcar finding como resolvido até reproduzir o cenário original e demonstrar a mitigação.
5. `KNOWN` permanece aberto até correção ou aceitação formal do risco; `PARTIALLY_MITIGATED` não equivale a resolvido.

## Limitações da triagem

- Inspeção estática de código e documentação de `main`; sem suite completa.
- Sem testes dinâmicos de exploração.
- Audit de dependências não reproduzido.
- Configuração real de produção (`config.cfg`, fingerprints e dados locais) não inspecionada.
- `NEW` significa novo face à documentação consultada, não prova de que nunca tenha sido conhecido por outra via.

## Conclusão

A saída inicial do Daybreak contém findings úteis, mas não deve ser convertida diretamente em cinco PRs. Disposição atual: **2 conhecidos e abertos, 1 parcialmente mitigado, 1 novo a validar e 1 não verificado**.
