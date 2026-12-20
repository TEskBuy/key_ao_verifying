# Resposta a incidentes de segurança

Este sistema trata documentos de identidade e dados biométricos. Um incidente (acesso indevido, fuga, abuso de credenciais)
tem de ser contido depressa e documentado. Este guia usa os controlos que o próprio sistema já tem.

**Aviso:** os prazos e o conteúdo da notificação à APD e aos titulares dos dados (Lei de Protecção de Dados Pessoais) e aos
clientes institucionais, incluindo o Banco Nacional de Angola quando aplicável, **não estão aqui definidos**. Peça ao seu
advogado que os confirme e escreva-os na secção «Contactos e prazos» antes de ir para produção.

## Papéis (preencher com nomes)
- Responsável pelo incidente (decide e coordena)
- Responsável técnico (executa a contenção)
- Responsável jurídico / protecção de dados (notificações)
- Comunicação com clientes institucionais

## Gravidade
| Nível | Exemplos | Reacção |
|---|---|---|
| 1, crítico | Fuga de imagens ou dados lidos; chave mestra exposta; acesso não autorizado à base de dados | Imediata, 24 h por dia |
| 2, alto | Conta de operador comprometida; API key de uma instituição exposta; cadeia de auditoria adulterada | Em horas |
| 3, médio | Picos de logins falhados; tentativas de fraude repetidas; webhook bloqueado por SSRF | Dia útil |

## Primeira hora: conter
| Situação | Acção no sistema |
|---|---|
| API key de uma instituição exposta | `POST /admin/tenants/{id}/rotate-key` (a antiga morre de imediato) e entregar a nova por canal seguro |
| Instituição a ser abusada ou comprometida | `POST /admin/tenants/{id}/deactivate` (as chamadas passam a 401); reactivar com `/activate` |
| Conta de operador comprometida | Painel, Equipa, «Desactivar» (revoga as sessões); `POST /panel/staff/{id}/reset-mfa` se perdeu o telemóvel |
| Suspeita sobre vários operadores | Desactivar todos, excepto um administrador de confiança; mudar `KYC_ADMIN_KEY` e reiniciar |
| Chave de arranque `KYC_ADMIN_KEY` exposta | Mudar no gestor de segredos e reiniciar; rever a auditoria à procura de `tenant_created` e `staff_created` |
| Chave mestra `KYC_MASTER_KEY` exposta | Rotação imediata (`python -m app.rekey`, 6 passos em `operations.md`). **Atenção:** quem já copiou ficheiros e a chave antiga continua a conseguir lê-los; avalie o que foi levado e notifique em conformidade |
| Webhooks a serem usados para atacar a rede interna | O sistema já bloqueia destinos privados (`webhook_blocked` na auditoria); reveja o URL da instituição |

Guarde as provas **antes** de apagar nada: exporte os registos relevantes (`GET /panel/audit?...`) e os logs de acesso.

## Avaliar
1. Verificar a integridade da cadeia: `GET /admin/audit/verify?tenant_id=...` (e sem `tenant_id` para a cadeia global).
   Se `intact: false`, o campo `first_corrupted_event` indica onde a adulteração começa.
2. Perceber o alcance: no painel (Auditoria) filtre por autor e por acção. Ficam registados cada início de sessão,
   cada dossiê consultado e **cada imagem vista** (`asset_viewed`), com a pessoa.
3. Listar os casos e as instituições afectados e que tipo de dados estavam envolvidos (imagens, dados lidos, resultados).

## Erradicar e recuperar
- Fechar o vector (corrigir, rodar chaves, repor palavras-passe), repor a partir de uma cópia boa se houver adulteração.
- Se há dados que não devem existir: `DELETE /v1/verifications/{id}/data` (a pedido do cliente) ou a retenção automática.
- Vigiar de perto nos dias seguintes (logins falhados, `staff_mfa_failed`, `webhook_blocked`, consultas fora de horas).

## Notificar
Conforme o parecer jurídico: autoridade de protecção de dados, instituições clientes afectadas e, se a lei o exigir,
os titulares. Registar quando foi decidido, por quem e com que informação.

## Depois: aprender
Relatório sem culpados em 5 dias úteis: linha do tempo, causa, o que funcionou, o que não funcionou, acções com dono e data.
Acrescentar o teste que teria apanhado o problema.

## Contactos e prazos (a preencher e validar juridicamente)
- Autoridade de protecção de dados: ________  Prazo: ________
- Clientes institucionais: ________  Prazo contratual: ________
- Advogado: ________   Fornecedor de alojamento: ________
