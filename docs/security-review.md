# Revisão de segurança (autoavaliação, não substitui um teste de intrusão externo)

Esta lista descreve o que foi tratado, como foi verificado, e o que continua em aberto. Um teste de penetração
independente continua a ser necessário antes de produção.

## Tratado e testado automaticamente
| Risco | Controlo | Teste |
|---|---|---|
| Acesso entre instituições | Todos os acessos filtrados por tenant; 404 (não 403) para casos alheios | `test_tenant_isolation`, `test_erasure_is_tenant_scoped...` |
| Credenciais de clientes | API keys de 256 bits, só o hash é guardado; rotação imediata; suspensão | `test_rotate_key_...` |
| Palavras-passe de operadores | scrypt, mínimo 12 caracteres, bloqueio após 5 falhas, resposta igual para email inexistente | `test_account_lockout...` |
| Segundo factor | TOTP (RFC 6238, vectores oficiais), anti-replay, códigos de recuperação de uso único, segredo cifrado, inscrição obrigatória | `tests/test_phase5.py` |
| Abuso por operador | Perfis; imagens só em casos em revisão para operadores; cada visualização auditada | `test_image_access_rules`, `test_every_case_and_image_view_is_audited` |
| Decisão por uma só pessoa | Regra dos quatro olhos; quem propõe não confirma | `test_four_eyes_...`, `test_proposer_cannot_confirm_own_proposal` |
| Adulteração de registos | Auditoria encadeada por hash, verificável | `test_audit_chain_detects_tampering` |
| Dados em repouso | Imagens e segredos cifrados com chave por instituição | `test_images_are_encrypted_at_rest` |
| Concorrência | Cadeia de auditoria correcta com escritas paralelas (PostgreSQL real); pedidos simultâneos com a mesma `Idempotency-Key` criam um só caso | `tests/test_postgres.py` |
| Rotação da chave mestra | Chaves múltiplas, recifragem atómica, idempotente, com verificação de que a chave antiga deixa de decifrar | `tests/test_rotation.py` |
| SSRF por webhook | `https` obrigatório, destinos privados bloqueados na criação **e** no envio | `test_webhook_url_guard...`, `test_delivery_rechecks_url...` |
| Webhooks forjados / repetidos | Assinatura HMAC com tempo; sem dados pessoais no corpo | `test_webhook_signature_roundtrip`, `test_webhook_delivered_and_signed` |
| Imagens-bomba e ficheiros enormes | Limite de bytes, de píxeis (lidos do cabeçalho antes de descodificar), de fotogramas e do corpo | `test_decompression_bomb_...`, `test_oversized_liveness_frame...` |
| XSS no painel | `textContent` sempre; CSP estrita sem inline; teste com carga maliciosa | `tests/ui/` |
| Falha técnica a rejeitar pessoas | Qualquer falha de OCR, face, prova de vida ou registo → revisão humana | `test_ocr_outage_never_rejects`, `test_unconfigured_...` |
| Resultados fictícios apresentados como oficiais | Sandbox nunca devolve `official_verification: true` | `test_happy_path_sandbox_is_never_official` |
| Reutilização do desafio de prova de vida | Uso único, expira, ligado ao caso | `test_challenge_flow_and_single_use`, `test_challenge_expires` |

## Em aberto (decisões e trabalho que NÃO estão feitos)
1. **Teste de intrusão externo.** Âmbito sugerido: autenticação e sessões do painel, isolamento entre instituições, upload e
   descodificação de imagens, webhooks, e a lógica da prova de vida.
2. **Prova de vida contra deepfakes e câmaras virtuais.** Só trava fotografias, ecrãs parados e repetições antigas (ver README).
3. **Calibração do OCR, da comparação facial e da prova de vida** com dados reais, e **taxas medidas** de falsa aceitação e
   falsa rejeição. Sem isto os limiares são suposições.
4. **Chave mestra guardada em KMS/HSM.** A rotação existe, mas a chave continua a vir de uma variável de ambiente; um HSM/KMS evitaria que o processo a veja.
5. **PostgreSQL em produção**: a suite corre em PostgreSQL embebido e as migrações estão testadas, mas faltam testes de carga, de volume (milhões de casos) e de recuperação de cópias.
6. **Limites partilhados entre réplicas** (Redis).
7. **Sessões do painel**: sem ligação ao IP nem ao dispositivo; tokens só em memória no browser. Considerar SSO.
8. **Conformidade legal**: localização dos dados, retenção, consentimento, relação com o regulador financeiro. O código aplica
   controlos técnicos, mas **não** determina o que a lei exige.
9. **Processamento de imagens não confiáveis**: correr isolado e com limites de recursos (ver `operations.md`).
10. **Acessibilidade e browsers reais** do painel: foram testados em jsdom, não em Chrome, Firefox ou Safari.
