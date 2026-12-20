# VPay KYC

Serviço **independente** de verificação de identidade (KYC) para Angola, exposto por API REST.
A VPay é apenas um cliente (tenant): tem a sua API key, quota e dados isolados, como qualquer outra instituição.

## Estado actual: Fases 1 a 5 concluídas (fundações; captura e OCR; biometria; decisão e painel; endurecimento)

| Implementado e testado | Ainda por implementar |
|---|---|
| Multi-tenant (API keys, quotas, rate limit, isolamento) | SDK mobile de captura (ver especificação abaixo) |
| Máquina de estados da verificação | Calibração do OCR e da qualidade com BIs reais |
| Upload cifrado (chave derivada por tenant) | Consentimento biométrico obrigatório | Calibração de face match e prova de vida com dados reais |
| Motor de comparação e de decisão (política versionada) | SSO, âmbito por instituição, KMS/HSM, Redis para limites partilhados |
| Auditoria append-only encadeada por hash | Integração oficial (`OfficialRegistry`) |
| Webhooks assinados (HMAC + anti-replay) | Migrações (Alembic), Redis, KMS |
| Retenção/eliminação de imagens | |
| Reconhecimento facial local (dlib): BI vs selfie | |
| Prova de vida activa por desafio-resposta (aleatório, uso único, expira) | |
| Sandbox com dados fictícios | |
| Painel administrativo (`/panel/ui`) com perfis, revisão manual por quatro olhos, pedido de nova captura | |
| Qualidade da imagem no servidor (resolução, desfoque, luz, reflexos, enquadramento, corte) | |
| OCR (Tesseract + correcção de perspectiva) e parser do BI com validações | |

**Por defeito nenhum serviço de IA está configurado.** O sistema não inventa resultados: sem OCR, face,
liveness ou fonte oficial, a verificação termina em `REVIEW_REQUIRED`, nunca em `VERIFIED` nem `REJECTED`.

## Regras de segurança incorporadas
- Não existe campo para introduzir o número do BI manualmente; o número vem só do OCR.
- A confirmação do utilizador dos dados lidos **não** tem valor probatório.
- Falhas técnicas (OCR, face, liveness, registo indisponível) → `REVIEW_REQUIRED`, nunca rejeição automática.
- `REJECTED` só quando a fonte confirma inexistência ou divergência relevante, com OCR fiável e biometria aprovada.
- `sandbox` usa registos fictícios e devolve sempre `official_verification: false`.
  `production` nunca usa dados fictícios: sem integração oficial fica em `REVIEW_REQUIRED`.
- Webhooks e respostas da API só expõem códigos de motivo públicos; os internos ficam na auditoria.
- A consulta oficial não persiste o registo governamental, apenas um resumo da comparação.

## Executar
```bash
cp .env.example .env            # defina KYC_MASTER_KEY e KYC_ADMIN_KEY
pip install -r requirements.txt
set -a; source .env; set +a
uvicorn app.main:create_app --factory --port 8000   # docs interactivos em /docs
pytest                                              # 113 testes (107 em SQLite; 6 só correm em PostgreSQL)
KYC_TEST_PG=1 pytest                                # os mesmos contra PostgreSQL real (pip install -r requirements-dev.txt)
cd tests/ui && npm install && bash run.sh           # interface do painel em jsdom (36 verificações)
# OCR precisa do binário `tesseract` (e idioma `por`): apt install tesseract-ocr tesseract-ocr-por
```
Com Docker: `docker compose up --build` (PostgreSQL incluído).

## Onboarding da VPay como cliente
```bash
curl -X POST localhost:8000/admin/tenants -H "X-Admin-Key: $KYC_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"VPay","environment":"sandbox","webhook_url":"https://api.vpay.ao/kyc/webhook"}'
# devolve api_key e webhook_secret (mostrados uma única vez)
```

## Fluxo da API (cliente)
1. `POST /v1/verifications` com `consent_biometric: true` (cabeçalho `Idempotency-Key` opcional)
2. `POST /v1/verifications/{id}/documents` (`side=front|back`, imagem JPEG/PNG); com ambos os lados corre o OCR
3. `POST /v1/verifications/{id}/confirm-data` (utilizador confirma os dados lidos)
4. `POST /v1/verifications/{id}/liveness-challenge`, depois `POST /v1/verifications/{id}/face` (`selfie` + `frames` ordenados + `challenge_id`)
5. `POST /v1/verifications/{id}/submit`: devolve 202 e inicia a validação
6. Resultado por `GET /v1/verifications/{id}` ou webhook `verification.completed`

Estados: `CREATED → DOCUMENTS → BIOMETRICS → IN_VERIFICATION → VERIFIED | REJECTED | REVIEW_REQUIRED`.

Validar webhooks: cabeçalho `X-VPayKYC-Signature: t=<unix>,v1=<hmac_sha256(secret, "<t>." + body)>`;
rejeite se `t` tiver mais de 5 minutos (ver `app/security.py::verify_webhook`).

## Como ligar os serviços reais
Os motores (OCR, facial, prova de vida) já vêm ligados por defeito quando as dependências existem. Para
substituir algum, implemente os protocolos de `app/providers/base.py` e injecte-os em `Providers(...)` dentro de `create_app`. A integração governamental implementa-se em
`OfficialRegistry.lookup` (`app/providers/registry.py`) só depois de parceria formal aprovada.

## Antes de produção
Alojamento e retenção validados juridicamente (Lei 22/11, APD); chave mestra em KMS/Vault; lock de
auditoria por tenant em PostgreSQL (`pg_advisory_xact_lock`); rate limit em Redis; migrações Alembic;
teste de penetração; avaliação do liveness contra ataques reais (foto, ecrã, injecção de câmara virtual).

## Fase 2: captura e OCR

**Qualidade (servidor, `app/quality.py`).** Cada imagem do BI é revalidada: resolução, desfoque, escuro/claro,
reflexos, documento encontrado, demasiado longe, cortado. Se falhar, a API responde `422 IMAGE_QUALITY` com
`details.issues` e `details.messages` (em português, para mostrar ao utilizador), não guarda nada e o estado não muda.

**OCR (`app/ocr/`).** Pré-processamento (correcção de perspectiva, ampliação, CLAHE) → Tesseract → parser por
rótulos (nome, número, nascimento, naturalidade, filiação, emissão, validade). Corrige confusões típicas (O/0, I/1),
valida datas e o formato do número, e a confiança global é a do campo obrigatório mais fraco (0 se faltar algum).
O motor é substituível (ex.: PaddleOCR) implementando `read(bytes) -> list[OcrLine]`.

**O que NÃO está validado (importante).** Os testes usam cartões sintéticos. O formato do número do BI
(`9 dígitos + 2 letras + 3 dígitos`), os rótulos e os limiares de qualidade são suposições de trabalho, nunca
testadas em BIs reais (antigo e novo) nem em câmaras de gama baixa. Antes de produção:
1. recolher amostras reais (com consentimento, ou com dados tapados) e ajustar `LABELS` e o formato do número;
2. medir a taxa de leitura correcta por campo e calibrar `DocumentQualityAnalyzer` e o limiar `ocr_confidence`;
3. manter `KYC_AUTO_REJECT=false` até lá: uma leitura errada com confiança alta não deve rejeitar uma pessoa real
   (passa a `REVIEW_REQUIRED` para análise humana).

## Especificação do SDK de captura (a construir)
O SDK corre a detecção em tempo real no telemóvel (orientação ao utilizador) mas **o servidor decide sempre**.
- Câmara traseira, enquadramento guiado com a proporção de cartão ID-1, captura automática quando estável.
- Feedback em tempo real com os mesmos códigos de `app/quality.py` (`BLURRY`, `TOO_DARK`, `GLARE`, ...).
- Enviar JPEG/PNG de pelo menos 1000 px no lado maior, sem compressão agressiva, para `POST /documents`.
- Em `422 IMAGE_QUALITY`, mostrar `details.messages` e repetir a captura.
- Sem campo de introdução manual do número do BI.

## Fase 3: biometria 100% local

Sem serviços de terceiros: tudo corre no seu servidor.

**Reconhecimento facial (`app/face/engine.py`, `matcher.py`).** dlib: detecção, 5 pontos faciais e embedding
de 128 dimensões. Compara o rosto do BI (documento rectificado; usa o maior rosto, ignora a imagem fantasma)
com a selfie (exige um só rosto). Distância → pontuação 0..1, com 0.6 (limiar de referência do dlib) = 0.5.
Licenças: o modelo de reconhecimento do dlib é de domínio público; o preditor de 68 pontos **não** é usado
porque foi treinado com dados de uso não comercial. Confirme as licenças antes de comercializar.

**Prova de vida activa (`app/face/liveness.py`).** O servidor sorteia a sequência (esquerda/direita e centro),
de uso único e com validade de 2 minutos. O cliente grava 6 a 40 fotogramas por ordem e envia-os. O servidor
verifica: a sequência de rotação da cabeça, que o rosto é o mesmo da selfie, e que os fotogramas não estão repetidos.
Os fotogramas ficam cifrados e são eliminados pela política de retenção. As direcções `left/right` referem-se à
imagem enviada, sem espelho; o SDK traduz para as instruções ao utilizador.

**Limites reais da prova de vida (leia).** Trava fotografias estáticas, ecrãs parados e repetição de gravações
antigas. **Não trava, por si só,** vídeo gerado em tempo real (deepfake) nem injecção por câmara virtual ou
dispositivo comprometido; isto é difícil de resolver sem grandes volumes de dados de ataque. Mitigações previstas:
revisão humana por amostragem, e atestação do dispositivo no SDK (Play Integrity / App Attest). Falha de
prova de vida vai sempre para `REVIEW_REQUIRED`, nunca rejeita automaticamente.

**Calibração pendente.** O mapeamento distância→pontuação, os limiares `KYC_FACE_MATCH_THRESHOLD` e
`KYC_LIVENESS_THRESHOLD`, o limiar de rotação (`turn_min`) e a tolerância de identidade nos fotogramas são valores
iniciais. As fotos de BI têm baixa resolução e marcas de segurança, o que aumenta a distância mesmo para a mesma
pessoa. Medir com dados reais (pessoas genuínas e tentativas de ataque) antes de produção, e ajustar as taxas
de falsa aceitação e falsa rejeição.

Em testes usam-se duas fotografias públicas de exemplo do OpenCV, descarregadas para `tests/.cache`
(fora do pacote). Se não houver rede, esses testes são ignorados.

## Fase 4: decisão e painel administrativo

**Motor de decisão** (`app/decision.py`, Fase 1) já decide `VERIFIED`, `REJECTED` ou `REVIEW_REQUIRED` com política versionada e
códigos de motivo; a Fase 4 acrescenta o circuito humano para os casos em revisão.

**Primeiro acesso.** Crie o primeiro administrador com a chave de arranque e depois abra `/panel/ui`:
```bash
curl -X POST localhost:8000/admin/staff -H "X-Admin-Key: $KYC_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"email":"voce@empresa.ao","name":"O Seu Nome","role":"admin","password":"uma-frase-longa-12+"}'
```
Os restantes utilizadores criam-se no painel (Equipa). Palavras-passe: mínimo 12 caracteres, guardadas com scrypt;
5 tentativas falhadas bloqueiam a conta 15 minutos; sessões de 8 h com token só em memória (recarregar a página termina a sessão).

| Perfil | Casos e dossiê | Ver imagens | Propor decisão | Confirmar/recusar | Auditoria | Equipa |
|---|---|---|---|---|---|---|
| Operador | sim | só casos em revisão | sim | não | não | não |
| Supervisor | sim | sim | sim | sim (nunca a própria) | sim | não |
| Auditor | sim | **nunca** | não | não | sim + integridade | não |
| Administrador | sim | sim | sim | sim (nunca a própria) | sim + integridade | sim |

**Regra dos quatro olhos.** Aprovar ou rejeitar um caso em revisão é uma *proposta* com justificação obrigatória
(mínimo 10 caracteres); só produz efeito quando **outra** pessoa, supervisor ou administrador, a confirma. Quem propõe nunca
confirma a própria proposta. A recusa exige motivo e mantém o caso em revisão. Uma aprovação manual nunca é
`official_verification` (fica `manual_review: true`), e o webhook ao cliente leva só códigos públicos, sem dados pessoais.

**Nova captura.** Qualquer operador pode pedir nova captura de um caso em revisão (sem segunda pessoa, porque não decide nada):
as imagens e resultados anteriores são apagados, propostas pendentes são canceladas, o estado volta a `DOCUMENTS` e o cliente recebe
o webhook `verification.recapture_requested`.

**Auditoria.** Ficam registados, com o autor: início e falha de sessão, consulta de cada dossiê, **cada imagem vista**, propostas,
confirmações, recusas, pedidos de nova captura e gestão da equipa. A cadeia de hashes verifica-se no painel (auditor e administrador).

**Interface (`app/panel_ui/`).** Lista com filtros por estado, instituição e pesquisa; dossiê com a *conferência de dados* (lido no
BI contra o resultado do registo, campo a campo), biometria, alertas da decisão automática, imagens a pedido, decisão humana e
histórico; fila de revisões; auditoria; equipa. CSP estrita (`default-src 'none'`, sem scripts nem estilos inline), todo o texto vindo da
API entra por `textContent`, e há teste com uma referência maliciosa a confirmar que nada é executado.

**Limites a conhecer antes de produção.**
- Os operadores vêem todas as instituições; falta âmbito por instituição se vierem a existir equipas separadas.
- Falta recuperação de palavra-passe esquecida (a alteração da própria palavra-passe existe no ecrã Conta).
- A interface foi testada em jsdom e nos modelos de dados, **não** em browsers reais nem com auditoria de acessibilidade
  (foco visível e contraste foram considerados, mas não medidos).
- O volume de dados reais (milhares de casos) não foi testado: a lista usa paginação por `limit`/`offset`, sem pesquisa indexada.

## Fase 5: endurecimento

**Segundo factor (TOTP) para operadores.** Obrigatório por defeito (`KYC_REQUIRE_MFA`). Implementado com a biblioteca padrão (RFC 6238, testado
com os vectores oficiais), compatível com qualquer app de autenticação. Quem não o tem activo só acede ao ecrã Conta até o registar;
o segredo guarda-se cifrado; cada código só vale uma vez; 8 códigos de recuperação de uso único; 5 falhas bloqueiam a conta;
um administrador pode repor o 2FA de outra pessoa (nunca o seu), o que revoga as sessões dessa pessoa.

**Contenção de incidentes.** Por instituição: rodar a API key (a antiga morre de imediato), suspender e reactivar.
Por operador: desactivar (revoga sessões). Guia completo em `docs/incident-response.md`.

**Dados.** Eliminação a pedido (`DELETE /v1/verifications/{id}/data`), retenção automática periódica, limpeza de sessões expiradas.

**Defesas novas.** Webhooks só `https` e nunca para redes privadas (SSRF, verificado na criação e no envio); imagens-bomba recusadas
pelo cabeçalho antes de descodificar (40 MP); limites de tamanho por ficheiro, por fotograma e por pedido; cabeçalhos de segurança e
`X-Request-ID` em todas as respostas; logs de acesso sem dados pessoais; auditoria serializada por cadeia em PostgreSQL.

**Documentos.** `docs/incident-response.md` (resposta a incidentes), `docs/operations.md` (produção, cópias, retenção, monitorização, chaves),
`docs/security-review.md` (o que está tratado e testado, e o que continua em aberto). CI em `.github/workflows/ci.yml`.

**O que continua por fazer e é decisivo:** teste de intrusão externo, calibração com dados reais com taxas de erro medidas,
testes de carga e de recuperação em PostgreSQL, chave mestra num KMS/HSM, e o parecer jurídico sobre alojamento e retenção. A lista completa está em `docs/security-review.md`.

### Rotação da chave mestra
```bash
python -m app.rekey generate-key                 # 1. nova chave (guarde-a no cofre)
# 2. KYC_MASTER_KEY=<nova>  KYC_MASTER_KEY_PREVIOUS=<antiga>  e reiniciar (tudo continua legível)
python -m app.rekey status                       # 3. quantos itens ainda estão na chave antiga
python -m app.rekey rekey --dry-run              # 4. ensaio
python -m app.rekey rekey                        # 5. recifra (atómico, idempotente, retomável)
python -m app.rekey status                       # 6. 0 pendentes e 0 falhas: retirar KYC_MASTER_KEY_PREVIOUS
```
Recifra imagens, segredos de webhook e segredos 2FA. Testado: depois da recifragem, a chave antiga sozinha já não decifra nada.
Não protege cópias de segurança antigas nem dados já exfiltrados (ver `docs/operations.md`).

### Base de dados: PostgreSQL e migrações
- Toda a suite corre também contra **PostgreSQL real** (`KYC_TEST_PG=1`), um schema por teste, e há testes só de PostgreSQL para concorrência.
- Esses testes apanharam um **bug real**: dois pedidos simultâneos com a mesma `Idempotency-Key` faziam um deles falhar com erro 500.
  Corrigido (o perdedor devolve o caso do vencedor).
- Esquema gerido por **Alembic** (`migrations/`). Em produção: `KYC_AUTO_CREATE_TABLES=false` e `alembic upgrade head` antes de arrancar;
  o serviço recusa arrancar com o esquema desactualizado. Um teste falha se os modelos e as migrações divergirem.
- Índices para a listagem do painel e para a cadeia de auditoria por instituição.
