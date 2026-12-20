# Operação em produção

## Antes de ligar
- **TLS** terminado num proxy ou balanceador; só HTTPS chega ao exterior.
- **Limites no proxy:** tamanho máximo do corpo (o serviço só pode medir `Content-Length`; pedidos em chunks têm de ser
  limitados pelo proxy), tempo máximo de pedido, e limitação de pedidos por IP para `/panel/login` e `/panel/login/mfa`.
- **Segredos** (`KYC_MASTER_KEY`, `KYC_ADMIN_KEY`) vêm de um gestor de segredos, nunca do repositório nem de imagens Docker.
- **Base de dados PostgreSQL** (não SQLite) com acesso só pela rede privada. Use `KYC_AUTO_CREATE_TABLES=false`: o esquema
  gere-se com migrações (Alembic) e o serviço **recusa arrancar** se a base não estiver na versão que o código espera.
  Instalação ou actualização: `KYC_DATABASE_URL=... alembic upgrade head` **antes** de arrancar a nova versão do serviço.
  Alterar um modelo exige uma migração nova (`alembic revision --autogenerate -m "..."`, rever o ficheiro gerado); um teste
  falha se os modelos e as migrações divergirem. Faça cópia de segurança antes de migrar e ensaie primeiro numa cópia.
  Migrações destrutivas (apagar colunas) devem fazer-se em duas versões: primeiro o código deixa de usar a coluna, depois sai.
- **Rede de saída (egress):** permitir só o necessário e **bloquear redes privadas e o endereço de metadados da cloud**.
  É a defesa em profundidade contra SSRF, além da validação feita pelo serviço.
- **Isolar o processamento de imagens:** o OpenCV, o dlib e o Tesseract descodificam ficheiros enviados por terceiros.
  Corra-os com utilizador sem privilégios, limites de memória e CPU (contentor com `--memory`, `--cpus`, sistema de ficheiros
  só de leitura) e, idealmente, num processo separado da API.
- **MFA obrigatório** (`KYC_REQUIRE_MFA=true`, é o predefinido). Crie o primeiro administrador e active o 2FA antes de convidar mais pessoas.
- O `Strict-Transport-Security` é enviado sempre; só o servir por HTTPS.

## Variáveis de ambiente
Ver `.env.example`. As que afectam a segurança: `KYC_REQUIRE_MFA`, `KYC_WEBHOOK_SSRF_GUARD`, `KYC_RETENTION_DAYS`,
`KYC_RETENTION_INTERVAL_MINUTES`, `KYC_MASTER_KEY_PREVIOUS` (só durante a rotação), `KYC_AUTO_REJECT` (manter `false` até calibrar o OCR), `KYC_SESSION_TTL_HOURS`.

## Cópias de segurança e recuperação
- **Base de dados:** cópias automáticas com recuperação a um ponto no tempo (PITR), guardadas fora do servidor.
- **Imagens cifradas:** copie a pasta/bucket de imagens também. **Sem a chave mestra as cópias são ilegíveis** e, com ela, são
  legíveis: guarde a chave mestra num cofre diferente do das cópias, com acesso restrito e registado.
- **Teste a recuperação** pelo menos de 3 em 3 meses numa máquina limpa: repor base de dados + imagens + chave, abrir uma
  verificação antiga e verificar `GET /admin/audit/verify`. Uma cópia nunca testada não conta.
- A eliminação por retenção também tem de chegar às cópias: defina quanto tempo as cópias guardam imagens já eliminadas e escreva-o na política.

## Retenção e eliminação
- A cada `KYC_RETENTION_INTERVAL_MINUTES` (por defeito 60) corre a limpeza: apaga imagens com mais de `KYC_RETENTION_DAYS` dias
  (excepto casos em verificação ou em revisão) e sessões/desafios expirados. Também pode forçar: `POST /admin/retention/run`.
- Os clientes podem pedir eliminação imediata: `DELETE /v1/verifications/{id}/data`. Ficam estado, decisão e metadados, sem dados pessoais.
- Defina com o advogado o prazo de retenção adequado a cada finalidade (a lei não é interpretada neste projecto).

## Monitorização
Cada pedido gera uma linha de log `kyc.access` com método, caminho, estado, duração e `X-Request-ID` (sem dados pessoais nem corpos).
Alertas sugeridos:
- subida de `staff_login_failed` / `staff_mfa_failed` (adivinhação de palavras-passe ou códigos);
- `asset_viewed` fora de horas ou em volume anormal por uma pessoa;
- `webhook_blocked` (alguém configurou um destino interno);
- percentagem de `REVIEW_REQUIRED` a subir de repente (falha de um motor, ou ataque);
- uma tarefa agendada, por exemplo de hora a hora, a chamar `GET /admin/audit/verify` e a alertar se `intact` for `false`.

## Rotação de chaves
- **API keys de instituições e `KYC_ADMIN_KEY`:** `POST /admin/tenants/{id}/rotate-key`; mudar a variável e reiniciar.
- **Chave mestra: procedimento em 6 passos** (`python -m app.rekey`). Durante a transição o sistema aceita a chave nova e as
  anteriores, por isso nada deixa de ler-se e não há paragem.
  1. `python -m app.rekey generate-key` gera uma chave nova (guarde-a no cofre antes de a usar).
  2. Configure `KYC_MASTER_KEY=<nova>` e `KYC_MASTER_KEY_PREVIOUS=<antiga>` (várias anteriores separadas por vírgula) e reinicie.
     A partir daqui tudo o que se escreve usa a chave nova.
  3. `python -m app.rekey status` mostra quantos itens (imagens, segredos de webhook, segredos 2FA) ainda estão na chave antiga.
     Código de saída 1 se houver pendentes, 2 se houver falhas. Equivalente só de leitura: `GET /admin/keys/status`.
  4. `python -m app.rekey rekey --dry-run` faz o ensaio sem escrever.
  5. `python -m app.rekey rekey` recifra. É idempotente e retomável: se for interrompido, volta a correr e continua. Cada ficheiro é
     substituído de forma atómica, e uma falha num item não pára os restantes. Fica registado na auditoria (`master_key_rotation_run`).
  6. `python -m app.rekey status` tem de dar **0 pendentes e 0 falhas** («Seguro retirar as chaves anteriores: SIM»).
     Só então retire `KYC_MASTER_KEY_PREVIOUS` e reinicie.
  - Itens «em falta» (ficheiro apagado fora do sistema) são contados mas não bloqueiam. Qualquer «falha» (ficheiro corrompido ou cifrado
    com uma chave que já não tem) bloqueia a retirada das chaves antigas até ser investigada.
  - Corra a rotação fora das horas de ponta e com uma cópia de segurança recente. Para muitos milhares de imagens, prefira a linha
    de comandos ao endpoint de estado.
  - **O que a rotação NÃO resolve:** (a) as cópias de segurança antigas continuam cifradas com a chave antiga, por isso guarde-a
    enquanto precisar de as restaurar, ou defina quando essas cópias expiram; (b) se um atacante já copiou ficheiros e a chave
    antiga, a rotação não lhe retira os dados que já levou. Nesse caso, o que protege é apagar dados cedo (retenção curta)
    e conter o incidente (`incident-response.md`).
  - Rode a chave com regularidade (sugestão: anual) e **sempre** que alguém com acesso a ela sair da equipa.

## Escala
O limitador de pedidos e o limitador de desafios são **em memória, por processo**: com várias réplicas cada uma conta à parte.
Para escalar na horizontal é preciso Redis (ou equivalente) para limites e um único agendador de manutenção.
Em PostgreSQL, a auditoria serializa por cadeia com `pg_advisory_xact_lock`. Está testado com escritas concorrentes reais (8 processos em paralelo
mantêm a cadeia íntegra) e há um teste que prova que, sem o bloqueio, a cadeia bifurca.
**Limite conhecido:** a quota mensal é verificada antes de inserir, por isso pedidos simultâneos mesmo no limite podem ultrapassá-la por poucas unidades.
