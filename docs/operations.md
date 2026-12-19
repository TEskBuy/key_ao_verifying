# Operação em produção

## Antes de ligar
- **TLS** terminado num proxy ou balanceador; só HTTPS chega ao exterior.
- **Limites no proxy:** tamanho máximo do corpo (o serviço só pode medir `Content-Length`; pedidos em chunks têm de ser
  limitados pelo proxy), tempo máximo de pedido, e limitação de pedidos por IP para `/panel/login` e `/panel/login/mfa`.
- **Segredos** (`KYC_MASTER_KEY`, `KYC_ADMIN_KEY`) vêm de um gestor de segredos, nunca do repositório nem de imagens Docker.
- **Base de dados PostgreSQL** (não SQLite) com acesso só pela rede privada. As migrações ainda não existem (`create_all`
  só cria tabelas novas): adopte o Alembic antes de qualquer alteração de esquema em produção.
- **Rede de saída (egress):** permitir só o necessário e **bloquear redes privadas e o endereço de metadados da cloud**.
  É a defesa em profundidade contra SSRF, além da validação feita pelo serviço.
- **Isolar o processamento de imagens:** o OpenCV, o dlib e o Tesseract descodificam ficheiros enviados por terceiros.
  Corra-os com utilizador sem privilégios, limites de memória e CPU (contentor com `--memory`, `--cpus`, sistema de ficheiros
  só de leitura) e, idealmente, num processo separado da API.
- **MFA obrigatório** (`KYC_REQUIRE_MFA=true`, é o predefinido). Crie o primeiro administrador e active o 2FA antes de convidar mais pessoas.
- O `Strict-Transport-Security` é enviado sempre; só o servir por HTTPS.

## Variáveis de ambiente
Ver `.env.example`. As que afectam a segurança: `KYC_REQUIRE_MFA`, `KYC_WEBHOOK_SSRF_GUARD`, `KYC_RETENTION_DAYS`,
`KYC_RETENTION_INTERVAL_MINUTES`, `KYC_AUTO_REJECT` (manter `false` até calibrar o OCR), `KYC_SESSION_TTL_HOURS`.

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
- **Chave mestra: ainda NÃO existe procedimento automático.** As chaves por instituição derivam dela (HKDF), por isso mudá-la
  sem recifrar torna ilegíveis as imagens e os segredos de webhook existentes. Antes de produção implemente um script de
  recifragem (ler com a chave antiga, gravar com a nova) e teste-o; até lá, trate a chave mestra como imutável e guarde-a bem.
  Não é um risco menor: é a primeira coisa a resolver se pensar usar isto a sério.

## Escala
O limitador de pedidos e o limitador de desafios são **em memória, por processo**: com várias réplicas cada uma conta à parte.
Para escalar na horizontal é preciso Redis (ou equivalente) para limites e um único agendador de manutenção.
Em PostgreSQL, a auditoria serializa por cadeia com `pg_advisory_xact_lock` (implementado, **não testado** neste ambiente).
