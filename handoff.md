# Handoff do Projeto

## 1. Visão Geral
- **Propósito**: **Kloud** é uma plataforma SaaS de armazenamento de objetos em nuvem compatível com a API Amazon S3, com multi-tenancy por organizações/equipes (RBAC), cobrança híbrida em BRL, gateway Pix/Cartão, domínios personalizados com DNS/ACME, hospedagem estática, migrador S3/R2/MinIO e Console Web embutido em pt-BR (tema padrão `#111111` obsidian carbon & mineral teal).
- **Stack e bibliotecas críticas** (`go.mod`):
  - **Linguagem/Runtime**: Go `1.26.0` (binário único com frontend embutido via `go:embed`).
  - **Banco de dados**: PostgreSQL `19` (`postgres:19-alpine`) via `github.com/jackc/pgx/v5` (`v5.7.2`).
  - **S3 / Cloud SDK**: `github.com/aws/aws-sdk-go-v2` (`service/s3`, `config`, `credentials`, `smithy-go`).
  - **Auth / Crypto / TLS**: `github.com/coreos/go-oidc/v3`, `golang.org/x/oauth2`, `golang.org/x/crypto` (`bcrypt`, `acme/autocert`, AES-256-GCM / TOTP em `internal/crypto`).
  - **Compressão**: `github.com/klauspost/compress` (`zstd`).
  - **IDs**: `github.com/google/uuid`.
  - **Frontend**: Vanilla HTML/CSS/JS sem bundler em `web/static/`, embutido por `web/embed.go`.
- **Arquitetura em alto nível**: Dois servidores HTTP iniciados em `cmd/kloud/main.go`: API S3 (`KLOUD_S3_ADDR`, padrão `:9000`) e Console Web + REST API + webhooks de pagamento + `/metrics` + `/web/` + `/s/` (`KLOUD_CONSOLE_ADDR`, padrão `:9001`), além de modo CLI administrativo (`kloud admin <cmd>`). Workers em background: lifecycle/GC/scrub (`internal/lifecycle`), eventos webhook (`internal/events`), replicação local/remota (`internal/replication`), metering/cobrança (`internal/billing`) e migrador assíncrono (`internal/migrator`).
- **Árvore resumida**:
  - `cmd/kloud/`: `main.go` (bootstrap, servers, ACME, graceful shutdown), `admin.go` (CLI admin).
  - `internal/config/`: carregamento e validação de variáveis de ambiente (`config.go`).
  - `internal/db/`: `db.go` (`Connect`, `Migrate` com `pg_advisory_lock`) e `migrations/001..008_*.sql`.
  - `internal/model/`: structs e constantes centrais (`model.go`).
  - `internal/repo/`: acesso SQL PostgreSQL (`users`, `orgs`, `buckets`, `objects`, `multipart`, `audit`, `shares`, `replication`, `domains`, `billing`, `payments`, `migrations`).
  - `internal/service/`: `storage_service.go` (regras de negócio, RBAC, cotas, presign, dedup, SSE, rotação de chave mestra) e `domains.go` (DNS TXT/CNAME, validação de reserva).
  - `internal/s3auth/`: `sigv4.go`, `chunked.go` (`AWSChunkedReader`), `post_policy.go`.
  - `internal/s3api/`: roteador S3, handlers de buckets, objetos, multipart, Object Lock, Presigned POST, static website, domínios customizados, erros XML.
  - `internal/storage/`: `local.go` (filesystem local + multipart), `encryption.go` (`ChunkedDecryptReader`/AES-256-GCM), `compression.go` (`zstdReadSeekCloser`), `thumbnail.go`.
  - `internal/console/`: `server.go` (rotas, CSRF, auth cookie/Bearer OIDC), `oidc.go` (PKCE, Tifaages, JWT Bearer), `handlers_*.go`.
  - `internal/billing/`, `internal/payments/`, `internal/mailer/`, `internal/migrator/`, `internal/replication/`, `internal/lifecycle/`, `internal/events/`, `internal/metrics/`, `internal/policy/`, `internal/netutil/`, `internal/ratelimit/`, `internal/crypto/`.
  - `web/`: `embed.go` e `static/{index.html,styles.css,api.js,utils.js,app.js,orgs.js,payments.js,migrations.js}`.
  - `deploy/grafana-dashboard.json`, `.github/workflows/ci.yml`, `Dockerfile`, `docker-compose.yml`, `Makefile`, `.env.example`, `README.md`.

## 2. Estado Atual e Git
- **Branch atual**: `main` em `7bb2ac3` (alinhada com `origin/main`). Branches de feature (`fix/round2-security-audit` e `fix/round3-security-audit`) foram mergeadas e deletadas localmente e no remoto.
- **Últimos 15 commits**:
  - `7bb2ac3` — Merge pull request #2 (`fix/round3-security-audit`)
  - `e4dc968` — `fix(migrator): mark job canceled when canceled during startup`
  - `74bd81e` — `fix(security): remediate round 3 audit vulnerabilities and bugs`
  - `4b383c6` — Merge pull request #1 (`fix/round2-security-audit`)
  - `3eec194` — `fix(security): remediate round-2 audit findings, regressions, and bugs`
  - `2e19dee` — `fix(security): remediate all 27 audit vulnerabilities and add regression tests`
  - `cca38b7` — `feat(auth): integrate Tifaages OIDC with PKCE, exclusive mode, and Bearer JWT validation`
  - `bc6de48` — `feat: add self-service auth, payment gateway, org RBAC/billing, and bucket migrator`
  - `866c30c` — `feat: implement per-bucket custom domains with DNS verification and dynamic ACME TLS`
  - `a572964` — `feat: implement BRL billing, usage metering, invoicing, and console UI`
  - `d20f02b` — `style: introduce #111111 obsidian carbon & mineral teal default theme`
  - `a3925f9` — `fix(ci): upgrade GitHub Actions to support SHA-256 repo checkout`
  - `c1484ef` — `chore: upgrade PostgreSQL target to 19 (postgres:19-alpine)`
  - `ebfc7e8` — `feat: add Object Lock, UploadPartCopy, Presigned POST, static hosting, 2FA/OIDC, zstd/dedup, scrub, webhooks, replication, shares, CLI, TLS/ACME, CI, Grafana, and console UI upgrades`
  - `1d859c1` — `feat: add SSE-S3, chunk sig verification, tagging, policies, CORS, quotas, lifecycle/GC, Prometheus metrics, audit logs, and console UX improvements`
- **Alterações não commitadas**: `working tree clean` antes da criação deste arquivo; apenas `handoff.md` será criado como arquivo novo não rastreado na raiz.
- **Build, lint e testes (estado real verificado)**:
  - **GitHub Actions CI em `main`** (run `53086039784`, commit `7bb2ac3`): **success** (concluído em `2027-01-01T04:04:50Z`).
  - **PR #2 CI** (run `53085380001`, commit `e4dc968`): `Vet & Race Tests (PostgreSQL 19)` **pass** (`2m39s`) e `Build & Publish Docker Image` **pass** (`54s`). (Run anterior `53084738826` falhou por race de cancelamento no migrador, corrigido em `e4dc968`.)
  - **Verificação local na Rodada 3** (`postgres:19-alpine`): `node --check web/static/*.js`, `go vet ./...`, `go test -p 1 -race ./...` (todos os pacotes, incluindo `security_test.go` em `s3api` e `console`), `go test -v -count=3 -race ./internal/migrator` e `go build ./cmd/kloud` passaram 100%.

## 3. O que Já Foi Feito
- **Core S3 API & Auth** (`internal/s3api/`, `internal/s3auth/`, `internal/policy/`, `internal/service/storage_service.go`):
  - Operações de buckets, objetos, versionamento, multipart (`UploadPart`, `UploadPartCopy`, `Complete`, `Abort`), `CopyObject`, Presigned URLs, Presigned POST (`post_object.go`), SigV4 (`sigv4.go`), `AWSChunkedReader` (`chunked.go`), policies IAM JSON, CORS, tagging, lifecycle, Object Lock (`GOVERNANCE`/`COMPLIANCE` + Legal Hold).
  - Escopo de `access_keys` por bucket, prefixo, permissão (`read`/`write`/`readwrite`), expiração e `org_id`.
- **Banco de Dados & Migrations embutidas** (`internal/db/db.go`, `internal/db/migrations/001..008`):
  - `schema_migrations` gerenciada sob `pg_advisory_lock`.
  - 23 tabelas criadas: `users`, `access_keys`, `sessions`, `buckets`, `objects`, `multipart_uploads`, `multipart_parts` (`001`); `audit_logs` (`002`); `share_links`, `replication_rules` (`003`); `billing_plans`, `billing_accounts`, `usage_daily`, `billing_invoices`, `billing_credit_ledger`, `billing_webhooks` (`004`); `bucket_domains` (`005`); `auth_tokens`, `organizations`, `organization_members`, `organization_invites`, `payment_transactions`, `bucket_migrations` (`006`); colunas/índices OIDC Tifaages (`007`); hardening de FKs e índice único parcial em `bucket_domains` (`008`).
- **Armazenamento Local Avançado** (`internal/storage/`):
  - `local.go` (chaves multipart únicas com UUID), `encryption.go` (SSE-S3 AES-256-GCM com DEK envelope por objeto e `ChunkedDecryptReader`), `compression.go` (`zstd` com `zstdReadSeekCloser`), deduplicação opcional (`KLOUD_DEDUP_ENABLED`, apenas objetos não criptografados), thumbnails JPEG (`thumbnail.go`, com proteção contra decompression bomb).
- **Workers & Observabilidade**:
  - `internal/lifecycle/{worker.go,scrub.go}`: expiração de objetos/versões, GC de blobs/tempfiles/sessões/`auth_tokens`/`organization_invites` expirados e scrub de integridade.
  - `internal/events/dispatcher.go`: webhooks de bucket com segredos criptografados no banco.
  - `internal/replication/worker.go`: replicação local (restrita à mesma org, com billing check/record) e remota S3.
  - `internal/metrics/metrics.go` + `deploy/grafana-dashboard.json`: endpoint `GET /metrics` protegido por sessão admin ou `Authorization: Bearer` (`KLOUD_METRICS_TOKEN`).
- **Cobrança BRL & Gateway de Pagamento**:
  - `internal/billing/{pricing.go,service.go,render.go}`, `internal/repo/billing.go`, `internal/console/handlers_billing.go`: planos (`free`, `pro`, `enterprise` etc. via seed), metering em buffer + flush resiliente a orgs deletadas, snapshots, faturas HTML/CSV, créditos, inadimplência/suspensão (`402`),webhooks HMAC e mudança de plano com guards (`ErrPlanChangeBlocked`).
  - `internal/payments/{provider.go,service.go,simulated.go,asaas.go,stripe.go}`, `internal/console/handlers_payments.go`: Pix/Cartão, webhook `POST /api/v1/webhooks/payments/{provider}` autenticado por assinatura, liquidação de fatura antes de atualizar tx (`retry healing`), reabertura de fatura em reembolso (`ReopenRefundedInvoice`), expiração BRT no Asaas e `payment_intent_data[metadata][invoice_id]` + `amount_refunded` no Stripe.
- **Domínios Personalizados & Static Website**:
  - `internal/service/domains.go`, `internal/repo/domains.go`, `internal/s3api/{custom_domain_handlers.go,website_handlers.go}`, `internal/console/handlers_domains.go`: verificação DNS TXT/CNAME, despejo transacional de claims não verificados na verificação, `force_https` confiando apenas em `KLOUD_TRUSTED_PROXIES`, fallback SPA, `nosniff`, CSP `sandbox` em `/web/{bucket}/{path...}` e ACME dinâmico opcional (`KLOUD_ACME_AUTO_CUSTOM_DOMAINS`).
- **Plataforma SaaS, IAM/OIDC & Migrador**:
  - Self-service e mailer (`internal/console/handlers_selfservice.go`, `internal/mailer/{mailer.go,templates.go}`): cadastro, verificação de e-mail, reset/troca de senha, drivers `log`/`smtp`/`resend`.
  - Organizações e RBAC (`internal/console/handlers_orgs.go`, `internal/repo/orgs.go`): papéis `owner`, `admin`, `developer`, `billing`, `viewer`; convites por token com checagem de e-mail; proteção de orgs pessoais e do último `owner` sob lock transacional.
  - Migrador (`internal/migrator/worker.go`, `internal/console/handlers_migrations.go`): presets `s3`/`r2`/`minio`/`spaces`/`b2`/`custom`, `dry_run`, semáforo de concorrência (`4`), cancelamento limpo (inclusive durante startup/listagem), normalização de `destKey`, checagem de billing pós-upload.
  - OIDC / Tifaages (`internal/console/oidc.go`, `007_tifaages_oidc.sql`): Authorization Code + PKCE, cookie `kloud_oidc_state` criptografado, modo exclusivo (`KLOUD_OIDC_ONLY`), validação Bearer JWT (audience `api:<client_id>`), propagação real de `email_verified`, mapeamento admin (`KLOUD_OIDC_ADMIN_PERMISSION`), logout `end_session_endpoint`.
- **Console Web & CLI Admin**:
  - `web/static/`: SPA pt-BR em `#111111` obsidian carbon & mineral teal com explorador, preview/thumbnails, drawer de versões/Object Lock/tags/metadados, shares, domínios, replicação, webhooks, billing/pagamentos, orgs, migrador e painel admin.
  - `cmd/kloud/admin.go`: `reset-password`, `create-key`, `rotate-key`, `gc`, `lifecycle`, `scrub`, `verify-domain`, `billing-snapshot`, `billing-generate`, `test-email`, `export-config`.
- **3 Rodadas de Auditoria de Segurança e Bugs** (`2e19dee`, `3eec194` / PR #1, `74bd81e` + `e4dc968` / PR #2):
  - Hardening de CSRF, CSP, SSRF (privados, IPv6 com zona, NAT64), rate limiters com eviction que preserva chaves bloqueadas, limite `72 bytes` para `bcrypt`, revogação de sessões em troca/reset/desativação, `CanReadBucketMemberCtx` nos 8 endpoints de leitura do console, `AuthorizeS3ActionWithKey` fail-closed, WORM atômico + ordenação de locks dedup, fix do data race em `zstdReadSeekCloser.Seek`, fix da race de cancelamento no migrador e suítes de regressão em `internal/s3api/security_test.go` e `internal/console/security_test.go`.
- **Parcial / pendente apenas de validação em ambiente real (sem código incompleto no repositório)**:
  - Fluxo live com Tifaages (`https://auth.kukert.com`) `[não verificado]`.
  - Webhooks e cobranças live em Asaas/Stripe e entrega real SMTP/Resend `[não verificado]`.
  - Emissão real de certificados Let's Encrypt ACME sobre DNS público (`KLOUD_ACME_AUTO_CUSTOM_DOMAINS`) `[não verificado]`.
  - Importação e alertas no Grafana com `deploy/grafana-dashboard.json` `[não verificado]`.

## 4. Decisões Técnicas e Restrições
- **Modelo CDN para domínios personalizados e static websites**: por decisão explícita do usuário, buckets privados com domínio personalizado verificado ou static website continuam publicamente legíveis via host customizado/`website_domain` (respeitando `Deny` explícito em bucket policy e com `X-Content-Type-Options: nosniff`). Já os endpoints de leitura da Console API exigem associação via `CanReadBucketMemberCtx`.
- **Ordem obrigatória de advisory locks em `internal/repo/objects.go`**: sempre adquirir `pg_advisory_xact_lock` de `bucketID:key` **antes** dos locks `dedup:<sha256>:<comp>` ordenados lexicograficamente (evita deadlock entre gravações, retenção e deleção).
- **Isolamento por organização & preservação de billing**:
  - `access_keys.org_id` usa `ON DELETE CASCADE` (nunca `SET NULL`).
  - `user_id` em `billing_accounts`, `usage_daily`, `billing_invoices` e `billing_credit_ledger` usa `ON DELETE SET NULL` para preservar histórico de equipes após saída/exclusão do fundador.
  - Mutações em `organization_members` bloqueiam `is_personal = true` (`ErrPersonalOrgProtected`) e serializam remoção/rebaixamento de `owner` (`ErrLastOrgOwner`).
  - Replicação local é permitida apenas entre buckets da mesma organização (`BillingOrgID()`).
- **Fail-closed de segurança**:
  - Em URLs públicas `https://`, `KLOUD_ALLOW_INSECURE_DEFAULTS` assume `false` e bloqueia startup com chave de criptografia padrão ou `KLOUD_PAYMENT_PROVIDER=simulated`.
  - `AuthorizeS3ActionWithKey` nega acesso para não-admin quando `ak.OrgID == nil || *ak.OrgID == uuid.Nil`.
  - `internal/netutil/ssrf.go` bloqueia alvos privados, loopback, link-local, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) e zonas IPv6, salvo `KLOUD_ALLOW_PRIVATE_NETWORK_TARGETS=true`.
  - `bcrypt` tem validação explícita `<= 72 bytes` (`400 BadRequest` / erro CLI).
- **PostgreSQL 19 & GitHub SHA-256**: imagem alvo é `postgres:19-alpine` com volume em `/var/lib/postgresql` (não `/var/lib/postgresql/data`). CI usa `actions/checkout@v7` e `actions/setup-go@v7` para suportar repositório SHA-256.
- **Abordagens tentadas e descartadas**:
  - `FindReusableBlob` fora da transação (race condition de GC/dedup) → movido para dentro da tx sob advisory lock.
  - `zstd.Decoder.Reset(z.underlying)` no seek reverso → causava *data race* com goroutine interna de `klauspost/compress/zstd` lendo `ChunkedDecryptReader`; substituído por `z.dec.Close()` + `zstd.NewReader`.
  - Constraint `UNIQUE(domain)` global em `bucket_domains` → permitia *domain squatting* não verificado; substituído por índice único parcial `WHERE is_verified = true`.
  - `GetJob(ctx, jobID)` com contexto cancelável em `migrator.runJob` → deixava job preso em `pending` no cancelamento imediato; substituído por `context.Background()` + checagem explícita de `ctx.Err()`.
  - `go test ./...` sem `-p 1` → pacotes de integração executam `TRUNCATE` nas mesmas tabelas do PostgreSQL e colidem em paralelo.
- **Convenções**: mensagens de UI/erros em pt-BR; roteamento stdlib Go `net/http` (`METHOD /path/{param}`); migrations SQL embutidas e idempotentes (`NNN_descricao.sql`); frontend sem bundler (JS puro com `node --check`); testes de segurança centralizados em `internal/s3api/security_test.go` e `internal/console/security_test.go`.

## 5. Ambiente e Comandos Essenciais
- **Dependências**: `go mod download`
- **Banco local (dev/test)**: `docker compose up -d postgres` (usa `postgres:19-alpine`, porta `5432`)
- **Executar em dev**: `make run` (ou `go run ./cmd/kloud`; carrega variáveis do ambiente)
- **Build**: `make build` (gera `bin/kloud`) ou `docker compose up --build -d`
- **Lint / verificação de sintaxe**:
  - `for f in web/static/*.js; do node --check "$f"; done`
  - `go vet ./...`
- **Testes**:
  - Unitários (sem DB): `make test` (`go test -race -v ./...`)
  - Completos com PostgreSQL 19 (obrigatório `-p 1`): `TEST_DATABASE_URL="postgres://<user>:<pass>@127.0.0.1:5432/kloud?sslmode=disable" go test -p 1 -race ./...` (ou `make test-integration`)
- **Migrations e Seeds**: automáticos na inicialização (`db.Migrate`, `billingSvc.Seed` e `svc.Bootstrap` quando `users` está vazia).
- **CLI admin**: `kloud admin <reset-password|create-key|rotate-key|gc|lifecycle|scrub|verify-domain|billing-snapshot|billing-generate|test-email|export-config>`
- **Variáveis de ambiente (apenas nomes — ver `.env.example` e `internal/config/config.go`)**:
  - **Servidores & URLs**: `KLOUD_S3_ADDR`, `KLOUD_CONSOLE_ADDR`, `KLOUD_S3_PUBLIC_URL`, `KLOUD_CONSOLE_PUBLIC_URL`, `KLOUD_S3_DOMAIN`, `KLOUD_WEBSITE_DOMAIN`, `KLOUD_REGION`, `KLOUD_S3_PORT`, `KLOUD_CONSOLE_PORT`.
  - **Banco & Storage**: `POSTGRES_PASSWORD`, `KLOUD_DATABASE_URL`, `KLOUD_DATA_DIR`, `KLOUD_MAX_UPLOAD_SIZE`, `KLOUD_DEFAULT_SSE`, `KLOUD_DEFAULT_COMPRESSION`, `KLOUD_DEDUP_ENABLED`.
  - **Segurança, TLS & Rate limit**: `KLOUD_ENCRYPTION_KEY`, `KLOUD_COOKIE_SECURE`, `KLOUD_CORS_ALLOWED_ORIGINS`, `KLOUD_TRUSTED_PROXIES`, `KLOUD_TLS_CERT`, `KLOUD_TLS_KEY`, `KLOUD_ACME_DOMAINS`, `KLOUD_ACME_CACHE_DIR`, `KLOUD_ACME_EMAIL`, `KLOUD_LOGIN_MAX_ATTEMPTS`, `KLOUD_LOGIN_WINDOW`, `KLOUD_S3_RATE_LIMIT_RPS`, `KLOUD_S3_RATE_LIMIT_BURST`, `KLOUD_METRICS_ENABLED`, `KLOUD_METRICS_TOKEN`, `KLOUD_ALLOW_PRIVATE_NETWORK_TARGETS`, `KLOUD_ALLOW_INSECURE_DEFAULTS`.
  - **Bootstrap Admin**: `KLOUD_ROOT_USER`, `KLOUD_ROOT_EMAIL`, `KLOUD_ROOT_PASSWORD`, `KLOUD_ROOT_ACCESS_KEY`, `KLOUD_ROOT_SECRET_KEY`.
  - **Workers**: `KLOUD_LIFECYCLE_INTERVAL`, `KLOUD_GC_INTERVAL`, `KLOUD_GC_GRACE_PERIOD`, `KLOUD_SCRUB_INTERVAL`, `KLOUD_AUDIT_RETENTION_DAYS`.
  - **OIDC / Tifaages**: `KLOUD_OIDC_ISSUER`, `KLOUD_OIDC_CLIENT_ID`, `KLOUD_OIDC_CLIENT_SECRET`, `KLOUD_OIDC_REDIRECT_URL`, `KLOUD_OIDC_POST_LOGOUT_URL`, `KLOUD_OIDC_PROVIDER_NAME`, `KLOUD_OIDC_ONLY`, `KLOUD_OIDC_ADMIN_PERMISSION`, `KLOUD_OIDC_AUDIENCE`, `KLOUD_OIDC_SESSION_TTL`.
  - **Cobrança & Domínios**: `KLOUD_BILLING_CURRENCY`, `KLOUD_BILLING_DUE_DAYS`, `KLOUD_USAGE_SNAPSHOT_INTERVAL`, `KLOUD_BILLING_CHECK_INTERVAL`, `KLOUD_BILLING_WEBHOOK_URL`, `KLOUD_BILLING_WEBHOOK_SECRET`, `KLOUD_CUSTOM_DOMAIN_CNAME_TARGET`, `KLOUD_ACME_AUTO_CUSTOM_DOMAINS`.
  - **Self-service & Mailer**: `KLOUD_SIGNUP_ENABLED`, `KLOUD_REQUIRE_EMAIL_VERIFICATION`, `KLOUD_MAIL_DRIVER`, `KLOUD_MAIL_FROM`, `KLOUD_SMTP_HOST`, `KLOUD_SMTP_PORT`, `KLOUD_SMTP_USER`, `KLOUD_SMTP_PASS`, `KLOUD_SMTP_TLS`, `KLOUD_RESEND_API_KEY`, `KLOUD_RESEND_BASE_URL`.
  - **Pagamentos**: `KLOUD_PAYMENT_PROVIDER`, `KLOUD_PAYMENT_WEBHOOK_SECRET`, `KLOUD_ASAAS_API_KEY`, `KLOUD_ASAAS_BASE_URL`, `KLOUD_ASAAS_WEBHOOK_SECRET`, `KLOUD_STRIPE_SECRET_KEY`, `KLOUD_STRIPE_BASE_URL`, `KLOUD_STRIPE_WEBHOOK_SECRET`, `KLOUD_PIX_MERCHANT_KEY`, `KLOUD_PIX_MERCHANT_NAME`, `KLOUD_PIX_MERCHANT_CITY`.
  - **CI / Testes**: `TEST_DATABASE_URL`, `GITHUB_TOKEN`.
- **Serviços externos**: PostgreSQL 19, Docker/GHCR (`ghcr.io`), Tifaages OIDC (`auth.kukert.com`), SMTP ou Resend, Asaas ou Stripe, DNS público + Let's Encrypt ACME.

## 6. Problemas Conhecidos e Pontos de Atenção
- **Bugs abertos**: nenhum bug conhecido nos testes ou no CI após o merge do PR #2 (`7bb2ac3`).
- **Armadilhas ("gotchas")**:
  - **Execução de testes com DB**: sempre usar `-p 1`; rodar pacotes em paralelo quebra por `TRUNCATE ... CASCADE` compartilhado.
  - **Volume PostgreSQL 19**: montar em `/var/lib/postgresql` (já ajustado em `docker-compose.yml`).
  - **Modo OIDC exclusivo**: quando `KLOUD_OIDC_ISSUER`, `KLOUD_OIDC_CLIENT_ID` e `KLOUD_OIDC_CLIENT_SECRET` estão definidos, `KLOUD_OIDC_ONLY` assume `true` por padrão, desativando login local e self-service.
  - **HTTPS & defaults inseguros**: com URLs públicas `https://`, o boot falha se `KLOUD_ENCRYPTION_KEY` for a chave padrão ou `KLOUD_PAYMENT_PROVIDER=simulated`, a menos que `KLOUD_ALLOW_INSECURE_DEFAULTS=true`.
  - **Proteção SSRF em dev**: `KLOUD_ALLOW_PRIVATE_NETWORK_TARGETS` é `false` por padrão; endpoints locais de MinIO/webhooks/migração serão bloqueados sem `true`.
  - **Exclusão de usuário fundador**: `buckets.owner_id` e `organizations.owner_user_id` têm `ON DELETE RESTRICT`; ambos precisam ser transferidos para outro usuário antes de deletar o antigo owner (embora `billing_*` já preserve histórico via `ON DELETE SET NULL`).
  - **Limite `bcrypt`**: senhas > 72 bytes retornam `400` (intencional).
  - **Storage de instância única**: `internal/storage/local.go` armazena blobs apenas em disco local (`KLOUD_DATA_DIR`), sem backend distribuído/multi-nó implementado.
  - **Tempo da suíte `-race`**: `internal/console` leva ~2m30s com `-race` devido ao `bcrypt` nos testes de auth/segurança.

## 7. Próximos Passos (em ordem de prioridade)
1. **(Tarefa imediata)** Validar integração OIDC real contra o Tifaages (`https://auth.kukert.com`) em staging/produção `[não verificado]`: conferir `KLOUD_OIDC_REDIRECT_URL`, `KLOUD_OIDC_POST_LOGOUT_URL`, claim `KLOUD_OIDC_ADMIN_PERMISSION`, Bearer JWT com audience `api:<client_id>` e fluxo de logout `end_session_endpoint`. Arquivos: `internal/console/oidc.go`, `internal/config/config.go`, `.env.example`. **Critério**: login, promoção admin, API Bearer e logout validados ponta a ponta.
2. Validar gateway de pagamento real (Asaas Pix/Cartão e/ou Stripe Checkout + webhooks de confirmação e reembolso) e envio transacional real (SMTP ou Resend via `kloud admin test-email --to ...`) `[não verificado]`. Arquivos: `internal/payments/{asaas.go,stripe.go,service.go}`, `internal/mailer/mailer.go`. **Critério**: fatura baixada automaticamente por webhook real e reaberta em reembolso; e-mails entregues.
3. Validar emissão ACME dinâmica em DNS público para domínio personalizado (`KLOUD_ACME_AUTO_CUSTOM_DOMAINS=true`) e importar/validar `deploy/grafana-dashboard.json` com scrape autenticado em `/metrics` `[não verificado]`. Arquivos: `cmd/kloud/main.go`, `internal/service/domains.go`, `deploy/grafana-dashboard.json`. **Critério**: HTTPS válido emitido para domínio de teste e métricas exibidas no Grafana.
4. Decidir se `handoff.md` permanece no repositório ou vai para `.gitignore` e implementar (se desejado pelo usuário) endpoint/UI de transferência de ownership de organização (atualizando `organizations.owner_user_id` e `buckets.owner_id` atomicamente) e estratégia documentada de backup/restore de PostgreSQL 19 + `KLOUD_DATA_DIR`.

## 8. Instruções de Retomada
- **Arquivos para ler primeiro**:
  1. `handoff.md` (este documento)
  2. `internal/config/config.go`
  3. `cmd/kloud/main.go`
  4. `internal/model/model.go`
  5. `internal/service/storage_service.go`
  6. `internal/console/server.go` e `internal/s3api/router.go`
  7. `internal/db/migrations/008_round3_security_fixes.sql`
- **Não alterar ou refatorar sem pedido explícito**:
  - Modelo CDN de domínios personalizados e static websites (manter leitura pública + respeito a `Deny` e `nosniff`, e manter `CanReadBucketMemberCtx` na Console API).
  - Ordem de advisory locks em `internal/repo/objects.go` (`bucketID:key` → `dedup:<sha>:<comp>`).
  - Versão PostgreSQL `19` / volume `/var/lib/postgresql` e Actions `v7` em `.github/workflows/ci.yml`.
  - Migrations já aplicadas (`001`–`008`): criar sempre nova migration `009_*.sql` para mudanças de schema.
  - Paleta padrão `#111111` obsidian carbon & mineral teal e ausência de bundler/framework JS no frontend (`web/static/`).
  - Compatibilidade S3 SigV4, Presigned URLs/POST e `AWSChunkedReader`.
