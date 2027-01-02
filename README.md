# Kloud

Servidor de armazenamento de objetos em nuvem compatível com a **API Amazon S3**, escrito em **Go**, com metadados em **PostgreSQL 19**, armazenamento de blobs em **disco local** e **Painel Web embutido** em um único binário.

## Arquitetura

- **Listener S3 API (`:9000`)** — roteador HTTP próprio (sem `http.ServeMux`, preservando `//`, barra final e percent-encoding nas chaves S3). Suporta **Path-Style**, **Virtual-Hosted-Style** (`KLOUD_S3_DOMAIN`), **Static Website Hosting** (`KLOUD_WEBSITE_DOMAIN`) e **rate limiting por IP** (`503 SlowDown`).
- **Listener Console Web & API Admin (`:9001`)** — serve o SPA embutido via `//go:embed`, API JSON `/api/v1/...`, preview de sites estáticos (`/web/{bucket}/`), links curtos de compartilhamento (`/s/{slug}`), `/healthz` e métricas **Prometheus** em `/metrics`.
- **Armazenamento de objetos em disco (`KLOUD_DATA_DIR`)** — blobs imutáveis endereçados por UUID (`objects/<h0:2>/<h2:4>/<uuid>`) com escrita atômica (`tmp` → `fsync` → `rename`), **compressão transparente `zstd`** (por bucket ou global), **deduplicação segura por SHA-256** (com contagem de referência transacional) e **SSE-S3 (AES-256-GCM em chunks de 64 KiB com random-access para Range)**.
- **Metadados em PostgreSQL 19** — migrations automáticas com `pg_advisory_lock`, controle transacional de versões, trilha de auditoria (`audit_logs`), links compartilhados (`share_links`), regras de replicação (`replication_rules`) e ordenação lexicográfica compatível com S3 (`COLLATE "C"`).
- **Workers em background** — **Lifecycle Rules**, **Garbage Collector**, **Integrity Scrub** (verificação periódica de SHA-256 de todos os blobs), **Webhooks HMAC-SHA256** (com retry/backoff) e **Replicação assíncrona** (bucket local ou S3 remoto).
- **Segurança** — senhas `bcrypt`, chaves secretas/DEKs/TOTP/credenciais de replicação criptografadas com AES-256-GCM, **rotação da chave mestra** sem reescrever blobs, **2FA TOTP (RFC 6238)**, **SSO / OpenID Connect (OIDC)**, **chaves S3 com escopo** (buckets, prefixo, read/write/readwrite, expiração), proteção contra força bruta no login (`429`), **Trusted Proxies** (`X-Forwarded-For`), e **TLS nativo / Let's Encrypt ACME**.

## Recursos Compatíveis com S3

| Categoria | Operações / Recursos |
| --- | --- |
| **Autenticação** | AWS Signature V4 (header), Presigned URLs (`GET`/`PUT`), **Presigned POST** (`multipart/form-data` com validação de condições e `${filename}`), `aws-chunked` com **verificação de assinatura por chunk**, acesso anônimo via ACL pública ou Bucket Policy, **chaves de acesso com escopo** |
| **Buckets** | `ListBuckets` (filtrado por escopo), `CreateBucket` (`x-amz-bucket-object-lock-enabled`), `HeadBucket`, `DeleteBucket`, `Location`, `ACL`, `Versioning`, `Policy` (`?policy`), `CORS` (`?cors`), `Lifecycle` (`?lifecycle`), `Encryption` (`?encryption`), **Object Lock (`?object-lock`)**, **Static Website (`?website`)** |
| **Listagem** | `ListObjectsV2`, `ListObjects` (v1), `ListObjectVersions` — com `prefix`, `delimiter`, `CommonPrefixes`, `max-keys`, `encoding-type=url` e paginação exata |
| **Objetos** | `PutObject` (`Content-MD5`, `X-Amz-Content-Sha256`, `x-amz-meta-*`, `x-amz-tagging`, `x-amz-server-side-encryption`, `x-amz-object-lock-*`), `GetObject`/`HeadObject` (`Range` `206`/`416` inclusive com SSE-S3 e `zstd`, headers condicionais, `response-content-*`), `CopyObject`, `DeleteObject`/`DeleteObjects` (`x-amz-bypass-governance-retention`) |
| **Object Lock (WORM)** | `Get/PutBucketObjectLock`, `Get/PutObjectRetention` (`GOVERNANCE` e `COMPLIANCE` com bloqueio de redução antes do vencimento), `Get/PutObjectLegalHold` (`ON`/`OFF`) |
| **Object Tagging** | `GetObjectTagging`, `PutObjectTagging`, `DeleteObjectTagging` (até 10 tags), `x-amz-tagging-count` |
| **Multipart** | `CreateMultipartUpload`, `UploadPart`, **`UploadPartCopy`** (com `X-Amz-Copy-Source-Range`), `CompleteMultipartUpload`, `AbortMultipartUpload`, `ListParts`, `ListMultipartUploads` |
| **Políticas, CORS & Quotas** | Políticas JSON estilo IAM (`Allow`/`Deny`, `IpAddress`/`NotIpAddress`, `s3:prefix`), CORS dinâmico por bucket, cotas por bucket/usuário (`400 QuotaExceeded` na S3 API / `413` no Console) |
| **Eventos & Replicação** | **Webhooks HTTP** assinados com HMAC-SHA256 (`X-Kloud-Signature-256`, filtro por evento/prefixo/sufixo, 3 tentativas com backoff), **replicação assíncrona** para outro bucket local ou endpoint S3 remoto |
| **Observabilidade** | Prometheus `GET :9001/metrics` + dashboard Grafana pronto em [`deploy/grafana-dashboard.json`](deploy/grafana-dashboard.json) + `audit_logs` |

## Painel Web (Console)

- **Modo Escuro / Claro** (**Obsidian Carbon `#111111` + Mineral Teal** por padrão, com tema claro equivalente) persistido em `localStorage`
- **Atalhos de teclado** no explorador: `/` (busca), `u` (upload), `n` (nova pasta), `g` (alternar Lista/Grade), `Esc` (fechar modal/painel)
- **Uso & Cobrança (BRL)** com 4 abas: **Visão Geral & Uso** (KPIs, medidores de franquia, gráfico diário egress/ingress, quebra por bucket, estimativa detalhada, exportação CSV e perfil fiscal), **Faturas & Créditos** (fatura HTML imprimível, exportação CSV e extrato/ledger de créditos), **Planos** (comparação e CRUD admin com política `charge`/`warn`/`block`) e **Contas & Webhooks** (admin: alteração de plano/status, créditos, geração/baixa/cancelamento de faturas, snapshot manual e webhooks HMAC-SHA256)
- **Buckets** com badges de visibilidade, versionamento, **SSE-S3 AES256**, **zstd**, **Object Lock** e **domínios verificados**
- **Explorador** com breadcrumbs, **Visualização em Lista ou Grade** com **miniaturas JPEG reais** (`/objects/thumbnail`), **upload de pastas** (`webkitdirectory` e drag-and-drop recursivo), busca por chave, seleção múltipla (**Baixar ZIP** / **Excluir em lote**), **Mover / Renomear** e fila de uploads com auto-fechamento
- **Painel lateral do objeto** com preview inline (imagem, **vídeo/áudio HTML5 com seek via Range 206**, texto/código, JSON, PDF), economia de **compressão `zstd`**, **Object Lock / Retenção / Legal Hold**, **editor de Metadados & Content-Type**, **editor de Tags**, **criação de Link Curto (`/s/<slug>`)**, **Presigned URLs** (`GET`/`PUT`) e histórico de versões com restauração
- **Configurações do Bucket (8 abas)**: **Geral** (visibilidade, versionamento, SSE-S3, compressão `zstd`, cota, Object Lock), **Política JSON**, **CORS**, **Lifecycle**, **Webhooks**, **Site Estático** (com preview `/web/<bucket>/` e fallback SPA), **Domínios** (CNAME próprio por bucket com verificação DNS TXT, prefixo raiz, `Cache-Control`, `Force HTTPS` e aprovação manual admin) e **Replicação** (local ou S3 remoto + botão **Sincronizar agora**)
- **Aba Compartilhamentos**: gerenciamento central de links curtos (`/s/<slug>`) com status de senha, downloads e revogação
- **Chaves de Acesso S3**: criação de chaves **com escopo** (permissões, buckets permitidos, prefixo, expiração) e exibição de badges de escopo
- **Segurança 2FA (TOTP)** no rodapé da barra lateral + suporte a **SSO / OIDC** na tela de login
- **Monitoramento** (admin): capacidade do disco, `/metrics`, **Verificar Integridade (Scrub)**, **Lifecycle**, **Garbage Collector** e **Trilha de Auditoria** filtrável (incl. origem `billing`)
- **Guia S3 / CLI** pronto para AWS CLI, Go, Python (`boto3`), Node.js e `rclone`

## Domínios Personalizados por Bucket (CNAME + ACME)

- **Cadastro e verificação DNS**: vincule domínios arbitrários (ex.: `cdn.meusite.com.br`) a qualquer bucket com prefixo raiz opcional (com bloqueio contra traversal `../`), modo `auto` / `objects` / `website`, cabeçalho `Cache-Control` padrão e opção `force_https` (`301`). A posse é validada via registro DNS `TXT` em `_kloud-verify.<dominio>` (ou no próprio ápice).
- **Entrega compatível com CDN/Site**: roteamento pelo header `Host` antes da API S3 com suporte a `GET`/`HEAD`/`OPTIONS`, CORS do bucket, `Range` (`206`/`416`), `ETag` + `304 Not Modified`, negação explícita de Bucket Policy (`403`), rate limiting, métricas Prometheus (`CustomDomainGet`) e cobrança de egress/requisições Classe B (`402` se suspenso).
- **TLS / ACME dinâmico**: ao ativar `KLOUD_ACME_AUTO_CUSTOM_DOMAINS=true`, o `autocert.Manager` consulta automaticamente o PostgreSQL (cache em memória de 5s) para emitir/renovar certificados Let's Encrypt apenas para domínios verificados.

## Sistema de Cobrança e Uso (BRL)

- **Modelo híbrido**: planos mensais (`Gratuito`, `Pro` e `Enterprise` criados via seed idempotente) com franquias incluídas (armazenamento em GiB-mês, egress, ingress, requisições Classe A e Classe B) e cobrança opcional de excedentes em centavos BRL.
- **Políticas configuráveis por plano ou conta**: `charge` (cobra excedente na fatura), `warn` (emite alerta `billing.limit.warning` / `billing.limit.exceeded` e marca conta como `warning`) ou `block` (retorna HTTP `402` nas operações bloqueadas, preservando `ListBuckets` e `Delete*` para liberar espaço).
- **Inadimplência e carência**: faturas `open` vencidas viram `overdue`; após `grace_period_days` em planos com `block_on_overdue=true`, a conta é marcada `suspended` (`402 PaymentRequired`) e reativada automaticamente após baixa manual ou cancelamento.
- **Webhooks de cobrança HMAC-SHA256**: eventos `billing.invoice.created`, `billing.invoice.paid`, `billing.invoice.overdue`, `billing.limit.warning`, `billing.limit.exceeded` e `billing.account.suspended` assinados em `X-Kloud-Signature-256`, configuráveis no console admin (criptografados com `KLOUD_ENCRYPTION_KEY`) ou via variáveis de ambiente.

## Plataforma SaaS (Self-Service, Pagamentos, Equipes & Migrações)

- **Self-service e E-mail transacional**: cadastro público (`/api/v1/auth/register`), confirmação de e-mail (`/api/v1/auth/verify-email` e reenvio), recuperação/redefinição de senha (`/api/v1/auth/forgot-password`, `/api/v1/auth/reset-password`, com revogação de sessões) e troca autenticada (`/api/v1/auth/change-password`). Drivers de envio: `log` (ring buffer em memória para desenvolvimento), `smtp` (`starttls`/`tls`/`none`) e `resend`.
- **Gateway de pagamento Pix / Cartão**: baixa automática de faturas abertas/vencidas e reativação automática de contas suspensas (`402` → `active`) via webhook idempotente (`POST /api/v1/webhooks/payments/{provider}`). Suporta `simulated` (QR Code SVG + Pix Copia e Cola EMVCo CRC16 + sandbox `simulate-confirm`), `asaas` (API v3 Pix/Cartão) e `stripe` (Checkout Session BRL com verificação `Stripe-Signature`).
- **Organizações / Equipes (RBAC + Billing por org)**: cada usuário possui uma organização pessoal (`id = user.id`) e pode criar equipes multi-usuário com 5 papéis RBAC (`owner`, `admin`, `developer`, `billing`, `viewer`), convites por e-mail/link (`/api/v1/orgs/{id}/invites`), seletor de organização no menu lateral (`X-Kloud-Org`), chaves S3 e faturamento isolados por organização.
- **Migrador de buckets S3 / R2 / MinIO / Spaces / B2**: importação assíncrona em background com presets de provedor, teste de conexão (`POST /api/v1/migrations/test`), modo simulação (`dry_run`), preservação de metadados e tags, opção de sobrescrita, barra de progresso em tempo real e cancelamento (`/api/v1/migrations`).

## Integração com Tifaages (`https://auth.kukert.com`)

Quando `KLOUD_OIDC_ISSUER`, `KLOUD_OIDC_CLIENT_ID` e `KLOUD_OIDC_CLIENT_SECRET` estão definidos, o Kloud usa `github.com/coreos/go-oidc/v3` e `golang.org/x/oauth2` seguindo o contrato completo do Tifaages:

- **Fluxo seguro**: Authorization Code + **PKCE `S256`**, `state`, `nonce` (`MaxAge: 3600`, `SameSite=Lax`, `HttpOnly`, `Secure` em HTTPS), `client_secret_basic`, validação `RS256` do ID token e leitura de `name`, `email`, `roles` e `permissions` em `/userinfo`.
- **Modo exclusivo por padrão (`KLOUD_OIDC_ONLY=true`)**: oculta e bloqueia (`403`) login/cadastro/recuperação/2FA locais. Defina `KLOUD_OIDC_ONLY=false` se desejar manter login local como fallback.
- **Vínculo de contas e papéis**: vincula contas estritamente por `oidc_subject` (`sub` único no banco); contas locais pré-existentes com `email_verified=true` e sem `sub` são vinculadas automaticamente uma única vez. A permissão configurada em `KLOUD_OIDC_ADMIN_PERMISSION` (padrão: `kloud:admin`) concede papel `admin` no Kloud.
- **Sessão curta + logout completo**: sessão de 8h no banco (`KLOUD_OIDC_SESSION_TTL`) com `id_token` criptografado (AES-256-GCM) no servidor para redirecionar ao `/end_session` com `id_token_hint` no `POST /api/v1/auth/logout`.
- **Proteção Bearer JWT na API `/api/v1/...`**: aceita `Authorization: Bearer <access_token>` validando assinatura `RS256`, `iss`, `aud` (`api:<client_id>` por padrão, ou `KLOUD_OIDC_AUDIENCE`) e `exp` (rejeita ID tokens).

**Configuração no painel do Tifaages** (`https://auth.kukert.com/admin/apps` — tipo **Com servidor**):
- **URL de retorno do login (produção)**: `https://<seu-console>/api/v1/auth/oidc/callback`
- **URL de retorno do logout (produção)**: `https://<seu-console>/`
- **URLs para desenvolvimento local**: `http://localhost:9001/api/v1/auth/oidc/callback` e `http://localhost:9001/`
- **Permissão admin**: crie/atribua a permissão `kloud:admin` em **Papéis** para quem deve administrar o Kloud.

## CLI Administrativo (`kloud admin`)

O mesmo binário oferece subcomandos operacionais sem subir os servidores HTTP:

```bash
kloud admin reset-password --user admin --password nova-senha-segura
kloud admin create-key --user admin --name ci-readonly --buckets backups --prefix app/ --permissions read --expires-days 30
kloud admin rotate-key --old-key "$OLD_KEY" --new-key "$NEW_KEY"
kloud admin backup --output /backups/kloud.tar.zst # snapshot transacional PG 19 + blobs (.tar.zst)
kloud admin verify-backup --input /backups/kloud.tar.zst # valida SHA-256 e fingerprint da chave mestra
kloud admin restore --input /backups/kloud.tar.zst --yes # restaura banco + blobs e executa scrub SHA-256
kloud admin gc
kloud admin lifecycle
kloud admin scrub                               # retorna exit code 2 se detectar blob corrompido ou ausente
kloud admin verify-domain --domain cdn.site.com # aprova manualmente um domínio personalizado
kloud admin test-email --to voce@exemplo.com    # envia e-mail transacional de teste
kloud admin billing-snapshot [--hours 1.0]      # registra amostra de armazenamento em usage_daily
kloud admin billing-generate [--month YYYY-MM] [--org <id> | --user <id>]
kloud admin export-config                       # exporta buckets, domínios e regras de replicação (sem segredos) em JSON
```

Consulte também o runbook completo de backup, verificação e Disaster Recovery em [`docs/backup-restore.md`](docs/backup-restore.md).

## Início Rápido com Docker Compose

```bash
cp .env.example .env
# Edite KLOUD_ENCRYPTION_KEY e KLOUD_ROOT_PASSWORD antes de usar em produção
docker compose up --build -d
```

- **Console Web**: <http://localhost:9001> (padrão inicial: `admin` / `kloudadmin123`)
- **API S3**: <http://localhost:9000>
- **Healthcheck**: <http://localhost:9001/healthz>
- **Métricas Prometheus**: <http://localhost:9001/metrics>

> **Nota (PostgreSQL 19):** a imagem `postgres:19-alpine` monta o volume em `/var/lib/postgresql` (dados em `/var/lib/postgresql/19/docker`). Ao migrar de um volume anterior do PostgreSQL 16, faça backup/restauração com `pg_dump`/`pg_restore` (ou `docker compose down -v` apenas em ambiente de desenvolvimento).

## TLS Nativo & Let's Encrypt (ACME)

- **Certificados manuais**: defina `KLOUD_TLS_CERT` e `KLOUD_TLS_KEY`.
- **Let's Encrypt automático**: defina `KLOUD_ACME_DOMAINS` (ex.: `s3.exemplo.com,console.exemplo.com`), `KLOUD_ACME_EMAIL` e `KLOUD_ACME_CACHE_DIR` (expõe desafio HTTP-01 na porta `:80`). Defina `KLOUD_ACME_AUTO_CUSTOM_DOMAINS=true` para incluir automaticamente os domínios personalizados verificados no banco.

## Grafana & CI/CD

- **Grafana**: importe [`deploy/grafana-dashboard.json`](deploy/grafana-dashboard.json) apontando para seu datasource Prometheus que coleta `GET :9001/metrics`.
- **GitHub Actions**: [`.github/workflows/ci.yml`](.github/workflows/ci.yml) executa `node --check` em todos os arquivos `web/static/*.js`, `go vet ./...`, `go test -p 1 -race -v ./...` com PostgreSQL 19, build do binário e build/publicação da imagem Docker no GHCR em pushes para `main`/tags `v*`.

## Variáveis de Ambiente

| Variável | Padrão | Descrição |
| --- | --- | --- |
| `KLOUD_S3_ADDR` | `:9000` | Endereço de escuta da API S3 |
| `KLOUD_CONSOLE_ADDR` | `:9001` | Endereço de escuta do Console Web |
| `KLOUD_S3_PUBLIC_URL` | `http://localhost:9000` | URL pública usada em Presigned URLs e snippets |
| `KLOUD_CONSOLE_PUBLIC_URL` | `http://localhost:9001` | URL pública usada em links `/s/<slug>`, `/web/<bucket>/` e e-mails |
| `KLOUD_S3_DOMAIN` | `""` | Domínio base opcional para Virtual-Hosted-Style |
| `KLOUD_WEBSITE_DOMAIN` | `""` | Domínio base opcional para sites estáticos (`*.dominio`) |
| `KLOUD_CUSTOM_DOMAIN_CNAME_TARGET` | *(host de `KLOUD_S3_PUBLIC_URL`)* | Destino exibido nas instruções DNS CNAME dos domínios personalizados |
| `KLOUD_REGION` | `us-east-1` | Região padrão |
| `KLOUD_DATABASE_URL` | `postgres://kloud:kloud@localhost:5432/kloud?sslmode=disable` | String de conexão PostgreSQL |
| `KLOUD_DATA_DIR` | `./data` | Diretório local para armazenamento dos blobs |
| `KLOUD_ENCRYPTION_KEY` | *(dev fallback)* | Chave mestre para AES-256-GCM (chaves, DEKs, TOTP, replicação, migrações e webhooks) |
| `KLOUD_DEFAULT_SSE` | `""` | Criptografia padrão de novos objetos (`""` ou `"AES256"`) |
| `KLOUD_DEFAULT_COMPRESSION` | `""` | Compressão padrão de novos objetos (`""` ou `"zstd"`) |
| `KLOUD_DEDUP_ENABLED` | `false` | Deduplicação segura por SHA-256 para objetos não criptografados |
| `KLOUD_LIFECYCLE_INTERVAL` | `15m` | Intervalo de execução das regras de lifecycle |
| `KLOUD_GC_INTERVAL` | `1h` | Intervalo de execução do garbage collector |
| `KLOUD_GC_GRACE_PERIOD` | `1h` | Período de carência antes de remover blobs órfãos |
| `KLOUD_SCRUB_INTERVAL` | `24h` | Intervalo de verificação automática de integridade (Scrub) |
| `KLOUD_AUDIT_RETENTION_DAYS` | `90` | Retenção de logs de auditoria em dias |
| `KLOUD_METRICS_ENABLED` | `true` | Habilita `GET :9001/metrics` (Prometheus, protegido por admin ou `KLOUD_METRICS_TOKEN`) |
| `KLOUD_METRICS_TOKEN` | `""` | Bearer token dedicado opcional para scrapers Prometheus em `GET /metrics` |
| `KLOUD_ALLOW_PRIVATE_NETWORK_TARGETS` | `false` | Permite webhooks/replicação/migração para IPs privados ou loopback (desative em produção) |
| `KLOUD_ALLOW_INSECURE_DEFAULTS` | `true` *(HTTP)* / `false` *(HTTPS)* | Permite iniciar com chave dev ou gateway `simulated` em URLs HTTPS |
| `KLOUD_TRUSTED_PROXIES` | `""` | CIDRs/IPs CSV autorizados a informar `X-Forwarded-For` / `X-Real-IP` / `X-Forwarded-Proto` |
| `KLOUD_TLS_CERT` / `KLOUD_TLS_KEY` | `""` | Certificado e chave TLS manuais |
| `KLOUD_ACME_DOMAINS` | `""` | Domínios CSV para certificados Let's Encrypt automáticos |
| `KLOUD_ACME_AUTO_CUSTOM_DOMAINS` | `false` | Habilita emissão/renovação ACME dinâmica para domínios personalizados verificados |
| `KLOUD_ACME_CACHE_DIR` | `./acme-cache` | Diretório de cache dos certificados ACME |
| `KLOUD_ACME_EMAIL` | `""` | E-mail de contato ACME / Let's Encrypt |
| `KLOUD_LOGIN_MAX_ATTEMPTS` | `10` | Limite de tentativas falhas de login na janela |
| `KLOUD_LOGIN_WINDOW` | `5m` | Janela deslizante do rate limit de login |
| `KLOUD_S3_RATE_LIMIT_RPS` | `0` | Limite de requisições S3 por IP/segundo (`0` = desativado) |
| `KLOUD_S3_RATE_LIMIT_BURST` | `50` | Burst permitido no token bucket S3 |
| `KLOUD_SIGNUP_ENABLED` | `true` | Habilita cadastro self-service no Console |
| `KLOUD_REQUIRE_EMAIL_VERIFICATION` | `false` | Bloqueia login até confirmação do e-mail cadastrado |
| `KLOUD_MAIL_DRIVER` | `log` | Driver de e-mail transacional: `log`, `smtp` ou `resend` |
| `KLOUD_MAIL_FROM` | `Kloud <noreply@kloud.local>` | Remetente padrão dos e-mails |
| `KLOUD_SMTP_HOST` / `PORT` / `USER` / `PASS` / `TLS` | `""` / `587` / `starttls` | Configuração do servidor SMTP (`starttls` fail-closed, `tls`, `none`) |
| `KLOUD_RESEND_API_KEY` / `BASE_URL` | `""` | Credenciais para envio via API Resend |
| `KLOUD_PAYMENT_PROVIDER` | *(auto)* | `simulated`, `asaas` ou `stripe` (auto-detecta pela chave configurada) |
| `KLOUD_PAYMENT_WEBHOOK_SECRET` | `""` | Segredo de verificação dos webhooks do provedor de pagamento ativo |
| `KLOUD_ASAAS_API_KEY` / `BASE_URL` / `WEBHOOK_SECRET` | `""` | Credenciais e segredo de webhook da API v3 do Asaas (Pix / Cartão) |
| `KLOUD_STRIPE_SECRET_KEY` / `BASE_URL` / `WEBHOOK_SECRET` | `""` | Credenciais e segredo de webhook da API Stripe (Checkout BRL) |
| `KLOUD_PIX_MERCHANT_KEY` / `NAME` / `CITY` | `kloud@pix.local` / `KLOUD CLOUD` / `SAO PAULO` | Dados do recebedor para geração de Pix EMVCo no modo sandbox |
| `KLOUD_OIDC_ISSUER` | `""` | URL do emissor OpenID Connect (ex.: `https://auth.kukert.com`) |
| `KLOUD_OIDC_CLIENT_ID` | `""` | Client ID OIDC |
| `KLOUD_OIDC_CLIENT_SECRET` | `""` | Client Secret OIDC |
| `KLOUD_OIDC_REDIRECT_URL` | `KLOUD_CONSOLE_PUBLIC_URL/api/v1/auth/oidc/callback` | Redirect URL público explícito (opcional) |
| `KLOUD_OIDC_POST_LOGOUT_URL` | `KLOUD_CONSOLE_PUBLIC_URL/` | URL de retorno após `/end_session` (opcional) |
| `KLOUD_OIDC_PROVIDER_NAME` | `Tifaages` / `SSO` | Rótulo exibido no botão de login SSO |
| `KLOUD_OIDC_ONLY` | `true` *(quando OIDC ativo)* | Desativa login/cadastro/recuperação/2FA locais |
| `KLOUD_OIDC_ADMIN_PERMISSION` | `kloud:admin` | Permissão de `/userinfo` e access token que concede papel `admin` |
| `KLOUD_OIDC_AUDIENCE` | `api:<client_id>` | Audience (`aud`) esperada em Bearer JWT na API `/api/v1` |
| `KLOUD_OIDC_SESSION_TTL` | `8h` | Duração da sessão local criada após login OIDC |
| `KLOUD_BILLING_CURRENCY` | `BRL` | Moeda padrão de cobrança |
| `KLOUD_BILLING_DUE_DAYS` | `10` | Prazo de vencimento das faturas geradas (dias) |
| `KLOUD_USAGE_SNAPSHOT_INTERVAL` | `1h` | Intervalo de amostragem de armazenamento (`storage_byte_hours`) |
| `KLOUD_BILLING_CHECK_INTERVAL` | `1h` | Intervalo de verificação de inadimplência e fechamento mensal |
| `KLOUD_BILLING_WEBHOOK_URL` | `""` | Endpoint global opcional para webhooks de cobrança |
| `KLOUD_BILLING_WEBHOOK_SECRET` | `""` | Segredo HMAC-SHA256 do webhook global |
| `KLOUD_COOKIE_SECURE` | `false` | Defina `true` quando servido atrás de HTTPS |
| `KLOUD_CORS_ALLOWED_ORIGINS` | `*` | Origens CORS fallback na API S3 |
| `KLOUD_MAX_UPLOAD_SIZE` | `5368709120` | Limite máximo de upload por objeto/parte (bytes) |
| `KLOUD_ROOT_USER` | `admin` | Usuário administrador criado no bootstrap |
| `KLOUD_ROOT_EMAIL` | `admin@kloud.local` | E-mail do administrador inicial |
| `KLOUD_ROOT_PASSWORD` | `kloudadmin123` | Senha do administrador inicial |
| `KLOUD_ROOT_ACCESS_KEY` | `""` | Opcional: Access Key inicial do admin |
| `KLOUD_ROOT_SECRET_KEY` | `""` | Opcional: Secret Key inicial do admin |

## Testes

```bash
make test
TEST_DATABASE_URL="postgres://kloud:kloud@localhost:5432/kloud?sslmode=disable" go test -p 1 -race -v ./...
```
