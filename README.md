# Kloud

Servidor de armazenamento de objetos em nuvem compatível com a **API Amazon S3**, escrito em **Go**, com metadados em **PostgreSQL 16**, armazenamento de blobs em **disco local** e **Painel Web embutido** em um único binário.

## Arquitetura

- **Listener S3 API (`:9000`)** — roteador HTTP próprio (sem `http.ServeMux`, preservando `//`, barra final e percent-encoding nas chaves S3). Suporta **Path-Style** (`http://host:9000/<bucket>/<key>`) e **Virtual-Hosted-Style** opcional via `KLOUD_S3_DOMAIN`.
- **Listener Console Web & API Admin (`:9001`)** — serve o SPA embutido via `//go:embed`, a API JSON `/api/v1/...`, `/healthz` e métricas **Prometheus** em `/metrics`.
- **Armazenamento de objetos em disco (`KLOUD_DATA_DIR`)** — blobs imutáveis endereçados por UUID (`objects/<h0:2>/<h2:4>/<uuid>`) com escrita atômica (`tmp` → `fsync` → `rename`) e criptografia opcional **SSE-S3 (AES-256-GCM em chunks de 64 KiB com random-access para Range)**.
- **Metadados em PostgreSQL** — migrations automáticas na inicialização, controle transacional de versões com `pg_advisory_xact_lock`, trilha de auditoria (`audit_logs`) e ordenação lexicográfica compatível com S3 (`COLLATE "C"`).
- **Workers em background** — **Lifecycle Rules** (expiração de objetos atuais, versões antigas, delete markers solitários e multiparts abandonados) e **Garbage Collector** (limpeza de blobs órfãos, diretórios multipart sem registro, arquivos temporários, sessões expiradas e logs antigos).
- **Segurança** — senhas com `bcrypt`, `secret_access_key` e DEKs SSE-S3 criptografadas em repouso com AES-256-GCM, sessões opacas com hash SHA-256 em cookie `HttpOnly; SameSite=Lax`, múltiplos usuários (`admin` / `user`), políticas JSON estilo IAM por bucket, cotas por usuário/bucket e revogação de chaves.

## Recursos Compatíveis com S3

| Categoria | Operações / Recursos |
| --- | --- |
| **Autenticação** | AWS Signature V4 (header), Presigned URLs (`GET`/`PUT`), `aws-chunked` com **verificação de assinatura por chunk** (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`, `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER`), acesso anônimo via ACL pública ou Bucket Policy |
| **Buckets** | `ListBuckets`, `CreateBucket`, `HeadBucket`, `DeleteBucket`, `Location`, `ACL` (`private`, `public-read`), `Versioning`, `Policy` (`?policy`), `CORS` (`?cors`), `Lifecycle` (`?lifecycle`), `Encryption` (`?encryption` `AES256`) |
| **Listagem** | `ListObjectsV2`, `ListObjects` (v1), `ListObjectVersions` — com `prefix`, `delimiter`, `CommonPrefixes`, `max-keys`, `encoding-type=url` e paginação exata |
| **Objetos** | `PutObject` (`Content-MD5`, `X-Amz-Content-Sha256`, `x-amz-meta-*`, `x-amz-tagging`, `x-amz-server-side-encryption: AES256`), `GetObject` / `HeadObject` (`Range` `206`/`416` inclusive em SSE-S3, headers condicionais, `response-content-*`), `CopyObject` (`COPY`/`REPLACE` para metadata e tagging), `DeleteObject`, `DeleteObjects` (batch) |
| **Object Tagging** | `GetObjectTagging`, `PutObjectTagging`, `DeleteObjectTagging` (até 10 tags), `x-amz-tagging-count` |
| **Políticas & CORS** | Políticas JSON estilo IAM (`Allow`/`Deny` explícito, wildcards, `Principal`, `IpAddress`/`NotIpAddress` `aws:SourceIp`, `StringEquals`/`StringLike` `s3:prefix`), CORS dinâmico por bucket com validação em preflight `OPTIONS` |
| **Quotas** | Limites configuráveis por bucket e por usuário (`400 QuotaExceeded` na S3 API e `413` no Console) |
| **Versionamento** | Modos `Unversioned`, `Enabled` e `Suspended`, `DeleteMarker` (`404`/`405`), exclusão definitiva por `versionId` com promoção da versão anterior |
| **Multipart** | `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload` (ETag `<md5>-<N>`, SSE-S3 e tags), `AbortMultipartUpload`, `ListParts`, `ListMultipartUploads` |
| **Observabilidade** | Endpoint Prometheus `GET :9001/metrics` (latência, status, throughput, uso de disco, contadores de lifecycle/GC) e tabela `audit_logs` |

## Painel Web (Console)

- Buckets com badges de visibilidade, versionamento, **SSE-S3 AES256** e indicador de **Cota**
- Explorador com breadcrumbs, **busca instantânea por chave**, **seleção múltipla** (**Baixar ZIP** e **Excluir em lote**), **Mover / Renomear**, drag-and-drop com multipart automático (≥ 5 MB) e fila de uploads com **auto-fechamento** após conclusão
- Painel lateral de detalhes com preview inline (imagem, texto/código, JSON, PDF), **editor de Tags**, indicador de criptografia, **Presigned URLs** (`GET`/`PUT`) e histórico de versões com restauração
- Modal de **Configurações do Bucket** com 4 abas: **Geral** (visibilidade, versionamento, SSE-S3, cota), **Política JSON** (com presets prontos), **CORS** e **Lifecycle**
- Gestão de **Chaves de Acesso S3** (exibição única da Secret Key + comando `aws configure`)
- Gestão de **Usuários** (admin) com visualização de uso e edição de **Cota por usuário**
- Aba **Monitoramento** (admin) com capacidade do disco, botão para `/metrics`, disparo manual de **Lifecycle** e **Garbage Collector**, e **Trilha de Auditoria** filtrável
- **Guia S3 / CLI** pronto para AWS CLI, Go, Python (`boto3`), Node.js e `rclone`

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

## Execução Local (Desenvolvimento)

Requer Go 1.25+ e PostgreSQL 16.

```bash
docker compose up -d postgres

export KLOUD_DATABASE_URL="postgres://kloud:kloud@localhost:5432/kloud?sslmode=disable"
export KLOUD_DATA_DIR="./data"
go run ./cmd/kloud
```

Ou gerar o binário único:

```bash
make build
./bin/kloud
```

## Variáveis de Ambiente

| Variável | Padrão | Descrição |
| --- | --- | --- |
| `KLOUD_S3_ADDR` | `:9000` | Endereço de escuta da API S3 |
| `KLOUD_CONSOLE_ADDR` | `:9001` | Endereço de escuta do Console Web |
| `KLOUD_S3_PUBLIC_URL` | `http://localhost:9000` | URL pública usada em Presigned URLs e snippets |
| `KLOUD_S3_DOMAIN` | `""` | Domínio base opcional para Virtual-Hosted-Style |
| `KLOUD_REGION` | `us-east-1` | Região padrão |
| `KLOUD_DATABASE_URL` | `postgres://kloud:kloud@localhost:5432/kloud?sslmode=disable` | String de conexão PostgreSQL |
| `KLOUD_DATA_DIR` | `./data` | Diretório local para armazenamento dos blobs |
| `KLOUD_ENCRYPTION_KEY` | *(dev fallback)* | Chave mestre para AES-256-GCM (secret keys e DEKs SSE-S3) |
| `KLOUD_DEFAULT_SSE` | `""` | Criptografia padrão de novos objetos (`""` ou `"AES256"`) |
| `KLOUD_LIFECYCLE_INTERVAL` | `15m` | Intervalo de execução das regras de lifecycle |
| `KLOUD_GC_INTERVAL` | `1h` | Intervalo de execução do garbage collector |
| `KLOUD_GC_GRACE_PERIOD` | `1h` | Período de carência antes de remover blobs órfãos |
| `KLOUD_AUDIT_RETENTION_DAYS` | `90` | Retenção de logs de auditoria em dias |
| `KLOUD_METRICS_ENABLED` | `true` | Habilita `GET :9001/metrics` (Prometheus) |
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
TEST_DATABASE_URL="postgres://kloud:kloud@localhost:5432/kloud?sslmode=disable" go test -race -v ./...
```
