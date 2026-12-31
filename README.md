# Kloud

Servidor de armazenamento de objetos em nuvem compatível com a **API Amazon S3**, escrito em **Go**, com metadados em **PostgreSQL 16**, armazenamento de blobs em **disco local** e **Painel Web embutido** em um único binário.

## Arquitetura

- **Listener S3 API (`:9000`)** — roteador HTTP próprio (sem `http.ServeMux`, preservando `//`, barra final e percent-encoding nas chaves S3). Suporta **Path-Style** (`http://host:9000/<bucket>/<key>`) e **Virtual-Hosted-Style** opcional via `KLOUD_S3_DOMAIN`.
- **Listener Console Web & API Admin (`:9001`)** — serve o SPA embutido via `//go:embed`, a API JSON `/api/v1/...` e `/healthz`.
- **Armazenamento de objetos em disco (`KLOUD_DATA_DIR`)** — blobs imutáveis endereçados por UUID (`objects/<h0:2>/<h2:4>/<uuid>`) com escrita atômica (`tmp` → `fsync` → `rename`). Nomes de buckets e chaves nunca entram em caminhos do sistema de arquivos.
- **Metadados em PostgreSQL** — migrations automáticas na inicialização, controle transacional de versões com `pg_advisory_xact_lock` e ordenação lexicográfica compatível com S3 (`COLLATE "C"`).
- **Segurança** — senhas com `bcrypt`, `secret_access_key` criptografada em repouso com AES-256-GCM, sessões opacas com hash SHA-256 em cookie `HttpOnly; SameSite=Lax`, suporte a múltiplos usuários (`admin` / `user`), revogação de chaves e buckets públicos/privados.

## Recursos Compatíveis com S3

| Categoria | Operações / Recursos |
| --- | --- |
| **Autenticação** | AWS Signature V4 (header), Presigned URLs (`GET`/`PUT`), `aws-chunked` (`STREAMING-UNSIGNED-PAYLOAD-TRAILER`, `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`, `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`), acesso anônimo em buckets públicos |
| **Buckets** | `ListBuckets`, `CreateBucket`, `HeadBucket`, `DeleteBucket`, `GetBucketLocation`, `GetBucketAcl` / `PutBucketAcl` (`private`, `public-read`), `GetBucketVersioning` / `PutBucketVersioning` |
| **Listagem** | `ListObjectsV2`, `ListObjects` (v1), `ListObjectVersions` — todos com `prefix`, `delimiter`, `CommonPrefixes`, `max-keys`, `encoding-type=url` e paginação exata |
| **Objetos** | `PutObject` (com `Content-MD5`, `X-Amz-Content-Sha256` e `x-amz-meta-*`), `GetObject` / `HeadObject` (com `Range` `206`/`416`, `If-Match`, `If-None-Match` `304`, `If-Modified-Since`, `If-Unmodified-Since`, `response-content-*`), `CopyObject` (`COPY`/`REPLACE`), `DeleteObject`, `DeleteObjects` (batch) |
| **Versionamento** | Modos `Unversioned`, `Enabled` e `Suspended`, `DeleteMarker` (`404` sem `versionId`, `405` com `versionId`), exclusão definitiva por `versionId` com promoção da versão anterior |
| **Multipart** | `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload` (ETag composto padrão S3 `<md5>-<N>`), `AbortMultipartUpload`, `ListParts`, `ListMultipartUploads` |

## Painel Web (Console)

- Gerenciamento de buckets (criar, visibilidade público/privado, versionamento, excluir vazio ou forçado)
- Explorador de arquivos com breadcrumbs, drag-and-drop de múltiplos arquivos, barra de progresso e multipart automático para arquivos ≥ 5 MB
- Painel lateral de detalhes com preview inline (imagem, texto, código, JSON, PDF)
- Gerador de **Presigned URLs** (`GET`/`PUT` com expiração configurável)
- Histórico de versões com download, restauração e exclusão definitiva
- Gestão de **Chaves de Acesso S3** (exibição única da Secret Key + comando `aws configure`)
- Gestão de **Usuários** (exclusivo para administradores)
- **Guia S3 / CLI** com exemplos prontos para AWS CLI, Go, Python (`boto3`), Node.js e `rclone`

## Início Rápido com Docker Compose

```bash
cp .env.example .env
# Edite KLOUD_ENCRYPTION_KEY e KLOUD_ROOT_PASSWORD antes de usar em produção
docker compose up --build -d
```

- **Console Web**: <http://localhost:9001> (padrão inicial: `admin` / `kloudadmin123`)
- **API S3**: <http://localhost:9000>
- **Healthcheck**: <http://localhost:9001/healthz>

## Execução Local (Desenvolvimento)

Requer Go 1.25+ e PostgreSQL 16.

```bash
# Subir apenas o PostgreSQL
docker compose up -d postgres

# Executar o servidor
export KLOUD_DATABASE_URL="postgres://kloud:kloud@localhost:5432/kloud?sslmode=disable"
export KLOUD_DATA_DIR="./data"
go run ./cmd/kloud
```

Ou gerar o binário único (com o painel web já embutido):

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
| `KLOUD_ENCRYPTION_KEY` | *(dev fallback)* | Chave para criptografia AES-256-GCM das secret keys |
| `KLOUD_COOKIE_SECURE` | `false` | Defina `true` quando servido atrás de HTTPS |
| `KLOUD_CORS_ALLOWED_ORIGINS` | `*` | Origens CORS permitidas na API S3 |
| `KLOUD_MAX_UPLOAD_SIZE` | `5368709120` | Limite máximo de upload por objeto/parte (bytes) |
| `KLOUD_ROOT_USER` | `admin` | Usuário administrador criado no bootstrap |
| `KLOUD_ROOT_EMAIL` | `admin@kloud.local` | E-mail do administrador inicial |
| `KLOUD_ROOT_PASSWORD` | `kloudadmin123` | Senha do administrador inicial |
| `KLOUD_ROOT_ACCESS_KEY` | `""` | Opcional: Access Key inicial do admin |
| `KLOUD_ROOT_SECRET_KEY` | `""` | Opcional: Secret Key inicial do admin |

## Exemplo com AWS CLI

```bash
export AWS_ACCESS_KEY_ID="SUA_ACCESS_KEY"
export AWS_SECRET_ACCESS_KEY="SUA_SECRET_KEY"
export AWS_DEFAULT_REGION="us-east-1"

aws --endpoint-url http://localhost:9000 s3 mb s3://meu-bucket
aws --endpoint-url http://localhost:9000 s3 cp ./README.md s3://meu-bucket/docs/README.md
aws --endpoint-url http://localhost:9000 s3 ls s3://meu-bucket/docs/
aws --endpoint-url http://localhost:9000 s3 presign s3://meu-bucket/docs/README.md --expires-in 3600
```

## Testes

```bash
# Testes unitários
make test

# Testes unitários + integração real com AWS SDK Go v2 e PostgreSQL
TEST_DATABASE_URL="postgres://kloud:kloud@localhost:5432/kloud?sslmode=disable" go test -race -v ./...
```
