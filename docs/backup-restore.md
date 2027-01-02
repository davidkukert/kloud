# Runbook de Backup e Restore — Kloud

Este documento descreve a estratégia recomendada de backup, verificação offline e recuperação de desastres (DR) para instâncias do **Kloud** executando com **PostgreSQL 19** e armazenamento local em `KLOUD_DATA_DIR`.

---

## 1. O que precisa ser protegido

O estado completo do Kloud é composto por **três elementos obrigatórios**:

1. **Banco PostgreSQL 19** (`KLOUD_DATABASE_URL`, volume `/var/lib/postgresql` no Docker Compose): usuários, organizações, buckets, versões de objetos, tags, políticas, domínios personalizados, chaves S3 criptografadas, billing, auditoria e entregas de webhooks.
2. **Blobs imutáveis em disco** (`KLOUD_DATA_DIR`, volume `/data` no Docker Compose): subdiretórios `objects/` e `multipart/`. Os blobs em `objects/` são gravados atomicamente e nunca alterados no local (já armazenados no formato final comprimido/criptografado).
3. **Segredos externos de ambiente** (**armazenar em cofre separado — nunca no mesmo bucket/arquivo do backup**):
   - `KLOUD_ENCRYPTION_KEY`: chave mestra AES-256-GCM que protege chaves de objetos SSE-S3, segredos de chaves S3, segredos HMAC de webhooks e credenciais de replicação. Sem ela, o backup restaurado **não pode** descriptografar dados SSE-S3 nem segredos.
   - Demais variáveis operacionais (`.env`: credenciais OIDC, gateways de pagamento, SMTP/Resend, certificados TLS/ACME).

> **Atenção sobre SSE-C:** objetos criptografados com SSE-C (zero-knowledge) são preservados bit a bit no backup, mas sua leitura continua exigindo a chave fornecida pelo cliente na requisição S3.

---

## 2. Backup e Restore nativos via CLI (`kloud admin`)

O binário `kloud` inclui motor nativo de backup e restore em Go puro (sem depender de `pg_dump` ou `pg_restore` dentro do container Alpine), gerando um arquivo único `.tar.zst` com:

- Snapshot transacional consistente do PostgreSQL 19 (`REPEATABLE READ READ ONLY`);
- Descoberta dinâmica de todas as tabelas em `public` ordenadas topologicamente por chaves estrangeiras;
- Cópia de todos os blobs referenciados em `objects` e `multipart_parts`;
- `manifest.json` com SHA-256 de cada tabela e blob, lista de migrations aplicadas e **fingerprint HMAC-SHA256** não-reversível da `KLOUD_ENCRYPTION_KEY`.

### 2.1. Criar backup completo

```bash
kloud admin backup --output /backups/kloud-$(date -u +%Y%m%d-%H%M%SZ).tar.zst
```

Opções úteis:

- `--skip-blobs`: exporta apenas os metadados do PostgreSQL (ideal quando `KLOUD_DATA_DIR` já possui snapshot de filesystem via ZFS, LVM, Ceph ou EBS).
- `--allow-missing-blobs`: permite concluir o backup mesmo se algum blob referenciado no banco estiver ausente no disco (registra a lista em `missing_blobs` no relatório JSON).

### 2.2. Verificar integridade offline do arquivo de backup

Valida em streaming o SHA-256 de todos os dumps de tabelas e blobs contra o `manifest.json`, além de confirmar se a `KLOUD_ENCRYPTION_KEY` do ambiente atual corresponde à usada na criação do backup:

```bash
kloud admin verify-backup --input /backups/kloud-20270102-030000Z.tar.zst
```

- Código de saída `0`: arquivo íntegro e chave compatível.
- Código de saída `2`: corrupção, entradas ausentes/extras ou divergência de `KLOUD_ENCRYPTION_KEY` (use `--ignore-key-mismatch` apenas para inspeção offline sem a chave mestra).

### 2.3. Restaurar backup completo

> **Recomendação operacional:** antes de restaurar em produção, **pare o servidor Kloud** (ou coloque em modo manutenção) para evitar gravações concorrentes durante a substituição do banco e dos blobs.

```bash
# 1. Parar tráfego de escrita (exemplo Docker Compose)
docker compose stop kloud

# 2. Garantir que o PostgreSQL 19 esteja ativo e com o mesmo KLOUD_ENCRYPTION_KEY
docker compose up -d postgres

# 3. Executar o restore (valida todos os checksums antes de alterar banco ou disco)
kloud admin restore --input /backups/kloud-20270102-030000Z.tar.zst --yes

# 4. Religar o serviço
docker compose up -d kloud
```

O comando `kloud admin restore`:

1. Executa `verify-backup` automaticamente antes de tocar no banco ou em `KLOUD_DATA_DIR`;
2. Confirma que todas as `schema_migrations` exigidas pelo backup estão aplicadas no banco de destino;
3. Restaura cada blob atomicamente em `KLOUD_DATA_DIR` validando o caminho (`objects/` ou `multipart/`) e o SHA-256;
4. Dentro de uma única transação PostgreSQL, executa `TRUNCATE ... RESTART IDENTITY CASCADE`, importa todas as tabelas via `COPY FROM STDIN` em ordem de dependência de chaves estrangeiras e ressincroniza todas as sequences (`setval`);
5. Executa `kloud admin scrub` automaticamente ao final (`--verify-scrub=true`, padrão) para validar o SHA-256 em texto plano de todos os objetos restaurados.

---

## 3. Automação com Docker Compose

O repositório fornece o script auxiliar [`deploy/backup-docker.sh`](../deploy/backup-docker.sh) para agendamento via `cron` ou `systemd timer`:

```bash
# Executar manualmente (salva em ./backups por padrão e mantém 14 dias)
./deploy/backup-docker.sh

# Personalizar destino e retenção
BACKUP_DIR=/mnt/backups/kloud RETENTION_DAYS=30 ./deploy/backup-docker.sh
```

Exemplo de `cron` diário às 03:00 UTC com envio offsite via `rclone`:

```cron
0 3 * * * cd /srv/kloud && BACKUP_DIR=/var/backups/kloud RETENTION_DAYS=14 ./deploy/backup-docker.sh && rclone sync /var/backups/kloud offsite:kloud-backups >> /var/log/kloud-backup.log 2>&1
```

---

## 4. Alternativa externa (`pg_dump` + `rsync` / snapshot de volume)

Para instalações muito grandes (centenas de GB ou TB em `KLOUD_DATA_DIR`), recomenda-se combinar:

1. **Metadados PostgreSQL** via `kloud admin backup --skip-blobs` ou `pg_dump -Fc`:
   ```bash
   docker compose exec -T postgres pg_dump -U kloud -d kloud -Fc > /backups/kloud-pg-$(date -u +%Y%m%d).dump
   ```
2. **Blobs em disco** via `rsync` incremental (como os blobs em `objects/` são imutáveis, o `rsync` transfere apenas arquivos novos):
   ```bash
   # Execute o dump do PostgreSQL ANTES ou em paralelo ao rsync e mantenha
   # KLOUD_GC_GRACE_PERIOD maior que a janela de backup (ex.: 24h)
   rsync -a --delete /var/lib/docker/volumes/kloud_kloud_objects/_data/objects/ /mnt/backups/kloud-objects/
   ```

> **Regra de ouro de consistência:** faça o snapshot/dump do **PostgreSQL primeiro** (ou com `KLOUD_GC_GRACE_PERIOD` > duração do backup) e copie os blobs em seguida; blobs gravados após o dump apenas ficam órfãos até o próximo `kloud admin gc`, sem causar referências quebradas.

---

## 5. Rotação de chave mestra (`KLOUD_ENCRYPTION_KEY`)

Se você executar `kloud admin rotate-key --old-key ... --new-key ...`:

1. **Faça um novo backup imediatamente após a rotação.**
2. Guarde o histórico da `KLOUD_ENCRYPTION_KEY` antiga no cofre de segredos durante todo o período de retenção dos backups anteriores.
3. Para restaurar um backup antigo criado antes da rotação, configure temporariamente a chave antiga em `KLOUD_ENCRYPTION_KEY`, execute `kloud admin restore` e depois rode `kloud admin rotate-key` novamente se desejar migrar para a chave nova.

---

## 6. Checklist periódico de Disaster Recovery

- [ ] **Semanal:** confirmar execução bem-sucedida de `kloud admin verify-backup` no backup mais recente.
- [ ] **Mensal:** executar um teste real de `kloud admin restore` em um ambiente/container isolado e confirmar `corrupted: 0` e `missing: 0` no `scrub` pós-restore.
- [ ] **Mensal:** validar cópia offsite da `KLOUD_ENCRYPTION_KEY` em cofre separado do destino dos backups.
