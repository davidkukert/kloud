package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/backup"
	"github.com/davidkukert/kloud/internal/billing"
	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/lifecycle"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

func runAdminCLI(ctx context.Context, cfg *config.Config, pool *pgxpool.Pool, svc *service.StorageService, lcWorker *lifecycle.Worker, billingSvc *billing.Service, args []string) int {
	if len(args) == 0 {
		printAdminUsage()
		return 1
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "reset-password":
		fs := flag.NewFlagSet("admin reset-password", flag.ContinueOnError)
		userID := fs.String("user", "", "username ou e-mail do usuário")
		password := fs.String("password", "", "nova senha (mínimo 6 caracteres)")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		if strings.TrimSpace(*userID) == "" || len(*password) < 6 {
			fmt.Fprintln(os.Stderr, "erro: informe --user e --password (mínimo 6 caracteres)")
			return 1
		}
		if len(*password) > 72 {
			fmt.Fprintln(os.Stderr, "erro: a senha deve ter no máximo 72 bytes")
			return 1
		}
		u, err := svc.Users.GetUserByUsernameOrEmail(ctx, strings.TrimSpace(*userID))
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro: usuário %q não encontrado: %v\n", *userID, err)
			return 1
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(*password), bcrypt.DefaultCost)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gerar hash: %v\n", err)
			return 1
		}
		h := string(hash)
		if _, err := svc.Users.UpdateUser(ctx, u.ID, nil, nil, &h, nil); err != nil {
			fmt.Fprintf(os.Stderr, "erro ao atualizar senha: %v\n", err)
			return 1
		}
		if err := svc.Users.DeleteUserSessions(ctx, u.ID); err != nil {
			fmt.Fprintf(os.Stderr, "aviso: falha ao revogar sessões: %v\n", err)
		}
		fmt.Printf("Senha atualizada para %s (%s)\n", u.Username, u.Email)
		return 0

	case "create-key":
		fs := flag.NewFlagSet("admin create-key", flag.ContinueOnError)
		username := fs.String("user", "", "username ou e-mail do usuário")
		name := fs.String("name", "CLI Key", "descrição da chave")
		bucketsCSV := fs.String("buckets", "", "lista de buckets permitidos separados por vírgula")
		prefix := fs.String("prefix", "", "prefixo permitido (ex: equipe-a/)")
		perms := fs.String("permissions", model.KeyPermReadWrite, "permissões: read, write ou readwrite")
		expDays := fs.Int("expires-days", 0, "expiração em dias (0 = sem expiração)")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		if strings.TrimSpace(*username) == "" {
			fmt.Fprintln(os.Stderr, "erro: informe --user")
			return 1
		}
		u, err := svc.Users.GetUserByUsernameOrEmail(ctx, strings.TrimSpace(*username))
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro: usuário %q não encontrado: %v\n", *username, err)
			return 1
		}
		var allowed []string
		if strings.TrimSpace(*bucketsCSV) != "" {
			for _, b := range strings.Split(*bucketsCSV, ",") {
				if trimmed := strings.TrimSpace(b); trimmed != "" {
					allowed = append(allowed, trimmed)
				}
			}
		}
		var expiresAt *time.Time
		if *expDays > 0 {
			t := time.Now().UTC().Add(time.Duration(*expDays) * 24 * time.Hour)
			expiresAt = &t
		}
		ak, sk, err := svc.CreateScopedAccessKey(ctx, u.ID, *name, allowed, *prefix, *perms, expiresAt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao criar chave: %v\n", err)
			return 1
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"access_key_id":     ak.AccessKeyID,
			"secret_access_key": sk,
			"permissions":       ak.Permissions,
			"allowed_buckets":   ak.AllowedBuckets,
			"allowed_prefix":    ak.AllowedPrefix,
			"expires_at":        ak.ExpiresAt,
		})
		return 0

	case "rotate-key":
		fs := flag.NewFlagSet("admin rotate-key", flag.ContinueOnError)
		oldKey := fs.String("old-key", "", "chave mestra atual (KLOUD_ENCRYPTION_KEY)")
		newKey := fs.String("new-key", "", "nova chave mestra")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		if *oldKey == "" || *newKey == "" {
			fmt.Fprintln(os.Stderr, "erro: informe --old-key e --new-key")
			return 1
		}
		oldCipher, err := crypto.NewCipher(*oldKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao inicializar chave antiga: %v\n", err)
			return 1
		}
		newCipher, err := crypto.NewCipher(*newKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao inicializar chave nova: %v\n", err)
			return 1
		}
		counts, err := svc.RotateMasterKey(ctx, oldCipher, newCipher)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro na rotação da chave mestra: %v\n", err)
			return 1
		}
		out, _ := json.MarshalIndent(map[string]any{"status": "rotated", "counts": counts}, "", "  ")
		fmt.Println(string(out))
		return 0

	case "gc":
		rep, err := lcWorker.RunGCOnce(ctx, cfg.GCGracePeriod)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro no GC: %v\n", err)
			return 1
		}
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return 0

	case "lifecycle":
		rep, err := lcWorker.RunLifecycleOnce(ctx, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro no lifecycle: %v\n", err)
			return 1
		}
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return 0

	case "scrub":
		rep, err := lcWorker.RunScrubOnce(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro no scrub: %v\n", err)
			return 1
		}
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		if rep.Corrupted+rep.Missing > 0 {
			return 2
		}
		return 0

	case "export-config":
		buckets, err := svc.Buckets.ListBuckets(ctx, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao listar buckets: %v\n", err)
			return 1
		}
		type bucketExport struct {
			model.Bucket
			ReplicationRules []model.ReplicationRule `json:"replication_rules,omitempty"`
			CustomDomains    []model.BucketDomain    `json:"custom_domains,omitempty"`
		}
		exported := make([]bucketExport, 0, len(buckets))
		for _, b := range buckets {
			var rules []model.ReplicationRule
			if svc.Replication != nil {
				if rr, rErr := svc.Replication.ListRulesByBucket(ctx, b.ID); rErr == nil {
					for i := range rr {
						rr[i].DestSecretEnc = ""
					}
					rules = rr
				}
			}
			var domains []model.BucketDomain
			if svc.Domains != nil {
				if dd, dErr := svc.Domains.ListDomainsByBucket(ctx, b.ID); dErr == nil {
					for i := range dd {
						svc.PopulateDomainHints(&dd[i])
					}
					domains = dd
				}
			}
			exported = append(exported, bucketExport{Bucket: b, ReplicationRules: rules, CustomDomains: domains})
		}
		_ = pool
		payload := map[string]any{
			"exported_at": time.Now().UTC(),
			"region":      cfg.Region,
			"buckets":     exported,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			fmt.Fprintf(os.Stderr, "erro ao serializar JSON: %v\n", err)
			return 1
		}
		return 0

	case "verify-domain":
		fs := flag.NewFlagSet("admin verify-domain", flag.ContinueOnError)
		domainArg := fs.String("domain", "", "domínio personalizado cadastrado (ex.: cdn.meusite.com.br)")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		host := strings.ToLower(strings.Trim(strings.TrimSpace(*domainArg), "."))
		if host == "" {
			fmt.Fprintln(os.Stderr, "erro: informe --domain")
			return 1
		}
		dom, err := svc.Domains.GetDomainByHost(ctx, host)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro: domínio %q não encontrado: %v\n", host, err)
			return 1
		}
		updated, err := svc.VerifyBucketDomain(ctx, dom.ID, true)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao verificar domínio: %v\n", err)
			return 1
		}
		out, _ := json.MarshalIndent(updated, "", "  ")
		fmt.Println(string(out))
		return 0

	case "billing-snapshot":
		fs := flag.NewFlagSet("admin billing-snapshot", flag.ContinueOnError)
		hours := fs.Float64("hours", 1.0, "peso em horas do snapshot de armazenamento")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		count, err := billingSvc.RunSnapshot(ctx, *hours)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro no snapshot de armazenamento: %v\n", err)
			return 1
		}
		out, _ := json.MarshalIndent(map[string]any{"buckets_sampled": count, "hours": *hours}, "", "  ")
		fmt.Println(string(out))
		return 0

	case "billing-generate":
		fs := flag.NewFlagSet("admin billing-generate", flag.ContinueOnError)
		month := fs.String("month", "", "mês de referência YYYY-MM (padrão: mês atual)")
		userRef := fs.String("user", "", "username ou e-mail opcional para gerar fatura individual")
		orgRef := fs.String("org", "", "UUID da organização opcional para gerar fatura individual")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		if strings.TrimSpace(*orgRef) != "" {
			orgID, err := uuid.Parse(strings.TrimSpace(*orgRef))
			if err != nil {
				fmt.Fprintf(os.Stderr, "erro: --org inválido: %v\n", err)
				return 1
			}
			inv, err := billingSvc.GenerateInvoiceForUser(ctx, orgID, *month, nil, "cli")
			if err != nil {
				fmt.Fprintf(os.Stderr, "erro ao gerar fatura: %v\n", err)
				return 1
			}
			out, _ := json.MarshalIndent(inv, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		if strings.TrimSpace(*userRef) != "" {
			u, err := svc.Users.GetUserByUsernameOrEmail(ctx, strings.TrimSpace(*userRef))
			if err != nil {
				fmt.Fprintf(os.Stderr, "erro: usuário %q não encontrado: %v\n", *userRef, err)
				return 1
			}
			inv, err := billingSvc.GenerateInvoiceForUser(ctx, u.ID, *month, nil, "cli")
			if err != nil {
				fmt.Fprintf(os.Stderr, "erro ao gerar fatura: %v\n", err)
				return 1
			}
			out, _ := json.MarshalIndent(inv, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		created, skipped, err := billingSvc.GenerateInvoicesForMonth(ctx, *month, nil, "cli")
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gerar faturas: %v\n", err)
			return 1
		}
		out, _ := json.MarshalIndent(map[string]any{
			"created_count": len(created),
			"skipped_count": skipped,
			"invoices":      created,
		}, "", "  ")
		fmt.Println(string(out))
		return 0

	case "test-email":
		fs := flag.NewFlagSet("admin test-email", flag.ContinueOnError)
		to := fs.String("to", "", "endereço de e-mail destinatário")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		if strings.TrimSpace(*to) == "" {
			fmt.Fprintln(os.Stderr, "erro: informe --to <email>")
			return 1
		}
		if svc.Mailer == nil {
			fmt.Fprintln(os.Stderr, "erro: mailer não inicializado")
			return 1
		}
		if err := svc.Mailer.SendWelcomeEmail(ctx, strings.TrimSpace(*to), "admin-test", cfg.ConsolePublicURL); err != nil {
			fmt.Fprintf(os.Stderr, "erro ao enviar e-mail: %v\n", err)
			return 1
		}
		fmt.Printf("OK: e-mail de teste enviado via driver %q para %s\n", svc.Mailer.Driver(), strings.TrimSpace(*to))
		return 0

	case "backup":
		fs := flag.NewFlagSet("admin backup", flag.ContinueOnError)
		output := fs.String("output", "", "caminho do arquivo .tar.zst de saída (padrão: kloud-backup-<timestamp>.tar.zst)")
		skipBlobs := fs.Bool("skip-blobs", false, "exportar apenas metadados do PostgreSQL (sem blobs de KLOUD_DATA_DIR)")
		allowMissing := fs.Bool("allow-missing-blobs", false, "continuar backup mesmo se algum blob referenciado estiver ausente no disco")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		outPath := strings.TrimSpace(*output)
		if outPath == "" {
			outPath = fmt.Sprintf("kloud-backup-%s.tar.zst", time.Now().UTC().Format("20060102-150405Z"))
		}
		rep, err := backup.Create(ctx, pool, svc.Store, backup.BackupOptions{
			OutputPath:               outPath,
			Region:                   cfg.Region,
			EncryptionKeyFingerprint: svc.Cipher.Fingerprint(),
			SkipBlobs:                *skipBlobs,
			AllowMissingBlobs:        *allowMissing,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao criar backup: %v\n", err)
			return 1
		}
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return 0

	case "verify-backup":
		fs := flag.NewFlagSet("admin verify-backup", flag.ContinueOnError)
		input := fs.String("input", "", "caminho do arquivo .tar.zst de backup")
		ignoreKey := fs.Bool("ignore-key-mismatch", false, "não falhar se KLOUD_ENCRYPTION_KEY diferir do backup")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		if strings.TrimSpace(*input) == "" {
			fmt.Fprintln(os.Stderr, "erro: informe --input <arquivo.tar.zst>")
			return 1
		}
		fp := svc.Cipher.Fingerprint()
		if *ignoreKey {
			fp = ""
		}
		rep, err := backup.Verify(strings.TrimSpace(*input), fp)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao verificar backup: %v\n", err)
			return 1
		}
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		if !rep.Valid {
			return 2
		}
		return 0

	case "restore":
		fs := flag.NewFlagSet("admin restore", flag.ContinueOnError)
		input := fs.String("input", "", "caminho do arquivo .tar.zst de backup")
		yes := fs.Bool("yes", false, "confirmar substituição completa dos dados do banco atual")
		skipBlobs := fs.Bool("skip-blobs", false, "restaurar apenas metadados no PostgreSQL (não sobrescrever blobs em disco)")
		ignoreKey := fs.Bool("ignore-key-mismatch", false, "permitir restore mesmo se KLOUD_ENCRYPTION_KEY diferir do backup")
		verifyScrub := fs.Bool("verify-scrub", true, "executar scrub SHA-256 dos objetos restaurados após o restore")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		if strings.TrimSpace(*input) == "" {
			fmt.Fprintln(os.Stderr, "erro: informe --input <arquivo.tar.zst>")
			return 1
		}
		if !*yes {
			fmt.Fprintln(os.Stderr, "erro: operação destrutiva; passe --yes para confirmar a substituição do banco atual")
			return 1
		}
		rep, err := backup.Restore(ctx, pool, svc.Store, backup.RestoreOptions{
			InputPath:                strings.TrimSpace(*input),
			EncryptionKeyFingerprint: svc.Cipher.Fingerprint(),
			SkipBlobs:                *skipBlobs,
			IgnoreKeyMismatch:        *ignoreKey,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao restaurar backup: %v\n", err)
			return 1
		}
		payload := map[string]any{"restore": rep}
		exitCode := 0
		if *verifyScrub && !*skipBlobs {
			scrubRep, sErr := lcWorker.RunScrubOnce(ctx)
			if sErr != nil {
				fmt.Fprintf(os.Stderr, "aviso: restore concluído, mas falha no scrub pós-restore: %v\n", sErr)
				exitCode = 2
			} else {
				payload["scrub"] = scrubRep
				if scrubRep.Corrupted+scrubRep.Missing > 0 {
					exitCode = 2
				}
			}
		}
		out, _ := json.MarshalIndent(payload, "", "  ")
		fmt.Println(string(out))
		return exitCode

	case "transfer-org":
		fs := flag.NewFlagSet("admin transfer-org", flag.ContinueOnError)
		orgRef := fs.String("org", "", "UUID ou slug da organização")
		toUser := fs.String("to", "", "username ou e-mail do novo proprietário")
		prevRole := fs.String("previous-owner-role", model.OrgRoleAdmin, "papel do proprietário anterior (owner, admin, developer, billing, viewer)")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		if strings.TrimSpace(*orgRef) == "" || strings.TrimSpace(*toUser) == "" {
			fmt.Fprintln(os.Stderr, "erro: informe --org <uuid|slug> e --to <user>")
			return 1
		}
		if svc.Orgs == nil {
			fmt.Fprintln(os.Stderr, "erro: repositório de organizações indisponível")
			return 1
		}
		var org *model.Organization
		var err error
		if orgID, perr := uuid.Parse(strings.TrimSpace(*orgRef)); perr == nil {
			org, err = svc.Orgs.GetOrgByID(ctx, orgID)
		} else {
			org, err = svc.Orgs.GetOrgBySlug(ctx, strings.TrimSpace(*orgRef))
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro: organização %q não encontrada: %v\n", *orgRef, err)
			return 1
		}
		target, err := svc.Users.GetUserByUsernameOrEmail(ctx, strings.TrimSpace(*toUser))
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro: usuário %q não encontrado: %v\n", *toUser, err)
			return 1
		}
		res, err := svc.Orgs.TransferOwnership(ctx, org.ID, nil, target.ID, *prevRole)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao transferir propriedade da organização: %v\n", err)
			return 1
		}
		out, _ := json.MarshalIndent(map[string]any{
			"status":              "transferred",
			"org":                 res.Org,
			"previous_owner_id":   res.PreviousOwnerID,
			"previous_owner_role": res.PreviousOwnerRole,
			"new_owner_id":        res.NewOwnerID,
			"buckets_transferred": res.BucketsTransferred,
		}, "", "  ")
		fmt.Println(string(out))
		return 0
	default:
		fmt.Fprintf(os.Stderr, "subcomando admin desconhecido: %q\n", sub)
		printAdminUsage()
		return 1
	}
}

func printAdminUsage() {
	fmt.Fprintln(os.Stderr, `Uso: kloud admin <comando> [opções]

Comandos disponíveis:
  reset-password   --user <id> --password <nova_senha>
  create-key       --user <id> [--name <desc>] [--buckets a,b] [--prefix p/] [--permissions read|write|readwrite] [--expires-days N]
  rotate-key       --old-key <atual> --new-key <nova>
  backup           [--output <arquivo.tar.zst>] [--skip-blobs] [--allow-missing-blobs]
  verify-backup    --input <arquivo.tar.zst> [--ignore-key-mismatch]
  restore          --input <arquivo.tar.zst> --yes [--skip-blobs] [--ignore-key-mismatch] [--verify-scrub=true]
  gc
  lifecycle
  scrub
  verify-domain    --domain <host>
  transfer-org     --org <uuid|slug> --to <user> [--previous-owner-role admin]
  billing-snapshot [--hours 1.0]
  billing-generate [--month YYYY-MM] [--user <id> | --org <uuid>]
  test-email       --to <email>
  export-config`)
}
