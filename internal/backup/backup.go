package backup

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/storage"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/klauspost/compress/zstd"
)

const FormatVersion = 1

// TableEntry describes one PostgreSQL table dump inside a Kloud backup archive.
type TableEntry struct {
	Name     string   `json:"name"`
	Columns  []string `json:"columns"`
	RowCount int64    `json:"row_count"`
	Bytes    int64    `json:"bytes"`
	SHA256   string   `json:"sha256"`
}

// BlobEntry describes one immutable on-disk blob archived from KLOUD_DATA_DIR.
type BlobEntry struct {
	StorageKey string `json:"storage_key"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
}

// Manifest is stored as manifest.json inside every .tar.zst backup archive.
type Manifest struct {
	FormatVersion            int          `json:"format_version"`
	CreatedAt                time.Time    `json:"created_at"`
	Region                   string       `json:"region,omitempty"`
	PGVersion                string       `json:"pg_version"`
	EncryptionKeyFingerprint string       `json:"encryption_key_fingerprint,omitempty"`
	IncludesBlobs            bool         `json:"includes_blobs"`
	AppliedMigrations        []string     `json:"applied_migrations"`
	Tables                   []TableEntry `json:"tables"`
	Blobs                    []BlobEntry  `json:"blobs"`
	MissingBlobs             []string     `json:"missing_blobs,omitempty"`
}

// BackupOptions controls archive creation.
type BackupOptions struct {
	OutputPath               string
	Region                   string
	EncryptionKeyFingerprint string
	SkipBlobs                bool
	AllowMissingBlobs        bool
}

// BackupReport summarizes a completed backup archive.
type BackupReport struct {
	OutputPath    string   `json:"output_path"`
	ArchiveBytes  int64    `json:"archive_bytes"`
	TablesBacked  int      `json:"tables_backed"`
	RowsBacked    int64    `json:"rows_backed"`
	BlobsBacked   int      `json:"blobs_backed"`
	BlobBytes     int64    `json:"blob_bytes"`
	MissingBlobs  []string `json:"missing_blobs,omitempty"`
	DurationMS    int64    `json:"duration_ms"`
	Manifest      Manifest `json:"manifest"`
}

// VerifyReport describes offline integrity verification of a backup archive.
type VerifyReport struct {
	InputPath      string    `json:"input_path"`
	Valid          bool      `json:"valid"`
	KeyMatches     bool      `json:"key_matches"`
	TablesVerified int       `json:"tables_verified"`
	BlobsVerified  int       `json:"blobs_verified"`
	Errors         []string  `json:"errors,omitempty"`
	Manifest       *Manifest `json:"manifest,omitempty"`
}

// RestoreOptions controls archive restoration.
type RestoreOptions struct {
	InputPath                string
	EncryptionKeyFingerprint string
	SkipBlobs                bool
	IgnoreKeyMismatch        bool
}

// RestoreReport summarizes a completed restore operation.
type RestoreReport struct {
	InputPath      string `json:"input_path"`
	TablesRestored int    `json:"tables_restored"`
	RowsRestored   int64  `json:"rows_restored"`
	BlobsRestored  int    `json:"blobs_restored"`
	BlobBytes      int64  `json:"blob_bytes"`
	DurationMS     int64  `json:"duration_ms"`
}

// Create produces a transactionally consistent .tar.zst backup of PostgreSQL tables and referenced KLOUD_DATA_DIR blobs.
func Create(ctx context.Context, pool *pgxpool.Pool, store *storage.LocalStore, opts BackupOptions) (*BackupReport, error) {
	if strings.TrimSpace(opts.OutputPath) == "" {
		return nil, errors.New("output path is required")
	}
	if !opts.SkipBlobs && store == nil {
		return nil, errors.New("local store is required when including blobs")
	}

	start := time.Now()
	outAbs, err := filepath.Abs(opts.OutputPath)
	if err != nil {
		return nil, fmt.Errorf("resolve output path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(outAbs), 0o750); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}

	stagingDir, err := os.MkdirTemp("", "kloud-backup-stage-*")
	if err != nil {
		return nil, fmt.Errorf("create staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stagingDir) }()

	tmpOut := filepath.Join(filepath.Dir(outAbs), fmt.Sprintf(".kloud-backup-%s.tmp", uuid.NewString()))
	outFile, err := os.OpenFile(tmpOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return nil, fmt.Errorf("create temp backup file: %w", err)
	}
	cleanupOut := true
	defer func() {
		if cleanupOut {
			_ = outFile.Close()
			_ = os.Remove(tmpOut)
		}
	}()

	zw, err := zstd.NewWriter(outFile)
	if err != nil {
		return nil, fmt.Errorf("create zstd writer: %w", err)
	}
	tw := tar.NewWriter(zw)

	// Open a single REPEATABLE READ READ ONLY snapshot so all table dumps and referenced blob keys match one exact point in time.
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return nil, fmt.Errorf("begin snapshot tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var pgVersion string
	if err := tx.QueryRow(ctx, `SHOW server_version`).Scan(&pgVersion); err != nil {
		return nil, fmt.Errorf("read postgres version: %w", err)
	}

	appliedMigrations, err := listAppliedMigrations(ctx, tx)
	if err != nil {
		return nil, fmt.Errorf("list applied migrations: %w", err)
	}

	tables, selfFKTables, err := discoverTablesTopoOrder(ctx, tx)
	if err != nil {
		return nil, fmt.Errorf("discover tables: %w", err)
	}

	manifest := Manifest{
		FormatVersion:            FormatVersion,
		CreatedAt:                start.UTC(),
		Region:                   opts.Region,
		PGVersion:                pgVersion,
		EncryptionKeyFingerprint: opts.EncryptionKeyFingerprint,
		IncludesBlobs:            !opts.SkipBlobs,
		AppliedMigrations:        appliedMigrations,
		Tables:                   make([]TableEntry, 0, len(tables)),
		Blobs:                    make([]BlobEntry, 0),
	}

	var totalRows int64
	for _, tbl := range tables {
		cols, err := listTableColumns(ctx, tx, tbl)
		if err != nil {
			return nil, fmt.Errorf("list columns for %s: %w", tbl, err)
		}
		if len(cols) == 0 {
			continue
		}

		stagePath := filepath.Join(stagingDir, tbl+".copy")
		sf, err := os.Create(stagePath)
		if err != nil {
			return nil, fmt.Errorf("create stage file for %s: %w", tbl, err)
		}
		h := sha256.New()
		mw := io.MultiWriter(sf, h)

		copySQL := buildCopyOutSQL(tbl, cols, selfFKTables[tbl])
		tag, err := tx.Conn().PgConn().CopyTo(ctx, mw, copySQL)
		closeErr := sf.Close()
		if err != nil {
			return nil, fmt.Errorf("copy table %s: %w", tbl, err)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close stage file for %s: %w", tbl, closeErr)
		}

		st, err := os.Stat(stagePath)
		if err != nil {
			return nil, fmt.Errorf("stat stage file for %s: %w", tbl, err)
		}
		sumHex := hex.EncodeToString(h.Sum(nil))
		if err := addFileToTar(tw, "db/"+tbl+".copy", stagePath, st.Size(), start.UTC()); err != nil {
			return nil, fmt.Errorf("archive table %s: %w", tbl, err)
		}
		_ = os.Remove(stagePath)

		rows := tag.RowsAffected()
		totalRows += rows
		manifest.Tables = append(manifest.Tables, TableEntry{
			Name:     tbl,
			Columns:  cols,
			RowCount: rows,
			Bytes:    st.Size(),
			SHA256:   sumHex,
		})
	}

	var storageKeys []string
	if !opts.SkipBlobs {
		storageKeys, err = listReferencedStorageKeys(ctx, tx)
		if err != nil {
			return nil, fmt.Errorf("list referenced blobs: %w", err)
		}
	}

	// Snapshot transaction is no longer needed once DB metadata and referenced blob keys have been captured.
	_ = tx.Rollback(ctx)

	var totalBlobBytes int64
	if !opts.SkipBlobs {
		for _, sk := range storageKeys {
			cleaned := filepath.ToSlash(filepath.Clean(strings.TrimPrefix(sk, "/")))
			f, err := store.Open(cleaned)
			if err != nil {
				if os.IsNotExist(err) {
					manifest.MissingBlobs = append(manifest.MissingBlobs, cleaned)
					continue
				}
				return nil, fmt.Errorf("open blob %s: %w", cleaned, err)
			}
			st, err := f.Stat()
			if err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("stat blob %s: %w", cleaned, err)
			}
			hdr := &tar.Header{
				Name:    "blobs/" + cleaned,
				Mode:    0o640,
				Size:    st.Size(),
				ModTime: st.ModTime().UTC(),
			}
			if err := tw.WriteHeader(hdr); err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("write tar header for %s: %w", cleaned, err)
			}
			h := sha256.New()
			written, err := io.Copy(io.MultiWriter(tw, h), f)
			_ = f.Close()
			if err != nil {
				return nil, fmt.Errorf("copy blob %s: %w", cleaned, err)
			}
			if written != st.Size() {
				return nil, fmt.Errorf("short read on blob %s: got %d want %d", cleaned, written, st.Size())
			}
			totalBlobBytes += written
			manifest.Blobs = append(manifest.Blobs, BlobEntry{
				StorageKey: cleaned,
				Size:       written,
				SHA256:     hex.EncodeToString(h.Sum(nil)),
			})
		}
		if len(manifest.MissingBlobs) > 0 && !opts.AllowMissingBlobs {
			return nil, fmt.Errorf("backup abortado: %d blob(s) referenciado(s) ausente(s) no disco (ex.: %s); use --allow-missing-blobs para ignorar", len(manifest.MissingBlobs), manifest.MissingBlobs[0])
		}
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:    "manifest.json",
		Mode:    0o640,
		Size:    int64(len(manifestBytes)),
		ModTime: start.UTC(),
	}); err != nil {
		return nil, fmt.Errorf("write manifest header: %w", err)
	}
	if _, err := tw.Write(manifestBytes); err != nil {
		return nil, fmt.Errorf("write manifest body: %w", err)
	}

	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("close tar writer: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("close zstd writer: %w", err)
	}
	if err := outFile.Sync(); err != nil {
		return nil, fmt.Errorf("sync backup file: %w", err)
	}
	if err := outFile.Close(); err != nil {
		return nil, fmt.Errorf("close backup file: %w", err)
	}
	if err := os.Rename(tmpOut, outAbs); err != nil {
		return nil, fmt.Errorf("commit backup file: %w", err)
	}
	cleanupOut = false

	st, err := os.Stat(outAbs)
	if err != nil {
		return nil, fmt.Errorf("stat backup file: %w", err)
	}

	return &BackupReport{
		OutputPath:   outAbs,
		ArchiveBytes: st.Size(),
		TablesBacked: len(manifest.Tables),
		RowsBacked:   totalRows,
		BlobsBacked:  len(manifest.Blobs),
		BlobBytes:    totalBlobBytes,
		MissingBlobs: manifest.MissingBlobs,
		DurationMS:   time.Since(start).Milliseconds(),
		Manifest:     manifest,
	}, nil
}

// Verify streams a .tar.zst backup archive and validates every table dump, blob checksum, and master key fingerprint.
func Verify(inputPath string, expectedKeyFingerprint string) (*VerifyReport, error) {
	rep := &VerifyReport{
		InputPath:  inputPath,
		Valid:      false,
		KeyMatches: true,
	}

	f, err := os.Open(inputPath)
	if err != nil {
		return nil, fmt.Errorf("open backup archive: %w", err)
	}
	defer func() { _ = f.Close() }()

	zr, err := zstd.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("open zstd stream: %w", err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)

	type fileDigest struct {
		size   int64
		sha256 string
	}
	actual := make(map[string]fileDigest)
	var manifest *Manifest

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("erro ao ler tar: %v", err))
			return rep, nil
		}
		name := filepath.ToSlash(filepath.Clean(hdr.Name))
		if strings.HasPrefix(name, "../") || strings.HasPrefix(name, "/") {
			rep.Errors = append(rep.Errors, fmt.Sprintf("caminho inválido no arquivo: %q", hdr.Name))
			continue
		}
		if name == "manifest.json" {
			raw, err := io.ReadAll(io.LimitReader(tr, 32*1024*1024))
			if err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("erro ao ler manifest.json: %v", err))
				return rep, nil
			}
			var m Manifest
			if err := json.Unmarshal(raw, &m); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("manifest.json inválido: %v", err))
				return rep, nil
			}
			manifest = &m
			continue
		}
		if _, dup := actual[name]; dup {
			rep.Errors = append(rep.Errors, fmt.Sprintf("entrada duplicada no arquivo: %s", name))
			continue
		}
		h := sha256.New()
		n, err := io.Copy(h, tr)
		if err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("erro ao ler entrada %s: %v", name, err))
			return rep, nil
		}
		actual[name] = fileDigest{
			size:   n,
			sha256: hex.EncodeToString(h.Sum(nil)),
		}
	}

	if manifest == nil {
		rep.Errors = append(rep.Errors, "manifest.json ausente no arquivo de backup")
		return rep, nil
	}
	rep.Manifest = manifest

	if manifest.FormatVersion != FormatVersion {
		rep.Errors = append(rep.Errors, fmt.Sprintf("versão de formato não suportada: %d", manifest.FormatVersion))
	}
	if expectedKeyFingerprint != "" && manifest.EncryptionKeyFingerprint != "" && manifest.EncryptionKeyFingerprint != expectedKeyFingerprint {
		rep.KeyMatches = false
		rep.Errors = append(rep.Errors, "KLOUD_ENCRYPTION_KEY atual não corresponde à chave usada na criação do backup")
	}

	expectedEntries := make(map[string]struct{}, len(manifest.Tables)+len(manifest.Blobs))
	for _, tbl := range manifest.Tables {
		key := "db/" + tbl.Name + ".copy"
		expectedEntries[key] = struct{}{}
		got, ok := actual[key]
		if !ok {
			rep.Errors = append(rep.Errors, fmt.Sprintf("dump da tabela %s ausente", tbl.Name))
			continue
		}
		if got.size != tbl.Bytes || got.sha256 != tbl.SHA256 {
			rep.Errors = append(rep.Errors, fmt.Sprintf("checksum divergente na tabela %s", tbl.Name))
			continue
		}
		rep.TablesVerified++
	}
	for _, b := range manifest.Blobs {
		key := "blobs/" + filepath.ToSlash(filepath.Clean(strings.TrimPrefix(b.StorageKey, "/")))
		expectedEntries[key] = struct{}{}
		got, ok := actual[key]
		if !ok {
			rep.Errors = append(rep.Errors, fmt.Sprintf("blob ausente no arquivo: %s", b.StorageKey))
			continue
		}
		if got.size != b.Size || got.sha256 != b.SHA256 {
			rep.Errors = append(rep.Errors, fmt.Sprintf("checksum divergente no blob %s", b.StorageKey))
			continue
		}
		rep.BlobsVerified++
	}
	for name := range actual {
		if _, ok := expectedEntries[name]; !ok {
			rep.Errors = append(rep.Errors, fmt.Sprintf("entrada inesperada não listada no manifesto: %s", name))
		}
	}

	rep.Valid = len(rep.Errors) == 0
	return rep, nil
}

// Restore verifies a backup archive, restores blobs atomically into store, and replaces database rows in a single transaction.
func Restore(ctx context.Context, pool *pgxpool.Pool, store *storage.LocalStore, opts RestoreOptions) (*RestoreReport, error) {
	if strings.TrimSpace(opts.InputPath) == "" {
		return nil, errors.New("input path is required")
	}
	start := time.Now()

	checkFP := opts.EncryptionKeyFingerprint
	if opts.IgnoreKeyMismatch {
		checkFP = ""
	}
	vrep, err := Verify(opts.InputPath, checkFP)
	if err != nil {
		return nil, fmt.Errorf("verify backup: %w", err)
	}
	if !vrep.Valid || vrep.Manifest == nil {
		return nil, fmt.Errorf("backup inválido ou corrompido: %s", strings.Join(vrep.Errors, "; "))
	}
	manifest := vrep.Manifest

	restoreBlobs := manifest.IncludesBlobs && !opts.SkipBlobs
	if restoreBlobs && store == nil {
		return nil, errors.New("local store is required to restore blobs")
	}

	// Ensure target database schema already includes all migrations recorded in the backup.
	if err := checkTargetMigrations(ctx, pool, manifest.AppliedMigrations); err != nil {
		return nil, err
	}

	// Stage DB dumps and write blobs atomically from the archive.
	stagingDir, err := os.MkdirTemp("", "kloud-restore-stage-*")
	if err != nil {
		return nil, fmt.Errorf("create restore staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stagingDir) }()

	expectedBlobs := make(map[string]BlobEntry, len(manifest.Blobs))
	for _, b := range manifest.Blobs {
		expectedBlobs["blobs/"+filepath.ToSlash(filepath.Clean(strings.TrimPrefix(b.StorageKey, "/")))] = b
	}
	expectedTables := make(map[string]TableEntry, len(manifest.Tables))
	for _, t := range manifest.Tables {
		expectedTables["db/"+t.Name+".copy"] = t
	}

	f, err := os.Open(opts.InputPath)
	if err != nil {
		return nil, fmt.Errorf("open backup archive: %w", err)
	}
	defer func() { _ = f.Close() }()

	zr, err := zstd.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("open zstd stream: %w", err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)
	var blobsRestored int
	var blobBytes int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read backup archive: %w", err)
		}
		name := filepath.ToSlash(filepath.Clean(hdr.Name))
		if name == "manifest.json" {
			continue
		}
		if tEntry, ok := expectedTables[name]; ok {
			dst := filepath.Join(stagingDir, tEntry.Name+".copy")
			sf, err := os.Create(dst)
			if err != nil {
				return nil, fmt.Errorf("stage table %s: %w", tEntry.Name, err)
			}
			h := sha256.New()
			n, copyErr := io.Copy(io.MultiWriter(sf, h), tr)
			closeErr := sf.Close()
			if copyErr != nil {
				return nil, fmt.Errorf("extract table %s: %w", tEntry.Name, copyErr)
			}
			if closeErr != nil {
				return nil, fmt.Errorf("close staged table %s: %w", tEntry.Name, closeErr)
			}
			if n != tEntry.Bytes || hex.EncodeToString(h.Sum(nil)) != tEntry.SHA256 {
				return nil, fmt.Errorf("checksum mismatch while extracting table %s", tEntry.Name)
			}
			continue
		}
		if bEntry, ok := expectedBlobs[name]; ok && restoreBlobs {
			n, sumHex, err := store.WriteRawBlob(bEntry.StorageKey, tr)
			if err != nil {
				return nil, fmt.Errorf("restore blob %s: %w", bEntry.StorageKey, err)
			}
			if n != bEntry.Size || sumHex != bEntry.SHA256 {
				return nil, fmt.Errorf("checksum mismatch while restoring blob %s", bEntry.StorageKey)
			}
			blobsRestored++
			blobBytes += n
		}
	}

	// Restore database tables inside a single atomic transaction.
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin restore tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Truncate all current public tables (except schema_migrations) so stale rows don't violate FKs or survive restore.
	targetTables, _, err := discoverTablesTopoOrder(ctx, tx)
	if err != nil {
		return nil, fmt.Errorf("discover target tables: %w", err)
	}
	if len(targetTables) > 0 {
		quoted := make([]string, len(targetTables))
		for i, t := range targetTables {
			quoted[i] = pgx.Identifier{"public", t}.Sanitize()
		}
		if _, err := tx.Exec(ctx, "TRUNCATE TABLE "+strings.Join(quoted, ", ")+" RESTART IDENTITY CASCADE"); err != nil {
			return nil, fmt.Errorf("truncate target tables: %w", err)
		}
	}

	// Order restored tables according to target DB FK graph (parents before children).
	orderIndex := make(map[string]int, len(targetTables))
	for i, t := range targetTables {
		orderIndex[t] = i
	}
	sortedTables := append([]TableEntry(nil), manifest.Tables...)
	sort.SliceStable(sortedTables, func(i, j int) bool {
		oi, oki := orderIndex[sortedTables[i].Name]
		oj, okj := orderIndex[sortedTables[j].Name]
		if oki && okj {
			return oi < oj
		}
		return i < j
	})

	var totalRows int64
	for _, tEntry := range sortedTables {
		if _, exists := orderIndex[tEntry.Name]; !exists {
			return nil, fmt.Errorf("tabela %q do backup não existe no banco de destino", tEntry.Name)
		}
		stagePath := filepath.Join(stagingDir, tEntry.Name+".copy")
		sf, err := os.Open(stagePath)
		if err != nil {
			return nil, fmt.Errorf("open staged table %s: %w", tEntry.Name, err)
		}
		copySQL := buildCopyInSQL(tEntry.Name, tEntry.Columns)
		tag, copyErr := tx.Conn().PgConn().CopyFrom(ctx, sf, copySQL)
		_ = sf.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("copy restore table %s: %w", tEntry.Name, copyErr)
		}
		totalRows += tag.RowsAffected()
	}

	if err := syncPublicSequences(ctx, tx); err != nil {
		return nil, fmt.Errorf("sync sequences: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit restore tx: %w", err)
	}

	return &RestoreReport{
		InputPath:      opts.InputPath,
		TablesRestored: len(sortedTables),
		RowsRestored:   totalRows,
		BlobsRestored:  blobsRestored,
		BlobBytes:      blobBytes,
		DurationMS:     time.Since(start).Milliseconds(),
	}, nil
}

func listAppliedMigrations(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT version FROM schema_migrations ORDER BY version ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func checkTargetMigrations(ctx context.Context, pool *pgxpool.Pool, required []string) error {
	rows, err := pool.Query(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return fmt.Errorf("read target schema_migrations: %w", err)
	}
	defer rows.Close()
	have := make(map[string]struct{})
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return err
		}
		have[v] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var missing []string
	for _, m := range required {
		if _, ok := have[m]; !ok {
			missing = append(missing, m)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("o banco de destino não possui migrations exigidas pelo backup: %s", strings.Join(missing, ", "))
	}
	return nil
}

// discoverTablesTopoOrder lists all non-migration tables in public schema ordered so referenced parent tables precede child tables.
func discoverTablesTopoOrder(ctx context.Context, tx pgx.Tx) ([]string, map[string]bool, error) {
	rows, err := tx.Query(ctx, `
		SELECT tablename
		FROM pg_tables
		WHERE schemaname = 'public' AND tablename <> 'schema_migrations'
		ORDER BY tablename ASC
	`)
	if err != nil {
		return nil, nil, err
	}
	tables := make([]string, 0)
	tableSet := make(map[string]struct{})
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, nil, err
		}
		tables = append(tables, name)
		tableSet[name] = struct{}{}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	fkRows, err := tx.Query(ctx, `
		SELECT child.relname AS child_table, parent.relname AS parent_table
		FROM pg_constraint c
		JOIN pg_class child ON child.oid = c.conrelid
		JOIN pg_namespace cn ON cn.oid = child.relnamespace
		JOIN pg_class parent ON parent.oid = c.confrelid
		JOIN pg_namespace pn ON pn.oid = parent.relnamespace
		WHERE c.contype = 'f' AND cn.nspname = 'public' AND pn.nspname = 'public'
	`)
	if err != nil {
		return nil, nil, err
	}
	inDegree := make(map[string]int, len(tables))
	dependents := make(map[string]map[string]struct{}, len(tables))
	selfFK := make(map[string]bool)
	for _, t := range tables {
		inDegree[t] = 0
		dependents[t] = make(map[string]struct{})
	}
	for fkRows.Next() {
		var child, parent string
		if err := fkRows.Scan(&child, &parent); err != nil {
			fkRows.Close()
			return nil, nil, err
		}
		if _, ok := tableSet[child]; !ok {
			continue
		}
		if _, ok := tableSet[parent]; !ok {
			continue
		}
		if child == parent {
			selfFK[child] = true
			continue
		}
		if _, exists := dependents[parent][child]; !exists {
			dependents[parent][child] = struct{}{}
			inDegree[child]++
		}
	}
	fkRows.Close()
	if err := fkRows.Err(); err != nil {
		return nil, nil, err
	}

	// Kahn's algorithm with deterministic alphabetical tie-breaking.
	ready := make([]string, 0)
	for _, t := range tables {
		if inDegree[t] == 0 {
			ready = append(ready, t)
		}
	}
	sort.Strings(ready)

	ordered := make([]string, 0, len(tables))
	for len(ready) > 0 {
		cur := ready[0]
		ready = ready[1:]
		ordered = append(ordered, cur)

		children := make([]string, 0, len(dependents[cur]))
		for ch := range dependents[cur] {
			children = append(children, ch)
		}
		sort.Strings(children)
		for _, ch := range children {
			inDegree[ch]--
			if inDegree[ch] == 0 {
				ready = append(ready, ch)
				sort.Strings(ready)
			}
		}
	}
	// Fallback for any unexpected cycle: append remaining tables alphabetically.
	if len(ordered) < len(tables) {
		seen := make(map[string]struct{}, len(ordered))
		for _, t := range ordered {
			seen[t] = struct{}{}
		}
		for _, t := range tables {
			if _, ok := seen[t]; !ok {
				ordered = append(ordered, t)
			}
		}
	}
	return ordered, selfFK, nil
}

func listTableColumns(ctx context.Context, tx pgx.Tx, table string) ([]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT a.attname
		FROM pg_attribute a
		JOIN pg_class c ON c.oid = a.attrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public'
		  AND c.relname = $1
		  AND a.attnum > 0
		  AND NOT a.attisdropped
		  AND a.attgenerated = ''
		ORDER BY a.attnum ASC
	`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := make([]string, 0)
	for rows.Next() {
		var col string
		if err := rows.Scan(&col); err != nil {
			return nil, err
		}
		cols = append(cols, col)
	}
	return cols, rows.Err()
}

func buildCopyOutSQL(table string, cols []string, hasSelfFK bool) string {
	quotedCols := make([]string, len(cols))
	hasCreatedAt := false
	for i, c := range cols {
		quotedCols[i] = pgx.Identifier{c}.Sanitize()
		if c == "created_at" {
			hasCreatedAt = true
		}
	}
	tblIdent := pgx.Identifier{"public", table}.Sanitize()
	if hasSelfFK && hasCreatedAt {
		return fmt.Sprintf("COPY (SELECT %s FROM %s ORDER BY created_at ASC) TO STDOUT", strings.Join(quotedCols, ", "), tblIdent)
	}
	return fmt.Sprintf("COPY %s (%s) TO STDOUT", tblIdent, strings.Join(quotedCols, ", "))
}

func buildCopyInSQL(table string, cols []string) string {
	quotedCols := make([]string, len(cols))
	for i, c := range cols {
		quotedCols[i] = pgx.Identifier{c}.Sanitize()
	}
	tblIdent := pgx.Identifier{"public", table}.Sanitize()
	return fmt.Sprintf("COPY %s (%s) FROM STDIN", tblIdent, strings.Join(quotedCols, ", "))
}

func listReferencedStorageKeys(ctx context.Context, tx pgx.Tx) ([]string, error) {
	keySet := make(map[string]struct{})
	for _, q := range []string{
		`SELECT DISTINCT storage_key FROM objects WHERE storage_key <> ''`,
		`SELECT DISTINCT storage_key FROM multipart_parts WHERE storage_key <> ''`,
	} {
		rows, err := tx.Query(ctx, q)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var sk string
			if err := rows.Scan(&sk); err != nil {
				rows.Close()
				return nil, err
			}
			keySet[sk] = struct{}{}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	out := make([]string, 0, len(keySet))
	for sk := range keySet {
		out = append(out, sk)
	}
	sort.Strings(out)
	return out, nil
}

func syncPublicSequences(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `
		SELECT
			pg_get_serial_sequence(quote_ident(n.nspname) || '.' || quote_ident(t.relname), a.attname) AS seq_name,
			t.relname AS table_name,
			a.attname AS col_name
		FROM pg_class s
		JOIN pg_depend d ON d.objid = s.oid AND d.deptype IN ('a', 'i')
		JOIN pg_class t ON t.oid = d.refobjid
		JOIN pg_namespace n ON n.oid = t.relnamespace
		JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = d.refobjsubid
		WHERE s.relkind = 'S' AND n.nspname = 'public'
	`)
	if err != nil {
		return err
	}
	type seqInfo struct {
		seq   string
		table string
		col   string
	}
	var seqs []seqInfo
	for rows.Next() {
		var seq, tbl, col *string
		if err := rows.Scan(&seq, &tbl, &col); err != nil {
			rows.Close()
			return err
		}
		if seq != nil && *seq != "" && tbl != nil && col != nil {
			seqs = append(seqs, seqInfo{seq: *seq, table: *tbl, col: *col})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	for _, si := range seqs {
		tblIdent := pgx.Identifier{"public", si.table}.Sanitize()
		colIdent := pgx.Identifier{si.col}.Sanitize()
		var maxVal *int64
		if err := tx.QueryRow(ctx, fmt.Sprintf("SELECT MAX(%s) FROM %s", colIdent, tblIdent)).Scan(&maxVal); err != nil {
			return err
		}
		if maxVal == nil {
			if _, err := tx.Exec(ctx, `SELECT setval($1::regclass, 1, false)`, si.seq); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(ctx, `SELECT setval($1::regclass, $2, true)`, si.seq, *maxVal); err != nil {
				return err
			}
		}
	}
	return nil
}

func addFileToTar(tw *tar.Writer, tarPath, srcPath string, size int64, modTime time.Time) error {
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := tw.WriteHeader(&tar.Header{
		Name:    tarPath,
		Mode:    0o640,
		Size:    size,
		ModTime: modTime,
	}); err != nil {
		return err
	}
	written, err := io.Copy(tw, f)
	if err != nil {
		return err
	}
	if written != size {
		return fmt.Errorf("short write for %s: wrote %d want %d", tarPath, written, size)
	}
	return nil
}
