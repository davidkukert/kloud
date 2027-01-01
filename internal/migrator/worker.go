package migrator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/netutil"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/google/uuid"
)

// TestInput defines parameters to verify connectivity to a remote S3-compatible bucket.
type TestInput struct {
	ProviderPreset string `json:"provider_preset"`
	Endpoint       string `json:"source_endpoint"`
	Region         string `json:"source_region"`
	Bucket         string `json:"source_bucket"`
	Prefix         string `json:"source_prefix"`
	AccessKey      string `json:"source_access_key"`
	SecretKey      string `json:"source_secret_key"`
	UsePathStyle   bool   `json:"use_path_style"`
}

// TestResult summarizes a connectivity check against the remote bucket.
type TestResult struct {
	OK          bool     `json:"ok"`
	SampleKeys  []string `json:"sample_keys"`
	SampleCount int      `json:"sample_count"`
	Truncated   bool     `json:"truncated"`
}

// Worker executes asynchronous bucket migration jobs from AWS S3, Cloudflare R2, MinIO, Spaces, B2, or custom endpoints.
type Worker struct {
	svc   *service.StorageService
	repos *repo.MigrationRepo

	mu      sync.Mutex
	cancels map[uuid.UUID]context.CancelFunc
	sem     chan struct{}
	wg      sync.WaitGroup
}

func NewWorker(svc *service.StorageService, repos *repo.MigrationRepo) *Worker {
	return &Worker{
		svc:     svc,
		repos:   repos,
		cancels: make(map[uuid.UUID]context.CancelFunc),
		sem:     make(chan struct{}, 4),
	}
}

func NormalizePreset(preset, endpoint, region string, pathStyle bool) (normPreset, normEndpoint, normRegion string, normPathStyle bool) {
	normPreset = strings.ToLower(strings.TrimSpace(preset))
	normEndpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	normRegion = strings.TrimSpace(region)
	normPathStyle = pathStyle

	switch normPreset {
	case "s3":
		if normRegion == "" {
			normRegion = "us-east-1"
		}
		if normEndpoint == "" {
			normPathStyle = false
		}
	case "r2":
		if normRegion == "" {
			normRegion = "auto"
		}
		normPathStyle = true
	case "minio":
		if normRegion == "" {
			normRegion = "us-east-1"
		}
		normPathStyle = true
	case "spaces", "b2", "custom":
		if normRegion == "" {
			normRegion = "us-east-1"
		}
	default:
		normPreset = "custom"
		if normRegion == "" {
			normRegion = "us-east-1"
		}
	}
	return normPreset, normEndpoint, normRegion, normPathStyle
}

func buildS3Client(ctx context.Context, endpoint, region, accessKey, secretKey string, usePathStyle, allowPrivate bool) (*s3.Client, error) {
	if endpoint != "" {
		if err := netutil.ValidateExternalURL(endpoint, allowPrivate); err != nil {
			return nil, err
		}
	}
	if region == "" {
		region = "us-east-1"
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(region),
		awsconfig.WithHTTPClient(
			awshttp.NewBuildableClient().
				WithTimeout(60*time.Second).
				WithTransportOptions(func(tr *http.Transport) {
					tr.DialContext = netutil.SafeDialContext(allowPrivate)
					if !allowPrivate {
						tr.Proxy = nil
					}
				}),
		),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(accessKey, secretKey, "")),
	)
	if err != nil {
		return nil, err
	}
	return s3.NewFromConfig(cfg, func(o *s3.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
			o.UsePathStyle = usePathStyle
		}
	}), nil
}

// TestConnection checks credentials and bucket readability using ListObjectsV2 (max 5 keys).
func (w *Worker) TestConnection(ctx context.Context, in TestInput) (*TestResult, error) {
	_, endpoint, region, pathStyle := NormalizePreset(in.ProviderPreset, in.Endpoint, in.Region, in.UsePathStyle)
	bucket := strings.TrimSpace(in.Bucket)
	if bucket == "" || strings.TrimSpace(in.AccessKey) == "" || in.SecretKey == "" {
		return nil, fmt.Errorf("informe bucket, access key e secret key de origem")
	}
	allowPrivate := w.svc != nil && w.svc.Cfg != nil && w.svc.Cfg.AllowPrivateTargets
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	client, err := buildS3Client(tctx, endpoint, region, strings.TrimSpace(in.AccessKey), in.SecretKey, pathStyle, allowPrivate)
	if err != nil {
		return nil, err
	}
	req := &s3.ListObjectsV2Input{
		Bucket:  aws.String(bucket),
		MaxKeys: aws.Int32(5),
	}
	if p := strings.TrimPrefix(strings.TrimSpace(in.Prefix), "/"); p != "" {
		req.Prefix = aws.String(p)
	}
	out, err := client.ListObjectsV2(tctx, req)
	if err != nil {
		return nil, fmt.Errorf("falha ao listar bucket de origem: %w", err)
	}
	keys := make([]string, 0, len(out.Contents))
	for _, obj := range out.Contents {
		keys = append(keys, aws.ToString(obj.Key))
	}
	return &TestResult{
		OK:          true,
		SampleKeys:  keys,
		SampleCount: len(keys),
		Truncated:   aws.ToBool(out.IsTruncated),
	}, nil
}

// StartJob launches a background migration goroutine tracked for graceful shutdown and cancellation.
func (w *Worker) StartJob(jobID uuid.UUID) {
	ctx, cancel := context.WithCancel(context.Background())
	w.mu.Lock()
	w.cancels[jobID] = cancel
	w.mu.Unlock()

	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer func() {
			w.mu.Lock()
			delete(w.cancels, jobID)
			w.mu.Unlock()
		}()
		select {
		case w.sem <- struct{}{}:
			defer func() { <-w.sem }()
		case <-ctx.Done():
			end := time.Now().UTC()
			_ = w.repos.UpdateJobStatus(context.Background(), jobID, "canceled", "cancelada pelo usuário", nil, &end)
			return
		}
		if ctx.Err() != nil {
			end := time.Now().UTC()
			_ = w.repos.UpdateJobStatus(context.Background(), jobID, "canceled", "cancelada pelo usuário", nil, &end)
			return
		}
		w.runJob(ctx, jobID)
	}()
}

// CancelJob cancels an in-flight migration job if active.
func (w *Worker) CancelJob(jobID uuid.UUID) bool {
	w.mu.Lock()
	cancel, ok := w.cancels[jobID]
	w.mu.Unlock()
	if ok {
		cancel()
		return true
	}
	return false
}

// Close cancels all active migration jobs and waits for them to exit.
func (w *Worker) Close() {
	w.mu.Lock()
	for _, cancel := range w.cancels {
		cancel()
	}
	w.mu.Unlock()
	w.wg.Wait()
}

func (w *Worker) runJob(ctx context.Context, jobID uuid.UUID) {
	job, err := w.repos.GetJob(context.Background(), jobID)
	if err != nil {
		slog.Warn("migration job not found", "job_id", jobID, "err", err)
		return
	}

	finish := func(status, lastErr string) {
		end := time.Now().UTC()
		_ = w.repos.UpdateJobStatus(context.Background(), jobID, status, lastErr, nil, &end)
		if w.svc.Audit != nil {
			_ = w.svc.Audit.InsertAuditLog(context.Background(), &model.AuditLog{
				ActorUserID:   job.CreatedBy,
				ActorUsername: "migrator",
				Source:        model.AuditSourceMigration,
				Action:        "BucketMigration" + strings.ToUpper(status[:1]) + status[1:],
				BucketName:    job.DestBucketName,
				StatusCode:    200,
				Details: map[string]any{
					"job_id":        job.ID.String(),
					"source_bucket": job.SourceBucket,
					"preset":        job.ProviderPreset,
					"status":        status,
					"error":         lastErr,
				},
			})
		}
	}

	if ctx.Err() != nil {
		finish("canceled", "cancelada pelo usuário")
		return
	}

	now := time.Now().UTC()
	_ = w.repos.UpdateJobStatus(context.Background(), jobID, "running", "", &now, nil)

	destBucket, err := w.svc.Buckets.GetBucketByID(ctx, job.DestBucketID)
	if err != nil {
		if ctx.Err() != nil {
			finish("canceled", "cancelada pelo usuário")
			return
		}
		finish("failed", "bucket de destino não encontrado: "+err.Error())
		return
	}
	secret, err := w.svc.Cipher.Decrypt(job.SourceSecretEnc)
	if err != nil {
		finish("failed", "falha ao descriptografar credencial de origem")
		return
	}
	allowPrivate := w.svc != nil && w.svc.Cfg != nil && w.svc.Cfg.AllowPrivateTargets
	client, err := buildS3Client(ctx, job.SourceEndpoint, job.SourceRegion, job.SourceAccessKey, secret, job.UsePathStyle, allowPrivate)
	if err != nil {
		if ctx.Err() != nil {
			finish("canceled", "cancelada pelo usuário")
			return
		}
		finish("failed", "falha ao criar cliente S3: "+err.Error())
		return
	}

	var totalObjs, totalBytes int64
	var copiedObjs, skippedObjs, failedObjs, copiedBytes int64
	var lastObjErr string
	var token *string
	srcPrefix := strings.TrimPrefix(strings.TrimSpace(job.SourcePrefix), "/")
	dstPrefix := strings.TrimPrefix(strings.TrimSpace(job.DestPrefix), "/")
	lastFlush := time.Now()

	flushProgress := func(curKey string, force bool) {
		if force || time.Since(lastFlush) >= 350*time.Millisecond {
			_ = w.repos.UpdateJobProgress(context.Background(), jobID, totalObjs, copiedObjs, skippedObjs, failedObjs, totalBytes, copiedBytes, curKey)
			lastFlush = time.Now()
		}
	}

	// Stream page by page so memory remains bounded to one S3 listing page (<= 1000 keys).
	for {
		if ctx.Err() != nil {
			flushProgress("", true)
			finish("canceled", "cancelada pelo usuário")
			return
		}
		inp := &s3.ListObjectsV2Input{
			Bucket:            aws.String(job.SourceBucket),
			ContinuationToken: token,
			MaxKeys:           aws.Int32(1000),
		}
		if srcPrefix != "" {
			inp.Prefix = aws.String(srcPrefix)
		}
		out, err := client.ListObjectsV2(ctx, inp)
		if err != nil {
			if ctx.Err() != nil {
				flushProgress("", true)
				finish("canceled", "cancelada pelo usuário")
				return
			}
			finish("failed", "falha ao listar origem: "+err.Error())
			return
		}
		for _, obj := range out.Contents {
			totalObjs++
			totalBytes += aws.ToInt64(obj.Size)
		}
		flushProgress("listando origem...", true)

		for _, obj := range out.Contents {
			srcKey := aws.ToString(obj.Key)
			srcSize := aws.ToInt64(obj.Size)
			if ctx.Err() != nil {
				flushProgress(srcKey, true)
				finish("canceled", "cancelada pelo usuário")
				return
			}
			rel := srcKey
			if srcPrefix != "" {
				rel = strings.TrimPrefix(srcKey, srcPrefix)
			}
			rel = strings.TrimPrefix(rel, "/")
			destKey := strings.TrimPrefix(dstPrefix+rel, "/")
			if destKey == "" {
				skippedObjs++
				flushProgress(srcKey, false)
				continue
			}

			if !job.OverwriteExisting {
				if existing, err := w.svc.Objects.GetLatestObject(ctx, destBucket.ID, destKey); err == nil && !existing.IsDeleteMarker {
					skippedObjs++
					flushProgress(destKey, false)
					continue
				}
			}

			if job.DryRun {
				copiedObjs++
				copiedBytes += srcSize
				flushProgress(destKey, false)
				continue
			}

			if w.svc.Billing != nil {
				if err := w.svc.Billing.CheckAccess(ctx, destBucket.BillingOrgID(), "write", srcSize); err != nil {
					flushProgress(destKey, true)
					finish("failed", "bloqueado por cobrança/limite do plano: "+err.Error())
					return
				}
			}

			getOut, err := client.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(job.SourceBucket),
				Key:    aws.String(srcKey),
			})
			if err != nil {
				failedObjs++
				lastObjErr = fmt.Sprintf("%s: %v", srcKey, err)
				flushProgress(destKey, false)
				continue
			}

			ct := aws.ToString(getOut.ContentType)
			if ct == "" {
				ct = "application/octet-stream"
			}
			var meta map[string]string
			if job.PreserveMetadata && len(getOut.Metadata) > 0 {
				meta = getOut.Metadata
			}
			var tags map[string]string
			if job.PreserveTags {
				if tagOut, terr := client.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
					Bucket: aws.String(job.SourceBucket),
					Key:    aws.String(srcKey),
				}); terr == nil && len(tagOut.TagSet) > 0 {
					tags = make(map[string]string, len(tagOut.TagSet))
					for _, t := range tagOut.TagSet {
						tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
					}
				}
			}

			ver, _, putErr := w.svc.PutObjectWithOptions(ctx, destBucket, destKey, getOut.Body, ct, meta, tags, "")
			_ = getOut.Body.Close()
			if putErr != nil {
				if errors.Is(putErr, service.ErrQuotaExceeded) {
					flushProgress(destKey, true)
					finish("failed", "cota do bucket/organização excedida")
					return
				}
				failedObjs++
				lastObjErr = fmt.Sprintf("%s: %v", destKey, putErr)
				flushProgress(destKey, false)
				continue
			}
			if w.svc.Billing != nil && ver.Size > srcSize {
				if err := w.svc.Billing.CheckAccess(ctx, destBucket.BillingOrgID(), "write", ver.Size-srcSize); err != nil {
					_, _ = w.svc.DeleteObject(ctx, destBucket, destKey, ver.VersionID)
					flushProgress(destKey, true)
					finish("failed", "bloqueado por cobrança/limite do plano: "+err.Error())
					return
				}
			}

			copiedObjs++
			copiedBytes += ver.Size
			if w.svc.Billing != nil {
				w.svc.Billing.RecordUsage(destBucket.BillingOrgID(), destBucket.ID, destBucket.Name, 0, ver.Size, 1, 0)
			}
			flushProgress(destKey, false)
		}

		if !aws.ToBool(out.IsTruncated) || out.NextContinuationToken == nil {
			break
		}
		token = out.NextContinuationToken
	}

	flushProgress("", true)
	if failedObjs > 0 && copiedObjs == 0 && skippedObjs == 0 {
		finish("failed", lastObjErr)
		return
	}
	finish("completed", lastObjErr)
}
