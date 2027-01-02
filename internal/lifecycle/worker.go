package lifecycle

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/service"
)

// Worker executes S3 lifecycle expiration rules and storage/database garbage collection.
type Worker struct {
	svc *service.StorageService

	mu            sync.RWMutex
	lastLifecycle *model.LifecycleReport
	lastGC        *model.GCReport
	lastScrub     *model.ScrubReport
}

func NewWorker(svc *service.StorageService) *Worker {
	return &Worker{svc: svc}
}

func (w *Worker) LastReports() (lc *model.LifecycleReport, gc *model.GCReport) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.lastLifecycle, w.lastGC
}

func (w *Worker) LastScrubReport() *model.ScrubReport {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.lastScrub
}

// Start runs background tickers until ctx is cancelled.
func (w *Worker) Start(ctx context.Context) {
	lcInterval := w.svc.Cfg.LifecycleInterval
	if lcInterval <= 0 {
		lcInterval = 15 * time.Minute
	}
	gcInterval := w.svc.Cfg.GCInterval
	if gcInterval <= 0 {
		gcInterval = 1 * time.Hour
	}
	scrubInterval := w.svc.Cfg.ScrubInterval
	if scrubInterval <= 0 {
		scrubInterval = 24 * time.Hour
	}

	go func() {
		ticker := time.NewTicker(lcInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if report, err := w.RunLifecycleOnce(ctx, now.UTC()); err != nil {
					slog.Warn("falha no worker de lifecycle", "err", err)
				} else if report.ExpiredObjects+report.ExpiredNoncurrent+report.RemovedDeleteMarkers+report.AbortedMultipartUploads > 0 {
					slog.Info("lifecycle executado", "expired_objects", report.ExpiredObjects, "expired_noncurrent", report.ExpiredNoncurrent, "delete_markers", report.RemovedDeleteMarkers, "aborted_multiparts", report.AbortedMultipartUploads)
				}
			}
		}
	}()

	go func() {
		ticker := time.NewTicker(gcInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if report, err := w.RunGCOnce(ctx, w.svc.Cfg.GCGracePeriod); err != nil {
					slog.Warn("falha no garbage collector", "err", err)
				} else if report.OrphanBlobsRemoved+report.OrphanMultipartsRemoved+report.TempFilesRemoved > 0 {
					slog.Info("garbage collector executado", "orphan_blobs", report.OrphanBlobsRemoved, "reclaimed_bytes", report.ReclaimedBytes)
				}
			}
		}
	}()

	go func() {
		ticker := time.NewTicker(scrubInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if report, err := w.RunScrubOnce(ctx); err != nil {
					slog.Warn("falha no scrub de integridade", "err", err)
				} else if report.Corrupted+report.Missing > 0 {
					slog.Error("problemas de integridade detectados no scrub", "corrupted", report.Corrupted, "missing", report.Missing)
				}
			}
		}
	}()
}

// RunLifecycleOnce evaluates all enabled lifecycle rules across all configured buckets.
func (w *Worker) RunLifecycleOnce(ctx context.Context, now time.Time) (*model.LifecycleReport, error) {
	report := &model.LifecycleReport{RanAt: now}
	buckets, err := w.svc.Buckets.ListBucketsWithLifecycle(ctx)
	if err != nil {
		return nil, err
	}
	report.BucketsScanned = len(buckets)

	for i := range buckets {
		bucket := &buckets[i]
		var rules []model.LifecycleRule
		if err := json.Unmarshal(bucket.LifecycleJSON, &rules); err != nil {
			report.Errors++
			continue
		}
		for _, rule := range rules {
			if rule.Status != "Enabled" {
				continue
			}

			if rule.AbortIncompleteMultipartDays > 0 {
				cutoff := now.Add(-time.Duration(rule.AbortIncompleteMultipartDays) * 24 * time.Hour)
				expired, err := w.svc.Multipart.ListExpiredMultipartUploads(ctx, bucket.ID, rule.Prefix, cutoff)
				if err != nil {
					report.Errors++
				} else {
					for _, up := range expired {
						if err := w.svc.AbortMultipart(ctx, bucket, up.Key, up.UploadID); err != nil {
							report.Errors++
							continue
						}
						report.AbortedMultipartUploads++
						w.svc.RecordAudit(ctx, &model.AuditLog{
							ActorUsername: "lifecycle",
							Source:        model.AuditSourceLifecycle,
							Action:        "AbortMultipartUpload",
							BucketName:    bucket.Name,
							ObjectKey:     up.Key,
							StatusCode:    204,
							Details:       map[string]any{"rule_id": rule.ID, "upload_id": up.UploadID},
						})
					}
				}
			}

			if rule.NoncurrentExpirationDays > 0 {
				cutoff := now.Add(-time.Duration(rule.NoncurrentExpirationDays) * 24 * time.Hour)
				oldVers, err := w.svc.Objects.ListExpiredNoncurrentVersions(ctx, bucket.ID, rule.Prefix, cutoff)
				if err != nil {
					report.Errors++
				} else {
					for _, obj := range oldVers {
						if _, err := w.svc.DeleteObject(ctx, bucket, obj.Key, obj.VersionID); err != nil {
							report.Errors++
							continue
						}
						report.ExpiredNoncurrent++
						w.svc.RecordAudit(ctx, &model.AuditLog{
							ActorUsername: "lifecycle",
							Source:        model.AuditSourceLifecycle,
							Action:        "ExpireNoncurrentVersion",
							BucketName:    bucket.Name,
							ObjectKey:     obj.Key,
							StatusCode:    204,
							Details:       map[string]any{"rule_id": rule.ID, "version_id": obj.VersionID},
						})
					}
				}
			}

			if rule.ExpirationDays > 0 {
				cutoff := now.Add(-time.Duration(rule.ExpirationDays) * 24 * time.Hour)
				expiredObjs, err := w.svc.Objects.ListExpiredLatestObjects(ctx, bucket.ID, rule.Prefix, cutoff)
				if err != nil {
					report.Errors++
				} else {
					for _, obj := range expiredObjs {
						// Guard against race where the key was overwritten after ListExpiredLatestObjects ran.
						current, cerr := w.svc.Objects.GetLatestObject(ctx, bucket.ID, obj.Key)
						if cerr != nil || current.ID != obj.ID {
							continue
						}
						if _, err := w.svc.DeleteObject(ctx, bucket, obj.Key, ""); err != nil {
							report.Errors++
							continue
						}
						report.ExpiredObjects++
						w.svc.RecordAudit(ctx, &model.AuditLog{
							ActorUsername: "lifecycle",
							Source:        model.AuditSourceLifecycle,
							Action:        "ExpireObject",
							BucketName:    bucket.Name,
							ObjectKey:     obj.Key,
							StatusCode:    204,
							Details:       map[string]any{"rule_id": rule.ID},
						})
					}
				}
			}

			if rule.ExpiredObjectDeleteMarker {
				loneDMs, err := w.svc.Objects.ListLoneDeleteMarkers(ctx, bucket.ID, rule.Prefix)
				if err != nil {
					report.Errors++
				} else {
					for _, dm := range loneDMs {
						if _, err := w.svc.DeleteObject(ctx, bucket, dm.Key, dm.VersionID); err != nil {
							report.Errors++
							continue
						}
						report.RemovedDeleteMarkers++
					}
				}
			}
		}
	}

	totalExpired := uint64(report.ExpiredObjects + report.ExpiredNoncurrent + report.RemovedDeleteMarkers)
	if w.svc.Metrics != nil && totalExpired > 0 {
		w.svc.Metrics.AddLifecycleExpired(totalExpired)
	}

	w.mu.Lock()
	w.lastLifecycle = report
	w.mu.Unlock()
	return report, nil
}

// RunGCOnce removes expired DB rows, old tmp files, orphan object blobs, and orphan multipart directories.
func (w *Worker) RunGCOnce(ctx context.Context, gracePeriod time.Duration) (*model.GCReport, error) {
	now := time.Now().UTC()
	report := &model.GCReport{RanAt: now}
	cutoff := now.Add(-gracePeriod)

	if n, err := w.svc.Users.DeleteExpiredSessions(ctx); err == nil {
		report.ExpiredSessionsDeleted = n
	} else {
		report.Errors++
	}
	if _, err := w.svc.Users.DeleteExpiredAuthTokens(ctx); err != nil {
		report.Errors++
	}
	if w.svc.Orgs != nil {
		if _, err := w.svc.Orgs.DeleteExpiredInvites(ctx); err != nil {
			report.Errors++
		}
	}

	if w.svc.Audit != nil && w.svc.Cfg.AuditRetentionDays > 0 {
		auditCutoff := now.Add(-time.Duration(w.svc.Cfg.AuditRetentionDays) * 24 * time.Hour)
		if n, err := w.svc.Audit.DeleteOldAuditLogs(ctx, auditCutoff); err == nil {
			report.OldAuditLogsDeleted = n
		} else {
			report.Errors++
		}
	}
	if w.svc.WebhookDeliveries != nil && w.svc.Cfg.AuditRetentionDays > 0 {
		whCutoff := now.Add(-time.Duration(w.svc.Cfg.AuditRetentionDays) * 24 * time.Hour)
		if _, err := w.svc.WebhookDeliveries.DeleteOldDeliveries(ctx, whCutoff); err != nil {
			report.Errors++
		}
	}

	if rm, rec, err := w.svc.Store.CleanOldTempFiles(gracePeriod); err == nil {
		report.TempFilesRemoved = rm
		report.ReclaimedBytes += rec
	} else {
		report.Errors++
	}

	// Collect orphan object blobs.
	refs, err := w.svc.Objects.ListReferencedStorageKeys(ctx)
	if err != nil {
		report.Errors++
	} else {
		_ = w.svc.Store.WalkObjects(func(storageKey string, modTime time.Time, size int64) error {
			if modTime.After(cutoff) {
				return nil
			}
			if _, ok := refs[storageKey]; !ok {
				if err := w.svc.Store.Delete(storageKey); err == nil {
					report.OrphanBlobsRemoved++
					report.ReclaimedBytes += size
				} else if !os.IsNotExist(err) {
					report.Errors++
				}
			}
			return nil
		})
	}

	// Collect orphan multipart upload directories.
	activeUploads, err := w.svc.Multipart.ListActiveMultipartIDs(ctx)
	if err != nil {
		report.Errors++
	} else {
		_ = w.svc.Store.WalkMultiparts(func(uploadID string, modTime time.Time) error {
			if modTime.After(cutoff) {
				return nil
			}
			if _, ok := activeUploads[uploadID]; !ok {
				if err := w.svc.Store.CleanupMultipart(uploadID); err == nil {
					report.OrphanMultipartsRemoved++
				} else {
					report.Errors++
				}
			}
			return nil
		})
	}

	if w.svc.Metrics != nil && (report.OrphanBlobsRemoved > 0 || report.ReclaimedBytes > 0) {
		w.svc.Metrics.AddGCReclaimed(uint64(report.OrphanBlobsRemoved), uint64(report.ReclaimedBytes))
	}

	w.mu.Lock()
	w.lastGC = report
	w.mu.Unlock()
	return report, nil
}
