package lifecycle

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"time"

	"github.com/davidkukert/kloud/internal/model"
)

// RunScrubOnce reads every stored object through decryption/decompression and verifies its SHA-256 against PostgreSQL.
func (w *Worker) RunScrubOnce(ctx context.Context) (*model.ScrubReport, error) {
	report := &model.ScrubReport{RanAt: time.Now().UTC()}
	objects, err := w.svc.Objects.ListAllObjectsForScrub(ctx)
	if err != nil {
		return nil, err
	}
	report.Checked = len(objects)

	for _, obj := range objects {
		if ctx.Err() != nil {
			return report, ctx.Err()
		}
		rc, err := w.svc.OpenObject(&obj)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				report.Missing++
				report.Issues = append(report.Issues, model.ScrubIssue{
					BucketID: obj.BucketID, Key: obj.Key, VersionID: obj.VersionID,
					StorageKey: obj.StorageKey, Reason: "blob missing on disk",
				})
			} else {
				report.Corrupted++
				report.Issues = append(report.Issues, model.ScrubIssue{
					BucketID: obj.BucketID, Key: obj.Key, VersionID: obj.VersionID,
					StorageKey: obj.StorageKey, Reason: err.Error(),
				})
			}
			continue
		}
		h := sha256.New()
		_, readErr := io.Copy(h, rc)
		_ = rc.Close()
		if readErr != nil {
			report.Corrupted++
			report.Issues = append(report.Issues, model.ScrubIssue{
				BucketID: obj.BucketID, Key: obj.Key, VersionID: obj.VersionID,
				StorageKey: obj.StorageKey, Reason: "read/decrypt failed: " + readErr.Error(),
			})
			continue
		}
		sum := hex.EncodeToString(h.Sum(nil))
		if obj.ChecksumSHA256 != "" && sum != obj.ChecksumSHA256 {
			report.Corrupted++
			report.Issues = append(report.Issues, model.ScrubIssue{
				BucketID: obj.BucketID, Key: obj.Key, VersionID: obj.VersionID,
				StorageKey: obj.StorageKey, Reason: "sha256 mismatch",
			})
			continue
		}
		report.Verified++
	}

	w.mu.Lock()
	w.lastScrub = report
	w.mu.Unlock()
	return report, nil
}
