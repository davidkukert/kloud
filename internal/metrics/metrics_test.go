package metrics

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/davidkukert/kloud/internal/model"
)

func TestRenderPrometheus(t *testing.T) {
	reg := NewRegistry(func(ctx context.Context) (*model.Stats, *model.DiskStats, error) {
		return &model.Stats{BucketCount: 3, ObjectCount: 12, VersionCount: 20, TotalSize: 4096},
			&model.DiskStats{TotalBytes: 100000, FreeBytes: 60000, UsedBytes: 40000, UsedPct: 40},
			nil
	})
	reg.ObserveS3Request("PutObject", 200, 15*time.Millisecond, 512, 0)
	reg.ObserveS3Request("GetObject", 200, 4*time.Millisecond, 0, 512)
	reg.AddLifecycleExpired(2)
	reg.AddGCReclaimed(1, 1024)

	out := reg.RenderPrometheus(context.Background())
	for _, want := range []string{
		`kloud_s3_requests_total{operation="PutObject",status="200"} 1`,
		`kloud_s3_requests_total{operation="GetObject",status="200"} 1`,
		`kloud_s3_bytes_uploaded_total 512`,
		`kloud_s3_bytes_downloaded_total 512`,
		`kloud_storage_buckets_total 3`,
		`kloud_storage_versions_total 20`,
		`kloud_disk_total_bytes 100000`,
		`kloud_lifecycle_expired_objects_total 2`,
		`kloud_gc_reclaimed_blobs_total 1`,
		`kloud_gc_reclaimed_bytes_total 1024`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing metric line %q in output:\n%s", want, out)
		}
	}
}
