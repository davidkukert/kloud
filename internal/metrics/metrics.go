package metrics

import (
	"bytes"
	"context"
	"fmt"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/davidkukert/kloud/internal/model"
)

var defaultBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type histData struct {
	buckets []uint64
	sum     float64
	count   uint64
}

// Registry tracks S3 HTTP traffic, storage usage, disk stats, and maintenance counters in Prometheus format.
type Registry struct {
	startedAt time.Time

	mu          sync.Mutex
	requests    map[string]uint64
	durations   map[string]*histData
	bytesUp     atomic.Uint64
	bytesDown   atomic.Uint64
	lcExpired   atomic.Uint64
	gcBlobs     atomic.Uint64
	gcBytes     atomic.Uint64

	statsProvider func(ctx context.Context) (*model.Stats, *model.DiskStats, error)
}

func NewRegistry(statsProvider func(ctx context.Context) (*model.Stats, *model.DiskStats, error)) *Registry {
	return &Registry{
		startedAt:     time.Now(),
		requests:      make(map[string]uint64),
		durations:     make(map[string]*histData),
		statsProvider: statsProvider,
	}
}

func (r *Registry) ObserveS3Request(operation string, status int, duration time.Duration, bytesUploaded, bytesDownloaded int64) {
	if r == nil {
		return
	}
	if operation == "" {
		operation = "Unknown"
	}
	key := operation + "\x00" + strconv.Itoa(status)
	sec := duration.Seconds()

	r.mu.Lock()
	r.requests[key]++
	h, ok := r.durations[operation]
	if !ok {
		h = &histData{buckets: make([]uint64, len(defaultBuckets))}
		r.durations[operation] = h
	}
	for i, le := range defaultBuckets {
		if sec <= le {
			h.buckets[i]++
		}
	}
	h.sum += sec
	h.count++
	r.mu.Unlock()

	if bytesUploaded > 0 {
		r.bytesUp.Add(uint64(bytesUploaded))
	}
	if bytesDownloaded > 0 {
		r.bytesDown.Add(uint64(bytesDownloaded))
	}
}

func (r *Registry) AddLifecycleExpired(count uint64) {
	if r == nil {
		return
	}
	r.lcExpired.Add(count)
}

func (r *Registry) AddGCReclaimed(blobs uint64, bytes uint64) {
	if r == nil {
		return
	}
	r.gcBlobs.Add(blobs)
	r.gcBytes.Add(bytes)
}

func (r *Registry) RenderPrometheus(ctx context.Context) string {
	var buf bytes.Buffer

	var stats *model.Stats
	var disk *model.DiskStats
	if r.statsProvider != nil {
		stats, disk, _ = r.statsProvider(ctx)
	}

	r.mu.Lock()
	reqKeys := make([]string, 0, len(r.requests))
	for k := range r.requests {
		reqKeys = append(reqKeys, k)
	}
	sort.Strings(reqKeys)

	fmt.Fprintln(&buf, "# HELP kloud_s3_requests_total Total number of S3 API HTTP requests.")
	fmt.Fprintln(&buf, "# TYPE kloud_s3_requests_total counter")
	for _, k := range reqKeys {
		var op, st string
		for i := 0; i < len(k); i++ {
			if k[i] == 0 {
				op = k[:i]
				st = k[i+1:]
				break
			}
		}
		fmt.Fprintf(&buf, "kloud_s3_requests_total{operation=%q,status=%q} %d\n", op, st, r.requests[k])
	}

	ops := make([]string, 0, len(r.durations))
	for op := range r.durations {
		ops = append(ops, op)
	}
	sort.Strings(ops)
	fmt.Fprintln(&buf, "# HELP kloud_s3_request_duration_seconds S3 API request latency histogram.")
	fmt.Fprintln(&buf, "# TYPE kloud_s3_request_duration_seconds histogram")
	for _, op := range ops {
		h := r.durations[op]
		for i, le := range defaultBuckets {
			fmt.Fprintf(&buf, "kloud_s3_request_duration_seconds_bucket{operation=%q,le=\"%g\"} %d\n", op, le, h.buckets[i])
		}
		fmt.Fprintf(&buf, "kloud_s3_request_duration_seconds_bucket{operation=%q,le=\"+Inf\"} %d\n", op, h.count)
		fmt.Fprintf(&buf, "kloud_s3_request_duration_seconds_sum{operation=%q} %g\n", op, h.sum)
		fmt.Fprintf(&buf, "kloud_s3_request_duration_seconds_count{operation=%q} %d\n", op, h.count)
	}
	r.mu.Unlock()

	fmt.Fprintln(&buf, "# HELP kloud_s3_bytes_uploaded_total Total bytes uploaded via S3 API.")
	fmt.Fprintln(&buf, "# TYPE kloud_s3_bytes_uploaded_total counter")
	fmt.Fprintf(&buf, "kloud_s3_bytes_uploaded_total %d\n", r.bytesUp.Load())

	fmt.Fprintln(&buf, "# HELP kloud_s3_bytes_downloaded_total Total bytes downloaded via S3 API.")
	fmt.Fprintln(&buf, "# TYPE kloud_s3_bytes_downloaded_total counter")
	fmt.Fprintf(&buf, "kloud_s3_bytes_downloaded_total %d\n", r.bytesDown.Load())

	fmt.Fprintln(&buf, "# HELP kloud_lifecycle_expired_objects_total Total objects/versions expired by lifecycle worker.")
	fmt.Fprintln(&buf, "# TYPE kloud_lifecycle_expired_objects_total counter")
	fmt.Fprintf(&buf, "kloud_lifecycle_expired_objects_total %d\n", r.lcExpired.Load())

	fmt.Fprintln(&buf, "# HELP kloud_gc_reclaimed_blobs_total Total orphan blobs removed by garbage collector.")
	fmt.Fprintln(&buf, "# TYPE kloud_gc_reclaimed_blobs_total counter")
	fmt.Fprintf(&buf, "kloud_gc_reclaimed_blobs_total %d\n", r.gcBlobs.Load())

	fmt.Fprintln(&buf, "# HELP kloud_gc_reclaimed_bytes_total Total bytes reclaimed by garbage collector.")
	fmt.Fprintln(&buf, "# TYPE kloud_gc_reclaimed_bytes_total counter")
	fmt.Fprintf(&buf, "kloud_gc_reclaimed_bytes_total %d\n", r.gcBytes.Load())

	if stats != nil {
		fmt.Fprintln(&buf, "# HELP kloud_storage_buckets_total Number of buckets stored.")
		fmt.Fprintln(&buf, "# TYPE kloud_storage_buckets_total gauge")
		fmt.Fprintf(&buf, "kloud_storage_buckets_total %d\n", stats.BucketCount)

		fmt.Fprintln(&buf, "# HELP kloud_storage_objects_total Number of active latest objects.")
		fmt.Fprintln(&buf, "# TYPE kloud_storage_objects_total gauge")
		fmt.Fprintf(&buf, "kloud_storage_objects_total %d\n", stats.ObjectCount)

		fmt.Fprintln(&buf, "# HELP kloud_storage_versions_total Number of object version rows.")
		fmt.Fprintln(&buf, "# TYPE kloud_storage_versions_total gauge")
		fmt.Fprintf(&buf, "kloud_storage_versions_total %d\n", stats.VersionCount)

		fmt.Fprintln(&buf, "# HELP kloud_storage_bytes_used Total logical bytes stored across all versions.")
		fmt.Fprintln(&buf, "# TYPE kloud_storage_bytes_used gauge")
		fmt.Fprintf(&buf, "kloud_storage_bytes_used %d\n", stats.TotalSize)
	}

	if disk != nil {
		fmt.Fprintln(&buf, "# HELP kloud_disk_total_bytes Total filesystem capacity backing data directory.")
		fmt.Fprintln(&buf, "# TYPE kloud_disk_total_bytes gauge")
		fmt.Fprintf(&buf, "kloud_disk_total_bytes %d\n", disk.TotalBytes)

		fmt.Fprintln(&buf, "# HELP kloud_disk_free_bytes Available filesystem bytes backing data directory.")
		fmt.Fprintln(&buf, "# TYPE kloud_disk_free_bytes gauge")
		fmt.Fprintf(&buf, "kloud_disk_free_bytes %d\n", disk.FreeBytes)

		fmt.Fprintln(&buf, "# HELP kloud_disk_used_bytes Used filesystem bytes backing data directory.")
		fmt.Fprintln(&buf, "# TYPE kloud_disk_used_bytes gauge")
		fmt.Fprintf(&buf, "kloud_disk_used_bytes %d\n", disk.UsedBytes)
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Fprintln(&buf, "# HELP kloud_process_goroutines Number of active Go goroutines.")
	fmt.Fprintln(&buf, "# TYPE kloud_process_goroutines gauge")
	fmt.Fprintf(&buf, "kloud_process_goroutines %d\n", runtime.NumGoroutine())

	fmt.Fprintln(&buf, "# HELP kloud_process_heap_alloc_bytes Heap bytes currently allocated.")
	fmt.Fprintln(&buf, "# TYPE kloud_process_heap_alloc_bytes gauge")
	fmt.Fprintf(&buf, "kloud_process_heap_alloc_bytes %d\n", ms.HeapAlloc)

	fmt.Fprintln(&buf, "# HELP kloud_uptime_seconds Process uptime in seconds.")
	fmt.Fprintln(&buf, "# TYPE kloud_uptime_seconds gauge")
	fmt.Fprintf(&buf, "kloud_uptime_seconds %.2f\n", time.Since(r.startedAt).Seconds())

	return buf.String()
}

func (r *Registry) UptimeSeconds() float64 {
	if r == nil {
		return 0
	}
	return time.Since(r.startedAt).Seconds()
}
