package model

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

const (
	RoleAdmin = "admin"
	RoleUser  = "user"

	VersioningUnversioned = "Unversioned"
	VersioningEnabled     = "Enabled"
	VersioningSuspended   = "Suspended"

	SSEAES256       = "AES256"
	CompressionZstd = "zstd"

	RetentionGovernance = "GOVERNANCE"
	RetentionCompliance = "COMPLIANCE"

	KeyPermRead      = "read"
	KeyPermWrite     = "write"
	KeyPermReadWrite = "readwrite"

	NullVersionID = "null"

	AuditSourceS3        = "s3"
	AuditSourceConsole   = "console"
	AuditSourceLifecycle = "lifecycle"
)

// User represents a platform account that can log into the console and own S3 resources.
type User struct {
	ID            uuid.UUID `json:"id"`
	Username      string    `json:"username"`
	Email         string    `json:"email"`
	PasswordHash  string    `json:"-"`
	Role          string    `json:"role"`
	IsActive      bool      `json:"is_active"`
	QuotaBytes    int64     `json:"quota_bytes"`
	UsedBytes     int64     `json:"used_bytes"`
	TOTPSecretEnc string    `json:"-"`
	TOTPEnabled   bool      `json:"totp_enabled"`
	OIDCSubject   string    `json:"oidc_subject,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// AccessKey represents an S3 API credential pair belonging to a user, with optional scoping.
type AccessKey struct {
	ID             uuid.UUID  `json:"id"`
	UserID         uuid.UUID  `json:"user_id"`
	Username       string     `json:"username,omitempty"`
	AccessKeyID    string     `json:"access_key_id"`
	SecretKeyEnc   string     `json:"-"`
	Name           string     `json:"name"`
	IsActive       bool       `json:"is_active"`
	AllowedBuckets []string   `json:"allowed_buckets,omitempty"`
	AllowedPrefix  string     `json:"allowed_prefix,omitempty"`
	Permissions    string     `json:"permissions"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// Session represents a web console authenticated session.
type Session struct {
	TokenHash string
	UserID    uuid.UUID
	ExpiresAt time.Time
	CreatedAt time.Time
}

// CORSRule defines an S3 bucket CORS configuration rule.
type CORSRule struct {
	ID             string   `json:"id,omitempty"`
	AllowedOrigins []string `json:"allowed_origins"`
	AllowedMethods []string `json:"allowed_methods"`
	AllowedHeaders []string `json:"allowed_headers,omitempty"`
	ExposeHeaders  []string `json:"expose_headers,omitempty"`
	MaxAgeSeconds  int      `json:"max_age_seconds,omitempty"`
}

// LifecycleRule defines an S3 bucket lifecycle expiration rule.
type LifecycleRule struct {
	ID                           string `json:"id"`
	Prefix                       string `json:"prefix"`
	Status                       string `json:"status"` // "Enabled" or "Disabled"
	ExpirationDays               int    `json:"expiration_days,omitempty"`
	ExpiredObjectDeleteMarker    bool   `json:"expired_object_delete_marker,omitempty"`
	NoncurrentExpirationDays     int    `json:"noncurrent_expiration_days,omitempty"`
	AbortIncompleteMultipartDays int    `json:"abort_incomplete_multipart_days,omitempty"`
}

// WebsiteConfig defines static website hosting rules for a bucket.
type WebsiteConfig struct {
	IndexDocument string `json:"index_document"`
	ErrorDocument string `json:"error_document,omitempty"`
	SPAFallback   bool   `json:"spa_fallback,omitempty"`
}

// WebhookRule configures HMAC-signed event notifications for bucket object events.
type WebhookRule struct {
	ID      string   `json:"id"`
	URL     string   `json:"url"`
	Secret  string   `json:"secret,omitempty"`
	Events  []string `json:"events"` // e.g. ["s3:ObjectCreated:*", "s3:ObjectRemoved:*"]
	Prefix  string   `json:"prefix,omitempty"`
	Suffix  string   `json:"suffix,omitempty"`
	Enabled bool     `json:"enabled"`
}

// ObjectLockConfig summarizes a bucket's WORM / Object Lock settings.
type ObjectLockConfig struct {
	Enabled              bool   `json:"enabled"`
	DefaultRetentionMode string `json:"default_retention_mode,omitempty"`
	DefaultRetentionDays int    `json:"default_retention_days,omitempty"`
}

// Bucket represents an S3 bucket.
type Bucket struct {
	ID                   uuid.UUID       `json:"id"`
	Name                 string          `json:"name"`
	OwnerID              uuid.UUID       `json:"owner_id"`
	OwnerUsername        string          `json:"owner_username,omitempty"`
	Region               string          `json:"region"`
	IsPublic             bool            `json:"is_public"`
	VersioningStatus     string          `json:"versioning_status"`
	QuotaBytes           int64           `json:"quota_bytes"`
	PolicyJSON           json.RawMessage `json:"policy_json,omitempty"`
	CORSJSON             json.RawMessage `json:"cors_json,omitempty"`
	LifecycleJSON        json.RawMessage `json:"lifecycle_json,omitempty"`
	DefaultEncryption    string          `json:"default_encryption"`
	ObjectLockEnabled    bool            `json:"object_lock_enabled"`
	DefaultRetentionMode string          `json:"default_retention_mode,omitempty"`
	DefaultRetentionDays int             `json:"default_retention_days,omitempty"`
	Compression          string          `json:"compression,omitempty"`
	WebsiteJSON          json.RawMessage `json:"website_json,omitempty"`
	WebhooksJSON         json.RawMessage `json:"webhooks_json,omitempty"`
	ObjectCount          int64           `json:"object_count"`
	TotalSize            int64           `json:"total_size"`
	CreatedAt            time.Time       `json:"created_at"`
}

// ObjectVersion represents a stored object version or delete marker.
type ObjectVersion struct {
	ID             uuid.UUID         `json:"id"`
	BucketID       uuid.UUID         `json:"bucket_id"`
	Key            string            `json:"key"`
	VersionID      string            `json:"version_id"`
	IsLatest       bool              `json:"is_latest"`
	IsDeleteMarker bool              `json:"is_delete_marker"`
	Size           int64             `json:"size"`
	StoredSize     int64             `json:"stored_size"`
	ETag           string            `json:"etag"`
	ContentType    string            `json:"content_type"`
	StorageKey     string            `json:"-"`
	UserMetadata   map[string]string `json:"user_metadata,omitempty"`
	ChecksumSHA256 string            `json:"checksum_sha256,omitempty"`
	SSEAlgorithm   string            `json:"sse_algorithm,omitempty"`
	SSEKeyEnc      string            `json:"-"`
	Compression    string            `json:"compression,omitempty"`
	RetentionMode  string            `json:"retention_mode,omitempty"`
	RetainUntil    *time.Time        `json:"retain_until,omitempty"`
	LegalHold      bool              `json:"legal_hold,omitempty"`
	Tags           map[string]string `json:"tags,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
}

// MultipartUpload represents an in-progress S3 multipart upload.
type MultipartUpload struct {
	UploadID     string            `json:"upload_id"`
	BucketID     uuid.UUID         `json:"bucket_id"`
	Key          string            `json:"key"`
	InitiatorID  uuid.UUID         `json:"initiator_id"`
	ContentType  string            `json:"content_type"`
	UserMetadata map[string]string `json:"user_metadata,omitempty"`
	SSEAlgorithm string            `json:"sse_algorithm,omitempty"`
	Compression  string            `json:"compression,omitempty"`
	Tags         map[string]string `json:"tags,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
}

// MultipartPart represents a single uploaded part of a multipart upload.
type MultipartPart struct {
	UploadID   string    `json:"upload_id"`
	PartNumber int       `json:"part_number"`
	Size       int64     `json:"size"`
	ETag       string    `json:"etag"`
	StorageKey string    `json:"-"`
	CreatedAt  time.Time `json:"created_at"`
}

// ShareLink represents a friendly short URL (/s/<slug>) for sharing an object.
type ShareLink struct {
	ID            uuid.UUID  `json:"id"`
	Slug          string     `json:"slug"`
	BucketID      uuid.UUID  `json:"bucket_id"`
	BucketName    string     `json:"bucket_name,omitempty"`
	ObjectKey     string     `json:"object_key"`
	VersionID     string     `json:"version_id,omitempty"`
	CreatedBy     uuid.UUID  `json:"created_by"`
	HasPassword   bool       `json:"has_password"`
	PasswordHash  string     `json:"-"`
	MaxDownloads  int        `json:"max_downloads"`
	DownloadCount int        `json:"download_count"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// ReplicationRule defines asynchronous object replication to a local bucket or remote S3 endpoint.
type ReplicationRule struct {
	ID               uuid.UUID  `json:"id"`
	SourceBucketID   uuid.UUID  `json:"source_bucket_id"`
	SourceBucketName string     `json:"source_bucket_name,omitempty"`
	Name             string     `json:"name"`
	Prefix           string     `json:"prefix,omitempty"`
	DestType         string     `json:"dest_type"` // "local" or "s3"
	DestBucket       string     `json:"dest_bucket"`
	DestEndpoint     string     `json:"dest_endpoint,omitempty"`
	DestRegion       string     `json:"dest_region,omitempty"`
	DestAccessKey    string     `json:"dest_access_key,omitempty"`
	DestSecretEnc    string     `json:"-"`
	ReplicateDeletes bool       `json:"replicate_deletes"`
	IsActive         bool       `json:"is_active"`
	LastSyncedAt     *time.Time `json:"last_synced_at,omitempty"`
	LastError        string     `json:"last_error,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

// ListObjectsInput configures S3 object listing.
type ListObjectsInput struct {
	BucketID          uuid.UUID
	Prefix            string
	Delimiter         string
	MaxKeys           int
	StartAfter        string
	ContinuationToken string
}

// ListObjectsOutput holds the result of listing latest non-deleted objects.
type ListObjectsOutput struct {
	Objects               []ObjectVersion `json:"objects"`
	CommonPrefixes        []string        `json:"common_prefixes"`
	IsTruncated           bool            `json:"is_truncated"`
	NextContinuationToken string          `json:"next_continuation_token,omitempty"`
	KeyCount              int             `json:"key_count"`
}

// ListVersionsInput configures S3 ListObjectVersions.
type ListVersionsInput struct {
	BucketID        uuid.UUID
	Prefix          string
	Delimiter       string
	MaxKeys         int
	KeyMarker       string
	VersionIDMarker string
}

// ListVersionsOutput holds versions, delete markers, and common prefixes.
type ListVersionsOutput struct {
	Versions            []ObjectVersion `json:"versions"`
	DeleteMarkers       []ObjectVersion `json:"delete_markers"`
	CommonPrefixes      []string        `json:"common_prefixes"`
	IsTruncated         bool            `json:"is_truncated"`
	NextKeyMarker       string          `json:"next_key_marker,omitempty"`
	NextVersionIDMarker string          `json:"next_version_id_marker,omitempty"`
}

// Stats summarizes storage usage visible to a user or administrator.
type Stats struct {
	BucketCount    int64 `json:"bucket_count"`
	ObjectCount    int64 `json:"object_count"`
	VersionCount   int64 `json:"version_count"`
	TotalSize      int64 `json:"total_size"`
	AccessKeyCount int64 `json:"access_key_count"`
	UserCount      int64 `json:"user_count,omitempty"`
}

// AuditLog records a security-relevant or administrative event.
type AuditLog struct {
	ID            int64          `json:"id"`
	ActorUserID   *uuid.UUID     `json:"actor_user_id,omitempty"`
	ActorUsername string         `json:"actor_username"`
	Source        string         `json:"source"`
	Action        string         `json:"action"`
	BucketName    string         `json:"bucket_name,omitempty"`
	ObjectKey     string         `json:"object_key,omitempty"`
	StatusCode    int            `json:"status_code"`
	RemoteIP      string         `json:"remote_ip,omitempty"`
	RequestID     string         `json:"request_id,omitempty"`
	Details       map[string]any `json:"details,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
}

// AuditFilter filters audit log queries.
type AuditFilter struct {
	Source      string
	BucketName  string
	Action      string
	BucketNames []string
	OwnerUserID *uuid.UUID
	Limit       int
	Offset      int
}

// DiskStats summarizes filesystem capacity for KLOUD_DATA_DIR.
type DiskStats struct {
	TotalBytes uint64  `json:"total_bytes"`
	FreeBytes  uint64  `json:"free_bytes"`
	UsedBytes  uint64  `json:"used_bytes"`
	UsedPct    float64 `json:"used_pct"`
}

// LifecycleReport summarizes a single lifecycle evaluation pass.
type LifecycleReport struct {
	RanAt                   time.Time `json:"ran_at"`
	BucketsScanned          int       `json:"buckets_scanned"`
	ExpiredObjects          int       `json:"expired_objects"`
	ExpiredNoncurrent       int       `json:"expired_noncurrent"`
	RemovedDeleteMarkers    int       `json:"removed_delete_markers"`
	AbortedMultipartUploads int       `json:"aborted_multipart_uploads"`
	Errors                  int       `json:"errors"`
}

// GCReport summarizes a single garbage collection pass.
type GCReport struct {
	RanAt                   time.Time `json:"ran_at"`
	ExpiredSessionsDeleted  int64     `json:"expired_sessions_deleted"`
	OldAuditLogsDeleted     int64     `json:"old_audit_logs_deleted"`
	TempFilesRemoved        int       `json:"temp_files_removed"`
	OrphanBlobsRemoved      int       `json:"orphan_blobs_removed"`
	OrphanMultipartsRemoved int       `json:"orphan_multiparts_removed"`
	ReclaimedBytes          int64     `json:"reclaimed_bytes"`
	Errors                  int       `json:"errors"`
}

// ScrubIssue records a single corrupted or missing object discovered during integrity scrubbing.
type ScrubIssue struct {
	BucketID   uuid.UUID `json:"bucket_id"`
	Key        string    `json:"key"`
	VersionID  string    `json:"version_id"`
	StorageKey string    `json:"storage_key"`
	Reason     string    `json:"reason"`
}

// ScrubReport summarizes a full on-disk integrity scrub pass.
type ScrubReport struct {
	RanAt       time.Time    `json:"ran_at"`
	Checked     int          `json:"checked"`
	Verified    int          `json:"verified"`
	Corrupted   int          `json:"corrupted"`
	Missing     int          `json:"missing"`
	Issues      []ScrubIssue `json:"issues,omitempty"`
}

// SystemHealth reports runtime storage, disk, and maintenance state.
type SystemHealth struct {
	Status        string           `json:"status"`
	UptimeSeconds float64          `json:"uptime_seconds"`
	Disk          *DiskStats       `json:"disk"`
	Stats         *Stats           `json:"stats"`
	LastLifecycle *LifecycleReport `json:"last_lifecycle,omitempty"`
	LastGC        *GCReport        `json:"last_gc,omitempty"`
	LastScrub     *ScrubReport     `json:"last_scrub,omitempty"`
}

// QuotedETag wraps a raw ETag in double quotes as required by HTTP and S3 XML responses.
func QuotedETag(raw string) string {
	if raw == "" {
		return ""
	}
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		return raw
	}
	return `"` + raw + `"`
}
