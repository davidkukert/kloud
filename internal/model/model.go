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
	SSEC            = "SSE-C"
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
	AuditSourceBilling   = "billing"
	AuditSourcePayment   = "payment"
	AuditSourceMigration = "migration"

	OrgRoleOwner     = "owner"
	OrgRoleAdmin     = "admin"
	OrgRoleDeveloper = "developer"
	OrgRoleBilling   = "billing"
	OrgRoleViewer    = "viewer"

	OverageCharge = "charge"
	OverageWarn   = "warn"
	OverageBlock  = "block"

	BillingStatusActive    = "active"
	BillingStatusWarning   = "warning"
	BillingStatusPastDue   = "past_due"
	BillingStatusSuspended = "suspended"

	InvoiceStatusOpen    = "open"
	InvoiceStatusPaid    = "paid"
	InvoiceStatusOverdue = "overdue"
	InvoiceStatusVoid    = "void"
)

func ValidOrgRole(role string) bool {
	switch role {
	case OrgRoleOwner, OrgRoleAdmin, OrgRoleDeveloper, OrgRoleBilling, OrgRoleViewer:
		return true
	default:
		return false
	}
}

func OrgRoleCanReadBuckets(role string) bool {
	switch role {
	case OrgRoleOwner, OrgRoleAdmin, OrgRoleDeveloper, OrgRoleViewer:
		return true
	default:
		return false
	}
}

func OrgRoleCanWriteObjects(role string) bool {
	switch role {
	case OrgRoleOwner, OrgRoleAdmin, OrgRoleDeveloper:
		return true
	default:
		return false
	}
}

func OrgRoleCanCreateBucket(role string) bool {
	return OrgRoleCanWriteObjects(role)
}

func OrgRoleCanManageBucket(role string) bool {
	return role == OrgRoleOwner || role == OrgRoleAdmin
}

func OrgRoleCanDeleteBucket(role string) bool {
	return role == OrgRoleOwner || role == OrgRoleAdmin
}

func OrgRoleCanManageBilling(role string) bool {
	return role == OrgRoleOwner || role == OrgRoleAdmin || role == OrgRoleBilling
}

func OrgRoleCanManageMembers(role string) bool {
	return role == OrgRoleOwner || role == OrgRoleAdmin
}

func OrgRoleCanManageOrg(role string) bool {
	return role == OrgRoleOwner
}

// User represents a platform account that can log into the console and own S3 resources.
type User struct {
	ID              uuid.UUID  `json:"id"`
	Username        string     `json:"username"`
	DisplayName     string     `json:"display_name,omitempty"`
	Email           string     `json:"email"`
	EmailVerified   bool       `json:"email_verified"`
	EmailVerifiedAt *time.Time `json:"email_verified_at,omitempty"`
	PasswordHash    string     `json:"-"`
	Role            string     `json:"role"`
	IsActive        bool       `json:"is_active"`
	QuotaBytes      int64      `json:"quota_bytes"`
	UsedBytes       int64      `json:"used_bytes"`
	TOTPSecretEnc   string     `json:"-"`
	TOTPEnabled     bool       `json:"totp_enabled"`
	OIDCSubject     string     `json:"oidc_subject,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// AccessKey represents an S3 API credential pair belonging to a user/organization, with optional scoping.
type AccessKey struct {
	ID             uuid.UUID  `json:"id"`
	UserID         uuid.UUID  `json:"user_id"`
	OrgID          *uuid.UUID `json:"org_id,omitempty"`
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
	ID        string   `json:"id"`
	URL       string   `json:"url"`
	Secret    string   `json:"secret,omitempty"`
	SecretEnc string   `json:"secret_enc,omitempty"`
	HasSecret bool     `json:"has_secret,omitempty"`
	Events    []string `json:"events"` // e.g. ["s3:ObjectCreated:*", "s3:ObjectRemoved:*"]
	Prefix    string   `json:"prefix,omitempty"`
	Suffix    string   `json:"suffix,omitempty"`
	Enabled   bool     `json:"enabled"`
}

const (
	WebhookKindBucket      = "bucket"
	WebhookKindBilling     = "billing"
	WebhookDeliverySuccess = "success"
	WebhookDeliveryFailed  = "failed"
)

// WebhookDelivery records a bucket or billing webhook delivery outcome and payload for inspection and manual retry.
type WebhookDelivery struct {
	ID            uuid.UUID       `json:"id"`
	Kind          string          `json:"kind"` // "bucket" | "billing"
	BucketID      *uuid.UUID      `json:"bucket_id,omitempty"`
	BucketName    string          `json:"bucket_name,omitempty"`
	WebhookID     string          `json:"webhook_id,omitempty"`
	EventName     string          `json:"event_name"`
	TargetURL     string          `json:"target_url"`
	PayloadJSON   json.RawMessage `json:"payload"`
	Status        string          `json:"status"` // "success" | "failed"
	HTTPStatus    int             `json:"http_status"`
	Attempts      int             `json:"attempts"`
	DurationMS    int64           `json:"duration_ms"`
	ResponseBody  string          `json:"response_body,omitempty"`
	ErrorMessage  string          `json:"error_message,omitempty"`
	RetriedFromID *uuid.UUID      `json:"retried_from_id,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

// WebhookDeliveryFilter narrows queries over webhook delivery history.
type WebhookDeliveryFilter struct {
	Kind      string
	BucketID  *uuid.UUID
	WebhookID string
	Status    string
	EventName string
	Limit     int
	Offset    int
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
	OrgID                uuid.UUID       `json:"org_id"`
	OrgName              string          `json:"org_name,omitempty"`
	OrgSlug              string          `json:"org_slug,omitempty"`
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
	WebhooksJSON         json.RawMessage `json:"-"`
	ObjectCount          int64           `json:"object_count"`
	TotalSize            int64           `json:"total_size"`
	CustomDomainCount    int64           `json:"custom_domain_count,omitempty"`
	CreatedAt            time.Time       `json:"created_at"`
}

// BillingOrgID returns the billing/RBAC organization ID for the bucket, falling back to OwnerID for legacy structs.
func (b *Bucket) BillingOrgID() uuid.UUID {
	if b == nil {
		return uuid.Nil
	}
	if b.OrgID != uuid.Nil {
		return b.OrgID
	}
	return b.OwnerID
}

const (
	DomainModeAuto    = "auto"
	DomainModeObjects = "objects"
	DomainModeWebsite = "website"
)

// BucketDomain represents a custom hostname (CNAME) mapped to a bucket with DNS ownership verification.
type BucketDomain struct {
	ID                uuid.UUID  `json:"id"`
	BucketID          uuid.UUID  `json:"bucket_id"`
	BucketName        string     `json:"bucket_name,omitempty"`
	Domain            string     `json:"domain"`
	Prefix            string     `json:"prefix"`
	Mode              string     `json:"mode"`
	CacheControl      string     `json:"cache_control"`
	ForceHTTPS        bool       `json:"force_https"`
	VerificationToken string     `json:"verification_token"`
	VerifyRecordName  string     `json:"verify_record_name"`
	CNAMETarget       string     `json:"cname_target"`
	IsVerified        bool       `json:"is_verified"`
	VerifiedAt        *time.Time `json:"verified_at,omitempty"`
	LastCheckAt       *time.Time `json:"last_check_at,omitempty"`
	LastError         string     `json:"last_error,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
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
	SSEAlgorithm      string            `json:"sse_algorithm,omitempty"`
	SSEKeyEnc         string            `json:"-"`
	SSECustomerKeyMD5 string            `json:"sse_customer_key_md5,omitempty"`
	Compression       string            `json:"compression,omitempty"`
	RetentionMode     string            `json:"retention_mode,omitempty"`
	RetainUntil       *time.Time        `json:"retain_until,omitempty"`
	LegalHold         bool              `json:"legal_hold,omitempty"`
	Tags              map[string]string `json:"tags,omitempty"`
	CreatedAt         time.Time         `json:"created_at"`
}

// IsSSEC reports whether this object version is encrypted with a customer-provided key (SSE-C).
func (o *ObjectVersion) IsSSEC() bool {
	return o != nil && o.SSEAlgorithm == SSEC
}

// ObjectSearchFilter configures cross-bucket latest-object and tag search queries.
type ObjectSearchFilter struct {
	BucketIDs   []uuid.UUID
	Query       string            // case-insensitive substring match on object_key
	Prefix      string            // prefix match on object_key
	ContentType string            // case-insensitive substring match on content_type
	TagKeys     []string          // tag key existence filters (tags ? key)
	Tags        map[string]string // exact key=value tag filters (tags @> jsonb)
	MinSize     *int64
	MaxSize     *int64
	Compression string // "" | "zstd" | "none"
	SSE         string // "" | "AES256" | "none"
	SortBy      string // "newest" | "oldest" | "largest" | "smallest" | "key"
	Limit       int
	Offset      int
}

// ObjectSearchItem represents a matching latest object with its parent bucket metadata.
type ObjectSearchItem struct {
	BucketID     uuid.UUID         `json:"bucket_id"`
	BucketName   string            `json:"bucket_name"`
	Key          string            `json:"key"`
	VersionID    string            `json:"version_id"`
	Size         int64             `json:"size"`
	StoredSize   int64             `json:"stored_size"`
	ETag         string            `json:"etag"`
	ContentType  string            `json:"content_type"`
	SSEAlgorithm string            `json:"sse_algorithm,omitempty"`
	Compression  string            `json:"compression,omitempty"`
	LegalHold    bool              `json:"legal_hold,omitempty"`
	Tags         map[string]string `json:"tags,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
}

// ObjectSearchResult returns paginated cross-bucket search matches and total count.
type ObjectSearchResult struct {
	Items  []ObjectSearchItem `json:"items"`
	Total  int64              `json:"total"`
	Limit  int                `json:"limit"`
	Offset int                `json:"offset"`
}

// MultipartUpload represents an in-progress S3 multipart upload.
type MultipartUpload struct {
	UploadID          string            `json:"upload_id"`
	BucketID          uuid.UUID         `json:"bucket_id"`
	Key               string            `json:"key"`
	InitiatorID       uuid.UUID         `json:"initiator_id"`
	ContentType       string            `json:"content_type"`
	UserMetadata      map[string]string `json:"user_metadata,omitempty"`
	SSEAlgorithm      string            `json:"sse_algorithm,omitempty"`
	SSECustomerKeyMD5 string            `json:"sse_customer_key_md5,omitempty"`
	SSEKeyEnc         string            `json:"-"`
	SSETempKeyEnc     string            `json:"-"`
	Compression       string            `json:"compression,omitempty"`
	Tags              map[string]string `json:"tags,omitempty"`
	CreatedAt         time.Time         `json:"created_at"`
}

// IsSSEC reports whether this multipart upload uses customer-provided encryption keys (SSE-C).
func (m *MultipartUpload) IsSSEC() bool {
	return m != nil && m.SSEAlgorithm == SSEC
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

// BillingPlan defines pricing, included allowances, overage rates, and enforcement rules.
type BillingPlan struct {
	ID                         uuid.UUID `json:"id"`
	Slug                       string    `json:"slug"`
	Name                       string    `json:"name"`
	Description                string    `json:"description"`
	Currency                   string    `json:"currency"`
	MonthlyPriceCents          int64     `json:"monthly_price_cents"`
	IncludedStorageBytes       int64     `json:"included_storage_bytes"`
	IncludedEgressBytes        int64     `json:"included_egress_bytes"`
	IncludedIngressBytes       int64     `json:"included_ingress_bytes"`
	IncludedClassAOps          int64     `json:"included_class_a_ops"`
	IncludedClassBOps          int64     `json:"included_class_b_ops"`
	OverageStorageCentsPerGB   int64     `json:"overage_storage_cents_per_gb"`
	OverageEgressCentsPerGB    int64     `json:"overage_egress_cents_per_gb"`
	OverageIngressCentsPerGB   int64     `json:"overage_ingress_cents_per_gb"`
	OverageClassACentsPer10k   int64     `json:"overage_class_a_cents_per_10k"`
	OverageClassBCentsPer10k   int64     `json:"overage_class_b_cents_per_10k"`
	OveragePolicy              string    `json:"overage_policy"`
	BlockOnOverdue             bool      `json:"block_on_overdue"`
	GracePeriodDays            int       `json:"grace_period_days"`
	IsActive                   bool      `json:"is_active"`
	IsDefault                  bool      `json:"is_default"`
	CreatedAt                  time.Time `json:"created_at"`
	UpdatedAt                  time.Time `json:"updated_at"`
}

// BillingAccount holds an organization's billing plan assignment, status, credit balance, and profile.
type BillingAccount struct {
	OrgID                  uuid.UUID    `json:"org_id"`
	OrgName                string       `json:"org_name,omitempty"`
	OrgSlug                string       `json:"org_slug,omitempty"`
	IsPersonal             bool         `json:"is_personal"`
	UserID                 uuid.UUID    `json:"user_id"`
	Username               string       `json:"username,omitempty"`
	Email                  string       `json:"email,omitempty"`
	PlanID                 uuid.UUID    `json:"plan_id"`
	Plan                   *BillingPlan `json:"plan,omitempty"`
	Status                 string       `json:"status"`
	CreditBalanceCents     int64        `json:"credit_balance_cents"`
	BillingEmail           string       `json:"billing_email"`
	TaxID                  string       `json:"tax_id"`
	CompanyName            string       `json:"company_name"`
	AlertThresholdPct      int          `json:"alert_threshold_pct"`
	CustomOveragePolicy    string       `json:"custom_overage_policy"`
	EffectiveOveragePolicy string       `json:"effective_overage_policy,omitempty"`
	LastWarningPeriod      string       `json:"last_warning_period,omitempty"`
	LastExceededPeriod     string       `json:"last_exceeded_period,omitempty"`
	UpdatedAt              time.Time    `json:"updated_at"`
}

// UsageDaily captures daily usage metrics for an organization and bucket.
type UsageDaily struct {
	Day              string     `json:"day"`
	OrgID            uuid.UUID  `json:"org_id"`
	UserID           uuid.UUID  `json:"user_id"`
	BucketID         *uuid.UUID `json:"bucket_id,omitempty"`
	BucketName       string     `json:"bucket_name"`
	StorageByteHours int64      `json:"storage_byte_hours"`
	StorageSamples   int        `json:"storage_samples"`
	PeakStorageBytes int64      `json:"peak_storage_bytes"`
	EgressBytes      int64      `json:"egress_bytes"`
	IngressBytes     int64      `json:"ingress_bytes"`
	ClassAOps        int64      `json:"class_a_ops"`
	ClassBOps        int64      `json:"class_b_ops"`
}

// UsageBucketBreakdown aggregates period usage per bucket.
type UsageBucketBreakdown struct {
	BucketName       string `json:"bucket_name"`
	StorageByteHours int64  `json:"storage_byte_hours"`
	PeakStorageBytes int64  `json:"peak_storage_bytes"`
	EgressBytes      int64  `json:"egress_bytes"`
	IngressBytes     int64  `json:"ingress_bytes"`
	ClassAOps        int64  `json:"class_a_ops"`
	ClassBOps        int64  `json:"class_b_ops"`
}

// UsageSummary aggregates usage across a billing period for an organization.
type UsageSummary struct {
	PeriodStart          string                 `json:"period_start"`
	PeriodEnd            string                 `json:"period_end"`
	CurrentStorageBytes  int64                  `json:"current_storage_bytes"`
	StorageByteHours     int64                  `json:"storage_byte_hours"`
	StorageGBMonths      float64                `json:"storage_gb_months"`
	PeakStorageBytes     int64                  `json:"peak_storage_bytes"`
	EgressBytes          int64                  `json:"egress_bytes"`
	IngressBytes         int64                  `json:"ingress_bytes"`
	ClassAOps            int64                  `json:"class_a_ops"`
	ClassBOps            int64                  `json:"class_b_ops"`
	Daily                []UsageDaily           `json:"daily"`
	Buckets              []UsageBucketBreakdown `json:"buckets"`
}

// InvoiceLineItem describes one line in an invoice or live billing estimate.
type InvoiceLineItem struct {
	Code            string  `json:"code"`
	Description     string  `json:"description"`
	Quantity        float64 `json:"quantity"`
	Unit            string  `json:"unit"`
	UnitPriceCents  int64   `json:"unit_price_cents"`
	AmountCents     int64   `json:"amount_cents"`
}

// BillingEstimate holds the live calculated charges and allowance utilization for a period.
type BillingEstimate struct {
	PeriodStart          string            `json:"period_start"`
	PeriodEnd            string            `json:"period_end"`
	Currency             string            `json:"currency"`
	BaseCents            int64             `json:"base_cents"`
	StorageOverageCents  int64             `json:"storage_overage_cents"`
	EgressOverageCents   int64             `json:"egress_overage_cents"`
	IngressOverageCents  int64             `json:"ingress_overage_cents"`
	RequestsOverageCents int64             `json:"requests_overage_cents"`
	SubtotalCents        int64             `json:"subtotal_cents"`
	CreditsAppliedCents  int64             `json:"credits_applied_cents"`
	TotalCents           int64             `json:"total_cents"`
	EffectivePolicy      string            `json:"effective_policy"`
	StorageGBMonths      float64           `json:"storage_gb_months"`
	StoragePct           float64           `json:"storage_pct"`
	EgressPct            float64           `json:"egress_pct"`
	IngressPct           float64           `json:"ingress_pct"`
	ClassAPct            float64           `json:"class_a_pct"`
	ClassBPct            float64           `json:"class_b_pct"`
	Items                []InvoiceLineItem `json:"items"`
}

// BillingInvoice represents a generated monthly invoice.
type BillingInvoice struct {
	ID                   uuid.UUID       `json:"id"`
	InvoiceNumber        string          `json:"invoice_number"`
	OrgID                uuid.UUID       `json:"org_id"`
	OrgName              string          `json:"org_name,omitempty"`
	OrgSlug              string          `json:"org_slug,omitempty"`
	IsPersonal           bool            `json:"is_personal"`
	UserID               uuid.UUID       `json:"user_id"`
	Username             string          `json:"username,omitempty"`
	Email                string          `json:"email,omitempty"`
	BillingEmail         string          `json:"billing_email,omitempty"`
	CompanyName          string          `json:"company_name,omitempty"`
	TaxID                string          `json:"tax_id,omitempty"`
	PlanID               *uuid.UUID      `json:"plan_id,omitempty"`
	PlanName             string          `json:"plan_name"`
	PeriodStart          string          `json:"period_start"`
	PeriodEnd            string          `json:"period_end"`
	Currency             string          `json:"currency"`
	BaseCents            int64           `json:"base_cents"`
	StorageOverageCents  int64           `json:"storage_overage_cents"`
	EgressOverageCents   int64           `json:"egress_overage_cents"`
	IngressOverageCents  int64           `json:"ingress_overage_cents"`
	RequestsOverageCents int64           `json:"requests_overage_cents"`
	CreditsAppliedCents  int64           `json:"credits_applied_cents"`
	SubtotalCents        int64           `json:"subtotal_cents"`
	TotalCents           int64           `json:"total_cents"`
	UsageSummaryJSON     json.RawMessage `json:"usage_summary_json,omitempty"`
	Status               string          `json:"status"`
	DueAt                time.Time       `json:"due_at"`
	PaidAt               *time.Time      `json:"paid_at,omitempty"`
	PaymentMethod        string          `json:"payment_method,omitempty"`
	PaymentRef           string          `json:"payment_ref,omitempty"`
	Notes                string          `json:"notes,omitempty"`
	CreatedAt            time.Time       `json:"created_at"`
}

// BillingCreditEntry records a credit balance adjustment in the ledger.
type BillingCreditEntry struct {
	ID                uuid.UUID  `json:"id"`
	OrgID             uuid.UUID  `json:"org_id"`
	UserID            uuid.UUID  `json:"user_id"`
	AmountCents       int64      `json:"amount_cents"`
	BalanceAfterCents int64      `json:"balance_after_cents"`
	Reason            string     `json:"reason"`
	InvoiceID         *uuid.UUID `json:"invoice_id,omitempty"`
	CreatedBy         *uuid.UUID `json:"created_by,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

// BillingWebhook defines an HMAC-signed webhook endpoint for billing lifecycle events.
type BillingWebhook struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	SecretEnc string    `json:"-"`
	HasSecret bool      `json:"has_secret"`
	Events    []string  `json:"events"`
	IsActive  bool      `json:"is_active"`
	CreatedAt time.Time `json:"created_at"`
}

// BillingOverviewAdmin summarizes platform-wide billing metrics for admins.
type BillingOverviewAdmin struct {
	Accounts       int64 `json:"accounts"`
	ActiveAccounts int64 `json:"active_accounts"`
	PastDueCount   int64 `json:"past_due_count"`
	SuspendedCount int64 `json:"suspended_count"`
	OpenInvoices   int64 `json:"open_invoices"`
	OpenCents      int64 `json:"open_cents"`
	OverdueCount   int64 `json:"overdue_count"`
	OverdueCents   int64 `json:"overdue_cents"`
	PaidMonthCents int64 `json:"paid_month_cents"`
}

// AuthToken stores hashed one-time tokens for email verification and password reset.
type AuthToken struct {
	ID        uuid.UUID  `json:"id"`
	UserID    uuid.UUID  `json:"user_id"`
	Purpose   string     `json:"purpose"` // "verify_email" | "password_reset"
	TokenHash string     `json:"-"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// Organization represents a personal or team workspace that owns buckets and billing.
type Organization struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Slug        string    `json:"slug"`
	IsPersonal  bool      `json:"is_personal"`
	OwnerUserID uuid.UUID `json:"owner_user_id"`
	QuotaBytes  int64     `json:"quota_bytes"`
	Role        string    `json:"role,omitempty"`
	MemberCount int64     `json:"member_count,omitempty"`
	BucketCount int64     `json:"bucket_count,omitempty"`
	UsedBytes   int64     `json:"used_bytes,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// OrganizationMember represents a user's RBAC membership within an organization.
type OrganizationMember struct {
	OrgID    uuid.UUID `json:"org_id"`
	UserID   uuid.UUID `json:"user_id"`
	Username string    `json:"username"`
	Email    string    `json:"email"`
	Role     string    `json:"role"`
	IsActive bool      `json:"is_active"`
	JoinedAt time.Time `json:"joined_at"`
}

// OrganizationInvite represents a pending email invitation to join an organization.
type OrganizationInvite struct {
	ID         uuid.UUID  `json:"id"`
	OrgID      uuid.UUID  `json:"org_id"`
	OrgName    string     `json:"org_name,omitempty"`
	Email      string     `json:"email"`
	Role       string     `json:"role"`
	TokenHash  string     `json:"-"`
	InvitedBy  *uuid.UUID `json:"invited_by,omitempty"`
	Inviter    string     `json:"inviter,omitempty"`
	ExpiresAt  time.Time  `json:"expires_at"`
	AcceptedAt *time.Time `json:"accepted_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// OrgOwnershipTransferResult summarizes an atomic organization ownership transfer.
type OrgOwnershipTransferResult struct {
	Org                *Organization `json:"org"`
	PreviousOwnerID    uuid.UUID     `json:"previous_owner_id"`
	PreviousOwnerRole  string        `json:"previous_owner_role"`
	NewOwnerID         uuid.UUID     `json:"new_owner_id"`
	BucketsTransferred int64         `json:"buckets_transferred"`
}

// PaymentTransaction tracks a Pix or Card payment attempt against a billing invoice.
type PaymentTransaction struct {
	ID                 uuid.UUID       `json:"id"`
	InvoiceID          uuid.UUID       `json:"invoice_id"`
	OrgID              uuid.UUID       `json:"org_id"`
	Provider           string          `json:"provider"`
	ProviderChargeID   string          `json:"provider_charge_id"`
	Method             string          `json:"method"` // "pix" | "card"
	AmountCents        int64           `json:"amount_cents"`
	Currency           string          `json:"currency"`
	Status             string          `json:"status"` // "pending" | "paid" | "failed" | "expired" | "refunded"
	PixQRCode          string          `json:"pix_qr_code,omitempty"`
	PixCopyPaste       string          `json:"pix_copy_paste,omitempty"`
	CheckoutURL        string          `json:"checkout_url,omitempty"`
	ExpiresAt          *time.Time      `json:"expires_at,omitempty"`
	PaidAt             *time.Time      `json:"paid_at,omitempty"`
	LastWebhookEventID string          `json:"last_webhook_event_id,omitempty"`
	RawResponse        json.RawMessage `json:"-"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

// BucketMigration tracks an asynchronous import job from an external S3-compatible bucket.
type BucketMigration struct {
	ID                uuid.UUID  `json:"id"`
	OrgID             uuid.UUID  `json:"org_id"`
	DestBucketID      uuid.UUID  `json:"dest_bucket_id"`
	DestBucketName    string     `json:"dest_bucket_name"`
	CreatedBy         *uuid.UUID `json:"created_by,omitempty"`
	ProviderPreset    string     `json:"provider_preset"`
	SourceEndpoint    string     `json:"source_endpoint"`
	SourceRegion      string     `json:"source_region"`
	SourceBucket      string     `json:"source_bucket"`
	SourcePrefix      string     `json:"source_prefix"`
	DestPrefix        string     `json:"dest_prefix"`
	SourceAccessKey   string     `json:"source_access_key"`
	SourceSecretEnc   string     `json:"-"`
	UsePathStyle      bool       `json:"use_path_style"`
	OverwriteExisting bool       `json:"overwrite_existing"`
	PreserveMetadata  bool       `json:"preserve_metadata"`
	PreserveTags      bool       `json:"preserve_tags"`
	DryRun            bool       `json:"dry_run"`
	Status            string     `json:"status"` // "pending" | "running" | "completed" | "failed" | "canceled"
	TotalObjects      int64      `json:"total_objects"`
	CopiedObjects     int64      `json:"copied_objects"`
	SkippedObjects    int64      `json:"skipped_objects"`
	FailedObjects     int64      `json:"failed_objects"`
	TotalBytes        int64      `json:"total_bytes"`
	CopiedBytes       int64      `json:"copied_bytes"`
	CurrentKey        string     `json:"current_key,omitempty"`
	LastError         string     `json:"last_error,omitempty"`
	StartedAt         *time.Time `json:"started_at,omitempty"`
	FinishedAt        *time.Time `json:"finished_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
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
