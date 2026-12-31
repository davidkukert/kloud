package model

import (
	"time"

	"github.com/google/uuid"
)

const (
	RoleAdmin = "admin"
	RoleUser  = "user"

	VersioningUnversioned = "Unversioned"
	VersioningEnabled     = "Enabled"
	VersioningSuspended   = "Suspended"

	NullVersionID = "null"
)

// User represents a platform account that can log into the console and own S3 resources.
type User struct {
	ID           uuid.UUID `json:"id"`
	Username     string    `json:"username"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"`
	IsActive     bool      `json:"is_active"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// AccessKey represents an S3 API credential pair belonging to a user.
type AccessKey struct {
	ID           uuid.UUID  `json:"id"`
	UserID       uuid.UUID  `json:"user_id"`
	Username     string     `json:"username,omitempty"`
	AccessKeyID  string     `json:"access_key_id"`
	SecretKeyEnc string     `json:"-"`
	Name         string     `json:"name"`
	IsActive     bool       `json:"is_active"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// Session represents a web console authenticated session.
type Session struct {
	TokenHash string
	UserID    uuid.UUID
	ExpiresAt time.Time
	CreatedAt time.Time
}

// Bucket represents an S3 bucket.
type Bucket struct {
	ID               uuid.UUID `json:"id"`
	Name             string    `json:"name"`
	OwnerID          uuid.UUID `json:"owner_id"`
	OwnerUsername    string    `json:"owner_username,omitempty"`
	Region           string    `json:"region"`
	IsPublic         bool      `json:"is_public"`
	VersioningStatus string    `json:"versioning_status"`
	ObjectCount      int64     `json:"object_count"`
	TotalSize        int64     `json:"total_size"`
	CreatedAt        time.Time `json:"created_at"`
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
	ETag           string            `json:"etag"`
	ContentType    string            `json:"content_type"`
	StorageKey     string            `json:"-"`
	UserMetadata   map[string]string `json:"user_metadata,omitempty"`
	ChecksumSHA256 string            `json:"checksum_sha256,omitempty"`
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
	TotalSize      int64 `json:"total_size"`
	AccessKeyCount int64 `json:"access_key_count"`
	UserCount      int64 `json:"user_count,omitempty"`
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
