package service

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/events"
	"github.com/davidkukert/kloud/internal/mailer"
	"github.com/davidkukert/kloud/internal/metrics"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/policy"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3auth"
	"github.com/davidkukert/kloud/internal/storage"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

type skipReplicationCtxKey struct{}

// WithSkipReplication returns a context that suppresses async replication notifications.
func WithSkipReplication(ctx context.Context) context.Context {
	return context.WithValue(ctx, skipReplicationCtxKey{}, true)
}

// SkipReplication reports whether async replication should be skipped for ctx.
func SkipReplication(ctx context.Context) bool {
	v, _ := ctx.Value(skipReplicationCtxKey{}).(bool)
	return v
}

// SSECustomerParams holds validated customer-provided encryption key parameters (SSE-C).
type SSECustomerParams struct {
	Algorithm string
	Key       []byte
	KeyMD5    string // Base64-encoded 128-bit MD5 of Key
}

// WriteConditions carries optional S3 conditional write headers (If-Match / If-None-Match).
type WriteConditions struct {
	IfMatch     string
	IfNoneMatch string
}

var (
	ErrForbidden              = errors.New("forbidden")
	ErrInvalidBucketName      = errors.New("invalid bucket name")
	ErrInvalidInput           = errors.New("invalid input")
	ErrInvalidTags            = errors.New("invalid tags")
	ErrQuotaExceeded          = errors.New("quota exceeded")
	ErrPaymentRequired        = errors.New("payment required")
	ErrPlanLimitExceeded      = errors.New("plan limit exceeded")
	ErrObjectLocked           = errors.New("object is locked by retention or legal hold")
	ErrPreconditionFailed     = errors.New("precondition failed")
	ErrConditionNotFound      = errors.New("conditional target object does not exist")
	ErrSSECustomerKeyRequired = errors.New("sse-c customer encryption key is required")
	ErrSSECustomerKeyMismatch = errors.New("sse-c customer encryption key does not match")
	ErrSSECustomerNotEncrypted = errors.New("object is not encrypted with sse-c")
	ErrPartNotFound           = errors.New("invalid part")
	ErrInvalidPartOrder       = errors.New("invalid part order")
	ErrInvalidPartETag        = errors.New("invalid part etag")
	ErrDeleteMarker           = errors.New("object is delete marker")
	ErrBadDigest              = errors.New("content-md5 mismatch")
	ErrSHA256Mismatch         = errors.New("x-amz-content-sha256 mismatch")

	bucketNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	ipv4Re          = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
	dummyBcryptHash []byte
)

func init() {
	h, err := bcrypt.GenerateFromPassword([]byte("kloud-dummy-timing-guard-password"), bcrypt.DefaultCost)
	if err == nil {
		dummyBcryptHash = h
	}
}

// Replicator notifies async replication targets after object mutations.
type Replicator interface {
	NotifyPut(srcBucket *model.Bucket, key string)
	NotifyDelete(srcBucket *model.Bucket, key string)
}

// BillingController enforces plan/payment rules and meters per-organization S3 and console usage.
type BillingController interface {
	RecordUsage(ownerUserID, bucketID uuid.UUID, bucketName string, egressBytes, ingressBytes, classAOps, classBOps int64)
	CheckAccess(ctx context.Context, ownerUserID uuid.UUID, accessKind string, incomingBytes int64) error
}

// StorageService coordinates repositories, disk storage, encryption, compression, dedup, policies, Object Lock, quotas, metrics, events, replication, billing, custom domains, organizations, and transactional mail.
type StorageService struct {
	Cfg         *config.Config
	Cipher      *crypto.Cipher
	Store       *storage.LocalStore
	Users       *repo.UserRepo
	Orgs        *repo.OrgRepo
	Buckets     *repo.BucketRepo
	Objects     *repo.ObjectRepo
	Multipart   *repo.MultipartRepo
	Audit       *repo.AuditRepo
	Shares      *repo.ShareRepo
	Replication *repo.ReplicationRepo
	Domains           *repo.DomainRepo
	Migrations        *repo.MigrationRepo
	WebhookDeliveries *repo.WebhookDeliveryRepo
	DNSResolver       DNSResolver
	Mailer      *mailer.Service
	Metrics     *metrics.Registry
	Events      *events.Dispatcher
	Replicator  Replicator
	Billing     BillingController

	domainCacheMu  sync.RWMutex
	domainCache    map[string]model.BucketDomain
	domainCacheExp time.Time
}

func NewStorageService(
	cfg *config.Config,
	cipher *crypto.Cipher,
	store *storage.LocalStore,
	users *repo.UserRepo,
	buckets *repo.BucketRepo,
	objects *repo.ObjectRepo,
	multipart *repo.MultipartRepo,
) *StorageService {
	return &StorageService{
		Cfg:       cfg,
		Cipher:    cipher,
		Store:     store,
		Users:     users,
		Buckets:   buckets,
		Objects:   objects,
		Multipart: multipart,
	}
}

func ValidateBucketName(name string) error {
	if !bucketNameRe.MatchString(name) {
		return ErrInvalidBucketName
	}
	if strings.Contains(name, "..") || strings.Contains(name, ".-") || strings.Contains(name, "-.") {
		return ErrInvalidBucketName
	}
	if ipv4Re.MatchString(name) {
		return ErrInvalidBucketName
	}
	return nil
}

func ValidateTags(tags map[string]string) error {
	if len(tags) > 10 {
		return fmt.Errorf("%w: máximo de 10 tags por objeto", ErrInvalidTags)
	}
	for k, v := range tags {
		if len(k) < 1 || len(k) > 128 {
			return fmt.Errorf("%w: chave da tag deve ter entre 1 e 128 caracteres", ErrInvalidTags)
		}
		if len(v) > 256 {
			return fmt.Errorf("%w: valor da tag deve ter no máximo 256 caracteres", ErrInvalidTags)
		}
	}
	return nil
}

func ParseTagHeader(raw string) (map[string]string, error) {
	tags := map[string]string{}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return tags, nil
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return nil, ErrInvalidTags
	}
	for k, vals := range q {
		if len(vals) > 0 {
			tags[k] = vals[0]
		} else {
			tags[k] = ""
		}
	}
	if err := ValidateTags(tags); err != nil {
		return nil, err
	}
	return tags, nil
}

func (s *StorageService) Bootstrap(ctx context.Context) error {
	count, err := s.Users.CountUsers(ctx)
	if err != nil {
		return fmt.Errorf("count users: %w", err)
	}
	if count > 0 {
		return nil
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(s.Cfg.RootPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash root password: %w", err)
	}
	admin := &model.User{
		ID:            uuid.New(),
		Username:      s.Cfg.RootUser,
		Email:         s.Cfg.RootEmail,
		EmailVerified: true,
		PasswordHash:  string(hash),
		Role:          model.RoleAdmin,
		IsActive:      true,
	}
	if err := s.Users.CreateUser(ctx, admin); err != nil {
		return fmt.Errorf("create root admin user: %w", err)
	}
	if s.Orgs != nil {
		_, _ = s.Orgs.EnsurePersonalOrg(ctx, admin)
	}
	slog.Info("usuário administrador inicial criado", "username", admin.Username, "email", admin.Email)

	if s.Cfg.RootAccessKey != "" && s.Cfg.RootSecretKey != "" {
		enc, err := s.Cipher.Encrypt(s.Cfg.RootSecretKey)
		if err != nil {
			return fmt.Errorf("encrypt root secret key: %w", err)
		}
		orgID := admin.ID
		key := &model.AccessKey{
			ID:           uuid.New(),
			UserID:       admin.ID,
			OrgID:        &orgID,
			AccessKeyID:  s.Cfg.RootAccessKey,
			SecretKeyEnc: enc,
			Name:         "Root Key",
			Permissions:  model.KeyPermReadWrite,
			IsActive:     true,
		}
		if err := s.Users.CreateAccessKey(ctx, key); err != nil {
			return fmt.Errorf("create root access key: %w", err)
		}
		slog.Info("chave S3 inicial criada para admin", "access_key_id", key.AccessKeyID)
	}

	return nil
}

func (s *StorageService) RecordAudit(ctx context.Context, entry *model.AuditLog) {
	if s.Audit == nil || entry == nil {
		return
	}
	if err := s.Audit.InsertAuditLog(ctx, entry); err != nil {
		slog.Debug("falha ao registrar log de auditoria", "action", entry.Action, "err", err)
	}
}

func CanReadBucket(user *model.User, bucket *model.Bucket) bool {
	if bucket.IsPublic {
		return true
	}
	if user == nil || !user.IsActive {
		return false
	}
	return user.Role == model.RoleAdmin || bucket.OwnerID == user.ID
}

func CanWriteBucket(user *model.User, bucket *model.Bucket) bool {
	if user == nil || !user.IsActive {
		return false
	}
	return user.Role == model.RoleAdmin || bucket.OwnerID == user.ID
}

func CanManageBucket(user *model.User, bucket *model.Bucket) bool {
	return CanWriteBucket(user, bucket)
}

// BucketMemberRole resolves user's effective role on bucket's organization.
func (s *StorageService) BucketMemberRole(ctx context.Context, user *model.User, bucket *model.Bucket) string {
	if user == nil || !user.IsActive || bucket == nil {
		return ""
	}
	if user.Role == model.RoleAdmin {
		return model.OrgRoleOwner
	}
	if bucket.OrgID == uuid.Nil || bucket.OrgID == bucket.OwnerID {
		if bucket.OwnerID == user.ID {
			return model.OrgRoleOwner
		}
	}
	if s.Orgs != nil && bucket.OrgID != uuid.Nil {
		if role, err := s.Orgs.GetMemberRole(ctx, bucket.OrgID, user.ID); err == nil {
			return role
		}
	}
	return ""
}

func (s *StorageService) CanReadBucketCtx(ctx context.Context, user *model.User, bucket *model.Bucket) bool {
	if bucket != nil && bucket.IsPublic {
		return true
	}
	return model.OrgRoleCanReadBuckets(s.BucketMemberRole(ctx, user, bucket))
}

func (s *StorageService) CanReadBucketMemberCtx(ctx context.Context, user *model.User, bucket *model.Bucket) bool {
	return model.OrgRoleCanReadBuckets(s.BucketMemberRole(ctx, user, bucket))
}

func (s *StorageService) CanWriteBucketCtx(ctx context.Context, user *model.User, bucket *model.Bucket) bool {
	return model.OrgRoleCanWriteObjects(s.BucketMemberRole(ctx, user, bucket))
}

func (s *StorageService) CanManageBucketCtx(ctx context.Context, user *model.User, bucket *model.Bucket) bool {
	return model.OrgRoleCanManageBucket(s.BucketMemberRole(ctx, user, bucket))
}

func (s *StorageService) CanDeleteBucketCtx(ctx context.Context, user *model.User, bucket *model.Bucket) bool {
	return model.OrgRoleCanDeleteBucket(s.BucketMemberRole(ctx, user, bucket))
}

func isBucketAdminAction(action string) bool {
	switch action {
	case "s3:CreateBucket", "s3:DeleteBucket",
		"s3:PutBucketAcl",
		"s3:PutBucketPolicy", "s3:DeleteBucketPolicy",
		"s3:PutBucketCORS", "s3:DeleteBucketCORS",
		"s3:PutLifecycleConfiguration", "s3:DeleteLifecycleConfiguration",
		"s3:PutBucketVersioning",
		"s3:PutEncryptionConfiguration", "s3:DeleteEncryptionConfiguration",
		"s3:PutBucketWebsite", "s3:DeleteBucketWebsite",
		"s3:PutBucketObjectLockConfiguration",
		"s3:PutObjectRetention", "s3:PutObjectLegalHold":
		return true
	}
	return false
}

// CheckAccessKeyScope enforces scoped access key restrictions (bucket allowlist, prefix, read/write, expiry).
func CheckAccessKeyScope(ak *model.AccessKey, action, bucketName, key, prefix string) bool {
	if ak == nil {
		return true
	}
	if ak.ExpiresAt != nil && time.Now().UTC().After(*ak.ExpiresAt) {
		return false
	}
	if len(ak.AllowedBuckets) > 0 && bucketName != "" {
		found := false
		for _, b := range ak.AllowedBuckets {
			if b == "*" || b == bucketName {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if ak.AllowedPrefix != "" {
		switch action {
		case "s3:ListBucket", "s3:ListBucketVersions", "s3:ListBucketMultipartUploads":
			if !strings.HasPrefix(prefix, ak.AllowedPrefix) {
				return false
			}
		case "s3:GetBucketLocation", "s3:HeadBucket":
			// Allowed so SDK clients can resolve bucket region and existence.
		default:
			if key == "" || !strings.HasPrefix(key, ak.AllowedPrefix) {
				return false
			}
		}
	}
	perm := ak.Permissions
	if perm == "" {
		perm = model.KeyPermReadWrite
	}
	if perm == model.KeyPermRead && !isReadOnlyAction(action) {
		return false
	}
	if perm == model.KeyPermWrite {
		if isBucketAdminAction(action) {
			return false
		}
		if isReadOnlyAction(action) && action != "s3:ListBucket" && action != "s3:GetBucketLocation" && action != "s3:HeadBucket" {
			return false
		}
	}
	return true
}

func (s *StorageService) AuthorizeS3Action(user *model.User, bucket *model.Bucket, action, key, remoteIP, prefix string) bool {
	return s.AuthorizeS3ActionWithKey(user, nil, bucket, action, key, remoteIP, prefix)
}

func (s *StorageService) AuthorizeS3ActionWithKey(user *model.User, ak *model.AccessKey, bucket *model.Bucket, action, key, remoteIP, prefix string) bool {
	if ak != nil && !CheckAccessKeyScope(ak, action, bucket.Name, key, prefix) {
		return false
	}
	effectiveAction := action
	if effectiveAction == "s3:HeadBucket" {
		effectiveAction = "s3:ListBucket"
	}
	isPlatformAdmin := user != nil && user.IsActive && user.Role == model.RoleAdmin
	if !isPlatformAdmin && ak != nil {
		if ak.OrgID == nil || *ak.OrgID == uuid.Nil {
			return false
		}
		if bucket.OrgID != uuid.Nil && *ak.OrgID != bucket.OrgID {
			return false
		}
	}
	memberRole := s.BucketMemberRole(context.Background(), user, bucket)
	isBucketAdmin := isPlatformAdmin || memberRole == model.OrgRoleOwner || memberRole == model.OrgRoleAdmin
	isPolicyAdmin := effectiveAction == "s3:PutBucketPolicy" || effectiveAction == "s3:DeleteBucketPolicy" || effectiveAction == "s3:GetBucketPolicy" || effectiveAction == "s3:DeleteBucket"
	if isBucketAdmin && isPolicyAdmin {
		return true
	}

	if len(bucket.PolicyJSON) > 0 {
		var doc policy.Document
		if err := json.Unmarshal(bucket.PolicyJSON, &doc); err == nil {
			dec := policy.Evaluate(&doc, policy.EvalRequest{
				User:       user,
				Action:     effectiveAction,
				BucketName: bucket.Name,
				ObjectKey:  key,
				RemoteIP:   remoteIP,
				Prefix:     prefix,
			})
			if dec == policy.DecisionDeny {
				return false
			}
			if dec == policy.DecisionAllow {
				return true
			}
		}
	}

	if isBucketAdmin {
		return true
	}
	if memberRole == model.OrgRoleDeveloper && isDeveloperS3Action(effectiveAction) {
		return true
	}
	if memberRole == model.OrgRoleViewer && isReadOnlyAction(effectiveAction) {
		return true
	}
	if bucket.IsPublic && isReadOnlyAction(effectiveAction) {
		return true
	}
	return false
}

func isDeveloperS3Action(action string) bool {
	if isReadOnlyAction(action) {
		return true
	}
	switch action {
	case "s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion",
		"s3:PutObjectTagging", "s3:DeleteObjectTagging",
		"s3:AbortMultipartUpload", "s3:ListMultipartUploadParts", "s3:ListBucketMultipartUploads",
		"s3:GetBucketVersioning", "s3:GetBucketCORS", "s3:GetLifecycleConfiguration", "s3:GetBucketWebsite":
		return true
	default:
		return false
	}
}

func isReadOnlyAction(action string) bool {
	switch action {
	case "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectTagging",
		"s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketLocation", "s3:HeadBucket",
		"s3:GetObjectRetention", "s3:GetObjectLegalHold", "s3:GetBucketObjectLockConfiguration":
		return true
	default:
		return false
	}
}

func (s *StorageService) ResolveSSEAlgorithm(bucket *model.Bucket, requested string) string {
	if strings.EqualFold(requested, model.SSEAES256) {
		return model.SSEAES256
	}
	if bucket != nil && bucket.DefaultEncryption == model.SSEAES256 {
		return model.SSEAES256
	}
	if s.Cfg.DefaultSSE == model.SSEAES256 {
		return model.SSEAES256
	}
	return ""
}

func (s *StorageService) ResolveCompression(bucket *model.Bucket, contentType, key string) string {
	comp := ""
	if bucket != nil && bucket.Compression == model.CompressionZstd {
		comp = model.CompressionZstd
	} else if s.Cfg.DefaultCompression == model.CompressionZstd {
		comp = model.CompressionZstd
	}
	if comp == model.CompressionZstd && !storage.ShouldCompress(contentType, key) {
		return ""
	}
	return comp
}

func (s *StorageService) ResolveDefaultRetention(bucket *model.Bucket, reqMode string, reqUntil *time.Time) (string, *time.Time) {
	if reqMode != "" {
		return reqMode, reqUntil
	}
	if bucket != nil && bucket.ObjectLockEnabled && bucket.DefaultRetentionMode != "" && bucket.DefaultRetentionDays > 0 {
		until := time.Now().UTC().Add(time.Duration(bucket.DefaultRetentionDays) * 24 * time.Hour)
		return bucket.DefaultRetentionMode, &until
	}
	return "", nil
}

func (s *StorageService) PrepareDataKey(sseAlgo string) (plainKey []byte, encKey string, err error) {
	if sseAlgo != model.SSEAES256 {
		return nil, "", nil
	}
	plainKey, err = storage.GenerateDataKey()
	if err != nil {
		return nil, "", err
	}
	encKey, err = s.Cipher.Encrypt(base64.StdEncoding.EncodeToString(plainKey))
	if err != nil {
		return nil, "", err
	}
	return plainKey, encKey, nil
}

// PrepareCustomerDataKey generates a random 256-bit DEK and wraps it exclusively under the customer's SSE-C key.
func (s *StorageService) PrepareCustomerDataKey(ssec *SSECustomerParams) (plainKey []byte, wrappedKeyEnc string, err error) {
	if ssec == nil {
		return nil, "", ErrSSECustomerKeyRequired
	}
	plainKey, err = storage.GenerateDataKey()
	if err != nil {
		return nil, "", err
	}
	wrappedKeyEnc, err = storage.WrapKeyWithCustomerKey(ssec.Key, plainKey)
	if err != nil {
		return nil, "", err
	}
	return plainKey, wrappedKeyEnc, nil
}

func (s *StorageService) DecryptObjectDataKey(obj *model.ObjectVersion) ([]byte, error) {
	return s.DecryptObjectDataKeyWithCustomer(obj, nil)
}

func (s *StorageService) DecryptObjectDataKeyWithCustomer(obj *model.ObjectVersion, ssec *SSECustomerParams) ([]byte, error) {
	if obj == nil {
		return nil, nil
	}
	if obj.IsSSEC() {
		if ssec == nil {
			return nil, ErrSSECustomerKeyRequired
		}
		if subtle.ConstantTimeCompare([]byte(ssec.KeyMD5), []byte(obj.SSECustomerKeyMD5)) != 1 {
			return nil, ErrSSECustomerKeyMismatch
		}
		raw, err := storage.UnwrapKeyWithCustomerKey(ssec.Key, obj.SSEKeyEnc)
		if err != nil {
			return nil, ErrSSECustomerKeyMismatch
		}
		return raw, nil
	}
	if ssec != nil {
		return nil, ErrSSECustomerNotEncrypted
	}
	if obj.SSEAlgorithm != model.SSEAES256 || obj.SSEKeyEnc == "" {
		return nil, nil
	}
	b64, err := s.Cipher.Decrypt(obj.SSEKeyEnc)
	if err != nil {
		return nil, fmt.Errorf("decrypt object data key: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("corrupt object data key")
	}
	return raw, nil
}

func (s *StorageService) OpenObject(obj *model.ObjectVersion) (io.ReadSeekCloser, error) {
	return s.OpenObjectWithCustomerKey(obj, nil)
}

func (s *StorageService) OpenObjectWithCustomerKey(obj *model.ObjectVersion, ssec *SSECustomerParams) (io.ReadSeekCloser, error) {
	dataKey, err := s.DecryptObjectDataKeyWithCustomer(obj, ssec)
	if err != nil {
		return nil, err
	}
	return s.Store.OpenObjectAdvanced(obj.StorageKey, dataKey, obj.Size, obj.Compression)
}

func (s *StorageService) CheckQuota(ctx context.Context, bucket *model.Bucket, incomingSize, replacingSize int64) error {
	delta := incomingSize - replacingSize
	if delta <= 0 {
		return nil
	}
	if bucket.QuotaBytes > 0 {
		used, err := s.Buckets.GetBucketTotalStoredBytes(ctx, bucket.ID)
		if err != nil {
			return err
		}
		if used+delta > bucket.QuotaBytes {
			return ErrQuotaExceeded
		}
	}
	if s.Orgs != nil && bucket.OrgID != uuid.Nil && bucket.OrgID != bucket.OwnerID {
		if org, err := s.Orgs.GetOrgByID(ctx, bucket.OrgID); err == nil && org.QuotaBytes > 0 {
			used, err := s.Buckets.GetOrgTotalStoredBytes(ctx, org.ID)
			if err != nil {
				return err
			}
			if used+delta > org.QuotaBytes {
				return ErrQuotaExceeded
			}
		}
	}
	if bucket.BillingOrgID() == bucket.OwnerID {
		owner, err := s.Users.GetUserByID(ctx, bucket.OwnerID)
		if err == nil && owner.QuotaBytes > 0 {
			used, err := s.Buckets.GetUserTotalStoredBytes(ctx, owner.ID)
			if err != nil {
				return err
			}
			if used+delta > owner.QuotaBytes {
				return ErrQuotaExceeded
			}
		}
	}
	return nil
}

func (s *StorageService) ReplacingSize(ctx context.Context, bucket *model.Bucket, key string) int64 {
	if bucket.VersioningStatus == model.VersioningEnabled {
		return 0
	}
	if bucket.VersioningStatus == model.VersioningSuspended {
		if existing, err := s.Objects.GetObjectByVersion(ctx, bucket.ID, key, model.NullVersionID); err == nil && !existing.IsDeleteMarker {
			return existing.Size
		}
		return 0
	}
	if existing, err := s.Objects.GetLatestObject(ctx, bucket.ID, key); err == nil && !existing.IsDeleteMarker {
		return existing.Size
	}
	return 0
}

func (s *StorageService) LookupAccessKeySecret(ctx context.Context, accessKeyID string) (string, *model.User, *model.AccessKey, error) {
	ak, user, err := s.Users.GetAccessKeyByKeyID(ctx, accessKeyID)
	if err != nil {
		return "", nil, nil, err
	}
	if !ak.IsActive || !user.IsActive {
		return "", nil, nil, ErrForbidden
	}
	if ak.ExpiresAt != nil && time.Now().UTC().After(*ak.ExpiresAt) {
		return "", nil, nil, ErrForbidden
	}
	secret, err := s.Cipher.Decrypt(ak.SecretKeyEnc)
	if err != nil {
		return "", nil, nil, fmt.Errorf("decrypt access key secret: %w", err)
	}
	return secret, user, ak, nil
}

func (s *StorageService) CreateAccessKey(ctx context.Context, userID uuid.UUID, name string) (*model.AccessKey, string, error) {
	return s.CreateScopedAccessKey(ctx, userID, name, nil, "", model.KeyPermReadWrite, nil)
}

func (s *StorageService) CreateScopedAccessKey(ctx context.Context, userID uuid.UUID, name string, allowedBuckets []string, allowedPrefix, permissions string, expiresAt *time.Time) (*model.AccessKey, string, error) {
	return s.CreateScopedAccessKeyInOrg(ctx, userID, userID, name, allowedBuckets, allowedPrefix, permissions, expiresAt)
}

func (s *StorageService) CreateScopedAccessKeyInOrg(ctx context.Context, userID, orgID uuid.UUID, name string, allowedBuckets []string, allowedPrefix, permissions string, expiresAt *time.Time) (*model.AccessKey, string, error) {
	if permissions == "" {
		permissions = model.KeyPermReadWrite
	}
	if permissions != model.KeyPermRead && permissions != model.KeyPermWrite && permissions != model.KeyPermReadWrite {
		return nil, "", ErrInvalidInput
	}
	accessKeyID, err := crypto.GenerateAccessKeyID()
	if err != nil {
		return nil, "", err
	}
	secretKey, err := crypto.GenerateSecretAccessKey()
	if err != nil {
		return nil, "", err
	}
	enc, err := s.Cipher.Encrypt(secretKey)
	if err != nil {
		return nil, "", err
	}
	var orgPtr *uuid.UUID
	if orgID != uuid.Nil {
		oCopy := orgID
		orgPtr = &oCopy
	}
	k := &model.AccessKey{
		ID:             uuid.New(),
		UserID:         userID,
		OrgID:          orgPtr,
		AccessKeyID:    accessKeyID,
		SecretKeyEnc:   enc,
		Name:           strings.TrimSpace(name),
		AllowedBuckets: allowedBuckets,
		AllowedPrefix:  strings.TrimPrefix(strings.TrimSpace(allowedPrefix), "/"),
		Permissions:    permissions,
		ExpiresAt:      expiresAt,
		IsActive:       true,
	}
	if err := s.Users.CreateAccessKey(ctx, k); err != nil {
		return nil, "", err
	}
	return k, secretKey, nil
}

func (s *StorageService) GetPresignCredential(ctx context.Context, user *model.User, accessKeyID string) (string, string, error) {
	if accessKeyID != "" {
		ak, owner, err := s.Users.GetAccessKeyByKeyID(ctx, accessKeyID)
		if err != nil {
			return "", "", err
		}
		if user.Role != model.RoleAdmin && owner.ID != user.ID {
			return "", "", ErrForbidden
		}
		if !ak.IsActive || !owner.IsActive || (ak.ExpiresAt != nil && time.Now().UTC().After(*ak.ExpiresAt)) {
			return "", "", ErrForbidden
		}
		sec, err := s.Cipher.Decrypt(ak.SecretKeyEnc)
		return ak.AccessKeyID, sec, err
	}
	keys, err := s.Users.ListAccessKeys(ctx, &user.ID)
	if err != nil {
		return "", "", err
	}
	for _, k := range keys {
		if k.IsActive && (k.ExpiresAt == nil || time.Now().UTC().Before(*k.ExpiresAt)) {
			sec, err := s.Cipher.Decrypt(k.SecretKeyEnc)
			if err != nil {
				return "", "", err
			}
			return k.AccessKeyID, sec, nil
		}
	}
	return "", "", repo.ErrNotFound
}

func (s *StorageService) GetPresignCredentialForBucket(ctx context.Context, user *model.User, bucket *model.Bucket, method, key, accessKeyID string) (string, string, error) {
	action := "s3:GetObject"
	if strings.EqualFold(method, "PUT") {
		action = "s3:PutObject"
	}
	targetOrg := bucket.BillingOrgID()
	matchesOrg := func(ak *model.AccessKey) bool {
		if user.Role == model.RoleAdmin {
			return true
		}
		return ak.OrgID != nil && *ak.OrgID == targetOrg
	}
	if accessKeyID != "" {
		ak, owner, err := s.Users.GetAccessKeyByKeyID(ctx, accessKeyID)
		if err != nil {
			return "", "", err
		}
		if user.Role != model.RoleAdmin && owner.ID != user.ID {
			return "", "", ErrForbidden
		}
		if !ak.IsActive || !owner.IsActive || (ak.ExpiresAt != nil && time.Now().UTC().After(*ak.ExpiresAt)) {
			return "", "", ErrForbidden
		}
		if !matchesOrg(ak) || !CheckAccessKeyScope(ak, action, bucket.Name, key, "") {
			return "", "", ErrForbidden
		}
		sec, err := s.Cipher.Decrypt(ak.SecretKeyEnc)
		return ak.AccessKeyID, sec, err
	}
	keys, err := s.Users.ListAccessKeys(ctx, &user.ID)
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	for i := range keys {
		k := &keys[i]
		if !k.IsActive || (k.ExpiresAt != nil && now.After(*k.ExpiresAt)) {
			continue
		}
		if !matchesOrg(k) || !CheckAccessKeyScope(k, action, bucket.Name, key, "") {
			continue
		}
		sec, err := s.Cipher.Decrypt(k.SecretKeyEnc)
		if err != nil {
			return "", "", err
		}
		return k.AccessKeyID, sec, nil
	}
	return "", "", repo.ErrNotFound
}

func (s *StorageService) CreateBucket(ctx context.Context, name string, ownerID uuid.UUID, region string, isPublic bool) (*model.Bucket, error) {
	return s.CreateBucketWithOptions(ctx, name, ownerID, region, isPublic, false, "", 0)
}

func (s *StorageService) CreateBucketWithOptions(ctx context.Context, name string, ownerID uuid.UUID, region string, isPublic, objectLock bool, compression string, quotaBytes int64) (*model.Bucket, error) {
	return s.CreateBucketInOrg(ctx, name, ownerID, ownerID, region, isPublic, objectLock, compression, quotaBytes)
}

func (s *StorageService) CreateBucketInOrg(ctx context.Context, name string, ownerID, orgID uuid.UUID, region string, isPublic, objectLock bool, compression string, quotaBytes int64) (*model.Bucket, error) {
	if err := ValidateBucketName(name); err != nil {
		return nil, err
	}
	if region == "" {
		region = s.Cfg.Region
	}
	if compression == "" {
		compression = s.Cfg.DefaultCompression
	}
	if orgID == uuid.Nil {
		orgID = ownerID
	}
	b := &model.Bucket{
		ID:                uuid.New(),
		Name:              name,
		OwnerID:           ownerID,
		OrgID:             orgID,
		Region:            region,
		IsPublic:          isPublic,
		VersioningStatus:  model.VersioningUnversioned,
		DefaultEncryption: s.Cfg.DefaultSSE,
		ObjectLockEnabled: objectLock,
		Compression:       compression,
		QuotaBytes:        quotaBytes,
	}
	if objectLock {
		b.VersioningStatus = model.VersioningEnabled
	}
	if err := s.Buckets.CreateBucket(ctx, b); err != nil {
		return nil, err
	}
	return b, nil
}

func (s *StorageService) PutObject(ctx context.Context, bucket *model.Bucket, key string, r io.Reader, contentType string, userMeta map[string]string) (*model.ObjectVersion, *storage.WriteResult, error) {
	return s.PutObjectWithOptions(ctx, bucket, key, r, contentType, userMeta, nil, "")
}

func (s *StorageService) PutObjectWithOptions(ctx context.Context, bucket *model.Bucket, key string, r io.Reader, contentType string, userMeta, tags map[string]string, requestedSSE string) (*model.ObjectVersion, *storage.WriteResult, error) {
	return s.PutObjectFull(ctx, bucket, key, r, contentType, userMeta, tags, requestedSSE, "", nil, false)
}

func (s *StorageService) PutObjectFull(ctx context.Context, bucket *model.Bucket, key string, r io.Reader, contentType string, userMeta, tags map[string]string, requestedSSE, retMode string, retainUntil *time.Time, legalHold bool) (*model.ObjectVersion, *storage.WriteResult, error) {
	if err := ValidateTags(tags); err != nil {
		return nil, nil, err
	}
	sseAlgo := s.ResolveSSEAlgorithm(bucket, requestedSSE)
	comp := s.ResolveCompression(bucket, contentType, key)
	dataKey, encKey, err := s.PrepareDataKey(sseAlgo)
	if err != nil {
		return nil, nil, err
	}
	wr, err := s.Store.PutAdvanced(r, s.Cfg.MaxUploadSize, dataKey, comp)
	if err != nil {
		return nil, nil, err
	}

	replacing := s.ReplacingSize(ctx, bucket, key)
	if err := s.CheckQuota(ctx, bucket, wr.Size, replacing); err != nil {
		_ = s.Store.Delete(wr.StorageKey)
		return nil, nil, err
	}
	mode, until := s.ResolveDefaultRetention(bucket, retMode, retainUntil)
	ver, wr, err := s.commitWrittenObject(ctx, bucket, key, wr, contentType, userMeta, tags, sseAlgo, encKey, "", comp, mode, until, legalHold, WriteConditions{})
	if err != nil {
		return nil, nil, err
	}
	s.emitObjectCreated(ctx, bucket, ver, "s3:ObjectCreated:Put")
	return ver, wr, nil
}

func (s *StorageService) isSharedBlob(ctx context.Context, storageKey string) bool {
	exists, err := s.Objects.HasStorageKeyReference(ctx, storageKey)
	if err != nil {
		// Fail safe: never delete a blob when reference status cannot be verified.
		return true
	}
	return exists
}

func (s *StorageService) commitWrittenObject(ctx context.Context, bucket *model.Bucket, key string, wr *storage.WriteResult, contentType string, userMeta, tags map[string]string, sseAlgo, encKey, sseCustomerKeyMD5, comp, retMode string, retainUntil *time.Time, legalHold bool, conds WriteConditions) (*model.ObjectVersion, *storage.WriteResult, error) {
	res, err := s.Objects.PutObjectVersion(ctx, repo.PutObjectParams{
		BucketID:          bucket.ID,
		Key:               key,
		VersioningStatus:  bucket.VersioningStatus,
		Size:              wr.Size,
		StoredSize:        wr.StoredSize,
		ETag:              wr.ETag,
		ContentType:       contentType,
		StorageKey:        wr.StorageKey,
		UserMetadata:      userMeta,
		ChecksumSHA256:    wr.SHA256Hex,
		SSEAlgorithm:      sseAlgo,
		SSEKeyEnc:         encKey,
		SSECustomerKeyMD5: sseCustomerKeyMD5,
		Compression:       comp,
		RetentionMode:     retMode,
		RetainUntil:       retainUntil,
		LegalHold:         legalHold,
		Tags:              tags,
		DedupEnabled:      s.Cfg.DedupEnabled,
		IfMatch:           conds.IfMatch,
		IfNoneMatch:       conds.IfNoneMatch,
	})
	if err != nil {
		if !s.isSharedBlob(ctx, wr.StorageKey) {
			_ = s.Store.Delete(wr.StorageKey)
		}
		if errors.Is(err, repo.ErrObjectLocked) {
			return nil, nil, ErrObjectLocked
		}
		if errors.Is(err, repo.ErrPreconditionFailed) {
			return nil, nil, ErrPreconditionFailed
		}
		if errors.Is(err, repo.ErrConditionNotFound) {
			return nil, nil, ErrConditionNotFound
		}
		return nil, nil, err
	}
	if res.RedundantStorageKey != "" && res.RedundantStorageKey != res.Version.StorageKey {
		_ = s.Store.Delete(res.RedundantStorageKey)
		wr.StorageKey = res.Version.StorageKey
		wr.StoredSize = res.Version.StoredSize
	}
	if res.ObsoleteStorageKey != "" && res.ObsoleteStorageKey != res.Version.StorageKey {
		_ = s.Store.Delete(res.ObsoleteStorageKey)
	}
	return res.Version, wr, nil
}

func (s *StorageService) CopyObject(ctx context.Context, src *model.ObjectVersion, dstBucket *model.Bucket, dstKey, contentType string, userMeta map[string]string) (*model.ObjectVersion, error) {
	return s.CopyObjectWithOptions(ctx, src, dstBucket, dstKey, contentType, userMeta, src.Tags, "")
}

func (s *StorageService) CopyObjectWithOptions(ctx context.Context, src *model.ObjectVersion, dstBucket *model.Bucket, dstKey, contentType string, userMeta, tags map[string]string, requestedSSE string) (*model.ObjectVersion, error) {
	return s.CopyObjectAdvanced(ctx, src, nil, dstBucket, dstKey, contentType, userMeta, tags, requestedSSE, nil, WriteConditions{})
}

func (s *StorageService) CopyObjectAdvanced(ctx context.Context, src *model.ObjectVersion, srcSSEC *SSECustomerParams, dstBucket *model.Bucket, dstKey, contentType string, userMeta, tags map[string]string, requestedSSE string, dstSSEC *SSECustomerParams, conds WriteConditions) (*model.ObjectVersion, error) {
	if src.IsDeleteMarker {
		return nil, ErrDeleteMarker
	}
	if err := ValidateTags(tags); err != nil {
		return nil, err
	}
	replacing := s.ReplacingSize(ctx, dstBucket, dstKey)
	if err := s.CheckQuota(ctx, dstBucket, src.Size, replacing); err != nil {
		return nil, err
	}
	if contentType == "" {
		contentType = src.ContentType
	}
	if userMeta == nil {
		userMeta = src.UserMetadata
	}

	srcKey, err := s.DecryptObjectDataKeyWithCustomer(src, srcSSEC)
	if err != nil {
		return nil, err
	}
	var (
		sseAlgo      string
		dstKeyPlain  []byte
		dstKeyEnc    string
		dstKeyMD5    string
	)
	if dstSSEC != nil {
		sseAlgo = model.SSEC
		dstKeyMD5 = dstSSEC.KeyMD5
		dstKeyPlain, dstKeyEnc, err = s.PrepareCustomerDataKey(dstSSEC)
		if err != nil {
			return nil, err
		}
	} else {
		sseAlgo = s.ResolveSSEAlgorithm(dstBucket, requestedSSE)
		dstKeyPlain, dstKeyEnc, err = s.PrepareDataKey(sseAlgo)
		if err != nil {
			return nil, err
		}
	}
	dstComp := s.ResolveCompression(dstBucket, contentType, dstKey)

	wr, err := s.Store.CopyAdvanced(src.StorageKey, srcKey, src.Size, src.Compression, dstKeyPlain, dstComp)
	if err != nil {
		return nil, err
	}
	mode, until := s.ResolveDefaultRetention(dstBucket, "", nil)
	ver, _, err := s.commitWrittenObject(ctx, dstBucket, dstKey, wr, contentType, userMeta, tags, sseAlgo, dstKeyEnc, dstKeyMD5, dstComp, mode, until, false, conds)
	if err != nil {
		return nil, err
	}
	s.emitObjectCreated(ctx, dstBucket, ver, "s3:ObjectCreated:Copy")
	return ver, nil
}

func (s *StorageService) MoveObject(ctx context.Context, srcBucket *model.Bucket, srcKey string, dstBucket *model.Bucket, dstKey string) (*model.ObjectVersion, error) {
	if srcBucket.ID == dstBucket.ID && srcKey == dstKey {
		return nil, ErrInvalidInput
	}
	srcObj, err := s.Objects.GetLatestObject(ctx, srcBucket.ID, srcKey)
	if err != nil {
		return nil, err
	}
	if srcObj.IsDeleteMarker {
		return nil, repo.ErrNotFound
	}
	copied, err := s.CopyObjectWithOptions(ctx, srcObj, dstBucket, dstKey, srcObj.ContentType, srcObj.UserMetadata, srcObj.Tags, srcObj.SSEAlgorithm)
	if err != nil {
		return nil, err
	}
	if _, err := s.DeleteObject(ctx, srcBucket, srcKey, ""); err != nil {
		return copied, err
	}
	return copied, nil
}

func (s *StorageService) DeleteObject(ctx context.Context, bucket *model.Bucket, key, versionID string) (*repo.DeleteObjectResult, error) {
	return s.DeleteObjectWithBypass(ctx, bucket, key, versionID, false)
}

func (s *StorageService) DeleteObjectWithBypass(ctx context.Context, bucket *model.Bucket, key, versionID string, bypassGovernance bool) (*repo.DeleteObjectResult, error) {
	res, err := s.Objects.DeleteObjectVersionWithBypass(ctx, bucket.ID, key, versionID, bypassGovernance)
	if err != nil {
		if errors.Is(err, repo.ErrObjectLocked) {
			return nil, ErrObjectLocked
		}
		return nil, err
	}
	if res.ObsoleteStorageKey != "" {
		_ = s.Store.Delete(res.ObsoleteStorageKey)
	}
	if s.Events != nil && res.Found {
		s.Events.Emit(bucket, events.Notification{
			EventName: "s3:ObjectRemoved:Delete",
			Bucket:    bucket.Name,
			Key:       key,
			VersionID: res.VersionID,
		})
	}
	if s.Replicator != nil && res.Found && !SkipReplication(ctx) {
		s.Replicator.NotifyDelete(bucket, key)
	}
	return res, nil
}

func (s *StorageService) ForceDeleteBucket(ctx context.Context, bucket *model.Bucket) error {
	keys, uploads, err := s.Buckets.ForceDeleteBucket(ctx, bucket.ID)
	if err != nil {
		if errors.Is(err, repo.ErrBucketHasLockedObjects) {
			return ErrObjectLocked
		}
		return err
	}
	for _, sk := range keys {
		_ = s.Store.Delete(sk)
	}
	for _, uid := range uploads {
		_ = s.Store.CleanupMultipart(uid)
	}
	return nil
}

func (s *StorageService) InitMultipart(ctx context.Context, bucket *model.Bucket, key string, initiatorID uuid.UUID, contentType string, userMeta map[string]string) (*model.MultipartUpload, error) {
	return s.InitMultipartAdvanced(ctx, bucket, key, initiatorID, contentType, userMeta, nil, "", nil)
}

func (s *StorageService) InitMultipartWithOptions(ctx context.Context, bucket *model.Bucket, key string, initiatorID uuid.UUID, contentType string, userMeta, tags map[string]string, requestedSSE string) (*model.MultipartUpload, error) {
	return s.InitMultipartAdvanced(ctx, bucket, key, initiatorID, contentType, userMeta, tags, requestedSSE, nil)
}

func (s *StorageService) InitMultipartAdvanced(ctx context.Context, bucket *model.Bucket, key string, initiatorID uuid.UUID, contentType string, userMeta, tags map[string]string, requestedSSE string, ssec *SSECustomerParams) (*model.MultipartUpload, error) {
	if err := ValidateTags(tags); err != nil {
		return nil, err
	}
	uid, err := crypto.GenerateUploadID()
	if err != nil {
		return nil, err
	}
	sseAlgo := s.ResolveSSEAlgorithm(bucket, requestedSSE)
	var sseKeyMD5, sseKeyEnc, sseTempKeyEnc string
	if ssec != nil {
		sseAlgo = model.SSEC
		sseKeyMD5 = ssec.KeyMD5
		plainDEK, wrapped, kerr := s.PrepareCustomerDataKey(ssec)
		if kerr != nil {
			return nil, kerr
		}
		tmpEnc, terr := s.Cipher.Encrypt(base64.StdEncoding.EncodeToString(plainDEK))
		if terr != nil {
			return nil, fmt.Errorf("encrypt temp multipart key: %w", terr)
		}
		sseKeyEnc = wrapped
		sseTempKeyEnc = tmpEnc
	}
	m := &model.MultipartUpload{
		UploadID:          uid,
		BucketID:          bucket.ID,
		Key:               key,
		InitiatorID:       initiatorID,
		ContentType:       contentType,
		UserMetadata:      userMeta,
		SSEAlgorithm:      sseAlgo,
		SSECustomerKeyMD5: sseKeyMD5,
		SSEKeyEnc:         sseKeyEnc,
		SSETempKeyEnc:     sseTempKeyEnc,
		Compression:       s.ResolveCompression(bucket, contentType, key),
		Tags:              tags,
	}
	if err := s.Multipart.CreateMultipartUpload(ctx, m); err != nil {
		return nil, err
	}
	return m, nil
}

func (s *StorageService) UploadPart(ctx context.Context, bucket *model.Bucket, key, uploadID string, partNumber int, r io.Reader) (*model.MultipartPart, error) {
	return s.UploadPartAdvanced(ctx, bucket, key, uploadID, partNumber, r, "", "", nil)
}

func (s *StorageService) UploadPartWithChecksum(ctx context.Context, bucket *model.Bucket, key, uploadID string, partNumber int, r io.Reader, contentMD5, contentSHA256 string) (*model.MultipartPart, error) {
	return s.UploadPartAdvanced(ctx, bucket, key, uploadID, partNumber, r, contentMD5, contentSHA256, nil)
}

func (s *StorageService) UploadPartAdvanced(ctx context.Context, bucket *model.Bucket, key, uploadID string, partNumber int, r io.Reader, contentMD5, contentSHA256 string, ssec *SSECustomerParams) (*model.MultipartPart, error) {
	if partNumber < 1 || partNumber > 10000 {
		return nil, ErrInvalidInput
	}
	upload, err := s.Multipart.GetMultipartUpload(ctx, bucket.ID, key, uploadID)
	if err != nil {
		return nil, err
	}
	var partKey []byte
	if upload.IsSSEC() {
		if ssec == nil {
			return nil, ErrSSECustomerKeyRequired
		}
		if subtle.ConstantTimeCompare([]byte(ssec.KeyMD5), []byte(upload.SSECustomerKeyMD5)) != 1 {
			return nil, ErrSSECustomerKeyMismatch
		}
		partKey, err = storage.UnwrapKeyWithCustomerKey(ssec.Key, upload.SSEKeyEnc)
		if err != nil {
			return nil, ErrSSECustomerKeyMismatch
		}
	} else if ssec != nil {
		return nil, ErrSSECustomerNotEncrypted
	}

	wr, err := s.Store.PutPartAdvanced(uploadID, partNumber, r, s.Cfg.MaxUploadSize, partKey)
	if err != nil {
		return nil, err
	}
	if md5Header := strings.TrimSpace(contentMD5); md5Header != "" {
		expectedRaw, decErr := base64.StdEncoding.DecodeString(md5Header)
		if decErr != nil || hex.EncodeToString(expectedRaw) != wr.ETag {
			_ = s.Store.Delete(wr.StorageKey)
			return nil, ErrBadDigest
		}
	}
	if shaHeader := strings.TrimSpace(contentSHA256); shaHeader != "" &&
		shaHeader != s3auth.UnsignedPayload && !strings.HasPrefix(shaHeader, "STREAMING-") {
		if !strings.EqualFold(shaHeader, wr.SHA256Hex) {
			_ = s.Store.Delete(wr.StorageKey)
			return nil, ErrSHA256Mismatch
		}
	}
	existingSize, _ := s.Multipart.GetMultipartPartSize(ctx, uploadID, partNumber)
	pending, _ := s.Multipart.TotalPendingPartBytesForBucket(ctx, bucket.ID)
	netPending := pending - existingSize + wr.Size
	if netPending < 0 {
		netPending = 0
	}
	if err := s.CheckQuota(ctx, bucket, netPending, 0); err != nil {
		_ = s.Store.Delete(wr.StorageKey)
		return nil, err
	}
	if s.Billing != nil {
		netDelta := wr.Size - existingSize
		if netDelta < 0 {
			netDelta = 0
		}
		if err := s.Billing.CheckAccess(ctx, bucket.BillingOrgID(), "write", netDelta); err != nil {
			_ = s.Store.Delete(wr.StorageKey)
			return nil, err
		}
	}
	part := &model.MultipartPart{
		UploadID:   uploadID,
		PartNumber: partNumber,
		Size:       wr.Size,
		ETag:       wr.ETag,
		StorageKey: wr.StorageKey,
	}
	oldKey, err := s.Multipart.UpsertMultipartPart(ctx, part)
	if err != nil {
		_ = s.Store.Delete(wr.StorageKey)
		return nil, err
	}
	if oldKey != "" {
		_ = s.Store.Delete(oldKey)
	}
	return part, nil
}

type CompletedPartRef struct {
	PartNumber int
	ETag       string
}

func (s *StorageService) CompleteMultipart(ctx context.Context, bucket *model.Bucket, key, uploadID string, requested []CompletedPartRef) (*model.ObjectVersion, error) {
	return s.CompleteMultipartAdvanced(ctx, bucket, key, uploadID, requested, nil, WriteConditions{})
}

func (s *StorageService) CompleteMultipartAdvanced(ctx context.Context, bucket *model.Bucket, key, uploadID string, requested []CompletedPartRef, ssec *SSECustomerParams, conds WriteConditions) (*model.ObjectVersion, error) {
	upload, err := s.Multipart.GetMultipartUpload(ctx, bucket.ID, key, uploadID)
	if err != nil {
		return nil, err
	}
	if len(requested) == 0 {
		return nil, ErrPartNotFound
	}

	var (
		partKey   []byte
		dataKey   []byte
		encKey    string
		sseKeyMD5 string
	)
	if upload.IsSSEC() {
		sseKeyMD5 = upload.SSECustomerKeyMD5
		encKey = upload.SSEKeyEnc
		if ssec != nil {
			if subtle.ConstantTimeCompare([]byte(ssec.KeyMD5), []byte(upload.SSECustomerKeyMD5)) != 1 {
				return nil, ErrSSECustomerKeyMismatch
			}
			dataKey, err = storage.UnwrapKeyWithCustomerKey(ssec.Key, upload.SSEKeyEnc)
			if err != nil {
				return nil, ErrSSECustomerKeyMismatch
			}
		} else {
			if upload.SSETempKeyEnc == "" {
				return nil, ErrSSECustomerKeyRequired
			}
			b64, derr := s.Cipher.Decrypt(upload.SSETempKeyEnc)
			if derr != nil {
				return nil, fmt.Errorf("decrypt temp multipart key: %w", derr)
			}
			raw, decErr := base64.StdEncoding.DecodeString(b64)
			if decErr != nil || len(raw) != 32 {
				return nil, errors.New("corrupt temp multipart key")
			}
			dataKey = raw
		}
		partKey = dataKey
	} else {
		if ssec != nil {
			return nil, ErrSSECustomerNotEncrypted
		}
		dataKey, encKey, err = s.PrepareDataKey(upload.SSEAlgorithm)
		if err != nil {
			return nil, err
		}
	}

	storedParts, err := s.Multipart.ListMultipartParts(ctx, uploadID)
	if err != nil {
		return nil, err
	}
	byNumber := make(map[int]model.MultipartPart, len(storedParts))
	for _, p := range storedParts {
		byNumber[p.PartNumber] = p
	}

	sources := make([]storage.PartSource, 0, len(requested))
	var totalSize int64
	prevNum := 0
	for _, req := range requested {
		if req.PartNumber <= prevNum {
			return nil, ErrInvalidPartOrder
		}
		prevNum = req.PartNumber
		sp, ok := byNumber[req.PartNumber]
		if !ok {
			return nil, ErrPartNotFound
		}
		if req.ETag != "" && strings.Trim(req.ETag, `"`) != strings.Trim(sp.ETag, `"`) {
			return nil, ErrInvalidPartETag
		}
		totalSize += sp.Size
		sources = append(sources, storage.PartSource{
			PartNumber: sp.PartNumber,
			StorageKey: sp.StorageKey,
			ETag:       sp.ETag,
			Size:       sp.Size,
		})
	}

	replacing := s.ReplacingSize(ctx, bucket, key)
	if err := s.CheckQuota(ctx, bucket, totalSize, replacing); err != nil {
		return nil, err
	}

	wr, err := s.Store.AssemblePartsWithPartKey(uploadID, sources, partKey, dataKey, upload.Compression)
	if err != nil {
		return nil, err
	}
	mode, until := s.ResolveDefaultRetention(bucket, "", nil)
	ver, _, err := s.commitWrittenObject(ctx, bucket, key, wr, upload.ContentType, upload.UserMetadata, upload.Tags, upload.SSEAlgorithm, encKey, sseKeyMD5, upload.Compression, mode, until, false, conds)
	if err != nil {
		return nil, err
	}

	_ = s.Multipart.DeleteMultipartUpload(ctx, uploadID)
	_ = s.Store.CleanupMultipart(uploadID)
	s.emitObjectCreated(ctx, bucket, ver, "s3:ObjectCreated:CompleteMultipartUpload")
	return ver, nil
}

func (s *StorageService) AbortMultipart(ctx context.Context, bucket *model.Bucket, key, uploadID string) error {
	if _, err := s.Multipart.GetMultipartUpload(ctx, bucket.ID, key, uploadID); err != nil {
		return err
	}
	if err := s.Multipart.DeleteMultipartUpload(ctx, uploadID); err != nil {
		return err
	}
	_ = s.Store.CleanupMultipart(uploadID)
	return nil
}

func (s *StorageService) emitObjectCreated(ctx context.Context, bucket *model.Bucket, ver *model.ObjectVersion, eventName string) {
	if ver == nil {
		return
	}
	if s.Events != nil {
		s.Events.Emit(bucket, events.Notification{
			EventName: eventName,
			Bucket:    bucket.Name,
			Key:       ver.Key,
			VersionID: ver.VersionID,
			Size:      ver.Size,
			ETag:      ver.ETag,
			Metadata:  ver.UserMetadata,
		})
	}
	if s.Replicator != nil && !SkipReplication(ctx) {
		s.Replicator.NotifyPut(bucket, ver.Key)
	}
}

// RotateMasterKey re-encrypts all database-stored envelope keys (access keys, SSE DEKs, TOTP secrets, replication secrets)
// atomically in a single transaction without rewriting object blobs on disk.
func (s *StorageService) RotateMasterKey(ctx context.Context, oldCipher, newCipher *crypto.Cipher) (map[string]int, error) {
	pool := s.Users.Pool()
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	counts := map[string]int{}
	rotateTable := func(label, selectSQL, updateSQL string) error {
		rows, err := tx.Query(ctx, selectSQL)
		if err != nil {
			return err
		}
		type item struct {
			id  string
			enc string
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.enc); err != nil {
				rows.Close()
				return err
			}
			items = append(items, it)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, it := range items {
			plain, err := oldCipher.Decrypt(it.enc)
			if err != nil {
				return fmt.Errorf("decrypt %s %s: %w", label, it.id, err)
			}
			reEnc, err := newCipher.Encrypt(plain)
			if err != nil {
				return fmt.Errorf("encrypt %s %s: %w", label, it.id, err)
			}
			if _, err := tx.Exec(ctx, updateSQL, it.id, reEnc); err != nil {
				return err
			}
			counts[label]++
		}
		return nil
	}

	if err := rotateTable("access_keys", `SELECT id::text, secret_key_enc FROM access_keys WHERE secret_key_enc <> ''`, `UPDATE access_keys SET secret_key_enc = $2 WHERE id = $1::uuid`); err != nil {
		return nil, err
	}
	if err := rotateTable("objects_sse", `SELECT id::text, sse_key_enc FROM objects WHERE sse_algorithm = 'AES256' AND sse_key_enc <> ''`, `UPDATE objects SET sse_key_enc = $2 WHERE id = $1::uuid`); err != nil {
		return nil, err
	}
	if err := rotateTable("multipart_ssec_temp", `SELECT upload_id, sse_temp_key_enc FROM multipart_uploads WHERE sse_temp_key_enc <> ''`, `UPDATE multipart_uploads SET sse_temp_key_enc = $2 WHERE upload_id = $1`); err != nil {
		return nil, err
	}
	if err := rotateTable("users_totp", `SELECT id::text, totp_secret_enc FROM users WHERE totp_secret_enc <> ''`, `UPDATE users SET totp_secret_enc = $2 WHERE id = $1::uuid`); err != nil {
		return nil, err
	}
	if err := rotateTable("replication_rules", `SELECT id::text, dest_secret_enc FROM replication_rules WHERE dest_secret_enc <> ''`, `UPDATE replication_rules SET dest_secret_enc = $2 WHERE id = $1::uuid`); err != nil {
		return nil, err
	}
	if err := rotateTable("billing_webhooks", `SELECT id::text, secret_enc FROM billing_webhooks WHERE secret_enc <> ''`, `UPDATE billing_webhooks SET secret_enc = $2 WHERE id = $1::uuid`); err != nil {
		return nil, err
	}
	if err := rotateTable("bucket_migrations", `SELECT id::text, source_secret_enc FROM bucket_migrations WHERE source_secret_enc <> ''`, `UPDATE bucket_migrations SET source_secret_enc = $2 WHERE id = $1::uuid`); err != nil {
		return nil, err
	}
	if err := rotateTable("sessions_oidc", `SELECT token_hash, oidc_id_token_enc FROM sessions WHERE oidc_id_token_enc <> ''`, `UPDATE sessions SET oidc_id_token_enc = $2 WHERE token_hash = $1`); err != nil {
		return nil, err
	}

	// Rotate encrypted webhook secrets embedded in buckets.webhooks_json (and migrate legacy plaintext Secret).
	wrows, err := tx.Query(ctx, `SELECT id::text, webhooks_json FROM buckets WHERE webhooks_json IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	type webhookRow struct {
		id  string
		raw []byte
	}
	var witems []webhookRow
	for wrows.Next() {
		var wr webhookRow
		if err := wrows.Scan(&wr.id, &wr.raw); err != nil {
			wrows.Close()
			return nil, err
		}
		witems = append(witems, wr)
	}
	wrows.Close()
	if err := wrows.Err(); err != nil {
		return nil, err
	}
	for _, wr := range witems {
		if len(wr.raw) == 0 {
			continue
		}
		var rules []model.WebhookRule
		if err := json.Unmarshal(wr.raw, &rules); err != nil {
			continue
		}
		changed := false
		for i := range rules {
			if rules[i].SecretEnc != "" {
				plain, derr := oldCipher.Decrypt(rules[i].SecretEnc)
				if derr != nil {
					return nil, fmt.Errorf("decrypt bucket_webhooks %s: %w", wr.id, derr)
				}
				reEnc, eerr := newCipher.Encrypt(plain)
				if eerr != nil {
					return nil, fmt.Errorf("encrypt bucket_webhooks %s: %w", wr.id, eerr)
				}
				rules[i].SecretEnc = reEnc
				rules[i].Secret = ""
				changed = true
			} else if rules[i].Secret != "" {
				reEnc, eerr := newCipher.Encrypt(rules[i].Secret)
				if eerr != nil {
					return nil, fmt.Errorf("encrypt legacy bucket_webhooks %s: %w", wr.id, eerr)
				}
				rules[i].SecretEnc = reEnc
				rules[i].Secret = ""
				changed = true
			}
		}
		if changed {
			updatedRaw, err := json.Marshal(rules)
			if err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `UPDATE buckets SET webhooks_json = $2 WHERE id = $1::uuid`, wr.id, updatedRaw); err != nil {
				return nil, err
			}
			counts["bucket_webhooks"]++
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return counts, nil
}

func (s *StorageService) AuthenticateUser(ctx context.Context, identifier, password string) (*model.User, error) {
	u, err := s.Users.GetUserByUsernameOrEmail(ctx, strings.TrimSpace(identifier))
	if err != nil {
		if len(dummyBcryptHash) > 0 {
			_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(password))
		}
		return nil, err
	}
	if !u.IsActive {
		if len(dummyBcryptHash) > 0 {
			_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(password))
		}
		return nil, ErrForbidden
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return nil, ErrForbidden
	}
	return u, nil
}

func (s *StorageService) CreateSession(ctx context.Context, userID uuid.UUID, ttl time.Duration) (rawToken string, expiresAt time.Time, err error) {
	return s.CreateSessionWithIDToken(ctx, userID, ttl, "")
}

func (s *StorageService) CreateSessionWithIDToken(ctx context.Context, userID uuid.UUID, ttl time.Duration, rawIDToken string) (rawToken string, expiresAt time.Time, err error) {
	rawToken, err = crypto.GenerateToken()
	if err != nil {
		return "", time.Time{}, err
	}
	var idTokenEnc string
	if rawIDToken != "" {
		idTokenEnc, err = s.Cipher.Encrypt(rawIDToken)
		if err != nil {
			return "", time.Time{}, fmt.Errorf("encrypt oidc id token: %w", err)
		}
	}
	expiresAt = time.Now().UTC().Add(ttl)
	if err := s.Users.CreateSessionWithIDToken(ctx, crypto.HashToken(rawToken), userID, expiresAt, idTokenEnc); err != nil {
		return "", time.Time{}, err
	}
	return rawToken, expiresAt, nil
}
