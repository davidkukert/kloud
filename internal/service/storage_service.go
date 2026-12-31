package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/metrics"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/policy"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/storage"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrForbidden         = errors.New("forbidden")
	ErrInvalidBucketName = errors.New("invalid bucket name")
	ErrInvalidInput      = errors.New("invalid input")
	ErrInvalidTags       = errors.New("invalid tags")
	ErrQuotaExceeded     = errors.New("quota exceeded")
	ErrPartNotFound      = errors.New("invalid part")
	ErrInvalidPartOrder  = errors.New("invalid part order")
	ErrInvalidPartETag   = errors.New("invalid part etag")
	ErrDeleteMarker      = errors.New("object is delete marker")

	bucketNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	ipv4Re       = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
)

// StorageService coordinates repositories, disk storage, encryption, policies, quotas, metrics, and audit logs.
type StorageService struct {
	Cfg       *config.Config
	Cipher    *crypto.Cipher
	Store     *storage.LocalStore
	Users     *repo.UserRepo
	Buckets   *repo.BucketRepo
	Objects   *repo.ObjectRepo
	Multipart *repo.MultipartRepo
	Audit     *repo.AuditRepo
	Metrics   *metrics.Registry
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

// ValidateBucketName checks S3 bucket naming rules (3-63 chars, lowercase letters/digits/dots/hyphens).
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

// ValidateTags validates S3 object tagging constraints (max 10 tags, key 1..128 chars, value 0..256 chars).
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

// ParseTagHeader parses URL-encoded S3 x-amz-tagging header ("key1=val1&key2=val2").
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

// Bootstrap creates the initial admin user (when users table is empty) and optional root access key.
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
		ID:           uuid.New(),
		Username:     s.Cfg.RootUser,
		Email:        s.Cfg.RootEmail,
		PasswordHash: string(hash),
		Role:         model.RoleAdmin,
		IsActive:     true,
	}
	if err := s.Users.CreateUser(ctx, admin); err != nil {
		return fmt.Errorf("create root admin user: %w", err)
	}
	slog.Info("usuário administrador inicial criado", "username", admin.Username, "email", admin.Email)

	if s.Cfg.RootAccessKey != "" && s.Cfg.RootSecretKey != "" {
		enc, err := s.Cipher.Encrypt(s.Cfg.RootSecretKey)
		if err != nil {
			return fmt.Errorf("encrypt root secret key: %w", err)
		}
		key := &model.AccessKey{
			ID:           uuid.New(),
			UserID:       admin.ID,
			AccessKeyID:  s.Cfg.RootAccessKey,
			SecretKeyEnc: enc,
			Name:         "Root Key",
			IsActive:     true,
		}
		if err := s.Users.CreateAccessKey(ctx, key); err != nil {
			return fmt.Errorf("create root access key: %w", err)
		}
		slog.Info("chave S3 inicial criada para admin", "access_key_id", key.AccessKeyID)
	}

	return nil
}

// RecordAudit writes an audit log entry without failing the calling operation.
func (s *StorageService) RecordAudit(ctx context.Context, entry *model.AuditLog) {
	if s.Audit == nil || entry == nil {
		return
	}
	if err := s.Audit.InsertAuditLog(ctx, entry); err != nil {
		slog.Debug("falha ao registrar log de auditoria", "action", entry.Action, "err", err)
	}
}

// Authorization helpers.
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

// AuthorizeS3Action checks admin/owner rights, public-read flag, and bucket policy JSON.
// Explicit Deny in a bucket policy always wins over Allow and public-read (except administrative
// bucket policy management by the owner/admin to prevent self-lockout).
func (s *StorageService) AuthorizeS3Action(user *model.User, bucket *model.Bucket, action, key, remoteIP, prefix string) bool {
	isAdminOrOwner := user != nil && user.IsActive && (user.Role == model.RoleAdmin || bucket.OwnerID == user.ID)
	isPolicyAdmin := action == "s3:PutBucketPolicy" || action == "s3:DeleteBucketPolicy" || action == "s3:GetBucketPolicy" || action == "s3:DeleteBucket"
	if isAdminOrOwner && isPolicyAdmin {
		return true
	}

	if len(bucket.PolicyJSON) > 0 {
		var doc policy.Document
		if err := json.Unmarshal(bucket.PolicyJSON, &doc); err == nil {
			dec := policy.Evaluate(&doc, policy.EvalRequest{
				User:       user,
				Action:     action,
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

	if isAdminOrOwner {
		return true
	}
	if bucket.IsPublic && isReadOnlyAction(action) {
		return true
	}
	return false
}

func isReadOnlyAction(action string) bool {
	switch action {
	case "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectTagging", "s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketLocation":
		return true
	default:
		return false
	}
}

// ResolveSSEAlgorithm determines whether a new object should be encrypted with AES256.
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

// PrepareDataKey generates a per-object AES-256 data key and encrypts it with the master Cipher.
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

// DecryptObjectDataKey recovers an object's plaintext data key if SSE-S3 encrypted.
func (s *StorageService) DecryptObjectDataKey(obj *model.ObjectVersion) ([]byte, error) {
	if obj == nil || obj.SSEAlgorithm != model.SSEAES256 || obj.SSEKeyEnc == "" {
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

// OpenObject opens an object blob for reading/seeking, transparently decrypting SSE-S3 objects.
func (s *StorageService) OpenObject(obj *model.ObjectVersion) (io.ReadSeekCloser, error) {
	dataKey, err := s.DecryptObjectDataKey(obj)
	if err != nil {
		return nil, err
	}
	return s.Store.OpenObject(obj.StorageKey, dataKey, obj.Size)
}

// CheckQuota validates bucket and owner storage quotas prior to committing a new object size.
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
	return nil
}

// ReplacingSize returns the size freed if key is overwritten under the bucket's current versioning mode.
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

// LookupAccessKeySecret verifies an access key is active and returns its decrypted secret + owning user.
func (s *StorageService) LookupAccessKeySecret(ctx context.Context, accessKeyID string) (string, *model.User, *model.AccessKey, error) {
	ak, user, err := s.Users.GetAccessKeyByKeyID(ctx, accessKeyID)
	if err != nil {
		return "", nil, nil, err
	}
	if !ak.IsActive || !user.IsActive {
		return "", nil, nil, ErrForbidden
	}
	secret, err := s.Cipher.Decrypt(ak.SecretKeyEnc)
	if err != nil {
		return "", nil, nil, fmt.Errorf("decrypt access key secret: %w", err)
	}
	return secret, user, ak, nil
}

// CreateAccessKey generates a new S3 credential pair for userID, returning the plaintext secret once.
func (s *StorageService) CreateAccessKey(ctx context.Context, userID uuid.UUID, name string) (*model.AccessKey, string, error) {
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
	k := &model.AccessKey{
		ID:           uuid.New(),
		UserID:       userID,
		AccessKeyID:  accessKeyID,
		SecretKeyEnc: enc,
		Name:         strings.TrimSpace(name),
		IsActive:     true,
	}
	if err := s.Users.CreateAccessKey(ctx, k); err != nil {
		return nil, "", err
	}
	return k, secretKey, nil
}

// GetPresignCredential returns a decrypted credential pair owned by user (for presign URLs from console).
func (s *StorageService) GetPresignCredential(ctx context.Context, user *model.User, accessKeyID string) (string, string, error) {
	if accessKeyID != "" {
		ak, owner, err := s.Users.GetAccessKeyByKeyID(ctx, accessKeyID)
		if err != nil {
			return "", "", err
		}
		if user.Role != model.RoleAdmin && owner.ID != user.ID {
			return "", "", ErrForbidden
		}
		if !ak.IsActive || !owner.IsActive {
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
		if k.IsActive {
			sec, err := s.Cipher.Decrypt(k.SecretKeyEnc)
			if err != nil {
				return "", "", err
			}
			return k.AccessKeyID, sec, nil
		}
	}
	return "", "", repo.ErrNotFound
}

// CreateBucket validates and creates a bucket owned by ownerID.
func (s *StorageService) CreateBucket(ctx context.Context, name string, ownerID uuid.UUID, region string, isPublic bool) (*model.Bucket, error) {
	if err := ValidateBucketName(name); err != nil {
		return nil, err
	}
	if region == "" {
		region = s.Cfg.Region
	}
	b := &model.Bucket{
		ID:                uuid.New(),
		Name:              name,
		OwnerID:           ownerID,
		Region:            region,
		IsPublic:          isPublic,
		VersioningStatus:  model.VersioningUnversioned,
		DefaultEncryption: s.Cfg.DefaultSSE,
	}
	if err := s.Buckets.CreateBucket(ctx, b); err != nil {
		return nil, err
	}
	return b, nil
}

// PutObject writes stream r to disk (encrypting if SSE applies), enforces quota, and commits a new version.
func (s *StorageService) PutObject(ctx context.Context, bucket *model.Bucket, key string, r io.Reader, contentType string, userMeta map[string]string) (*model.ObjectVersion, *storage.WriteResult, error) {
	return s.PutObjectWithOptions(ctx, bucket, key, r, contentType, userMeta, nil, "")
}

// PutObjectWithOptions writes stream r with explicit tags and SSE algorithm override.
func (s *StorageService) PutObjectWithOptions(ctx context.Context, bucket *model.Bucket, key string, r io.Reader, contentType string, userMeta, tags map[string]string, requestedSSE string) (*model.ObjectVersion, *storage.WriteResult, error) {
	if err := ValidateTags(tags); err != nil {
		return nil, nil, err
	}
	sseAlgo := s.ResolveSSEAlgorithm(bucket, requestedSSE)
	dataKey, encKey, err := s.PrepareDataKey(sseAlgo)
	if err != nil {
		return nil, nil, err
	}
	wr, err := s.Store.PutEncrypted(r, s.Cfg.MaxUploadSize, dataKey)
	if err != nil {
		return nil, nil, err
	}
	replacing := s.ReplacingSize(ctx, bucket, key)
	if err := s.CheckQuota(ctx, bucket, wr.Size, replacing); err != nil {
		_ = s.Store.Delete(wr.StorageKey)
		return nil, nil, err
	}
	return s.commitWrittenObject(ctx, bucket, key, wr, contentType, userMeta, tags, sseAlgo, encKey)
}

func (s *StorageService) commitWrittenObject(ctx context.Context, bucket *model.Bucket, key string, wr *storage.WriteResult, contentType string, userMeta, tags map[string]string, sseAlgo, encKey string) (*model.ObjectVersion, *storage.WriteResult, error) {
	res, err := s.Objects.PutObjectVersion(ctx, repo.PutObjectParams{
		BucketID:         bucket.ID,
		Key:              key,
		VersioningStatus: bucket.VersioningStatus,
		Size:             wr.Size,
		ETag:             wr.ETag,
		ContentType:      contentType,
		StorageKey:       wr.StorageKey,
		UserMetadata:     userMeta,
		ChecksumSHA256:   wr.SHA256Hex,
		SSEAlgorithm:     sseAlgo,
		SSEKeyEnc:        encKey,
		Tags:             tags,
	})
	if err != nil {
		_ = s.Store.Delete(wr.StorageKey)
		return nil, nil, err
	}
	if res.ObsoleteStorageKey != "" && res.ObsoleteStorageKey != wr.StorageKey {
		_ = s.Store.Delete(res.ObsoleteStorageKey)
	}
	return res.Version, wr, nil
}

// CopyObject duplicates an existing object blob (re-encrypting as needed) and commits it under dstBucket/dstKey.
func (s *StorageService) CopyObject(ctx context.Context, src *model.ObjectVersion, dstBucket *model.Bucket, dstKey, contentType string, userMeta map[string]string) (*model.ObjectVersion, error) {
	return s.CopyObjectWithOptions(ctx, src, dstBucket, dstKey, contentType, userMeta, src.Tags, "")
}

func (s *StorageService) CopyObjectWithOptions(ctx context.Context, src *model.ObjectVersion, dstBucket *model.Bucket, dstKey, contentType string, userMeta, tags map[string]string, requestedSSE string) (*model.ObjectVersion, error) {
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

	srcKey, err := s.DecryptObjectDataKey(src)
	if err != nil {
		return nil, err
	}
	sseAlgo := s.ResolveSSEAlgorithm(dstBucket, requestedSSE)
	dstKeyPlain, dstKeyEnc, err := s.PrepareDataKey(sseAlgo)
	if err != nil {
		return nil, err
	}

	wr, err := s.Store.CopyReencrypted(src.StorageKey, srcKey, src.Size, dstKeyPlain)
	if err != nil {
		return nil, err
	}
	if contentType == "" {
		contentType = src.ContentType
	}
	if userMeta == nil {
		userMeta = src.UserMetadata
	}
	ver, _, err := s.commitWrittenObject(ctx, dstBucket, dstKey, wr, contentType, userMeta, tags, sseAlgo, dstKeyEnc)
	return ver, err
}

// MoveObject copies an object to a destination bucket/key and deletes the source object.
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

// DeleteObject deletes an object or specific version and cleans up obsolete blobs after commit.
func (s *StorageService) DeleteObject(ctx context.Context, bucket *model.Bucket, key, versionID string) (*repo.DeleteObjectResult, error) {
	res, err := s.Objects.DeleteObjectVersion(ctx, bucket.ID, key, versionID)
	if err != nil {
		return nil, err
	}
	if res.ObsoleteStorageKey != "" {
		_ = s.Store.Delete(res.ObsoleteStorageKey)
	}
	return res, nil
}

// ForceDeleteBucket removes a bucket and all of its blobs/multipart files.
func (s *StorageService) ForceDeleteBucket(ctx context.Context, bucket *model.Bucket) error {
	keys, uploads, err := s.Buckets.ForceDeleteBucket(ctx, bucket.ID)
	if err != nil {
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

// InitMultipart creates a new multipart upload record.
func (s *StorageService) InitMultipart(ctx context.Context, bucket *model.Bucket, key string, initiatorID uuid.UUID, contentType string, userMeta map[string]string) (*model.MultipartUpload, error) {
	return s.InitMultipartWithOptions(ctx, bucket, key, initiatorID, contentType, userMeta, nil, "")
}

func (s *StorageService) InitMultipartWithOptions(ctx context.Context, bucket *model.Bucket, key string, initiatorID uuid.UUID, contentType string, userMeta, tags map[string]string, requestedSSE string) (*model.MultipartUpload, error) {
	if err := ValidateTags(tags); err != nil {
		return nil, err
	}
	uid, err := crypto.GenerateUploadID()
	if err != nil {
		return nil, err
	}
	m := &model.MultipartUpload{
		UploadID:     uid,
		BucketID:     bucket.ID,
		Key:          key,
		InitiatorID:  initiatorID,
		ContentType:  contentType,
		UserMetadata: userMeta,
		SSEAlgorithm: s.ResolveSSEAlgorithm(bucket, requestedSSE),
		Tags:         tags,
	}
	if err := s.Multipart.CreateMultipartUpload(ctx, m); err != nil {
		return nil, err
	}
	return m, nil
}

// UploadPart saves a single multipart part to disk and records it in PostgreSQL.
func (s *StorageService) UploadPart(ctx context.Context, bucket *model.Bucket, key, uploadID string, partNumber int, r io.Reader) (*model.MultipartPart, error) {
	if partNumber < 1 || partNumber > 10000 {
		return nil, ErrInvalidInput
	}
	if _, err := s.Multipart.GetMultipartUpload(ctx, bucket.ID, key, uploadID); err != nil {
		return nil, err
	}
	wr, err := s.Store.PutPart(uploadID, partNumber, r, s.Cfg.MaxUploadSize)
	if err != nil {
		return nil, err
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

// CompletedPartRef identifies a part number and ETag supplied in CompleteMultipartUpload.
type CompletedPartRef struct {
	PartNumber int
	ETag       string
}

// CompleteMultipart verifies ordered parts and ETags, enforces quotas, assembles/encrypts the final blob, and commits the version.
func (s *StorageService) CompleteMultipart(ctx context.Context, bucket *model.Bucket, key, uploadID string, requested []CompletedPartRef) (*model.ObjectVersion, error) {
	upload, err := s.Multipart.GetMultipartUpload(ctx, bucket.ID, key, uploadID)
	if err != nil {
		return nil, err
	}
	if len(requested) == 0 {
		return nil, ErrPartNotFound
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

	dataKey, encKey, err := s.PrepareDataKey(upload.SSEAlgorithm)
	if err != nil {
		return nil, err
	}

	wr, err := s.Store.AssemblePartsEncrypted(uploadID, sources, dataKey)
	if err != nil {
		return nil, err
	}

	ver, _, err := s.commitWrittenObject(ctx, bucket, key, wr, upload.ContentType, upload.UserMetadata, upload.Tags, upload.SSEAlgorithm, encKey)
	if err != nil {
		return nil, err
	}

	_ = s.Multipart.DeleteMultipartUpload(ctx, uploadID)
	_ = s.Store.CleanupMultipart(uploadID)
	return ver, nil
}

// AbortMultipart deletes the upload record and removes its temporary part files.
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

// AuthenticateUser verifies password credentials for web console login.
func (s *StorageService) AuthenticateUser(ctx context.Context, identifier, password string) (*model.User, error) {
	u, err := s.Users.GetUserByUsernameOrEmail(ctx, strings.TrimSpace(identifier))
	if err != nil {
		return nil, err
	}
	if !u.IsActive {
		return nil, ErrForbidden
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return nil, ErrForbidden
	}
	return u, nil
}

// CreateSession issues a new opaque console session token persisted as SHA-256 hash.
func (s *StorageService) CreateSession(ctx context.Context, userID uuid.UUID, ttl time.Duration) (rawToken string, expiresAt time.Time, err error) {
	rawToken, err = crypto.GenerateToken()
	if err != nil {
		return "", time.Time{}, err
	}
	expiresAt = time.Now().UTC().Add(ttl)
	if err := s.Users.CreateSession(ctx, crypto.HashToken(rawToken), userID, expiresAt); err != nil {
		return "", time.Time{}, err
	}
	return rawToken, expiresAt, nil
}
