package replication

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/netutil"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/google/uuid"
)

// Worker replicates objects asynchronously to local buckets or remote S3-compatible providers.
type Worker struct {
	svc *service.StorageService
	sem chan struct{}
}

func NewWorker(svc *service.StorageService) *Worker {
	return &Worker{
		svc: svc,
		sem: make(chan struct{}, 16),
	}
}

func (w *Worker) acquireSlot() (func(), bool) {
	if w.sem == nil {
		return func() {}, true
	}
	select {
	case w.sem <- struct{}{}:
		return func() { <-w.sem }, true
	default:
		return nil, false
	}
}

// NotifyPut triggers async replication for all matching active rules on srcBucket.
func (w *Worker) NotifyPut(srcBucket *model.Bucket, key string) {
	if w == nil || srcBucket == nil || w.svc.Replication == nil {
		return
	}
	release, ok := w.acquireSlot()
	if !ok {
		slog.Warn("replication queue saturated, dropping async put task", "bucket", srcBucket.Name, "key", key)
		return
	}
	go func() {
		defer release()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		rules, err := w.svc.Replication.ListRulesByBucket(ctx, srcBucket.ID)
		if err != nil || len(rules) == 0 {
			return
		}
		obj, err := w.svc.Objects.GetLatestObject(ctx, srcBucket.ID, key)
		if err != nil || obj.IsDeleteMarker {
			return
		}
		for _, rule := range rules {
			if !rule.IsActive || (rule.Prefix != "" && !strings.HasPrefix(key, rule.Prefix)) {
				continue
			}
			if err := w.replicateOnePut(ctx, srcBucket, rule, obj); err != nil {
				slog.Warn("falha na replicação", "rule", rule.Name, "key", key, "err", err)
				w.svc.Replication.UpdateRuleStatus(ctx, rule.ID, err.Error())
			} else {
				w.svc.Replication.UpdateRuleStatus(ctx, rule.ID, "")
			}
		}
	}()
}

// NotifyDelete triggers async delete replication for matching rules with ReplicateDeletes enabled.
func (w *Worker) NotifyDelete(srcBucket *model.Bucket, key string) {
	if w == nil || srcBucket == nil || w.svc.Replication == nil {
		return
	}
	release, ok := w.acquireSlot()
	if !ok {
		slog.Warn("replication queue saturated, dropping async delete task", "bucket", srcBucket.Name, "key", key)
		return
	}
	go func() {
		defer release()
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
		defer cancel()
		rules, err := w.svc.Replication.ListRulesByBucket(ctx, srcBucket.ID)
		if err != nil || len(rules) == 0 {
			return
		}
		for _, rule := range rules {
			if !rule.IsActive || !rule.ReplicateDeletes || (rule.Prefix != "" && !strings.HasPrefix(key, rule.Prefix)) {
				continue
			}
			if err := w.replicateOneDelete(ctx, srcBucket, rule, key); err != nil {
				w.svc.Replication.UpdateRuleStatus(ctx, rule.ID, err.Error())
			} else {
				w.svc.Replication.UpdateRuleStatus(ctx, rule.ID, "")
			}
		}
	}()
}

// SyncRuleNow replicates all matching latest objects from the source bucket synchronously.
func (w *Worker) SyncRuleNow(ctx context.Context, ruleID uuid.UUID) (synced int, err error) {
	rule, err := w.svc.Replication.GetRuleByID(ctx, ruleID)
	if err != nil {
		return 0, err
	}
	srcBucket, err := w.svc.Buckets.GetBucketByID(ctx, rule.SourceBucketID)
	if err != nil {
		return 0, err
	}
	var token string
	for {
		out, err := w.svc.Objects.ListObjects(ctx, model.ListObjectsInput{
			BucketID:          srcBucket.ID,
			Prefix:            rule.Prefix,
			MaxKeys:           500,
			ContinuationToken: token,
		})
		if err != nil {
			w.svc.Replication.UpdateRuleStatus(ctx, rule.ID, err.Error())
			return synced, err
		}
		for i := range out.Objects {
			obj := &out.Objects[i]
			if err := w.replicateOnePut(ctx, srcBucket, *rule, obj); err != nil {
				w.svc.Replication.UpdateRuleStatus(ctx, rule.ID, err.Error())
				return synced, err
			}
			synced++
		}
		if !out.IsTruncated {
			break
		}
		token = out.NextContinuationToken
	}
	w.svc.Replication.UpdateRuleStatus(ctx, rule.ID, "")
	return synced, nil
}

func (w *Worker) replicateOnePut(ctx context.Context, srcBucket *model.Bucket, rule model.ReplicationRule, obj *model.ObjectVersion) error {
	if obj.IsSSEC() {
		return service.ErrSSECustomerKeyRequired
	}
	if rule.DestType == "local" {
		dstBucket, err := w.svc.Buckets.GetBucketByName(ctx, rule.DestBucket)
		if err != nil {
			return fmt.Errorf("destination bucket %q: %w", rule.DestBucket, err)
		}
		if dstBucket.ID == srcBucket.ID {
			return nil
		}
		if dstBucket.BillingOrgID() != srcBucket.BillingOrgID() {
			return service.ErrForbidden
		}
		if w.svc.Billing != nil && obj.Size > 0 {
			if err := w.svc.Billing.CheckAccess(ctx, dstBucket.BillingOrgID(), "write", obj.Size); err != nil {
				return err
			}
		}
		_, err = w.svc.CopyObjectWithOptions(service.WithSkipReplication(ctx), obj, dstBucket, obj.Key, obj.ContentType, obj.UserMetadata, obj.Tags, dstBucket.DefaultEncryption)
		if err == nil && w.svc.Billing != nil {
			w.svc.Billing.RecordUsage(dstBucket.BillingOrgID(), dstBucket.ID, dstBucket.Name, 0, obj.Size, 1, 0)
		}
		return err
	}

	if w.svc.Billing != nil {
		if err := w.svc.Billing.CheckAccess(ctx, srcBucket.BillingOrgID(), "read", obj.Size); err != nil {
			return err
		}
	}
	client, err := w.buildRemoteClient(ctx, rule)
	if err != nil {
		return err
	}
	rc, err := w.svc.OpenObject(obj)
	if err != nil {
		return err
	}
	defer rc.Close()

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(rule.DestBucket),
		Key:           aws.String(obj.Key),
		Body:          rc,
		ContentLength: aws.Int64(obj.Size),
		ContentType:   aws.String(obj.ContentType),
		Metadata:      obj.UserMetadata,
	})
	if err == nil && w.svc.Billing != nil {
		w.svc.Billing.RecordUsage(srcBucket.BillingOrgID(), srcBucket.ID, srcBucket.Name, obj.Size, 0, 0, 1)
	}
	return err
}

func (w *Worker) replicateOneDelete(ctx context.Context, srcBucket *model.Bucket, rule model.ReplicationRule, key string) error {
	if rule.DestType == "local" {
		dstBucket, err := w.svc.Buckets.GetBucketByName(ctx, rule.DestBucket)
		if err != nil {
			return err
		}
		if dstBucket.ID == srcBucket.ID {
			return nil
		}
		if dstBucket.BillingOrgID() != srcBucket.BillingOrgID() {
			return service.ErrForbidden
		}
		_, err = w.svc.DeleteObject(service.WithSkipReplication(ctx), dstBucket, key, "")
		return err
	}
	client, err := w.buildRemoteClient(ctx, rule)
	if err != nil {
		return err
	}
	_, err = client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(rule.DestBucket),
		Key:    aws.String(key),
	})
	return err
}

func (w *Worker) buildRemoteClient(ctx context.Context, rule model.ReplicationRule) (*s3.Client, error) {
	allowPrivate := w.svc.Cfg != nil && w.svc.Cfg.AllowPrivateTargets
	if rule.DestEndpoint != "" {
		if err := netutil.ValidateExternalURL(rule.DestEndpoint, allowPrivate); err != nil {
			return nil, err
		}
	}
	secret := ""
	if rule.DestSecretEnc != "" {
		dec, err := w.svc.Cipher.Decrypt(rule.DestSecretEnc)
		if err != nil {
			return nil, fmt.Errorf("decrypt remote secret: %w", err)
		}
		secret = dec
	}
	region := rule.DestRegion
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
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(rule.DestAccessKey, secret, "")),
	)
	if err != nil {
		return nil, err
	}
	return s3.NewFromConfig(cfg, func(o *s3.Options) {
		if rule.DestEndpoint != "" {
			o.BaseEndpoint = aws.String(rule.DestEndpoint)
			o.UsePathStyle = true
		}
	}), nil
}
