package policy

import (
	"testing"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
)

func TestPolicyEvaluateAllowDenyAndConditions(t *testing.T) {
	raw := `{
		"Version": "2012-10-17",
		"Statement": [
			{
				"Sid": "PublicReadAssets",
				"Effect": "Allow",
				"Principal": "*",
				"Action": "s3:GetObject",
				"Resource": "arn:aws:s3:::media/public/*"
			},
			{
				"Sid": "DenySecrets",
				"Effect": "Deny",
				"Principal": {"AWS": "*"},
				"Action": "s3:Get*",
				"Resource": "arn:aws:s3:::media/public/secret/*"
			},
			{
				"Sid": "AllowOfficePut",
				"Effect": "Allow",
				"Principal": {"AWS": ["arn:aws:iam:::user/alice"]},
				"Action": ["s3:PutObject", "s3:DeleteObject"],
				"Resource": "arn:aws:s3:::media/*",
				"Condition": {
					"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}
				}
			}
		]
	}`

	doc, err := ParseAndValidate([]byte(raw), "media")
	if err != nil {
		t.Fatalf("ParseAndValidate: %v", err)
	}

	// Anonymous allowed on public/*
	if got := Evaluate(doc, EvalRequest{Action: "s3:GetObject", BucketName: "media", ObjectKey: "public/logo.png"}); got != DecisionAllow {
		t.Fatalf("expected Allow for public/logo.png, got %v", got)
	}
	// Explicit Deny wins over Allow
	if got := Evaluate(doc, EvalRequest{Action: "s3:GetObject", BucketName: "media", ObjectKey: "public/secret/key.txt"}); got != DecisionDeny {
		t.Fatalf("expected Deny for secret path, got %v", got)
	}
	// Unmatched prefix returns NoMatch
	if got := Evaluate(doc, EvalRequest{Action: "s3:GetObject", BucketName: "media", ObjectKey: "private/doc.pdf"}); got != DecisionNoMatch {
		t.Fatalf("expected NoMatch for private path, got %v", got)
	}

	alice := &model.User{ID: uuid.New(), Username: "alice", Role: model.RoleUser}
	if got := Evaluate(doc, EvalRequest{User: alice, Action: "s3:PutObject", BucketName: "media", ObjectKey: "uploads/a.bin", RemoteIP: "10.42.1.5"}); got != DecisionAllow {
		t.Fatalf("expected Allow for alice from 10.0.0.0/8, got %v", got)
	}
	if got := Evaluate(doc, EvalRequest{User: alice, Action: "s3:PutObject", BucketName: "media", ObjectKey: "uploads/a.bin", RemoteIP: "192.168.1.5"}); got != DecisionNoMatch {
		t.Fatalf("expected NoMatch for alice outside CIDR, got %v", got)
	}
}

func TestPolicyValidationErrors(t *testing.T) {
	if _, err := ParseAndValidate([]byte(`{"Version":"2012-10-17","Statement":[]}`), "b"); err == nil {
		t.Fatal("expected error for empty statements")
	}
	badBucket := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::other/*"}]}`
	if _, err := ParseAndValidate([]byte(badBucket), "b"); err == nil {
		t.Fatal("expected error for wrong bucket ARN")
	}
	badCIDR := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*","Condition":{"IpAddress":{"aws:SourceIp":"not-a-cidr"}}}]}`
	if _, err := ParseAndValidate([]byte(badCIDR), "b"); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}
