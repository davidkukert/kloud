package policy

import (
	"testing"
)

func TestEvaluateIPv4MappedAndFailClosed(t *testing.T) {
	doc := &Document{
		Version: "2012-10-17",
		Statement: []Statement{
			{
				Effect:    "Deny",
				Principal: PrincipalSpec{Any: true},
				Action:    StringOrSlice{"s3:GetObject"},
				Resource:  StringOrSlice{"arn:aws:s3:::my-bkt/*"},
				Condition: map[string]map[string]StringOrSlice{
					"IpAddress": {
						"aws:SourceIp": {"10.0.0.0/8"},
					},
				},
			},
		},
	}
	got := Evaluate(doc, EvalRequest{
		Action:     "s3:GetObject",
		BucketName: "my-bkt",
		ObjectKey:  "secret.txt",
		RemoteIP:   "::ffff:10.0.0.5",
	})
	if got != DecisionDeny {
		t.Fatalf("expected ::ffff:10.0.0.5 to match 10.0.0.0/8 Deny, got %v", got)
	}

	// Unknown key inside IpAddress / NotIpAddress must fail closed (condition does not match Allow).
	unknownKeyAllow := &Document{
		Version: "2012-10-17",
		Statement: []Statement{
			{
				Effect:    "Allow",
				Principal: PrincipalSpec{Any: true},
				Action:    StringOrSlice{"s3:GetObject"},
				Resource:  StringOrSlice{"arn:aws:s3:::my-bkt/*"},
				Condition: map[string]map[string]StringOrSlice{
					"NotIpAddress": {
						"aws:UnknownKey": {"10.0.0.0/8"},
					},
				},
			},
		},
	}
	if d := Evaluate(unknownKeyAllow, EvalRequest{
		Action:     "s3:GetObject",
		BucketName: "my-bkt",
		ObjectKey:  "a.txt",
		RemoteIP:   "203.0.113.5",
	}); d != DecisionNoMatch {
		t.Fatalf("expected fail-closed DecisionNoMatch for unknown NotIpAddress key, got %v", d)
	}

	// Unknown operator must also fail closed.
	unknownOpAllow := &Document{
		Version: "2012-10-17",
		Statement: []Statement{
			{
				Effect:    "Allow",
				Principal: PrincipalSpec{Any: true},
				Action:    StringOrSlice{"s3:GetObject"},
				Resource:  StringOrSlice{"arn:aws:s3:::my-bkt/*"},
				Condition: map[string]map[string]StringOrSlice{
					"Bool": {
						"aws:SecureTransport": {"true"},
					},
				},
			},
		},
	}
	if d := Evaluate(unknownOpAllow, EvalRequest{
		Action:     "s3:GetObject",
		BucketName: "my-bkt",
		ObjectKey:  "a.txt",
	}); d != DecisionNoMatch {
		t.Fatalf("expected fail-closed DecisionNoMatch for unknown operator, got %v", d)
	}
}
