package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/davidkukert/kloud/internal/model"
)

// Decision represents the outcome of evaluating a bucket policy document.
type Decision int

const (
	DecisionNoMatch Decision = iota
	DecisionAllow
	DecisionDeny
)

// StringOrSlice unmarshals either a JSON string or a JSON array of strings.
type StringOrSlice []string

func (s *StringOrSlice) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*s = []string{single}
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return fmt.Errorf("expected string or array of strings: %w", err)
	}
	*s = list
	return nil
}

// PrincipalSpec supports AWS policy Principal formats: "*", {"AWS": "*"}, {"AWS": ["..."]}.
type PrincipalSpec struct {
	Any bool
	AWS []string
}

func (p *PrincipalSpec) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		if single == "*" {
			p.Any = true
			return nil
		}
		p.AWS = []string{single}
		return nil
	}
	var obj map[string]StringOrSlice
	if err := json.Unmarshal(data, &obj); err != nil {
		return fmt.Errorf("invalid principal: %w", err)
	}
	if awsVals, ok := obj["AWS"]; ok {
		for _, v := range awsVals {
			if v == "*" {
				p.Any = true
			}
		}
		p.AWS = append(p.AWS, awsVals...)
		return nil
	}
	return errors.New("principal must be '*' or contain 'AWS' key")
}

func (p PrincipalSpec) MarshalJSON() ([]byte, error) {
	if p.Any && len(p.AWS) == 0 {
		return json.Marshal("*")
	}
	if len(p.AWS) == 1 {
		return json.Marshal(map[string]string{"AWS": p.AWS[0]})
	}
	return json.Marshal(map[string][]string{"AWS": p.AWS})
}

// Statement represents a single IAM-style bucket policy statement.
type Statement struct {
	Sid       string                              `json:"Sid,omitempty"`
	Effect    string                              `json:"Effect"`
	Principal PrincipalSpec                       `json:"Principal"`
	Action    StringOrSlice                       `json:"Action"`
	Resource  StringOrSlice                       `json:"Resource"`
	Condition map[string]map[string]StringOrSlice `json:"Condition,omitempty"`
}

// Document represents an S3 bucket policy document.
type Document struct {
	Version   string      `json:"Version"`
	Statement []Statement `json:"Statement"`
}

// EvalRequest supplies request context for policy evaluation.
type EvalRequest struct {
	User       *model.User
	Action     string // e.g. "s3:GetObject", "s3:PutObject", "s3:ListBucket"
	BucketName string
	ObjectKey  string // empty for bucket-level actions
	RemoteIP   string
	Prefix     string
}

// ParseAndValidate decodes raw JSON and validates required AWS bucket policy structure.
func ParseAndValidate(raw []byte, bucketName string) (*Document, error) {
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("invalid policy JSON: %w", err)
	}
	if doc.Version == "" {
		doc.Version = "2012-10-17"
	}
	if len(doc.Statement) == 0 {
		return nil, errors.New("policy must contain at least one statement")
	}
	bucketARN := "arn:aws:s3:::" + bucketName
	bucketPrefix := bucketARN + "/"

	for i, st := range doc.Statement {
		if st.Effect != "Allow" && st.Effect != "Deny" {
			return nil, fmt.Errorf("statement[%d]: Effect must be Allow or Deny", i)
		}
		if !st.Principal.Any && len(st.Principal.AWS) == 0 {
			return nil, fmt.Errorf("statement[%d]: Principal is required", i)
		}
		if len(st.Action) == 0 {
			return nil, fmt.Errorf("statement[%d]: Action is required", i)
		}
		if len(st.Resource) == 0 {
			return nil, fmt.Errorf("statement[%d]: Resource is required", i)
		}
		for _, res := range st.Resource {
			if res != bucketARN && !strings.HasPrefix(res, bucketPrefix) && res != "*" {
				return nil, fmt.Errorf("statement[%d]: Resource %q does not belong to bucket %q", i, res, bucketName)
			}
		}
		for op, kv := range st.Condition {
			switch op {
			case "IpAddress", "NotIpAddress":
				for k, cidrs := range kv {
					if !strings.EqualFold(k, "aws:SourceIp") {
						return nil, fmt.Errorf("statement[%d]: unsupported condition key %q for %s", i, k, op)
					}
					for _, cidr := range cidrs {
						if _, err := parseCIDROrIP(cidr); err != nil {
							return nil, fmt.Errorf("statement[%d]: invalid CIDR %q: %w", i, cidr, err)
						}
					}
				}
			case "StringEquals", "StringLike":
				for k := range kv {
					switch strings.ToLower(k) {
					case "s3:prefix", "aws:username":
					default:
						return nil, fmt.Errorf("statement[%d]: unsupported condition key %q for %s", i, k, op)
					}
				}
			default:
				return nil, fmt.Errorf("statement[%d]: unsupported condition operator %q", i, op)
			}
		}
	}
	return &doc, nil
}

// Evaluate applies IAM precedence rules: explicit Deny overrides Allow, otherwise Allow, otherwise NoMatch.
func Evaluate(doc *Document, req EvalRequest) Decision {
	if doc == nil {
		return DecisionNoMatch
	}
	resourceARN := "arn:aws:s3:::" + req.BucketName
	if req.ObjectKey != "" {
		resourceARN += "/" + strings.TrimPrefix(req.ObjectKey, "/")
	}

	allowed := false
	for _, st := range doc.Statement {
		if !matchPrincipal(st.Principal, req.User) {
			continue
		}
		if !matchAnyWildcard(st.Action, req.Action, true) {
			continue
		}
		if !matchAnyWildcard(st.Resource, resourceARN, false) {
			continue
		}
		if !matchConditions(st.Condition, req) {
			continue
		}
		if st.Effect == "Deny" {
			return DecisionDeny
		}
		if st.Effect == "Allow" {
			allowed = true
		}
	}
	if allowed {
		return DecisionAllow
	}
	return DecisionNoMatch
}

func matchPrincipal(p PrincipalSpec, user *model.User) bool {
	if p.Any {
		return true
	}
	if user == nil {
		return false
	}
	uid := user.ID.String()
	userARN := "arn:aws:iam:::user/" + user.Username
	for _, cand := range p.AWS {
		if cand == "*" || cand == user.Username || cand == uid || cand == userARN {
			return true
		}
	}
	return false
}

func matchAnyWildcard(patterns []string, value string, caseInsensitive bool) bool {
	if caseInsensitive {
		value = strings.ToLower(value)
	}
	for _, p := range patterns {
		pat := p
		if caseInsensitive {
			pat = strings.ToLower(pat)
		}
		if wildcardMatch(pat, value) {
			return true
		}
	}
	return false
}

// wildcardMatch supports '*' (any sequence) and '?' (single char).
func wildcardMatch(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func matchConditions(cond map[string]map[string]StringOrSlice, req EvalRequest) bool {
	if len(cond) == 0 {
		return true
	}
	for op, kv := range cond {
		for key, expected := range kv {
			switch op {
			case "IpAddress":
				if !strings.EqualFold(key, "aws:SourceIp") || !ipMatchesAny(req.RemoteIP, expected) {
					return false
				}
			case "NotIpAddress":
				if !strings.EqualFold(key, "aws:SourceIp") {
					return false
				}
				if _, err := parseNormalizedIP(req.RemoteIP); err != nil {
					return false
				}
				if ipMatchesAny(req.RemoteIP, expected) {
					return false
				}
			case "StringEquals":
				val := lookupConditionValue(key, req)
				matched := false
				for _, e := range expected {
					if val == e {
						matched = true
						break
					}
				}
				if !matched {
					return false
				}
			case "StringLike":
				val := lookupConditionValue(key, req)
				if !matchAnyWildcard(expected, val, false) {
					return false
				}
			default:
				return false
			}
		}
	}
	return true
}

func lookupConditionValue(key string, req EvalRequest) string {
	switch strings.ToLower(key) {
	case "s3:prefix":
		return req.Prefix
	case "aws:username":
		if req.User != nil {
			return req.User.Username
		}
		return ""
	default:
		return ""
	}
}

func parseNormalizedIP(raw string) (netip.Addr, error) {
	if raw == "" {
		return netip.Addr{}, fmt.Errorf("empty ip")
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.WithZone("").Unmap(), nil
}

func parseCIDROrIP(raw string) (netip.Prefix, error) {
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, err
		}
		addr := p.Addr().WithZone("")
		if addr.Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(addr.Unmap(), p.Bits()-96)
		} else {
			p = netip.PrefixFrom(addr, p.Bits())
		}
		return p.Masked(), nil
	}
	addr, err := parseNormalizedIP(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func ipMatchesAny(rawIP string, cidrs []string) bool {
	addr, err := parseNormalizedIP(rawIP)
	if err != nil {
		return false
	}
	for _, c := range cidrs {
		pfx, err := parseCIDROrIP(c)
		if err == nil && pfx.Contains(addr) {
			return true
		}
	}
	return false
}
