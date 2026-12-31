package s3api

import "encoding/xml"

const s3XMLNS = "http://s3.amazonaws.com/doc/2006-03-01/"

type ownerXML struct {
	ID          string `xml:"ID"`
	DisplayName string `xml:"DisplayName"`
}

type bucketEntryXML struct {
	Name         string `xml:"Name"`
	CreationDate string `xml:"CreationDate"`
}

type listAllMyBucketsResultXML struct {
	XMLName xml.Name         `xml:"ListAllMyBucketsResult"`
	XMLNS   string           `xml:"xmlns,attr"`
	Owner   ownerXML         `xml:"Owner"`
	Buckets []bucketEntryXML `xml:"Buckets>Bucket"`
}

type locationConstraintXML struct {
	XMLName xml.Name `xml:"LocationConstraint"`
	XMLNS   string   `xml:"xmlns,attr"`
	Value   string   `xml:",chardata"`
}

type versioningConfigurationXML struct {
	XMLName xml.Name `xml:"VersioningConfiguration"`
	XMLNS   string   `xml:"xmlns,attr,omitempty"`
	Status  string   `xml:"Status,omitempty"`
}

type grantGranteeXML struct {
	XMLNS       string `xml:"xmlns:xsi,attr,omitempty"`
	Type        string `xml:"xsi:type,attr,omitempty"`
	ID          string `xml:"ID,omitempty"`
	DisplayName string `xml:"DisplayName,omitempty"`
	URI         string `xml:"URI,omitempty"`
}

type grantXML struct {
	Grantee    grantGranteeXML `xml:"Grantee"`
	Permission string          `xml:"Permission"`
}

type accessControlPolicyXML struct {
	XMLName xml.Name   `xml:"AccessControlPolicy"`
	XMLNS   string     `xml:"xmlns,attr"`
	Owner   ownerXML   `xml:"Owner"`
	Grants  []grantXML `xml:"AccessControlList>Grant"`
}

type objectEntryXML struct {
	Key          string `xml:"Key"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int64  `xml:"Size"`
	StorageClass string `xml:"StorageClass"`
}

type commonPrefixXML struct {
	Prefix string `xml:"Prefix"`
}

type listBucketResultV2XML struct {
	XMLName               xml.Name          `xml:"ListBucketResult"`
	XMLNS                 string            `xml:"xmlns,attr"`
	Name                  string            `xml:"Name"`
	Prefix                string            `xml:"Prefix"`
	KeyCount              int               `xml:"KeyCount"`
	MaxKeys               int               `xml:"MaxKeys"`
	Delimiter             string            `xml:"Delimiter,omitempty"`
	EncodingType          string            `xml:"EncodingType,omitempty"`
	IsTruncated           bool              `xml:"IsTruncated"`
	Contents              []objectEntryXML  `xml:"Contents"`
	CommonPrefixes        []commonPrefixXML `xml:"CommonPrefixes"`
	ContinuationToken     string            `xml:"ContinuationToken,omitempty"`
	NextContinuationToken string            `xml:"NextContinuationToken,omitempty"`
	StartAfter            string            `xml:"StartAfter,omitempty"`
}

type listBucketResultV1XML struct {
	XMLName        xml.Name          `xml:"ListBucketResult"`
	XMLNS          string            `xml:"xmlns,attr"`
	Name           string            `xml:"Name"`
	Prefix         string            `xml:"Prefix"`
	Marker         string            `xml:"Marker"`
	NextMarker     string            `xml:"NextMarker,omitempty"`
	MaxKeys        int               `xml:"MaxKeys"`
	Delimiter      string            `xml:"Delimiter,omitempty"`
	EncodingType   string            `xml:"EncodingType,omitempty"`
	IsTruncated    bool              `xml:"IsTruncated"`
	Contents       []objectEntryXML  `xml:"Contents"`
	CommonPrefixes []commonPrefixXML `xml:"CommonPrefixes"`
}

type versionEntryXML struct {
	Key          string   `xml:"Key"`
	VersionId    string   `xml:"VersionId"`
	IsLatest     bool     `xml:"IsLatest"`
	LastModified string   `xml:"LastModified"`
	ETag         string   `xml:"ETag"`
	Size         int64    `xml:"Size"`
	StorageClass string   `xml:"StorageClass"`
	Owner        ownerXML `xml:"Owner"`
}

type deleteMarkerEntryXML struct {
	Key          string   `xml:"Key"`
	VersionId    string   `xml:"VersionId"`
	IsLatest     bool     `xml:"IsLatest"`
	LastModified string   `xml:"LastModified"`
	Owner        ownerXML `xml:"Owner"`
}

type listVersionsResultXML struct {
	XMLName             xml.Name               `xml:"ListVersionsResult"`
	XMLNS               string                 `xml:"xmlns,attr"`
	Name                string                 `xml:"Name"`
	Prefix              string                 `xml:"Prefix"`
	KeyMarker           string                 `xml:"KeyMarker,omitempty"`
	VersionIdMarker     string                 `xml:"VersionIdMarker,omitempty"`
	NextKeyMarker       string                 `xml:"NextKeyMarker,omitempty"`
	NextVersionIdMarker string                 `xml:"NextVersionIdMarker,omitempty"`
	MaxKeys             int                    `xml:"MaxKeys"`
	Delimiter           string                 `xml:"Delimiter,omitempty"`
	EncodingType        string                 `xml:"EncodingType,omitempty"`
	IsTruncated         bool                   `xml:"IsTruncated"`
	Versions            []versionEntryXML      `xml:"Version"`
	DeleteMarkers       []deleteMarkerEntryXML `xml:"DeleteMarker"`
	CommonPrefixes      []commonPrefixXML      `xml:"CommonPrefixes"`
}

type copyObjectResultXML struct {
	XMLName      xml.Name `xml:"CopyObjectResult"`
	XMLNS        string   `xml:"xmlns,attr"`
	ETag         string   `xml:"ETag"`
	LastModified string   `xml:"LastModified"`
}

type copyPartResultXML struct {
	XMLName      xml.Name `xml:"CopyPartResult"`
	XMLNS        string   `xml:"xmlns,attr"`
	ETag         string   `xml:"ETag"`
	LastModified string   `xml:"LastModified"`
}

type deleteRequestXML struct {
	XMLName xml.Name `xml:"Delete"`
	Quiet   bool     `xml:"Quiet"`
	Objects []struct {
		Key       string `xml:"Key"`
		VersionId string `xml:"VersionId"`
	} `xml:"Object"`
}

type deletedObjectXML struct {
	Key                   string `xml:"Key"`
	VersionId             string `xml:"VersionId,omitempty"`
	DeleteMarker          bool   `xml:"DeleteMarker,omitempty"`
	DeleteMarkerVersionId string `xml:"DeleteMarkerVersionId,omitempty"`
}

type deleteErrorXML struct {
	Key       string `xml:"Key"`
	VersionId string `xml:"VersionId,omitempty"`
	Code      string `xml:"Code"`
	Message   string `xml:"Message"`
}

type deleteResultXML struct {
	XMLName xml.Name           `xml:"DeleteResult"`
	XMLNS   string             `xml:"xmlns,attr"`
	Deleted []deletedObjectXML `xml:"Deleted,omitempty"`
	Errors  []deleteErrorXML   `xml:"Error,omitempty"`
}

type initiateMultipartUploadResultXML struct {
	XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
	XMLNS    string   `xml:"xmlns,attr"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	UploadId string   `xml:"UploadId"`
}

type completeMultipartUploadRequestXML struct {
	XMLName xml.Name `xml:"CompleteMultipartUpload"`
	Parts   []struct {
		PartNumber int    `xml:"PartNumber"`
		ETag       string `xml:"ETag"`
	} `xml:"Part"`
}

type completeMultipartUploadResultXML struct {
	XMLName  xml.Name `xml:"CompleteMultipartUploadResult"`
	XMLNS    string   `xml:"xmlns,attr"`
	Location string   `xml:"Location"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	ETag     string   `xml:"ETag"`
}

type partEntryXML struct {
	PartNumber   int    `xml:"PartNumber"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int64  `xml:"Size"`
}

type listPartsResultXML struct {
	XMLName      xml.Name       `xml:"ListPartsResult"`
	XMLNS        string         `xml:"xmlns,attr"`
	Bucket       string         `xml:"Bucket"`
	Key          string         `xml:"Key"`
	UploadId     string         `xml:"UploadId"`
	StorageClass string         `xml:"StorageClass"`
	MaxParts     int            `xml:"MaxParts"`
	IsTruncated  bool           `xml:"IsTruncated"`
	Parts        []partEntryXML `xml:"Part"`
}

type uploadEntryXML struct {
	Key          string `xml:"Key"`
	UploadId     string `xml:"UploadId"`
	StorageClass string `xml:"StorageClass"`
	Initiated    string `xml:"Initiated"`
}

type listMultipartUploadsResultXML struct {
	XMLName     xml.Name         `xml:"ListMultipartUploadsResult"`
	XMLNS       string           `xml:"xmlns,attr"`
	Bucket      string           `xml:"Bucket"`
	Prefix      string           `xml:"Prefix,omitempty"`
	MaxUploads  int              `xml:"MaxUploads"`
	IsTruncated bool             `xml:"IsTruncated"`
	Uploads     []uploadEntryXML `xml:"Upload"`
}

type tagXML struct {
	Key   string `xml:"Key"`
	Value string `xml:"Value"`
}

type taggingXML struct {
	XMLName xml.Name `xml:"Tagging"`
	XMLNS   string   `xml:"xmlns,attr,omitempty"`
	TagSet  []tagXML `xml:"TagSet>Tag"`
}

type sseByDefaultXML struct {
	SSEAlgorithm string `xml:"SSEAlgorithm"`
}

type sseRuleXML struct {
	ApplyServerSideEncryptionByDefault sseByDefaultXML `xml:"ApplyServerSideEncryptionByDefault"`
}

type serverSideEncryptionConfigurationXML struct {
	XMLName xml.Name     `xml:"ServerSideEncryptionConfiguration"`
	XMLNS   string       `xml:"xmlns,attr,omitempty"`
	Rules   []sseRuleXML `xml:"Rule"`
}

type corsRuleXML struct {
	ID             string   `xml:"ID,omitempty"`
	AllowedOrigins []string `xml:"AllowedOrigin"`
	AllowedMethods []string `xml:"AllowedMethod"`
	AllowedHeaders []string `xml:"AllowedHeader,omitempty"`
	ExposeHeaders  []string `xml:"ExposeHeader,omitempty"`
	MaxAgeSeconds  int      `xml:"MaxAgeSeconds,omitempty"`
}

type corsConfigurationXML struct {
	XMLName xml.Name      `xml:"CORSConfiguration"`
	XMLNS   string        `xml:"xmlns,attr,omitempty"`
	Rules   []corsRuleXML `xml:"CORSRule"`
}

type lifecycleFilterXML struct {
	Prefix string `xml:"Prefix,omitempty"`
}

type lifecycleExpirationXML struct {
	Days                      int  `xml:"Days,omitempty"`
	ExpiredObjectDeleteMarker bool `xml:"ExpiredObjectDeleteMarker,omitempty"`
}

type noncurrentVersionExpirationXML struct {
	NoncurrentDays int `xml:"NoncurrentDays,omitempty"`
}

type abortIncompleteMultipartXML struct {
	DaysAfterInitiation int `xml:"DaysAfterInitiation,omitempty"`
}

type lifecycleRuleXML struct {
	ID                             string                          `xml:"ID,omitempty"`
	Prefix                         string                          `xml:"Prefix,omitempty"`
	Filter                         *lifecycleFilterXML             `xml:"Filter,omitempty"`
	Status                         string                          `xml:"Status"`
	Expiration                     *lifecycleExpirationXML         `xml:"Expiration,omitempty"`
	NoncurrentVersionExpiration    *noncurrentVersionExpirationXML `xml:"NoncurrentVersionExpiration,omitempty"`
	AbortIncompleteMultipartUpload *abortIncompleteMultipartXML    `xml:"AbortIncompleteMultipartUpload,omitempty"`
}

type lifecycleConfigurationXML struct {
	XMLName xml.Name           `xml:"LifecycleConfiguration"`
	XMLNS   string             `xml:"xmlns,attr,omitempty"`
	Rules   []lifecycleRuleXML `xml:"Rule"`
}
