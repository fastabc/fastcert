package fastcert

import (
	"maps"
	"regexp"
	"slices"
)

var (
	labelKey         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	labelValue       = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]{0,128}$`)
	reservedLabelKey = regexp.MustCompile(`(?i)^(key|secret|token|password|passwd|credential|eab|hmac|authorization|private[._-]?key|api[._-]?(key|token)|access[._-]?(key|token)|client[._-]?secret)`)
)

// ValidCertificateLabel checks one public routing label, including reserved
// credential prefixes. It cannot determine whether a value is confidential.
func ValidCertificateLabel(key, value string) bool {
	return labelKey.MatchString(key) && !reservedLabelKey.MatchString(key) && labelValue.MatchString(value)
}

func validCertificateLabels(labels map[string]string) bool {
	if len(labels) > 16 {
		return false
	}
	for key, value := range labels {
		if !ValidCertificateLabel(key, value) {
			return false
		}
	}
	return true
}

func newDeployRequest(rec CertificateRecord, operationID string, bundle CertificateBundle, source *BundleVersionRef) DeployRequest {
	trigger := "issue"
	if source != nil {
		trigger = "rollback"
	} else if rec.CurrentGeneration != 0 {
		trigger = "renew"
	}
	// A host may retain the request or clear its copies of the PEM material.
	// Keep the manager-owned candidate and archive independent of the callback.
	bundle.LeafPEM = slices.Clone(bundle.LeafPEM)
	bundle.ChainPEM = slices.Clone(bundle.ChainPEM)
	bundle.FullchainPEM = slices.Clone(bundle.FullchainPEM)
	bundle.KeyPEM = slices.Clone(bundle.KeyPEM)
	bundle.Info.DNSNames = slices.Clone(bundle.Info.DNSNames)
	bundle.Info.IPs = slices.Clone(bundle.Info.IPs)
	bundle.Info.SANs = slices.Clone(bundle.Info.SANs)
	return DeployRequest{
		CertID: rec.ID, OperationID: operationID, Generation: bundle.Generation,
		Trigger: trigger, IsRollback: source != nil, RollbackSource: source, Labels: maps.Clone(rec.Labels),
		Bundle: bundle, Deploy: rec.Deploy,
	}
}
